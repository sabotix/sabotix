"""DAST-01 part 3: the v3 response and preflight say where a DAST upload's findings go; `dast_route=` lists them.

- `routing` is additive: `{"applied": false}` without rules, every other field as before.
- The preflight lists the rule targets without a report and counts them with one, writing nothing (K7).
- The OpenAPI schemas `ImportRouting` / `PreflightRouting` validate the real responses and refuse a drifted one.
- `dast_route=routed|unrouted` goes through read_finding_filters(), the one reader (K6).
- A token scoped to projects is told how many Projects are outside its scope, never which (TOK-01 K7): the response, a
  replay, the preflight and the unknown-Product suggestions name and number only what the token may import into.
"""
import copy
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support
from tests.test_dast_01_import_routing import FIRST, HOST, _zap

TOKEN = 'dast01-v3-token'
URL = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'

#: The path prefix each sibling Project's rule covers (`_rules`): what a response must not repeat for a token with no
#: grant on that Project.
SIBLING_PREFIX = {'shop-billing': '/api/billing', 'shop-users': '/api/users', 'shop-admin': '/admin'}

#: The v3 response keys before DAST-01; `routing` is the only addition.
IMPORT_KEYS = {'import_id', 'test_id', 'product_id', 'project_id', 'environment_id', 'scanner', 'stream', 'created',
               'scan_status', 'diagnostics', 'run_ordering', 'close', 'statistics', 'idempotent_replay', 'warnings'}
PREFLIGHT_KEYS = {'product_id', 'project_id', 'environment_id', 'scanner', 'closing_capability', 'stream',
                  'would_create', 'warnings'}


def _validator(schema_name):
    """A JSON Schema validator for one component of the OpenAPI document, its $refs resolved against the document."""
    from jsonschema import Draft202012Validator   # dev dependency, with openapi-spec-validator (CIGEN-01 D2)
    from services import api_v3_contract as contract
    doc = contract.openapi()
    return Draft202012Validator({'$ref': f'#/components/schemas/{schema_name}', 'components': doc['components']})


class DastV3RoutingTest(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        for target in ('services.notification_service.NotificationService.schedule_scan_notification',
                       'services.ai_review_service.trigger_batch_ai_review'):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db
        from models.native import NativeProduct, NativeProject
        self.db = db
        shop = NativeProduct(name='shop')
        db.session.add(shop)
        db.session.flush()
        self.shop_id = shop.id
        self.gateway, self.billing, self.users, self.admin = (
            NativeProject(name=name, prod_type_id=shop.id)
            for name in ('shop-gateway', 'shop-billing', 'shop-users', 'shop-admin'))
        db.session.add_all([self.gateway, self.billing, self.users, self.admin])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _rules(self):
        from services.dast_route_service import save_route
        for prefix, project in (('/api/billing', self.billing), ('/api/users', self.users),
                                ('/admin', self.admin)):
            save_route(self.db.session, product_id=self.shop_id, host='app.example.com', path_prefix=prefix,
                       target_project_id=project.id)
        self.db.session.commit()

    def _fields(self, content=FIRST, **overrides):
        data = {'product_name': 'shop', 'project_name': 'shop-gateway', 'environment': 'prod',
                'scan_type': 'ZAP Scan', 'test_title': 'ZAP Baseline', 'service': 'web',
                'close_old_findings': 'true'}
        data.update(overrides)
        if content is not None:
            data['file'] = (io.BytesIO(content), 'zap.xml')
        return data

    def _post(self, data, url=URL, token=TOKEN):
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {token}'})

    def _environments(self, project):
        from models.native import NativeEnvironment
        self.db.session.expire_all()
        return self.db.session.query(NativeEnvironment).filter_by(product_id=project.id).count()

    def _valid(self, schema_name, value):
        errors = [e.message for e in _validator(schema_name).iter_errors(value)]
        self.assertEqual(errors, [], value)

    # -- import response -------------------------------------------------------------------------------------------

    def test_without_rules_routing_is_off_and_nothing_else_changes(self):
        resp = self._post(self._fields())
        self.assertEqual(resp.status_code, 201, resp.get_json())
        body = resp.get_json()
        self.assertEqual(set(body), IMPORT_KEYS | {'routing'})
        self.assertEqual(body['routing'], {'applied': False})
        self.assertEqual(body['statistics']['new'], 5)
        self._valid('ImportRouting', body['routing'])

    def test_a_routed_upload_reports_every_target(self):
        self._rules()
        body = self._post(self._fields(build_id='1', commit_hash='a' * 40)).get_json()
        routing = body['routing']
        self._valid('ImportRouting', routing)
        self.assertEqual(body['statistics']['new'], 3)           # the uploaded Project's import only
        self.assertEqual(body['project_id'], self.gateway.id)
        by_project = {t['project']: t for t in routing['targets']}
        self.assertEqual({name: (t.get('new'), t.get('skipped')) for name, t in by_project.items()},
                         {'shop-billing': (1, None), 'shop-users': (1, None),
                          'shop-admin': (None, 'no_findings_under_prefix')})
        self.assertEqual(by_project['shop-billing']['rules'], [{'host': 'app.example.com', 'path_prefix': '/api/billing'}])
        self.assertEqual(by_project['shop-billing']['created'], {'environment': True, 'stream': True})
        self.assertEqual(routing['unrouted'], {'count': 3, 'reasons': {'no_matching_rule': 2, 'no_url': 1}})

        again = self._post(self._fields(build_id='1', commit_hash='a' * 40)).get_json()
        self.assertEqual((again['idempotent_replay'], again['import_id'], again['routing']),
                         (True, body['import_id'], routing))

    # -- preflight -------------------------------------------------------------------------------------------------

    def test_preflight_without_a_report_lists_the_targets_and_writes_nothing(self):
        self._rules()
        resp = self._post(self._fields(content=None), url=PREFLIGHT)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        body = resp.get_json()
        self.assertEqual(set(body), PREFLIGHT_KEYS | {'routing'})
        routing = body['routing']
        self._valid('PreflightRouting', routing)
        self.assertEqual((routing['applied'], routing['counted'], 'unrouted' in routing), (True, False, False))
        self.assertEqual([(t['project'], t['environment_id'], t['would_create'], 'findings' in t)
                          for t in routing['targets']],
                         [(name, None, {'environment': True}, False)
                          for name in ('shop-billing', 'shop-users', 'shop-admin')])
        self.assertEqual(self._environments(self.billing), 0)

    def test_preflight_with_the_report_counts_what_the_import_then_does(self):
        self._rules()
        preflight = self._post(self._fields(), url=PREFLIGHT).get_json()['routing']
        self._valid('PreflightRouting', preflight)
        self.assertTrue(preflight['counted'])
        self.assertEqual(self._environments(self.billing), 0)

        imported = self._post(self._fields()).get_json()['routing']
        counted = {t['project']: (t['findings'], t.get('skipped')) for t in preflight['targets']}
        done = {t['project']: (t.get('new', 0), t.get('skipped')) for t in imported['targets']}
        self.assertEqual(counted, done)
        self.assertEqual(preflight['unrouted'], imported['unrouted'])

        # The environments exist now; the next preflight says so.
        again = self._post(self._fields(content=None), url=PREFLIGHT).get_json()['routing']
        billing = next(t for t in again['targets'] if t['project'] == 'shop-billing')
        self.assertEqual(billing['would_create'], {'environment': False})
        self.assertIsInstance(billing['environment_id'], int)

    def test_preflight_reads_no_report_when_routing_does_not_apply(self):
        from services.import_service import ImportService
        with patch.object(ImportService, '_parse_report', side_effect=AssertionError('read')):
            body = self._post(self._fields(), url=PREFLIGHT).get_json()        # a ZAP report, no rules
            self.assertEqual(body['routing'], {'applied': False})
            self._rules()
            trivy = self._post(self._fields(content=b'{}', scan_type='Trivy Scan', scan_scope='vuln'),
                               url=PREFLIGHT).get_json()
        self.assertEqual(trivy['routing'], {'applied': False})

    def test_preflight_with_a_report_it_cannot_read_warns_and_counts_nothing(self):
        self._rules()
        resp = self._post(self._fields(content=b'not xml'), url=PREFLIGHT)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        body = resp.get_json()
        self.assertFalse(body['routing']['counted'])
        self.assertTrue(any('not counted' in w or 'not a valid' in w for w in body['warnings']), body['warnings'])

    # -- the uploading token's projects (DAST-01/TOK-01 train fix) ------------------------------------------------

    def _token(self, name, **scope):
        from services.api_token_service import generate_api_token
        _row, raw = generate_api_token(name, scopes='read,import,gate', created_by_email='ci@dast01.test', **scope)
        return raw

    def _home_rule(self):
        from services.dast_route_service import save_route
        route = save_route(self.db.session, product_id=self.shop_id, host='app.example.com', path_prefix='/home',
                           target_project_id=self.gateway.id)
        self.db.session.commit()
        return route

    def _marks(self):
        """file path -> (Project, state, rule, reason) of every finding."""
        from models.native import NativeFinding
        self.db.session.expire_all()
        return {f.file_path: (f.test.environment.product.name, f.dast_route_state, f.dast_route_id,
                              f.dast_unrouted_reason) for f in self.db.session.query(NativeFinding)}

    def _assert_no_sibling(self, body, what, outside=None):
        """K7: nothing in `body` names or numbers a Project the token has no grant on (default: the three siblings of
        the gateway). Checked on the serialized body: no name and no rule prefix of theirs anywhere, whatever the key,
        and none of their Project, Environment, test or import ids under the keys an entry carries them in."""
        from models.native import NativeEnvironment, NativeTest, NativeTestImport
        outside = (self.billing, self.users, self.admin) if outside is None else tuple(outside)
        self.db.session.expire_all()
        project_ids = {p.id for p in outside}
        environment_ids = {i for (i,) in self.db.session.query(NativeEnvironment.id)
                           .filter(NativeEnvironment.product_id.in_(project_ids))}
        test_ids = {i for (i,) in self.db.session.query(NativeTest.id)
                    .filter(NativeTest.environment_id.in_(environment_ids))}
        import_ids = {i for (i,) in self.db.session.query(NativeTestImport.id)
                      .filter(NativeTestImport.test_id.in_(test_ids))}
        by_key = {'project_id': project_ids, 'environment_id': environment_ids, 'test_id': test_ids,
                  'import_id': import_ids}
        serialized = json.dumps(body)
        for project in outside:
            self.assertNotIn(project.name, serialized, f'{what} names {project.name}')
            self.assertNotIn(SIBLING_PREFIX[project.name], serialized,
                             f'{what} carries the rule prefix of {project.name}')
        found = []

        def walk(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, int) and not isinstance(value, bool) and value in by_key.get(key, ()):
                        found.append((key, value))
                    walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)
        walk(body)
        self.assertEqual(found, [], f'{what} numbers a Project the token has no grant on')

    def test_a_project_token_routes_only_into_its_own_projects(self):
        """A token scoped to the gateway uploads there. What a rule sends to billing or users (no grant) stays in the
        gateway, unrouted 'token_scope', and nothing is written into them; what a rule sends to the gateway itself is
        routed. The response and the preflight say how many Projects that is (K7), within the contract."""
        self._rules()
        home = self._home_rule()
        raw = self._token('gateway-only', project_ids=[self.gateway.id])
        preflight = self._post(self._fields(), url=PREFLIGHT, token=raw).get_json()['routing']
        resp = self._post(self._fields(), token=raw)
        self.assertEqual(resp.status_code, 201, resp.get_json())
        routing = resp.get_json()['routing']
        self._valid('ImportRouting', routing)
        self._valid('PreflightRouting', preflight)
        marks = self._marks()
        self.assertEqual(marks[f'{HOST}/api/billing/invoices'], ('shop-gateway', 'unrouted', None, 'token_scope'))
        self.assertEqual(marks[f'{HOST}/api/users/1'], ('shop-gateway', 'unrouted', None, 'token_scope'))
        self.assertEqual(marks[f'{HOST}/home'], ('shop-gateway', 'routed', home.id, None))
        self.assertEqual((self._environments(self.billing), self._environments(self.users)), (0, 0))
        # K7: the token is told how many Projects are outside its scope, not which: no entry of theirs is listed.
        self.assertEqual((routing['targets'], routing['outside_token_scope']), ([], 3))
        self.assertEqual(routing['unrouted'], {'count': 4, 'reasons': {'no_matching_rule': 1, 'no_url': 1,
                                                                       'token_scope': 2}})
        self.assertEqual((preflight['targets'], preflight['outside_token_scope']), ([], 3))
        self.assertEqual(preflight['unrouted'], routing['unrouted'])

    def test_a_project_token_on_v2_routes_only_into_its_own_projects(self):
        self._rules()
        raw = self._token('gateway-only-v2', project_ids=[self.gateway.id])
        resp = self.client.post('/api/v2/import-scan/', content_type='multipart/form-data',
                                headers={'Authorization': f'Token {raw}'},
                                data={'product_name': 'shop-gateway', 'project_name': 'prod', 'scan_type': 'ZAP Scan',
                                      'test_title': 'ZAP Baseline', 'service': 'web',
                                      'file': (io.BytesIO(FIRST), 'zap.xml')})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        self.assertEqual(self._marks()[f'{HOST}/api/billing/invoices'],
                         ('shop-gateway', 'unrouted', None, 'token_scope'))
        self.assertEqual(self._environments(self.billing), 0)
        # K7: v2 never carried a routing summary, and nothing else in its body names a sibling Project either.
        self.assertNotIn('routing', resp.get_json())
        self._assert_no_sibling(resp.get_json(), 'v2 import')

    def test_a_portfolio_token_routes_to_every_project_it_covers(self):
        self._rules()
        raw = self._token('shop-portfolio', portfolio_ids=[self.shop_id])
        resp = self._post(self._fields(), token=raw)
        self.assertEqual(resp.status_code, 201, resp.get_json())
        marks = self._marks()
        self.assertEqual(marks[f'{HOST}/api/billing/invoices'][:2], ('shop-billing', 'routed'))
        self.assertEqual(marks[f'{HOST}/api/users/1'][:2], ('shop-users', 'routed'))
        self.assertNotIn('token_scope', resp.get_json()['routing']['unrouted']['reasons'])

    def test_an_all_projects_token_and_the_shared_key_route_as_before(self):
        self._rules()
        shared = self._post(self._fields(build_id='1', commit_hash='a' * 40))
        everywhere = self._post(self._fields(content=_zap(f'{HOST}/api/billing/refunds'), build_id='2',
                                             commit_hash='b' * 40),
                                token=self._token('all-projects', all_projects=True))
        self.assertEqual((shared.status_code, everywhere.status_code), (201, 201))
        marks = self._marks()
        for path in ('/api/billing/invoices', '/api/billing/refunds'):
            self.assertEqual(marks[f'{HOST}{path}'][:2], ('shop-billing', 'routed'), path)
        for body in (shared.get_json(), everywhere.get_json()):
            self.assertNotIn('token_scope', body['routing']['unrouted']['reasons'])
            self.assertNotIn('token_scope', {t.get('skipped') for t in body['routing']['targets']})

    def test_a_token_scope_finding_can_still_be_moved_from_the_routing_page(self):
        """The move and its preview belong to the routing page (a signed-in user, no token): a finding a token kept
        home is a move candidate like any unrouted one, and the preview names why it is there."""
        from flask import render_template
        from services import dast_route_move_service as moves
        from services.dast_route_service import routes_for_product
        self._rules()
        self._post(self._fields(), token=self._token('gateway-only-move', project_ids=[self.gateway.id]))
        rule = next(r for r in routes_for_product(self.db.session, self.shop_id) if r.path_prefix == '/api/billing')
        plan = moves.plan_move(self.db.session, self.shop_id, rule)
        self.assertEqual([(c.path, c.state, c.reason) for c in plan.candidates],
                         [('/api/billing/invoices', 'unrouted', 'token_scope')])
        with self.app.test_request_context():
            html = render_template('dast_routing/_preview.html', plan=plan, error=None, rule_labels={},
                                   sources=plan.sources(), sample=plan.sample())
        self.assertIn('Unrouted: its target was outside the uploading token', html)
        move = moves.execute_move(self.db.session, self.shop_id, rule)
        self.db.session.commit()
        self.assertEqual((move.finding_count, self._marks()[f'{HOST}/api/billing/invoices'][:2]),
                         (1, ('shop-billing', 'routed')))

    # -- K7: a scoped token is told how many Projects are outside its scope, never which ---------------------------

    def _evidence(self, *urls):
        return (io.BytesIO('\n'.join(urls).encode()), 'zap-urls.txt')

    def test_a_project_token_reads_no_sibling_name_or_id_in_a_response_or_a_preflight(self):
        """The rules send to billing, users and admin; the token has a grant on the gateway only. Whatever the call
        (an import, a preflight with and without the report, with and without visit evidence), its serialized body names
        and numbers none of them: one count, `outside_token_scope`."""
        self._rules()
        self._home_rule()
        raw = self._token('gateway-only-k7', project_ids=[self.gateway.id])
        visited = (f'{HOST}/api/billing/invoices', f'{HOST}/api/users/1', f'{HOST}/home')
        cases = [
            ('import', URL, lambda: self._fields()),
            ('import with visit evidence', URL, lambda: self._fields(visited_urls=self._evidence(*visited))),
            ('preflight without the report', PREFLIGHT, lambda: self._fields(content=None)),
            ('preflight with the report', PREFLIGHT, lambda: self._fields()),
            ('preflight with visit evidence', PREFLIGHT, lambda: self._fields(visited_urls=self._evidence(*visited))),
        ]
        for label, url, fields in cases:
            with self.subTest(label):
                resp = self._post(fields(), url=url, token=raw)
                self.assertIn(resp.status_code, (200, 201), resp.get_json())
                body = resp.get_json()
                routing = body['routing']
                self._valid('ImportRouting' if url == URL else 'PreflightRouting', routing)
                self.assertEqual((routing['targets'], routing['outside_token_scope']), ([], 3), label)
                self._assert_no_sibling(body, label)
        self.assertEqual((self._environments(self.billing), self._environments(self.users),
                          self._environments(self.admin)), (0, 0, 0))

    def test_the_check_for_a_leak_sees_one(self):
        """The assertion above would pass on an empty body: prove it fails on a response that does name and number
        the siblings (an all-projects token's), so a quiet pass means something."""
        self._rules()
        body = self._post(self._fields(), token=self._token('all-k7-probe', all_projects=True)).get_json()
        with self.assertRaises(AssertionError):
            self._assert_no_sibling(body, 'all-projects import')
        only_ids = copy.deepcopy(body)
        only_ids['routing']['targets'] = [{k: v for k, v in t.items() if k not in ('project', 'rules')}
                                          for t in only_ids['routing']['targets']]
        with self.assertRaises(AssertionError):
            self._assert_no_sibling(only_ids, 'names and rules removed, ids left')

    def test_the_stored_summary_stays_whole_and_only_the_response_is_narrowed(self):
        """The routing page, a replay for a wider token and the DAST-03 tests read the stored `routing`; K7 narrows the
        copy in the response, not the row."""
        from models.native import NativeTestImport
        self._rules()
        raw = self._token('gateway-only-stored', project_ids=[self.gateway.id])
        body = self._post(self._fields(), token=raw).get_json()
        self.db.session.expire_all()
        stored = self.db.session.get(NativeTestImport, body['import_id']).routing
        self.assertEqual({t['project']: t['skipped'] for t in stored['targets']},
                         {'shop-billing': 'token_scope', 'shop-users': 'token_scope', 'shop-admin': 'token_scope'})
        self.assertNotIn('outside_token_scope', stored)
        self.assertEqual(body['routing']['outside_token_scope'], 3)

    def test_a_token_with_two_projects_lists_its_own_and_counts_the_rest(self):
        self._rules()
        raw = self._token('gateway-and-billing', project_ids=[self.gateway.id, self.billing.id])
        preflight = self._post(self._fields(), url=PREFLIGHT, token=raw).get_json()
        imported = self._post(self._fields(), token=raw).get_json()
        for label, body, schema in (('preflight', preflight, 'PreflightRouting'), ('import', imported, 'ImportRouting')):
            routing = body['routing']
            self._valid(schema, routing)
            self.assertEqual([(t['project'], t['project_id']) for t in routing['targets']],
                             [('shop-billing', self.billing.id)], label)
            self.assertEqual(routing['outside_token_scope'], 2, label)
            self._assert_no_sibling(body, label, outside=(self.users, self.admin))
        self.assertEqual(preflight['routing']['targets'][0]['findings'], 1)
        self.assertEqual(imported['routing']['targets'][0]['new'], 1)
        self.assertEqual(imported['routing']['unrouted']['reasons'], {'no_matching_rule': 2, 'no_url': 1,
                                                                      'token_scope': 1})

    def test_a_portfolio_token_reads_every_target_and_a_zero(self):
        self._rules()
        raw = self._token('shop-portfolio-k7', portfolio_ids=[self.shop_id])
        for label, url, schema in (('import', URL, 'ImportRouting'), ('preflight', PREFLIGHT, 'PreflightRouting')):
            with self.subTest(label):
                routing = self._post(self._fields(), url=url, token=raw).get_json()['routing']
                self._valid(schema, routing)
                self.assertEqual(sorted(t['project'] for t in routing['targets']),
                                 ['shop-admin', 'shop-billing', 'shop-users'])
                self.assertEqual(routing['outside_token_scope'], 0)

    def test_an_all_projects_token_and_the_shared_key_still_read_every_name_and_no_count(self):
        self._rules()
        everywhere = self._token('all-projects-k7', all_projects=True)
        ids = {self.billing.id, self.users.id, self.admin.id}
        for who, token in (('shared key', TOKEN), ('all-projects token', everywhere)):
            for label, url, schema in (('import', URL, 'ImportRouting'), ('preflight', PREFLIGHT, 'PreflightRouting')):
                with self.subTest(who=who, call=label):
                    routing = self._post(self._fields(), url=url, token=token).get_json()['routing']
                    self._valid(schema, routing)
                    self.assertEqual(sorted(t['project'] for t in routing['targets']),
                                     ['shop-admin', 'shop-billing', 'shop-users'])
                    self.assertEqual({t['project_id'] for t in routing['targets']}, ids)
                    self.assertNotIn('outside_token_scope', routing)

    def test_a_replay_is_narrowed_to_the_token_that_replays(self):
        """A replay returns the first upload's routing, whoever asks. The first upload is by a token that may import
        everywhere (billing and users get imports of it), the replay by the gateway-only token: it reads a count, not
        their names, Environment, import or test ids or rules. The wide token still reads the whole summary."""
        self._rules()
        wide = self._token('wide-k7', all_projects=True)
        narrow = self._token('gateway-only-replay', project_ids=[self.gateway.id])

        def fields():
            return self._fields(build_id='7', commit_hash='c' * 40)
        first = self._post(fields(), token=wide).get_json()
        self.assertEqual(sorted(t['project'] for t in first['routing']['targets']),
                         ['shop-admin', 'shop-billing', 'shop-users'])
        replay = self._post(fields(), token=narrow)
        self.assertEqual(replay.status_code, 201, replay.get_json())
        body = replay.get_json()
        self.assertEqual((body['idempotent_replay'], body['import_id']), (True, first['import_id']))
        self._valid('ImportRouting', body['routing'])
        self.assertEqual((body['routing']['targets'], body['routing']['outside_token_scope']), ([], 3))
        self._assert_no_sibling(body, 'replay')
        # The siblings' Environments exist now: the preflight, which used to give their ids, gives a count.
        preflight = self._post(self._fields(), url=PREFLIGHT, token=narrow).get_json()
        self._valid('PreflightRouting', preflight['routing'])
        self.assertEqual((preflight['routing']['targets'], preflight['routing']['outside_token_scope']), ([], 3))
        self._assert_no_sibling(preflight, 'preflight after the siblings have Environments')
        again = self._post(fields(), token=wide).get_json()
        self.assertEqual(again['routing'], first['routing'])

    def test_a_scoped_token_replaying_its_own_upload_reads_the_same_summary(self):
        self._rules()
        raw = self._token('gateway-only-own-replay', project_ids=[self.gateway.id])

        def fields():
            return self._fields(build_id='8', commit_hash='d' * 40)
        first = self._post(fields(), token=raw).get_json()
        replay = self._post(fields(), token=raw).get_json()
        self.assertEqual((replay['idempotent_replay'], replay['routing']), (True, first['routing']))
        self.assertEqual(replay['routing']['outside_token_scope'], 3)

    def test_unknown_product_suggestions_stay_within_the_token_s_products(self):
        """'shoo' is one letter from 'shop' and from 'shoe'. A token scoped to a project of 'shop' is offered 'shop'
        only: a "did you mean" over every Product let it probe for the names of Products it has no grant on."""
        from models.native import NativeProduct
        self.db.session.add(NativeProduct(name='shoe'))
        self.db.session.commit()
        scoped = self._token('gateway-only-suggest', project_ids=[self.gateway.id])
        everywhere = self._token('all-projects-suggest', all_projects=True)
        for label, url in (('import', URL), ('preflight', PREFLIGHT)):
            with self.subTest(call=label):
                resp = self._post(self._fields(product_name='shoo'), url=url, token=scoped)
                body = resp.get_json()
                self.assertEqual(resp.status_code, 422, body)
                self.assertEqual(body['suggestions'], ['shop'])
                self.assertNotIn('shoe', json.dumps(body))
                self.assertIn("'shop'", body['detail'])
                for who, token in (('all-projects token', everywhere), ('shared key', TOKEN)):
                    wide = self._post(self._fields(product_name='shoo'), url=url, token=token).get_json()
                    self.assertEqual(sorted(wide['suggestions']), ['shoe', 'shop'], who)

    # -- the contract ----------------------------------------------------------------------------------------------

    def test_the_contract_refuses_a_drifted_routing(self):
        from services import api_v3_contract as contract
        doc = contract.openapi()
        schemas = doc['components']['schemas']
        self.assertEqual(schemas['ImportResult']['properties']['routing'],
                         {'$ref': '#/components/schemas/ImportRouting'})
        self.assertEqual(schemas['PreflightResult']['properties']['routing'],
                         {'$ref': '#/components/schemas/PreflightRouting'})
        target = {'project': 'p', 'project_id': 1, 'environment': 'prod', 'environment_id': 2, 'import_id': 3,
                  'test_id': 4, 'rules': [{'host': 'h', 'path_prefix': ''}], 'new': 0, 'reactivated': 0,
                  'untouched': 0, 'closed': 0, 'close_skipped_reason': None,
                  'created': {'environment': False, 'stream': False}}
        good = {'applied': True, 'targets': [target], 'unrouted': {'count': 0, 'reasons': {}}}
        self._valid('ImportRouting', good)
        validator = _validator('ImportRouting')
        for drifted in ({**good, 'extra': 1},
                        {**good, 'targets': [{**target, 'rule': {'host': 'h'}}]},
                        {**good, 'targets': [{k: v for k, v in target.items() if k != 'closed'}]},
                        {**good, 'unrouted': {'count': 1, 'reasons': {'unknown_reason': 1}}},
                        {'applied': False, 'targets': []}):
            with self.subTest(drifted=drifted):
                self.assertFalse(validator.is_valid(drifted))

    def test_the_contract_carries_outside_token_scope(self):
        good = {'ImportRouting': {'applied': True, 'targets': [], 'outside_token_scope': 2,
                                  'unrouted': {'count': 2, 'reasons': {'token_scope': 2}}},
                'PreflightRouting': {'applied': True, 'counted': False, 'targets': [], 'outside_token_scope': 0}}
        for name, routing in good.items():
            with self.subTest(name):
                self._valid(name, routing)
                self._valid(name, {k: v for k, v in routing.items() if k != 'outside_token_scope'})   # optional
                validator = _validator(name)
                for bad in (-1, '2', 1.5, None):
                    self.assertFalse(validator.is_valid({**routing, 'outside_token_scope': bad}), bad)

    # -- the filter ------------------------------------------------------------------------------------------------

    def _listed(self, query):
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        from services.findings_service import FindingsService
        with self.app.test_request_context(f'/findings?{query}'):
            filters = read_finding_filters(MultiDict([tuple(query.split('=', 1))]))
            rows, _total = FindingsService(self.db.session).get_all_findings(page=1, per_page=500, **filters)
        return {row['id'] for row in rows}

    def test_dast_route_filter_lists_the_marked_findings(self):
        from werkzeug.exceptions import BadRequest
        from models.native import NativeFinding
        self._rules()
        self._post(self._fields())
        self._post(self._fields(content=_zap(f'{HOST}/other'), project_name='shop-admin', test_title='Other'))
        marks = {f.id: f.dast_route_state for f in self.db.session.query(NativeFinding)}
        self.assertEqual(self._listed('dast_route=unrouted'), {i for i, m in marks.items() if m == 'unrouted'})
        self.assertEqual(self._listed('dast_route=ROUTED'), {i for i, m in marks.items() if m == 'routed'})
        self.assertEqual(len(self._listed('dast_route=unrouted')), 4)
        with self.assertRaises(BadRequest):
            self._listed('dast_route=moved')


    def test_the_filter_is_shown_carried_by_all_three_tabs_and_removable(self):
        from models import User
        self._rules()
        self._post(self._fields())
        admin = User(id='dast01-admin', name='Admin', email='admin@dast01.test')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True
        page = self.client.get('/findings?dast_route=unrouted&severity=High')
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn('DAST: unrouted', html)
        self.assertIn('<input type="hidden" name="dast_route" value="unrouted">', html)
        self.assertIn('?severity=High&amp;', html)        # the chip's remove link keeps the other filters
        self.assertIn('Clear all', html)
        self.assertIn('DAST: routed', self.client.get('/findings?dast_route=routed').get_data(as_text=True))
        for path in ('/triage?dast_route=unrouted', '/my-queue?dast_route=unrouted'):
            with self.subTest(path):
                self.assertIn('<input type="hidden" name="dast_route" value="unrouted">',
                              self.client.get(path).get_data(as_text=True))
        self.assertEqual(self.client.get('/findings?dast_route=moved').status_code, 400)


class RoutingForTokenTest(unittest.TestCase):
    """`routing_for_token` alone (TOK-01 K7): what a token scoped to projects may read of a routing summary."""

    @staticmethod
    def _summary():
        return {
            'applied': True, 'counted': True,
            'targets': [
                {'project': 'a', 'project_id': 1, 'environment': 'prod', 'skipped': 'token_scope'},
                {'project': 'b', 'project_id': 2, 'environment': 'prod', 'environment_id': 7, 'import_id': 9,
                 'test_id': 8, 'rules': [{'host': 'h', 'path_prefix': '/b'}], 'new': 1, 'reactivated': 0,
                 'untouched': 0, 'closed': 0, 'close_skipped_reason': None,
                 'created': {'environment': True, 'stream': True}},
                {'project': None, 'project_id': 3, 'environment': 'prod', 'skipped': 'target_excluded'}],
            'unrouted': {'count': 1, 'reasons': {'token_scope': 1}},
            'visit_evidence': {'source': 'visited_urls', 'urls': 3, 'targets': 2, 'origin': 1, 'unmatched': 0,
                               'skipped': 0, 'truncated': False}}

    def test_no_restriction_returns_the_summary_as_it_is(self):
        from services.dast_route_service import routing_for_token
        summary = self._summary()
        self.assertIs(routing_for_token(summary, None), summary)
        self.assertNotIn('outside_token_scope', summary)

    def test_a_scoped_token_keeps_its_projects_and_counts_the_rest(self):
        from services.dast_route_service import routing_for_token
        narrowed = routing_for_token(self._summary(), frozenset({2, 99}))
        self.assertEqual([t['project_id'] for t in narrowed['targets']], [2])
        self.assertEqual(narrowed['outside_token_scope'], 2)
        untouched = {k: v for k, v in narrowed.items() if k not in ('targets', 'outside_token_scope')}
        self.assertEqual(untouched, {k: v for k, v in self._summary().items() if k != 'targets'})

    def test_an_empty_scope_is_nothing_not_no_restriction(self):
        from services.dast_route_service import routing_for_token
        narrowed = routing_for_token(self._summary(), frozenset())
        self.assertEqual((narrowed['targets'], narrowed['outside_token_scope']), ([], 3))

    def test_a_project_is_counted_once(self):
        from services.dast_route_service import routing_for_token
        summary = self._summary()
        summary['targets'].append(dict(summary['targets'][0]))
        self.assertEqual(routing_for_token(summary, frozenset({2}))['outside_token_scope'], 2)

    def test_the_stored_summary_is_not_changed(self):
        from services.dast_route_service import routing_for_token
        summary = self._summary()
        routing_for_token(summary, frozenset({2}))
        self.assertEqual(summary, self._summary())

    def test_routing_off_and_no_summary_pass_through(self):
        from services.dast_route_service import routing_for_token
        for off in ({'applied': False}, {}, None):
            self.assertEqual(routing_for_token(off, frozenset({1})), off)


if __name__ == '__main__':
    unittest.main()
