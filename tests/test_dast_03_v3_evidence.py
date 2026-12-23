"""DAST-03 part 3: visit evidence through API v3, its contract, and the preflight's agreement with the import.

- `visited_urls` is a second, optional upload; sent as text it is a 400, over the size limit a 422;
- a real evidence-carrying response passes the OpenAPI schema (`ImportRouting`), and so does the preflight's;
- the same report with a different `visited_urls` file is a new import, with the same file a replay (review note 6);
- the preflight takes the import's decision per target on the same inputs (review note 5);
- an unused or cut list is named in `warnings`, in the import and in the preflight alike.
"""
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support
from tests.test_dast_01_import_routing import HOST, _zap
from tests.test_dast_01_v3_routing import _validator
from tests.test_dast_03_import_close import BILLING_A, BILLING_B, USERS_1, _gitlab_dast

TOKEN = 'dast03-v3-token'
URL = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'
ADMIN_X = f'{HOST}/admin/x'


class DastV3EvidenceTest(unittest.TestCase):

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
        from services.dast_route_service import save_route
        self.db = db
        shop, plain = NativeProduct(name='shop'), NativeProduct(name='plain')
        db.session.add_all([shop, plain])
        db.session.flush()
        self.gateway, self.billing, self.users, self.admin = (
            NativeProject(name=name, prod_type_id=shop.id)
            for name in ('shop-gateway', 'shop-billing', 'shop-users', 'shop-admin'))
        db.session.add_all([self.gateway, self.billing, self.users, self.admin,
                            NativeProject(name='plain-gw', prod_type_id=plain.id)])
        db.session.flush()
        for prefix, project in (('/api/billing', self.billing), ('/api/users', self.users), ('/admin', self.admin)):
            save_route(db.session, product_id=shop.id, host='app.example.com', path_prefix=prefix,
                       target_project_id=project.id)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _fields(self, report, visited=None, build=None, **overrides):
        data = {'product_name': 'shop', 'project_name': 'shop-gateway', 'environment': 'prod',
                'scan_type': 'ZAP Scan', 'test_title': 'ZAP Baseline', 'service': 'web',
                'close_old_findings': 'true', 'file': (io.BytesIO(report), 'report')}
        if build:
            data.update(build_id=build, commit_hash=build * 8)
        if visited is not None:
            data['visited_urls'] = (io.BytesIO('\n'.join(visited).encode()), 'zap-urls.txt')
        data.update(overrides)
        return {key: value for key, value in data.items() if value is not None}

    def _post(self, data, url=URL):
        resp = self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})
        return resp.status_code, resp.get_json()

    def _seed(self):
        """Run 1: open findings in billing (two) and users (one); admin has no stream."""
        status, body = self._post(self._fields(_zap(BILLING_A, BILLING_B, USERS_1), build='1'))
        self.assertEqual(status, 201, body)

    def _valid(self, schema_name, value):
        self.assertEqual([e.message for e in _validator(schema_name).iter_errors(value)], [], value)

    # -- the upload and the contract -------------------------------------------------------------------------------

    def test_a_real_evidence_response_passes_the_contract(self):
        self._seed()
        status, body = self._post(self._fields(_zap(f'{HOST}/home'), [BILLING_A, USERS_1, ADMIN_X, f'{HOST}/home'],
                                               build='2'))
        self.assertEqual(status, 201, body)
        routing = body['routing']
        self._valid('ImportRouting', routing)
        by_name = {t['project']: t for t in routing['targets']}
        self.assertEqual((by_name['shop-billing']['closed'], by_name['shop-billing']['kept_open']),
                         (1, {'url_not_visited': 1}))
        self.assertEqual(by_name['shop-users']['closed'], 1)
        self.assertEqual(by_name['shop-admin']['skipped'], 'nothing_to_close')
        self.assertEqual(routing['visit_evidence'], {'source': 'visited_urls', 'urls': 4, 'targets': 3, 'origin': 0,
                                                     'unmatched': 1, 'skipped': 0, 'truncated': False})
        self.assertEqual(body['warnings'], [])

    def test_visited_urls_must_be_an_upload_within_the_limit(self):
        status, body = self._post(self._fields(_zap(BILLING_A), visited_urls=BILLING_A))
        self.assertEqual((status, body['field']), (400, 'visited_urls'))
        from services.import_service import ImportService
        with patch.object(ImportService, '_max_report_bytes', return_value=10):
            status, body = self._post(self._fields(b'<x/>', [BILLING_A]))
        self.assertEqual((status, body['field']), (422, 'visited_urls'))

    # -- replay identity (review note 6) ---------------------------------------------------------------------------

    def test_a_different_list_is_a_new_upload_and_the_same_list_a_replay(self):
        self._seed()
        report = _zap(f'{HOST}/home')
        _s, first = self._post(self._fields(report, [BILLING_A], build='2'))
        _s, same = self._post(self._fields(report, [BILLING_A], build='2'))
        self.assertEqual((same['idempotent_replay'], same['import_id'], same['routing']),
                         (True, first['import_id'], first['routing']))
        _s, other = self._post(self._fields(report, [BILLING_A, BILLING_B], build='2'))
        self.assertFalse(other['idempotent_replay'])
        self.assertNotEqual(other['import_id'], first['import_id'])
        self.assertEqual({t['project']: t.get('closed') for t in other['routing']['targets']}['shop-billing'], 1)
        _s, without = self._post(self._fields(report, build='2'))
        self.assertFalse(without['idempotent_replay'])

    # -- the preflight takes the import's decision (review note 5) -------------------------------------------------

    def _decisions(self, routing, *, preflight):
        return {t['project']: (t.get('skipped'), t['findings'] if preflight else t.get('new', 0),
                               (t.get('visit_evidence') or {}).get('urls') if 'skipped' not in t else None)
                for t in routing['targets']}

    def test_preflight_and_import_agree_on_the_same_inputs(self):
        self._seed()
        cases = [
            ('zap with a list', lambda: self._fields(_zap(f'{HOST}/home', f'{HOST}/api/billing/c'),
                                                     [BILLING_A, ADMIN_X], build='2')),
            ('zap without a list', lambda: self._fields(_zap(f'{HOST}/home'), build='3')),
            ('zap, a clean visited prefix', lambda: self._fields(_zap(f'{HOST}/home'), [USERS_1], build='6')),
            ('gitlab, finished', lambda: self._fields(_gitlab_dast([], [BILLING_A, USERS_1]), build='4',
                                                      scan_type='GitLab DAST Report')),
            ('gitlab, failed', lambda: self._fields(_gitlab_dast([], [BILLING_A], status='failure'), build='5',
                                                    scan_type='GitLab DAST Report')),
        ]
        seen = set()
        for name, fields in cases:
            with self.subTest(name):
                _s, preflight = self._post(fields(), url=PREFLIGHT)
                self._valid('PreflightRouting', preflight['routing'])
                status, imported = self._post(fields())
                self.assertEqual(status, 201, imported)
                self._valid('ImportRouting', imported['routing'])
                self.assertEqual(self._decisions(preflight['routing'], preflight=True),
                                 self._decisions(imported['routing'], preflight=False))
                self.assertEqual(preflight['routing'].get('visit_evidence'), imported['routing'].get('visit_evidence'))
                self.assertEqual(preflight['warnings'], imported['warnings'])
                seen |= {decision[0] for decision in self._decisions(imported['routing'], preflight=False).values()}
                seen |= {'imported empty' for t in imported['routing']['targets']
                         if 'skipped' not in t and t.get('new') == 0}
        # Every decision the import can take was compared at least once.
        self.assertLessEqual({None, 'imported empty', 'prefix_not_visited', 'nothing_to_close',
                              'no_findings_under_prefix'}, seen)

    # -- warnings --------------------------------------------------------------------------------------------------

    def test_an_unused_or_cut_list_is_named_in_the_warnings(self):
        for url in (PREFLIGHT, URL):
            with self.subTest(url):
                _s, plain = self._post(self._fields(_zap(BILLING_A), [BILLING_A], product_name='plain',
                                                    project_name='plain-gw'), url=url)
                self.assertTrue(any(w.startswith('visited_urls was not read') for w in plain['warnings']), plain)
                _s, gitlab = self._post(self._fields(_gitlab_dast([], [BILLING_A]), [USERS_1],
                                                     scan_type='GitLab DAST Report'), url=url)
                self.assertTrue(any('its own list of visited URLs' in w for w in gitlab['warnings']), gitlab)
        from services import dast_route_service
        with patch.object(dast_route_service, 'VISITED_URLS_MAX', 1):
            _s, cut = self._post(self._fields(_zap(f'{HOST}/home'), [BILLING_A, BILLING_B]))
        self.assertTrue(cut['routing']['visit_evidence']['truncated'])
        self.assertTrue(any('was cut at 1 distinct URLs' in w for w in cut['warnings']), cut['warnings'])
        _s, alone = self._post(self._fields(_zap(BILLING_A), [BILLING_A], file=None), url=PREFLIGHT)
        self.assertTrue(any('send the report as `file` too' in w for w in alone['warnings']), alone)


if __name__ == '__main__':
    unittest.main()
