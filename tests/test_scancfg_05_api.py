"""SCANCFG-01 phase 5: starting a saved scan definition through the token API, and listing the ones a token may start.

Plan: internal plan SCANCFG-01 (phase 5). Not run by the implementer on a laptop: the VM runs it.

- `POST /api/v3/scans/` takes `definition` (the definition's name, matched without regard to case, or its id): it is
  looked up inside the Environment's Project only, so another Project's definition, a deleted one and a missing one read
  the same 404; K7: `definition` with `scanner`, `scope` or `semgrep_rulesets` is a 400 with a fixed reason, an empty or
  mistyped `definition` is a 400 too (never read as "no definition"); the 201 names the definition and the version used;
  the audit row names the token and ends with `definition=<name> v<n>`;
- `GET /api/v3/scans/definitions/` lists the live, enabled definitions of the Projects the `scan` token acts on (with
  `?environment_id=`, the ones that Environment may run), paged (`limit` 1 to 1000, `offset`, `Link` rel next, no
  `Deprecation`), and shows no options, extra arguments or scope;
- the OpenAPI document and both language versions of the API document carry the field and the endpoint.
"""
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ManualScanJob, ScanDefinition
from models.native import NativeEnvironment, NativeProduct, NativeProject
from routes.api_v2 import DEFINITION_IS_THE_SOURCE
from services import api_v3_contract as contract
from services import rate_limiter
from services import scan_definition_service as sds
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import ManualScanTestBase

ROOT = Path(__file__).resolve().parent.parent
START = '/api/v3/scans/'
LISTING = '/api/v3/scans/definitions/'
NOT_FOUND = {'detail': 'Scan definition not found.'}
LIST_KEYS = {'id', 'name', 'scanner', 'project_id', 'project', 'environment_id', 'environment', 'version', 'source'}


class DefinitionApiTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
        rate_limiter.limiter.reset()
        patcher = patch('services.scan_runner_service.dispatch_job', return_value={'dispatched': False})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.sibling_env = NativeEnvironment(name='Staging', product_id=self.project.id,
                                             source_code_management_uri='https://gitlab.example.com/secops/demo-service')
        self.other_portfolio = NativeProduct(name='OtherPortfolio')
        db.session.add_all([self.sibling_env, self.other_portfolio])
        db.session.flush()
        self.other = NativeProject(name='other-service', prod_type_id=self.other_portfolio.id)
        db.session.add(self.other)
        db.session.flush()
        self.other_env = NativeEnvironment(name='Tag Release', product_id=self.other.id,
                                           source_code_management_uri='https://gitlab.example.com/other/service')
        db.session.add(self.other_env)
        db.session.commit()
        self._tokens = 0

    def tearDown(self):
        rate_limiter.limiter.reset()
        super().tearDown()

    def token(self, scopes='scan', **scope):
        self._tokens += 1
        _, raw = generate_api_token(f'ci-{self._tokens}', scopes=scopes, **scope)
        db.session.commit()
        return raw

    def project_token(self, scopes='scan'):
        return self.token(scopes, project_ids=[self.project.id])

    def fresh(self):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user', 'upload_rejection_token'):
            g.pop(key, None)

    def post(self, raw, url=START, **body):
        self.fresh()
        payload = {'ref': 'main'}
        payload.update(body)
        headers = {'Authorization': f'Token {raw}'} if raw else {}
        return self.client.post(url, data=json.dumps(payload), content_type='application/json', headers=headers)

    def get(self, raw, url):
        self.fresh()
        headers = {'Authorization': f'Token {raw}'} if raw else {}
        return self.client.get(url, headers=headers)

    def definition(self, **kwargs):
        row = ScanDefinition(project_id=kwargs.pop('project_id', self.project.id), name=kwargs.pop('name', 'trivy-strict'),
                             scanner=kwargs.pop('scanner', 'Trivy'), options=kwargs.pop('options', {}),
                             extra_args=kwargs.pop('extra_args', []), scope_paths=kwargs.pop('scope_paths', []),
                             enabled=kwargs.pop('enabled', True), version=kwargs.pop('version', 3), **kwargs)
        db.session.add(row)
        db.session.commit()
        return row

    def jobs(self):
        return db.session.query(ManualScanJob).count()


class StartFromDefinitionTest(DefinitionApiTestCase):

    def test_a_definition_name_starts_the_scan_and_the_answer_names_it(self):
        row = self.definition(options={'skip_dirs': ['vendor']}, scope_paths=['services/api'])
        response = self.post(self.project_token(), environment_id=self.environment.id, definition='trivy-strict')
        self.assertEqual(response.status_code, 201, response.get_json())
        body = response.get_json()
        self.assertEqual(body['definition'], {'id': row.id, 'name': 'trivy-strict', 'version': 3, 'source': 'project'})
        self.assertEqual((body['scanners'], body['scope_paths'], body['trigger_source']),
                         (['Trivy'], ['services/api'], 'API'))
        job = db.session.get(ManualScanJob, body['id'])
        self.assertEqual((job.definition_id, job.definition_version), (row.id, 3))
        self.assertEqual(job.config_snapshot['trivy_skip_dirs'], ['vendor'])

    def test_the_name_is_matched_without_regard_to_case_and_the_id_works_too(self):
        row = self.definition()
        raw = self.project_token()
        by_case = self.post(raw, environment_id=self.environment.id, definition='  Trivy-STRICT ')
        self.assertEqual(by_case.status_code, 201, by_case.get_json())
        self.assertEqual(by_case.get_json()['definition']['id'], row.id)
        # One active job per Environment: the id goes to the sibling.
        by_id = self.post(raw, environment_id=self.sibling_env.id, definition=row.id)
        self.assertEqual(by_id.status_code, 201, by_id.get_json())
        self.assertEqual(by_id.get_json()['definition']['id'], row.id)

    def test_a_string_of_digits_is_a_name_first_and_an_id_when_no_definition_has_that_name(self):
        row = self.definition(name='trivy-strict')
        numbered = self.definition(name=str(row.id + 50), scanner='Semgrep')
        raw = self.project_token()
        named = self.post(raw, environment_id=self.environment.id, definition=numbered.name)
        self.assertEqual(named.get_json()['definition']['id'], numbered.id, named.get_json())
        by_digits = self.post(raw, environment_id=self.sibling_env.id, definition=str(row.id))
        self.assertEqual(by_digits.get_json()['definition']['id'], row.id, by_digits.get_json())

    def test_the_audit_row_is_the_tokens_and_ends_with_the_definition_and_its_version(self):
        row = self.definition()
        raw = self.project_token()
        job_id = self.post(raw, environment_id=self.environment.id, definition=row.name).get_json()['id']
        entry = db.session.query(AuditLog).filter_by(action='api_manual_scan_triggered', target_id=str(job_id)).one()
        self.assertEqual((entry.actor_type, entry.user_role, entry.user_id), ('api_token', 'api_token', None))
        self.assertEqual(entry.user_name, 'ci-1')
        self.assertIn(f'environment {self.environment.id}', entry.detail)
        self.assertTrue(entry.detail.endswith('definition=trivy-strict v3'), entry.detail)

    def test_a_request_without_a_definition_has_no_definition_key_and_queues_as_before(self):
        response = self.post(self.project_token(), environment_id=self.environment.id, scanner='Trivy')
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertNotIn('definition', response.get_json())
        self.assertIsNone(db.session.get(ManualScanJob, response.get_json()['id']).definition_id)

    def test_the_v2_registration_reads_the_field_too_instead_of_ignoring_it(self):
        self.definition()
        response = self.post(self.project_token(), url='/api/v2/scans/', environment_id=self.environment.id,
                             definition='trivy-strict')
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(response.get_json()['definition']['name'], 'trivy-strict')


class DefinitionLookupIsScopedTest(DefinitionApiTestCase):

    def test_another_projects_definition_a_deleted_one_and_a_missing_one_read_the_same(self):
        foreign = self.definition(project_id=self.other.id, name='foreign-def')
        from datetime import datetime, timezone
        deleted = self.definition(name='gone', deleted_at=datetime.now(timezone.utc).replace(tzinfo=None))
        raw = self.project_token()
        answers = []
        for reference in ('foreign-def', foreign.id, str(foreign.id), 'gone', deleted.id, 'never-existed', 999999):
            with self.subTest(reference=reference):
                response = self.post(raw, environment_id=self.environment.id, definition=reference)
                self.assertEqual(response.status_code, 404, response.get_json())
                answers.append(response.get_json())
        self.assertEqual(answers, [NOT_FOUND] * len(answers))
        self.assertEqual(self.jobs(), 0)

    def test_a_definition_is_found_through_its_own_projects_environment_only(self):
        self.definition(project_id=self.other.id, name='foreign-def')
        both = self.token('scan', project_ids=[self.project.id, self.other.id])
        # The other Project's own Environment reaches it; this Project's Environment does not.
        self.assertEqual(self.post(both, environment_id=self.other_env.id, definition='foreign-def').status_code, 201)
        refused = self.post(both, environment_id=self.environment.id, definition='foreign-def')
        self.assertEqual((refused.status_code, refused.get_json()), (404, NOT_FOUND))

    def test_an_environment_outside_the_token_is_the_environment_404_whatever_the_definition(self):
        self.definition(project_id=self.other.id, name='foreign-def')
        response = self.post(self.project_token(), environment_id=self.other_env.id, definition='foreign-def')
        self.assertEqual((response.status_code, response.get_json()),
                         (404, {'detail': f'Environment {self.other_env.id} not found.'}))
        self.assertEqual(self.jobs(), 0)

    def test_a_turned_off_definition_and_one_bound_to_another_environment_are_refused_with_their_reason(self):
        self.definition(name='off', enabled=False)
        self.definition(name='staging-only', environment_id=self.sibling_env.id)
        raw = self.project_token()
        off = self.post(raw, environment_id=self.environment.id, definition='off')
        elsewhere = self.post(raw, environment_id=self.environment.id, definition='staging-only')
        self.assertEqual((off.status_code, elsewhere.status_code), (422, 422))
        self.assertIn('off', off.get_json()['detail'])
        self.assertIn('another environment', elsewhere.get_json()['detail'])
        self.assertEqual(self.jobs(), 0)
        # Bound to the Environment it runs on, it starts.
        self.assertEqual(self.post(raw, environment_id=self.sibling_env.id, definition='staging-only').status_code, 201)

    def test_find_for_api_is_bounded_by_the_environments_project(self):
        row = self.definition(name='Mixed-Case')
        foreign = self.definition(project_id=self.other.id, name='foreign-def')
        self.assertEqual(sds.find_for_api(db.session, self.environment, 'mixed-case').id, row.id)
        self.assertEqual(sds.find_for_api(db.session, self.environment, row.id).id, row.id)
        for reference in ('foreign-def', foreign.id, True, None, 1.5, '', '   '):
            with self.subTest(reference=reference):
                with self.assertRaises(sds.ScanDefinitionNotFound):
                    sds.find_for_api(db.session, self.environment, reference)


class DefinitionExcludesTheOldFieldsTest(DefinitionApiTestCase):

    def test_scanner_scope_or_rulesets_with_a_definition_is_a_400_with_a_fixed_reason(self):
        self.definition(name='semgrep-go', scanner='Semgrep')
        raw = self.project_token()
        for extra in ({'scanner': 'Trivy'}, {'scope': 'src'}, {'semgrep_rulesets': ['/opt/scan-runner/rules/bundled']},
                      {'scanner': 'Semgrep', 'scope': 'src'}):
            with self.subTest(extra=extra):
                response = self.post(raw, environment_id=self.environment.id, definition='semgrep-go', **extra)
                self.assertEqual((response.status_code, response.get_json()), (400, {'detail': DEFINITION_IS_THE_SOURCE}))
        self.assertEqual(self.jobs(), 0)

    def test_the_400_is_given_before_the_definition_is_looked_up(self):
        response = self.post(self.project_token(), environment_id=self.environment.id, definition='no-such',
                             scanner='Trivy')
        self.assertEqual((response.status_code, response.get_json()), (400, {'detail': DEFINITION_IS_THE_SOURCE}))

    def test_empty_old_fields_are_not_a_conflict(self):
        self.definition()
        response = self.post(self.project_token(), environment_id=self.environment.id, definition='trivy-strict',
                             scanner='', scope='', semgrep_rulesets=[])
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(response.get_json()['scanners'], ['Trivy'])

    def test_image_ref_is_not_part_of_the_conflict(self):
        self.definition()
        response = self.post(self.project_token(), environment_id=self.environment.id, definition='trivy-strict',
                             image_ref='registry.example.com/app@sha256:' + 'a' * 64)
        self.assertNotEqual(response.get_json().get('detail'), DEFINITION_IS_THE_SOURCE)

    def test_an_empty_or_mistyped_definition_is_a_400_never_a_default_scan(self):
        raw = self.project_token()
        for value in ('', '   ', None, True, 1.5, [], {}, ['trivy-strict']):
            with self.subTest(value=value):
                response = self.post(raw, environment_id=self.environment.id, definition=value)
                self.assertEqual(response.status_code, 400, response.get_json())
                self.assertEqual(response.get_json(), {'detail': 'definition must be a scan definition name or id.'})
        self.assertEqual(self.jobs(), 0)

    def test_the_other_gates_still_apply(self):
        self.definition()
        no_scope = self.token('read,import,gate', project_ids=[self.project.id])
        self.assertEqual(self.post(no_scope, environment_id=self.environment.id, definition='trivy-strict').status_code,
                         403)
        self.assertEqual(self.post(None, environment_id=self.environment.id, definition='trivy-strict').status_code, 401)
        self.disable_manual_scans()
        off = self.post(self.project_token(), environment_id=self.environment.id, definition='trivy-strict')
        self.assertEqual(off.status_code, 403, off.get_json())
        self.assertEqual(self.jobs(), 0)


class ListDefinitionsTest(DefinitionApiTestCase):

    def test_the_list_holds_the_enabled_live_definitions_of_the_tokens_projects_and_nothing_else(self):
        from datetime import datetime, timezone
        mine = self.definition(name='mine', scanner='Semgrep', version=2)
        bound = self.definition(name='bound', environment_id=self.environment.id)
        self.definition(name='off', enabled=False)
        self.definition(name='gone', deleted_at=datetime.now(timezone.utc).replace(tzinfo=None))
        self.definition(project_id=self.other.id, name='foreign-def')
        response = self.get(self.project_token(), LISTING)
        self.assertEqual(response.status_code, 200, response.get_json())
        body = response.get_json()
        self.assertEqual([row['name'] for row in body['results']], ['mine', 'bound'])
        self.assertEqual((body['count'], body['total'], body['limit'], body['offset']), (2, 2, 1000, 0))
        self.assertEqual(set(body['results'][0]), LIST_KEYS)
        self.assertEqual(body['results'][0], {
            'id': mine.id, 'name': 'mine', 'scanner': 'Semgrep', 'project_id': self.project.id,
            'project': 'demo-service', 'environment_id': None, 'environment': None, 'version': 2,
            'source': 'project'})
        self.assertEqual((body['results'][1]['id'], body['results'][1]['environment_id'],
                          body['results'][1]['environment']), (bound.id, self.environment.id, 'Tag Release'))
        self.assertNotIn(b'foreign-def', response.get_data())

    def test_a_row_never_carries_options_extra_arguments_or_scope(self):
        self.definition(options={'skip_dirs': ['secret-looking-dir']}, extra_args=['--include-dev-deps'],
                        scope_paths=['internal/path'])
        response = self.get(self.project_token(), LISTING)
        for needle in (b'secret-looking-dir', b'include-dev-deps', b'internal/path', b'options', b'extra_args',
                       b'scope_paths'):
            self.assertNotIn(needle, response.get_data())

    def test_a_portfolio_token_sees_every_project_in_it_and_no_other(self):
        self.definition(name='mine')
        self.definition(project_id=self.other.id, name='foreign-def')
        names = [row['name'] for row in self.get(self.token('scan', portfolio_ids=[self.portfolio.id]),
                                                 LISTING).get_json()['results']]
        self.assertEqual(names, ['mine'])
        both = self.token('scan', project_ids=[self.project.id, self.other.id])
        self.assertEqual(sorted(row['name'] for row in self.get(both, LISTING).get_json()['results']),
                         ['foreign-def', 'mine'])

    def test_environment_id_narrows_to_what_that_environment_may_run(self):
        self.definition(name='any-env')
        self.definition(name='on-staging', environment_id=self.sibling_env.id)
        self.definition(name='on-tag', environment_id=self.environment.id)
        raw = self.project_token()
        tag = self.get(raw, f'{LISTING}?environment_id={self.environment.id}').get_json()
        staging = self.get(raw, f'{LISTING}?environment_id={self.sibling_env.id}').get_json()
        self.assertEqual([row['name'] for row in tag['results']], ['any-env', 'on-tag'])
        self.assertEqual([row['name'] for row in staging['results']], ['any-env', 'on-staging'])

    def test_an_environment_outside_the_token_and_a_missing_one_read_the_same(self):
        self.definition(project_id=self.other.id, name='foreign-def')
        raw = self.project_token()
        foreign = self.get(raw, f'{LISTING}?environment_id={self.other_env.id}')
        missing = self.get(raw, f'{LISTING}?environment_id=999999')
        self.assertEqual((foreign.status_code, missing.status_code), (404, 404))
        self.assertEqual(foreign.get_json(), missing.get_json())
        self.assertNotIn(b'foreign-def', foreign.get_data())

    def test_a_bad_environment_id_is_a_400_not_an_unfiltered_list(self):
        self.definition()
        for value in ('abc', '', '-1', '0', '1.5', '99999999999'):
            with self.subTest(value=value):
                response = self.get(self.project_token(), f'{LISTING}?environment_id={value}')
                self.assertEqual(response.status_code, 400, response.get_json())
                self.assertEqual(response.get_json()['field'], 'environment_id')

    def test_the_scope_and_the_token_are_required(self):
        self.definition()
        self.assertEqual(self.get(None, LISTING).status_code, 401)
        self.assertEqual(self.get(self.token('read', project_ids=[self.project.id]), LISTING).status_code, 403)
        for scope in ({}, {'all_projects': True}):
            with self.subTest(scope=scope):
                self.assertEqual(self.get(self.token('scan', **scope), LISTING).status_code, 403)
        key = 'shared-legacy-key-0123456789'
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', key)
        self.assertEqual(self.get(key, LISTING).status_code, 403)

    def test_a_token_with_a_project_row_and_no_definitions_gets_an_empty_page(self):
        response = self.get(self.project_token(), LISTING)
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual((body['results'], body['count'], body['total'], body['next']), ([], 0, 0, None))


class ListPagingTest(DefinitionApiTestCase):

    def setUp(self):
        super().setUp()
        for index in range(5):
            self.definition(name=f'def-{index}')

    def test_limit_and_offset_page_in_id_order_with_a_next_link(self):
        raw = self.project_token()
        first = self.get(raw, f'{LISTING}?limit=2')
        body = first.get_json()
        self.assertEqual((first.status_code, body['count'], body['total'], body['limit'], body['offset']),
                         (200, 2, 5, 2, 0))
        self.assertEqual(first.headers['X-Total-Count'], '5')
        self.assertEqual(body['next'], f'{LISTING}?limit=2&offset=2')
        self.assertIn(f'<{LISTING}?limit=2&offset=2>; rel="next"', first.headers['Link'])
        self.assertNotIn('rel="prev"', first.headers['Link'])
        names, url = [row['name'] for row in body['results']], body['next']
        while url:
            page = self.get(raw, url)
            self.assertEqual(page.status_code, 200)
            names += [row['name'] for row in page.get_json()['results']]
            url = page.get_json()['next']
        self.assertEqual(names, [f'def-{index}' for index in range(5)])

    def test_the_last_page_has_no_next_and_a_prev(self):
        response = self.get(self.project_token(), f'{LISTING}?limit=2&offset=4')
        body = response.get_json()
        self.assertEqual((body['count'], body['next']), (1, None))
        self.assertIn('rel="prev"', response.headers['Link'])
        self.assertNotIn('rel="next"', response.headers['Link'])

    def test_the_filter_is_kept_in_the_next_link(self):
        self.definition(name='on-tag', environment_id=self.environment.id)
        body = self.get(self.project_token(), f'{LISTING}?environment_id={self.environment.id}&limit=2').get_json()
        self.assertIn(f'environment_id={self.environment.id}', body['next'])
        self.assertEqual(body['total'], 6)

    def test_an_unlimited_request_is_not_deprecated_and_has_no_warning(self):
        response = self.get(self.project_token(), LISTING)
        self.assertNotIn('Deprecation', response.headers)
        self.assertNotIn('warnings', response.get_json())
        self.assertEqual(response.get_json()['limit'], 1000)
        self.assertNotIn('rel="deprecation"', response.headers.get('Link', ''))

    def test_a_limit_outside_1_to_1000_and_a_bad_offset_are_a_400(self):
        raw = self.project_token()
        for query in ('limit=0', 'limit=1001', 'limit=abc', 'offset=-1', 'offset=x'):
            with self.subTest(query=query):
                self.assertEqual(self.get(raw, f'{LISTING}?{query}').status_code, 400)
        self.assertEqual(self.get(raw, f'{LISTING}?limit=1000').status_code, 200)


class ProductTemplateApiTest(DefinitionApiTestCase):
    """SCANCFG-02 part 3 (K6): the list is the effective one per Project, with a `source`; a name resolves project-first."""

    def setUp(self):
        super().setUp()
        self.sibling = NativeProject(name='sibling-service', prod_type_id=self.portfolio.id)
        db.session.add(self.sibling)
        db.session.flush()
        self.sibling_project_env = NativeEnvironment(
            name='Tag Release', product_id=self.sibling.id,
            source_code_management_uri='https://gitlab.example.com/secops/sibling-service')
        db.session.add(self.sibling_project_env)
        db.session.commit()

    def template(self, name='trivy-default', **kwargs):
        return self.definition(project_id=None, product_type_id=self.portfolio.id, name=name, **kwargs)

    def rows(self, raw, url=LISTING):
        return [(row['name'], row['project'], row['source'], row['id'])
                for row in self.get(raw, url).get_json()['results']]

    def both_projects(self):
        return self.token('scan', portfolio_ids=[self.portfolio.id])

    def test_a_template_is_listed_once_per_inheriting_project_with_its_source(self):
        template = self.template(version=2)
        own = self.definition(name='own-row')
        raw = self.both_projects()
        body = self.get(raw, LISTING).get_json()
        self.assertEqual(self.rows(raw), [
            ('trivy-default', 'demo-service', 'product', template.id),
            ('trivy-default', 'sibling-service', 'product', template.id),
            ('own-row', 'demo-service', 'project', own.id)])
        self.assertEqual((body['count'], body['total']), (3, 3))
        inherited = body['results'][0]
        self.assertEqual((inherited['project_id'], inherited['environment_id'], inherited['environment'],
                          inherited['version']), (self.project.id, None, None, 2))
        self.assertEqual(set(inherited), LIST_KEYS)

    def test_a_projects_own_row_of_the_same_name_replaces_the_template_and_a_turned_off_one_removes_it(self):
        self.template()
        override = self.definition(name='Trivy-Default', version=1)
        self.definition(project_id=self.sibling.id, name='trivy-default', enabled=False)
        self.assertEqual(self.rows(self.both_projects()), [('Trivy-Default', 'demo-service', 'project', override.id)])

    def test_a_turned_off_or_deleted_template_is_not_listed_and_one_of_another_product_is_not_inherited(self):
        from datetime import datetime, timezone
        self.template(name='off', enabled=False)
        self.template(name='gone', deleted_at=datetime.now(timezone.utc).replace(tzinfo=None))
        self.definition(project_id=None, product_type_id=self.other_portfolio.id, name='foreign-template')
        raw = self.both_projects()
        self.assertEqual(self.rows(raw), [])
        self.assertNotIn(b'foreign-template', self.get(raw, LISTING).get_data())

    def test_the_token_only_sees_templates_for_its_own_projects(self):
        self.template()
        self.assertEqual([row[1] for row in self.rows(self.project_token())], ['demo-service'])
        self.assertEqual(self.rows(self.token('scan', project_ids=[self.other.id])), [])

    def test_environment_id_narrows_to_the_environments_project_and_keeps_templates(self):
        self.template()
        self.definition(name='on-staging', environment_id=self.sibling_env.id)
        raw = self.both_projects()
        tag = self.rows(raw, f'{LISTING}?environment_id={self.environment.id}')
        staging = self.rows(raw, f'{LISTING}?environment_id={self.sibling_env.id}')
        sibling = self.rows(raw, f'{LISTING}?environment_id={self.sibling_project_env.id}')
        self.assertEqual([(name, project) for name, project, _source, _id in tag], [('trivy-default', 'demo-service')])
        self.assertEqual([name for name, *_ in staging], ['trivy-default', 'on-staging'])
        self.assertEqual([(name, project) for name, project, _source, _id in sibling],
                         [('trivy-default', 'sibling-service')])

    def test_paging_counts_each_inheriting_project_and_does_not_overlap(self):
        self.template(name='a-template')
        self.definition(name='b-own')
        raw = self.both_projects()
        seen, offset = [], 0
        while True:
            body = self.get(raw, f'{LISTING}?limit=1&offset={offset}').get_json()
            self.assertEqual(body['total'], 3)
            seen += [(row['name'], row['project']) for row in body['results']]
            if not body['next']:
                break
            offset += 1
        self.assertEqual(sorted(seen), [('a-template', 'demo-service'), ('a-template', 'sibling-service'),
                                        ('b-own', 'demo-service')])

    def test_the_page_costs_two_statements_whatever_the_number_of_rows(self):
        from tests import sql_counter
        for number in range(5):
            self.template(name=f'template-{number}')
        with sql_counter.statements(db.engine, where=lambda statement, _p: 'scan_definition' in statement) as seen:
            rows, total = sds.list_for_api(db.session, None, limit=50, offset=0)
        self.assertEqual((len(rows), total), (10, 10))
        self.assertEqual(len(seen), 2, seen)

    def test_the_trigger_by_name_runs_the_template_and_the_201_says_so(self):
        template = self.template(options={'skip_dirs': ['vendor']}, version=2)
        response = self.post(self.project_token(), environment_id=self.environment.id, definition='trivy-default')
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(response.get_json()['definition'],
                         {'id': template.id, 'name': 'trivy-default', 'version': 2, 'source': 'product'})
        job = db.session.get(ManualScanJob, response.get_json()['id'])
        self.assertEqual((job.definition_id, job.config_snapshot['definition_source']), (template.id, 'product'))

    def test_the_trigger_resolves_project_first_then_template_then_404_and_a_turned_off_row_is_the_opt_out(self):
        template = self.template(version=2)
        raw = self.project_token()
        override = self.definition(name='trivy-default', version=5)
        won = self.post(raw, environment_id=self.environment.id, definition='trivy-default')
        self.assertEqual(won.status_code, 201, won.get_json())
        self.assertEqual(won.get_json()['definition'],
                         {'id': override.id, 'name': 'trivy-default', 'version': 5, 'source': 'project'})
        # The template's id and its name agree: both name the Project's own row.
        self.assertEqual(sds.find_for_api(db.session, self.sibling_env, template.id).id, override.id)
        override.enabled = False
        db.session.commit()
        refused = self.post(raw, environment_id=self.sibling_env.id, definition='trivy-default')
        self.assertEqual(refused.status_code, 422, refused.get_json())
        self.assertIn('turned off', refused.get_json()['detail'])
        missing = self.post(raw, environment_id=self.sibling_env.id, definition='no-such-name')
        self.assertEqual((missing.status_code, missing.get_json()), (404, NOT_FOUND))

    def test_a_template_of_another_product_reads_as_a_missing_definition(self):
        self.definition(project_id=None, product_type_id=self.other_portfolio.id, name='foreign-template')
        response = self.post(self.project_token(), environment_id=self.environment.id, definition='foreign-template')
        self.assertEqual((response.status_code, response.get_json()), (404, NOT_FOUND))

    def test_the_contract_and_both_documents_describe_source_and_the_resolution_order(self):
        schemas = contract.openapi()['components']['schemas']
        for properties in (schemas['ScanDefinitionList']['properties']['results']['items']['properties'],
                           schemas['ScanJob']['properties']['definition']['properties']):
            self.assertEqual(properties['source']['enum'], ['project', 'product'])
        self.assertIn("Product's template", schemas['ScanRequest']['properties']['definition']['description'])
        for name, marker in (('import-api-v3.md', "else its Product's"), ('import-api-v3.tr.md', 'Ürün şablonu')):
            text = (ROOT / 'docs' / name).read_text(encoding='utf-8')
            with self.subTest(name):
                self.assertIn('"source": "product"', text)
                self.assertIn('"source": "project"', text)
                self.assertIn(marker, text)


class ContractAndDocumentsTest(DefinitionApiTestCase):

    def test_the_spec_lists_the_endpoint_and_the_field_and_validates(self):
        doc = contract.openapi(server_url='https://secops.example.com', version='0.8.7')
        item = doc['paths'][contract.SCAN_DEFINITIONS_PATH]['get']
        self.assertEqual(set(item['responses']), set(contract.SCAN_DEFINITIONS_RESPONSES))
        self.assertEqual({parameter['name'] for parameter in item['parameters']}, {'environment_id', 'limit', 'offset'})
        schemas = doc['components']['schemas']
        self.assertIn('definition', schemas['ScanRequest']['properties'])
        self.assertEqual(schemas['ScanRequest']['required'], ['environment_id', 'ref'])
        self.assertEqual(set(schemas['ScanDefinitionList']['properties']['results']['items']['properties']), LIST_KEYS)
        self.assertIn('definition', schemas['ScanJob']['properties'])
        self.assertNotIn('definition', schemas['ScanJobDetail']['properties'])
        self.assertNotIn('/api/v2', json.dumps(doc))
        from openapi_spec_validator import validate
        validate(doc)

    def test_the_documented_path_is_a_registered_get_route(self):
        rules = {rule.rule: rule.methods for rule in self.app.url_map.iter_rules()}
        self.assertIn('GET', rules[LISTING])

    def test_a_list_row_has_every_documented_property(self):
        self.definition()
        row = self.get(self.project_token(), LISTING).get_json()['results'][0]
        schema = contract.openapi()['components']['schemas']['ScanDefinitionList']['properties']['results']
        self.assertEqual(set(row), set(schema['items']['properties']))

    def test_both_language_versions_of_the_document_carry_the_field_and_the_endpoint(self):
        for name in ('import-api-v3.md', 'import-api-v3.tr.md'):
            text = (ROOT / 'docs' / name).read_text(encoding='utf-8')
            with self.subTest(name):
                self.assertNotIn('/api/v2', text)
                self.assertIn('GET /api/v3/scans/definitions/', text)
                self.assertIn('| `definition` |', text)
                self.assertIn('"definition": "semgrep-go"', text)
                self.assertIn('Scan definitions' if '.tr.' not in name else 'Tarama tanımları', text)

    def test_the_in_app_api_page_names_the_field_and_the_list(self):
        self.login(self.maintainer.id)
        html = self.client.get('/scans/api').get_data(as_text=True)
        self.assertIn('<code>definition</code>', html)
        self.assertIn('/api/v3/scans/definitions/', html)
        self.assertEqual(html.count('/api/v2/'), 1)
        self.maintainer.locale = 'tr'
        db.session.commit()
        # One app context spans the test: Flask-Babel's locale sits on `g` from the first request.
        from flask_babel import refresh
        refresh()
        turkish = self.client.get('/scans/api').get_data(as_text=True)
        self.assertIn('kayıtlı bir tarama tanımının adı', turkish)
        self.assertEqual(turkish.count('/api/v2/'), 1)
