"""CIGEN-05: the scan start, status, readiness and log endpoints under /api/v3/scans/.

The handlers are the v2 ones (routes/api_v2.py), registered a second time: same scopes, same project rows, same gates,
same bodies. What v3 adds is the route limit on the start (SCAN_TRIGGER_LIMIT) and the OpenAPI entry. These tests pin
that the two registrations answer alike, that every gate holds on v3, that the limit counts per token, and that the
API document describes the endpoints without naming v2.
"""
import json
import os
import re
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ManualScanJob
from models.native import NativeEnvironment, NativeProduct, NativeProject
from services import api_v3_contract as contract
from services import rate_limiter
from services.api_token_service import generate_api_token
from tests.manual_scan_test_utils import ManualScanTestBase

ROOT = Path(__file__).resolve().parent.parent
NO_SCAN_SCOPE = 'Token has no project scope for scanning; an administrator must assign projects to it.'
LEGACY_NO_SCAN = 'The shared API key cannot start scans or read scan logs; create a scoped API token.'
START = '/api/v3/scans/'
V2_START = '/api/v2/scans/'
#: Fields of a job summary that differ between two jobs for the same request.
VOLATILE = ('id', 'environment_id', 'queued_at', 'started_at', 'finished_at', 'deadline_at', 'config_snapshot',
            'scope_snapshot')


class V3ScanTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        # The limiter counts per token id in process memory; ids repeat after every schema reset.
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

    def tearDown(self):
        rate_limiter.limiter.reset()
        super().tearDown()

    def _token(self, scopes, **scope):
        _, raw = generate_api_token(f'tok-{scopes}-{sorted(scope)}', scopes=scopes, **scope)
        db.session.commit()
        return raw

    def _fresh(self):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user', 'upload_rejection_token'):
            g.pop(key, None)

    def _post(self, raw, url=START, **body):
        self._fresh()
        payload = {'ref': 'main'}
        payload.update(body)
        headers = {'Authorization': f'Token {raw}'} if raw else {}
        return self.client.post(url, data=json.dumps(payload), content_type='application/json', headers=headers)

    def _get(self, raw, url):
        self._fresh()
        return self.client.get(url, headers={'Authorization': f'Token {raw}'})

    def _stable(self, body):
        return {key: value for key, value in body.items() if key not in VOLATILE}


class SameAnswerOnBothVersionsTest(V3ScanTestCase):

    def test_v3_and_v2_queue_the_same_job_for_the_same_request(self):
        raw = self._token('scan', project_ids=[self.project.id])
        v3 = self._post(raw, environment_id=self.environment.id, scanner='Trivy', scope='src')
        v2 = self._post(raw, url=V2_START, environment_id=self.sibling_env.id, scanner='Trivy', scope='src')
        self.assertEqual((v3.status_code, v2.status_code), (201, 201), (v3.get_json(), v2.get_json()))
        self.assertEqual(set(v3.get_json()), set(v2.get_json()))
        self.assertEqual(self._stable(v3.get_json()), self._stable(v2.get_json()))
        self.assertEqual(v3.get_json()['trigger_source'], 'API')
        self.assertEqual(v3.get_json()['environment_id'], self.environment.id)

    def test_a_job_started_on_one_version_is_read_on_the_other(self):
        raw = self._token('scan,read', project_ids=[self.project.id])
        job_id = self._post(raw, environment_id=self.environment.id).get_json()['id']
        v3 = self._get(raw, f'/api/v3/scans/{job_id}/')
        v2 = self._get(raw, f'/api/v2/scans/{job_id}/')
        self.assertEqual((v3.status_code, v2.status_code), (200, 200))
        self.assertEqual(v3.get_json(), v2.get_json())
        self.assertIn('tasks', v3.get_json())

    def test_readiness_is_the_same_on_both_versions(self):
        raw = self._token('scan', project_ids=[self.project.id])
        url = f'/scans/readiness/?environment_id={self.environment.id}'
        v3, v2 = self._get(raw, '/api/v3' + url), self._get(raw, '/api/v2' + url)
        self.assertEqual((v3.status_code, v2.status_code), (200, 200))
        self.assertEqual(v3.get_json(), v2.get_json())
        self.assertEqual(set(v3.get_json()), {'ready', 'status', 'warnings', 'checks'})
        # Without an Environment only the installation's checks run.
        self.assertEqual(self._get(raw, '/api/v3/scans/readiness/').status_code, 200)

    def test_logs_are_the_same_on_both_versions_and_never_cached(self):
        raw = self._token('scan_logs,scan', project_ids=[self.project.id])
        job = self.enqueue()
        v3, v2 = (self._get(raw, f'/api/v3/scans/{job.id}/logs/'), self._get(raw, f'/api/v2/scans/{job.id}/logs/'))
        self.assertEqual((v3.status_code, v2.status_code), (200, 200))
        self.assertEqual(v3.get_json(), v2.get_json())
        self.assertEqual(v3.headers['Cache-Control'], 'no-store')
        self.assertNotIn('message_i18n', v3.get_json())

    def test_the_audit_row_is_the_same_action_with_the_token_as_actor(self):
        raw = self._token('scan', project_ids=[self.project.id])
        job_id = self._post(raw, environment_id=self.environment.id).get_json()['id']
        entry = db.session.query(AuditLog).filter_by(action='api_manual_scan_triggered', target_id=str(job_id)).one()
        self.assertEqual((entry.actor_type, entry.user_role, entry.user_id), ('api_token', 'api_token', None))
        self.assertEqual(entry.user_name, 'tok-scan-[\'project_ids\']')
        self.assertIn(f'environment {self.environment.id}', entry.detail)


class GatesHoldOnV3Test(V3ScanTestCase):

    def test_the_scan_scope_is_required(self):
        raw = self._token('read,import,gate', project_ids=[self.project.id])
        response = self._post(raw, environment_id=self.environment.id)
        self.assertEqual(response.status_code, 403)
        self.assertIn('scan', response.get_json()['detail'])
        self.assertEqual(self._post(None, environment_id=self.environment.id).status_code, 401)

    def test_a_project_row_is_required(self):
        for scope in ({}, {'all_projects': True}):
            with self.subTest(scope=scope):
                response = self._post(self._token('scan', **scope), environment_id=self.environment.id)
                self.assertEqual((response.status_code, response.get_json()), (403, {'detail': NO_SCAN_SCOPE}))
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)

    def test_the_shared_api_key_cannot_start_a_scan(self):
        key = 'shared-legacy-key-0123456789'
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', key)
        job = self.enqueue()
        for response in (self._post(key, environment_id=self.environment.id),
                         self._get(key, f'/api/v3/scans/{job.id}/logs/'),
                         self._get(key, f'/api/v3/scans/readiness/?environment_id={self.environment.id}')):
            self.assertEqual((response.status_code, response.get_json()), (403, {'detail': LEGACY_NO_SCAN}))

    def test_a_portfolio_row_opens_every_project_in_it_and_no_other(self):
        raw = self._token('scan', portfolio_ids=[self.portfolio.id])
        self.assertEqual(self._post(raw, environment_id=self.sibling_env.id).status_code, 201)
        self.assertEqual(self._post(raw, environment_id=self.other_env.id).status_code, 404)

    def test_scans_switched_off_is_403_and_queues_nothing(self):
        self.disable_manual_scans()
        response = self._post(self._token('scan', project_ids=[self.project.id]), environment_id=self.environment.id)
        self.assertEqual(response.status_code, 403)
        self.assertIn('disabled', response.get_json()['detail'])
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)

    def test_one_active_job_per_environment_is_409(self):
        raw = self._token('scan', project_ids=[self.project.id])
        self.assertEqual(self._post(raw, environment_id=self.environment.id).status_code, 201)
        second = self._post(raw, environment_id=self.environment.id)
        self.assertEqual(second.status_code, 409, second.get_json())
        self.assertEqual(db.session.query(ManualScanJob).filter_by(environment_id=self.environment.id).count(), 1)

    def test_an_environment_without_a_repository_address_is_422(self):
        bare = NativeEnvironment(name='Bare', product_id=self.project.id, source_code_management_uri=None)
        db.session.add(bare)
        db.session.commit()
        response = self._post(self._token('scan', project_ids=[self.project.id]), environment_id=bare.id)
        self.assertEqual(response.status_code, 422, response.get_json())

    def test_a_foreign_and_a_missing_environment_read_the_same(self):
        raw = self._token('scan', project_ids=[self.project.id])
        foreign = self._post(raw, environment_id=self.other_env.id)
        missing = self._post(raw, environment_id=999999)
        self.assertEqual((foreign.status_code, missing.status_code), (404, 404))
        self.assertEqual(foreign.get_json(), {'detail': f'Environment {self.other_env.id} not found.'})
        self.assertEqual(missing.get_json(), {'detail': 'Environment 999999 not found.'})
        # Nothing about the other Project is in the answer.
        self.assertNotIn(b'other', foreign.get_data())
        self.assertEqual(db.session.query(ManualScanJob).count(), 0)

    def test_a_foreign_environment_reads_as_missing_with_scans_off_too(self):
        # 404 comes before the switch: a token learns nothing about a Project it has no row for.
        self.disable_manual_scans()
        raw = self._token('scan', project_ids=[self.project.id])
        self.assertEqual(self._post(raw, environment_id=self.other_env.id).status_code, 404)

    def test_readiness_never_reveals_a_foreign_environment(self):
        raw = self._token('scan', project_ids=[self.project.id])
        foreign = self._get(raw, f'/api/v3/scans/readiness/?environment_id={self.other_env.id}')
        missing = self._get(raw, '/api/v3/scans/readiness/?environment_id=999999')
        self.assertEqual((foreign.status_code, foreign.get_data()), (missing.status_code, missing.get_data()))
        self.assertEqual(foreign.status_code, 404)

    def test_status_and_logs_follow_the_projects(self):
        other_job = self.enqueue(environment=self.other_env)
        scoped = self._token('read,scan_logs', project_ids=[self.project.id])
        expected = {'detail': f'Manual scan job {other_job.id} not found.'}
        for url in (f'/api/v3/scans/{other_job.id}/', f'/api/v3/scans/{other_job.id}/logs/'):
            with self.subTest(url=url):
                response = self._get(scoped, url)
                self.assertEqual((response.status_code, response.get_json()), (404, expected))
        missing = self._get(scoped, '/api/v3/scans/999999/')
        self.assertEqual(missing.get_json(), {'detail': 'Manual scan job 999999 not found.'})
        # An all-projects token reads a job but is told why it cannot read logs.
        everywhere = self._token('read,scan_logs', all_projects=True)
        self.assertEqual(self._get(everywhere, f'/api/v3/scans/{other_job.id}/').status_code, 200)
        self.assertEqual(self._get(everywhere, f'/api/v3/scans/{other_job.id}/logs/').get_json(),
                         {'detail': NO_SCAN_SCOPE})

    def test_logs_need_their_own_scope(self):
        job = self.enqueue()
        raw = self._token('read,scan', project_ids=[self.project.id])
        response = self._get(raw, f'/api/v3/scans/{job.id}/logs/')
        self.assertEqual(response.status_code, 403)
        self.assertIn('scan_logs', response.get_json()['detail'])

    def test_a_malformed_body_is_400(self):
        raw = self._token('scan', project_ids=[self.project.id])
        self.assertEqual(self._post(raw, environment_id=self.environment.id, ref='').status_code, 400)
        self.assertEqual(self._post(raw, environment_id='abc').status_code, 400)
        self.assertEqual(self._post(raw, environment_id=self.environment.id, ref=7).status_code, 400)
        self._fresh()
        response = self.client.post(START, data='[]', content_type='application/json',
                                    headers={'Authorization': f'Token {raw}'})
        self.assertEqual((response.status_code, response.get_json()),
                         (400, {'detail': 'Request body must be a JSON object.'}))


class RouteLimitTest(V3ScanTestCase):

    def test_the_limit_is_a_code_constant(self):
        self.assertEqual(rate_limiter.SCAN_TRIGGER_LIMIT, '10 per minute')

    def test_a_start_over_the_limit_is_429_and_queues_nothing(self):
        raw = self._token('scan', portfolio_ids=[self.portfolio.id])
        with patch.object(rate_limiter, 'SCAN_TRIGGER_LIMIT', '2 per minute'):
            first = self._post(raw, environment_id=self.environment.id)
            second = self._post(raw, environment_id=self.sibling_env.id)
            third = self._post(raw, environment_id=self.environment.id)
        self.assertEqual((first.status_code, second.status_code), (201, 201))
        self.assertEqual(third.status_code, 429)
        self.assertTrue(third.headers.get('Retry-After'))
        body = third.get_json()
        self.assertEqual(body['error'], 'rate_limited')
        self.assertEqual(set(body), {'error', 'detail'})
        for internal in ('api_scan_trigger', 'token_', 'redis', 'memory', 'Traceback'):
            self.assertNotIn(internal, body['detail'])
        self.assertEqual(db.session.query(ManualScanJob).count(), 2)

    def test_each_token_has_its_own_bucket(self):
        one = self._token('scan', project_ids=[self.project.id])
        _, other = generate_api_token('second', scopes='scan', project_ids=[self.project.id])
        db.session.commit()
        with patch.object(rate_limiter, 'SCAN_TRIGGER_LIMIT', '1 per minute'):
            self.assertEqual(self._post(one, environment_id=self.environment.id).status_code, 201)
            self.assertEqual(self._post(one, environment_id=self.sibling_env.id).status_code, 429)
            self.assertEqual(self._post(other, environment_id=self.sibling_env.id).status_code, 201)

    def test_refused_requests_do_not_drain_the_bucket(self):
        with patch.object(rate_limiter, 'SCAN_TRIGGER_LIMIT', '1 per minute'):
            for _ in range(3):
                self.assertEqual(self._post('sec_live_not-a-token', environment_id=self.environment.id).status_code,
                                 401)
            read_only = self._token('read', project_ids=[self.project.id])
            self.assertEqual(self._post(read_only, environment_id=self.environment.id).status_code, 403)
            self.assertEqual(self._post(read_only, environment_id=self.environment.id).status_code, 403)
            raw = self._token('scan', project_ids=[self.project.id])
            self.assertEqual(self._post(raw, environment_id=self.environment.id).status_code, 201)

    def test_status_readiness_and_logs_are_not_limited_and_v2_is_untouched(self):
        raw = self._token('scan,read,scan_logs', portfolio_ids=[self.portfolio.id])
        with patch.object(rate_limiter, 'SCAN_TRIGGER_LIMIT', '1 per minute'):
            job_id = self._post(raw, environment_id=self.environment.id).get_json()['id']
            for _ in range(3):
                self.assertEqual(self._get(raw, f'/api/v3/scans/{job_id}/').status_code, 200)
                self.assertEqual(self._get(raw, '/api/v3/scans/readiness/').status_code, 200)
                self.assertEqual(self._get(raw, f'/api/v3/scans/{job_id}/logs/').status_code, 200)
            # v2 has no route limit: its starts neither count against v3's bucket nor are refused by it.
            codes = [self._post(raw, url=V2_START, environment_id=self.sibling_env.id).status_code
                     for _ in range(3)]
            self.assertNotIn(429, codes)


class OpenApiAndDocumentTest(V3ScanTestCase):

    PATHS = (contract.SCANS_PATH, contract.SCAN_READINESS_PATH, contract.SCAN_PATH, contract.SCAN_LOGS_PATH)

    def test_the_spec_lists_the_scan_paths_and_their_statuses(self):
        doc = contract.openapi(server_url='https://secops.example.com', version='0.8.7')
        for path in self.PATHS:
            self.assertIn(path, doc['paths'])
        start = doc['paths'][contract.SCANS_PATH]['post']['responses']
        self.assertEqual(set(start), {'201', '400', '401', '403', '404', '409', '422', '429', '500', '502'})
        self.assertEqual(doc['paths'][contract.SCAN_PATH]['get']['parameters'][0]['name'], 'job_id')
        for schema in ('ScanRequest', 'ScanJob', 'ScanJobDetail', 'ScanReadiness', 'ScanLogs'):
            self.assertIn(schema, doc['components']['schemas'])
        self.assertEqual(doc['components']['schemas']['ScanRequest']['required'], ['environment_id', 'ref'])
        self.assertIn('10 a minute', start['429']['description'])
        from openapi_spec_validator import validate
        validate(doc)

    def test_every_documented_path_is_a_registered_route(self):
        rules = {rule.rule: rule.methods for rule in self.app.url_map.iter_rules()}
        for path, item in contract.openapi()['paths'].items():
            flask_path = re.sub(r'\{(\w+)\}', r'<int:\1>', path)
            with self.subTest(path=path):
                self.assertIn(flask_path, rules)
                for method in item:
                    self.assertIn(method.upper(), rules[flask_path])

    def test_a_job_body_has_every_documented_property(self):
        raw = self._token('scan,read', project_ids=[self.project.id])
        job_id = self._post(raw, environment_id=self.environment.id).get_json()['id']
        body = self._get(raw, f'/api/v3/scans/{job_id}/').get_json()
        schema = contract.openapi()['components']['schemas']['ScanJobDetail']['properties']
        self.assertEqual(set(body), set(schema))

    def test_the_spec_and_the_documents_do_not_name_v2(self):
        import json as _json
        self.assertNotIn('/api/v2', _json.dumps(contract.openapi()))
        for name in ('import-api-v3.md', 'import-api-v3.tr.md'):
            text = (ROOT / 'docs' / name).read_text(encoding='utf-8')
            with self.subTest(name):
                self.assertNotIn('/api/v2', text)
                for path in ('POST /api/v3/scans/', 'GET /api/v3/scans/readiness/', '/api/v3/scans/<job_id>/',
                             '/api/v3/scans/<job_id>/logs/'):
                    self.assertIn(path, text)

    def test_the_document_states_the_limit_and_the_gates(self):
        text = (ROOT / 'docs' / 'import-api-v3.md').read_text(encoding='utf-8')
        section = text[text.index('## Platform scans'):]
        self.assertIn(rate_limiter.SCAN_TRIGGER_LIMIT.split(' per ')[0] + ' scans a minute', section)
        for needle in ('`scan_logs`', 'Retry-After', '`409`', '`403`', '`404`', 'Manual Scan (<scanner>)'):
            self.assertIn(needle, section)
        rows = [line for line in section.splitlines() if line.startswith('| `')]
        statuses = {row.split('`')[1] for row in rows if row.split('`')[1].isdigit()}
        self.assertEqual(statuses, set(contract.SCAN_START_RESPONSES) | {'200'})


class ScansApiPageTest(V3ScanTestCase):
    """/scans/api shows the v3 paths as the documented API; v2 is one legacy line, linked to the v3 document."""

    def _page(self, locale=None):
        if locale:
            self.maintainer.locale = locale
            db.session.commit()
        self.login(self.maintainer.id)
        response = self.client.get('/scans/api')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_examples_use_v3_and_v2_is_one_legacy_line(self):
        html = self._page()
        self.assertIn('/api/v3/scans/', html)
        self.assertIn('/api/v3/scans/42/', html)
        self.assertIn('/api/v3/scans/42/logs/', html)
        self.assertEqual(html.count('/api/v2/'), 1)
        self.assertIn('/api/v2/manual-scans/</code> paths still get answers', html)
        self.assertIn('/help/api/v3#platform-scans', html)
        self.assertNotIn('instance-wide', html)

    def test_the_anchor_the_page_links_exists_in_the_document(self):
        text = (ROOT / 'docs' / 'import-api-v3.md').read_text(encoding='utf-8')
        self.assertIn('## Platform scans', text)

    def test_turkish_reader_gets_the_translated_legacy_line(self):
        html = self._page(locale='tr')
        self.assertIn('Platform taramaları', html)
        self.assertIn('yanıt almaya devam eder', html)
        self.assertEqual(html.count('/api/v2/'), 1)
