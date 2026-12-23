"""PROD-05 part C and D (K19 a, K20 b): the licence's limits at work.

Projects: one slot ledger (`n_licence_project_slot`) that nothing deletes, counted per customer, behind the four places
that create a Project (the Products form, the API imports, repository discovery); a Project that is deleted leaves its
slot, so delete-and-re-add does not reset the count; a trial's Projects cannot be deleted at all.

AI reviews (INT-06 K3 a): one counter per period (`n_licence_usage`) that counts only the reviews the AI gateway serves.
It is reserved right before the gateway is asked, set to the gateway's own count (its usage headers, never above the
licence's limit) after the answer and given back when nothing was served; a review made with the customer's own provider
key never touches it; a retry is not counted twice; the cache costs none; the first time a period's limit is reached
writes one audit row; the limit is read from the licence on every call; a counter that cannot be used keeps the gateway
from being asked.

With `SECOPS_LICENCE_REQUIRED` unset none of it reads or writes anything. The two-session races are in
tests/test_prod_05_postgresql.py.
"""
import io
import json
import os
import sys
import threading
import time
import unittest
import uuid
from datetime import timedelta
from unittest import mock

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_service as ls, licence_usage_service as usage
from tests.intel_feed_support import LicenceBuilder
from tests.prod_05_support import Prod05Case, now
from tests.test_api_v3_import import TRIVY_ONE
from tests import sql_counter

TOKEN = 'prod05-test-token'
VALID_TRIVY = json.dumps({'Results': [{'Target': 'app', 'Vulnerabilities': [{
    'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0', 'Severity': 'HIGH',
    'Description': 'Test finding'}]}]}).encode()


class _LimitsCase(Prod05Case):

    @classmethod
    def setUpClass(cls):
        os.environ['API_KEY'] = TOKEN
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        os.environ.pop('API_KEY', None)

    def setUp(self):
        self._threads_before = set(threading.enumerate())
        super().setUp()
        self.flag()
        self.clean_projects()
        self.addCleanup(self.clean_projects)

    def join_import_threads(self, budget=30.0):
        """Wait for the threads an import started (advisory verdict, No-Fix, priority recompute, ...). The cleanup's
        TRUNCATE runs inside the test, before the conftest's `background_threads_end_with_their_test` joins them, and
        one still reading the Project tables deadlocked it (0.8.23 full run: AccessExclusiveLock against
        AccessShareLock)."""
        deadline = time.monotonic() + budget
        for thread in [t for t in threading.enumerate() if t not in self._threads_before
                       and t is not threading.current_thread() and 'APScheduler' not in (t.name or '')]:
            thread.join(max(0.0, deadline - time.monotonic()))

    def clean_projects(self):
        self.db.session.rollback()
        self.join_import_threads()
        self.db.session.execute(text('TRUNCATE n_product, n_product_type RESTART IDENTITY CASCADE'))
        self.db.session.commit()

    def new_project(self, name):
        from models.native import NativeProject
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.flush()
        return project

    def slots(self):
        from models.licence import LicenceProjectSlot
        self.db.session.expire_all()
        return self.db.session.query(LicenceProjectSlot).order_by(LicenceProjectSlot.id).all()

    def project_names(self):
        from models.native import NativeProject
        self.db.session.expire_all()
        return sorted(name for (name,) in self.db.session.query(NativeProject.name))


# ---------------------------------------------------------------------------
# Projects: the ledger
# ---------------------------------------------------------------------------

class ProjectLedgerTestCase(_LimitsCase):

    def test_with_the_flag_unset_nothing_is_read_or_written(self):
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.install(kind='trial', limits={'projects': 1})
        with mock.patch.object(ls, 'licence_status', side_effect=AssertionError('read')):
            for index in range(4):
                self.assertIsNone(usage.claim_project_slot(self.db.session, self.new_project(f'p{index}')))
            self.assertIsNone(usage.project_quota(self.db.session))
            self.assertIsNone(usage.project_delete_refusal(self.db.session))
            self.assertIsNone(usage.ai_review_limit(self.db.session))
            self.assertIsNone(usage.reserve_ai_review(self.db.session))
            self.assertFalse(usage.ai_review_cap_reached(self.db.session))
        self.db.session.commit()
        self.assertEqual(self.slots(), [])

    def test_a_locked_installation_counts_nothing(self):
        self.assertIsNone(usage.claim_project_slot(self.db.session, self.new_project('p')))
        self.assertEqual(self.slots(), [])

    def test_a_licence_without_a_project_limit_counts_and_never_refuses(self):
        self.install()
        for index in range(5):
            usage.claim_project_slot(self.db.session, self.new_project(f'p{index}'))
        self.db.session.commit()
        self.assertEqual(len(self.slots()), 5)
        quota = usage.project_quota(self.db.session)
        self.assertEqual((quota.used, quota.limit, quota.kind), (5, None, 'subscription'))

    def test_the_slot_records_who_and_which_project(self):
        self.install(kind='trial', limits={'projects': 3})
        project = self.new_project('contoso-engine')
        usage.claim_project_slot(self.db.session, project)
        self.db.session.commit()
        (slot,) = self.slots()
        self.assertEqual((slot.customer_id, slot.licence_id, slot.project_id, slot.project_name),
                         ('acme', 'LIC-2026-0007', project.id, 'contoso-engine'))

    def test_the_limit_is_exact(self):
        self.install(kind='trial', limits={'projects': 3})
        for index in range(3):
            usage.claim_project_slot(self.db.session, self.new_project(f'p{index}'))
            self.db.session.commit()
        with self.assertRaises(usage.LicenceProjectLimit) as caught:
            usage.claim_project_slot(self.db.session, self.new_project('p3'))
        self.assertEqual((caught.exception.used, caught.exception.limit, caught.exception.kind), (3, 3, 'trial'))
        self.assertIn('3 Projects', caught.exception.user_message())
        self.db.session.rollback()
        self.assertEqual(len(self.slots()), 3)

    def test_a_limit_of_zero_allows_none(self):
        self.install(kind='trial', limits={'projects': 0})
        with self.assertRaises(usage.LicenceProjectLimit):
            usage.claim_project_slot(self.db.session, self.new_project('p'))

    def test_a_rolled_back_project_leaves_no_slot(self):
        self.install(kind='trial', limits={'projects': 1})
        usage.claim_project_slot(self.db.session, self.new_project('lost'))
        self.db.session.rollback()
        self.assertEqual(self.slots(), [])
        usage.claim_project_slot(self.db.session, self.new_project('kept'))
        self.db.session.commit()
        self.assertEqual([slot.project_name for slot in self.slots()], ['kept'])

    def test_deleting_a_project_keeps_its_slot(self):
        """K19 a: delete and re-add does not reset the count."""
        self.install(limits={'projects': 3})                              # a subscription: deleting is allowed
        projects = [self.new_project(f'p{index}') for index in range(3)]
        for project in projects:
            usage.claim_project_slot(self.db.session, project)
        self.db.session.commit()
        for project in projects:
            self.db.session.delete(project)
        self.db.session.commit()
        self.assertEqual(self.project_names(), [])
        self.assertEqual(len(self.slots()), 3)
        with self.assertRaises(usage.LicenceProjectLimit):
            usage.claim_project_slot(self.db.session, self.new_project('again'))

    def test_renaming_a_project_costs_no_place(self):
        self.install(kind='trial', limits={'projects': 1})
        project = self.new_project('first')
        usage.claim_project_slot(self.db.session, project)
        self.db.session.commit()
        project.name = 'renamed'
        self.db.session.commit()
        self.assertEqual(len(self.slots()), 1)

    def test_the_count_belongs_to_the_customer_across_licences(self):
        """A trial, then a subscription for the same customer: the slots carry over; a bigger limit opens room; another
        customer starts from none."""
        self.install(kind='trial', limits={'projects': 2})
        for index in range(2):
            usage.claim_project_slot(self.db.session, self.new_project(f'p{index}'))
        self.db.session.commit()
        later = now() + timedelta(seconds=1)
        self.install(LicenceBuilder(licence_id='LIC-2026-0099', issued_at=later, not_before=later.replace(hour=0, minute=0),
                                    limits={'projects': 4}))
        quota = usage.project_quota(self.db.session)
        self.assertEqual((quota.used, quota.limit, quota.kind), (2, 4, 'subscription'))
        usage.claim_project_slot(self.db.session, self.new_project('p2'))
        self.db.session.commit()
        self.assertEqual({slot.licence_id for slot in self.slots()}, {'LIC-2026-0007', 'LIC-2026-0099'})
        # another customer
        self.clean()
        self.clean_projects()          # PROD-05 R5: Projects that exist count for the licence in force, so none must remain
        self.install(LicenceBuilder(customer_id='globex', limits={'projects': 1}))
        self.assertEqual(usage.project_quota(self.db.session).used, 0)

    def test_a_trial_cannot_delete_a_project_a_subscription_can(self):
        self.install(kind='trial', limits={'projects': 3})
        refusal = usage.project_delete_refusal(self.db.session)
        self.assertIsInstance(refusal, usage.LicenceTrialDelete)
        self.assertIn('during a trial', refusal.user_message())
        self.install(LicenceBuilder(licence_id='LIC-2026-0099', issued_at=now() + timedelta(seconds=1),
                                    not_before=now().replace(hour=0, minute=0)))
        self.assertIsNone(usage.project_delete_refusal(self.db.session))

    def test_the_usage_summary(self):
        self.install(kind='trial', limits={'projects': 3, 'ai_reviews': {'count': 5, 'period': 'month'}})
        usage.claim_project_slot(self.db.session, self.new_project('p'))
        self.db.session.commit()
        summary = usage.usage_summary(self.db.session)
        self.assertEqual(summary['projects'], {'used': 1, 'limit': 3, 'kind': 'trial'})
        self.assertEqual((summary['ai_reviews']['used'], summary['ai_reviews']['limit'],
                          summary['ai_reviews']['period']), (0, 5, 'month'))
        self.assertIsNotNone(summary['ai_reviews']['resets_on'])


# ---------------------------------------------------------------------------
# Projects: the four places that create one
# ---------------------------------------------------------------------------

class ProjectPathsTestCase(_LimitsCase):

    def create_form(self, client, name):
        return client.post('/config/products', data={'action': 'create', 'name': name})

    def flashes(self, client):
        with client.session_transaction() as sess:
            return [tuple(item) for item in sess.get('_flashes', [])]

    def test_the_products_form(self):
        self.install(kind='trial', limits={'projects': 2})
        client = self.client_for('admin')
        for name in ('alpha', 'beta'):
            self.assertEqual(self.create_form(client, name).status_code, 302)
        self.assertEqual(self.project_names(), ['alpha', 'beta'])
        response = self.create_form(client, 'gamma')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.project_names(), ['alpha', 'beta'])
        self.assertEqual(len(self.slots()), 2)
        category, message = self.flashes(client)[-1]
        self.assertEqual(category, 'danger')
        self.assertIn('2 Projects', message)

    def test_the_products_form_with_the_flag_unset_is_unchanged(self):
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.install(kind='trial', limits={'projects': 1})
        client = self.client_for('admin')
        for name in ('alpha', 'beta', 'gamma'):
            self.create_form(client, name)
        self.assertEqual(self.project_names(), ['alpha', 'beta', 'gamma'])
        self.assertEqual(self.slots(), [])

    def test_deleting_through_the_form_and_adding_again(self):
        self.install(limits={'projects': 2})                               # a subscription may delete
        client = self.client_for('admin')
        self.create_form(client, 'alpha')
        self.create_form(client, 'beta')
        from models.native import NativeProject
        alpha = self.db.session.query(NativeProject).filter_by(name='alpha').one()
        response = client.post('/config/products', data={'action': 'delete', 'id': alpha.id})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.project_names(), ['beta'])
        self.create_form(client, 'alpha-again')
        self.assertEqual(self.project_names(), ['beta'])                   # refused: the slot of alpha is used
        self.assertEqual(len(self.slots()), 2)

    def test_a_trial_refuses_the_delete_and_hides_the_button(self):
        self.install(kind='trial', limits={'projects': 3})
        client = self.client_for('admin')
        self.create_form(client, 'alpha')
        from models.native import NativeProject
        alpha = self.db.session.query(NativeProject).filter_by(name='alpha').one()
        response = client.post('/config/products', data={'action': 'delete', 'id': alpha.id})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.project_names(), ['alpha'])
        self.assertEqual(len(self.audits('delete_product_refused')), 1)
        html = client.get('/config/products').get_data(as_text=True)
        self.assertIn('alpha', html)
        self.assertNotIn('name="action" value="delete"', html)

    def test_the_delete_button_is_there_without_a_trial(self):
        self.install(limits={'projects': 3})
        client = self.client_for('admin')
        self.create_form(client, 'alpha')
        self.assertIn('name="action" value="delete"', client.get('/config/products').get_data(as_text=True))

    # -- the API imports ------------------------------------------------------------------------------------------------

    def import_v3(self, project, portfolio='contoso'):
        data = {'product_name': portfolio, 'project_name': project, 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'svc',
                'close_old_findings': 'true', 'scan_scope': 'vuln,secret', 'file': (io.BytesIO(TRIVY_ONE), 't.json')}
        return self.anonymous().post('/api/v3/import-scan/', data=data, content_type='multipart/form-data',
                                     headers={'Authorization': f'Token {TOKEN}'})

    def counts(self):
        from models.native import NativeEnvironment, NativeProject, NativeTestImport
        self.db.session.expire_all()
        return tuple(self.db.session.query(model).count() for model in (NativeProject, NativeEnvironment,
                                                                        NativeTestImport))

    def test_the_v3_import(self):
        from models.native import NativeProduct
        self.db.session.add(NativeProduct(name='contoso'))
        self.db.session.commit()
        self.install(kind='trial', limits={'projects': 1})
        first = self.import_v3('contoso-one')
        self.assertEqual(first.status_code, 201, first.get_json())
        before = self.counts()
        refused = self.import_v3('contoso-two')
        self.assertEqual(refused.status_code, 403)
        body = refused.get_json()
        self.assertEqual((body['error'], body['reason'], body['kind'], body['limit'], body['used']),
                         ('licence_not_valid', 'licence_project_limit', 'trial', 1, 1))
        self.assertTrue(body['message'])
        self.assertEqual(self.counts(), before, 'a refused import leaves no Project, Environment or import behind')
        self.assertEqual(len(self.slots()), 1)
        again = self.import_v3('contoso-one')                              # an existing Project needs no place
        self.assertEqual(again.status_code, 201, again.get_json())
        self.assertEqual(len(self.slots()), 1)

    def import_v2(self, product, path='/api/v2/import-scan/'):
        data = {'product_name': product, 'engagement_name': 'TestProject', 'environment': 'dev',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'svc',
                'file': (io.BytesIO(VALID_TRIVY), 'scan.json')}
        return self.anonymous().post(path, data=data, content_type='multipart/form-data',
                                     headers={'Authorization': f'Token {TOKEN}'})

    def test_the_v2_import_and_reimport(self):
        self.install(kind='trial', limits={'projects': 1})
        self.assertEqual(self.import_v2('ProductOne').status_code, 201)
        before = self.counts()
        for path in ('/api/v2/import-scan/', '/api/v2/reimport-scan/'):
            with self.subTest(path=path):
                refused = self.import_v2('ProductTwo', path)
                self.assertEqual(refused.status_code, 403, refused.get_data(as_text=True))
                self.assertEqual(refused.get_json()['reason'], 'licence_project_limit')
                self.assertEqual(self.counts(), before)
        self.assertEqual(self.project_names(), ['ProductOne'])
        self.assertEqual(self.import_v2('ProductOne').status_code, 201)

    def test_an_import_with_the_flag_unset_creates_projects_as_before(self):
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.install(kind='trial', limits={'projects': 1})
        for product in ('ProductOne', 'ProductTwo', 'ProductThree'):
            self.assertEqual(self.import_v2(product).status_code, 201)
        self.assertEqual(self.slots(), [])

    # -- repository discovery ------------------------------------------------------------------------------------------

    @staticmethod
    def detail(pid, path):
        return {'id': pid, 'path_with_namespace': path, 'namespace_full_path': path.rsplit('/', 1)[0],
                'name': path.rsplit('/', 1)[-1], 'web_url': f'https://gitlab.example.com/{path}',
                'default_branch': 'main'}

    def test_discovery_stops_the_whole_import_at_the_limit(self):
        from services import gitlab_discovery_service as discovery
        from utils.audit import system_actor
        self.install(kind='trial', limits={'projects': 1})
        rows = discovery.plan_rows(self.db.session, [self.detail(1, 'team/one'), self.detail(2, 'other/two')])
        with self.assertRaises(discovery.DiscoveryImportError) as caught:
            discovery.apply_rows(self.db.session, rows, system_actor('prod05'))
        self.assertIsInstance(caught.exception.cause, usage.LicenceProjectLimit)
        self.assertEqual(self.project_names(), [], 'nothing was imported')
        self.assertEqual(self.slots(), [])

    def test_discovery_within_the_limit_imports_and_counts(self):
        from services import gitlab_discovery_service as discovery
        from utils.audit import system_actor
        self.install(kind='trial', limits={'projects': 2})
        rows = discovery.plan_rows(self.db.session, [self.detail(1, 'team/one'), self.detail(2, 'other/two')])
        discovery.apply_rows(self.db.session, rows, system_actor('prod05'))
        self.assertEqual(len(self.project_names()), 2)
        self.assertEqual(len(self.slots()), 2)

    def test_the_discovery_page_answers_403_with_the_reason(self):
        self.install(kind='trial', limits={'projects': 1})
        gitlab = mock.MagicMock()
        gitlab.gitlab_url = 'https://gitlab.example.com'
        gitlab.DISCOVERY_MAX_PAGES = 50
        gitlab.get_project_detail.side_effect = lambda token, pid: self.detail(int(pid), f'team/project{pid}')
        previous = self.app.config.get('GITLAB_SERVICE')
        self.app.config['GITLAB_SERVICE'] = gitlab
        self.addCleanup(self.app.config.__setitem__, 'GITLAB_SERVICE', previous)
        client = self.client_for('admin')
        from services import scm_discovery_service as discovery
        data = {'project_ids': ['1', '2'], 'step': 'import'}
        for rid in (1, 2):
            data.update({f'portfolio_{rid}': discovery.NEW_PORTFOLIO, f'portfolio_name_{rid}': 'team',
                         f'project_{rid}': f'team-project{rid}', f'environment_{rid}': 'Development'})
        with mock.patch('utils.auth.get_gitlab_token', return_value='pat'):
            response = client.post('/config/discover-projects', data=data)
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 403, html[:2000])
        self.assertIn('Nothing was imported', html)
        self.assertIn('1 Projects', html)
        self.assertEqual(self.project_names(), [])


# ---------------------------------------------------------------------------
# AI reviews: the counter
# ---------------------------------------------------------------------------

GATEWAY_KEYS = ('AI_REVIEW_ENABLED', 'OPENAI_API_KEY', 'OPENROUTER_ENABLED', 'AI_GATEWAY_ENABLED',
                'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION', 'AI_GATEWAY_PRIORITY', 'INTEL_FEED_URL',
                'INTEL_FEED_LICENCE_KEY', 'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY')


class AiReviewCounterTestCase(_LimitsCase):
    """The real dispatch with the AI gateway as the provider (`_gateway_usable` answers True, `_request_gateway` is
    scripted: no HTTP). `self.answers` holds the gateway's next answers: 'ok' (served, with the usage headers of a
    gateway that counts it), 'bare' (served without headers: the gateway's commit_failed), 'fail' (502
    upstream_failed), 'counted' (422 for a key the gateway counted already), 'raise', or a `GatewayUsage` (served,
    with exactly these headers)."""

    LIMITS = {'ai_reviews': {'count': 3, 'period': 'month'}}

    def setUp(self):
        super().setUp()
        from services import ai_gateway_service, ai_review_service as ai
        self.ai = ai
        self.calls = []
        self.answers = []
        self.gateway_used = 0                                              # the gateway's own count
        ai_gateway_service.reset_state()
        self.addCleanup(ai_gateway_service.reset_state)
        self.real_gateway_usable = ai._gateway_usable
        patcher = mock.patch.object(ai, '_gateway_usable', return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(ai, '_request_gateway', side_effect=self._gateway)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._clean_settings)
        self.counter = 0
        self.tag = uuid.uuid4().hex                                        # the review cache outlives a test

    def _gateway(self, prompt, *, flow, subject=None, max_tokens=None):
        from services.ai_gateway_client import GatewayRefusal, GatewayUsage
        from tests.ai_gateway_fake import VERDICT
        self.calls.append(prompt)
        answer = self.answers.pop(0) if self.answers else 'ok'
        if answer == 'raise':
            raise RuntimeError('gateway client broke')
        if answer == 'fail':
            return GatewayRefusal('upstream_failed', status=502)
        if answer == 'counted':
            return GatewayRefusal('bad_request', status=422)
        if answer == 'ok':
            self.gateway_used += 1
            answer = GatewayUsage(used=self.gateway_used, limit=100, period='month', resets_at=None)
        return self.ai._RawReply(json.dumps(VERDICT), 'stop', 50, model='example/model',
                                 usage=None if answer == 'bare' else answer)

    def review(self, prompt=None):
        self.counter += 1
        return self.ai._call_llm_with_budget(f'{self.tag} ' + (prompt or f'prompt {self.counter}'))

    def used(self, key=None):
        from sqlalchemy import text
        self.db.session.rollback()
        rows = self.db.session.execute(text(
            'SELECT period_key, used, limit_reached_at FROM n_licence_usage ORDER BY id')).all()
        if key is None:
            return rows
        return {row[0]: row[1] for row in rows}.get(key)

    def month_key(self):
        return f'month:{now():%Y-%m}'

    def test_flag_unset_changes_nothing(self):
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.install(kind='trial', limits=self.LIMITS)
        with mock.patch.object(ls, 'licence_status', side_effect=AssertionError('read')):
            for _ in range(5):
                self.assertEqual(self.review().verdict, 'confirmed')
            self.assertFalse(usage.ai_review_cap_reached())
        self.assertEqual(self.used(), [])

    def test_a_licence_without_an_ai_limit_counts_nothing(self):
        self.install(limits={'projects': 3})
        for _ in range(4):
            self.assertEqual(self.review().verdict, 'confirmed')
        self.assertEqual(self.used(), [])

    def test_each_review_counts_once_and_the_limit_refuses_the_next(self):
        self.install(kind='trial', limits=self.LIMITS)
        for number in range(1, 4):
            self.assertEqual(self.review().verdict, 'confirmed')
            self.assertEqual(self.used(self.month_key()), number)
        refused = self.review()
        self.assertIsNone(refused.verdict)
        self.assertEqual(refused.metadata.get('licence_limit'), 'reached',
                         'with the gateway alone a full limit is a licence stop, not a failed call')
        self.assertEqual(len(self.calls), 3, 'the gateway is not asked past the limit')
        self.assertEqual(self.used(self.month_key()), 3)

    def test_the_audit_row_is_written_once(self):
        self.install(kind='trial', limits=self.LIMITS)
        for _ in range(7):
            self.review()
        rows = self.audits('licence_limit_reached')
        self.assertEqual(len(rows), 1)
        self.assertIn('limit of 3', rows[0].detail)
        self.assertEqual(rows[0].target_id, 'LIC-2026-0007')

    def test_a_cache_hit_costs_nothing(self):
        self.install(kind='trial', limits=self.LIMITS)
        self.assertEqual(self.review('same prompt').verdict, 'confirmed')
        self.assertEqual(self.review('same prompt').verdict, 'confirmed')
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.used(self.month_key()), 1)

    def own_key(self, verdict='agree'):
        """The customer's own OpenRouter key, first in the chain (priority 10 before the gateway's 40)."""
        from flask import g
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENAI_API_KEY', 'sk-or-prod05')
        self.db.session.commit()
        g.pop('_settings_request_memo', None)
        result = (self.ai.LLMReviewResult(verdict, 'because', 'openrouter:test', {'total_tokens': 50}) if verdict
                  else self.ai.LLMReviewResult(None, None))
        patcher = mock.patch.object(self.ai, '_call_openrouter', return_value=result)
        own = patcher.start()
        self.addCleanup(patcher.stop)
        return own

    def test_a_fallback_from_the_customers_key_to_the_gateway_counts_once(self):
        self.install(kind='trial', limits=self.LIMITS)
        own = self.own_key(verdict=None)
        self.assertEqual(self.review().verdict, 'confirmed')
        self.assertEqual(own.call_count, 1)
        self.assertEqual(self.used(self.month_key()), 1)

    def test_a_review_made_with_the_customers_own_key_is_not_counted(self):
        """K3 a: the customer's own provider costs the customer; past the licence's limit it still reviews, and the
        counter is never touched (no row at all)."""
        self.install(kind='trial', limits=self.LIMITS)
        with mock.patch.object(self.ai, '_gateway_usable', return_value=False):
            self.own_key()
            with mock.patch.object(usage, 'reserve_ai_review', side_effect=AssertionError('counted')):
                for _ in range(5):
                    self.assertEqual(self.review().verdict, 'agree')
        self.assertEqual(self.calls, [])
        self.assertEqual(self.used(), [])

    def test_at_the_limit_the_customers_own_key_still_answers(self):
        from models import db
        self.install(kind='trial', limits=self.LIMITS)
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        self.app.config['SETTINGS_SERVICE'].set('AI_GATEWAY_PRIORITY', '5')   # the gateway would be asked first
        self.db.session.commit()
        own = self.own_key()
        result = self.review()
        self.assertEqual(result.verdict, 'agree')
        self.assertNotIn('licence_limit', result.metadata)
        self.assertEqual((own.call_count, self.calls), (1, []))
        self.assertEqual(self.used(self.month_key()), 3)

    def test_the_count_follows_the_gateways_headers(self):
        from services.ai_gateway_client import GatewayUsage
        self.install(kind='trial', limits={'ai_reviews': {'count': 10, 'period': 'month'}})
        # The gateway counted two reviews this period that this installation never saw answered (a lost answer).
        self.answers = [GatewayUsage(used=3, limit=10, period='month', resets_at=None)]
        self.review()
        self.assertEqual(self.used(self.month_key()), 3)
        # Its number wins downwards too: a counter that ran ahead follows it.
        self.answers = [GatewayUsage(used=2, limit=10, period='month', resets_at=None)]
        self.review()
        self.assertEqual(self.used(self.month_key()), 2)

    def test_the_mirror_never_goes_above_the_licence_limit(self):
        from services.ai_gateway_client import GatewayUsage
        self.install(kind='trial', limits=self.LIMITS)
        self.answers = [GatewayUsage(used=50, limit=100, period='month', resets_at=None)]
        self.assertEqual(self.review().verdict, 'confirmed')
        self.assertEqual(self.used(self.month_key()), 3)
        self.assertEqual(len(self.audits('licence_limit_reached')), 1)
        self.assertTrue(usage.ai_review_cap_reached())
        self.assertIsNone(self.review().verdict)
        self.assertEqual(len(self.calls), 1)

    def test_headers_of_another_period_are_not_mirrored(self):
        from services.ai_gateway_client import GatewayUsage
        self.install(kind='trial', limits={'ai_reviews': {'count': 10, 'period': 'month'}})
        self.answers = [GatewayUsage(used=7, limit=10, period='licence', resets_at=None)]
        self.review()
        self.assertEqual(self.used(self.month_key()), 1, 'the reservation is kept, the foreign number is not')

    def test_a_retry_of_the_same_review_is_not_counted_twice(self):
        """The same review sent again carries the same Idempotency-Key: the gateway answers with its own count (the
        same number) or refuses a key it counted already. Neither adds to ours."""
        from services.ai_gateway_client import GatewayUsage
        self.install(kind='trial', limits={'ai_reviews': {'count': 10, 'period': 'month'}})
        once = GatewayUsage(used=1, limit=10, period='month', resets_at=None)
        self.answers = [once, 'counted', once]
        for _ in range(3):
            self.review()                    # a new prompt each time, so the review cache does not answer the retry
            self.assertEqual(self.used(self.month_key()), 1)
        self.assertEqual(len(self.calls), 3)

    def test_a_served_answer_without_headers_keeps_its_count(self):
        self.install(kind='trial', limits=self.LIMITS)
        self.answers = ['bare']
        self.assertEqual(self.review().verdict, 'confirmed')
        self.assertEqual(self.used(self.month_key()), 1, 'the gateway counts it later (commit_failed), so do we')

    def test_a_failed_gateway_call_gives_the_count_back(self):
        self.install(kind='trial', limits=self.LIMITS)
        self.answers = ['fail', 'fail']
        self.assertIsNone(self.review().verdict)
        self.assertIsNone(self.review().verdict)
        self.assertEqual(self.used(self.month_key()), 0)
        self.assertEqual(self.review().verdict, 'confirmed')
        self.assertEqual(self.used(self.month_key()), 1)

    def test_a_limit_reached_answer_sets_the_count_from_its_headers(self):
        from services.ai_gateway_client import GatewayRefusal, GatewayUsage
        self.install(kind='trial', limits=self.LIMITS)
        full = GatewayUsage(used=3, limit=3, period='month', resets_at=None)
        with mock.patch.object(self.ai, '_request_gateway',
                               return_value=GatewayRefusal('limit_reached', status=429, usage=full)):
            result = self.review()
        self.assertIsNone(result.verdict)
        self.assertEqual(self.used(self.month_key()), 3)
        self.assertTrue(usage.ai_review_cap_reached())

    def test_a_full_counter_follows_the_gateways_fresh_numbers(self):
        """The counter says full, the gateway's numbers of the last minute say there is room (plan 7.5: the
        gateway's count wins): those numbers are written and the review goes."""
        from datetime import datetime, timezone
        from models import db
        from services import ai_gateway_service
        from services.ai_gateway_client import GatewayUsage
        self.install(kind='trial', limits=self.LIMITS)
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        ai_gateway_service.remember_usage(GatewayUsage(used=1, limit=3, period='month',
                                                       resets_at=datetime(2099, 1, 1, tzinfo=timezone.utc)))
        self.assertFalse(usage.gateway_cap_reached())
        self.answers = [GatewayUsage(used=2, limit=3, period='month', resets_at=None)]
        self.assertEqual(self.review().verdict, 'confirmed')
        self.assertEqual(self.used(self.month_key()), 2)

    def test_a_gateway_client_that_raises_gives_the_count_back(self):
        self.install(kind='trial', limits=self.LIMITS)
        self.answers = ['raise']
        with self.assertRaises(RuntimeError):
            self.review()
        self.assertEqual(self.used(self.month_key()), 0)

    def test_a_refund_never_goes_below_zero_and_happens_once(self):
        self.install(kind='trial', limits=self.LIMITS)
        from models import db
        taken = usage.reserve_ai_review(db.session)
        taken.release()
        taken.release()
        taken.confirm()
        self.assertEqual(self.used(self.month_key()), 0)
        taken = usage.reserve_ai_review(db.session)
        taken.confirm()
        taken.release()
        self.assertEqual(self.used(self.month_key()), 1)

    def test_a_new_month_starts_a_new_count(self):
        from models import db
        self.install(kind='trial', limits=self.LIMITS)
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        with self.assertRaises(usage.AiReviewLimitReached):
            usage.reserve_ai_review(db.session)
        later = now() + timedelta(days=35)
        taken = usage.reserve_ai_review(db.session, now=later)
        self.assertIsNotNone(taken)
        keys = {row[0] for row in self.used()}
        self.assertEqual(keys, {self.month_key(), f'month:{later:%Y-%m}'})

    def test_resets_on_is_the_first_of_next_month(self):
        from datetime import date, datetime, timezone
        self.assertEqual(usage.period_resets_on('month', datetime(2026, 12, 15, tzinfo=timezone.utc)), date(2027, 1, 1))
        self.assertEqual(usage.period_resets_on('month', datetime(2026, 2, 28, tzinfo=timezone.utc)), date(2026, 3, 1))
        self.assertIsNone(usage.period_resets_on('licence', datetime(2026, 2, 28, tzinfo=timezone.utc)))

    def test_a_licence_long_period_does_not_reset_but_a_new_licence_does(self):
        from models import db
        limits = {'ai_reviews': {'count': 2, 'period': 'licence'}}
        self.install(kind='trial', limits=limits)
        for _ in range(2):
            usage.reserve_ai_review(db.session).confirm()
        with self.assertRaises(usage.AiReviewLimitReached):
            usage.reserve_ai_review(db.session, now=now() + timedelta(days=40))
        later = now() + timedelta(seconds=1)
        self.install(LicenceBuilder(licence_id='LIC-2026-0100', issued_at=later, limits=limits,
                                    not_before=later.replace(hour=0, minute=0)))
        self.assertIsNotNone(usage.reserve_ai_review(db.session))
        self.assertEqual(self.used('licence:LIC-2026-0100'), 1)
        self.assertEqual(self.used('licence:LIC-2026-0007'), 2)

    def test_a_larger_limit_from_a_new_licence_works_at_once(self):
        from models import db
        self.install(kind='trial', limits=self.LIMITS)
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        with self.assertRaises(usage.AiReviewLimitReached):
            usage.reserve_ai_review(db.session)
        self.assertTrue(usage.ai_review_cap_reached())                     # cached as reached
        later = now() + timedelta(seconds=1)
        self.install(LicenceBuilder(issued_at=later, not_before=later.replace(hour=0, minute=0),
                                    limits={'ai_reviews': {'count': 5, 'period': 'month'}}))
        self.assertFalse(usage.ai_review_cap_reached(), 'the cached answer belongs to the old limit')
        self.assertIsNotNone(usage.reserve_ai_review(db.session))
        self.assertEqual(self.used(self.month_key()), 4)

    def test_the_counter_survives_a_restart(self):
        """The count is a row, not memory: a fresh session, an emptied cache and a fresh read of the licence continue
        from it."""
        from models import db
        self.install(kind='trial', limits=self.LIMITS)
        for _ in range(2):
            usage.reserve_ai_review(db.session).confirm()
        db.session.remove()
        ls.invalidate_cache()
        self.drop_cap_cache()
        usage.reserve_ai_review(db.session).confirm()
        with self.assertRaises(usage.AiReviewLimitReached):
            usage.reserve_ai_review(db.session)

    def test_the_cheap_look_follows_the_counter(self):
        from models import db
        self.install(kind='trial', limits=self.LIMITS)
        self.assertFalse(usage.ai_review_cap_reached())
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        self.drop_cap_cache()
        self.assertTrue(usage.ai_review_cap_reached())

    def test_the_cheap_look_carries_the_reset_day(self):
        """PROD-05-E-F1: `ai_review_cap` answers reached and the next period's first day from one cached look; a
        warm cache reads no counter row for either."""
        from models import db
        self.install(kind='trial', limits=self.LIMITS)
        cap = usage.ai_review_cap()
        self.assertFalse(cap.reached)
        self.assertEqual((cap.period, cap.resets_on), ('month', usage.period_resets_on('month', now())))
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        with sql_counter.statements(db.engine) as seen:
            for _ in range(3):
                cap = usage.ai_review_cap()
                self.assertTrue(cap.reached)
                self.assertEqual(cap.resets_on, usage.period_resets_on('month', now()))
        self.assertFalse([s for s in seen if 'n_licence_usage' in s])
        self.assertTrue(usage.ai_review_cap_reached())

    def test_the_cheap_look_of_a_licence_long_limit_has_no_reset_day(self):
        self.install(kind='trial', limits={'ai_reviews': {'count': 3, 'period': 'licence'}})
        cap = usage.ai_review_cap()
        self.assertEqual((cap.reached, cap.period, cap.resets_on), (False, 'licence', None))

    def test_the_cheap_look_is_none_without_the_flag_or_a_limit(self):
        self.install(limits={'projects': 3})
        self.assertIsNone(usage.ai_review_cap())
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.install(kind='trial', limits=self.LIMITS)
        with mock.patch.object(ls, 'licence_status', side_effect=AssertionError('read')):
            self.assertIsNone(usage.ai_review_cap())

    def turn_on_gateway(self):
        from datetime import datetime, timezone
        from services import ai_gateway_service
        from tests.ai_gateway_fake import KEY
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_REVIEW_ENABLED', '1')
        settings.set('OPENROUTER_ENABLED', '0')
        settings.set('INTEL_FEED_URL', 'https://feed.example.test')
        settings.set('INTEL_FEED_LICENCE_KEY', KEY, is_secret=True)
        settings.set('AI_GATEWAY_ENABLED', '1')
        settings.set('AI_GATEWAY_ACKNOWLEDGED_AT', datetime.now(timezone.utc).isoformat())
        settings.set('AI_GATEWAY_NOTICE_VERSION', str(ai_gateway_service.NOTICE_VERSION))
        self.db.session.commit()
        from flask import g
        g.pop('_settings_request_memo', None)

    def test_the_cap_closes_the_gateway_not_the_customers_own_key(self):
        """K3 a: at the limit the gate (`should_trigger_ai_review`) stays open for the customer's own provider and
        closes for the gateway, the only provider it counts."""
        from flask import g
        from models import db
        real = mock.patch.object(self.ai, '_gateway_usable', self.real_gateway_usable)
        real.start()
        self.addCleanup(real.stop)
        self.turn_on_gateway()
        self.install(kind='trial', limits=self.LIMITS)
        self.assertTrue(self.ai.should_trigger_ai_review())
        for _ in range(3):
            usage.reserve_ai_review(db.session).confirm()
        with self.assertRaises(usage.AiReviewLimitReached):
            usage.reserve_ai_review(db.session)
        self.assertFalse(self.ai._gateway_usable(self.app.config['SETTINGS_SERVICE']))
        self.assertFalse(self.ai.should_trigger_ai_review(), 'the gateway alone, at the limit: nothing is sent')
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENROUTER_ENABLED', '1')
        settings.set('OPENAI_API_KEY', 'sk-or-prod05')
        self.db.session.commit()
        g.pop('_settings_request_memo', None)
        self.assertTrue(self.ai.should_trigger_ai_review(), 'the customer\'s own key is not limited by the licence')

    def _clean_settings(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(GATEWAY_KEYS)
                                                    ).delete(synchronize_session=False)
        self.db.session.commit()

    def test_a_counter_that_cannot_be_used_refuses_the_review(self):
        self.install(kind='trial', limits=self.LIMITS)
        real = usage.text

        def broken(statement):
            if 'n_licence_usage' in str(statement):
                raise RuntimeError('table gone')
            return real(statement)

        with mock.patch.object(usage, 'text', side_effect=broken):
            result = self.review()
        self.assertIsNone(result.verdict)
        self.assertEqual(result.metadata.get('licence_limit'), 'unavailable')
        self.assertEqual(self.calls, [], 'a limit that cannot be counted is not obeyed')

    def test_a_licence_that_cannot_be_read_refuses_the_review(self):
        self.install(kind='trial', limits=self.LIMITS)
        with mock.patch.object(usage, 'ai_review_limit', side_effect=RuntimeError('x')):
            self.assertIsNone(self.review().verdict)
        self.assertEqual(self.calls, [])

    def test_the_limit_shows_on_the_licence_page(self):
        self.install(kind='trial', limits={'projects': 3, 'ai_reviews': {'count': 5, 'period': 'month'}})
        usage.claim_project_slot(self.db.session, self.new_project('p'))
        self.db.session.commit()
        self.review()
        html = self.client_for('admin').get('/licence/').get_data(as_text=True)
        self.assertIn('1 / 3', html)
        self.assertIn('1 / 5', html)
        self.assertIn('the count starts again on', html)


if __name__ == '__main__':
    unittest.main()
