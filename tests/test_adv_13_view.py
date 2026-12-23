"""ADV-13 (c) — what a person sees: the content check on the finding's advisory card, the stored dry run on the
Advisory mismatch view, and the filter for what automation dismissed.

Plan: internal plan ADV-13.
"""
import os
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _AppCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def render(self, source, **context):
        with self.app.test_request_context('/'):
            return self.app.jinja_env.from_string(source).render(**context)


def _verdict(**content):
    base = {'verdict': 'mismatch', 'advisory_ids': ['GHSA-aaaa-bbbb-cccc'],
            'advisory_packages': [{'name': 'io.netty:netty-resolver-dns'}], 'advisory_data_as_of': None,
            'named_package_status': None, 'human_action': None, 'human_action_at': None,
            'content_result': None, 'content_evidence': None, 'auto_action': None, 'auto_action_at': None}
    base.update(content)
    return base


FINDING = SimpleNamespace(id=1, component_name='netty-codec-mqtt', component_version='4.1.132.Final',
                          cve='CVE-2026-45674', file_path='pom.xml')
CARD = "{% import 'partials/components.html' as ui %}{{ ui.identity_block(finding, 'package', advisory_verdict=v) }}"
PANEL = ("{% import 'partials/workbench.html' as wb %}"
         "{{ wb.advisory_content_panel(run, can_recompute, 'dashboard.all_findings') }}")


class AdvisoryCardTestCase(_AppCase):

    def test_carrying_the_code_says_the_finding_is_real(self):
        html = self.render(CARD, finding=FINDING, v=_verdict(
            content_result='carries_code',
            content_evidence=[{'advisory_package': 'org.apache.tomcat:tomcat-catalina', 'advisory_version': '10.1.16',
                               'outcome': 'bundled', 'shared': 676, 'advisory_entries': 676}]))
        self.assertIn('data-content-result="carries_code"', html)
        self.assertIn('An AI false-positive suggestion does not hold here', html)
        self.assertIn('676 of its 676 code files are in this artifact', html)

    def test_an_automatic_dismissal_is_named_as_such(self):
        html = self.render(CARD, finding=FINDING, v=_verdict(
            content_result='absent', auto_action='dismissed_fp', auto_action_at=_now(),
            content_evidence=[{'advisory_package': 'io.netty:netty-resolver-dns', 'outcome': 'disjoint',
                               'shared': 0, 'advisory_entries': 91}]))
        self.assertIn("carries none of the advisory package", html)
        self.assertIn('Marked false positive automatically on this result.', html)

    def test_a_person_s_reopen_is_named(self):
        html = self.render(CARD, finding=FINDING, v=_verdict(content_result='absent', auto_action='human_reopened'))
        self.assertIn('it is not closed automatically again', html)

    def test_not_checked_is_not_undecided(self):
        self.assertIn('Not checked.', self.render(CARD, finding=FINDING, v=_verdict()))
        self.assertIn('could not be compared', self.render(CARD, finding=FINDING, v=_verdict(content_result='undecided')))

    def test_a_matching_name_has_no_content_section(self):
        self.assertNotIn('advisoryContentCheck', self.render(CARD, finding=FINDING, v=_verdict(verdict='match')))


class DryRunPanelTestCase(_AppCase):

    RUN = SimpleNamespace(computed_at=datetime(2026, 9, 29, 9, 30), summary={
        'would_close': 7637, 'held_by_full_blocker': 12, 'left_to_people': {'kev_listed': 200, 'urgent': 35},
        'carries_code': 28, 'partial': 27, 'undecided': 102, 'not_checked': 0, 'auto_dismissed': 0})

    def test_the_stored_numbers_and_when_they_were_computed(self):
        html = self.render(PANEL, run=self.RUN, can_recompute=True)
        for text in ('7637', 'Of these, held by the full blocker', '235', 'Carries the code', 'Compute now',
                     'kev_listed', 'advisory_content=auto_dismissed'):
            with self.subTest(text=text):
                self.assertIn(text, html)
        self.assertIn('2026', html)

    def test_no_run_yet_and_no_button_for_others(self):
        html = self.render(PANEL, run=None, can_recompute=False)
        self.assertIn('No dry run yet', html)
        self.assertNotIn('Compute now', html)


class FilterTestCase(_AppCase):

    def test_the_reader_accepts_known_values_only(self):
        from routes.dashboard import read_finding_filters
        from werkzeug.datastructures import MultiDict
        user = SimpleNamespace(id='u', role='admin', is_authenticated=True)
        with self.app.test_request_context('/'):
            with mock.patch('routes.dashboard._workbench_scope_product_ids', return_value=None, create=True):
                dismissed = read_finding_filters(MultiDict({'advisory_content': 'auto_dismissed'}), user)
                bogus = read_finding_filters(MultiDict({'advisory_content': 'drop table'}), user)
        self.assertEqual((dismissed['advisory_content'], dismissed['false_p']), ('auto_dismissed', True))
        self.assertIsNone(bogus['advisory_content'])

    def test_the_query_lists_what_automation_dismissed(self):
        from models.native import (NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeProduct,
                                   NativeProject, NativeScanTool, NativeTest)
        from services.findings_service import FindingsService
        product = NativeProduct(name='adv13c')
        self.db.session.add(product)
        self.db.session.flush()
        project = NativeProject(name='adv13c-project', prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name='dc-adv13c')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(title='SCA', environment_id=env.id, scan_tool_id=tool.id)
        self.db.session.add(test)
        self.db.session.flush()
        ids = {}
        for label, auto, result in (('dismissed', 'dismissed_fp', 'absent'), ('carries', None, 'carries_code')):
            f = NativeFinding(title=label, severity='High', active=(auto is None), false_p=(auto is not None),
                              duplicate=False, out_of_scope=False, risk_accepted=False, test_id=test.id,
                              cve='CVE-2026-45674', component_name='x')
            self.db.session.add(f)
            self.db.session.flush()
            self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=f.id, verdict='mismatch', cve=f.cve,
                                                             content_result=result, auto_action=auto))
            ids[label] = f.id
        self.db.session.commit()
        service = FindingsService(self.db.session)
        dismissed, _ = service.get_all_findings(page=1, per_page=50, advisory_content='auto_dismissed', false_p=True,
                                                active_only=False)
        carries, _ = service.get_all_findings(page=1, per_page=50, advisory_content='carries_code')
        self.assertEqual([f['id'] if isinstance(f, dict) else f.id for f in dismissed], [ids['dismissed']])
        self.assertEqual([f['id'] if isinstance(f, dict) else f.id for f in carries], [ids['carries']])


class DryRunRouteTestCase(_AppCase):

    def setUp(self):
        super().setUp()
        from models.dashboard import User
        self.client = self.app.test_client()
        for uid, role in (('adv13-admin', 'admin'), ('adv13-dev', 'user')):
            if not self.db.session.get(User, uid):
                user = User(id=uid, name=uid, email=f'{uid}@example.com')
                user.role = role
                self.db.session.add(user)
        # The dry-run claim is a row: each test starts with the window open.
        from models import ScheduledJobClaim
        self.db.session.query(ScheduledJobClaim).filter_by(job_name='advisory_content_dry_run').delete()
        self.db.session.commit()

    def _login(self, uid):
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def test_only_an_admin_starts_it_and_it_runs_in_the_background(self):
        with mock.patch('services.advisory_content_service.trigger_dry_run_summary') as trigger:
            self._login('adv13-admin')
            response = self.client.post('/advisory-content/dry-run')
            self.assertEqual(trigger.call_count, 1, (response.status_code, response.headers.get('Location')))
            self.assertTrue(response.headers.get('Location', '').endswith('#advisoryContentPanel'))
            self._login('adv13-dev')
            denied = self.client.post('/advisory-content/dry-run')
            self.assertEqual(trigger.call_count, 1, 'a non-admin does not start it')
        self.assertEqual(denied.headers.get('Location'), '/findings?preset=advisory_mismatch')

    def test_a_second_press_within_ten_minutes_starts_nothing(self):
        from models.dashboard import AuditLog
        self._login('adv13-admin')
        with mock.patch('services.advisory_content_service.trigger_dry_run_summary') as trigger:
            self.client.post('/advisory-content/dry-run')
            again = self.client.post('/advisory-content/dry-run', follow_redirects=True)
        trigger.assert_called_once()
        self.assertIn('A dry run was started in the last 10 minutes', again.get_data(as_text=True))
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='advisory_content_dry_run_requested').count(),
                         1, 'only the run that started is audited')

    def test_the_window_reopens_after_ten_minutes(self):
        from datetime import timedelta
        from services.advisory_content_service import claim_dry_run_slot
        start = datetime.now(timezone.utc)
        self.assertTrue(claim_dry_run_slot(self.db.session, now=start))
        self.assertFalse(claim_dry_run_slot(self.db.session, now=start + timedelta(minutes=9)))
        self.assertTrue(claim_dry_run_slot(self.db.session, now=start + timedelta(minutes=11)))

    def test_only_admins_see_the_panel_whatever_the_tab(self):
        from services.advisory_content_service import store_dry_run_summary
        store_dry_run_summary(self.db.session, trigger='manual')
        for path in ('/findings?preset=advisory_mismatch', '/my-queue?preset=advisory_mismatch',
                     '/findings?advisory_content=absent'):
            with self.subTest(path=path):
                self._login('adv13-dev')
                self.assertNotIn('id="advisoryContentPanel"', self.client.get(path).get_data(as_text=True))
                self._login('adv13-admin')
                self.assertIn('id="advisoryContentPanel"', self.client.get(path).get_data(as_text=True))

    def test_the_mismatch_view_shows_the_stored_run(self):
        from services.advisory_content_service import store_dry_run_summary
        store_dry_run_summary(self.db.session, trigger='manual')
        self._login('adv13-admin')
        html = self.client.get('/findings?preset=advisory_mismatch').get_data(as_text=True)
        self.assertIn('id="advisoryContentPanel"', html)
        self.assertNotIn('id="advisoryContentPanel"', self.client.get('/findings').get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
