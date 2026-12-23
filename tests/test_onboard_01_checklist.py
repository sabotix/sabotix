"""ONBOARD-01 part A: the setup checklist reads the installation as it is (services/setup_checklist.py).

Run with `vm_pytest.sh --guard-lite <wt> onboard01-a tests/test_onboard_01_checklist.py
tests/test_onboard_01_setup_page.py -q -n 2`.

What this file pins (plan section 2.1, part A acceptance 1-7, 9, 10):

* an empty installation gives the fifteen items in the plan's order, with no Project and no scan result "to do";
* the state is the real state: a Project row and a scan result row turn their items done, and deleting the rows turns
  them back (nothing is stored);
* `evaluate` and `card` write nothing and make no outbound request, and build no cluster client;
* a reader that raises makes its own item `unknown` and no other;
* `first_findings` and `card` stay within three statements, and an installation whose three items are done pays two;
* e-mail, AI review, Run scan, threat intelligence, the issue tracker, people and the CI token, state by state; an
  optional item is never "to do";
* the card: nothing for a role that is not admin or sec_admin, nothing when the three items are done, nothing after
  "do not show", back after "show again"; the preference is one `dashboard_user_hint` row;
* every link is a route, and every guide page an item names exists in both languages.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support, sql_counter

GUIDE = Path(__file__).resolve().parent.parent / 'userdocs' / 'content'

ORDER = ['dashboard_url', 'first_project', 'first_scan', 'people', 'source_code', 'run_scan', 'threat_intel', 'mail',
         'ci_token', 'ai_review', 'issue_tracker', 'chat', 'siem', 'policy', 'branding']
#: Settings a test may write; removed after each test. Their environment variables are cleared for the whole class.
KEYS = ('MAIL_SERVER', 'APP_MODE', 'AI_REVIEW_ENABLED', 'GOOGLE_AI_STUDIO_API_KEY', 'OPENAI_API_KEY',
        'OPENROUTER_API_KEY', 'CUSTOM_OPENAI_ENABLED', 'AI_GATEWAY_ENABLED', 'MANUAL_SCAN_ENABLED',
        'MANUAL_SCAN_DISPATCH_MODE', 'VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED',
        'INTEL_FEED_ENABLED', 'SIEM_ENABLED', 'SIEM_HOST', 'SIEM_SYSLOG_HOST', 'GITLAB_URL', 'GITLAB_API_TOKEN',
        'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN', 'INTEL_FEED_URL',
        'INTEL_FEED_LICENCE_KEY')
ADDRESS_KEY = 'DASHBOARD' + '_URL'


class ChecklistCase(unittest.TestCase):
    """One application for the class; each test starts from an installation with no data and none of KEYS set."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        cls.env = mock.patch.dict(os.environ)
        cls.env.start()
        for key in KEYS + (ADDRESS_KEY,):
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        cls.app.config[ADDRESS_KEY] = ''
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import User, db
            from models.native import NativeAppUser
            for role in ('admin', 'sec_admin', 'manager', 'po', 'user'):
                user = User(id=f'onb01-{role}', name=f'{role} person', email=f'onb01-{role}@example.com')
                user.role, user.locale = role, 'en'
                db.session.add(user)
                db.session.add(NativeAppUser(email=user.email, first_name=role, last_name='', username=user.id))
            db.session.commit()
            db.session.remove()

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._wipe()

    def tearDown(self):
        self.db.session.rollback()
        self._wipe()
        self.db.session.remove()
        self.ctx.pop()

    def _wipe(self):
        from models import ApiToken, SystemSetting
        from models.dashboard import UserHint
        from models.native import (NativeEngagement, NativeEnvironment, NativeIntegrationConnection, NativeProduct,
                                   NativeProject, NativeScanTool, NativeTest, NativeVulnIntel)
        session = self.db.session
        for model in (NativeTest, NativeEnvironment, NativeEngagement, NativeProject, NativeProduct, NativeVulnIntel,
                      NativeIntegrationConnection, ApiToken, UserHint):
            session.query(model).delete(synchronize_session=False)
        session.query(NativeScanTool).filter(NativeScanTool.name == 'ONB01 tool').delete(synchronize_session=False)
        session.query(SystemSetting).filter(SystemSetting.key.in_(KEYS + (ADDRESS_KEY,))).delete(
            synchronize_session=False)
        session.commit()

    # -- helpers --------------------------------------------------------------------------------------------------

    def user(self, role):
        from models import User
        return self.db.session.get(User, f'onb01-{role}')

    def setting(self, key, value, secret=False):
        from services.settings_service import SettingsService
        self.assertTrue(SettingsService().set(key, value, is_secret=secret))

    def address(self, value='https://dash.onb01.example'):
        self.setting(ADDRESS_KEY, value)

    def project(self):
        from models.native import NativeProduct, NativeProject
        product = NativeProduct(name='ONB01 product')
        self.db.session.add(product)
        self.db.session.flush()
        project = NativeProject(name='ONB01 project', prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def scan_result(self, project):
        from models.native import NativeEngagement, NativeEnvironment, NativeScanTool, NativeTest
        session = self.db.session
        engagement = NativeEngagement(name='ONB01 engagement', product_id=project.id)
        session.add(engagement)
        session.flush()
        environment = NativeEnvironment(name='main', project_id=engagement.id, product_id=project.id)
        tool = NativeScanTool(name='ONB01 tool')
        session.add_all([environment, tool])
        session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today())
        session.add(test)
        session.commit()
        return test

    def items(self):
        from services import setup_checklist
        return {item.key: item for item in setup_checklist.evaluate(self.db.session)}

    def item(self, key):
        return self.items()[key]


class EvaluateTest(ChecklistCase):

    def test_an_empty_installation_lists_the_fifteen_items_in_order(self):
        from services import setup_checklist
        items = setup_checklist.evaluate(self.db.session)
        self.assertEqual([item.key for item in items], ORDER)
        self.assertEqual([item.key for item in items if item.group == 'first_findings'], ORDER[:3])
        self.assertEqual({item.group for item in items[3:9]}, {'recommended'})
        self.assertEqual({item.group for item in items[9:]}, {'optional'})
        by_key = {item.key: item for item in items}
        self.assertEqual(by_key['dashboard_url'].status, 'todo')
        self.assertEqual(by_key['first_project'].status, 'todo')
        self.assertEqual(by_key['first_scan'].status, 'todo')
        self.assertNotIn('unknown', {item.status for item in items})
        for item in items:
            self.assertTrue(item.title, item.key)
            self.assertIn(item.status, setup_checklist.STATUSES)

    def test_the_state_follows_the_rows_and_nothing_is_remembered(self):
        from models.native import NativeEngagement, NativeEnvironment, NativeProduct, NativeProject, NativeTest
        project = self.project()
        items = self.items()
        self.assertEqual(items['first_project'].status, 'done')
        self.assertEqual(items['first_project'].detail, 'Products: 1. Projects: 1.')
        self.assertEqual(items['first_scan'].status, 'todo')
        self.scan_result(project)
        self.assertEqual(self.item('first_scan').status, 'done')
        for model in (NativeTest, NativeEnvironment, NativeEngagement, NativeProject, NativeProduct):
            self.db.session.query(model).delete(synchronize_session=False)
        self.db.session.commit()
        items = self.items()
        self.assertEqual(items['first_project'].status, 'todo')
        self.assertEqual(items['first_scan'].status, 'todo')

    def test_the_dashboard_address_counts_only_when_somebody_set_it(self):
        self.assertEqual(self.item('dashboard_url').status, 'todo')
        self.address('https://user:secret@dash.onb01.example')
        item = self.item('dashboard_url')
        self.assertEqual(item.status, 'done')
        self.assertIn('dash.onb01.example', item.detail)
        self.assertNotIn('secret', item.detail)
        # The value the environment gave at boot counts as well; the address the code falls back to does not.
        self._wipe()
        with mock.patch.dict(self.app.config, {ADDRESS_KEY: 'https://boot.onb01.example'}):
            self.assertEqual(self.item('dashboard_url').status, 'done')
        self.assertEqual(self.item('dashboard_url').status, 'todo')

    def test_reading_writes_nothing_and_reaches_no_other_host(self):
        import requests
        from services import k8s_scan_job_service, setup_checklist
        self.setting('MANUAL_SCAN_ENABLED', 'true')
        self.setting('MANUAL_SCAN_DISPATCH_MODE', 'runner')
        self.setting('AI_REVIEW_ENABLED', 'true')
        self.setting('GOOGLE_AI_STUDIO_API_KEY', 'key-onb01', secret=True)
        self.setting('MAIL_SERVER', 'smtp.onb01.example')
        self.setting('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        admin = self.user('admin')
        outbound = AssertionError('the checklist made an outbound request')
        with mock.patch.object(requests.sessions.Session, 'request', side_effect=outbound) as http, \
                mock.patch('urllib.request.urlopen', side_effect=outbound) as urlopen, \
                mock.patch('smtplib.SMTP', side_effect=outbound) as smtp, \
                mock.patch.object(k8s_scan_job_service, 'default_client', side_effect=outbound) as cluster:
            with sql_counter.statements(self.db.engine, kinds=('insert', 'update', 'delete')) as writes:
                items = setup_checklist.evaluate(self.db.session)
                card = setup_checklist.card(self.db.session, admin)
            self.assertEqual(list(self.db.session.new), [])
            self.assertEqual(list(self.db.session.dirty), [])
            self.assertEqual(list(writes), [])
            for called in (http, urlopen, smtp, cluster):
                called.assert_not_called()
        self.assertNotIn('unknown', {item.status for item in items})
        self.assertIsNotNone(card)

    def test_a_reader_that_raises_makes_its_own_item_unknown_and_no_other(self):
        from sqlalchemy.exc import OperationalError
        from services import setup_checklist
        before = self.items()
        secret = 'boom-onb01-secret-text'
        for error in (RuntimeError(secret), OperationalError('SELECT 1', {}, Exception(secret))):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(setup_checklist, '_read_people', side_effect=error):
                    items = self.items()
                self.assertEqual(items['people'].status, 'unknown')
                self.assertEqual(items['people'].detail, '')
                self.assertEqual(items['people'].status_label, 'Cannot be read')
                for key in ORDER:
                    if key != 'people':
                        self.assertEqual(items[key].status, before[key].status, key)
                        self.assertEqual(items[key].detail, before[key].detail, key)
                for item in items.values():
                    self.assertNotIn(secret, item.detail)

    def test_an_outbound_path_that_cannot_be_read_is_unknown_not_off(self):
        from services import outbound_registry, setup_checklist
        real = outbound_registry.evaluate

        def unreadable(settings=None, keys=None):
            rows = real(settings, keys=keys)
            for row in rows:
                row['state'] = outbound_registry.UNKNOWN
            return rows

        with mock.patch.object(outbound_registry, 'evaluate', side_effect=unreadable):
            items = self.items()
        for key in ('source_code', 'mail', 'chat', 'siem'):
            self.assertEqual(items[key].status, 'unknown', key)
        self.assertEqual(items['first_project'].status, 'todo')
        self.assertEqual(str(setup_checklist.STATUS_LABELS['unknown']), 'Cannot be read')

    def test_an_optional_item_is_never_to_do_and_two_items_carry_no_state(self):
        items = self.items()
        for key in ORDER[9:]:
            self.assertNotEqual(items[key].status, 'todo', key)
        for key in ('policy', 'branding'):
            self.assertEqual(items[key].status, 'info')
            self.assertIsNone(items[key].status_label)
            self.assertTrue(items[key].detail)

    def test_every_link_is_a_route_and_every_guide_page_exists_in_both_languages(self):
        from flask import url_for
        from services import setup_checklist
        project = self.project()
        self.scan_result(project)
        self.setting('MANUAL_SCAN_ENABLED', 'true')
        seen = 0
        with self.app.test_request_context('/'):
            for item in setup_checklist.evaluate(self.db.session):
                for link in item.links:
                    seen += 1
                    self.assertTrue(link.label, item.key)
                    self.assertTrue(url_for(link.endpoint, **dict(link.values)).startswith('/'), link.endpoint)
        self.assertGreater(seen, 15)
        for spec in setup_checklist.SPECS:
            if spec.doc:
                for language in ('en', 'tr'):
                    self.assertTrue((GUIDE / language / f'{spec.doc}.md').is_file(), f'{language}/{spec.doc}')

    def test_a_role_gets_only_the_links_its_routes_open(self):
        items = self.items()
        connections = 'integration_connections.list_connections'
        self.assertIn(connections, [link.endpoint for link in items['source_code'].links_for('admin')])
        self.assertEqual(items['source_code'].links_for('sec_admin'), ())
        self.assertTrue(items['source_code'].needs_admin('sec_admin'))
        self.assertFalse(items['source_code'].needs_admin('admin'))
        self.assertEqual(items['branding'].links_for('sec_admin'), ())
        self.assertTrue(items['branding'].needs_admin('sec_admin'))
        runners = [link.endpoint for link in items['run_scan'].links_for('sec_admin')]
        self.assertNotIn('scan_runners.list_runners', runners)
        self.assertIn('config.settings', runners)
        self.assertFalse(items['run_scan'].needs_admin('sec_admin'))
        self.assertIn('scan_runners.list_runners', [link.endpoint for link in items['run_scan'].links_for('admin')])
        # The address and the mail server are the administrator's to change; a sec_admin may still read the page.
        self.assertTrue(items['dashboard_url'].needs_admin('sec_admin'))
        self.assertTrue(items['dashboard_url'].links_for('sec_admin'))
        self.assertFalse(items['first_scan'].needs_admin('sec_admin'))


class ItemStatesTest(ChecklistCase):

    def test_mail(self):
        self.assertEqual(self.item('mail').status, 'todo')
        self.setting('MAIL_SERVER', 'smtp.onb01.example')
        self.setting('APP_MODE', 'development')
        item = self.item('mail')
        self.assertEqual(item.status, 'attention')
        self.assertIn('Application mode is development', item.detail)
        self.setting('APP_MODE', 'production')
        item = self.item('mail')
        self.assertEqual(item.status, 'done')
        self.assertIn('smtp.onb01.example', item.detail)

    def test_ai_review_is_never_to_do(self):
        item = self.item('ai_review')
        self.assertEqual(item.status, 'not_set')
        self.assertIn('Every other part of the dashboard works without it.', item.detail)
        self.setting('AI_REVIEW_ENABLED', 'true')
        item = self.item('ai_review')
        self.assertEqual(item.status, 'attention')
        self.assertIn('no provider can be used', item.detail)
        self.setting('GOOGLE_AI_STUDIO_API_KEY', 'key-onb01', secret=True)
        self.assertEqual(self.item('ai_review').status, 'done')
        self.assertEqual(self.item('ai_review').group, 'optional')

    def test_run_scan_off_and_direct_mode_do_not_ask_for_the_readiness_rows(self):
        from services import scan_readiness_service
        with mock.patch.object(scan_readiness_service, 'check_readiness') as readiness:
            self.setting('MANUAL_SCAN_ENABLED', 'false')
            self.assertEqual(self.item('run_scan').status, 'not_set')
            self.setting('MANUAL_SCAN_ENABLED', 'true')
            self.setting('MANUAL_SCAN_DISPATCH_MODE', 'direct')
            item = self.item('run_scan')
            self.assertEqual(item.status, 'done')
            self.assertIn('manual_scans.run_scan_form', [link.endpoint for link in item.links])
            readiness.assert_not_called()

    def test_run_scan_in_runner_mode_reads_the_readiness_rows(self):
        from services import scan_readiness_service
        self.setting('MANUAL_SCAN_ENABLED', 'true')
        self.setting('MANUAL_SCAN_DISPATCH_MODE', 'runner')
        ready = {'checks': [{'key': 'enabled', 'status': 'ready', 'detail': 'Scans are enabled.'}]}
        blocked = {'checks': ready['checks'] + [
            {'key': 'scanner_db', 'status': 'warning', 'detail': 'The database is old.'},
            {'key': 'runner', 'status': 'blocked', 'detail': 'No scan runner is registered.',
             'remediation': 'Register one.'}]}
        with mock.patch.object(scan_readiness_service, 'check_readiness', return_value=ready) as readiness:
            self.assertEqual(self.item('run_scan').status, 'done')
            self.assertEqual(readiness.call_count, 1)
        with mock.patch.object(scan_readiness_service, 'check_readiness', return_value=blocked):
            item = self.item('run_scan')
        self.assertEqual(item.status, 'attention')
        self.assertEqual(item.detail, 'No scan runner is registered. Register one.')
        # The real rows, with no runner registered: a sentence of their own, never an exception.
        item = self.item('run_scan')
        self.assertIn(item.status, ('attention', 'done'))
        self.assertTrue(item.detail)

    def test_run_scan_leaves_the_rows_to_the_run_scan_page_while_they_could_ask_the_feed_registry(self):
        """`check_readiness` asks the intel feed's registry for a token when the runner image comes from there. With a
        feed address set the checklist does not read the rows at all."""
        from services import registry_front_service, scan_readiness_service
        self.setting('MANUAL_SCAN_ENABLED', 'true')
        self.setting('MANUAL_SCAN_DISPATCH_MODE', 'runner')
        with mock.patch.object(registry_front_service, 'front_host', return_value='feed.onb01.example'), \
                mock.patch.object(scan_readiness_service, 'check_readiness') as readiness, \
                mock.patch.object(registry_front_service, 'token_probe') as probe:
            item = self.item('run_scan')
        self.assertEqual(item.status, 'done')
        self.assertIn('manual_scans.run_scan_form', [link.endpoint for link in item.links])
        readiness.assert_not_called()
        probe.assert_not_called()

    def test_threat_intelligence(self):
        from models.native import NativeVulnIntel
        item = self.item('threat_intel')
        self.assertEqual(item.status, 'todo')
        self.assertIn('EPSS scores and KEV marks stay empty', item.detail)
        self.db.session.add(NativeVulnIntel(cve='CVE-2026-0001'))
        self.db.session.commit()
        item = self.item('threat_intel')
        self.assertEqual(item.status, 'done')
        self.assertEqual(item.detail, 'Threat intelligence data is present. Automatic downloads are off.')
        self.setting('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        self.assertEqual(self.item('threat_intel').detail, 'Automatic downloads are on.')

    def test_people_counts_the_accounts_that_can_sign_in(self):
        from models import User
        accounts = self.db.session.query(User).count()
        self.assertGreaterEqual(accounts, 5)
        item = self.item('people')
        self.assertEqual(item.status, 'done')
        self.assertEqual(item.detail, f'{accounts} accounts can sign in.')
        roles = {user.id: user.role for user in self.db.session.query(User) if user.id != 'onb01-admin'}
        try:
            for user_id in roles:
                self.db.session.get(User, user_id).role = 'deactivated'
            self.db.session.commit()
            item = self.item('people')
            self.assertEqual(item.status, 'todo')
            self.assertIn('Only your account exists.', item.detail)
        finally:
            self.db.session.rollback()
            for user_id, role in roles.items():
                self.db.session.get(User, user_id).role = role
            self.db.session.commit()

    def test_a_ci_token_counts_while_it_is_active_and_not_expired(self):
        from models import ApiToken
        self.assertEqual(self.item('ci_token').status, 'todo')
        past = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)
        expired = ApiToken(name='onb01-expired', token_hash='a' * 64, token_prefix='sk_a', expires_at=past)
        revoked = ApiToken(name='onb01-revoked', token_hash='b' * 64, token_prefix='sk_b', is_active=False)
        self.db.session.add_all([expired, revoked])
        self.db.session.commit()
        self.assertEqual(self.item('ci_token').status, 'todo')
        self.db.session.add(ApiToken(name='onb01-live', token_hash='c' * 64, token_prefix='sk_c'))
        self.db.session.commit()
        self.assertEqual(self.item('ci_token').status, 'done')

    def test_a_gitlab_connection_with_issues_on_is_an_issue_tracker(self):
        from services import setup_checklist
        item = self.item('issue_tracker')
        self.assertEqual(item.status, 'not_set')
        self.assertIn('Findings are assigned and followed in the dashboard.', item.detail)
        with mock.patch.object(setup_checklist, '_gitlab_issues_connected', return_value=True):
            self.assertEqual(self.item('issue_tracker').status, 'done')

    def test_siem_and_chat_are_not_set_up_on_a_new_installation(self):
        items = self.items()
        self.assertEqual(items['siem'].status, 'not_set')
        self.assertEqual(items['chat'].status, 'not_set')
        self.assertEqual(items['chat'].links, ())
        self.setting('SIEM_HOST', 'siem.onb01.example')
        self.assertEqual(self.item('siem').status, 'not_set')
        self.setting('SIEM_ENABLED', 'true')
        self.assertEqual(self.item('siem').status, 'done')


class CardTest(ChecklistCase):

    def test_first_findings_and_the_card_stay_within_three_statements(self):
        from flask_babel import get_locale
        from services import setup_checklist
        admin = self.user('admin')
        self.assertEqual(admin.role, 'admin')
        with self.app.test_request_context('/'):
            get_locale()        # the page's own read of the default language is not the card's
            with sql_counter.statements(self.db.engine) as seen:
                items = setup_checklist.first_findings(self.db.session)
            self.assertEqual([item.key for item in items], ORDER[:3])
            self.assertLessEqual(len(seen), 3, list(seen))
        with self.app.test_request_context('/'):
            get_locale()
            with sql_counter.statements(self.db.engine) as seen:
                card = setup_checklist.card(self.db.session, admin)
            self.assertIsNotNone(card)
            self.assertLessEqual(len(seen), 3, list(seen))
        # An installation in use: the three items are done, the preference is not even read.
        self.address()
        self.scan_result(self.project())
        admin = self.user('admin')
        self.assertEqual(admin.role, 'admin')
        with self.app.test_request_context('/'):
            get_locale()
            with sql_counter.statements(self.db.engine) as seen:
                card = setup_checklist.card(self.db.session, admin)
            self.assertIsNone(card)
            self.assertLessEqual(len(seen), 2, list(seen))
            self.assertFalse([s for s in seen if 'dashboard_user_hint' in s], list(seen))

    def test_the_card_is_for_admin_and_sec_admin_only(self):
        from flask_login import AnonymousUserMixin
        from services import setup_checklist
        for role in ('admin', 'sec_admin'):
            card = setup_checklist.card(self.db.session, self.user(role))
            self.assertEqual((card.done, card.total), (0, 3), role)
        for role in ('manager', 'po', 'user'):
            with sql_counter.statements(self.db.engine) as seen:
                user = self.user(role)
                role_read = len(seen)
                self.assertIsNone(setup_checklist.card(self.db.session, user), role)
            self.assertEqual(len(seen), role_read, f'{role}: the card read the installation for a role it is not for')
        self.assertIsNone(setup_checklist.card(self.db.session, AnonymousUserMixin()))
        self.assertIsNone(setup_checklist.card(self.db.session, None))

    def test_the_card_counts_the_three_items_and_goes_when_they_are_done(self):
        from services import setup_checklist
        admin = self.user('admin')
        self.address()
        card = setup_checklist.card(self.db.session, admin)
        self.assertEqual((card.done, card.total), (1, 3))
        project = self.project()
        self.assertEqual(setup_checklist.card(self.db.session, admin).done, 2)
        self.scan_result(project)
        self.assertIsNone(setup_checklist.card(self.db.session, admin))
        # The recommended and optional items never bring it back: mail, people and AI are all still open here.
        self.assertEqual(self.item('mail').status, 'todo')
        self.assertIsNone(setup_checklist.card(self.db.session, admin))

    def test_the_card_is_not_drawn_on_a_read_that_failed(self):
        from services import setup_checklist
        admin = self.user('admin')
        self.address()
        with mock.patch.object(setup_checklist, '_read_first_project', side_effect=RuntimeError('x')), \
                mock.patch.object(setup_checklist, '_read_first_scan', side_effect=RuntimeError('x')):
            self.assertIsNone(setup_checklist.card(self.db.session, admin))

    def test_do_not_show_is_one_persons_preference_and_show_again_removes_it(self):
        from models.dashboard import UserHint
        from services import setup_checklist
        admin, sec_admin = self.user('admin'), self.user('sec_admin')
        setup_checklist.dismiss_card(admin)
        setup_checklist.dismiss_card(admin)      # a second tab: still one row, no error
        rows = self.db.session.query(UserHint).all()
        self.assertEqual([(row.user_id, row.hint_key, row.dismissed) for row in rows],
                         [('onb01-admin', setup_checklist.CARD_KEY, True)])
        self.assertEqual(setup_checklist.CARD_KEY, 'setup-card')
        self.assertIsNone(setup_checklist.card(self.db.session, admin))
        self.assertTrue(setup_checklist.card_dismissed(self.db.session, admin))
        self.assertIsNotNone(setup_checklist.card(self.db.session, sec_admin))
        # The state itself is untouched: the checklist still says what is open.
        self.assertEqual(self.item('first_project').status, 'todo')
        setup_checklist.restore_card(admin)
        self.assertEqual(self.db.session.query(UserHint).count(), 0)
        self.assertFalse(setup_checklist.card_dismissed(self.db.session, admin))
        self.assertIsNotNone(setup_checklist.card(self.db.session, admin))
        setup_checklist.restore_card(admin)      # nothing to remove: no error

    def test_the_preference_is_not_a_hint_and_survives_reset_what_i_have_seen(self):
        from services import hints, setup_checklist
        admin = self.user('admin')
        self.assertNotIn(setup_checklist.CARD_KEY, {hint.key for hint in hints.HINTS})
        setup_checklist.dismiss_card(admin)
        hints.reset_seen(admin)
        self.assertTrue(setup_checklist.card_dismissed(self.db.session, self.user('admin')))


if __name__ == '__main__':
    unittest.main()
