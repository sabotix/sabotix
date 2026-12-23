"""ONBOARD-01 F1: what a new installation reads in its first hour.

* Job health: a slot from before the installation's first migration does not count against a job that never succeeded;
  it counts again from the first slot after it, and an old installation is judged as before.
* The Threat block says that no threat intelligence is loaded only when the installation holds none.
* The brief has its own sentence for "discovery unchanged".
* The bundled Semgrep rules: no old-image warning with a scan runner, and a short sentence on the setup checklist.
* The Environment's address field is called what it takes.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import job_health_service as health
from services.schedule import ZONE
from tests import pg_support

UTC = timezone.utc
OLD = datetime(2025, 1, 1, tzinfo=UTC)
NOT_DOWNLOADED = 'has not been downloaded or loaded on this installation yet'


def at(*parts):
    """A moment in the scheduler's zone."""
    return datetime(*parts, tzinfo=ZONE)


class SlotsBeforeTheInstallationTest(unittest.TestCase):

    def judge(self, name, last_success, now, installed_at):
        return health.job_overdue(name, last_success, now, _Settings(), {}, installed_at)[0]

    def test_a_daily_job_waits_for_its_first_slot_after_the_installation(self):
        # ra_expiration_check_job runs at 03:05; the installation starts at 10:00 on the 7th.
        installed = at(2026, 10, 7, 10, 0)
        name = 'ra_expiration_check_job'
        self.assertFalse(self.judge(name, None, installed + timedelta(minutes=5), installed))
        self.assertFalse(self.judge(name, None, at(2026, 10, 8, 4, 34, 59), installed))
        self.assertTrue(self.judge(name, None, at(2026, 10, 8, 4, 35), installed))

    def test_an_old_installation_and_an_unknown_start_are_judged_as_before(self):
        now = at(2026, 10, 7, 10, 5)
        for name in ('ra_expiration_check_job', 'sla_digest', 'weekly_developer_report', 'manual_scan_reconcile'):
            with self.subTest(name=name):
                unknown = health.job_overdue(name, None, now, _Settings(), {})
                self.assertEqual(health.job_overdue(name, None, now, _Settings(), {}, OLD), unknown)
                self.assertTrue(unknown[0])

    def test_a_success_is_judged_without_looking_at_the_installation(self):
        now = at(2026, 10, 7, 4, 35)
        last = at(2026, 10, 6, 3, 5)
        later = at(2026, 10, 7, 4, 0)      # a start later than the slot, as no real installation with runs has
        self.assertTrue(self.judge('ra_expiration_check_job', last, now, later))

    def test_a_weekly_report_waits_for_its_first_slot_after_the_installation(self):
        now = at(2026, 10, 7, 10, 5)
        self.assertFalse(self.judge('weekly_developer_report', None, now, now - timedelta(minutes=5)))
        self.assertTrue(self.judge('weekly_developer_report', None, now + timedelta(days=14), now - timedelta(minutes=5)))

    def test_a_loop_gets_its_cycles_from_the_installation(self):
        installed = at(2026, 10, 7, 10, 0)
        window = timedelta(seconds=health.LOOP_OVERDUE_CYCLES * health.HEARTBEAT_SECONDS)
        name = next(iter(health.HEARTBEAT_JOBS))
        self.assertFalse(self.judge(name, None, installed + window, installed))
        self.assertTrue(self.judge(name, None, installed + window + timedelta(seconds=1), installed))


class _Settings:
    def get(self, key, default=None):
        return default


class AppCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import User, db
            from models.native import NativeAppUser, NativeEnvironment, NativeProduct, NativeProject
            user = User(id='f1-admin', name='Admin', email='f1-admin@example.com')
            user.role, user.locale = 'admin', 'en'
            product = NativeProduct(name='F1 product')
            db.session.add_all([user, product,
                                NativeAppUser(email=user.email, first_name='Admin', last_name='', username=user.id)])
            db.session.flush()
            project = NativeProject(name='f1-project', prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            db.session.add(NativeEnvironment(name='main', product_id=project.id))
            db.session.commit()
            cls.project_id = project.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def page(self, path):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'f1-admin'
        response = client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)


class NewInstallationTest(AppCase):

    def test_no_job_is_overdue_five_minutes_after_the_installation(self):
        # From the start the panel itself reads: a worker's schema can be many minutes old when this test runs.
        now = health._installed_at() + timedelta(minutes=5)
        summary = health.get_scheduled_jobs_health(now=now)
        self.assertEqual([item['job_name'] for item in summary if item['is_overdue']], [])

    def test_jobs_that_never_ran_become_overdue_later(self):
        summary = health.get_scheduled_jobs_health(now=datetime.now(UTC) + timedelta(days=15))
        overdue = {item['job_name'] for item in summary if item['is_overdue']}
        self.assertIn('ra_expiration_check_job', overdue)
        self.assertIn('weekly_developer_report', overdue)

    def test_an_unreadable_history_reads_as_no_start_moment(self):
        with mock.patch.object(health.db.session, 'query', side_effect=RuntimeError('gone')):
            self.assertIsNone(health._installed_at())
        self.assertIsNotNone(health._installed_at())

    def test_the_brief_says_that_discovery_is_unchanged(self):
        html = self.page('/brief')
        self.assertIn('Discovery is unchanged compared to last week.', html)
        self.assertNotIn('Backlog is growing', html)

    def test_the_address_field_is_named_for_the_repository_address(self):
        html = self.page(f'/config/products/{self.project_id}/environments')
        self.assertNotIn('SCM Target', html)
        self.assertNotIn('SCM URI<', html)
        self.assertNotIn('e.g. main', html)
        self.assertEqual(html.count('e.g. https://gitlab.com/group/project'), 2)
        self.assertEqual(html.count('without a branch or file page'), 2)

    def test_intel_data_is_loaded_only_once_there_is_a_row(self):
        from models.native import NativeVulnIntel
        from services.vuln_intel_service import intel_data_loaded
        self.assertFalse(intel_data_loaded(self.db.session))
        self.db.session.add(NativeVulnIntel(cve='CVE-2026-9999', epss_score=0.1, kev_listed=False))
        self.db.session.flush()
        self.assertTrue(intel_data_loaded(self.db.session))


class ThreatBlockTest(unittest.TestCase):

    def setUp(self):
        from flask import Flask
        from flask_babel import Babel
        app = Flask(__name__)
        Babel(app)
        self.ctx = app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)

    def subline(self, **kwargs):
        from services.threat_assessment_service import assess_threat
        finding = {'cve': 'CVE-2026-2000', 'component_name': 'zlib'}
        return assess_threat(classification='sca', finding=finding, **kwargs).subline

    def test_no_data_at_all_is_not_called_a_missing_record(self):
        self.assertIn(NOT_DOWNLOADED, self.subline(intel_data_loaded=lambda: False))

    def test_with_data_the_record_is_what_is_missing(self):
        for kwargs in ({}, {'intel_data_loaded': lambda: True}):
            self.assertIn('CVE-2026-2000 has no EPSS or KEV record in the live feed.', self.subline(**kwargs))

    def test_a_finding_with_a_record_does_not_ask(self):
        from services.threat_intel_service import resolve_intel
        row = SimpleNamespace(epss_score=0.02, kev_listed=False)
        intel = resolve_intel({'cve': 'CVE-2026-2000'}, vuln_intel_map={'CVE-2026-2000': row})
        asked = mock.Mock(return_value=False)
        self.subline(resolved_intel=intel, intel_data_loaded=asked)
        asked.assert_not_called()


class BundledRulesTextTest(unittest.TestCase):

    def setUp(self):
        from flask import Flask
        from flask_babel import Babel
        app = Flask(__name__)
        Babel(app)
        self.ctx = app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)

    def settings(self, mode):
        from services import manual_scan_service as ms
        stored = {'MANUAL_SCAN_DISPATCH_MODE': mode}
        read = lambda key, default=None: stored.get(key, default)
        return ms.ManualScanSettings(service=SimpleNamespace(get=read, get_strict=read))

    def test_only_a_configured_image_can_be_older_than_the_rules(self):
        from services import manual_scan_service as ms
        from services.scan_readiness_service import _semgrep_rules_check
        for mode, warned in (('runner', False), ('direct', True)):
            with self.subTest(mode=mode):
                settings = self.settings(mode)
                option = next(item for item in ms.semgrep_ruleset_options(settings)
                              if item['value'] == ms.SEMGREP_BUNDLED_RULES_PATH)
                row = _semgrep_rules_check(settings)
                for text in (option['description'], row['detail']):
                    self.assertEqual('release 0.8.0 or later' in text, warned, text)
                    self.assertNotIn('exit code 7', text)

    def test_the_short_sentence_names_no_setting_and_no_file(self):
        from services.scan_readiness_service import _semgrep_rules_check
        summary = _semgrep_rules_check(self.settings('runner'))['summary']
        self.assertIn('Java', summary)
        self.assertIn('does not mean the code is clean', summary)
        self.assertIn('Settings › Scans', summary)
        for internal in ('MANUAL_SCAN', 'docs/', 'exit code', 'release'):
            self.assertNotIn(internal, summary)


class ChecklistSentenceTest(AppCase):

    def test_the_checklist_says_the_short_sentence(self):
        from services import scan_readiness_service, setup_checklist
        from services.settings_service import SettingsService
        for key, value in (('MANUAL_SCAN_ENABLED', 'true'), ('MANUAL_SCAN_DISPATCH_MODE', 'runner')):
            self.assertTrue(SettingsService().set(key, value))
        row = {'key': 'semgrep_rules', 'status': 'warning', 'detail': 'Long.', 'remediation': 'Longer.',
               'summary': 'Short.'}
        with mock.patch.object(scan_readiness_service, 'check_readiness', return_value={'checks': [row]}):
            items = {item.key: item for item in setup_checklist.evaluate(self.db.session)}
        self.assertEqual(items['run_scan'].detail, 'Short.')


if __name__ == '__main__':
    unittest.main()
