"""SET-05 (2): one reading of an on/off setting.

Before, the code had eight: `SIEM_ENABLED` counted only '1', `SCAN_STREAM_*`
only 'true', `AI_FP_AUTO_APPLY_ENABLED` anything but '0'/'false'/'False' (so
'off' was on), and `MANUAL_SCAN_ENABLED` was 'true'-only (case-sensitive) in the
permission check but '1'/'true'/'yes'/'on' in the scan service. Now every reader
goes through `parse_bool`; a key's default and its "unreadable" answer are kept.

A stored value that changes meaning is reported at boot, never rewritten
(`services/settings_meaning_check.py`).
"""
import ast
import os
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent


class FakeSettings:
    def __init__(self, **values):
        self.values = values

    def get(self, key, default=None):
        value = self.values.get(key)
        return default if value is None else value


class ParseBoolTest(unittest.TestCase):

    def test_values(self):
        from services.settings_service import parse_bool
        for value in ('1', 'true', 'True', ' TRUE ', 'yes', 'on', 'On', True):
            with self.subTest(value=value):
                self.assertTrue(parse_bool(value, False))
        for value in ('0', 'false', 'False', ' FALSE ', 'no', 'off', 'OFF', False):
            with self.subTest(value=value):
                self.assertFalse(parse_bool(value, True))
        for value in (None, '', '   ', 'maybe', 'enabled'):
            with self.subTest(value=value):
                self.assertTrue(parse_bool(value, True))
                self.assertFalse(parse_bool(value, False))

    def test_unrecognised_value_is_logged_without_the_value(self):
        from services.settings_service import parse_bool
        with self.assertLogs('services.settings_service', level='WARNING') as logs:
            parse_bool('s3cr3t-looking-value', False, key='SOME_FLAG_SET05')
        joined = '\n'.join(logs.output)
        self.assertIn('SOME_FLAG_SET05', joined)
        self.assertNotIn('s3cr3t-looking-value', joined)


class ReaderBehaviourTest(unittest.TestCase):
    """One reader per old rule; each failed before SET-05."""

    def test_ai_fp_auto_apply_off_means_off(self):             # R1: 'off' was on
        from services.ai_review_service import get_auto_fp_gate_status
        for value in ('off', 'FALSE', 'no', ''):
            with self.subTest(value=value):
                gate = get_auto_fp_gate_status(None, None, FakeSettings(AI_FP_AUTO_APPLY_ENABLED=value))
                self.assertEqual(gate['reason'], 'Automatic FP application is disabled.')

    def test_siem_true_means_on(self):                           # R3: only '1' was on
        import services.siem_service as siem
        fake_app = SimpleNamespace(config={'SETTINGS_SERVICE': FakeSettings(SIEM_ENABLED='true',
                                                                             SIEM_HOST='127.0.0.1')})
        with patch.object(siem, 'SiemService') as service, patch.object(siem, '_siem', None):
            siem.init_siem(fake_app)
            service.assert_called_once()

    def test_grading_yes_means_on(self):                         # R8: only '1'/'true'
        from services.findings_service import FindingsService
        grade, _css = FindingsService.calculate_security_grade(
            {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}, grading_settings={'GRADING_ENABLED': 'yes'})
        self.assertNotEqual(grade, '—')

    def test_allow_fallbacks_off_means_off_and_empty_is_not_sent(self):   # R1 via routing dict
        from services import ai_review_service as ai

        def provider_sent(value):
            with patch.object(ai.requests, 'post') as post:
                post.return_value.status_code = 500
                post.return_value.text = 'stop here'
                try:
                    ai._call_openrouter('p', 'k', 'm', routing_config={'allow_fallbacks': value})
                except Exception:
                    pass
            return post.call_args.kwargs['json'].get('provider', {})
        self.assertIs(provider_sent('off')['allow_fallbacks'], False)
        self.assertIs(provider_sent('1')['allow_fallbacks'], True)
        self.assertNotIn('allow_fallbacks', provider_sent(''))


class DatabaseReadersTest(unittest.TestCase):
    """Readers that go through SettingsService against the database."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from models import db, User
            db.create_all()
            admin = User(id='admin_set05b', name='Admin SET05B', email='admin_set05b@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        self._written = []

    def tearDown(self):
        from models import SystemSetting, db
        with self.app.app_context():
            for key in self._written:
                row = db.session.get(SystemSetting, key)
                if row is not None:
                    db.session.delete(row)
            db.session.commit()
            db.session.remove()

    def _set(self, **values):
        from models import SystemSetting, db
        with self.app.app_context():
            for key, value in values.items():
                row = db.session.get(SystemSetting, key)
                if row is None:
                    db.session.add(SystemSetting(key=key, value=value))
                else:
                    row.value = value
                self._written.append(key)
            db.session.commit()
            db.session.remove()

    def test_import_ordering_zero_means_off(self):              # R7: anything but 'false' was on
        from services.import_service import ImportService
        self._set(IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE='0', IMPORT_V3_ARRIVAL_ORDERING='no')
        with self.app.app_context():
            self.assertFalse(ImportService._strict_run_ordering_required())
            self.assertFalse(ImportService._v3_arrival_ordering_enabled())

    def test_import_ordering_fail_safes_are_kept(self):
        from services.import_service import ImportService
        with self.app.app_context(), patch('services.settings_service.SettingsService.get',
                                           side_effect=RuntimeError('unreadable')):
            self.assertTrue(ImportService._strict_run_ordering_required())    # unreadable: strict
            self.assertFalse(ImportService._v3_arrival_ordering_enabled())    # unreadable: strict

    def test_manual_scan_permission_agrees_with_the_scan_service(self):   # R6 vs R4
        from services.manual_scan_service import get_settings
        self._set(MANUAL_SCAN_ENABLED='1')
        with self.app.test_request_context():
            self.assertTrue(get_settings().enabled)
            from services.settings_service import SettingsService
            self.assertTrue(SettingsService().get_bool('MANUAL_SCAN_ENABLED', False))
        source = (ROOT / 'services' / 'action_capability_service.py').read_text()
        self.assertNotIn("settings.get('MANUAL_SCAN_ENABLED') != 'true'", source)

    def test_settings_page_shows_what_the_code_reads(self):
        self._set(AI_REVIEW_ENABLED='yes', CUSTOM_OPENAI_ENABLED='off')
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'admin_set05b'
            sess['_fresh'] = True
        html = client.get('/config/settings/ai-review').get_data(as_text=True)

        def selected(key):
            block = re.search(r'<select name="%s".*?</select>' % key, html, re.S).group(0)
            return re.search(r'<option value="(\d)"\s+selected', block).group(1)
        self.assertEqual(selected('AI_REVIEW_ENABLED'), '1')
        self.assertEqual(selected('CUSTOM_OPENAI_ENABLED'), '0')

    def test_meaning_check_names_changed_keys_only(self):
        from services.settings_meaning_check import find_changed_meanings
        self._set(SIEM_ENABLED='TRUE', SCAN_STREAM_AUTO_CLOSE_ENABLED='1',
                  AI_FP_AUTO_APPLY_ENABLED='1', NO_FIX_AUTO_RA_ENABLED='false')
        with self.app.app_context():
            changed = {label: (old, new) for label, old, new in
                       find_changed_meanings(self.app.config['SETTINGS_SERVICE'])}
        self.assertEqual(changed.get('SIEM_ENABLED'), ('off', 'on'))
        self.assertEqual(changed.get('SCAN_STREAM_AUTO_CLOSE_ENABLED'), ('off', 'on'))
        self.assertNotIn('AI_FP_AUTO_APPLY_ENABLED', changed)
        self.assertNotIn('NO_FIX_AUTO_RA_ENABLED', changed)

    def test_values_written_by_the_application_keep_their_meaning(self):
        from services.settings_meaning_check import find_changed_meanings
        written = {  # what the settings page, the Threat Intel page and the seeds write
            'AI_FP_AUTO_APPLY_ENABLED': '0', 'AI_REVIEW_ENABLED': '1', 'CUSTOM_OPENAI_ENABLED': '0',
            'OPENROUTER_ENABLED': '1', 'GRADING_ENABLED': 'True',
            'OPENROUTER_PROVIDER_ALLOW_FALLBACKS': '0', 'MAIL_USE_TLS': 'true', 'MANUAL_SCAN_ENABLED': 'true',
            'NO_FIX_AUTO_RA_ENABLED': 'true',
            'VULN_INTEL_AUTO_FETCH_ENABLED': 'false', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED': 'true',
            'ENABLE_DEV_REPORTS': 'false', 'APP_MODE': 'development',
        }
        self._set(**written)
        with self.app.app_context():
            self.assertEqual(find_changed_meanings(self.app.config['SETTINGS_SERVICE']), [])

    def test_meaning_check_records_a_failed_run_without_values(self):
        from models import db
        from models.dashboard import ScheduledJobRun
        from services.job_health_service import get_scheduled_jobs_health
        from services.settings_meaning_check import JOB_NAME, run_settings_meaning_check
        self._set(SIEM_ENABLED='TRUE')
        with self.app.app_context():
            run_settings_meaning_check(self.app.config['SETTINGS_SERVICE'])
            run = (db.session.query(ScheduledJobRun).filter_by(job_name=JOB_NAME)
                   .order_by(ScheduledJobRun.id.desc()).first())
            self.assertEqual(run.status, 'failed')
            self.assertIn('SIEM_ENABLED off→on', run.error)
            self.assertNotIn('TRUE', run.error)
            health = next(h for h in get_scheduled_jobs_health() if h['job_name'] == JOB_NAME)
            self.assertFalse(health['is_overdue'])
            db.session.remove()


class OneReaderGuardTest(unittest.TestCase):
    """Every on/off key is read through parse_bool / get_bool / _get_bool."""

    BOOL_KEYS = {
        'AI_FP_AUTO_APPLY_ENABLED', 'AI_REVIEW_REQUIRE_SCANNED_COMMIT', 'CUSTOM_OPENAI_ENABLED',
        'OPENROUTER_ENABLED', 'AI_REVIEW_ENABLED', 'SIEM_ENABLED',
        'AI_REVIEW_LOG_PROMPTS', 'MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_BUILD_SCA_ENABLED',
        'MANUAL_SCAN_IMAGE_SCAN_ENABLED',   # AIR-06: the two scanner OFFLINE switches are gone
        'ENABLE_DEV_REPORTS', 'MAIL_USE_TLS', 'NO_FIX_AUTO_RA_ENABLED',
        'NO_FIX_LEGACY_REVALIDATION_ENABLED', 'NO_FIX_TRUST_LOCAL_ADVISORY_RANGES',
        'SCAN_STREAM_AUTO_ADOPT_ENABLED', 'SCAN_STREAM_AUTO_CLOSE_ENABLED', 'VULN_INTEL_AUTO_FETCH_ENABLED',
        'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE',
        'IMPORT_V3_ARRIVAL_ORDERING', 'GRADING_ENABLED', 'OPENROUTER_PROVIDER_ALLOW_FALLBACKS',
    }
    BOOL_READERS = {'parse_bool', 'get_bool', '_get_bool'}
    # Raw on purpose: part of the AI answer cache key (the stored string, not its meaning),
    # the SMTP value handed to a parser a few lines later, and the routing dict parsed at use.
    ALLOWED = {
        ('services/ai_review_service.py', 'OPENROUTER_ENABLED'),
        ('services/ai_review_service.py', 'CUSTOM_OPENAI_ENABLED'),
        ('services/ai_review_service.py', 'OPENROUTER_PROVIDER_ALLOW_FALLBACKS'),
        ('services/report_service.py', 'MAIL_USE_TLS'),
        ('routes/config.py', 'MAIL_USE_TLS'),
        ('services/findings_service.py', 'GRADING_ENABLED'),
    }
    SKIP = {'services/migration_service.py', 'services/settings_meaning_check.py'}

    def test_no_ad_hoc_reading(self):
        offenders = []
        files = [ROOT / 'app.py'] + sorted((ROOT / 'routes').glob('*.py')) + sorted((ROOT / 'services').rglob('*.py'))
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            if rel in self.SKIP:
                continue
            tree = ast.parse(path.read_text())
            for parent in ast.walk(tree):
                for child in ast.iter_child_nodes(parent):
                    child._parent = parent
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
                        and node.args[0].value in self.BOOL_KEYS):
                    continue
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', '')
                if name in self.BOOL_READERS or name not in ('get', '_get', 'setting'):
                    continue
                key = node.args[0].value
                if (rel, key) in self.ALLOWED:
                    continue
                up, wrapped = node, False
                while hasattr(up, '_parent') and not isinstance(up, ast.stmt):
                    up = up._parent
                    if isinstance(up, ast.Call):
                        f = up.func
                        if (f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')) in self.BOOL_READERS:
                            wrapped = True
                            break
                if not wrapped:
                    offenders.append(f'{rel}:{node.lineno} {key}')
        self.assertEqual(offenders, [])


if __name__ == '__main__':
    unittest.main()
