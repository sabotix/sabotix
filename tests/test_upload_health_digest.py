"""SCANS-10 second half: the daily upload-health digest and the job that sends it.

Sends only when something is new; a reminder after 7 unchanged days while streams stay late; an empty list clears
the state; a failed send keeps it; one claim per day across workers, each part in its own job_run.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

STATE = 'UPLOAD_HEALTH_DIGEST_STATE'


class FakeSettings(dict):
    def get(self, key, default=None):
        value = super().get(key)
        return default if value is None else value

    def set(self, key, value, **_kw):
        self[key] = value


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None).replace(microsecond=0)


class UploadHealthDigestTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
        self.db = db
        for uid, email, role in (('a1', 'admin@d.test', 'admin'), ('s1', 'sec@d.test', 'sec_admin'),
                                 ('d1', 'dev@d.test', 'developer')):
            user = User(id=uid, name=uid, email=email); user.role = role
            db.session.add(user)
        self.portfolio = NativeProduct(name='Digest'); self.hidden = NativeProduct(name='Hidden')
        db.session.add_all([self.portfolio, self.hidden]); db.session.flush()
        self.project = NativeProject(name='dg-api', prod_type_id=self.portfolio.id)
        self.excluded = NativeProject(name='dg-hidden', prod_type_id=self.hidden.id)
        db.session.add_all([self.project, self.excluded]); db.session.flush()
        self.env = NativeEnvironment(name='Nightly', product_id=self.project.id)
        self.excluded_env = NativeEnvironment(name='Nightly', product_id=self.excluded.id)
        db.session.add_all([self.env, self.excluded_env]); db.session.flush()
        self.tool = NativeScanTool(name='Trivy Scan')
        db.session.add(self.tool)
        db.session.commit()
        self.now = _now()
        self.settings = FakeSettings()
        self.sent = []
        # CIH-01 F1 adds a "CI uploads" section (tests/test_cih_01_f1_alerts.py). These tests are about late streams
        # and refusals, and their streams go silent for weeks, which would also turn the pair stale: leave it out.
        patcher = mock.patch('services.ci_upload_health_service.alerts', return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------

    def _nightly(self, days_silent, env=None, title='Base image'):
        from models.native import NativeTest, NativeTestImport
        last = self.now - timedelta(days=days_silent)
        for i in range(12):
            test = NativeTest(environment_id=(env or self.env).id, scan_tool_id=self.tool.id, title=title,
                              service='base', scan_date=date.today())
            self.db.session.add(test); self.db.session.flush()
            self.db.session.add(NativeTestImport(test_id=test.id, status='ok', created=last - timedelta(days=i)))
        self.db.session.commit()

    def _reject(self, at, project_name='dg-api', status=400):
        from services.upload_rejection_service import record_rejection
        self.assertTrue(record_rejection(api_version='v3', endpoint='import', http_status=status,
                                         error_code='missing_fields', token=None,
                                         fields={'project_name': project_name}, now=at))

    def _send(self, recipients, late, rejections, reminder=False):
        self.sent.append({'recipients': recipients, 'late': late, 'rejections': rejections, 'reminder': reminder})
        return True

    def _digest(self, days_later=0, send=None):
        from services.stream_cadence_service import upload_health_digest
        return upload_health_digest(self.db.session, now=self.now + timedelta(days=days_later),
                                    send=send or self._send, settings=self.settings)

    # -- when it sends -------------------------------------------------------

    def test_a_new_late_stream_is_sent_to_admins_then_not_again(self):
        self._nightly(days_silent=4)
        result = self._digest()
        self.assertTrue(result['sent'])
        [mail] = self.sent
        self.assertEqual(sorted(mail['recipients']), ['admin@d.test', 'sec@d.test'])
        self.assertEqual(len(mail['late']), 1)
        self.assertTrue(mail['late'][0]['new'])
        self.assertFalse(mail['reminder'])
        self.assertEqual(self._digest(days_later=1)['reason'], 'unchanged')
        self.assertEqual(len(self.sent), 1)

    def test_an_unchanged_list_is_reminded_after_seven_days(self):
        self._nightly(days_silent=4)
        self._digest()
        self.assertEqual(self._digest(days_later=6)['reason'], 'unchanged')
        result = self._digest(days_later=7)
        self.assertTrue(result['sent'] and result['reminder'])
        self.assertTrue(self.sent[-1]['reminder'])
        self.assertFalse(self.sent[-1]['late'][0]['new'])

    def test_an_empty_list_clears_the_state(self):
        self._nightly(days_silent=4)
        self._digest()
        self.assertTrue(self.settings.get(STATE))
        # Past 30 days the stream leaves the late list (orphan sweep's); nothing else is new.
        self.assertEqual(self._digest(days_later=27)['reason'], 'empty')
        self.assertEqual(self.settings.get(STATE), '')

    def test_a_failed_send_keeps_the_state_and_tries_again(self):
        self._nightly(days_silent=4)
        result = self._digest(send=lambda *a, **k: False)
        self.assertEqual((result['sent'], result['reason']), (False, 'send failed'))
        self.assertIsNone(self.settings.get(STATE))
        self.assertTrue(self._digest(days_later=1)['sent'])

    def test_disabled_sends_nothing(self):
        self._nightly(days_silent=4)
        self.settings['UPLOAD_HEALTH_DIGEST_ENABLED'] = 'false'
        self.assertEqual(self._digest()['reason'], 'disabled')
        self.assertEqual(self.sent, [])

    def test_configured_recipients_replace_the_admins(self):
        self._nightly(days_silent=4)
        self.settings['UPLOAD_HEALTH_DIGEST_RECIPIENTS'] = 'secops@d.test, lead@d.test'
        self._digest()
        self.assertEqual(self.sent[0]['recipients'], ['secops@d.test', 'lead@d.test'])

    def test_a_new_refusal_is_sent_once(self):
        self._reject(self.now - timedelta(hours=2))
        self.assertTrue(self._digest()['sent'])
        [r] = self.sent[0]['rejections']
        self.assertEqual((r['project_name'], r['last'], r['count']), ('dg-api', '400 missing_fields', 1))
        # The same failure again the next day is not new: its fingerprint has an older row.
        self._reject(self.now + timedelta(hours=20))
        self.assertEqual(self._digest(days_later=1)['rejections'], 0)
        self.assertEqual(len(self.sent), 1)

    def test_a_policy_excluded_project_is_not_late(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='EXCLUDED_TYPES', value='Hidden'))
        self.db.session.commit()
        self._nightly(days_silent=4, env=self.excluded_env)
        self.assertEqual(self._digest()['reason'], 'empty')

    def test_the_mail_renders_and_escapes_sent_values(self):
        from flask import render_template
        with self.app.test_request_context():
            html = render_template('email/upload_health_digest.html', reminder=True, dashboard_url='https://x',
                                   site_name='S', late=[{
                                       'project_id': 1, 'project_name': 'p', 'environment_name': 'e',
                                       'label': '<img src=x>', 'tool_name': 't', 'median_hours': 24,
                                       'last_run': self.now, 'cadences': 4.0, 'new': True,
                                       'probably_renamed': True}],
                                   rejections=[{'project_id': None, 'project_name': '<b>x</b>', 'token_name': None,
                                                'api_version': 'v3', 'endpoint': 'import', 'environment': None,
                                                'test_title': None, 'scan_type': None, 'last': '401 auth_invalid',
                                                'count': 3}])
        self.assertIn('Reminder', html)
        self.assertIn('&lt;img src=x&gt;', html)
        self.assertIn('&lt;b&gt;x&lt;/b&gt;', html)
        self.assertIn('probably renamed', html)
        self.assertIn('https://x/metrics/operations?product_id=1', html)

    # -- the daily job ---------------------------------------------------------

    def test_two_workers_one_run_and_both_parts_in_job_health(self):
        from models import ScheduledJobRun
        from services.upload_rejection_service import run_daily
        self._nightly(days_silent=4)
        with mock.patch('services.email_service.send_upload_health_digest', side_effect=self._send):
            self.assertEqual([run_daily(self.db.session), run_daily(self.db.session)], [True, False])
        self.assertEqual(len(self.sent), 1)
        runs = {r.job_name: r.status for r in self.db.session.query(ScheduledJobRun).all()}
        self.assertEqual(runs, {'upload_rejection_prune': 'success', 'upload_health_digest': 'success'})

    def test_a_failing_prune_does_not_stop_the_digest(self):
        from models import ScheduledJobRun
        from services.upload_rejection_service import run_daily
        self._nightly(days_silent=4)
        with mock.patch('services.upload_rejection_service.prune', side_effect=RuntimeError('x')), \
                mock.patch('services.email_service.send_upload_health_digest', side_effect=self._send):
            run_daily(self.db.session)
        runs = {r.job_name: r.status for r in self.db.session.query(ScheduledJobRun).all()}
        self.assertEqual(runs, {'upload_rejection_prune': 'failed', 'upload_health_digest': 'success'})
        self.assertEqual(len(self.sent), 1)

    def test_a_failed_send_is_a_failed_digest_run(self):
        from models import ScheduledJobRun
        from services.upload_rejection_service import run_daily
        self._nightly(days_silent=4)
        with mock.patch('services.email_service.send_upload_health_digest', return_value=False):
            run_daily(self.db.session)
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name='upload_health_digest').one()
        self.assertEqual(run.status, 'failed')

    def test_state_is_json(self):
        self._nightly(days_silent=4)
        self._digest()
        state = json.loads(self.settings[STATE])
        self.assertEqual(set(state), {'late', 'rejections', 'sent_at'})


if __name__ == '__main__':
    unittest.main()
