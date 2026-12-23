"""LOGIN-05: the callback failure counters, the log level of Keycloak's answers, the `login_probe` job's claim and
Job Health record, and the Sign-in card on Job Health.

The probe's own assertions and the smoke script are in tests/test_login_probe.py; its fake Keycloak is reused here.
The app's shared cache is replaced by `MemoryCache` so the counters and the last probe result are this test's own.
Plan: internal plan LOGIN-05.
"""
import logging
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402
from tests.test_login_probe import FakeHttp, keycloak  # noqa: E402

NOW = datetime(2026, 10, 5, 9, 12, tzinfo=timezone.utc)


class MemoryCache:
    """The parts of Flask-Caching's interface the app uses, in a dict; remembers each write's timeout."""

    def __init__(self, fail=False):
        self.values, self.timeouts, self.fail = {}, {}, fail
        #: With `fail`, only keys with these prefixes fail (None: every key).
        self.fail_prefixes = None

    def _check(self, *keys):
        if self.fail and (self.fail_prefixes is None
                          or any(key.startswith(self.fail_prefixes) for key in keys)):
            raise ConnectionError('cache down')

    def get(self, key):
        self._check(key)
        return self.values.get(key)

    def get_many(self, *keys):
        self._check(*keys)
        return [self.values.get(key) for key in keys]

    def set(self, key, value, timeout=None):
        self._check(key)
        self.values[key], self.timeouts[key] = value, timeout
        return True

    def delete(self, key):
        self.values.pop(key, None)
        return True

    def delete_many(self, *keys):
        for key in keys:
            self.values.pop(key, None)
        return True


class FakePipeline:
    def __init__(self, client):
        self.client, self.ops = client, []

    def incr(self, name):
        self.ops.append(('incr', name))

    def expire(self, name, seconds):
        self.ops.append(('expire', name, seconds))

    def execute(self):
        self.client.executed.append(self.ops)


class FakeRedisBackend:
    def __init__(self):
        self.executed = []
        self._write_client = self

    def pipeline(self):
        return FakePipeline(self)

    def _get_prefix(self):
        return 'flask_cache_'


class CounterTestCase(unittest.TestCase):

    def test_each_failure_increments_its_class_and_hour_with_a_48_hour_ttl(self):
        from services import login_signals as signals
        cache = MemoryCache()
        signals.count_callback_failure('access_denied', now=NOW, cache=cache)
        signals.count_callback_failure('access_denied', now=NOW, cache=cache)
        signals.count_callback_failure('state', now=NOW, cache=cache)
        self.assertEqual(cache.values, {'auth:callback_fail:access_denied:2026100509': 2,
                                        'auth:callback_fail:state:2026100509': 1})
        self.assertEqual(set(cache.timeouts.values()), {48 * 3600})

    def test_an_unknown_class_counts_as_exception(self):
        from services import login_signals as signals
        cache = MemoryCache()
        signals.count_callback_failure('made-up<by-anyone>', now=NOW, cache=cache)
        self.assertEqual(list(cache.values), ['auth:callback_fail:exception:2026100509'])

    def test_valkey_gets_one_atomic_incr_and_the_ttl(self):
        from services import login_signals as signals
        backend = FakeRedisBackend()
        signals.count_callback_failure('expired', now=NOW, cache=MagicMock(cache=backend))
        name = 'flask_cache_auth:callback_fail:expired:2026100509'
        self.assertEqual(backend.executed, [[('incr', name), ('expire', name, 48 * 3600)]])

    def test_a_cache_failure_never_raises(self):
        from services import login_signals as signals
        with self.assertLogs('services.login_signals', level='WARNING'):
            signals.count_callback_failure('state', now=NOW, cache=MemoryCache(fail=True))
        self.assertIsNone(signals.callback_failures(now=NOW, cache=MemoryCache(fail=True)))

    def test_the_window_is_this_hour_and_the_23_before_it(self):
        from services import login_signals as signals
        cache = MemoryCache()
        for hours_ago, cls in ((0, 'access_denied'), (0, 'access_denied'), (23, 'state'), (24, 'state'),
                               (30, 'exception')):
            signals.count_callback_failure(cls, now=NOW - timedelta(hours=hours_ago), cache=cache)
        counts = signals.callback_failures(now=NOW, cache=cache)
        self.assertEqual(counts, {'state': 1, 'access_denied': 2, 'expired': 0, 'provider_error': 0,
                                  'oauth_error': 0, 'exception': 0})

    def test_the_probe_runs_every_15_minutes_on_the_timetable(self):
        from services import login_probe, schedule
        self.assertEqual(login_probe.LOGIN_PROBE_INTERVAL_MINUTES, 15)
        self.assertEqual(schedule.cadence('login_probe_job'), login_probe.LOGIN_PROBE_INTERVAL_MINUTES * 60)

    def test_the_probe_checks_aliases_as_the_setting_does(self):
        from services import login_probe
        from services.setting_registry import IDP_ALIAS
        self.assertEqual(login_probe._ALIAS.pattern, IDP_ALIAS.pattern)


class _AppBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.cache = MemoryCache()
        self.app.config["CACHE"] = self.cache
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def counted(self):
        return {key.split(':')[2]: value for key, value in self.cache.values.items()
                if key.startswith('auth:callback_fail:')}


class CallbackCounterTestCase(_AppBase):

    def setUp(self):
        super().setUp()
        from flask import redirect as flask_redirect
        self.oauth = MagicMock()
        self.oauth.keycloak.authorize_redirect.side_effect = (
            lambda uri, **kw: flask_redirect("https://sign-in.example/auth?" + urlencode(kw)))
        self.patcher = patch("routes.auth.oauth", self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        super().tearDown()

    def callback_raising(self, exc):
        self.oauth.keycloak.authorize_access_token.side_effect = exc
        res = self.client.get("/auth/callback")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], "/auth/login")

    def test_each_page_state_is_counted_by_its_class(self):
        import requests
        from authlib.integrations.base_client.errors import MismatchingStateError, OAuthError
        self.callback_raising(OAuthError("access_denied", "x"))
        self.callback_raising(MismatchingStateError())
        self.callback_raising(OAuthError("invalid_grant", "x"))
        self.callback_raising(OAuthError("login_required", "x"))
        self.callback_raising(OAuthError("unsupported_response_type", "x"))
        self.callback_raising(requests.ConnectionError("refused"))
        self.assertEqual(self.counted(), {'access_denied': 1, 'state': 1, 'expired': 1, 'provider_error': 1,
                                          'oauth_error': 1, 'exception': 1})

    def test_keycloak_answers_are_warnings_with_a_reference_not_errors(self):
        from authlib.integrations.base_client.errors import OAuthError
        for code in ('login_required', 'interaction_required', 'server_error'):
            with self.subTest(code=code):
                with self.assertLogs('routes.auth', level='WARNING') as logs:
                    self.callback_raising(OAuthError(code, "desc"))
                self.assertEqual([r.levelno for r in logs.records], [logging.WARNING])
                self.assertIn('correlation_id=', logs.output[0])
                html = self.client.get("/auth/login").get_data(as_text=True)
                self.assertRegex(html, r"LOGIN-[0-9a-f]{12}", 'the page still quotes the reference')

    def test_an_unknown_oauth_error_stays_an_error(self):
        from authlib.integrations.base_client.errors import OAuthError
        with self.assertLogs('routes.auth', level='WARNING') as logs:
            self.callback_raising(OAuthError("unauthorized_client", "desc"))
        self.assertEqual([r.levelno for r in logs.records], [logging.ERROR])

    def test_a_cache_failure_never_breaks_the_callback(self):
        from authlib.integrations.base_client.errors import OAuthError
        self.cache.fail = True
        self.callback_raising(OAuthError("access_denied", "x"))
        self.cache.fail = False
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("login_notice"), {"state": "access_denied"})


class _Configured(_AppBase):

    def configure(self, client_id='dash', alias='gitlab'):
        from services.settings_service import SettingsService
        settings = SettingsService()
        settings.set('KEYCLOAK_URL', 'https://sso.example/auth')
        settings.set('KEYCLOAK_REALM', 'acme')
        settings.set('KEYCLOAK_CLIENT_ID', client_id)
        settings.set('DASHBOARD_URL', 'https://dash.example')
        settings.set('KEYCLOAK_IDP_HINT', alias)


class ProbeJobTestCase(_Configured):

    def runs(self):
        from models import ScheduledJobRun, db
        db.session.expire_all()
        return db.session.query(ScheduledJobRun).filter_by(job_name='login_probe').order_by(ScheduledJobRun.id).all()

    def test_a_second_run_in_the_same_window_does_nothing(self):
        from services.login_probe import last_result, run_login_probe_job
        self.configure()
        http = keycloak(FakeHttp())
        first = run_login_probe_job(self.app, now=NOW, http=http)
        self.assertTrue(first.ok, first.failures)
        calls = len(http.calls)
        self.assertEqual(calls, 5)
        self.assertIsNone(run_login_probe_job(self.app, now=NOW + timedelta(minutes=5), http=http))
        self.assertEqual(len(http.calls), calls, 'the second run asked nothing')
        self.assertEqual([run.status for run in self.runs()], ['success'])
        self.assertEqual(last_result(cache=self.cache), first)
        # The next window runs again.
        self.assertIsNotNone(run_login_probe_job(self.app, now=NOW + timedelta(minutes=15), http=http))
        self.assertEqual(len(self.runs()), 2)

    def test_a_failed_assertion_is_the_runs_error(self):
        from services.login_probe import last_result, run_login_probe_job
        self.configure()
        result = run_login_probe_job(self.app, now=NOW, http=keycloak(FakeHttp(), providers=('GitLab',)))
        self.assertFalse(result.ok)
        (run,) = self.runs()
        self.assertEqual(run.status, 'failed')
        self.assertTrue(run.error.startswith('Sign-in probe failed: '), run.error)
        self.assertIn("alias 'gitlab' is not redirected to its broker", run.error)
        self.assertEqual(last_result(cache=self.cache).failures, result.failures)

    def test_without_a_keycloak_client_nothing_runs_and_nothing_is_overdue(self):
        from models import ScheduledJobClaim, db
        from services.job_health_service import job_overdue
        from services.login_probe import run_login_probe_job
        from services.settings_service import SettingsService
        http = FakeHttp()
        self.assertIsNone(run_login_probe_job(self.app, now=NOW, http=http))
        self.assertEqual(http.calls, [])
        self.assertEqual(self.runs(), [])
        self.assertIsNone(db.session.get(ScheduledJobClaim, 'login_probe'))
        self.assertEqual(job_overdue('login_probe', None, NOW, SettingsService()), (False, None))
        self.configure()
        self.assertTrue(job_overdue('login_probe', None, NOW, SettingsService())[0])


class SignInCardTestCase(_Configured):

    def setUp(self):
        super().setUp()
        from models import User, db
        self.admin = User(id="admin-l05", name="Admin", email="admin-l05@example.com")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def audit(self, action, ago):
        from models import AuditLog, db
        moment = (datetime.now(timezone.utc) - ago).replace(tzinfo=None)
        db.session.add(AuditLog(user_name='u', user_email='u@example.com', user_role='user', action=action,
                                timestamp=moment))
        db.session.commit()
        return moment

    def page(self):
        res = self.client.get('/config/job-health')
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def test_the_card_shows_sign_ins_failures_the_alias_and_the_last_probe(self):
        from services import login_signals as signals
        from services.login_probe import run_login_probe_job
        self.configure()
        self.audit('login', timedelta(hours=1))
        self.audit('login', timedelta(hours=2))
        self.audit('login', timedelta(hours=30))
        self.audit('login_blocked', timedelta(hours=3))
        self.audit('logout', timedelta(hours=1))
        now = datetime.now(timezone.utc)
        for cls in ('access_denied', 'access_denied', 'state'):
            signals.count_callback_failure(cls, now=now, cache=self.cache)
        signals.count_callback_failure('exception', now=now - timedelta(hours=30), cache=self.cache)
        run_login_probe_job(self.app, now=now, http=keycloak(FakeHttp(), providers=('GitLab',)))

        html = self.page()
        self.assertIn('data-sign-in-health="failed"', html)
        self.assertIn('Sign-in probe failed', html)
        self.assertIn('is not redirected to its broker', html)
        self.assertIn('data-sign-in-probe-warnings', html)
        self.assertIn('data-sign-in-alias="gitlab"', html)
        self.assertIn('Successful sign-ins in the last 24 hours: 2', html)
        self.assertIn('refused for a deactivated account: 1', html)
        self.assertIn('data-sign-in-failures="3"', html)
        self.assertIn('Failed sign-in callbacks in the last 24 hours: 3', html)
        self.assertIn('data-sign-in-failure-class="access_denied">Cancelled or declined: 2', html)
        self.assertIn('data-sign-in-failure-class="state">State missing or not ours: 1', html)
        self.assertNotIn('data-sign-in-failure-class="exception"', html)

    def test_a_quiet_install_without_a_probe(self):
        self.configure(alias='none')
        last = self.audit('login', timedelta(days=3))
        html = self.page()
        self.assertIn('data-sign-in-health="unknown"', html)
        self.assertIn('No probe result yet', html)
        self.assertIn('Continue sends no identity provider hint', html)
        self.assertIn('Successful sign-ins in the last 24 hours: 0', html)
        self.assertIn(f"last one {last.strftime('%Y-%m-%d %H:%M:%S')} UTC", html)
        self.assertIn('No failed sign-in callbacks in the last 24 hours.', html)

    def test_the_last_sign_in_is_looked_up_only_within_the_lookback(self):
        from models import db
        from services import login_signals as signals
        self.audit('login', timedelta(days=signals.LAST_LOGIN_LOOKBACK_DAYS + 1))
        self.assertEqual(signals.sign_in_counts(db.session),
                         {'logins': 0, 'blocked': 0, 'last_login': None})
        recent = self.audit('login', timedelta(days=2))
        self.assertEqual(signals.sign_in_counts(db.session)['last_login'], recent.replace(tzinfo=timezone.utc))

    def test_an_unreadable_cache_leaves_the_page_drawn(self):
        # Only the card's keys fail: the branding context of every page does not survive a failing cache today.
        self.configure()
        self.cache.fail, self.cache.fail_prefixes = True, ('auth:callback_fail:', 'login_probe:')
        try:
            html = self.page()
        finally:
            self.cache.fail = False
        self.assertIn('Callback failures could not be read from the shared cache.', html)
        self.assertIn('data-sign-in-health="unknown"', html)


if __name__ == '__main__':
    unittest.main()
