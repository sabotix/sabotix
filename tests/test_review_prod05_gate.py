"""Review of PROD-05 (branch cloud/prod-05-trial-licence): findings about the locked installation.

Each test here fails on the reviewed commit and passes once its finding is fixed. They only read production code.
See cloud/review-prod05/REPORT.md for the findings.

Fake credentials: none are used. Licences are signed by a key the test makes itself (tests/intel_feed_support.py).
"""
import os
import sys
import threading
import unittest
from datetime import timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_gate, licence_keys, licence_service as ls
from tests import pg_support
from tests.intel_feed_support import FeedSigner, LicenceBuilder
from tests.prod_05_support import Prod05Case, now


def _build_with_scheduler():
    """create_app() with the scheduler taken (file lock mocked), the scheduler itself never started and the startup
    threads recorded, not run (the pattern of tests/test_ops_03_boot_catchup.py)."""
    recorded = []
    with mock.patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '',
                                      'REDIS_URL': ''}), \
            mock.patch('fcntl.lockf'), mock.patch('flask_apscheduler.APScheduler.start'), \
            mock.patch.object(threading.Thread, 'start', lambda thread: recorded.append(thread)):
        from app import create_app
        app = create_app()
    app.config['TESTING'] = True
    return app, recorded


class StartupThreadsTestCase(Prod05Case):
    """R1: the threads the scheduler's registration starts at every boot call the job bodies directly."""

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        cls.app, cls.startup_threads = _build_with_scheduler()
        from services.migration_service import run_migrations
        with cls.app.app_context():
            run_migrations(cls.app)

    def _target(self, name):
        for thread in self.startup_threads:
            target = getattr(thread, '_target', None)
            if getattr(target, '__name__', '') == name:
                return target
        self.fail(f'the registration started no thread named {name}: {[t._target for t in self.startup_threads]}')

    def _run_locked(self, name):
        self.flag()
        self.put_in_state('not_installed')
        self.assertIsNotNone(licence_gate.locked(self.db.session), 'the installation must be locked for this test')
        claims = mock.Mock(return_value=False)
        with mock.patch('services.job_claim_service.claim_time_window', claims), \
                mock.patch('app.STARTUP_ISSUE_SYNC_DELAY_SECONDS', 0), \
                mock.patch('time.sleep', lambda seconds: None):
            self._target(name)()
        return claims

    def test_the_startup_issue_sync_does_not_run_on_a_locked_installation(self):
        """A pod that boots locked still starts the issue sync (tracker reads, and close/reopen writes to the
        customer's trackers) because `delayed_issue_sync` calls `_run_issue_sync` without `gated_job`. The scheduled
        run of the same job is held back."""
        claims = self._run_locked('delayed_issue_sync')
        self.assertEqual(claims.call_count, 0, 'the startup issue sync took its claim on a locked installation')

    def test_the_startup_keycloak_sync_does_not_run_on_a_locked_installation(self):
        claims = self._run_locked('delayed_keycloak_sync')
        self.assertEqual(claims.call_count, 0, 'the startup Keycloak sync took its claim on a locked installation')

    def test_the_startup_renovate_refresh_does_not_run_on_a_locked_installation(self):
        """The third startup thread: it reads the customer's SCM hosts when the refresh switch is on."""
        from routes.renovate import RENOVATE_REFRESH_SETTING
        self.app.config['SETTINGS_SERVICE'].set(RENOVATE_REFRESH_SETTING, 'true')
        self.db.session.commit()
        claims = self._run_locked('delayed_renovate_refresh')
        self.assertEqual(claims.call_count, 0, 'the startup Renovate refresh took its claim on a locked installation')


class ReissuedLicenceTestCase(Prod05Case):
    """R3: a licence re-signed with another key keeps its id and issued_at; the installed one no longer verifies."""

    def test_a_resigned_licence_replaces_one_whose_key_was_revoked(self):
        self.flag()
        builder = LicenceBuilder()
        self.install(builder)
        self.assertEqual(ls.licence_status(self.db.session)['status'], 'active')
        # The release that follows revokes the key the installed licence was signed with and trusts a new one.
        new_signer = FeedSigner()
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (new_signer.key,)):
            ls.invalidate_cache()
            self.assertEqual(ls.licence_status(self.db.session)['status'], 'invalid')
            self.assertIsNotNone(licence_gate.locked(self.db.session))
            # The issuer signs the very same licence (same id, same issued_at) with the new key.
            result = ls.install_licence(builder.file(new_signer), source='feed_service',
                                        actor=__import__('utils.audit', fromlist=['system_actor']).system_actor('t'))
            ls.invalidate_cache()
            self.assertEqual(result.status, ls.INSTALLED,
                             'the installed licence is invalid, so the same licence under a valid key is not "unchanged"')
            self.assertEqual(ls.licence_status(self.db.session)['status'], 'active')


class UnpaidRecoveryTestCase(Prod05Case):
    """R2: an `inactive` (402) installation cannot be opened by installing a newer licence."""

    def test_installing_a_newer_licence_opens_an_inactive_installation(self):
        self.flag()
        self.put_in_state('inactive')
        self.assertIsNotNone(licence_gate.locked(self.db.session))
        self.install(licence_id='LIC-2026-0008', issued_at=now() + timedelta(seconds=1))
        self.assertIsNone(licence_gate.locked(self.db.session),
                          'a renewed licence was installed and the installation is still locked (the 402 verdict stays '
                          'until a feed run gets a 200, and no locked page can start one)')

    def test_the_licence_page_upload_opens_an_inactive_installation(self):
        self.flag()
        self.put_in_state('inactive')
        builder = LicenceBuilder(licence_id='LIC-2026-0008', issued_at=now() + timedelta(seconds=1))
        client = self.client_for('admin')
        import io
        response = client.post('/licence/upload', data={'licence_file': (io.BytesIO(builder.file(self.licence_signer)),
                                                                          'renewed.secops-licence')},
                               content_type='multipart/form-data')
        self.assertIn(response.status_code, (302, 303))
        self.assertIsNone(licence_gate.locked(self.db.session))
        self.assertEqual(client.get('/profile/').status_code, 200)


if __name__ == '__main__':
    unittest.main()
