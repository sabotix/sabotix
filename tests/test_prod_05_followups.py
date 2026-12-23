"""PROD-05 follow-ups (internal plan PROD-05; review internal review evidence PROD-05).

- L1: a report delivered while the installation is locked ends its manual scan as `dead_letter` (the report is not
  kept, the slot is released, the credential revoked) after the callback's own credential check; with the flag unset or
  an active licence the callback imports as before; a missing credential is the view's 401 and a licence that cannot be
  read the 503, both without touching the job.
- L3: an AI review count given back drops the cached "limit reached" answer at once.
- L5: the licence page says how long a review the limit stopped is taken again.

The URL-map sweep over more states and without a sign-in (L4) is in tests/test_prod_05_gate.py.
"""
import hashlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanReport, ManualScanTask
from models.native import NativeTestImport
from services import licence_gate, licence_keys, licence_service as ls
from services import manual_scan_callback_service as callback_service
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests.intel_feed_support import FeedSigner, LicenceBuilder
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase
from tests.prod_05_support import Prod05Case


class CallbackWhileLockedTestCase(ManualScanTestBase):
    """Review L1 (plan section 8.3): the scan callback of a locked installation."""

    def setUp(self):
        super().setUp()
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop(ls.REQUIRED_ENV, None)
        self.signer = FeedSigner()
        keys = mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.signer.key,))
        keys.start()
        self.addCleanup(keys.stop)
        ls.invalidate_cache()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.job = self.enqueue(scope_paths='services/api')
        result = runner.dispatch_job(db.session, self.job, k8s_client=self.k8s_client(self.transport))
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]
        self.status_before = self.job.status

    def _token(self):
        return self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']

    def _post(self, token=None):
        fields = {'attempt': self.task.attempt, 'report_kind': 'trivy_report', 'exit_code': 0,
                  'checksum_sha256': hashlib.sha256(TRIVY_REPORT).hexdigest()}
        return self.client.post(self.report_url(self.job.id, self.task.id),
                                data=self.multipart(TRIVY_REPORT, **fields),
                                headers={'Authorization': f'Bearer {token or self._token()}'},
                                content_type='multipart/form-data')

    def _install(self):
        from utils.audit import system_actor
        ls.install_licence(LicenceBuilder().file(self.signer), source='upload', actor=system_actor('prod05-tests'))
        ls.invalidate_cache()

    def _reload(self):
        db.session.expire_all()
        return db.session.get(type(self.job), self.job.id)

    def test_the_flag_unset_imports_as_before(self):
        response = self._post()
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self._reload().status, ms.SUCCEEDED)

    def test_an_active_licence_imports_as_before(self):
        os.environ[ls.REQUIRED_ENV] = 'true'
        self._install()
        self.assertIsNone(licence_gate.locked(db.session))
        response = self._post()
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self._reload().status, ms.SUCCEEDED)

    def test_a_locked_installation_ends_the_job_as_dead_letter_and_keeps_no_report(self):
        os.environ[ls.REQUIRED_ENV] = 'true'
        token = self._token()
        response = self._post(token)
        self.assertEqual(response.status_code, 403, response.get_data(as_text=True))
        body = response.get_json()
        self.assertEqual((body['error'], body['reason']), ('licence_not_valid', ls.NOT_INSTALLED))

        job = self._reload()
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertIsNotNone(job.finished_at)
        self.assertEqual(job.error_i18n['msgid'], callback_service.LICENCE_DEAD_LETTER)
        self.assertIn('no valid licence', job.error)
        task = db.session.get(ManualScanTask, self.task.id)
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(task.error_i18n['msgid'], callback_service.LICENCE_DEAD_LETTER)
        self.assertEqual(db.session.query(ManualScanReport).filter_by(job_id=job.id).count(), 0)
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))
        self.assertTrue(all(credential.revoked_at is not None for credential in job.credentials))

        from models import AuditLog
        rows = db.session.query(AuditLog).filter_by(action='manual_scan_dead_lettered').all()
        self.assertEqual([row.target_id for row in rows], [str(job.id)])

        # The runner's retry: the credential is revoked, so it is the view's 401 and nothing moves again.
        retry = self._post(token)
        self.assertEqual(retry.status_code, 401)
        self.assertEqual(self._reload().status, ms.DEAD_LETTER)

    def test_without_a_credential_the_view_answers_401_and_the_job_is_untouched(self):
        os.environ[ls.REQUIRED_ENV] = 'true'
        response = self._post('mscan_not-a-token')
        self.assertEqual(response.status_code, 401)
        self.assertNotIn('licence', response.get_data(as_text=True))
        self.assertEqual(self._reload().status, self.status_before)

    def test_a_licence_that_cannot_be_read_is_a_503_and_the_job_is_untouched(self):
        os.environ[ls.REQUIRED_ENV] = 'true'
        token = self._token()
        with mock.patch.object(ls, 'licence_status', side_effect=RuntimeError('database down')), \
                self.assertLogs(licence_gate.logger, 'ERROR'):
            response = self._post(token)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()['error'], 'licence_check_unavailable')
        self.assertNotIn('database down', response.get_data(as_text=True))
        self.assertEqual(self._reload().status, self.status_before)

    def test_a_terminal_job_is_left_as_it_is(self):
        self.job.status = ms.SUCCEEDED
        db.session.commit()
        self.assertFalse(callback_service.dead_letter_for_licence(db.session, self.job))
        self.assertEqual(self._reload().status, ms.SUCCEEDED)


class CapCacheTestCase(Prod05Case):
    """Review L3: the cheap look at the AI review limit does not stay "reached" after a count is given back."""

    def test_a_released_count_drops_the_cached_answer(self):
        from services import licence_usage_service as usage
        self.flag()
        self.install(kind='trial', limits={'ai_reviews': {'count': 1, 'period': 'month'}})
        cache = usage._cache()
        self.assertIsNotNone(cache)
        taken = usage.reserve_ai_review(self.db.session)
        self.assertTrue(cache.get(usage.CAP_CACHE_KEY)['reached'])
        self.assertTrue(usage.ai_review_cap_reached(self.db.session))
        taken.release()
        self.assertIsNone(cache.get(usage.CAP_CACHE_KEY))
        self.assertFalse(usage.ai_review_cap_reached(self.db.session))

    def test_a_confirmed_count_keeps_it(self):
        from services import licence_usage_service as usage
        self.flag()
        self.install(kind='trial', limits={'ai_reviews': {'count': 1, 'period': 'month'}})
        taken = usage.reserve_ai_review(self.db.session)
        taken.confirm()
        taken.release()                                     # does nothing after confirm()
        self.assertTrue(usage._cache().get(usage.CAP_CACHE_KEY)['reached'])
        self.assertTrue(usage.ai_review_cap_reached(self.db.session))


class RetakeWindowTextTestCase(Prod05Case):
    """Review L5: the licence page says that a review the limit stopped is taken again only for recent findings."""

    def test_the_licence_page_names_the_sweep_window(self):
        from services import ai_review_service, licence_usage_service as usage
        self.flag()
        self.install(kind='trial', limits={'ai_reviews': {'count': 5, 'period': 'month'}})
        summary = usage.usage_summary(self.db.session)
        self.assertEqual(summary['ai_reviews']['retake_days'], ai_review_service._SWEEP_LOOKBACK_DAYS)
        page = self.client_for('admin').get('/licence/')
        self.assertEqual(page.status_code, 200)
        self.assertIn(f'for findings created in the last {ai_review_service._SWEEP_LOOKBACK_DAYS} days',
                      page.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
