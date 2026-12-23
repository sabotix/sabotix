"""MANUAL-SCAN-09 follow-up: the run-scan capability read a readiness key that does not exist.

`ActionCapabilityService.can_project_run_scan` with an environment asked `check_readiness(...)['runnable']`;
readiness answers `ready` and `status`. The missing key read as False, so every environment-scoped project page
(`/project/<id>?environment_id=`) hid "Run scan" and "Schedule" from everyone since ACT-01..04 (2026-09-26).

The ACT-01 contract ties the control to policy, intake and the callback URL, not to the Kubernetes probe, and the
run form is where readiness is explained. So the control is hidden only when readiness is `blocked`; `unknown` (the
API could not be asked) keeps it, and the form says what is unknown.
"""
from unittest.mock import patch

from models import db
from services.action_capability_service import ActionCapabilityService
from tests.manual_scan_test_utils import ManualScanTestBase

READINESS = 'services.scan_readiness_service.check_readiness'


def _readiness(status):
    return {'ready': status == 'ready', 'status': status, 'checks': []}


class RunCapabilityTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()      # the base seeds the project, environment and maintainer

    def _decide(self):
        return ActionCapabilityService.can_project_run_scan(
            db.session, self.maintainer, self.project.id, environment_id=self.environment.id)

    def test_a_ready_environment_allows_the_run(self):
        with patch(READINESS, return_value=_readiness('ready')):
            decision = self._decide()
        self.assertTrue(decision.allowed, decision.reason_code)

    def test_an_unknown_readiness_keeps_the_control(self):
        with patch(READINESS, return_value=_readiness('unknown')):
            self.assertTrue(self._decide().allowed)

    def test_a_blocked_environment_hides_it(self):
        with patch(READINESS, return_value=_readiness('blocked')):
            decision = self._decide()
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'environment_blocked')

    def test_the_environment_scoped_project_page_shows_run_scan(self):
        # Unpatched readiness: intake on, callback set, image pinned, repository and clone token configured; the
        # Kubernetes API is not reachable from a test, so readiness is `unknown`.
        self.login(self.maintainer.id)
        resp = self.client.get(f'/project/{self.project.id}?environment_id={self.environment.id}')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('title="Run a scan for this Project"', resp.get_data(as_text=True))
