"""KC-03 follow-up: the keycloak sync job warns in Job Health when a role group is missing in the realm."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import test_ops_02_claims as claims


class SyncJobWarningTestCase(claims._ScheduledJobCase):

    def test_a_missing_group_makes_the_run_partial_and_names_it(self):
        with patch("services.keycloak_service.KeycloakService.sync_local_users", return_value=["manager"]):
            self.run_job("keycloak_sync_job")
        (run,) = self.runs("keycloak_sync_job")
        self.assertEqual(run.status, "partial")
        self.assertIn("manager", run.error)
        self.assertIn("top-level group", run.error)

    def test_no_missing_group_is_a_plain_success(self):
        with patch("services.keycloak_service.KeycloakService.sync_local_users", return_value=[]):
            self.run_job("keycloak_sync_job")
        (run,) = self.runs("keycloak_sync_job")
        self.assertEqual(run.status, "success")


if __name__ == "__main__":
    unittest.main()
