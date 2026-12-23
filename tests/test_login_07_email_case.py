"""LOGIN-07: the e-mail is matched ignoring case in the sign-in callback and the Keycloak sync, like KC-01.

A row stored as `a.b@example.com` is the same person when Keycloak sends `A.B@Example.com`: no second row, the stored value is not
rewritten, and a genuinely new person is stored lower-case.
"""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_login_06_identity_relink import _Relink
from tests.test_login_shapes import _token

STORED = "a.b@example.com"
SENT = "A.B@Example.com"


class CallbackEmailCaseTestCase(_Relink):

    def test_upper_case_email_is_the_same_user(self):
        self.user(uid="sub-1", email=STORED)
        location = self.callback(_token(SENT, sub="sub-1"))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "sub-1")
        self.assertEqual(self.users(), [("sub-1", STORED, None)])

    def test_upper_case_email_with_a_new_subject_keeps_the_row_and_links_it(self):
        self.user(uid="sub-1", email=STORED)
        with self.assertLogs("services.user_identity", level="WARNING"):
            self.callback(_token(SENT, sub="sub-2", email_verified=True))
        self.assertEqual(self.signed_in_user_id(), "sub-1")
        self.assertEqual(self.users(), [("sub-1", STORED, "sub-2")])

    def test_a_new_person_is_stored_lower_case(self):
        self.callback(_token(SENT, sub="sub-9"))
        self.assertEqual(self.users(), [("sub-9", STORED, None)])


class SyncEmailCaseTestCase(_Relink):

    def service(self, accounts):
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=accounts)
        kc.get_user_groups = MagicMock(return_value=[])
        return kc

    def test_sync_with_upper_case_email_does_not_add_a_row(self):
        from models import db
        self.user(uid="sub-1", email=STORED)
        self.service([{"id": "sub-1", "email": SENT, "firstName": "A"}]).sync_local_users(db.session)
        self.assertEqual(self.users(), [("sub-1", STORED, None)])

    def test_sync_with_upper_case_email_and_another_subject_links_the_row(self):
        from models import db
        self.user(uid="sub-1", email=STORED)
        with self.assertLogs("services.user_identity", level="WARNING"):
            self.service([{"id": "sub-2", "email": SENT, "firstName": "A", "emailVerified": True}]
                         ).sync_local_users(db.session)
        self.assertEqual(self.users(), [("sub-1", STORED, "sub-2")])

    def test_sync_stores_a_new_person_lower_case(self):
        from models import db
        self.service([{"id": "sub-9", "email": SENT, "firstName": "A"}]).sync_local_users(db.session)
        self.assertEqual(self.users(), [("sub-9", STORED, None)])
