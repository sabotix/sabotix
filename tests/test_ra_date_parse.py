"""RA-DATE-PARSE: an unreadable date refuses the request instead of becoming "no date".

Six routes read a bad expiry or review date as empty (`except ValueError: pass`), which made a Risk Acceptance
permanent. Each route now refuses it with a flash and writes nothing; an empty field still means no date; a past
expiry is refused at request time because the approval refuses it too.
"""
import json
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support  # noqa: E402

BAD_DATES = ("2026-02-30", "31/12/2026", "abc", "2026-2-3", "20261231")

INVALID_EXPIRY = "Invalid expiration date."
PAST_EXPIRY = "This request's expiration date has already passed."
INVALID_REVIEW = "Invalid review date."


class ParseFormDateTests(unittest.TestCase):
    def test_empty_and_missing_mean_no_date(self):
        from utils.helpers import parse_form_date
        for raw in (None, "", "   "):
            self.assertIsNone(parse_form_date(raw), raw)

    def test_iso_date_is_read(self):
        from utils.helpers import parse_form_date
        self.assertEqual(parse_form_date("2027-03-09"), date(2027, 3, 9))
        self.assertEqual(parse_form_date(" 2027-03-09 "), date(2027, 3, 9))

    def test_anything_else_raises(self):
        from utils.helpers import parse_form_date
        for raw in BAD_DATES + ("2026-13-01", "２０２６-01-01", "2026-01-01T00:00", "2026-W01-1"):
            with self.assertRaises(ValueError, msg=raw):
                parse_form_date(raw)


class RaDateRouteTests(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        from models.native import (
            NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
            NativeEnvironment, NativeScanTool, NativeTest,
        )
        self.db = _db
        self.user = User(id="testuser", name="Test User", email="test@test.com")
        self.user.role = "admin"
        _db.session.add(self.user)
        _db.session.flush()
        _db.session.add(NativeAppUser(email="test@test.com", first_name="Test", last_name="User",
                                      username="testuser"))
        _db.session.commit()

        pt = NativeProduct(name="Type A")
        _db.session.add(pt); _db.session.flush()
        self.project = NativeProject(name="Prod A", prod_type_id=pt.id)
        _db.session.add(self.project); _db.session.flush()
        eng = NativeEngagement(name="Proj A", product_id=self.project.id)
        _db.session.add(eng); _db.session.flush()
        env = NativeEnvironment(name="dev", project_id=eng.id, product_id=self.project.id)
        _db.session.add(env); _db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        _db.session.add(tool); _db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        _db.session.add(test); _db.session.flush()
        self.test_id = test.id

        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.user.id)
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------------------------------------------

    def _new_finding(self):
        """A fresh active finding: a request or a false positive on one finding would block the next."""
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_id, title="CVE-Finding", severity="High", date=date.today())
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id

    def _post(self, url, data):
        """POST and return (response, the flashed texts)."""
        with patch('routes.projects.flash') as flash, \
                patch('routes.projects.trigger_finding_sync'), \
                patch('services.ai_review_service.should_trigger_ai_review', return_value=False):
            resp = self.client.post(url, data=data)
        return resp, [str(call.args[0]) for call in flash.call_args_list]

    def _ra_rows(self):
        from models.native import NativeRiskAcceptance
        self.db.session.expire_all()
        return self.db.session.query(NativeRiskAcceptance).order_by(NativeRiskAcceptance.id).all()

    def _fp_rows(self):
        from models.native import NativeFalsePositive
        self.db.session.expire_all()
        return self.db.session.query(NativeFalsePositive).order_by(NativeFalsePositive.id).all()

    @staticmethod
    def _future():
        return date.today() + timedelta(days=30)

    # -- the four Risk Acceptance request routes ---------------------------------------------------------------

    RA_ROUTES = ("finding", "bulk_action", "project_bulk", "new_bundle")

    def _ra_request(self, route, value):
        """(url, form) of one route for a date field value; each call names a fresh finding."""
        fid = self._new_finding()
        if route == "finding":
            return (f"/finding/{fid}/risk-acceptance", {"justification": "low risk", "expiration_date": value})
        if route == "bulk_action":
            return ("/projects/bulk", {"action": "risk_accepted", "finding_ids": json.dumps([fid]), "note": "n",
                                       "ra_name": "RA", "ra_expiry": value})
        if route == "project_bulk":
            return (f"/project/{self.project.id}/risk-acceptance",
                    {"name": "RA", "proof": "p", "finding_ids[]": [str(fid)], "expiration_date": value})
        return ("/risk-acceptances/new",
                {"name": "RA", "proof": "p", "finding_ids": str(fid), "expiration_date": value})

    def test_unreadable_expiry_is_refused_and_writes_nothing(self):
        for route in self.RA_ROUTES:
            for bad in BAD_DATES:
                with self.subTest(route=route, value=bad):
                    _, flashes = self._post(*self._ra_request(route, bad))
                    self.assertIn(INVALID_EXPIRY, flashes)
                    self.assertEqual(self._ra_rows(), [])

    def test_past_expiry_is_refused_and_writes_nothing(self):
        past = (date.today() - timedelta(days=1)).isoformat()
        for route in self.RA_ROUTES:
            with self.subTest(route=route):
                _, flashes = self._post(*self._ra_request(route, past))
                self.assertTrue(any(f.startswith(PAST_EXPIRY) for f in flashes), flashes)
                self.assertEqual(self._ra_rows(), [])

    def test_valid_future_expiry_is_stored(self):
        for route in self.RA_ROUTES:
            with self.subTest(route=route):
                before = len(self._ra_rows())
                _, flashes = self._post(*self._ra_request(route, self._future().isoformat()))
                self.assertNotIn(INVALID_EXPIRY, flashes)
                rows = self._ra_rows()
                self.assertEqual(len(rows), before + 1, flashes)
                self.assertEqual(rows[-1].expiration_date, self._future())

    def test_today_is_accepted(self):
        """The approval refuses a date before today only, so today is a valid expiry."""
        _, flashes = self._post(*self._ra_request("finding", date.today().isoformat()))
        rows = self._ra_rows()
        self.assertEqual(len(rows), 1, flashes)
        self.assertEqual(rows[0].expiration_date, date.today())

    def test_empty_expiry_means_permanent(self):
        for route in self.RA_ROUTES:
            for empty in ("", "   "):
                with self.subTest(route=route, value=empty):
                    before = len(self._ra_rows())
                    _, flashes = self._post(*self._ra_request(route, empty))
                    self.assertNotIn(INVALID_EXPIRY, flashes)
                    rows = self._ra_rows()
                    self.assertEqual(len(rows), before + 1, flashes)
                    self.assertIsNone(rows[-1].expiration_date)

    def test_missing_expiry_field_means_permanent(self):
        _, flashes = self._post(f"/finding/{self._new_finding()}/risk-acceptance", {"justification": "j"})
        rows = self._ra_rows()
        self.assertEqual(len(rows), 1, flashes)
        self.assertIsNone(rows[0].expiration_date)

    def test_bulk_action_reads_only_the_date_its_action_uses(self):
        """A stray ra_expiry on a false-positive action must not refuse it."""
        _, flashes = self._post("/projects/bulk", {
            "action": "false_p", "finding_ids": json.dumps([self._new_finding()]), "note": "n",
            "ra_expiry": "abc"})
        self.assertNotIn(INVALID_EXPIRY, flashes)
        self.assertEqual(len(self._fp_rows()), 1)

    # -- the edit route ----------------------------------------------------------------------------------------

    def _pending_bundle(self):
        from models.native import NativeRiskAcceptance
        ra = NativeRiskAcceptance(name="Bundle", proof="p", status="pending", expiration_date=self._future())
        self.db.session.add(ra)
        self.db.session.commit()
        return ra.id

    def _edit(self, ra_id, value):
        return self._post(f"/risk-acceptances/{ra_id}/edit",
                          {"name": "Bundle", "proof": "p", "expiration_date": value})

    def test_edit_refuses_a_past_expiry_and_changes_nothing(self):
        ra_id = self._pending_bundle()
        past = (date.today() - timedelta(days=1)).isoformat()
        _, flashes = self._edit(ra_id, past)
        self.assertTrue(any(f.startswith(PAST_EXPIRY) for f in flashes), flashes)
        self.assertEqual(self._ra_rows()[0].expiration_date, self._future())

    def test_edit_refuses_an_unreadable_expiry_and_changes_nothing(self):
        ra_id = self._pending_bundle()
        _, flashes = self._edit(ra_id, "2026-02-30")
        self.assertIn(INVALID_EXPIRY, flashes)
        self.assertEqual(self._ra_rows()[0].expiration_date, self._future())

    def test_edit_stores_a_future_expiry(self):
        ra_id = self._pending_bundle()
        new = date.today() + timedelta(days=90)
        _, flashes = self._edit(ra_id, new.isoformat())
        self.assertFalse(any(f.startswith(PAST_EXPIRY) or f == INVALID_EXPIRY for f in flashes), flashes)
        self.assertEqual(self._ra_rows()[0].expiration_date, new)

    # -- the two false-positive review date routes -------------------------------------------------------------

    FP_ROUTES = ("finding", "bulk_action")

    def _fp_request(self, route, value):
        fid = self._new_finding()
        if route == "finding":
            return (f"/finding/{fid}/false-positive", {"justification": "not reachable", "review_date": value})
        return ("/projects/bulk", {"action": "false_p", "finding_ids": json.dumps([fid]), "note": "n",
                                   "fp_review_date": value})

    def test_unreadable_review_date_is_refused_and_writes_nothing(self):
        for route in self.FP_ROUTES:
            for bad in BAD_DATES:
                with self.subTest(route=route, value=bad):
                    _, flashes = self._post(*self._fp_request(route, bad))
                    self.assertIn(INVALID_REVIEW, flashes)
                    self.assertEqual(self._fp_rows(), [])

    def test_valid_review_date_is_stored(self):
        for route in self.FP_ROUTES:
            with self.subTest(route=route):
                before = len(self._fp_rows())
                _, flashes = self._post(*self._fp_request(route, self._future().isoformat()))
                self.assertNotIn(INVALID_REVIEW, flashes)
                rows = self._fp_rows()
                self.assertEqual(len(rows), before + 1, flashes)
                self.assertEqual(rows[-1].review_date, self._future())

    def test_empty_review_date_means_no_review_date(self):
        for route in self.FP_ROUTES:
            with self.subTest(route=route):
                before = len(self._fp_rows())
                _, flashes = self._post(*self._fp_request(route, ""))
                self.assertNotIn(INVALID_REVIEW, flashes)
                rows = self._fp_rows()
                self.assertEqual(len(rows), before + 1, flashes)
                self.assertIsNone(rows[-1].review_date)


if __name__ == "__main__":
    unittest.main()
