"""
/findings?cve=<id>: an exact match on the finding's CVE.

The CVE page counted open findings by `cve == id` but linked to the free-text
search `q=<id>`, which also matches descriptions. Production, 2026-09-28: the
CVE-2023-44487 page said 3 open findings and its link listed 33 — 30 were
CVE-2026-47244 findings whose description mentions CVE-2023-44487. Pins that
the link lands on the page's own count, that the filter survives Apply and is
visible and removable, and that an unknown id lists nothing rather than
dropping the filter.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

CVE = "CVE-2023-44487"
OTHER = "CVE-2026-47244"


def _total(html):
    match = re.search(r'of <span class="fw-bold text-dark">(\d+)</span> findings', html)
    return int(match.group(1)) if match else None


class FindingsCveExactFilterTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.app.config["CACHE"] = None
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from models import db, User
            from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                                       NativeTest, NativeFinding)
            db.create_all()
            admin = User(id="admin_cvef", name="Admin CVEF", email="admin_cvef@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type CVEF")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="p-cvef", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            eng = NativeEngagement(name="e-cvef", product_id=prod.id)
            db.session.add(eng)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
            db.session.add(env)
            db.session.flush()
            t = NativeTest(environment_id=env.id, scan_date=date.today())
            db.session.add(t)
            db.session.flush()

            def finding(title, cve, description="", mitigated=None):
                return NativeFinding(
                    test_id=t.id, title=title, severity="High", cve=cve, description=description,
                    active=mitigated is None, mitigated=mitigated, false_p=False, duplicate=False,
                    out_of_scope=False, risk_accepted=False, date=date.today(), component_name="netty")

            db.session.add_all([
                finding("rapid reset a", CVE),
                finding("rapid reset b", CVE),
                finding("rapid reset closed", CVE, mitigated=datetime(2026, 9, 1)),
                finding("stream cap", OTHER,
                        description=f"This is also the precondition for {CVE}-style Rapid-Reset amplification."),
            ])
            db.session.commit()
            cls.project_id = prod.id
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin_cvef"
            sess["_fresh"] = True

    def _get(self, qs):
        res = self.client.get(f"/findings?{qs}")
        self.assertEqual(res.status_code, 200)
        return res.data.decode("utf-8")

    def test_cve_lists_only_open_findings_of_that_cve(self):
        html = self._get(f"cve={CVE}")
        self.assertEqual(_total(html), 2)
        self.assertIn("rapid reset a", html)
        self.assertNotIn("stream cap", html)
        self.assertNotIn("rapid reset closed", html)

    def test_free_text_search_still_matches_descriptions(self):
        # The difference this fix is about: `q` stays a search.
        self.assertEqual(_total(self._get(f"q={CVE}")), 3)

    def test_the_id_is_normalised(self):
        self.assertEqual(_total(self._get(f"cve={CVE.lower()}%20")), 2)

    def test_an_unknown_id_lists_nothing_instead_of_everything(self):
        self.assertEqual(_total(self._get("cve=CVE-1999-0001")), 0)
        self.assertEqual(_total(self._get("cve=GHSA-xxxx-yyyy-zzzz")), 0)

    def test_the_filter_is_visible_kept_on_apply_and_removable(self):
        html = self._get(f"cve={CVE}&severity=High")
        self.assertIn(f'<input type="hidden" name="cve" value="{CVE}">', html)
        self.assertIn(f"CVE: {CVE}", html)
        self.assertIn("?severity=High&amp;", html)  # the chip's remove link drops only `cve`
        self.assertIn("Clear all", self._get(f"cve={CVE}"))

    def test_select_all_matching_resolves_the_same_set(self):
        # The bulk endpoint re-runs the page's query string through
        # read_finding_filters(); "matching" must be the listed set.
        from werkzeug.datastructures import MultiDict
        from models import db, User
        from routes.dashboard import read_finding_filters
        from services.findings_service import FindingsService
        with self.app.test_request_context():
            user = db.session.get(User, "admin_cvef")
            filters = read_finding_filters(MultiDict({"cve": CVE.lower()}), user)
            self.assertEqual(filters["cve"], CVE)
            rows, total = FindingsService(db.session).get_all_findings(
                page=1, per_page=50, **filters)
            self.assertEqual(total, 2)
            self.assertEqual({r["title"] for r in rows}, {"rapid reset a", "rapid reset b"})
            db.session.remove()

    def test_the_project_link_keeps_both_filters(self):
        html = self._get(f"cve={CVE}&product_id={self.project_id}")
        self.assertEqual(_total(html), 2)
        self.assertIn(f"CVE: {CVE}", html)
        self.assertIn("Project: p-cvef", html)


if __name__ == "__main__":
    unittest.main()
