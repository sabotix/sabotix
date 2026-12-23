"""CVP-12 part 3: in-app pages for OSV's own advisory ids (`/cve/MAL-…`, `/cve/PYSEC-…`, `/cve/GO-…`, …).

Production holds about 239,000 MAL (malicious package) ids, 7,589 PYSEC, 4,692 GO, 1,304 RUSTSEC, 742 DRUPAL and a few
OSV, EEF and GSD ids in `n_advisory_intel`. The ones with no CVE appeared on no page, and `/cve/PYSEC-…` was a 404.

Pinned here: the id rules per prefix (`services.advisory_identity.normalize_osv_id`, `normalize_advisory_id`,
`normalize_page_id`); the route (one CVE alias redirects to that CVE's packages anchor, none or several draw the
advisory page, an unknown id is a 404 with an empty state and the upstream link); the page (summary, packages, http(s)
references only, the OSV source link, the Malicious package banner for MAL ids); "In our environment" counts open
findings by `advisory_id` in the viewer's scope, and `/findings?cve=<id>` lists the same findings; the finding page's
identity line understands OSV ids; the SELECT count does not grow with the data.

Written without running (the organizer's train run covers it).
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402
from tests import sql_counter  # noqa: E402

MAL = "MAL-2026-2144"               # malicious package, no CVE, open findings in both projects
MAL_FOUND = "MAL-2026-5555"         # not in the advisory table, but one open finding carries it
MAL_UNKNOWN = "MAL-2026-99999"      # nowhere
PYSEC_ONE = "PYSEC-2023-74"         # names exactly one CVE: redirects
CVE_ONE = "CVE-2023-30861"
GO_NOCVE = "GO-2021-0082"           # no CVE; its advisory link is only partly usable
RUSTSEC_TWO = "RUSTSEC-2023-0001"   # two CVEs, and a stored source record with its details
CVE_TWO_A, CVE_TWO_B = "CVE-2023-11111", "CVE-2023-22222"

VALID_IDS = ("MAL-2026-2144", "MAL-2023-1035", "PYSEC-2023-74", "PYSEC-2026-3479", "GO-2021-0082", "GO-2023-1930",
             "RUSTSEC-2023-0001", "DRUPAL-CORE-2021-001", "DRUPAL-CONTRIB-2022-040", "OSV-2020-1234",
             "EEF-CVE-2023-42445", "GSD-2021-1000001")
INVALID_IDS = ("MAL-26-1", "MAL-2026", "MAL-2026-", "MAL-2026-1x", "MAL-2026-1/../x", "MAL--2026-1", "XYZ-2026-1",
               "PYSEC-2026-12345678901", "GO-2026", "DRUPAL-2022-040", "EEF-2023-42445", "CVE-2026-1234",
               "GHSA-aaaa-bbbb-cccc", "", "  ", None, 5, "MAL-2026-1 MAL-2026-2")


class NormalizeTest(unittest.TestCase):

    def test_every_prefix_is_accepted_as_stored(self):
        from services.advisory_identity import normalize_advisory_id, normalize_osv_id
        for raw in VALID_IDS:
            with self.subTest(raw=raw):
                self.assertEqual(normalize_osv_id(raw), raw)
                self.assertEqual(normalize_advisory_id(raw), raw)

    def test_case_and_surrounding_space_are_normalized_to_the_stored_form(self):
        from services.advisory_identity import normalize_osv_id
        self.assertEqual(normalize_osv_id("  mal-2026-2144 "), "MAL-2026-2144")
        self.assertEqual(normalize_osv_id("rustsec-2023-0001"), "RUSTSEC-2023-0001")
        self.assertEqual(normalize_osv_id("eef-cve-2023-42445"), "EEF-CVE-2023-42445")

    def test_anything_else_is_not_an_osv_id(self):
        from services.advisory_identity import normalize_osv_id
        for raw in INVALID_IDS:
            with self.subTest(raw=raw):
                self.assertIsNone(normalize_osv_id(raw))

    def test_a_ghsa_id_is_still_the_ghsa_rules_and_an_osv_id_is_not_a_ghsa(self):
        from services.advisory_identity import normalize_advisory_id, normalize_ghsa_id
        self.assertEqual(normalize_advisory_id("GHSA-35JP-WW65-95WH"), "GHSA-35jp-ww65-95wh")
        self.assertIsNone(normalize_ghsa_id(MAL))
        self.assertIsNone(normalize_advisory_id("GHSA-aaaa-bbbb-cccc"))

    def test_the_page_id_takes_cve_ghsa_and_osv_ids(self):
        from services.cve_page_service import normalize_cve_id, normalize_page_id
        self.assertEqual(normalize_page_id("cve-2026-1234"), "CVE-2026-1234")
        self.assertEqual(normalize_page_id("ghsa-35jp-ww65-95wh"), "GHSA-35jp-ww65-95wh")
        for raw in VALID_IDS:
            with self.subTest(raw=raw):
                self.assertEqual(normalize_page_id(raw.lower()), raw)
        # An EEF id contains a CVE id but is not one: it must never take the CVE page's route.
        self.assertIsNone(normalize_cve_id("EEF-CVE-2023-42445"))
        for raw in INVALID_IDS:
            if raw in ("CVE-2026-1234", "GHSA-aaaa-bbbb-cccc"):
                continue            # the first is a CVE id; the second is covered by the ADV-12 tests
            with self.subTest(raw=raw):
                self.assertIsNone(normalize_page_id(raw))

    def test_only_mal_ids_are_malicious_package_records(self):
        from services.advisory_identity import is_malicious_package_id
        self.assertTrue(is_malicious_package_id(MAL))
        for other in ("PYSEC-2023-74", "GO-2021-0082", "GHSA-35jp-ww65-95wh", "OSV-2020-1234", "", None):
            with self.subTest(other=other):
                self.assertFalse(is_malicious_package_id(other))

    def test_the_resolver_reads_osv_ids_but_ghsa_resolution_stays_ghsa_only(self):
        from services.advisory_identity import resolve_advisory_cves, resolve_ghsa_cves
        # No database is read for ids the rules refuse: an empty answer without a session.
        self.assertEqual(resolve_advisory_cves(None, ["not-an-id", None]), {})
        self.assertEqual(resolve_ghsa_cves(None, [PYSEC_ONE]), {})


class OsvAdvisoryPageTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import User, db
            from models.native import (NativeAdvisoryIntel, NativeCveSourceRecord, NativeEnvironment, NativeFinding,
                                       NativeProduct, NativeProject, NativeTest)
            admin = User(id="admin_cvp12", name="Admin CVP12", email="admin_cvp12@test.com")
            admin.role = "admin"
            db.session.add(admin)

            def advisory(advisory_id, cve, ecosystem, package, **kw):
                db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem,
                                                   package_name=package, source="osv", **kw))

            advisory(MAL, "", "npm", "evil-pkg", summary="Malicious code in evil-pkg (npm)",
                     advisory_url="https://example.test/reports/mal-2026-2144")
            advisory(PYSEC_ONE, CVE_ONE, "pypi", "requests", summary="Requests leaks a header",
                     vulnerable_version_range="<2.31.0", first_patched_version="2.31.0")
            advisory(GO_NOCVE, "", "go", "example.com/go-lib", summary="Go library panics on crafted input",
                     vulnerable_version_range="<1.2.3", first_patched_version="1.2.3",
                     advisory_url="javascript:alert('cvp12')")
            for cve in (CVE_TWO_A, CVE_TWO_B):
                advisory(RUSTSEC_TWO, cve, "crates.io", "rust-lib", summary="Rust library reads out of bounds",
                         vulnerable_version_range="<0.9.0", first_patched_version="0.9.0",
                         advisory_url="https://rustsec.org/advisories/RUSTSEC-2023-0001.html")
            db.session.add(NativeCveSourceRecord(
                cve=CVE_TWO_A, source=f"advisory:{RUSTSEC_TWO}", title="Rust library reads out of bounds",
                description="Details of the rust flaw: a slice index is not checked.",
                reference_links=[{"url": "https://github.com/acme/rust-lib/issues/7", "type": "REPORT", "tags": []},
                                 {"url": "javascript:alert('cvp12b')", "type": "WEB", "tags": []}]))

            product = NativeProduct(name="Type CVP12")
            db.session.add(product)
            db.session.flush()
            cls.project_ids = []
            for name in ("cvp12-visible", "cvp12-hidden"):
                project = NativeProject(name=name, prod_type_id=product.id)
                db.session.add(project)
                db.session.flush()
                env = NativeEnvironment(name="main", product_id=project.id, status="active")
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, title="Trivy Scan")
                db.session.add(test)
                db.session.flush()

                def finding(advisory_id, open_=True, label=""):
                    db.session.add(NativeFinding(
                        test_id=test.id, title=f"{name}-component{label} - {advisory_id}", severity="Critical",
                        date=date.today() - timedelta(days=3), active=open_, verified=False, false_p=not open_,
                        duplicate=False, out_of_scope=False, risk_accepted=False, component_name=f"{name}-component",
                        component_version="1.0.0", cve="", advisory_id=advisory_id))

                finding(MAL)
                finding(MAL, open_=False, label="-closed")      # not open: never counted
                cls.project_ids.append(project.id)
            # One open finding for an advisory the table does not hold (only the first project).
            db.session.add(NativeFinding(
                test_id=NativeTest.query.filter_by(environment_id=NativeEnvironment.query.filter_by(
                    product_id=cls.project_ids[0]).first().id).first().id,
                title=f"cvp12-found-component - {MAL_FOUND}", severity="Critical", date=date.today(), active=True,
                verified=False, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                component_name="cvp12-found-component", component_version="1.0.0", cve="", advisory_id=MAL_FOUND))
            db.session.commit()
            cls.admin_id = admin.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config["CACHE"].clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin_id
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, advisory_id, scope="unset"):
        if scope == "unset":
            resp = self.client.get(f"/cve/{advisory_id}")
        else:
            with patch("services.portfolio_reach_service.viewer_scope", return_value=scope):
                resp = self.client.get(f"/cve/{advisory_id}")
        return resp, resp.data.decode("utf-8")

    # --- routing --------------------------------------------------------------------------------------------

    def test_an_osv_id_that_names_one_cve_goes_to_that_cves_packages(self):
        resp, _ = self._get(PYSEC_ONE)
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith(f"/cve/{CVE_ONE}#packages"), resp.headers["Location"])

    def test_a_lowercase_osv_id_redirects_to_the_stored_form(self):
        resp, _ = self._get(MAL.lower())
        self.assertEqual(resp.status_code, 301)
        self.assertTrue(resp.headers["Location"].endswith(f"/cve/{MAL}"), resp.headers["Location"])

    def test_a_malformed_osv_id_is_404(self):
        for bad in ("MAL-26-1", "MAL-2026-1x", "XYZ-2026-1", "PYSEC-2023", "GO-2021-0082%2F..", "DRUPAL-2022-040"):
            with self.subTest(bad=bad):
                self.assertEqual(self.client.get(f"/cve/{bad}").status_code, 404)

    # --- the advisory page ------------------------------------------------------------------------------------

    def test_an_osv_advisory_without_a_cve_is_drawn_from_the_table_without_network(self):
        import socket

        def refuse(*a, **k):
            raise AssertionError("outbound network call while rendering the advisory page")
        with patch("requests.sessions.Session.request", side_effect=refuse), \
                patch("urllib.request.urlopen", side_effect=refuse), \
                patch.object(socket, "create_connection", side_effect=refuse):
            resp, html = self._get(GO_NOCVE)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'data-advisory-page="{GO_NOCVE}"', html)
        self.assertIn("Go library panics on crafted input", html)                   # the summary
        for text in ("example.com/go-lib", "&lt;1.2.3", "1.2.3", "OSV"):               # package, range, fix, source
            self.assertIn(text, html)
        self.assertIn("No CVE has been assigned to this advisory", html)
        self.assertIn("Advisory on OSV", html)
        self.assertIn(f'href="https://osv.dev/vulnerability/{GO_NOCVE}"', html)
        self.assertNotIn("Advisory on GitHub", html)
        self.assertNotIn("data-malicious-banner", html)

    def test_references_are_http_links_only(self):
        _, html = self._get(GO_NOCVE)
        self.assertNotIn('href="javascript:', html)
        self.assertNotIn('data-section="references"', html)         # its only link was not http(s)
        _, html = self._get(MAL)
        self.assertIn('data-section="references"', html)
        self.assertIn('href="https://example.test/reports/mal-2026-2144"', html)

    def test_an_advisory_with_several_cves_lists_them_and_shows_its_stored_details(self):
        resp, html = self._get(RUSTSEC_TWO)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'href="/cve/{CVE_TWO_A}"', html)
        self.assertIn(f'href="/cve/{CVE_TWO_B}"', html)
        self.assertIn('data-section="details"', html)
        self.assertIn("Details of the rust flaw: a slice index is not checked.", html)
        self.assertIn('href="https://github.com/acme/rust-lib/issues/7"', html)
        self.assertIn('href="https://rustsec.org/advisories/RUSTSEC-2023-0001.html"', html)
        self.assertNotIn('href="javascript:', html)

    # --- the malicious package banner --------------------------------------------------------------------------

    def test_a_mal_id_draws_the_malicious_package_banner_with_what_to_do(self):
        resp, html = self._get(MAL)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("data-malicious-banner", html)
        self.assertIn("Malicious package", html)
        self.assertIn("Remove the package from every project that uses it.", html)
        self.assertIn("Rotate the secrets", html)
        self.assertIn("Check the lockfile and the repository history", html)
        self.assertIn("Malicious code in evil-pkg (npm)", html)
        self.assertIn("evil-pkg", html)

    def test_no_other_prefix_draws_the_banner(self):
        for advisory_id in (GO_NOCVE, RUSTSEC_TWO):
            with self.subTest(advisory_id=advisory_id):
                self.assertNotIn("data-malicious-banner", self._get(advisory_id)[1])

    def test_the_banner_is_translated(self):
        from models import User
        self.db.session.get(User, self.admin_id).locale = "tr"
        self.db.session.commit()
        try:
            _, html = self._get(MAL)
        finally:
            self.db.session.get(User, self.admin_id).locale = None
            self.db.session.commit()
        self.assertIn("Zararlı paket", html)
        self.assertNotIn("Remove the package from every project that uses it.", html)

    # --- "In our environment" counts by advisory_id ----------------------------------------------------------

    def test_the_environment_box_counts_open_findings_by_advisory_id(self):
        _, html = self._get(MAL)
        self.assertIn('data-env-findings="2"', html)                # one open finding in each project; closed ones not
        self.assertIn('data-env-projects="2"', html)
        self.assertIn("cvp12-visible", html)
        self.assertIn("cvp12-hidden", html)
        self.assertIn(f"/findings?cve={MAL}", html)                 # "View 2 open findings" and "Open in Findings"
        self.assertIn(f"product_id={self.project_ids[0]}", html)

    def test_the_environment_box_is_scoped_to_the_viewer(self):
        _, html = self._get(MAL, scope=[self.project_ids[0]])
        self.assertIn('data-env-findings="1"', html)
        self.assertIn("cvp12-visible", html)
        self.assertNotIn("cvp12-hidden", html)
        _, html = self._get(MAL, scope=[])
        self.assertIn('data-env-findings="0"', html)
        self.assertNotIn("cvp12-visible", html)
        self.assertNotIn("cvp12-hidden", html)

    def test_the_findings_list_filter_takes_an_osv_id_as_the_page_counts_it(self):
        html = self.client.get(f"/findings?cve={MAL.lower()}").get_data(as_text=True)
        for name in ("cvp12-visible", "cvp12-hidden"):
            self.assertIn(f"{name}-component - {MAL}", html)
        self.assertNotIn(f"cvp12-found-component - {MAL_FOUND}", html)

    # --- unknown ids ---------------------------------------------------------------------------------------------

    def test_an_osv_id_this_install_holds_nothing_about_is_404_with_the_upstream_link(self):
        resp, html = self._get(MAL_UNKNOWN)
        self.assertEqual(resp.status_code, 404)
        self.assertIn("data-advisory-unknown", html)
        self.assertIn(f"This install holds no record of {MAL_UNKNOWN}: it is not in our advisory data, and no open "
                      "finding you can see carries it.", html)
        self.assertIn(f'href="https://osv.dev/vulnerability/{MAL_UNKNOWN}"', html)
        self.assertNotIn('data-section="environment"', html)
        self.assertNotIn('data-section="packages"', html)

    def test_an_id_a_viewer_sees_a_finding_for_is_a_page_even_when_the_table_lacks_it(self):
        resp, html = self._get(MAL_FOUND)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("data-advisory-unknown", html)
        self.assertNotIn("data-advisory-unknown-text", html)        # the sync note, not the empty state
        self.assertIn('data-env-findings="1"', html)
        # A viewer whose scope holds that finding in no project gets the empty state instead.
        resp, html = self._get(MAL_FOUND, scope=[self.project_ids[1]])
        self.assertEqual(resp.status_code, 404)
        self.assertIn("data-advisory-unknown-text", html)

    def test_a_read_that_fails_is_not_read_as_nothing(self):
        with patch("services.cve_page_service._load_advisory", side_effect=RuntimeError("boom")):
            resp, _ = self._get(MAL_UNKNOWN)
        self.assertEqual(resp.status_code, 200)

    # --- the reverse links ---------------------------------------------------------------------------------------

    def test_the_finding_pages_identity_line_understands_osv_ids(self):
        from services.advisory_identity import describe
        finding = {"advisory_id": MAL, "cve": "", "resolved_cve": None}
        info = describe(self.db.session, finding)
        self.assertEqual((info["advisory_id"], info["status"], info["cves"]), (MAL, "no_cve", []))
        info = describe(self.db.session, {"advisory_id": MAL_UNKNOWN, "cve": "", "resolved_cve": None})
        self.assertEqual(info["status"], "unknown")
        info = describe(self.db.session, {"advisory_id": RUSTSEC_TWO, "cve": "", "resolved_cve": None})
        self.assertEqual((info["status"], info["cves"]), ("ambiguous", [CVE_TWO_A, CVE_TWO_B]))
        self.assertIsNone(describe(self.db.session, {"advisory_id": "MAL-26-1", "cve": "", "resolved_cve": None}))

    def test_every_link_to_a_page_goes_through_the_one_rule(self):
        link = self.app.jinja_env.globals["cve_page_id"]
        self.assertEqual(link("mal-2026-2144"), MAL)
        self.assertEqual(link("PYSEC-2023-74"), PYSEC_ONE)
        self.assertIsNone(link("MAL-2026-2144/../x"))
        self.assertIsNone(link("javascript:alert(1)"))

    def test_the_evidence_card_links_an_osv_advisory_to_our_own_page(self):
        from services.advisory_evidence_service import describe_for_card
        evidence = {"lookup_status": "found", "cve": None, "finding_package": "evil-pkg",
                    "affected_packages": [{"name": "evil-pkg", "ecosystem": "npm"}],
                    "advisory_ids": [GO_NOCVE], "advisory_urls": []}
        self.assertEqual(describe_for_card(evidence)["cve_page_id"], GO_NOCVE)

    # --- the statement budget ------------------------------------------------------------------------------------

    def _selects(self, advisory_id):
        self.client.get(f"/cve/{advisory_id}")      # warm app-level caches
        with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
            self.client.get(f"/cve/{advisory_id}")
        return len(seen)

    def test_the_select_count_is_fixed(self):
        # MAL and GO read the same statements; an advisory that names CVEs reads one more (its source record).
        self.assertEqual(self._selects(MAL), self._selects(GO_NOCVE))
        self.assertEqual(self._selects(RUSTSEC_TWO), self._selects(GO_NOCVE) + 1)
        self.assertEqual(self._selects(MAL_UNKNOWN), self._selects(GO_NOCVE))


if __name__ == "__main__":
    unittest.main()
