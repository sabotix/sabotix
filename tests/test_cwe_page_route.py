"""
CVP-09 part 2: `/cwe/<n>`, the in-app CWE page (route, template, links).

Pins:
- the route's states: a page, the alias redirects (`CWE-89`, `cwe-89`, `0089` -> `/cwe/89`, 301), 404 for anything
  that is not a CWE number, login required, K1 (b) a number outside the catalogue (a page only for a visible open
  finding, otherwise 404), K4 (a) an unreadable catalogue (500 with a reference, never the exception's text), failed
  counts and an unresolvable scope (the catalogue, no project data);
- access: a viewer whose scope excludes a project sees nothing from it (names, titles, paths, environments, CVEs),
  an empty scope shows no project data, an admin sees every project;
- the link matrix: the CWE number opens this page from the CVE page, the finding page (Taxonomy line and the evidence
  row) and the standards category page, and none of those pages links to cwe.mitre.org any more; the CWE page's only
  outside link is the MITRE definition on its Sources card;
- the page itself: title, landmarks, one h1, table headers with scope, `lang="en"` on catalogue text, escaping,
  no 2021 trace, no raw hex colour and no inline script in the template, no outbound call while rendering;
- the SQL budget of the whole request: at most 15 SELECTs for an admin and for a scoped user, the same count for
  22 and for 43 open findings.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


from tests import pg_support
from tests import sql_counter
from services.product_identity import source_code_url, website_url  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

CWE = 89
BIG = 79
SMALL = 22
QUIET = 1004        # in the catalogue, no open finding
UNMAPPED = 1        # in the catalogue, not in the official OWASP 2025 mapping
UNCAT = 999998      # not in the catalogue, one open finding in alpha
UNCAT_CLOSED = 999997

CVE_A = "CVE-2026-0089"
HIDDEN_CVE = "CVE-2026-0666"
SCRIPT = '<script>alert("cwe09r")</script>'
HIDDEN_TRACES = ("cwe09r-hidden", "HIDDEN-TITLE-cwe09r", "/srv/hidden-cwe09r/app.py", "hidden-env-cwe09r", HIDDEN_CVE)
TODAY = datetime.now(timezone.utc).date()

MITRE = "https://cwe.mitre.org/data/definitions/89.html"

#: The measured maximum of SELECTs for a whole warm request (session, shell, scope and the page's own four), per role.
#: Measured on the VM (cwe2b-2): admin 6, a non-admin user 10; the plan's bound is 15, a hard limit on both.
#: N18 adds one SELECT for a non-admin (is any project left out of the scope? decides the "narrowed" note): 11.
# ISSUE-RULES-03 adds one role-gated SELECT for rules naming this CWE (including their scopes).
SELECT_CEILING_ADMIN = 7
SELECT_CEILING_SCOPED = 11


class CwePageRouteTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services import cwe_catalog
            assert cwe_catalog.entry(UNCAT) is None and cwe_catalog.entry(UNCAT_CLOSED) is None
            assert cwe_catalog.entry(QUIET) is not None and cwe_catalog.entry(UNMAPPED) is not None
            from services.standards_data import CWE_TO_OWASP_2025
            assert UNMAPPED not in CWE_TO_OWASP_2025 and CWE_TO_OWASP_2025.get(CWE) == ["A05"]

            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                                       NativeScanTool, NativeTest, NativeFinding)
            admin = User(id="admin_cwe09r", name="Admin CWE09R", email="admin_cwe09r@test.com")
            admin.role = "admin"
            dev = User(id="dev_cwe09r", name="Dev CWE09R", email="dev_cwe09r@test.com")
            dev.role = "user"
            turk = User(id="tr_cwe09r", name="Tr CWE09R", email="tr_cwe09r@test.com")
            turk.role = "admin"
            turk.locale = "tr"
            db.session.add_all([admin, dev, turk])
            pt = NativeProduct(name="Type CWE09R")
            db.session.add(pt)
            semgrep = (NativeScanTool.query.filter_by(name="Semgrep JSON Report").first()
                       or NativeScanTool(name="Semgrep JSON Report"))
            trivy = NativeScanTool.query.filter_by(name="Trivy Scan").first() or NativeScanTool(name="Trivy Scan")
            db.session.add_all([semgrep, trivy])
            db.session.flush()

            cls.projects, cls.tests = {}, {}
            names = ["alpha", "bravo", "charlie", "hidden"] + [f"p{i}" for i in range(7)]
            for name in names:
                prod = NativeProject(name=f"cwe09r-{name}", prod_type_id=pt.id)
                db.session.add(prod)
                db.session.flush()
                env_name = "hidden-env-cwe09r" if name == "hidden" else "prod"
                if name == "charlie":
                    env = NativeEnvironment(name=env_name, project_id=None, product_id=prod.id)
                else:
                    eng = NativeEngagement(name=f"e-{name}", product_id=prod.id)
                    db.session.add(eng)
                    db.session.flush()
                    env = NativeEnvironment(name=env_name, project_id=eng.id, product_id=prod.id)
                db.session.add(env)
                db.session.flush()
                t = NativeTest(environment_id=env.id, scan_tool_id=semgrep.id, scan_date=date.today())
                db.session.add(t)
                db.session.flush()
                cls.projects[name], cls.tests[name] = prod.id, t.id
                if name == "alpha":
                    t2 = NativeTest(environment_id=env.id, scan_tool_id=trivy.id, scan_date=date.today())
                    db.session.add(t2)
                    db.session.flush()
                    cls.tests["alpha-trivy"] = t2.id

            def add(project, cwe=str(CWE), **kw):
                base = dict(test_id=cls.tests[project], title=f"SQL query from input in {project}",
                            severity="High", date=TODAY - timedelta(days=10), cwe=cwe, tags=["semgrep"],
                            file_path=f"src/{project}/db.py", line=12,
                            active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
                base.update(kw)
                f = NativeFinding(**base)
                db.session.add(f)
                db.session.flush()
                return f

            # CWE-89, open code findings: alpha 4 (one with markup in its title and path), bravo 1, charlie 1,
            # hidden 1: seven in all.
            cls.sast_id = add("alpha", cwe="89", severity="High", cve=CVE_A, priority=50,
                              date=TODAY - timedelta(days=30)).id
            add("alpha", cwe="CWE-89", severity="Medium", priority=40)
            add("alpha", severity="Low", priority=30, title=f"{SCRIPT} in a title", file_path=f"/x/{SCRIPT}.py")
            add("alpha", severity="Low", priority=20)
            add("bravo", severity="Critical", cve=CVE_A, priority=90)
            add("charlie", severity="Info", priority=10)
            add("hidden", priority=99, title="HIDDEN-TITLE-cwe09r", file_path="/srv/hidden-cwe09r/app.py",
                cve=HIDDEN_CVE)
            # Not open code risk.
            add("alpha", false_p=True, title="NOT-COUNTED")
            add("alpha", active=False, mitigated=datetime(2026, 9, 1), title="NOT-COUNTED")
            # A dependency finding that carries CWE-89, and one whose stored CWE is free text.
            cls.dep_id = add("alpha-trivy", cwe="CWE-89", tags=["trivy", "sca"], title="libx advisory",
                             file_path="requirements.txt", component_name="libx", component_version="1.0",
                             cve="CVE-2026-0999").id
            cls.free_id = add("alpha-trivy", cwe="../../evil", tags=["trivy", "sca"], title="liby advisory",
                              file_path="requirements.txt", component_name="liby", component_version="1.0",
                              cve="CVE-2026-0998").id
            # BIG: 43 open findings over p0..p6; SMALL: three.
            i = 0
            for project, count in zip([f"p{n}" for n in range(7)], (12, 10, 8, 6, 4, 2, 1)):
                for _ in range(count):
                    add(project, cwe=f"CWE-{BIG}", cve=f"CVE-2025-{1000 + i % 8}", priority=i, title=f"XSS {i}")
                    i += 1
            add("p0", cwe=str(SMALL), cve="CVE-2025-2200", priority=1)
            add("p0", cwe=str(SMALL), priority=2)
            add("p1", cwe=f"CWE-{SMALL}", priority=3)
            add("alpha", cwe=str(UNCAT), title="Uncatalogued weakness")
            add("alpha", cwe=str(UNCAT_CLOSED), active=False, mitigated=datetime(2026, 9, 1))
            db.session.commit()
            cls.admin_id, cls.dev_id, cls.tr_id = admin.id, dev.id, turk.id
            db.session.remove()

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config["CACHE"].clear()
        self.login(self.admin_id)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def login(self, user_id):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def get(self, path, scope="unset"):
        if scope == "unset":
            resp = self.client.get(path)
        else:
            with patch("services.portfolio_reach_service.viewer_scope", return_value=scope):
                resp = self.client.get(path)
        return resp, resp.data.decode("utf-8")

    def pid(self, *names):
        return [self.projects[n] for n in names]

    def content(self, html):
        """The page's own region: from its root element to the end of <main>."""
        return html[html.index("data-cwe-page"):html.index("</main>")]

    # -- route states --------------------------------------------------------------------------------------------

    def test_a_catalogued_cwe_renders(self):
        resp, html = self.get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'data-cwe-page="{CWE}"', html)
        for section in ("definition", "owasp", "findings", "environment", "projects", "related-cves", "sources"):
            self.assertIn(f'data-section="{section}"', html)
        self.assertIn("SQL injection", html)
        self.assertIn("Improper Neutralization of Special Elements used in an SQL Command", html)
        for chip in ("Weakness", "Base", "Stable"):
            self.assertIn(f">{chip}</span>", html)
        from services.threat_assessment_service import CWE_TOP25, CWE_TOP25_YEAR
        self.assertIn(f"CWE Top 25 · #{CWE_TOP25[CWE]} ({CWE_TOP25_YEAR})", html)
        self.assertIn(f'href="/findings?cwe={CWE}&amp;category=code"', html)
        self.assertIn("View 7 open findings", html)

    def test_the_counts_match_the_fixture_for_the_same_viewer(self):
        """The page's counts equal this fixture's known constants (7 findings, 4 projects, 4 environments, oldest 30 days).

        The comparison of the page's numbers with the findings lists they lead to is in tests/test_findings_scope_parity.py.
        """
        _, html = self.get(f"/cwe/{CWE}")
        self.assertIn('data-env-findings="7"', html)
        self.assertIn('data-env-projects="4"', html)
        self.assertIn('data-env-environments="4"', html)
        self.assertIn('data-env-oldest="30"', html)
        self.assertNotIn("NOT-COUNTED", html)
        self.assertNotIn("libx advisory", html)      # a dependency finding is not an open code finding
        for severity in ("critical", "high", "medium", "low", "info"):
            self.assertIn(f'data-severity="{severity}"', html)
        self.assertIn("var(--sev-critical)", html)
        # The drill-downs.
        self.assertIn(f'href="/findings?cwe={CWE}&amp;category=code&amp;product_id={self.projects["alpha"]}"', html)
        self.assertIn(f'href="/findings?cwe={CWE}&amp;category=code&amp;cve={CVE_A}"', html)
        self.assertIn(f'href="/cve/{CVE_A}"', html)

    def test_the_owasp_card_is_2025_only_and_internal(self):
        _, html = self.get(f"/cwe/{CWE}")
        self.assertIn('data-owasp-category="A05"', html)
        self.assertIn("A05:2025", html)
        self.assertIn('href="/standards/owasp/2025/A05"', html)
        region = self.content(html)
        self.assertNotIn("2021", region)
        self.assertNotIn("owasp.org", region)

    def test_an_unmapped_cwe_says_so(self):
        resp, html = self.get(f"/cwe/{UNMAPPED}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("data-owasp-none", html)
        self.assertNotIn("data-owasp-category", html)
        self.assertNotIn("cwe-top25", html)

    def test_a_catalogued_cwe_without_open_findings_is_a_catalogue_page(self):
        resp, html = self.get(f"/cwe/{QUIET}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("data-no-findings", html)
        self.assertNotIn("data-open-findings", html)
        self.assertIn('data-env-findings="0"', html)
        self.assertNotIn('data-section="projects"', html)
        self.assertNotIn('data-section="related-cves"', html)
        self.assertNotIn("cwe09r-alpha", html)

    def test_aliases_redirect_to_the_canonical_address(self):
        for raw in ("CWE-89", "cwe-89", "0089", "CWE-0089"):
            with self.subTest(raw=raw):
                resp = self.client.get(f"/cwe/{raw}")
                self.assertEqual(resp.status_code, 301)
                self.assertTrue(resp.headers["Location"].endswith(f"/cwe/{CWE}"), resp.headers["Location"])

    def test_anything_that_is_not_a_cwe_number_is_404(self):
        for raw in ("0", "00", "-5", "89.0", "1234567", "abc", "CWE-", "CWE-0", "89a", "CWE-1234567"):
            with self.subTest(raw=raw):
                self.assertEqual(self.client.get(f"/cwe/{raw}").status_code, 404)

    def test_login_is_required(self):
        resp = self.app.test_client().get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/auth/login", resp.headers["Location"])

    # -- K1: a number the catalogue does not know ----------------------------------------------------------------

    def test_an_uncatalogued_number_with_a_visible_open_finding_is_a_fallback_page(self):
        resp, html = self.get(f"/cwe/{UNCAT}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Not in the bundled catalogue", html)
        self.assertIn("data-cwe-no-definition", html)
        self.assertNotIn("data-cwe-official-name", html)
        self.assertIn(f"CWE-{UNCAT}", html)
        self.assertIn('data-env-findings="1"', html)

    def test_an_uncatalogued_number_without_a_visible_open_finding_is_404(self):
        self.assertEqual(self.get(f"/cwe/{UNCAT_CLOSED}")[0].status_code, 404)
        self.assertEqual(self.get("/cwe/888888")[0].status_code, 404)
        self.assertEqual(self.get(f"/cwe/{UNCAT}", scope=self.pid("bravo"))[0].status_code, 404)
        self.assertEqual(self.get(f"/cwe/{UNCAT}", scope=[])[0].status_code, 404)

    def test_an_unknown_well_formed_number_gets_the_cwe_not_found_page_with_a_mitre_link(self):
        """CVP-12: still 404, but a CWE-specific page that names the catalogue and links to MITRE's definition."""
        from services import cwe_catalog
        version, released = cwe_catalog.version()
        for path, scope in ((f"/cwe/{UNCAT_CLOSED}", "unset"), ("/cwe/888888", "unset"),
                            (f"/cwe/{UNCAT}", self.pid("bravo")), (f"/cwe/{UNCAT}", [])):
            with self.subTest(path=path, scope=scope):
                resp, html = self.get(path, scope=scope)
                number = path.rsplit("/", 1)[-1]
                self.assertEqual(resp.status_code, 404)
                self.assertIn(f'data-cwe-not-found="{number}"', html)
                self.assertIn("data-cwe-unknown-text", html)
                self.assertIn(f"CWE-{number} is not in the bundled MITRE CWE catalogue (version {version}, ", html)
                self.assertIn("and appears in no open finding you can see. The number may be wrong, or it may have "
                              "been added in a newer MITRE release.", html)
                self.assertIn(f'href="https://cwe.mitre.org/data/definitions/{number}.html"', html)
                self.assertIn('rel="noopener noreferrer"', html)
                self.assertNotIn("This page is a false positive.", html)
        self.assertTrue(released)

    def test_a_malformed_number_and_the_alias_refusal_keep_the_generic_404(self):
        for raw in ("0", "1234567", "abc", "CWE-", "CWE-0", "89a", "CWE-1234567"):
            with self.subTest(raw=raw):
                resp, html = self.get(f"/cwe/{raw}")
                self.assertEqual(resp.status_code, 404)
                self.assertIn("This page is a false positive.", html)
                self.assertNotIn("data-cwe-not-found", html)

    def test_a_catalogued_or_visible_number_is_not_the_not_found_page(self):
        for path in (f"/cwe/{QUIET}", f"/cwe/{UNCAT}"):
            with self.subTest(path=path):
                resp, html = self.get(path)
                self.assertEqual(resp.status_code, 200)
                self.assertNotIn("data-cwe-not-found", html)

    # -- K4: an unreadable catalogue ------------------------------------------------------------------------------

    def test_an_unreadable_catalogue_is_a_500_with_a_reference_and_no_exception_text(self):
        with patch("services.cwe_catalog.entry", side_effect=OSError("secret-path-cwe09r")):
            with self.assertLogs("utils.errors", level="ERROR") as logs:
                resp, html = self.get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 500)
        reference = re.search(r"correlation_id=(\w+)", logs.output[0]).group(1)
        self.assertIn(f'data-error-reference="{reference}"', html)
        self.assertNotIn("secret-path-cwe09r", html)
        self.assertIn("secret-path-cwe09r", logs.output[0])
        self.assertNotIn("SQL injection", html)      # no page that passes a missing definition off as data

    def test_an_unreadable_catalogue_answers_json_clients_in_json(self):
        with patch("services.cwe_catalog.version", side_effect=OSError("secret-path-cwe09r")):
            resp = self.client.get(f"/cwe/{CWE}", headers={"Accept": "application/json"})
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(resp.get_json()["error"], "internal_error")
        self.assertNotIn(b"secret-path-cwe09r", resp.data)

    # -- failed counts and scope ----------------------------------------------------------------------------------

    def test_failed_counts_show_the_catalogue_and_a_fixed_message(self):
        with patch("services.cwe_page_service._load_summary", side_effect=RuntimeError("boom-cwe09r")):
            resp, html = self.get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("SQL injection", html)
        self.assertIn("data-counts-failed", html)
        self.assertIn("Counts could not be loaded.", html)
        self.assertNotIn("data-open-findings", html)
        self.assertNotIn("boom-cwe09r", html)
        self.assertNotIn("cwe09r-alpha", html)

    def test_an_unresolvable_scope_fails_closed(self):
        with patch("services.portfolio_reach_service.viewer_scope", side_effect=RuntimeError("boom")):
            resp, html = self.get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("SQL injection", html)
        self.assertIn("Counts could not be loaded.", html)
        for name in self.projects:
            self.assertNotIn(f"cwe09r-{name}", html)

    # -- access ----------------------------------------------------------------------------------------------------

    def test_a_scoped_viewer_sees_nothing_of_a_project_outside_the_scope(self):
        resp, html = self.get(f"/cwe/{CWE}", scope=self.pid("bravo"))
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-env-findings="1"', html)
        self.assertIn("cwe09r-bravo", html)
        for name in ("alpha", "charlie", "hidden"):
            self.assertNotIn(f"cwe09r-{name}", html)
        for trace in HIDDEN_TRACES[:-1]:
            self.assertNotIn(trace, html)
        self.assertIn("Counts cover only the projects you can access.", html)
        # The catalogue is the same for everyone.
        self.assertIn("Improper Neutralization of Special Elements used in an SQL Command", html)

    def test_an_empty_scope_names_no_project(self):
        resp, html = self.get(f"/cwe/{CWE}", scope=[])
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-env-findings="0"', html)
        self.assertIn("data-no-findings", html)
        for name in self.projects:
            self.assertNotIn(f"cwe09r-{name}", html)
        for trace in HIDDEN_TRACES:
            self.assertNotIn(trace, html)

    def test_an_admin_sees_every_project_and_a_scoped_note_is_absent(self):
        _, html = self.get(f"/cwe/{CWE}")
        for name in ("alpha", "bravo", "charlie", "hidden"):
            self.assertIn(f"cwe09r-{name}", html)
        self.assertIn("HIDDEN-TITLE-cwe09r", html)
        self.assertNotIn("Counts cover only the projects you can access.", html)

    def test_a_user_role_viewer_holding_every_project_gets_no_scoped_note(self):
        """N18: the viewer baseline gives a plain user every project, so nothing is narrowed and nothing is said."""
        self.login(self.dev_id)
        resp, html = self.get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-env-findings="7"', html)
        self.assertNotIn("Counts cover only the projects you can access.", html)
        self.assertNotIn("Your access", html)

    def test_a_user_role_viewer_narrowed_to_fewer_projects_still_sees_the_note(self):
        self.login(self.dev_id)
        resp, html = self.get(f"/cwe/{CWE}", scope=self.pid("alpha", "bravo", "charlie"))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Counts cover only the projects you can access.", html)
        self.assertIn("Your access", html)
        self.assertNotIn("cwe09r-hidden", html)

    # -- escaping, no network ---------------------------------------------------------------------------------------

    def test_finding_text_is_escaped(self):
        _, html = self.get(f"/cwe/{CWE}")
        self.assertNotIn(SCRIPT, html)
        self.assertIn("&lt;script&gt;alert(", html)

    def test_rendering_makes_no_outbound_call(self):
        import socket

        def refuse(*a, **k):
            raise AssertionError("outbound network call while rendering the CWE page")
        with patch("requests.sessions.Session.request", side_effect=refuse), \
                patch("urllib.request.urlopen", side_effect=refuse), \
                patch.object(socket, "create_connection", side_effect=refuse):
            for number in (CWE, UNCAT, QUIET):
                with self.subTest(number=number):
                    self.assertEqual(self.client.get(f"/cwe/{number}").status_code, 200)

    # -- HTML basics ------------------------------------------------------------------------------------------------

    def test_title_landmarks_and_headers(self):
        _, html = self.get(f"/cwe/{CWE}")
        self.assertRegex(html, r"<title>CWE-89 · SQL injection \| [^<]+</title>")
        self.assertIn("<main", html)
        self.assertEqual(self.content(html).count("<h1"), 1)
        self.assertIn('<nav aria-label="breadcrumb">', html)
        self.assertIn('aria-current="page"', html)
        self.assertEqual(self.content(html).count('<th scope="col">'), 4)
        for heading in ("Definition", "OWASP Top 10 2025", "Open findings", "In our environment", "Sources"):
            self.assertRegex(self.content(html), re.compile(rf"<h2[^>]*>\s*<span[^>]*>.*?</span>{re.escape(heading)}\s*</h2>", re.S))
        self.assertIn('lang="en"', html)

    def test_the_only_outside_link_is_the_mitre_definition(self):
        _, html = self.get(f"/cwe/{CWE}")
        outside = re.findall(r'<a [^>]*href="(https?://[^"]+)"[^>]*>', self.content(html))
        # The footer's links to the product's own source and website, on a tree that names them, are not this page's.
        self.assertEqual([link for link in outside if link not in (source_code_url(), website_url())], [MITRE])
        anchor = re.search(rf'<a [^>]*href="{re.escape(MITRE)}"[^>]*>', html).group(0)
        self.assertIn('target="_blank"', anchor)
        self.assertIn('rel="noopener noreferrer"', anchor)
        self.assertIn("Opens outside this install.", html)
        self.assertIn("MITRE CWE 4.20", html)
        self.assertIn("data-cwe-attribution", html)

    def test_the_template_has_no_raw_hex_colour_and_no_inline_script(self):
        source = (ROOT / "templates" / "cwe" / "detail.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b", source))
        self.assertNotIn("<script", source)
        self.assertIsNone(re.search(r"\son[a-z]+=", source))
        self.assertIsNone(re.search(r"https?://", source))

    # -- the link matrix ---------------------------------------------------------------------------------------------

    def test_the_cve_page_links_its_weaknesses_here(self):
        resp, html = self.get(f"/cve/{CVE_A}")
        self.assertEqual(resp.status_code, 200)
        self.assertRegex(html, rf'<a [^>]*href="/cwe/{CWE}"[^>]*data-cwe-link>CWE-{CWE}</a>')
        self.assertNotIn(MITRE, html)

    def test_the_finding_page_links_its_cwe_here(self):
        resp, html = self.get(f"/finding/{self.dep_id}")
        self.assertEqual(resp.status_code, 200)
        self.assertRegex(html, rf'<a href="/cwe/{CWE}"[^>]*data-cwe-link>CWE-{CWE}</a>')
        self.assertNotIn("CWE-CWE", html)
        self.assertNotIn(MITRE, html)

    def test_a_stored_cwe_that_is_not_a_number_is_text_not_a_link(self):
        resp, html = self.get(f"/finding/{self.free_id}")
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('href="/cwe/', html)
        self.assertIn("../../evil", html)

    def test_the_finding_evidence_row_links_here(self):
        from types import SimpleNamespace
        from services.threat_assessment_service import _taxonomy_evidence
        for stored in ("89", "CWE-89"):
            with self.subTest(stored=stored):
                rows = _taxonomy_evidence(SimpleNamespace(cwe=stored), lambda tag: None)
                cwe_row = [r for r in rows if r.key == "CWE"][0]
                self.assertEqual((cwe_row.value, cwe_row.href), ("CWE-89", "/cwe/89"))
        resp, html = self.get(f"/finding/{self.sast_id}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn('href="/cwe/89"', html)
        self.assertNotIn(MITRE, html)

    def test_the_standards_page_links_its_cwes_here(self):
        resp, html = self.get("/standards/owasp/2025/A05")
        self.assertEqual(resp.status_code, 200)
        self.assertRegex(html, rf'<a href="/cwe/{CWE}"[^>]*data-cwe-link>\s*CWE-{CWE}\s*</a>')
        row = re.search(r'data-cwe="89".*?</li>', html, re.S).group(0)
        self.assertIn(f'href="/cwe/{CWE}"', row)
        # The count stays the findings list's link.
        self.assertRegex(row, rf'href="/findings\?cwe={CWE}&amp;category=code"[^>]*data-cwe-count')
        self.assertNotIn("cwe.mitre.org", html)
        self.assertNotIn("View Mitre Definition", html)

    # -- Turkish -----------------------------------------------------------------------------------------------------

    def test_the_page_is_translated_and_the_catalogue_text_is_not(self):
        self.login(self.tr_id)
        resp, html = self.get(f"/cwe/{CWE}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Ortak Zayıflık Numaralandırması", html)
        for label in ("Zayıflık", "Temel", "Kararlı"):
            self.assertIn(f">{label}</span>", html)
        self.assertIn("Paketli katalog", html)
        self.assertIn("Rehberi aç", html)
        self.assertIn("Improper Neutralization of Special Elements used in an SQL Command", html)
        self.assertNotIn("Common Weakness Enumeration", html)

    # -- the SQL budget ------------------------------------------------------------------------------------------------

    def _selects(self, number):
        self.client.get(f"/cwe/{number}")      # warm the app-level caches (branding, settings)
        # Only this thread's statements (sql_counter): a background thread the app started could land a SELECT in
        # the window (the flake adca4111 fixed here first).
        with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
            resp = self.client.get(f"/cwe/{number}")
        self.assertEqual(resp.status_code, 200)
        return len(seen)

    def test_the_whole_request_stays_within_the_select_budget_for_an_admin(self):
        counts = {number: self._selects(number) for number in (CWE, SMALL, BIG, QUIET)}
        for number, count in counts.items():
            with self.subTest(number=number):
                self.assertLessEqual(count, SELECT_CEILING_ADMIN, counts)
                self.assertLessEqual(count, 15)
        self.assertEqual(counts[SMALL], counts[BIG])      # no per-finding or per-project query

    def test_the_whole_request_stays_within_the_select_budget_for_a_scoped_user(self):
        self.login(self.dev_id)
        counts = {number: self._selects(number) for number in (CWE, SMALL, BIG, QUIET)}
        for number, count in counts.items():
            with self.subTest(number=number):
                self.assertLessEqual(count, SELECT_CEILING_SCOPED, counts)
                self.assertLessEqual(count, 15)
        self.assertEqual(counts[SMALL], counts[BIG])


if __name__ == "__main__":
    unittest.main()
