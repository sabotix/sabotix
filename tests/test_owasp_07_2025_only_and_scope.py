"""
OWASP-07: the standards pages show OWASP 2025 only, with code and dependency
findings as two views that are never summed.

Production, 2026-09-28: every one of the 502 OWASP-tagged active findings has a
2025 tag, so the 2021 view lost nothing; 14,431 active dependency findings
(library) and 5,872 OS-package findings were counted nowhere, and A03:2025
Software Supply Chain Failures -- where OWASP files vulnerable components --
showed 0. Pins:

- 2021 URLs redirect to the 2025 equivalent through the OWASP-03 table;
- a dependency finding is defined by its own tag, per kind: `sca` (library),
  `os-package` without `sca` (OS package). Trivy secret, misconfiguration and
  licence findings are neither;
- the library row, the OS-package row and the code view never share a finding;
- each row's "view all" link lists exactly its count, through the one filter
  reader the bulk action also uses;
- the finding page's OWASP card shows 2025 codes, the 2021 code only as a note.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime
from html import unescape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

ADMIN = "admin_owasp07"


def _total(html):
    match = re.search(r'of <span class="fw-bold text-dark">(\d+)</span> findings', html)
    return int(match.group(1)) if match else None


class Owasp07Test(unittest.TestCase):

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
            from models.dashboard import FindingClassification
            from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                                       NativeTest, NativeFinding)
            from services.migration_service import run_migrations
            from services.taxonomy_service import TaxonomyService
            run_migrations(cls.app)
            TaxonomyService.invalidate_cache()

            admin = User(id=ADMIN, name="Admin OWASP07", email="admin_owasp07@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type OWASP07")
            db.session.add(pt)
            db.session.flush()

            tests = []
            for name in ("p-owasp07-one", "p-owasp07-two"):
                prod = NativeProject(name=name, prod_type_id=pt.id)
                db.session.add(prod)
                db.session.flush()
                eng = NativeEngagement(name=f"e-{name}", product_id=prod.id)
                db.session.add(eng)
                db.session.flush()
                env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
                db.session.add(env)
                db.session.flush()
                t = NativeTest(environment_id=env.id, scan_date=date.today())
                db.session.add(t)
                db.session.flush()
                tests.append(t)
            one, two = tests

            def finding(title, tags, severity="High", priority=None, test=one, mitigated=None, **kw):
                f = NativeFinding(
                    test_id=test.id, title=title, severity=severity, tags=tags, priority=priority,
                    active=mitigated is None, mitigated=mitigated, false_p=False, duplicate=False,
                    out_of_scope=False, risk_accepted=False, date=date.today(), **kw)
                db.session.add(f)
                db.session.flush()
                return f

            # Code: an OWASP-tagged SAST finding, with and without its 2021 tag.
            cls.sast_both = finding("sast both editions", ["OWASP-A01:2025", "OWASP-A01:2021"],
                                    file_path="src/a.py", line=3).id
            cls.sast_2025 = finding("sast 2025 only", ["OWASP-A05:2025"], file_path="src/b.py", line=4).id
            for fid in (cls.sast_both, cls.sast_2025):
                db.session.add(FindingClassification(finding_id=fid, source_type="sast"))

            # Library (`sca`): four open, one closed. The last carries an
            # OWASP tag as old data could; it still belongs to the library row.
            finding("lib critical", ["dependency-check", "sca"], "Critical", 900)
            finding("lib high", ["trivy", "sca"], "High", 500, test=two)
            finding("lib and os tags", ["trivy", "sca", "os-package"], "Medium", 100)
            finding("lib legacy owasp", ["dependency-check", "sca", "OWASP-A01:2025"], "Low", 50)
            finding("lib closed", ["trivy", "sca"], "Critical", 999, mitigated=datetime(2026, 9, 1))

            # OS packages (`os-package`, no `sca`): three open.
            finding("os high", ["trivy", "os-package"], "High", 800)
            finding("os low", ["trivy", "os-package"], "Low", 10)
            finding("os legacy owasp", ["trivy", "os-package", "OWASP-A01:2025"], "Medium", 20)

            # Trivy classes that are neither.
            finding("trivy secret", ["trivy", "secret"], "Critical", 950)
            finding("trivy misconfig", ["trivy", "misconfig"], "High", 400)
            finding("trivy license", ["trivy", "license"], "Low", 5)
            # A tag that only contains the letters of `sca` is not `sca`.
            finding("not sca", ["osca-lookalike"], "Low", 1)

            db.session.commit()
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = ADMIN
            sess["_fresh"] = True

    def _get(self, url, status=200):
        res = self.client.get(url)
        self.assertEqual(res.status_code, status, url)
        return res.data.decode("utf-8")

    def _titles(self, condition):
        from models import db
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        with self.app.app_context():
            rows = db.session.query(NativeFinding.title).filter(
                FindingsService._robust_active_filter(), condition).all()
            db.session.remove()
        return {r[0] for r in rows}

    # --- A. 2025 only; 2021 URLs redirect -------------------------------------

    def test_index_shows_2025_only(self):
        for url in ("/standards", "/standards/owasp", "/standards/owasp?version=2021"):
            html = self._get(url)
            self.assertIn("A01:2025", html)
            self.assertNotIn("A01:2021", html)
            self.assertNotIn("/standards/owasp/2021/", html)
            # No link offers 2021. (The language switcher's `next` field echoes the
            # requested URL, `?version=2021` included; that is not a link.)
            self.assertNotRegex(html, r'href="[^"]*version=2021')

    def test_every_2021_code_redirects_to_its_2025_equivalent(self):
        from services.standards_data import OWASP_TOP_10_2021_TO_2025
        self.assertEqual(len(OWASP_TOP_10_2021_TO_2025), 10)
        for code_2021, code_2025 in OWASP_TOP_10_2021_TO_2025.items():
            res = self.client.get(f"/standards/owasp/2021/{code_2021}")
            self.assertEqual(res.status_code, 302, code_2021)
            self.assertTrue(res.location.endswith(f"/standards/owasp/2025/{code_2025}"),
                            (code_2021, res.location))

    def test_redirect_details(self):
        # A06:2021 Vulnerable and Outdated Components is A03:2025, not A06:2025.
        self.assertTrue(self.client.get("/standards/owasp/2021/6").location
                        .endswith("/standards/owasp/2025/A03"))
        self.assertTrue(self.client.get("/standards/owasp/2021/A06?scope=dependency").location
                        .endswith("/standards/owasp/2025/A03?scope=dependency"))
        # A code 2021 never had goes to the index, not to a same-numbered page.
        self.assertTrue(self.client.get("/standards/owasp/2021/A99").location.endswith("/standards/owasp"))
        self.assertTrue(self.client.get("/standards/OWASP-A06:2021").location
                        .endswith("/standards/owasp/2025/A03"))
        self.assertTrue(self.client.get("/standards/OWASP-A03:2025").location
                        .endswith("/standards/owasp/2025/A03"))

    # --- D. the definition -----------------------------------------------------

    def test_dependency_kinds_are_defined_by_tag_and_disjoint(self):
        from services.findings_service import FindingsService as FS
        library = self._titles(FS._dependency_finding_filter("library"))
        os_package = self._titles(FS._dependency_finding_filter("os_package"))
        self.assertEqual(library, {"lib critical", "lib high", "lib and os tags", "lib legacy owasp"})
        self.assertEqual(os_package, {"os high", "os low", "os legacy owasp"})
        self.assertFalse(library & os_package)
        self.assertEqual(self._titles(FS._dependency_finding_filter(None)), library | os_package)
        for other in ("trivy secret", "trivy misconfig", "trivy license", "not sca"):
            self.assertNotIn(other, library | os_package)
        with self.assertRaises(ValueError):
            FS._dependency_finding_filter("container")

    def test_a_finding_with_both_tags_is_still_counted_once_as_a_library(self):
        """PARSE-12 follow-ups 2: the source classifier reads `os-package` before `sca` (a stored OS package that a
        reimport gave both tags is an OS package), but this filter keeps the rule approved here: a finding with both tags
        is counted once, as a library, and never as an OS package. The two readers differ on purpose; this pins the
        filter's side, on the same stored tags the classifier reads."""
        from models import db
        from models.native import NativeFinding
        from services.findings_service import FindingsService as FS
        library = self._titles(FS._dependency_finding_filter("library"))
        os_package = self._titles(FS._dependency_finding_filter("os_package"))
        self.assertIn("lib and os tags", library)
        self.assertNotIn("lib and os tags", os_package)
        with self.app.app_context():
            tags = db.session.query(NativeFinding.tags).filter(NativeFinding.title == "lib and os tags").scalar()
            db.session.remove()
        self.assertEqual(sorted(tags), ["os-package", "sca", "trivy"])
        self.assertEqual(FS._determine_auto_classification_values(test_type="Trivy Scan", tags=tags), "os")

    def test_code_scope_never_counts_a_dependency_finding(self):
        from routes.standards import _get_active_finding_count_for_category
        from services.taxonomy_service import TaxonomyService
        with self.app.app_context():
            guide = TaxonomyService.get_guide("OWASP", "2025", "A01")
            # Two dependency findings carry OWASP-A01:2025 as well; only the SAST one counts.
            self.assertEqual(_get_active_finding_count_for_category(guide), 1)

    # --- C. the scope parameter ----------------------------------------------

    def test_index_dependency_scope_shows_two_rows_only_under_a03(self):
        html = unescape(self._get("/standards?scope=dependency"))
        self.assertIn("Library dependencies: 4", html)
        self.assertIn("Operating system packages: 3", html)
        self.assertIn("category=sca", html)
        self.assertIn("category=os_package", html)
        self.assertNotIn("0 findings", html)  # no code counts in this scope
        self.assertIn("/standards/owasp/2025/A01?scope=dependency", html)

    def test_index_code_scope_is_todays_count(self):
        html = self._get("/standards")
        self.assertNotIn("Library dependencies", html)
        self.assertIn("/standards/owasp/2025/A01\"", html)  # default scope stays out of the URL

    def test_a03_detail_rows(self):
        html = unescape(self._get("/standards/owasp/2025/A03?scope=dependency"))
        library = html[html.index('data-dependency-kind="library"'):html.index('data-dependency-kind="os_package"')]
        os_row = html[html.index('data-dependency-kind="os_package"'):]
        self.assertIn("4 findings · 2 projects", library)
        self.assertIn("3 findings · 1 project", os_row)
        # Top by priority, closed excluded.
        self.assertLess(library.index("lib critical"), library.index("lib high"))
        self.assertLess(library.index("lib high"), library.index("lib and os tags"))
        self.assertNotIn("lib closed", library)
        # Each row names its project: the same package appears in many.
        self.assertIn('lib critical<span class="text-muted"> · p-owasp07-one</span>', library)
        self.assertIn('lib high<span class="text-muted"> · p-owasp07-two</span>', library)
        self.assertIn("/findings?category=sca", library)
        self.assertIn("View all 4", library)
        self.assertIn("/findings?category=os_package", os_row)
        self.assertIn("View all 3", os_row)

    def test_other_category_detail_in_dependency_scope(self):
        html = unescape(self._get("/standards/owasp/2025/A01?scope=dependency"))
        self.assertIn("dependency findings are counted under A03", html)
        self.assertNotIn("View all", html)
        self.assertIn("/standards/owasp/2025/A05?scope=dependency", html)  # sidebar keeps the scope
        self.assertIn('href="/standards/owasp?scope=dependency"', html)

    # --- E. /findings?category= -------------------------------------------------

    def test_each_row_link_lists_exactly_its_count(self):
        self.assertEqual(_total(self._get("/findings?category=sca")), 4)
        self.assertEqual(_total(self._get("/findings?category=os_package")), 3)

    def test_an_unknown_category_lists_nothing(self):
        self.assertEqual(_total(self._get("/findings?category=container")), 0)

    def test_the_filter_is_visible_kept_on_apply_and_removable(self):
        html = unescape(self._get("/findings?category=os_package&severity=High"))
        self.assertIn('<input type="hidden" name="category" value="os_package">', html)
        self.assertIn("Category: OS package", html)
        self.assertIn("?severity=High&", html)  # the chip's remove link drops only `category`
        self.assertIn("Clear all", self._get("/findings?category=sca"))
        self.assertIn("Category: Library dependency", unescape(self._get("/findings?category=sca")))

    def test_select_all_matching_resolves_the_same_set(self):
        from werkzeug.datastructures import MultiDict
        from models import db, User
        from routes.dashboard import read_finding_filters
        from services.findings_service import FindingsService
        with self.app.test_request_context():
            user = db.session.get(User, ADMIN)
            for category, expected in (("sca", 4), ("os_package", 3), ("nope", 0)):
                filters = read_finding_filters(MultiDict({"category": category}), user)
                _rows, total = FindingsService(db.session).get_all_findings(page=1, per_page=50, **filters)
                self.assertEqual(total, expected, category)
            db.session.remove()

    # --- B. the finding page card ----------------------------------------------

    def _owasp_section(self, finding_id):
        html = self._get(f"/finding/{finding_id}")
        start = html.index("OWASP Standards")
        return unescape(html[start:html.find("</section>", start)])

    def test_card_notes_the_2021_code_only_when_the_finding_has_it(self):
        section = self._owasp_section(self.sast_both)
        self.assertIn("A01:2025", section)
        self.assertIn("2021: A01", section)
        self.assertNotIn("A01:2021", section)  # no 2021 badge
        self.assertNotIn("2021:", self._owasp_section(self.sast_2025))


if __name__ == "__main__":
    unittest.main()
