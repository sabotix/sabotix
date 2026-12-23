"""CVP-10 part 1: the findings catalogue's scope parity (internal plan, option c).

The pages that read findings use two access families. The catalogue family (this file) rests on one baseline: every
signed-in user is `viewer` on every project (`access_service.get_project_access_level`, `get_all_project_access_levels`).
`/findings` "all", the standards counts, `/api/search` and the API v1 session path are never scoped; the CWE and CVE
pages, the FDI-11 count and the home table are scoped by that baseline. Today both read the same set. The day the
baseline goes (multi-tenancy, or CVP-10 part 2), only the scoped half would narrow, and `/findings?cwe=<n>` would list
projects the CWE page does not show: a data exposure, not a layout problem.

Pins:
- the baseline itself (a user without grants is `viewer` on every project, `viewer_scope` lists them all);
- the catalogue family's entry points (plan section 4 A) show the same projects: for an administrator, a user without
  grants and a user with a grant on one project, each entry point's project set equals `viewer_scope(user)` (all
  projects for `None`), and its counts equal the counts of that scope;
- the tripwire: with the baseline removed, the same comparison must still hold. It does not today, so that test is
  an `expectedFailure`; it starts to pass (an "unexpected success") when part 2 gives the family one scope rule, and
  the marker is removed then.

The CWE page (CVP-09 part 2) is checked twice: at the service layer (`resolve_viewer_scope`, `build_cwe_page`) and
through its route, `GET /cwe/<n>`: the project names and the counters the page itself prints (`data-env-findings`,
`data-env-projects`) must equal the viewer's scope. The grant family (plan section 4 B) is not covered here: it has no
baseline and does not change.
"""
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

CWE = 89
CVE = "CVE-2026-0700"
OWASP = "A05"                                   # CWE 89 is filed under A05 Injection (2025)
NAMES = ("alpha", "bravo", "charlie")
USERS = ("admin", "plain", "granted")           # administrator, no grants, a developer grant on alpha
TODAY = datetime.now(timezone.utc).date()

PLAN = "internal plan"


class _ScopeParityApp(unittest.TestCase):
    """Three projects with one open code finding each (CWE 89, one CVE) and one false positive each."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import NativeAppUser, User, db
            from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                       NativeProjectMember, NativeScanTool, NativeTest)
            for uid, role in (("admin", "admin"), ("plain", "user"), ("granted", "user")):
                u = User(id=f"{uid}_cvp10", name=f"{uid} cvp10", email=f"{uid}_cvp10@example.com")
                u.role = role
                db.session.add(u)
                db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=f"{uid}_cvp10"))
            portfolio = NativeProduct(name="Portfolio cvp10")
            db.session.add(portfolio)
            tool = (NativeScanTool.query.filter_by(name="Semgrep JSON Report").first()
                    or NativeScanTool(name="Semgrep JSON Report"))
            db.session.add(tool)
            db.session.flush()
            cls.projects, cls.open_finding, cls.finding_project = {}, {}, {}
            for name in NAMES:
                project = NativeProject(name=f"cvp10-{name}", prod_type_id=portfolio.id)
                db.session.add(project)
                db.session.flush()
                env = NativeEnvironment(name="prod", product_id=project.id)
                db.session.add(env)
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                for false_p in (False, True):
                    finding = NativeFinding(
                        test_id=test.id, title=f"SQL query from input in {name}", severity="High",
                        date=TODAY - timedelta(days=5), cwe=str(CWE), cve=CVE, tags=["semgrep"],
                        file_path=f"src/{name}/db.py", line=3, active=True, false_p=false_p, duplicate=False,
                        out_of_scope=False, risk_accepted=False, priority=10)
                    db.session.add(finding)
                    db.session.flush()
                    cls.finding_project[finding.id] = project.id
                    if not false_p:
                        cls.open_finding[name] = finding.id
                cls.projects[name] = project.id
            db.session.add(NativeProjectMember(product_id=cls.projects["alpha"], user_id="granted_cvp10",
                                               access_level="developer"))
            db.session.commit()
            db.session.remove()
        cls.all_ids = set(cls.projects.values())
        cls.name_of = {pid: name for name, pid in cls.projects.items()}

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()

    # -- helpers -------------------------------------------------------------------------------------------------

    def uid(self, who):
        return f"{who}_cvp10"

    def user(self, who):
        from models import User, db
        return db.session.get(User, self.uid(who))

    def client(self, who):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = self.uid(who)
            sess["_fresh"] = True
        return client

    def ctx(self):
        return self.app.test_request_context("/findings")

    def projects_in(self, text):
        return {pid for pid, name in self.name_of.items() if f"cvp10-{name}" in text}

    def projects_of_findings(self, finding_ids):
        return {self.finding_project[fid] for fid in finding_ids if fid in self.finding_project}


@contextmanager
def baseline_removed():
    """The baseline gone: a user holds exactly the projects they have a grant on (an administrator still owns all).

    This is the single place that knows where the baseline lives (`get_all_project_access_levels`, its alias
    `get_all_product_access_levels` which `/` imports, and `get_project_access_level`). When part 2 moves the rule
    into one `catalogue_scope`, point the patches there; the comparison below stays as it is.
    """
    from services import access_service
    granted = access_service.get_user_project_access_map

    def all_levels(user):
        if not user or not getattr(user, "is_authenticated", False):
            return {}
        if user.role == "admin":
            return {pid: "owner" for (pid,) in access_service.db.session.query(access_service.NativeProject.id)}
        return granted(user)

    def one_level(user, project_id, access_map=None):
        if access_map is not None:
            return access_map.get(project_id)
        if not user or not getattr(user, "is_authenticated", False):
            return None
        return "owner" if user.role == "admin" else granted(user).get(project_id)

    with patch.object(access_service, "get_all_project_access_levels", all_levels), \
            patch.object(access_service, "get_all_product_access_levels", all_levels), \
            patch.object(access_service, "get_project_access_level", one_level):
        yield


class BaselinePinTest(_ScopeParityApp):

    def test_a_user_without_grants_is_viewer_on_every_project(self):
        """Pins the one rule the catalogue family rests on. If this fails, read the plan before touching it.

        `get_project_access_level` and `get_all_project_access_levels` give every signed-in user `viewer` where no
        grant exists, and `viewer_scope` is built from the second. `/findings`, the standards counts, `/api/search`
        and the API v1 session path are not scoped at all, so they only agree with the CWE and CVE pages while this
        holds. Removing it means giving those entry points the same scope first: CVP-10 part 2
        (internal plan, section 4 A).
        """
        from services.access_service import (get_all_project_access_levels, get_project_access_level,
                                             get_user_project_access_map)
        from services.portfolio_reach_service import viewer_scope
        with self.ctx():
            plain, granted, admin = self.user("plain"), self.user("granted"), self.user("admin")
            for pid in self.all_ids:
                self.assertEqual(get_project_access_level(plain, pid), "viewer", PLAN)
            self.assertEqual(get_all_project_access_levels(plain), {pid: "viewer" for pid in self.all_ids}, PLAN)
            self.assertEqual(set(viewer_scope(plain)), self.all_ids, PLAN)
            # An explicit grant raises one project and takes nothing from the others.
            self.assertEqual(get_project_access_level(granted, self.projects["alpha"]), "developer")
            self.assertEqual(get_project_access_level(granted, self.projects["bravo"]), "viewer")
            self.assertEqual(set(viewer_scope(granted)), self.all_ids, PLAN)
            # The administrator is unrestricted: None, never a list.
            self.assertIsNone(viewer_scope(admin))
            # The grant family has no baseline and must not gain one here.
            self.assertEqual(get_user_project_access_map(plain), {})
            self.assertEqual(get_user_project_access_map(granted), {self.projects["alpha"]: "developer"})


class ScopeParityTest(_ScopeParityApp):

    # -- one snapshot per user: the project set (or number) each entry point returns --------------------------------

    def snapshot(self, who):
        """`(scope, sets, numbers)` for `who`: the viewer's scope, and what every catalogue entry point shows."""
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters, workbench_filters
        from routes.standards import _get_active_finding_count_for_category
        from services import access_service
        from services.cwe_page_service import build_cwe_page, resolve_viewer_scope
        from services.cve_page_service import build_cve_page
        from services.findings_service import FindingsService
        from services.portfolio_reach_service import portfolio_reach, viewer_scope

        sets, numbers = {}, {}
        client = self.client(who)
        with self.ctx():
            from models import db
            user = self.user(who)
            service = FindingsService(db.session)
            raw_scope = viewer_scope(user)
            scope = self.all_ids if raw_scope is None else set(raw_scope) & self.all_ids

            # 1, 2: /findings "all": the list and the counters, from the workbench's own filters.
            filters = workbench_filters("all", MultiDict(), user)
            rows, total = service.get_all_findings(page=1, per_page=100, with_source=False, **filters)
            sets["findings list (all view)"] = {r["product_id"] for r in rows}
            numbers["findings list total"] = total
            numbers["findings counts total"] = service.get_finding_counts(**filters)["total"]
            reference = dict(filters, product_ids=sorted(scope))
            numbers["reference list total"] = service.count_findings(**reference)
            numbers["reference counts total"] = service.get_finding_counts(**reference)["total"]

            # 3: the bulk "select all matching" reader: read_finding_filters, as /projects/bulk calls it.
            resolved, _ = service.get_all_findings(page=1, per_page=100, with_source=False,
                                                   **read_finding_filters(MultiDict(), user))
            sets["bulk select-all reader"] = self.projects_of_findings(r["id"] for r in resolved)

            # 4: /cwe/<n>: its service, with the scope the route resolves (the route itself is read below).
            page = build_cwe_page(db.session, CWE, product_ids=resolve_viewer_scope(db.session, user).product_ids)
            sets["cwe page (service)"] = ({p.project_id for p in page.environment.top_projects}
                                          | {f.project_id for f in page.findings})
            numbers["cwe page open findings"] = page.environment.open_findings

            # 5: /cve/<id>: the service with the route's scope, and the route itself.
            cve = build_cve_page(db.session, CVE, product_ids=viewer_scope(user))
            sets["cve page (service)"] = {p.project_id for p in cve.environment.top_projects}
            numbers["cve page open findings"] = cve.environment.open_findings

            # 6: FDI-11 "also open in N other projects" (no current project: every project counts).
            reach = portfolio_reach(db.session, None, cve=CVE, current_project_id=None, user=user)
            numbers["fdi-11 projects"] = (reach or {}).get("projects", 0)

            # 7, 8: the rule behind /finding/<id> and /project/<id> (require_product_access('viewer')).
            sets["finding detail / project page rule"] = {
                pid for pid in self.all_ids if access_service.get_project_access_level(user, pid)}

            # 10: /standards counts.
            numbers["standards count"] = _get_active_finding_count_for_category({"code": OWASP, "version": "2025"})

        # 4: the route: the projects the page prints in its main content (the Projects card and the findings preview)
        # and the two counters of its "In our environment" box.
        res = client.get(f"/cwe/{CWE}")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        content = html[html.index("data-cwe-page"):html.index("</main>")]
        sets["cwe page (route)"] = self.projects_in(content)
        for key in ("findings", "projects"):
            counter = re.search(rf'data-env-{key}="(\d+)"', content)
            self.assertIsNotNone(counter, key)
            numbers[f"cwe page route {key}"] = int(counter.group(1))

        # 5: the route, by the project names its "In our environment" box prints.
        res = client.get(f"/cve/{CVE}")
        # CVP-12: a viewer whose scope holds no finding of this CVE (the baseline removed: scope []) and an install with
        # no feed row for it gets the empty state, status 404, with the same "no project named" box content.
        self.assertIn(res.status_code, (200, 404))
        sets["cve page (route)"] = self.projects_in(res.get_data(as_text=True))

        # 9: the home table and its pickers.
        res = client.get("/")
        self.assertEqual(res.status_code, 200)
        sets["home"] = self.projects_in(res.get_data(as_text=True))

        # 11: /api/search by finding id (the cache key carries no user, so it is emptied between calls).
        found = set()
        for name, fid in self.open_finding.items():
            cache = self.app.config.get("CACHE")
            if cache:
                cache.clear()
            res = client.get(f"/api/search?q={fid}")
            self.assertEqual(res.status_code, 200)
            if any(item.get("type") == "finding" and item.get("id") == fid for item in res.get_json()):
                found.add(self.projects[name])
        sets["api search"] = found

        # 12: API v1 with the session (no token).
        res = client.get("/api/v1/products")
        self.assertEqual(res.status_code, 200)
        sets["api v1 products"] = {p["info"]["id"] for p in res.get_json()["products"]} & self.all_ids
        listed = set()
        for pid in self.all_ids:
            res = client.get(f"/api/v1/products/{pid}/findings")
            self.assertEqual(res.status_code, 200)
            if res.get_json()["count"]:
                listed.add(pid)
        sets["api v1 product findings"] = listed
        return scope, sets, numbers

    def mismatches(self, who):
        """{entry point: (what it shows, what the viewer's scope allows)} for every entry point that differs."""
        scope, sets, numbers = self.snapshot(who)
        found = {name: (sorted(shown), sorted(scope)) for name, shown in sets.items() if shown != scope}
        one_open_each = len(scope)          # one open code finding of CWE 89 / the CVE / OWASP A05 per project
        for name in ("cwe page open findings", "cwe page route findings", "cwe page route projects",
                     "cve page open findings", "fdi-11 projects", "standards count"):
            if numbers[name] != one_open_each:
                found[name] = (numbers[name], one_open_each)
        for name, expected in (("findings list total", "reference list total"),
                               ("findings counts total", "reference counts total")):
            if numbers[name] != numbers[expected]:
                found[name] = (numbers[name], numbers[expected])
        if numbers["findings list total"] != numbers["findings counts total"]:
            found["findings list total vs counts"] = (numbers["findings list total"], numbers["findings counts total"])
        return found

    # -- the parity ----------------------------------------------------------------------------------------------

    def test_the_catalogue_family_shows_the_same_projects(self):
        for who in USERS:
            with self.subTest(user=who):
                self.assertEqual(self.mismatches(who), {}, f"the catalogue family no longer agrees: see {PLAN}, section 4 A")

    def test_the_fixture_is_not_vacuous(self):
        """Every entry point returns something for the administrator, so equality is not two empty sets."""
        scope, sets, numbers = self.snapshot("admin")
        self.assertEqual(scope, self.all_ids)
        for name, shown in sets.items():
            self.assertEqual(shown, self.all_ids, name)
        self.assertEqual(numbers["standards count"], len(self.all_ids))
        self.assertEqual(numbers["cwe page open findings"], len(self.all_ids))
        self.assertEqual(numbers["cwe page route findings"], len(self.all_ids))
        self.assertEqual(numbers["cwe page route projects"], len(self.all_ids))
        self.assertGreaterEqual(numbers["findings list total"], len(self.all_ids))

    def test_detail_and_project_pages_open_for_every_project_in_scope(self):
        """Entries 7 and 8 through the real routes: every project the rule allows opens, and its finding opens."""
        for who in USERS:
            client = self.client(who)
            for name, pid in self.projects.items():
                with self.subTest(user=who, project=name):
                    self.assertEqual(client.get(f"/project/{pid}").status_code, 200)
                    self.assertEqual(client.get(f"/finding/{self.open_finding[name]}").status_code, 200)

    # -- the tripwire --------------------------------------------------------------------------------------------

    def test_the_scoped_half_follows_the_baseline(self):
        """The mutation harness works: without the baseline the scoped entry points narrow. This is why the test
        below is expected to fail for the unscoped ones, not for a broken patch. It does not pin the unscoped ones."""
        from services.portfolio_reach_service import viewer_scope
        with baseline_removed():
            with self.ctx():
                self.assertEqual(viewer_scope(self.user("plain")), [])
                self.assertEqual(set(viewer_scope(self.user("granted"))), {self.projects["alpha"]})
                self.assertIsNone(viewer_scope(self.user("admin")))
            scope, sets, numbers = self.snapshot("plain")
            self.assertEqual(scope, set())
            for name in ("cwe page (service)", "cwe page (route)", "cve page (service)", "cve page (route)", "home",
                         "finding detail / project page rule"):
                self.assertEqual(sets[name], set(), name)
            for name in ("cwe page open findings", "cwe page route findings", "cwe page route projects",
                         "cve page open findings", "fdi-11 projects"):
                self.assertEqual(numbers[name], 0, name)

    @unittest.expectedFailure
    def test_the_family_still_agrees_without_the_baseline(self):
        """TRIPWIRE for removing the "every signed-in user is viewer" default (multi-tenancy, CVP-10 part 2).

        Same comparison as `test_the_catalogue_family_shows_the_same_projects`, with the baseline patched out
        (`baseline_removed`). It fails today, on purpose: `/findings` "all", the bulk select-all reader, the
        standards counts, `/api/search` and the API v1 session path do not read the baseline, so a user without
        grants would still be shown every project there while the CWE and CVE pages, the FDI-11 count and the home
        table show none. That is the exposure internal plan describes.

        When part 2 (one `catalogue_scope`) lands, this test passes and unittest reports an unexpected success: remove
        the `expectedFailure` marker in that change and leave the test body alone. Until then, a change that removes
        the default must not be merged on the strength of the pages that already follow it.
        """
        found = {}
        with baseline_removed():
            for who in USERS:
                mismatch = self.mismatches(who)
                if mismatch:
                    found[who] = mismatch
        names = sorted({name for mismatch in found.values() for name in mismatch})
        self.assertEqual(found, {}, f"entry points that ignore the baseline: {names}; see {PLAN}, section 4 A")


class WorkbenchProjectFilterTest(_ScopeParityApp):
    """SELECTOR-STD-01 P4 (F1): the Project filter of Findings, Triage and My queue offers exactly the Projects the
    tab lists, through the real pages, and the query parameter is still `product_id`.

    On top of the base fixture (admin, plain, granted = developer on alpha) a `maint` user is a maintainer on bravo and
    a developer on alpha. Findings offers the Projects the person holds a grant on (`read_finding_filters` lists
    nothing for any other `product_id`; an administrator reads every Project); Triage lists the Projects held at
    maintainer or owner level (an administrator every Project); My queue lists the granted ones (an administrator only
    the Projects they hold, which is none here).
    """

    FILTER = re.compile(r'<select\b[^>]*\bname="product_id"[^>]*>(.*?)</select>', re.S)
    OPTION = re.compile(r'<option\b([^>]*)>')

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.app.app_context():
            from models import NativeAppUser, User, db
            from models.native import NativeProjectMember
            user = User(id="maint_cvp10", name="maint cvp10", email="maint_cvp10@example.com")
            user.role = "user"
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name=user.name, last_name="", username="maint_cvp10"))
            db.session.add(NativeProjectMember(product_id=cls.projects["bravo"], user_id="maint_cvp10",
                                               access_level="maintainer"))
            db.session.add(NativeProjectMember(product_id=cls.projects["alpha"], user_id="maint_cvp10",
                                               access_level="developer"))
            db.session.commit()
            db.session.remove()

    def get(self, who, path):
        response = self.client(who).get(path)
        self.assertEqual(response.status_code, 200, (who, path, response.status_code))
        return response.get_data(as_text=True)

    def filter_options(self, html):
        """`(offered ids, selected ids)` of the one `<select name="product_id">` on the page."""
        blocks = self.FILTER.findall(html)
        self.assertEqual(len(blocks), 1, "the page has exactly one Project filter")
        offered, selected = [], []
        for attrs in self.OPTION.findall(blocks[0]):
            match = re.search(r'value="(\d+)"', attrs)
            if match:
                offered.append(int(match.group(1)))
                if re.search(r'\bselected\b', attrs):
                    selected.append(int(match.group(1)))
        self.assertEqual(len(offered), len(set(offered)), "an id twice")
        return set(offered), set(selected)

    def listed_titles(self, html):
        return {name for name in NAMES if f"SQL query from input in {name}" in html}

    def ids(self, *names):
        return {self.projects[name] for name in names}

    def test_findings_offers_the_granted_projects(self):
        expected = {"admin": self.all_ids, "plain": set(), "granted": self.ids("alpha"),
                    "maint": self.ids("alpha", "bravo")}
        for who, ids in expected.items():
            with self.subTest(user=who):
                offered, _ = self.filter_options(self.get(who, "/findings"))
                self.assertEqual(offered, ids)

    def test_triage_offers_only_the_projects_the_person_maintains_or_owns(self):
        expected = {"admin": self.all_ids, "plain": set(), "granted": set(), "maint": self.ids("bravo")}
        for who, ids in expected.items():
            with self.subTest(user=who):
                offered, _ = self.filter_options(self.get(who, "/triage"))
                self.assertEqual(offered, ids)

    def test_my_queue_offers_only_the_assigned_projects(self):
        expected = {"admin": set(), "plain": set(), "granted": self.ids("alpha"), "maint": self.ids("alpha", "bravo")}
        for who, ids in expected.items():
            with self.subTest(user=who):
                offered, _ = self.filter_options(self.get(who, "/my-queue"))
                self.assertEqual(offered, ids)

    def test_the_old_query_parameter_still_filters_and_is_kept_selected(self):
        bravo = self.projects["bravo"]
        for path, who in (("/findings", "maint"), ("/triage", "maint"), ("/my-queue", "maint")):
            with self.subTest(path=path):
                html = self.get(who, f"{path}?product_id={bravo}")
                self.assertEqual(self.filter_options(html)[1], {bravo})
                self.assertEqual(self.listed_titles(html), {"bravo"})

    def test_a_project_outside_the_tabs_scope_lists_nothing_and_is_not_offered(self):
        alpha, bravo = self.projects["alpha"], self.projects["bravo"]
        # maint is a developer on alpha: not Triage's, so a link to it lists nothing; granted holds no maintainer level
        for path, who, foreign in (("/triage", "maint", alpha), ("/triage", "granted", alpha),
                                   ("/my-queue", "granted", bravo), ("/my-queue", "plain", alpha),
                                   ("/findings", "granted", bravo), ("/findings", "plain", alpha)):
            with self.subTest(path=path, user=who, project=foreign):
                html = self.get(who, f"{path}?product_id={foreign}")
                offered, selected = self.filter_options(html)
                self.assertNotIn(foreign, offered)
                self.assertEqual(selected, set())
                self.assertEqual(self.listed_titles(html), set())
        with self.ctx():
            from werkzeug.datastructures import MultiDict
            from routes.dashboard import workbench_filters
            filters = workbench_filters("triage", MultiDict({"product_id": str(alpha)}), self.user("maint"))
            self.assertEqual(filters["product_ids"], [self.projects["bravo"]])   # the scope; the query ANDs the id
            self.assertEqual(filters["product_id"], alpha)

    def test_the_filter_is_the_shared_control_in_filter_mode(self):
        html = self.get("maint", "/triage")
        self.assertIn('data-scope-select', html)
        self.assertIn('data-kind="filter"', html)
        self.assertIn("All Projects", html)
        self.assertNotIn("required", self.FILTER.search(html).group(0).split(">")[0])


if __name__ == "__main__":
    unittest.main()
