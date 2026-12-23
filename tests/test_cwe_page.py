"""
CVP-09 part 1: the CWE page's view model (`services/cwe_page_service.py`) and migration 233.

Pins:
- the open code finding set is the one `/findings?cwe=<n>&category=code` lists for the same viewer, built through the
  findings list's own filter reader (`read_finding_filters` / `workbench_filters`) and query builder, and each
  drill-down (`product_id=`, `cve=`) lists its group's number;
- the viewer's scope: None = everything, a list = only those projects (no hidden project name, title, path,
  environment or CVE anywhere in the view model), `[]` = no query at all; an unresolvable scope fails closed;
- FP, duplicate, out-of-scope, risk-accepted, mitigated, inactive and dependency (`sca`, `os-package`) rows are never
  counted; an environment without an engagement is counted through `product_id`;
- the limits (6 findings, 5 projects, 6 CVEs) and what is left over, deterministic order;
- the SQL budget: exactly 4 SELECTs for a CWE with open findings, whatever their number, 1 without, 0 for `[]`;
- K1 (b) catalogue miss, K4 (a) unreadable catalogue, OWASP 2025 only, Top 25;
- the queries can use `ix_n_finding_cwe_open` (EXPLAIN with seq scans disabled: on a few dozen rows the planner
  rightly prefers a seq scan, so the plan with them disabled is what shows the index predicate matches);
- migration 233: the index exists, is valid and partial, and the migration can run again (also after a dropped or an
  INVALID leftover index).

`make_cwe_page()` is the view-model fixture for CVP-09 part 2 (route and template): fictional data, no database.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import text

from tests import pg_support
from tests import sql_counter

CWE = 89
BIG = 79          # many open findings over seven projects: the limits and the SELECT budget
SMALL = 22        # the same shape with three findings
QUIET = 1004      # in the catalogue, no open finding
UNCAT = 999998    # not in the catalogue, one open finding in alpha
UNCAT_CLOSED = 999997   # not in the catalogue, only a closed finding

CVE_A = "CVE-2026-0089"
CVE_B = "CVE-2026-0189"      # a GHSA-only finding's resolved CVE (ADV-12)
HIDDEN_CVE = "CVE-2026-0666"

HIDDEN_TRACES = ("cwe09-hidden", "HIDDEN-TITLE-cwe09", "/srv/hidden-cwe09/app.py", "hidden-env-cwe09", HIDDEN_CVE)

TODAY = datetime.now(timezone.utc).date()


# -- the view-model fixture for part 2 -----------------------------------------------------------------------------

def make_cwe_page(**overrides):
    """A fully populated `CwePage` for CWE-89 with fictional data, no database. Keyword arguments replace fields.

    Variants part 2 needs: `make_cwe_page(in_catalogue=False, name='', short_name='', description='', kind='',
    abstraction='', status='')` (K1 fallback), `make_empty_cwe_page()` (no open finding), `make_failed_cwe_page()`.
    """
    from services.cwe_page_service import (CveGroup, CwePage, CweEnvironment, FindingRow, OwaspCategory,
                                           ProjectRow, SeverityCount)
    found = TODAY - timedelta(days=42)
    page = CwePage(
        number=89,
        in_catalogue=True,
        name="Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        short_name="SQL injection",
        description="The product constructs all or part of an SQL command using externally-influenced input.",
        kind="weakness",
        abstraction="Base",
        status="Stable",
        top25_rank=3,
        top25_year=2024,
        owasp_categories=[OwaspCategory(code="A05", version="2025", name="Injection",
                                        summary="Untrusted data reaches an interpreter as part of a command.")],
        environment=CweEnvironment(
            open_findings=14, projects=6, environments=8, oldest_open_days=42,
            severity=[SeverityCount("critical", 2), SeverityCount("high", 5), SeverityCount("medium", 4),
                      SeverityCount("low", 2), SeverityCount("info", 1)],
            top_projects=[ProjectRow(project_id=100 + i, name=f"demo-service-{i}", findings=n, environments=1)
                          for i, n in enumerate((5, 3, 2, 2, 1))],
            more_projects=1, more_findings=1, scoped=False, failed=False),
        findings=[FindingRow(finding_id=9000 + i, title=f"SQL query built from request parameter #{i}",
                             severity=("Critical", "High", "High", "Medium", "Medium", "Low")[i],
                             project_id=100 + (i % 3), project_name=f"demo-service-{i % 3}",
                             environment_id=200 + i, environment_name="Tag Release", scanner="Semgrep JSON Report",
                             first_seen=found, age_days=42, file_path=f"src/app/repository_{i}.py", line=10 + i,
                             cve=CVE_A if i == 0 else "")
                  for i in range(6)],
        related_cves=[CveGroup(cve=CVE_A, findings=2), CveGroup(cve=CVE_B, findings=1)],
        more_cves=0,
        catalogue_version="4.20",
        catalogue_date="2026-04-30",
        catalogue_attribution="CWE content: Copyright (c) 2006-2026, The MITRE Corporation.",
        upstream_url="https://cwe.mitre.org/data/definitions/89.html",
        counts_failed=False,
    )
    for key, value in overrides.items():
        if not hasattr(page, key):
            raise AttributeError(f"CwePage has no field {key!r}")
        setattr(page, key, value)
    return page


def make_empty_cwe_page(scoped=False):
    """A catalogued CWE with no open finding in the viewer's scope."""
    from services.cwe_page_service import CweEnvironment
    return make_cwe_page(environment=CweEnvironment(scoped=scoped), findings=[], related_cves=[])


def make_failed_cwe_page():
    """The counts could not be loaded (a database error, or an unresolvable scope)."""
    from services.cwe_page_service import CweEnvironment
    return make_cwe_page(environment=CweEnvironment(scoped=True, failed=True), findings=[], related_cves=[],
                         counts_failed=True)


class FixtureAndNormalizeTest(unittest.TestCase):
    """No database."""

    def test_the_fixture_is_consistent(self):
        page = make_cwe_page()
        self.assertEqual(page.cwe_id, "CWE-89")
        self.assertEqual(page.more_findings, 14 - 6)
        self.assertEqual(sum(s.count for s in page.environment.severity), page.environment.open_findings)
        self.assertEqual(sum(p.findings for p in page.environment.top_projects) + page.environment.more_findings,
                         page.environment.open_findings)
        self.assertTrue(make_failed_cwe_page().counts_failed)
        self.assertEqual(make_empty_cwe_page().environment.open_findings, 0)
        with self.assertRaises(AttributeError):
            make_cwe_page(no_such_field=1)

    def test_normalize_cwe_id(self):
        from services.cwe_page_service import normalize_cwe_id
        for raw, number in (("89", 89), ("CWE-89", 89), ("cwe-89", 89), ("0089", 89), ("999999", 999999)):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_cwe_id(raw), number)
        for raw in ("", "0", "000", "-89", "89.0", "1e3", "CWE-", "1234567", "CWE-0", "89a", None, 89):
            with self.subTest(raw=raw):
                self.assertIsNone(normalize_cwe_id(raw))

    def test_no_owasp_2021_map_is_used(self):
        import inspect
        from services import cwe_page_service
        source = inspect.getsource(cwe_page_service)
        self.assertNotIn("CWE_TO_OWASP_2021", source)
        self.assertNotIn("OWASP_TOP_10_2021", source)


# -- the service against PostgreSQL --------------------------------------------------------------------------------

class CwePageServiceTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        with cls.app.app_context():
            from models import db, User
            from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                                       NativeScanTool, NativeTest, NativeFinding)
            from services import cwe_catalog
            assert cwe_catalog.entry(UNCAT) is None and cwe_catalog.entry(UNCAT_CLOSED) is None
            assert cwe_catalog.entry(QUIET) is not None

            admin = User(id="admin_cwe09", name="Admin CWE09", email="admin_cwe09@test.com")
            admin.role = "admin"
            dev = User(id="dev_cwe09", name="Dev CWE09", email="dev_cwe09@test.com")
            dev.role = "user"
            db.session.add_all([admin, dev])
            pt = NativeProduct(name="Type CWE09")
            db.session.add(pt)
            semgrep = (NativeScanTool.query.filter_by(name="Semgrep JSON Report").first()
                       or NativeScanTool(name="Semgrep JSON Report"))
            db.session.add(semgrep)
            db.session.flush()

            cls.projects, cls.tests = {}, {}
            names = ["alpha", "bravo", "charlie", "hidden"] + [f"p{i}" for i in range(7)]
            for name in names:
                prod = NativeProject(name=f"cwe09-{name}", prod_type_id=pt.id)
                db.session.add(prod)
                db.session.flush()
                env_name = "hidden-env-cwe09" if name == "hidden" else "prod"
                if name == "charlie":
                    # Created after the engagement merge: only product_id.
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

            # CWE-89, open code findings: alpha 3, bravo 1, charlie 1, hidden 2.
            add("alpha", cwe="89", severity="High", cve=CVE_A, priority=50, date=TODAY - timedelta(days=30))
            add("alpha", cwe="CWE-89", severity="Medium", cve=None, resolved_cve=CVE_B, priority=40)
            add("alpha", cwe="CWE-89", severity="Low", cve="GHSA-aaaa-bbbb-cccc", priority=30)
            add("bravo", severity="Critical", cve=CVE_A, priority=90)
            add("charlie", severity="Info", priority=10)
            hidden = dict(title="HIDDEN-TITLE-cwe09", file_path="/srv/hidden-cwe09/app.py", cve=HIDDEN_CVE)
            add("hidden", priority=99, **hidden)
            add("hidden", priority=98, **hidden)
            # Not open code risk: none of these may be counted anywhere.
            add("alpha", false_p=True, title="NOT-COUNTED")
            add("alpha", duplicate=True, title="NOT-COUNTED")
            add("alpha", out_of_scope=True, title="NOT-COUNTED")
            add("alpha", risk_accepted=True, title="NOT-COUNTED")
            add("alpha", active=False, mitigated=datetime(2026, 9, 1), title="NOT-COUNTED")
            add("alpha", active=False, title="NOT-COUNTED")
            add("alpha", tags=["trivy", "sca"], title="NOT-COUNTED", cve="CVE-2026-0999")
            add("alpha", tags=["trivy", "os-package"], title="NOT-COUNTED", cve="CVE-2026-0998")
            add("alpha", cwe="CWE-890", title="NOT-COUNTED")
            add("alpha", cwe="CWE-8", title="NOT-COUNTED")

            # BIG: 43 open findings over p0..p6 (12, 10, 8, 6, 4, 2, 1), eight CVEs.
            i = 0
            for project, count in zip([f"p{n}" for n in range(7)], (12, 10, 8, 6, 4, 2, 1)):
                for _ in range(count):
                    add(project, cwe=f"CWE-{BIG}", cve=f"CVE-2025-{1000 + i % 8}", priority=i,
                        title=f"XSS {i}")
                    i += 1
            # SMALL: the same shape, three findings.
            add("p0", cwe=str(SMALL), cve="CVE-2025-2200", priority=1)
            add("p0", cwe=str(SMALL), priority=2)
            add("p1", cwe=f"CWE-{SMALL}", priority=3)
            # Catalogue misses.
            add("alpha", cwe=str(UNCAT), title="Uncatalogued weakness")
            add("alpha", cwe=str(UNCAT_CLOSED), active=False, mitigated=datetime(2026, 9, 1))
            db.session.commit()
            cls.admin_id, cls.dev_id = admin.id, dev.id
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
        self.ctx = self.app.test_request_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(self.db.session.remove)

    # -- helpers -------------------------------------------------------------------------------------------------

    def test_cwe_issue_rule_links_list_and_role_gated_single_select(self):
        from models.native import NativeIssueRule, NativeProject
        from lxml.html import fromstring
        user = self.user(self.admin_id)
        original_role, original_locale = user.role, user.locale
        portfolio = self.db.session.get(NativeProject, self.projects['alpha']).prod_type_id
        rules = [NativeIssueRule(name=f'Named CWE rule {i}', cwes=['CWE-89'], cves=[],
                                 scope_type=('installation', 'project', 'portfolio')[i % 3],
                                 scope_id=(None, self.projects['alpha'], portfolio)[i % 3],
                                 enabled=i != 0, mode='dry_run' if i % 2 else 'live') for i in range(6)]
        rules.append(NativeIssueRule(name='Unrelated CWE rule', cwes=['CWE-79'], scope_type='installation', scope_id=None))
        self.db.session.add_all(rules)
        self.db.session.commit()
        ids = [r.id for r in rules]
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'], sess['_fresh'] = user.id, True
        try:
            for role in ('admin', 'sec_admin', 'manager', 'po', 'user'):
                user.role = role
                self.db.session.commit()
                for number in (CWE, QUIET, UNCAT_CLOSED):
                    with self.subTest(role=role, number=number):
                        with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
                            response = client.get(f'/cwe/{number}')
                        body = response.get_data(as_text=True)
                        allowed = role in ('admin', 'sec_admin') and number != UNCAT_CLOSED
                        self.assertEqual('data-create-issue-rule' in body, allowed)
                        self.assertEqual(len([s for s in seen if 'n_issue_rule' in s]), int(allowed))
                        self.assertEqual('data-identifier-rules' in body, allowed and number == CWE)
                        if allowed:
                            link = fromstring(body).xpath('//*[@data-create-issue-rule]')[0].get('href')
                            self.assertIn('scope=installation', link)
                            self.assertIn(f'cwes=CWE-{number}', link)
                        if allowed and number == CWE:
                            section = fromstring(body).xpath('//*[@data-identifier-rules]')[0]
                            self.assertEqual(len(section.xpath('.//*[@data-identifier-rule]')), 5)
                            for label in ('Off', 'Dry run', 'Live', '+1 more', 'All projects', 'Project', 'Product',
                                          'cwe09-alpha', 'Type CWE09'):
                                self.assertIn(label, section.text_content())
                            self.assertNotIn('Named CWE rule 5', section.text_content())
                            self.assertNotIn('Unrelated CWE rule', section.text_content())
            user.role, user.locale = 'admin', 'tr'
            self.db.session.commit()
            from flask_babel import refresh
            refresh()
            self.assertIn("Bu CWE'yi anan issue kuralları", fromstring(client.get('/cwe/89').data).text_content())
        finally:
            user.role, user.locale = original_role, original_locale
            self.db.session.query(NativeIssueRule).filter(NativeIssueRule.id.in_(ids)).delete(synchronize_session=False)
            self.db.session.commit()

    def build(self, number=CWE, product_ids=None, **kw):
        from services.cwe_page_service import build_cwe_page
        return build_cwe_page(self.db.session, number, product_ids=product_ids, **kw)

    def pid(self, *names):
        return [self.projects[n] for n in names]

    def user(self, user_id):
        from models import User
        return self.db.session.get(User, user_id)

    def page_ids(self, number, product_ids):
        from models.native import NativeFinding
        from services.cwe_page_service import _scoped_query
        return {row[0] for row in _scoped_query(self.db.session, number, product_ids, NativeFinding.id).all()}

    def list_ids(self, user, extra_args=None, product_ids="unset", number=CWE):
        """The ids `/findings?cwe=<n>&category=code` lists for `user`: its own filter reader and query builder."""
        from werkzeug.datastructures import MultiDict
        from models.native import NativeFinding
        from routes.dashboard import workbench_filters
        from services.findings_service import FindingsService
        args = MultiDict({"cwe": str(number), "category": "code", **(extra_args or {})})
        filters = workbench_filters("all", args, user)
        if product_ids != "unset":
            filters["product_ids"] = product_ids
        query = FindingsService(self.db.session)._build_findings_query(**filters)
        return {row[0] for row in query.with_entities(NativeFinding.id).all()}

    def measure(self, fn):
        """(result, SELECT count, any other statement that is not a savepoint).

        Counts only what this thread runs: the listener sits on the engine, which a background thread of the app
        (a scheduler or retry thread `create_app()` started) shares, and its SELECT used to land in the window now and
        then (one run saw 1 where the empty scope expects 0). The request's locale is resolved first, the way the
        context processor does before any view runs: a gettext call in the view model (the OWASP summary) otherwise
        reads the branding context (`system_setting`) on a cold cache, which is not a findings query. The statements
        counted are kept in `self.counted` for the tests that name a table.
        """
        from flask_babel import get_locale
        get_locale()
        self.db.session.execute(text("SELECT 1"))     # the session holds its connection before counting
        with sql_counter.statements(self.db.engine) as statements:
            result = fn()
        seen = [s.lstrip().upper() for s in statements]
        selects = [s for s in seen if s.startswith("SELECT")]
        others = [s for s in seen if not s.startswith(("SELECT", "SAVEPOINT", "RELEASE SAVEPOINT",
                                                       "ROLLBACK TO SAVEPOINT"))]
        self.counted = seen
        return result, len(selects), others

    # -- the finding set -----------------------------------------------------------------------------------------

    def test_the_set_is_the_findings_list_set_for_an_admin(self):
        admin = self.user(self.admin_id)
        listed = self.list_ids(admin)
        self.assertEqual(len(listed), 7)
        self.assertEqual(self.page_ids(CWE, None), listed)
        self.assertEqual(self.build(product_ids=None).environment.open_findings, len(listed))
        self.assertEqual(self.page_ids(BIG, None), self.list_ids(admin, number=BIG))

    def test_the_set_is_the_findings_list_set_for_a_user_without_grants(self):
        """`viewer_scope` gives a non-admin every project as 'viewer' today; the set is still the list's."""
        from services.cwe_page_service import resolve_viewer_scope
        dev = self.user(self.dev_id)
        scope = resolve_viewer_scope(self.db.session, dev)
        self.assertFalse(scope.failed)
        self.assertLessEqual(set(self.projects.values()), set(scope.product_ids))
        self.assertEqual(self.page_ids(CWE, scope.product_ids), self.list_ids(dev))

    def test_a_scoped_set_is_the_findings_list_set_with_the_same_projects(self):
        admin = self.user(self.admin_id)
        for names in (("alpha",), ("alpha", "bravo"), ("hidden",), ("charlie",)):
            with self.subTest(names=names):
                scope = self.pid(*names)
                self.assertEqual(self.page_ids(CWE, scope), self.list_ids(admin, product_ids=scope))

    def test_each_drill_down_lists_its_group_count(self):
        admin = self.user(self.admin_id)
        for number in (CWE, BIG):
            page = self.build(number)
            for project in page.environment.top_projects:
                with self.subTest(number=number, project=project.name):
                    self.assertEqual(len(self.list_ids(admin, {"product_id": str(project.project_id)},
                                                       number=number)), project.findings)
            for group in page.related_cves:
                with self.subTest(number=number, cve=group.cve):
                    self.assertEqual(len(self.list_ids(admin, {"cve": group.cve}, number=number)), group.findings)

    def test_closed_and_dependency_rows_are_never_counted(self):
        page = self.build(product_ids=self.pid("alpha"))
        self.assertEqual(page.environment.open_findings, 3)
        self.assertFalse(any("NOT-COUNTED" in f.title for f in page.findings))
        self.assertNotIn("CVE-2026-0999", [g.cve for g in page.related_cves])
        self.assertNotIn("CVE-2026-0998", [g.cve for g in page.related_cves])

    def test_the_summary(self):
        env = self.build().environment
        self.assertEqual((env.open_findings, env.projects, env.environments), (7, 4, 4))
        self.assertEqual({s.severity: s.count for s in env.severity},
                         {"critical": 1, "high": 3, "medium": 1, "low": 1, "info": 1})
        self.assertEqual(env.oldest_open_days, 30)
        self.assertFalse(env.scoped)
        self.assertFalse(env.failed)

    def test_an_environment_without_an_engagement_is_counted(self):
        page = self.build(product_ids=self.pid("charlie"))
        self.assertEqual(page.environment.open_findings, 1)
        self.assertEqual([p.name for p in page.environment.top_projects], ["cwe09-charlie"])

    def test_related_cves_use_the_effective_cve_and_valid_ids_only(self):
        page = self.build()
        self.assertEqual([(g.cve, g.findings) for g in page.related_cves],
                         [(CVE_A, 2), (HIDDEN_CVE, 2), (CVE_B, 1)])
        self.assertEqual(page.more_cves, 0)
        self.assertEqual({f.cve for f in page.findings}, {CVE_A, CVE_B, HIDDEN_CVE, ""})

    # -- scope ---------------------------------------------------------------------------------------------------

    def test_a_scoped_viewer_sees_nothing_of_other_projects(self):
        page = self.build(product_ids=self.pid("alpha", "bravo"))
        self.assertEqual(page.environment.open_findings, 4)
        self.assertEqual(page.environment.projects, 2)
        self.assertTrue(page.environment.scoped)
        self.assertEqual([(g.cve, g.findings) for g in page.related_cves], [(CVE_A, 2), (CVE_B, 1)])
        shown = repr(page)
        for trace in HIDDEN_TRACES:
            self.assertNotIn(trace, shown)
        self.assertEqual({p.name for p in page.environment.top_projects}, {"cwe09-alpha", "cwe09-bravo"})

    def test_an_empty_scope_runs_no_query_and_names_nothing(self):
        page, selects, others = self.measure(lambda: self.build(product_ids=[]))
        self.assertEqual((selects, others), (0, []))
        self.assertEqual([s for s in self.counted if "N_FINDING" in s], [])
        self.assertTrue(page.in_catalogue)
        self.assertEqual((page.environment.open_findings, page.findings, page.related_cves), (0, [], []))
        self.assertTrue(page.environment.scoped)
        shown = repr(page)
        for name in self.projects:
            self.assertNotIn(f"cwe09-{name}", shown)

    def test_an_unresolvable_scope_fails_closed(self):
        from services.cwe_page_service import resolve_viewer_scope
        with patch("services.portfolio_reach_service.viewer_scope", side_effect=RuntimeError("boom")):
            scope = resolve_viewer_scope(self.db.session, self.user(self.dev_id))
        self.assertEqual((scope.product_ids, scope.failed), ([], True))
        page = self.build(product_ids=scope.product_ids, scope_failed=scope.failed)
        self.assertTrue(page.counts_failed)
        self.assertEqual(page.environment.open_findings, 0)
        self.assertNotIn("cwe09-", repr(page))

    def test_admin_scope_is_none(self):
        from services.cwe_page_service import resolve_viewer_scope
        scope = resolve_viewer_scope(self.db.session, self.user(self.admin_id))
        self.assertIsNone(scope.product_ids)
        self.assertFalse(scope.narrowed)

    def test_the_note_about_a_narrowed_scope_follows_the_projects_left_out(self):
        """N18: `narrowed` is True only when the scope leaves out a project; a user holding every project is not."""
        from services.cwe_page_service import resolve_viewer_scope
        dev = self.user(self.dev_id)
        every = sorted(self.projects.values())
        resolved = resolve_viewer_scope(self.db.session, dev)
        self.assertFalse(resolved.narrowed)                 # the viewer baseline: every project
        for label, ids, narrowed in (("every project", every, False),
                                     ("all but one", every[:-1], True),
                                     ("one project", self.pid("alpha"), True),
                                     ("none", [], True)):
            with self.subTest(label):
                with patch("services.portfolio_reach_service.viewer_scope", return_value=ids):
                    scope = resolve_viewer_scope(self.db.session, dev)
                self.assertEqual((scope.product_ids, scope.narrowed), (ids, narrowed))
                page = self.build(product_ids=scope.product_ids, scoped=scope.narrowed)
                self.assertEqual(page.environment.scoped, narrowed)
        failed = resolve_viewer_scope.__globals__["ViewerScope"](product_ids=[], failed=True, narrowed=True)
        self.assertTrue(failed.narrowed)

    # -- limits and order ----------------------------------------------------------------------------------------

    def test_the_limits_and_what_is_left_over(self):
        page = self.build(BIG)
        env = page.environment
        self.assertEqual((env.open_findings, env.projects), (43, 7))
        self.assertEqual([p.findings for p in env.top_projects], [12, 10, 8, 6, 4])
        self.assertEqual((env.more_projects, env.more_findings), (2, 3))
        self.assertEqual(len(page.findings), 6)
        self.assertEqual(page.more_findings, 37)
        self.assertEqual([f.title for f in page.findings], [f"XSS {i}" for i in range(42, 36, -1)])
        self.assertEqual(len(page.related_cves), 6)
        self.assertEqual(page.more_cves, 2)
        self.assertEqual([g.cve for g in page.related_cves[:3]], ["CVE-2025-1000", "CVE-2025-1001", "CVE-2025-1002"])
        self.assertEqual(repr(self.build(BIG)), repr(page))

    def test_the_preview_follows_the_findings_list_order(self):
        page = self.build()
        self.assertEqual([f.title for f in page.findings[:2]], ["HIDDEN-TITLE-cwe09", "HIDDEN-TITLE-cwe09"])
        bravo = page.findings[2]
        self.assertEqual((bravo.project_name, bravo.environment_name, bravo.scanner, bravo.severity),
                         ("cwe09-bravo", "prod", "Semgrep JSON Report", "Critical"))
        self.assertEqual(bravo.age_days, 10)

    # -- SQL budget ----------------------------------------------------------------------------------------------

    def test_the_select_budget_does_not_grow_with_the_findings(self):
        for number in (SMALL, BIG, CWE):
            for scope in (None, sorted(self.projects.values())):
                with self.subTest(number=number, scoped=scope is not None):
                    page, selects, others = self.measure(lambda: self.build(number, product_ids=scope))
                    self.assertGreater(page.environment.open_findings, 0)
                    self.assertEqual(selects, 4)
                    self.assertEqual(others, [])

    def test_a_cwe_without_open_findings_costs_one_select(self):
        page, selects, others = self.measure(lambda: self.build(QUIET))
        self.assertEqual((selects, others), (1, []))
        self.assertEqual(page.environment.open_findings, 0)

    # -- catalogue, K1, K4, OWASP, Top 25 ------------------------------------------------------------------------

    def test_the_catalogue_entry(self):
        page = self.build()
        self.assertTrue(page.in_catalogue)
        self.assertEqual(page.short_name, "SQL injection")
        self.assertIn("SQL Injection", page.name)
        self.assertEqual((page.kind, page.abstraction, page.status), ("weakness", "Base", "Stable"))
        self.assertTrue(page.description)
        self.assertEqual(page.catalogue_version, "4.20")
        self.assertIn("MITRE", page.catalogue_attribution)
        self.assertEqual(page.upstream_url, "https://cwe.mitre.org/data/definitions/89.html")

    def test_a_catalogued_cwe_without_findings_has_a_page(self):
        page = self.build(QUIET)
        self.assertIsNotNone(page)
        self.assertEqual((page.environment.open_findings, page.findings, page.related_cves), (0, [], []))

    def test_a_catalogue_miss_has_a_page_only_with_a_visible_open_finding(self):
        page = self.build(UNCAT)
        self.assertFalse(page.in_catalogue)
        self.assertEqual((page.name, page.description), ("", ""))
        self.assertEqual(page.environment.open_findings, 1)
        self.assertIsNone(self.build(UNCAT, product_ids=self.pid("bravo")))
        self.assertIsNone(self.build(UNCAT, product_ids=[]))
        self.assertIsNone(self.build(UNCAT_CLOSED))

    def test_an_unreadable_catalogue_raises(self):
        from services.cwe_page_service import CatalogueUnavailable
        with patch("services.cwe_catalog.entry", side_effect=OSError("gone")):
            with self.assertRaises(CatalogueUnavailable):
                self.build()

    def test_owasp_2025_only(self):
        from services.standards_data import CWE_TO_OWASP_2025
        page = self.build()
        self.assertEqual([(c.code, c.version, c.name) for c in page.owasp_categories], [("A05", "2025", "Injection")])
        self.assertTrue(page.owasp_categories[0].summary)
        for number in (22, 79, 352, 1004):
            with self.subTest(number=number):
                self.assertEqual([c.code for c in self.build(number).owasp_categories],
                                 sorted(set(CWE_TO_OWASP_2025.get(number, []))))
        self.assertEqual(self.build(UNCAT).owasp_categories, [])

    def test_top25(self):
        page = self.build()
        self.assertEqual((page.top25_rank, page.top25_year), (3, 2024))
        quiet = self.build(QUIET)
        self.assertEqual((quiet.top25_rank, quiet.top25_year), (None, None))

    # -- failure -------------------------------------------------------------------------------------------------

    def test_a_failing_query_leaves_the_catalogue_and_a_usable_session(self):
        with patch("services.cwe_page_service._load_top_projects", side_effect=RuntimeError("boom")):
            page = self.build()
        self.assertTrue(page.counts_failed)
        self.assertTrue(page.environment.failed)
        self.assertEqual((page.environment.open_findings, page.findings, page.related_cves), (0, [], []))
        self.assertTrue(page.in_catalogue)
        self.assertEqual(self.db.session.execute(text("SELECT 1")).scalar(), 1)

    # -- the index -----------------------------------------------------------------------------------------------

    def explain(self, query):
        sql = str(query.statement.compile(dialect=self.db.engine.dialect, compile_kwargs={"literal_binds": True}))
        # The claim is that the CWE index *can* serve these queries, not that the planner picks it on this fixture's
        # few rows: migration 234's `ix_n_finding_open_priority_date` (right order, no condition on the CWE) and the
        # join order cost the same or less on a table this small. The rollback below puts the competitor back.
        self.db.session.execute(text("DROP INDEX IF EXISTS ix_n_finding_open_priority_date"))
        self.db.session.execute(text("SET LOCAL enable_seqscan = off"))
        plan = "\n".join(r[0] for r in self.db.session.execute(text("EXPLAIN " + sql)))
        self.db.session.rollback()
        return plan

    def test_the_page_queries_can_use_the_partial_index(self):
        from sqlalchemy import func
        from models.native import NativeFinding
        from services.cwe_page_service import _scoped_query
        for scope in (None, self.pid("alpha", "bravo")):
            with self.subTest(scoped=scope is not None):
                plan = self.explain(_scoped_query(self.db.session, CWE, scope, func.count(NativeFinding.id)))
                self.assertIn("ix_n_finding_cwe_open", plan)

    def test_the_findings_list_query_can_use_it_too(self):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        query = (FindingsService(self.db.session)
                 ._build_findings_query(active_only=True, cwe=CWE, category="code")
                 .with_entities(NativeFinding.id))
        self.assertIn("ix_n_finding_cwe_open", self.explain(query))


# -- migration 233 -------------------------------------------------------------------------------------------------

NAME = "ix_n_finding_cwe_open"
MIGRATION = "233_finding_cwe_open_index"


class Migration233CweOpenIndexTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 233 included
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        self.addCleanup(self.db.session.remove)

    def _row(self):
        return self.db.session.execute(text(
            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)"),
            {"name": NAME}).first()

    def _count_named(self):
        return self.db.session.execute(text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'i' AND c.relname = :name AND n.nspname = current_schema()"), {"name": NAME}).scalar()

    def _recorded(self):
        return self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                       {"n": MIGRATION}).scalar()

    def test_the_index_exists_valid_and_partial(self):
        row = self._row()
        self.assertEqual(row[:2], ("n_finding", True))
        definition = row[2]
        self.assertIn("(cwe)", definition)
        for part in ("active", "mitigated IS NULL", "NOT false_p", "NOT duplicate", "NOT out_of_scope",
                     "NOT risk_accepted", "cwe IS NOT NULL"):
            self.assertIn(part, definition)
        # GREATEST/LEAST are fine; an aggregate never belongs in an index predicate.
        self.assertNotIn("max(", definition.lower())
        self.assertNotIn("min(", definition.lower())

    def test_the_model_declares_the_same_index(self):
        from models.native import NativeFinding
        from services.migration_service import M233_INDEX_NAME, M233_INDEX_WHERE
        index = next(i for i in NativeFinding.__table__.indexes if i.name == M233_INDEX_NAME)
        self.assertEqual([c.name for c in index.columns], ["cwe"])
        self.assertEqual(str(index.dialect_options["postgresql"]["where"]), M233_INDEX_WHERE)

    def test_it_is_recorded_once_and_after_232(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.index(MIGRATION), names.index("232_create_advisory_enrichment") + 1)
        self.assertEqual(sum(1 for n in names if n.startswith("233_")), 1)
        self.assertEqual(self._recorded(), 1)

    def test_running_it_again_changes_nothing_and_takes_no_lock(self):
        from services.migration_service import _migrate_233_finding_cwe_open_index, run_migrations
        before = self._row()
        with sql_counter.statements(self.db.engine) as seen:
            _migrate_233_finding_cwe_open_index(self.app)  # directly, twice, lock not held
            _migrate_233_finding_cwe_open_index(self.app)
        self.assertFalse([s for s in seen if "CREATE INDEX" in s.upper() or "DROP INDEX" in s.upper()])
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual(self._row(), before)
        self.assertEqual(self._count_named(), 1)
        self.assertEqual(self._recorded(), 1)

    def test_a_dropped_index_comes_back(self):
        from services.migration_service import _migrate_233_finding_cwe_open_index
        self.db.session.execute(text(f"DROP INDEX {NAME}"))
        self.db.session.commit()
        self.assertIsNone(self._row())
        _migrate_233_finding_cwe_open_index(self.app)
        _migrate_233_finding_cwe_open_index(self.app)
        self.assertEqual(self._row()[:2], ("n_finding", True))
        self.assertEqual(self._count_named(), 1)

    def test_an_invalid_leftover_is_rebuilt(self):
        """An interrupted CONCURRENTLY build leaves an INVALID index: made here by a unique build over duplicates."""
        from models.native import NativeProject, NativeEnvironment, NativeTest, NativeFinding
        from services.migration_service import M233_INDEX_WHERE, _migrate_233_finding_cwe_open_index
        prod = NativeProject(name="cwe09-mig")
        self.db.session.add(prod)
        self.db.session.flush()
        env = NativeEnvironment(name="prod", product_id=prod.id)
        self.db.session.add(env)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id)
        self.db.session.add(test)
        self.db.session.flush()
        for _ in range(2):
            self.db.session.add(NativeFinding(test_id=test.id, title="dup", severity="High", cwe="79"))
        self.db.session.commit()
        self.db.session.execute(text(f"DROP INDEX {NAME}"))
        self.db.session.commit()
        with self.db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            with self.assertRaises(Exception):
                conn.execute(text(f"CREATE UNIQUE INDEX CONCURRENTLY {NAME} ON n_finding (cwe) "
                                  f"WHERE {M233_INDEX_WHERE}"))
        self.assertEqual(self._row()[1], False)
        _migrate_233_finding_cwe_open_index(self.app)
        row = self._row()
        self.assertEqual(row[:2], ("n_finding", True))
        self.assertNotIn("UNIQUE", row[2])


if __name__ == "__main__":
    unittest.main()
