"""PERF-03: the SQL budget of the findings workbench (/findings, /triage, /my-queue).

The three tabs are one page with three scopes and the busiest page in production. This file pins what a load
costs, the way tests/test_metrics_sql_budget.py does for the metrics pages:

* the number of SELECTs must not grow with the amount of data or with the rows on the page (an N+1 would): the
  same requests are measured on a small and on a larger dataset of the same shape, and page 1 (50 rows) against
  page 3 (fewer rows), for an admin, a sec_admin, a user who sees a few projects and a user with no grant;
* every tab has a ceiling, the heaviest case measured plus two.

Counts are taken without the application cache (`CACHE=None`) and without an enclosing app context, so every
request starts with an empty identity map and an empty cache: the strict, repeatable upper bound. Production caches
branding, the licence band and the sidebar badge, which only lowers these numbers.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"


from tests import pg_support
from tests import sql_counter
from app import create_app
from models import db, User
from models.dashboard import FindingClassification
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
    NativeProjectMember, NativeProjectTeam, NativeTeam, NativeTeamMember, NativeVulnIntel,
    NativeFindingAdvisoryVerdict, NativeNoFixAutoRA, SLAInstanceConfig, SLAProjectConfig,
)

PAGES = {'findings': '/findings', 'triage': '/triage', 'my_queue': '/my-queue'}

ROLES = (('admin', 'wb-admin'), ('sec_admin', 'wb-secadmin'), ('scoped', 'wb-dev'), ('nogrant', 'wb-nogrant'))

#: The most SELECTs a tab may issue in this file's dataset, over every role and filter measured, plus two. Measured
#: after PERF-03: 19 in the heaviest case of each tab (the user with project grants; admin 17). Before PERF-03 the
#: heaviest cases were findings 140, triage 140 and my_queue 112 on the grown dataset, and they grew with it (see
#: internal plan PERF-03). Lower a ceiling when a tab gets cheaper; never raise one without
#: saying in the plan what the page now does that it did not.
#: One more since 0.9.19: the page's newest AI verdicts, one query for all rows (`latest_assessments`).
CEILING = {'findings': 22, 'triage': 22, 'my_queue': 22}


def _today():
    return datetime.now(timezone.utc).date()


def _naive_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class WorkbenchSqlBudgetTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        with self.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(self.app)
            self._seed_base()
            self.first_project = db.session.query(NativeProject).order_by(NativeProject.id).first().id
            db.session.remove()
            self.engine = db.engine

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()

    # -- data ---------------------------------------------------------------------------------------

    def _seed_base(self):
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            if db.session.query(SLAInstanceConfig).filter_by(severity=sev).first() is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
        users = []
        for uid, role in (('wb-admin', 'admin'), ('wb-secadmin', 'sec_admin'), ('wb-dev', 'developer'),
                          ('wb-nogrant', 'developer')):
            u = User(id=uid, name=uid, email=f"{uid}@budget.test")
            u.role = role
            users.append(u)
        db.session.add_all(users)
        portfolios = [NativeProduct(name=f"Portfolio {i}") for i in range(3)]
        tools = [NativeScanTool(name=n) for n in ("Trivy Scan", "Semgrep Scan", "Gitleaks Scan")]
        team = NativeTeam(name="Workbench Team")
        db.session.add_all(portfolios + tools + [team])
        db.session.flush()
        self.portfolio_ids = [p.id for p in portfolios]
        self.tool_ids = [t.id for t in tools]
        self.team_id = team.id
        db.session.add(NativeTeamMember(team_id=self.team_id, user_id='wb-dev', role='member'))
        db.session.add_all([NativeVulnIntel(cve="CVE-2026-1001", kev_listed=True, epss_score=0.92),
                            NativeVulnIntel(cve="CVE-2026-1002", kev_listed=False, epss_score=0.45),
                            NativeVulnIntel(cve="CVE-2026-1003", kev_listed=False, epss_score=0.01)])
        self._n = 0
        self._add_projects(4, findings_per_test=24)
        db.session.commit()

    #: The developer's grants on the projects of one `_add_projects` call, by position: maintainer (direct),
    #: owner (through a team), developer (direct); the rest are not theirs. Triage shows the first two.
    _GRANTS = ('maintainer', 'owner', 'developer')

    def _add_projects(self, count, *, findings_per_test):
        today = _today()
        sevs = ('Critical', 'High', 'Medium', 'Low')
        levels = ('urgent', 'needs_action', 'medium', 'low', None)
        cves = ('CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003', 'CVE-2026-9999')
        existing = db.session.query(NativeProject).count()
        for p in range(count):
            proj = NativeProject(name=f"proj-{existing + p:03d}", prod_type_id=self.portfolio_ids[(existing + p) % 3])
            db.session.add(proj)
            db.session.flush()
            if p < len(self._GRANTS):
                level = self._GRANTS[p]
                if level == 'owner':
                    db.session.add(NativeProjectTeam(product_id=proj.id, team_id=self.team_id, access_level=level))
                else:
                    db.session.add(NativeProjectMember(product_id=proj.id, user_id='wb-dev', access_level=level))
            if p == 0:
                # A project-level SLA override, so the per-project policy lookup has something to find.
                db.session.add(SLAProjectConfig(product_id=proj.id, severity='Critical', days=7, enabled=True))
            for e in range(2):
                env = NativeEnvironment(name=f"env-{e}", product_id=proj.id)
                db.session.add(env)
                db.session.flush()
                for t in range(2):
                    test = NativeTest(environment_id=env.id, scan_tool_id=self.tool_ids[(e + t) % 3], title=f"t{t}",
                                      scan_date=today)
                    db.session.add(test)
                    db.session.flush()
                    findings = []
                    for _ in range(findings_per_test):
                        self._n += 1
                        n = self._n
                        # Every finding a different date (7 and 1500 are coprime; the grown dataset stays under 1500
                        # findings): `sort=age` orders by date alone and priority ties fall back to it, so equal
                        # dates would leave the row order to the planner and the HTML evidence could not compare.
                        f = NativeFinding(
                            test_id=test.id, title=f"f{n}", severity=sevs[n % 4],
                            date=today - timedelta(days=(n * 7) % 1500), active=True, verified=(n % 3 == 0),
                            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                            priority=(n * 37) % 1000, risk_level=levels[n % 5], under_review=(n % 6 == 0),
                            component_name=f"pkg-{n % 9}", component_version=f"1.{n % 4}.0",
                            sla_expiration_date=(today + timedelta(days=(n % 40) - 20)) if n % 2 else None,
                            cve=cves[n % 4] if n % 3 else None,
                            resolved_cve='CVE-2026-1002' if n % 3 == 0 and n % 2 == 0 else None)
                        mode = n % 7
                        if mode == 0:
                            f.active = False
                            f.mitigated = datetime.combine(today - timedelta(days=n % 25), datetime.min.time())
                        elif mode == 1:
                            f.risk_accepted = True
                        elif mode == 2:
                            f.false_p = True
                        findings.append(f)
                    db.session.add_all(findings)
                    db.session.flush()
                    for f in findings:
                        n = int(f.title[1:])
                        if n % 5 == 0:
                            db.session.add(FindingClassification(finding_id=f.id, source_type='package'))
                        if n % 4 in (1, 2):
                            v = NativeFindingAdvisoryVerdict(
                                finding_id=f.id, ecosystem='npm', package_name=f.component_name,
                                cve=f.cve, verdict='mismatch' if n % 4 == 1 else 'match',
                                content_result=('carries_code', 'partial', 'absent')[n % 3],
                                computed_at=_naive_now())
                            v.cpe_result = ('refuted', 'suspect', 'supported', 'unknown')[(n // 4) % 4]
                            db.session.add(v)
                        if n % 10 == 3:
                            db.session.add(NativeNoFixAutoRA(
                                finding_id=f.id, ecosystem='npm', package_name=f.component_name,
                                installed_version=f.component_version, status='active'))
        db.session.flush()

    def _grow(self):
        """Several times the data, same shape: more projects, environments, tests and findings, and more of them
        visible to the developer (the first three new projects carry the same three grants)."""
        with self.app.app_context():
            self._n = db.session.query(NativeFinding).count()
            self._add_projects(8, findings_per_test=30)
            db.session.commit()
            db.session.remove()

    # -- measuring ----------------------------------------------------------------------------------

    def _filters(self):
        """{name: query string} of the filter combinations measured."""
        return {
            'none': '',
            'severity': '?severity=High',
            'project': f'?product_id={self.first_project}',
            'advisory': '?advisory_verdict=mismatch&advisory_content=carries_code',
            'cpe': '?cpe_result=refuted',
            # INTG-09 part C: the `issue=` filter (an EXISTS on issue_link); the rows' chips are one query a page.
            'issue': '?issue=linked',
            'preset': '?preset=exploitable',
            'page3': '?page=3',
        }

    def _request(self, user_id, url):
        """(response, [(statement, parameters)] of its SELECTs) of one request, made without an outer app context."""
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        with sql_counter.statements(self.engine, kinds=('select', 'with')) as seen:
            response = client.get(url)
        return response, list(seen.records)

    def _measure_all(self, filters=None):
        """{(role, page, filter): SELECT count} for every role, tab and filter."""
        out = {}
        for role, user_id in ROLES:
            for page, path in PAGES.items():
                for name, qs in (filters or self._filters()).items():
                    response, selects = self._request(user_id, path + qs)
                    self.assertEqual(response.status_code, 200, f'{role} {page} {name}')
                    out[(role, page, name)] = len(selects)
        return out

    # -- tests --------------------------------------------------------------------------------------

    def test_selects_do_not_grow_with_data_or_page_and_stay_under_each_tabs_ceiling(self):
        small = self._measure_all()
        self._grow()
        large = self._measure_all()
        self.assertEqual(small.keys(), large.keys())

        grew = {k: (small[k], large[k]) for k in small if large[k] > small[k]}
        self.assertEqual(grew, {}, 'SELECTs per load grew with the amount of data: a per-row query (N+1)')

        # Page 1 carries 50 rows, page 3 fewer (or none): a per-row query would make page 1 dearer.
        for counts in (small, large):
            paged = {(role, page): (counts[(role, page, 'none')], counts[(role, page, 'page3')])
                     for role, _ in ROLES for page in PAGES
                     if counts[(role, page, 'none')] != counts[(role, page, 'page3')]}
            self.assertEqual(paged, {}, 'SELECTs per load differ between page 1 and page 3: a per-row query')

        for page in PAGES:
            worst = max(v for (_role, p, _f), v in large.items() if p == page)
            self.assertLessEqual(worst, CEILING[page],
                                 f'{page} issues {worst} SELECTs in its heaviest case; its ceiling is {CEILING[page]}')


if __name__ == '__main__':
    unittest.main()
