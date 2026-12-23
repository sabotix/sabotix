"""
CVP-09 performance measurement (internal plan section 7): the CWE page's four queries and the
`/findings?cwe=` list queries on about 100,000 findings.

A volume test: marker `volume`, deselected unless the run says `--run-volume` (or RUN_VOLUME_TESTS=1), so the normal
suite never pays for the seed. Run it alone, with `-s` to see the numbers (every line starts with `CWE-PERF`):

    pytest tests/test_cwe_page_perf.py --run-volume -q -s -p no:cacheprovider

The volume (one INSERT ... SELECT over generate_series, no ORM loop; `setseed` makes it repeatable):
- 100 projects, 3 environments each, one test each; findings spread over the tests with a skew (a few big projects);
- 100,000 findings; about 70 % carry a CWE, drawn log-uniformly from 300 distinct CWEs (CWE-79 about 12 % of them,
  CWE-89 next, CWE-450 near the long tail), half written as `79`, half as `CWE-79`; about 30 % are dependency
  findings (`sca`, `os-package` tags) that carry a CWE too, so `category=code` has rows to remove;
- state: 35 % open (the robust-active set), 25 % mitigated, 10 % false positive, 5 % duplicate, 5 % out of scope,
  10 % risk accepted, 10 % inactive; about 45 % have a CVE.

Measured for a common CWE (79) and a rare one (450), for an unrestricted viewer and a viewer with 34 of the 100
projects: `EXPLAIN (ANALYZE, BUFFERS)` of each statement, whether it uses `ix_n_finding_cwe_open` and avoids a seq scan
on n_finding, and p95 over RUNS timed executions (after warm-up) against the plan's 250 ms per query; the whole
`build_cwe_page()` is compared with the 800 ms page target as a lower bound. Planner settings are the server's
defaults: nothing is disabled.

`test_route_p95` measures the whole request (CVP-09 part 2): a test client GET of `/cwe/<n>` (login, scope, the four
queries, the template) for an admin, for a user whose scope `viewer_scope()` really resolves (a user without grants sees
every project as a viewer: 100 ids) and for a user narrowed to 34 projects (`viewer_scope` patched; the scope the
grants of a restricted role would give), ROUTE_RUNS warm requests per CWE number, p95 against the 800 ms page target.
"""
import contextlib
import math
import os
import sys
import time
import unittest

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from unittest.mock import patch

from sqlalchemy import func, text

from tests import pg_support
from tests import sql_counter

pytestmark = pytest.mark.volume

FINDINGS = int(os.environ.get("CWE_PERF_FINDINGS", "100000"))
RUNS = int(os.environ.get("CWE_PERF_RUNS", "50"))
ROUTE_RUNS = int(os.environ.get("CWE_PERF_ROUTE_RUNS", "30"))
ROUTE_NUMBERS = (79, 89, 350, 450)   # rank 1, 2, 150 and 250 of the seeded CWEs (rank n -> 200 + n)
WARMUP = 3
PROJECTS = 100
ENVIRONMENTS_PER_PROJECT = 3
COMMON, RARE = 79, 450          # rank 1 and rank 250 of the 300 seeded CWEs (79 -> 1, 89 -> 2, rank n -> 200 + n)
QUERY_P95_MS = 250.0            # plan section 7: the CWE queries
PAGE_P95_MS = 800.0             # plan section 7: the page (here only its four queries together)
INDEX = "ix_n_finding_cwe_open"

SEED_SQL = """
SELECT setseed(0.42);
INSERT INTO n_finding (test_id, title, severity, active, mitigated, verified, false_p, out_of_scope, risk_accepted,
                       duplicate, kev_listed, is_manual, under_review, date, created, cwe, cve, resolved_cve,
                       file_path, line, priority, tags)
SELECT t.ids[1 + floor(power(s.r_proj, 2) * t.c)::int],
       'Finding ' || s.g,
       CASE WHEN s.r_sev < 0.05 THEN 'Critical' WHEN s.r_sev < 0.25 THEN 'High' WHEN s.r_sev < 0.65 THEN 'Medium'
            WHEN s.r_sev < 0.90 THEN 'Low' ELSE 'Info' END,
       s.r_state < 0.35 OR s.r_state >= 0.60 AND s.r_state < 0.90,
       CASE WHEN s.r_state >= 0.35 AND s.r_state < 0.60 THEN now() - make_interval(days => floor(s.r_date * 30)::int)
       END,
       false,
       s.r_state >= 0.60 AND s.r_state < 0.70,
       s.r_state >= 0.75 AND s.r_state < 0.80,
       s.r_state >= 0.80 AND s.r_state < 0.90,
       s.r_state >= 0.70 AND s.r_state < 0.75,
       false, false, false,
       current_date - floor(s.r_date * 400)::int,
       now() - make_interval(days => floor(s.r_date * 400)::int),
       CASE WHEN s.r_has < 0.70 THEN
                 CASE WHEN s.r_fmt < 0.5 THEN '' ELSE 'CWE-' END ||
                 CASE floor(power(300, s.r_cwe))::int WHEN 1 THEN 79 WHEN 2 THEN 89
                      ELSE 200 + floor(power(300, s.r_cwe))::int END
       END,
       CASE WHEN s.r_cve < 0.45 THEN 'CVE-' || (2019 + s.g % 7) || '-' || (1000 + (s.g * 7919) % 4000) END,
       CASE WHEN s.r_cve >= 0.45 AND s.r_cve < 0.50 THEN 'CVE-' || (2019 + s.g % 7) || '-' || (1000 + (s.g * 31) % 4000)
       END,
       'src/app/module_' || (s.g % 500) || '.py',
       1 + s.g % 400,
       CASE WHEN s.r_pri < 0.90 THEN floor(s.r_pri / 0.90 * 100)::int END,
       CASE WHEN s.r_sca < 0.30 THEN '["trivy","sca"]'::json
            WHEN s.r_sca < 0.34 THEN '["trivy","os-package"]'::json
            ELSE '["semgrep"]'::json END
FROM (SELECT g, random() AS r_proj, random() AS r_state, random() AS r_cwe, random() AS r_has, random() AS r_sca,
             random() AS r_cve, random() AS r_sev, random() AS r_date, random() AS r_fmt, random() AS r_pri
      FROM generate_series(1, :n) AS g) AS s
CROSS JOIN (SELECT array_agg(id ORDER BY id) AS ids, count(*) AS c FROM n_test) AS t
"""


def p95(values):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def log(message):
    print(f"CWE-PERF {message}", flush=True)


class _Capture:
    """The SELECT statements (text, parameters) an engine executes while the block runs."""

    def __init__(self, engine):
        self.engine, self.statements = engine, []

    def __enter__(self):
        self._counter = sql_counter.statements(self.engine, kinds=("select",))
        self.statements = self._counter.__enter__().records
        return self

    def __exit__(self, *exc):
        return self._counter.__exit__(*exc)


class CwePagePerfTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        cls.summary = []
        with cls.app.app_context():
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            admin = User(id="admin_cwe_perf", name="Admin CWE perf", email="admin_cwe_perf@test.com")
            admin.role = "admin"
            member = User(id="user_cwe_perf", name="User CWE perf", email="user_cwe_perf@test.com")
            member.role = "user"
            db.session.add_all([admin, member])
            pt = NativeProduct(name="Type CWE perf")
            db.session.add(pt)
            tool = (NativeScanTool.query.filter_by(name="Semgrep JSON Report").first()
                    or NativeScanTool(name="Semgrep JSON Report"))
            db.session.add(tool)
            db.session.flush()
            projects = [NativeProject(name=f"cwe-perf-{n:03d}", prod_type_id=pt.id) for n in range(PROJECTS)]
            db.session.add_all(projects)
            db.session.flush()
            environments = [NativeEnvironment(name=name, product_id=p.id, project_id=None)
                            for p in projects for name in ("prod", "staging", "dev")[:ENVIRONMENTS_PER_PROJECT]]
            db.session.add_all(environments)
            db.session.flush()
            db.session.add_all([NativeTest(environment_id=e.id, scan_tool_id=tool.id) for e in environments])
            db.session.commit()
            cls.project_ids = sorted(p.id for p in projects)
            started = time.perf_counter()
            db.session.execute(text(SEED_SQL), {"n": FINDINGS})
            db.session.commit()
            cls.seed_seconds = time.perf_counter() - started
            db.session.remove()
            # The planner needs statistics, and a freshly loaded heap needs its visibility map: VACUUM cannot run in a
            # transaction, so on its own autocommit connection.
            started = time.perf_counter()
            with db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                conn.execute(text("VACUUM (ANALYZE) n_finding"))
                for table in ("n_test", "n_environment", "n_product", "n_scan_tool"):
                    conn.execute(text(f"ANALYZE {table}"))
            cls.analyze_seconds = time.perf_counter() - started

    @classmethod
    def tearDownClass(cls):
        log("---- summary (p95 ms; plan = index used, no seq scan on n_finding) ----")
        for line in cls.summary:
            log(line)
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.db = db
        if self._testMethodName.startswith("test_route"):
            return      # the client builds each request's own contexts: a pushed one would share `g` between requests
        self.ctx = self.app.test_request_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(self.db.session.remove)

    # -- helpers -------------------------------------------------------------------------------------------------

    def explain(self, statement, parameters):
        conn = self.db.session.connection()
        rows = conn.exec_driver_sql("EXPLAIN (ANALYZE, BUFFERS) " + statement, parameters).fetchall()
        return "\n".join(r[0] for r in rows)

    def time_statement(self, statement, parameters, runs=RUNS):
        conn = self.db.session.connection()
        for _ in range(WARMUP):
            conn.exec_driver_sql(statement, parameters).fetchall()
        samples = []
        for _ in range(runs):
            started = time.perf_counter()
            conn.exec_driver_sql(statement, parameters).fetchall()
            samples.append((time.perf_counter() - started) * 1000)
        return samples

    def volume_facts(self):
        from models.native import NativeFinding
        from services.cwe_page_service import open_code_findings_filter
        session = self.db.session
        facts = {
            "findings": session.query(func.count(NativeFinding.id)).scalar(),
            "with_cwe": session.query(func.count(NativeFinding.id)).filter(NativeFinding.cwe.isnot(None)).scalar(),
            "distinct_cwe_values": session.query(func.count(func.distinct(NativeFinding.cwe))).scalar(),
            "open_any_cwe": session.query(func.count(NativeFinding.id)).filter(
                NativeFinding.cwe.isnot(None), NativeFinding.active.is_(True), NativeFinding.mitigated.is_(None),
                NativeFinding.false_p.is_(False), NativeFinding.duplicate.is_(False),
                NativeFinding.out_of_scope.is_(False), NativeFinding.risk_accepted.is_(False)).scalar(),
            "open_code_common": session.query(func.count(NativeFinding.id)).filter(
                open_code_findings_filter(COMMON)).scalar(),
            "open_code_rare": session.query(func.count(NativeFinding.id)).filter(
                open_code_findings_filter(RARE)).scalar(),
            "table_size": session.execute(text("SELECT pg_size_pretty(pg_total_relation_size('n_finding'))")).scalar(),
            "index_size": session.execute(text(f"SELECT pg_size_pretty(pg_relation_size('{INDEX}'))")).scalar(),
        }
        return facts

    def page_statements(self, number, scope):
        from services.cwe_page_service import build_cwe_page
        with _Capture(self.db.engine) as capture:
            page = build_cwe_page(self.db.session, number, product_ids=scope)
        self.assertGreater(page.environment.open_findings, 0)
        # A first call in a fresh app may also read a setting (system_setting); it is not one of the page's queries.
        picked = [st for st in capture.statements if "system_setting" not in st[0]]
        self.assertEqual(len(picked), 4,
                         "the page's SELECT budget is four: " + " | ".join(st[:90] for st, _ in picked))
        names = ("summary", "top_projects", "preview", "related_cves")
        return list(zip(names, picked)), page

    def list_statements(self, number, scope):
        from services.findings_service import FindingsService
        service = FindingsService(self.db.session)
        with _Capture(self.db.engine) as capture:
            rows, total = service.get_all_findings(active_only=True, cwe=number, category="code", page=1,
                                                   per_page=50, with_source=False, product_ids=scope)
        self.assertGreater(total, 0)
        picked = [s for s in capture.statements if "n_finding.cwe" in s[0]]
        self.assertEqual(len(picked), 2, "the list reads its count and its page")
        return list(zip(("list_count", "list_page"), picked)), total

    # -- the measurement -----------------------------------------------------------------------------------------

    def test_volume_plans_and_p95(self):
        facts = self.volume_facts()
        log(f"seeded {facts['findings']} findings in {self.seed_seconds:.1f} s, VACUUM/ANALYZE {self.analyze_seconds:.1f} s; "
            f"{PROJECTS} projects, {PROJECTS * ENVIRONMENTS_PER_PROJECT} environments")
        log("volume: " + ", ".join(f"{k}={v}" for k, v in facts.items()))
        failures = []
        self.assertEqual(facts["findings"], FINDINGS)
        if not 500 <= facts["open_code_common"]:
            failures.append(f"common CWE has only {facts['open_code_common']} open code findings")
        if not 1 <= facts["open_code_rare"] <= 100:
            failures.append(f"rare CWE has {facts['open_code_rare']} open code findings, expected 1..100")
        if facts["distinct_cwe_values"] < 100:
            failures.append(f"only {facts['distinct_cwe_values']} distinct CWE values")

        scoped = self.project_ids[::3]
        cases = [(COMMON, "common", None, "all"), (COMMON, "common", scoped, f"scoped{len(scoped)}"),
                 (RARE, "rare", None, "all"), (RARE, "rare", scoped, f"scoped{len(scoped)}")]
        for number, kind, scope, scope_name in cases:
            tag = f"CWE-{number} ({kind}) viewer={scope_name}"
            statements, page = self.page_statements(number, scope)
            lists, total = self.list_statements(number, scope)
            log(f"== {tag}: open={page.environment.open_findings} projects={page.environment.projects} "
                f"environments={page.environment.environments} list_total={total}")
            for name, (statement, parameters) in statements + lists:
                plan = self.explain(statement, parameters)
                samples = self.time_statement(statement, parameters)
                uses_index = INDEX in plan
                seq_scan = "Seq Scan on n_finding" in plan
                value = p95(samples)
                log(f"-- {tag} :: {name}: p95={value:.2f} ms median={sorted(samples)[len(samples) // 2]:.2f} ms "
                    f"max={max(samples):.2f} ms over {len(samples)} runs; index={uses_index} seq_scan={seq_scan}")
                log(plan)
                self.summary.append(f"{tag} :: {name}: p95={value:.2f} ms  index={uses_index}  seq_scan={seq_scan}")
                if not uses_index:
                    failures.append(f"{tag} :: {name} does not use {INDEX}")
                if seq_scan:
                    failures.append(f"{tag} :: {name} scans n_finding sequentially")
                if value >= QUERY_P95_MS:
                    failures.append(f"{tag} :: {name} p95 {value:.1f} ms >= {QUERY_P95_MS:.0f} ms")

            # The page's four queries together, as build_cwe_page() runs them (savepoint included).
            from services.cwe_page_service import build_cwe_page
            for _ in range(WARMUP):
                build_cwe_page(self.db.session, number, product_ids=scope)
            samples = []
            for _ in range(RUNS):
                started = time.perf_counter()
                build_cwe_page(self.db.session, number, product_ids=scope)
                samples.append((time.perf_counter() - started) * 1000)
            value = p95(samples)
            log(f"-- {tag} :: build_cwe_page (4 queries): p95={value:.2f} ms median="
                f"{sorted(samples)[len(samples) // 2]:.2f} ms max={max(samples):.2f} ms over {RUNS} runs")
            self.summary.append(f"{tag} :: build_cwe_page total: p95={value:.2f} ms (page target {PAGE_P95_MS:.0f} ms)")
            if value >= PAGE_P95_MS:
                failures.append(f"{tag} :: build_cwe_page p95 {value:.1f} ms >= {PAGE_P95_MS:.0f} ms")
        self.assertEqual(failures, [], "\n".join(failures))

    def test_route_p95(self):
        """The page target (800 ms p95) through the route, warm, per viewer and CWE number."""
        from services import portfolio_reach_service
        scoped = self.project_ids[::3]
        viewers = [("admin", "admin_cwe_perf", None, False),
                   ("user100", "user_cwe_perf", None, False),
                   (f"user{len(scoped)}", "user_cwe_perf", scoped, True)]
        failures = []
        for viewer, user_id, forced_scope, patched in viewers:
            with self.client.session_transaction() as sess:
                sess["_user_id"] = user_id
                sess["_fresh"] = True
            for number in ROUTE_NUMBERS:
                tag = f"route /cwe/{number} viewer={viewer}"
                url = f"/cwe/{number}"

                def get():
                    started = time.perf_counter()
                    response = self.client.get(url)
                    elapsed = (time.perf_counter() - started) * 1000
                    self.assertEqual(response.status_code, 200, f"{tag}: {response.status_code}")
                    return elapsed

                guard = (patch.object(portfolio_reach_service, "viewer_scope", return_value=forced_scope)
                         if patched else contextlib.nullcontext())
                with guard:
                    for _ in range(WARMUP):
                        get()
                    samples = [get() for _ in range(ROUTE_RUNS)]
                value = p95(samples)
                median = sorted(samples)[len(samples) // 2]
                line = (f"{tag}: p50={median:.1f} ms p95={value:.1f} ms max={max(samples):.1f} ms over "
                        f"{len(samples)} warm requests (page target {PAGE_P95_MS:.0f} ms)")
                log("-- " + line)
                self.summary.append(line)
                if value >= PAGE_P95_MS:
                    failures.append(f"{tag}: p95 {value:.1f} ms >= {PAGE_P95_MS:.0f} ms")
        self.assertEqual(failures, [], "\n".join(failures))


if __name__ == "__main__":
    unittest.main()
