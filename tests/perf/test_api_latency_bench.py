"""API latency benchmark (API-LATENCY, 2026-10-17): every JSON endpoint and every heavy page, on production-scale data.

Opt-in only: ``tests/perf/conftest.py`` refuses to collect this file unless ``PERF_BENCH=1`` is set, so the normal
suite never sees it. Run it alone, without xdist, with ``-s`` (the JSON result goes to stdout between the
``PERF-BENCH-JSON-BEGIN`` / ``PERF-BENCH-JSON-END`` markers; the VM run collects only the log):

    VM_ENV="PERF_BENCH=1" ~/projects/sand/ddvm/vm_pytest.sh --detach <wt> <label> \
        tests/perf/test_api_latency_bench.py -q -s -p no:xdist

Knobs (environment): ``PERF_SCALE`` (fraction of the production row counts, default 1.0), ``PERF_RUNS`` (timed
requests per endpoint after one warm-up, default 5), ``PERF_ONLY`` (comma-separated filters; an endpoint runs when a
filter equals its path, or is longer than one character and a substring of its label: ``/`` selects the two dashboard
rows only).

What one measurement is: a Flask test client request by an admin session (or an API token with every scope), wall time
from the client's point of view (routing, auth, SQL, template; no network, no TLS, no gunicorn), the SQL statements the
request's thread issued with their individual durations (``tests/sql_counter.py``, two thread-filtered hooks), the
status code and the response size. The first request of each endpoint runs on empty caches and is reported as
``cold_ms``; the next ``PERF_RUNS`` requests are the p50/p95/max. Endpoints marked ``cache_cleared`` have the
application cache cleared before every run, which is the shared-cache miss production pays every TTL.

Outbound HTTP is impossible here (the root conftest refuses non-local sockets), so a page that calls out would show an
error, not a latency. The process is one thread, so the numbers are single-user latencies, not throughput.
"""
import json
import math
import os
import statistics
import sys
import time
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support                      # noqa: E402
from tests import sql_counter                     # noqa: E402

import perf_data                                   # noqa: E402  (tests/perf is on sys.path when pytest collects it)

RUNS = int(os.environ.get("PERF_RUNS", "5"))
ONLY = os.environ.get("PERF_ONLY", "")
TOP_STATEMENTS = 6
TEXT_LIMIT = 400


def log(message):
    print(f"PERF-BENCH {message}", flush=True)


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(pct / 100.0 * len(ordered)) - 1)]


class _SqlTimer:
    """Per-statement durations for the current thread, through tests/sql_counter.py's thread-filtered hooks.

    The ``where`` callbacks run inside the hooks, before and after each statement, so the pair gives a duration without
    a raw engine listener (tests/test_sql_counter.py forbids those in tests/).
    """

    def __init__(self, engine):
        self.engine = engine
        self.rows = []          # (statement, seconds)
        self._started = None

    def _before(self, statement, parameters):
        self._started = time.perf_counter()
        return True

    def _after(self, statement, parameters):
        started, self._started = self._started, None
        self.rows.append((statement, time.perf_counter() - started if started is not None else 0.0))
        return True

    def __enter__(self):
        self._b = sql_counter.statements(self.engine, where=self._before)
        self._a = sql_counter.statements(self.engine, where=self._after, after=True)
        self._b.__enter__()
        self._a.__enter__()
        return self

    def __exit__(self, *exc):
        self._a.__exit__(*exc)
        self._b.__exit__(*exc)
        return False


def _shape(statement):
    """A statement with its literal numbers removed, to group repeats (the N+1 signature)."""
    import re
    text = " ".join(statement.split())
    text = re.sub(r"IN \([^)]*\)", "IN (...)", text)
    text = re.sub(r"\b\d+\b", "N", text)
    return text[:TEXT_LIMIT]


class ApiLatencyBench(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        from models import db
        cls.db = db
        with cls.app.app_context():
            cls.seed = perf_data.build(db, log)
            # PERF-2c measures the steady state after the first nightly fill. Migration 235 intentionally leaves the
            # table empty, so the ordinary empty-table fallback would otherwise benchmark the old query instead.
            from services.snapshot_rollup_service import fill_missing_closed_weeks
            started = time.perf_counter()
            inserted, weeks = fill_missing_closed_weeks(db.session)
            db.session.execute(db.text('ANALYZE product_snapshot_weekly_rollup'))
            db.session.commit()
            cls.seed['snapshot_rollup'] = {
                'rows': inserted, 'weeks': weeks, 'seconds': round(time.perf_counter() - started, 3)}
            log(f"snapshot_rollup: {inserted} rows across {weeks} closed weeks")
            cls.ids = perf_data.pick_ids(db)
            from services.api_token_service import generate_api_token
            _token, raw = generate_api_token("perf-bench", scopes="read,import,gate,scan", all_projects=True)
            db.session.commit()
            cls.token_headers = {"Authorization": f"Token {raw}"}
            cls.engine = db.engine        # resolved once, under the app context; the requests run without one
            db.session.remove()
        log(f"ids: { {k: v for k, v in cls.ids.items() if k != 'table_sizes'} }")

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            cls.db.session.remove()
            cls.db.drop_all()

    # -- endpoints -----------------------------------------------------------------------------------------------

    def endpoints(self):
        i = self.ids
        pid, eid, tid, fid, cve = i["project_id"], i["environment_id"], i["product_type_id"], i["finding_id"], i["cve"]
        small = i["small_project_id"]
        S, T, N = "session", "token", "none"
        rows = [
            # the pages the owner feels
            ("GET / (dashboard)", "/", S, {}),
            ("GET / (dashboard, cache cleared)", "/", S, {"cache_cleared": True}),
            ("GET /?view=breached", "/?view=breached", S, {}),
            ("GET /findings", "/findings", S, {}),
            ("GET /findings?page=2", "/findings?page=2", S, {}),
            ("GET /findings?page=20", "/findings?page=20", S, {}),
            ("GET /findings?severity=Critical,High", "/findings?severity=Critical,High", S, {}),
            (f"GET /findings?product_id={pid}", f"/findings?product_id={pid}", S, {}),
            ("GET /findings?breached=true", "/findings?breached=true", S, {}),
            ("GET /findings?exploitable=true", "/findings?exploitable=true", S, {}),
            ("GET /findings?cwe=79", "/findings?cwe=79", S, {}),
            (f"GET /findings?cve={cve}", f"/findings?cve={cve}", S, {}),
            ("GET /findings?q=pkg-17", "/findings?q=pkg-17", S, {}),
            ("GET /findings?sort=date", "/findings?sort=date", S, {}),
            ("GET /findings?status=all", "/findings?status=all", S, {}),
            ("GET /findings?tool=Trivy Scan", "/findings?tool=Trivy%20Scan", S, {}),
            ("GET /findings?category=code", "/findings?category=code", S, {}),
            ("GET /triage", "/triage", S, {}),
            ("GET /my-queue", "/my-queue", S, {}),
            ("GET /review-queue", "/review-queue", S, {}),
            (f"GET /project/{pid} (biggest)", f"/project/{pid}", S, {}),
            (f"GET /project/{pid}?environment_id={eid}", f"/project/{pid}?environment_id={eid}", S, {}),
            (f"GET /project/{pid}?page=2", f"/project/{pid}?page=2", S, {}),
            (f"GET /project/{pid}?q=pkg-17", f"/project/{pid}?q=pkg-17", S, {}),
            (f"GET /project/{small} (smallest)", f"/project/{small}", S, {}),
            (f"GET /finding/{fid}", f"/finding/{fid}", S, {}),
            (f"GET /product/{tid} (portfolio)", f"/product/{tid}", S, {}),
            ("GET /products", "/products", S, {}),
            ("GET /metrics/posture", "/metrics/posture", S, {}),
            ("GET /metrics/posture (cache cleared)", "/metrics/posture", S, {"cache_cleared": True}),
            (f"GET /metrics/posture?project_id={pid}", f"/metrics/posture?project_id={pid}", S, {}),
            ("GET /metrics/flow", "/metrics/flow", S, {}),
            ("GET /metrics/operations", "/metrics/operations", S, {}),
            ("GET /home", "/home", S, {}),
            ("GET /brief", "/brief", S, {}),
            (f"GET /cve/{cve}", f"/cve/{cve}", S, {}),
            ("GET /cwe/79", "/cwe/79", S, {}),
            ("GET /cwe/450", "/cwe/450", S, {}),
            ("GET /standards", "/standards", S, {}),
            ("GET /standards/owasp/2025/A03", "/standards/owasp/2025/A03", S, {}),
            ("GET /standards/owasp/2025/A01", "/standards/owasp/2025/A01", S, {}),
            ("GET /risk-acceptances/", "/risk-acceptances/", S, {}),
            ("GET /false-positives/", "/false-positives/", S, {}),
            ("GET /performance", "/performance", S, {}),
            ("GET /reports/issues", "/reports/issues", S, {}),
            ("GET /reports/scan/", "/reports/scan/", S, {}),
            ("GET /config/job-health", "/config/job-health", S, {}),
            ("GET /changelog", "/changelog", S, {}),
            # JSON the pages' JavaScript calls
            ("GET /api/activity-center", "/api/activity-center", S, {}),
            ("GET /api/search?q=pkg-17", "/api/search?q=pkg-17", S, {}),
            (f"GET /api/search?q={cve}", f"/api/search?q={cve}", S, {}),
            (f"GET /products/{pid}/findings/export.json", f"/products/{pid}/findings/export.json", S, {}),
            (f"GET /project/{pid}/suppression.xml", f"/project/{pid}/suppression.xml", S, {}),
            (f"GET /project/{pid}/fortify-filter.txt", f"/project/{pid}/fortify-filter.txt", S, {}),
            ("GET /scans/readiness.json", "/scans/readiness.json", S, {}),
            # token APIs
            ("GET /api/v1/health", "/api/v1/health", N, {}),
            ("GET /api/v1/products", "/api/v1/products", T, {}),
            ("GET /api/v1/products (cache cleared)", "/api/v1/products", T, {"cache_cleared": True}),
            (f"GET /api/v1/products/{pid}", f"/api/v1/products/{pid}", T, {}),
            (f"GET /api/v1/products/{pid}/findings", f"/api/v1/products/{pid}/findings", T, {}),
            (f"GET /api/v1/products/{pid}/sla", f"/api/v1/products/{pid}/sla", T, {}),
            ("GET /api/v1/products/sla/summary", "/api/v1/products/sla/summary", T, {}),
            ("GET /api/v1/metrics/summary", "/api/v1/metrics/summary", T, {}),
            ("GET /api/v1/findings/orphaned-risk-accepted", "/api/v1/findings/orphaned-risk-accepted", T, {}),
            ("GET /api/v1/findings/inconsistent-flags", "/api/v1/findings/inconsistent-flags", T, {}),
            (f"GET /api/v1/findings/{fid}/lifecycle-events", f"/api/v1/findings/{fid}/lifecycle-events", T, {}),
            ("GET /api/v2/products/", "/api/v2/products/", T, {}),
            ("GET /api/v2/projects/", "/api/v2/projects/", T, {}),
            ("GET /api/v2/environments/", "/api/v2/environments/", T, {}),
            ("GET /api/v2/tests/", "/api/v2/tests/", T, {}),
            ("GET /api/v2/test_types/", "/api/v2/test_types/", T, {}),
            (f"GET /api/v2/findings/?active=true&product_id={pid}", f"/api/v2/findings/?active=true&product_id={pid}", T, {}),
            ("GET /api/v2/findings/?active=true&search=pkg-17", "/api/v2/findings/?active=true&search=pkg-17", T, {}),
            ("GET /api/v2/findings/?active=true", "/api/v2/findings/?active=true", T, {}),
            ("GET /api/v2/findings/ (unbounded)", "/api/v2/findings/", T, {"runs": 2}),
            (f"GET /api/v2/gate/?product_id={pid}", f"/api/v2/gate/?product_id={pid}", T, {}),
            ("GET /api/v2/scans/readiness/", "/api/v2/scans/readiness/", T, {}),
            ("GET /api/v3/scans/readiness/", "/api/v3/scans/readiness/", T, {}),
            ("GET /api/v3/openapi.json", "/api/v3/openapi.json", T, {}),
        ]
        if ONLY:
            wanted = [o for o in ONLY.split(",") if o]
            rows = [r for r in rows if any(o == r[1] or (len(o) > 1 and o in r[0]) for o in wanted)]
        return rows

    # -- one request ----------------------------------------------------------------------------------------------

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "perf_admin"
            sess["_fresh"] = True

    def _request(self, path, auth, cache_cleared):
        headers = self.token_headers if auth == "token" else {}
        if cache_cleared:
            with self.app.app_context():
                try:
                    self.app.config["CACHE"].clear()
                except Exception as exc:         # a cache that cannot clear is not the measurement's problem
                    log(f"cache clear failed: {type(exc).__name__}")
        timer = _SqlTimer(self.engine)
        error = None
        started = time.perf_counter()
        try:
            with timer:
                response = self.client.get(path, headers=headers)
                body = response.get_data()
            status, size = response.status_code, len(body)
        except Exception as exc:                 # recorded, never aborts the run
            status, size, error = None, 0, f"{type(exc).__name__}: {str(exc)[:200]}"
        elapsed = time.perf_counter() - started
        return {"ms": round(elapsed * 1000, 1), "status": status, "size": size, "error": error,
                "sql": timer.rows}

    def _summarise_sql(self, rows):
        by_shape = Counter()
        time_by_shape = Counter()
        for statement, seconds in rows:
            shape = _shape(statement)
            by_shape[shape] += 1
            time_by_shape[shape] += seconds
        slowest = sorted(rows, key=lambda r: r[1], reverse=True)[:TOP_STATEMENTS]
        repeated = [{"shape": s, "count": c, "total_ms": round(time_by_shape[s] * 1000, 1)}
                    for s, c in by_shape.most_common(4) if c >= 5]
        return {
            "count": len(rows),
            "total_ms": round(sum(s for _, s in rows) * 1000, 1),
            "distinct_shapes": len(by_shape),
            "slowest": [{"ms": round(s * 1000, 1), "statement": " ".join(st.split())[:TEXT_LIMIT]} for st, s in slowest],
            "repeated": repeated,
        }

    # -- the benchmark -------------------------------------------------------------------------------------------

    def test_latency_of_every_endpoint(self):
        results = []
        for label, path, auth, opts in self.endpoints():
            runs = int(opts.get("runs", RUNS))
            cache_cleared = bool(opts.get("cache_cleared"))
            if auth == "session":
                self._login()
            cold = self._request(path, auth, cache_cleared)
            samples = [self._request(path, auth, cache_cleared) for _ in range(runs)]
            times = [s["ms"] for s in samples]
            median_run = sorted(samples, key=lambda s: s["ms"])[len(samples) // 2]
            statuses = sorted({s["status"] for s in samples + [cold]}, key=lambda v: (v is None, v))
            row = {
                "label": label, "method": "GET", "path": path, "auth": auth, "cache_cleared": cache_cleared,
                "n": runs, "cold_ms": cold["ms"], "p50_ms": round(statistics.median(times), 1),
                "p95_ms": percentile(times, 95), "max_ms": max(times), "min_ms": min(times),
                "statuses": statuses, "size_bytes": median_run["size"],
                "errors": sorted({s["error"] for s in samples + [cold] if s["error"]}),
                "sql_count": median_run and len(median_run["sql"]),
                "sql_count_cold": len(cold["sql"]),
                "sql": self._summarise_sql(median_run["sql"]),
            }
            results.append(row)
            log(f"{label:62} status={statuses} cold={row['cold_ms']:>8} p50={row['p50_ms']:>8} p95={row['p95_ms']:>8} "
                f"max={row['max_ms']:>8} ms sql={row['sql_count']:>4} ({row['sql']['total_ms']} ms in SQL) "
                f"size={row['size_bytes']}")
            for r in row["sql"]["repeated"]:
                log(f"    repeated x{r['count']} ({r['total_ms']} ms): {r['shape'][:160]}")
            for st in row["sql"]["slowest"][:2]:
                log(f"    slow {st['ms']} ms: {st['statement'][:220]}")

        document = {
            "head": os.environ.get("PERF_HEAD", ""), "runs": RUNS, "scale": perf_data.scale(),
            "seed": self.seed, "ids": self.ids, "results": results,
        }
        print("PERF-BENCH-JSON-BEGIN", flush=True)
        print(json.dumps(document, default=str), flush=True)
        print("PERF-BENCH-JSON-END", flush=True)
        self.assertTrue(results, "no endpoint measured")


if __name__ == "__main__":
    unittest.main()
