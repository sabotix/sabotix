"""Production-scale synthetic data for the API latency benchmark (API-LATENCY, 2026-10-17).

Every count below is the production estimate of 2026-10-17 (``pg_class.reltuples`` / ``count(*)`` on the small tables,
read through a read-only production query script), scaled by ``PERF_SCALE`` (default 1.0). The *shape* follows production
too: the finding state mix (77 % mitigated, 13 % robust-active, 8 % false positive, 1.5 % risk accepted, 0.1 %
duplicate), the severity mix (58 % Medium, 30 % High, 6.5 % Critical), a project skew (a few big projects), a
snapshot every 15 minutes for 105 projects (``product_snapshot``), a 2-page ``n_product`` and a 230-row ``n_scan_tool``.

What it cannot reproduce: production's heap bloat. ``product_snapshot`` holds 966 bytes per row there (1.46 GB for
1.59 M rows of eleven small columns) after the 16.6 M-row history was thinned in place; here the same rows take about
60 bytes each. A sequential scan on production therefore reads roughly 15 times the pages measured here; the report
labels that difference as an estimate.

Everything is ``INSERT ... SELECT`` over ``generate_series`` (no ORM loop), ``setseed`` makes it repeatable, and the
ids are contiguous (one INSERT per table), which the random foreign keys rely on.
"""
import os
import time

from sqlalchemy import text

#: Production counts, 2026-10-17 (see the report's "Production evidence" section).
PROD = {
    'product_types': 24, 'projects': 109, 'environments': 198, 'scan_tools': 230, 'users': 45,
    'tests': 8534, 'test_imports': 26666, 'findings': 133530,
    'vuln_intel': 386788, 'ai_reviews': 200695, 'notes': 104264, 'review_cases': 69279,
    'advisory_verdicts': 45543, 'no_fix_auto_ra': 60254, 'sla_outcomes': 120248,
    'snapshots': 15150,            # 1,590,805 product_snapshot rows / 105 rows per snapshot
    'snapshot_projects': 105,
    'job_runs': 1050605, 'audit_log': 59614,
    'false_positives': 10671, 'false_positive_links': 9595,
    'risk_acceptances': 2020, 'risk_acceptance_links': 1981,
}

TOOL_NAMES = ['Trivy Scan', 'Semgrep JSON Report', 'Dependency Check Scan', 'Gitleaks Scan', 'ZAP Scan',
              'Fortify Scan', 'Checkov Scan', 'Bandit Scan', 'npm Audit Scan', 'Nuclei Scan', 'SonarQube Scan',
              'Grype Scan']


def scale():
    return float(os.environ.get('PERF_SCALE', '1.0'))


def n(key):
    return max(1, int(round(PROD[key] * scale())))


SEED_SQL = {
    'tests': """
        INSERT INTO n_test (environment_id, scan_tool_id, title, branch_tag, commit_hash, scan_date, created, tags)
        SELECT e.ids[1 + floor(power(s.r_env, 1.6) * e.c)::int],
               t.ids[1 + (s.g % 12)],
               'Scan ' || s.g, CASE WHEN s.g % 3 = 0 THEN 'main' ELSE 'release/' || (s.g % 40) END,
               md5('commit' || s.g),
               now() - make_interval(days => floor(s.r_date * 180)::int),
               now() - make_interval(days => floor(s.r_date * 180)::int),
               '[]'::json
        FROM (SELECT g, random() AS r_env, random() AS r_date FROM generate_series(1, :n) AS g) AS s
        CROSS JOIN (SELECT array_agg(id ORDER BY id) AS ids, count(*) AS c FROM n_environment) AS e
        CROSS JOIN (SELECT array_agg(id ORDER BY id) AS ids FROM n_scan_tool) AS t
    """,
    'test_imports': """
        INSERT INTO n_test_import (test_id, created, findings_new, findings_closed, findings_reactivated,
                                   findings_untouched, status, import_channel, initiator_type, findings_parsed)
        SELECT t.lo + (s.g % t.c), now() - make_interval(days => floor(s.r * 180)::int),
               (s.g % 7), (s.g % 3), 0, 10 + (s.g % 50), 'ok', 'api_v3', 'api_token', 10 + (s.g % 60)
        FROM (SELECT g, random() AS r FROM generate_series(1, :n) AS g) AS s
        CROSS JOIN (SELECT min(id) AS lo, count(*) AS c FROM n_test) AS t
    """,
    'findings': """
        INSERT INTO n_finding (test_id, title, severity, description, mitigation, refs, active, state_version, mitigated,
                               verified, false_p, out_of_scope, risk_accepted, duplicate, kev_listed, is_manual,
                               under_review, date, created, sla_start_date, sla_expiration_date,
                               component_name, component_version, file_path, line, cve, cwe, cvssv3_score,
                               unique_id_from_tool, hash_code, priority, risk_level, epss_score, tags)
        SELECT t.ids[1 + floor(power(s.r_proj, 2) * t.c)::int],
               CASE WHEN s.r_sca < 0.62 THEN 'CVE-' || (2019 + s.g % 7) || '-' || (1000 + (s.g * 7919) % 4000)
                         || ' in ' || 'pkg-' || (s.g % 900) || ' ' || (1 + s.g % 9) || '.' || (s.g % 30)
                    ELSE 'Finding ' || s.g || ': ' || (ARRAY['SQL injection', 'XSS', 'Hardcoded secret',
                         'Path traversal', 'Weak crypto', 'Open redirect'])[1 + s.g % 6] END,
               CASE WHEN s.r_sev < 0.065 THEN 'Critical' WHEN s.r_sev < 0.365 THEN 'High' WHEN s.r_sev < 0.945 THEN 'Medium'
                    WHEN s.r_sev < 0.99 THEN 'Low' ELSE 'Info' END,
               repeat('A vulnerability was found in the component. ', 12) || 'Instance ' || s.g,
               repeat('Upgrade to a fixed version. ', 6),
               'https://nvd.nist.gov/vuln/detail/CVE-' || (2019 + s.g % 7) || '-' || (1000 + (s.g * 7919) % 4000),
               s.r_state < 0.13,                                                        -- active
               0,
               CASE WHEN s.r_state >= 0.13 AND s.r_state < 0.90
                    THEN now() - make_interval(days => floor(s.r_date * 300)::int) END,  -- mitigated
               false,
               s.r_state >= 0.90 AND s.r_state < 0.98,                                  -- false_p
               false,
               s.r_state >= 0.98 AND s.r_state < 0.995,                                 -- risk_accepted
               s.r_state >= 0.995,                                                      -- duplicate
               s.r_kev < 0.01, false, false,
               current_date - floor(s.r_date * 400)::int,
               now() - make_interval(days => floor(s.r_date * 400)::int),
               current_date - floor(s.r_date * 400)::int,
               current_date - floor(s.r_date * 400)::int
                   + CASE WHEN s.r_sev < 0.065 THEN 7 WHEN s.r_sev < 0.365 THEN 30 WHEN s.r_sev < 0.945 THEN 90 ELSE 180 END,
               CASE WHEN s.r_sca < 0.62 THEN 'pkg-' || (s.g % 900) END,
               CASE WHEN s.r_sca < 0.62 THEN (1 + s.g % 9) || '.' || (s.g % 30) || '.0' END,
               CASE WHEN s.r_sca < 0.62 THEN 'package-lock.json' ELSE 'src/app/module_' || (s.g % 500) || '.py' END,
               CASE WHEN s.r_sca < 0.62 THEN NULL ELSE 1 + s.g % 400 END,
               CASE WHEN s.r_sca < 0.62 THEN 'CVE-' || (2019 + s.g % 7) || '-' || (1000 + (s.g * 7919) % 4000) END,
               CASE WHEN s.r_has < 0.70 THEN
                     CASE WHEN s.r_fmt < 0.5 THEN '' ELSE 'CWE-' END ||
                     CASE floor(power(300, s.r_cwe))::int WHEN 1 THEN 79 WHEN 2 THEN 89
                          ELSE 200 + floor(power(300, s.r_cwe))::int END END,
               round((2 + s.r_sev * 8)::numeric, 1),
               'uid-' || s.g, md5('finding' || s.g),
               CASE WHEN s.r_pri < 0.90 THEN floor(s.r_pri / 0.90 * 100)::int END,
               CASE WHEN s.r_pri < 0.10 THEN 'critical' WHEN s.r_pri < 0.40 THEN 'high' WHEN s.r_pri < 0.80 THEN 'medium' ELSE 'low' END,
               CASE WHEN s.r_sca < 0.62 THEN round((s.r_epss * s.r_epss)::numeric, 5) END,
               CASE WHEN s.r_sca < 0.50 THEN '["trivy","sca"]'::json
                    WHEN s.r_sca < 0.62 THEN '["trivy","os-package"]'::json
                    WHEN s.r_sca < 0.90 THEN '["semgrep"]'::json
                    ELSE '["gitleaks","secret"]'::json END
        FROM (SELECT g, random() AS r_proj, random() AS r_state, random() AS r_cwe, random() AS r_has, random() AS r_sca,
                     random() AS r_sev, random() AS r_date, random() AS r_fmt, random() AS r_pri, random() AS r_kev,
                     random() AS r_epss
              FROM generate_series(1, :n) AS g) AS s
        CROSS JOIN (SELECT array_agg(id ORDER BY id) AS ids, count(*) AS c FROM n_test) AS t
    """,
    # One observation per (finding, import of its test): about 3.1 imports per test -> about 420,000 rows at scale 1
    # (production: 493,058).
    'observations': """
        INSERT INTO n_finding_observation (test_import_id, finding_id, test_id, environment_id, scan_tool_id, test_title,
                                           outcome, observed_at)
        SELECT ti.id, f.id, f.test_id, t.environment_id, t.scan_tool_id, t.title,
               CASE WHEN ti.id % 5 = 0 THEN 'new' ELSE 'untouched' END, ti.created
        FROM n_finding f JOIN n_test t ON t.id = f.test_id JOIN n_test_import ti ON ti.test_id = f.test_id
    """,
    'vuln_intel': """
        INSERT INTO n_vuln_intel (cve, epss_score, kev_listed, updated_at)
        SELECT CASE WHEN g <= 28000 THEN 'CVE-' || (2019 + (g - 1) / 4000) || '-' || (1000 + (g - 1) % 4000)
                    ELSE 'CVE-' || (2000 + g % 26) || '-' || (100000 + g) END,
               round((random() * random())::numeric, 5), random() < 0.02, now() - make_interval(days => g % 30)
        FROM generate_series(1, :n) AS g
    """,
    'ai_reviews': """
        INSERT INTO ai_review (finding_id, status_type, user_email, user_name, verdict, reasoning, model_used, confidence,
                               machine_verified, auto_applied, created_at)
        SELECT f.lo + floor(random() * f.c)::int,
               (ARRAY['false_p', 'risk_accepted', 'AUTO_TRIAGE'])[1 + g % 3], 'reviewer@example.test', 'Reviewer',
               (ARRAY['confirmed', 'flagged', 'pending', 'confirmed'])[1 + g % 4],
               repeat('The evidence supports the proposed status. ', 5), 'model-x', 0.8, false, false,
               now() - make_interval(mins => g)
        FROM generate_series(1, :n) AS g CROSS JOIN (SELECT min(id) AS lo, count(*) AS c FROM n_finding) AS f
    """,
    'notes': """
        INSERT INTO n_note (finding_id, entry, date, private)
        SELECT f.lo + floor(random() * f.c)::int, 'Note ' || g || ': ' || repeat('triage comment ', 8),
               now() - make_interval(hours => g % 5000), false
        FROM generate_series(1, :n) AS g CROSS JOIN (SELECT min(id) AS lo, count(*) AS c FROM n_finding) AS f
    """,
    'review_cases': """
        INSERT INTO n_review_case (finding_id, product_id, case_type, case_key, reason, status, due_date, created_at,
                                   updated_at)
        SELECT x.fid, e.product_id, (ARRAY['fp_review', 'ra_review', 'advisory_mismatch'])[1 + x.g % 3],
               'perf-case-' || x.g, '', CASE WHEN x.g % 5 = 0 THEN 'open' ELSE 'resolved' END,
               current_date + (x.g % 30) - 15, now() - make_interval(hours => x.g % 4000), now()
        FROM (SELECT g, f.lo + floor(random() * f.c)::int AS fid
              FROM generate_series(1, :n) AS g CROSS JOIN (SELECT min(id) AS lo, count(*) AS c FROM n_finding) AS f) AS x
        JOIN n_finding fi ON fi.id = x.fid JOIN n_test t ON t.id = fi.test_id
        JOIN n_environment e ON e.id = t.environment_id
    """,
    'advisory_verdicts': """
        INSERT INTO n_finding_advisory_verdict (finding_id, ecosystem, package_name, cve, verdict, computed_at)
        SELECT id, (ARRAY['npm', 'pypi', 'maven', 'nuget'])[1 + id % 4], component_name, cve,
               (ARRAY['match', 'match', 'match', 'mismatch', 'undecided', 'no_local_advisory'])[1 + id % 6], now()
        FROM n_finding WHERE component_name IS NOT NULL ORDER BY id LIMIT :n
    """,
    'no_fix_auto_ra': """
        INSERT INTO n_no_fix_auto_ra (finding_id, ecosystem, package_name, installed_version, status, first_checked_at,
                                      last_checked_at, next_check_at, revalidation_passes, failure_streak, identity_version)
        SELECT id, (ARRAY['npm', 'pypi', 'maven', 'nuget'])[1 + id % 4], component_name, component_version,
               CASE WHEN id % 3 = 0 THEN 'active' ELSE 'pending' END, now() - interval '30 days', now(),
               now() + interval '1 day', id % 4, 0, 0
        FROM n_finding WHERE component_name IS NOT NULL ORDER BY id DESC LIMIT :n
    """,
    'sla_outcomes': """
        INSERT INTO n_sla_outcome (finding_id, deadline, severity, project_id, environment_id, met, source, frozen_at)
        SELECT fi.id, fi.date + 30, fi.severity, e.product_id, e.id, (fi.id % 4 <> 0), 'frozen',
               now() - make_interval(days => fi.id % 90)
        FROM (SELECT id, date, severity, test_id FROM n_finding ORDER BY id LIMIT :n) AS fi
        JOIN n_test t ON t.id = fi.test_id
        JOIN n_environment e ON e.id = t.environment_id
    """,
    'sync_snapshots': """
        INSERT INTO sync_snapshot (timestamp, total_findings, mitigated_findings, active_findings, critical_findings,
                                   high_findings, sla_breaches)
        SELECT now() - make_interval(mins => 15 * g), 130000, 100000, 17000 + g % 500, 1000 + g % 50, 5000 + g % 200,
               400 + g % 40
        FROM generate_series(1, :n) AS g
    """,
    'product_snapshots': """
        INSERT INTO product_snapshot (snapshot_id, product_id, name, total, active, mitigated, critical, high, score,
                                      sla_breaches)
        SELECT s.id, p.id, p.name, 1200, 160 + (s.id + p.id) % 40, 1000, 10 + p.id % 7, 40 + p.id % 20,
               50 + (p.id % 50), 3 + p.id % 5
        FROM sync_snapshot s CROSS JOIN (SELECT id, name FROM n_product ORDER BY id LIMIT :projects) AS p
    """,
    'job_runs': """
        INSERT INTO scheduled_job_run (job_name, started_at, finished_at, status, items_processed, host)
        SELECT 'perf_job_' || (g % 40), now() - make_interval(secs => 8 * g), now() - make_interval(secs => 8 * g - 2),
               CASE WHEN g % 97 = 0 THEN 'failed' ELSE 'success' END, g % 20, 'pod-' || (g % 4)
        FROM generate_series(1, :n) AS g
    """,
    'audit_log': """
        INSERT INTO audit_log (user_id, user_name, user_email, user_role, actor_type, action, target_type, target_id,
                               detail, timestamp)
        SELECT 'perf_user_' || (g % 44), 'User ' || (g % 44), 'user' || (g % 44) || '@example.test', 'user', 'human',
               (ARRAY['finding_status_change', 'bulk_action', 'login', 'risk_acceptance_create'])[1 + g % 4],
               'finding', (g % 130000)::text, 'perf audit row ' || g, now() - make_interval(mins => g * 2)
        FROM generate_series(1, :n) AS g
    """,
    'false_positives': """
        INSERT INTO n_false_positive (name, justification, created_at)
        SELECT 'FP ' || g, 'Not reachable in this deployment (' || g || ')', now() - make_interval(days => g % 300)
        FROM generate_series(1, :n) AS g
    """,
    'false_positive_links': """
        INSERT INTO n_false_positive_finding (false_positive_id, finding_id)
        SELECT fp.lo + (x.rn % fp.c), x.id
        FROM (SELECT id, row_number() OVER (ORDER BY id) AS rn FROM n_finding WHERE false_p ORDER BY id LIMIT :n) AS x
        CROSS JOIN (SELECT min(id) AS lo, count(*) AS c FROM n_false_positive) AS fp
    """,
    'risk_acceptances': """
        INSERT INTO n_risk_acceptance (name, created_at, reactivate_expired, restart_sla_expired, origin, status, expiration_date)
        SELECT 'RA ' || g, now() - make_interval(days => g % 300), true, false, 'human', 'approved', current_date + 180
        FROM generate_series(1, :n) AS g
    """,
    'risk_acceptance_links': """
        INSERT INTO n_risk_acceptance_finding (risk_acceptance_id, finding_id)
        SELECT ra.lo + (x.rn % ra.c), x.id
        FROM (SELECT id, row_number() OVER (ORDER BY id) AS rn FROM n_finding WHERE risk_accepted ORDER BY id LIMIT :n) AS x
        CROSS JOIN (SELECT min(id) AS lo, count(*) AS c FROM n_risk_acceptance) AS ra
    """,
}

#: (stage, parameter name, PROD key) in dependency order.
STAGES = [
    ('tests', 'n', 'tests'), ('test_imports', 'n', 'test_imports'), ('findings', 'n', 'findings'),
    ('observations', None, None), ('vuln_intel', 'n', 'vuln_intel'), ('ai_reviews', 'n', 'ai_reviews'),
    ('notes', 'n', 'notes'), ('review_cases', 'n', 'review_cases'), ('advisory_verdicts', 'n', 'advisory_verdicts'),
    ('no_fix_auto_ra', 'n', 'no_fix_auto_ra'), ('sla_outcomes', 'n', 'sla_outcomes'),
    ('sync_snapshots', 'n', 'snapshots'), ('product_snapshots', 'projects', 'snapshot_projects'),
    ('job_runs', 'n', 'job_runs'), ('audit_log', 'n', 'audit_log'),
    ('false_positives', 'n', 'false_positives'), ('false_positive_links', 'n', 'false_positive_links'),
    ('risk_acceptances', 'n', 'risk_acceptances'), ('risk_acceptance_links', 'n', 'risk_acceptance_links'),
]

ANALYZE_TABLES = ['n_finding', 'n_test', 'n_test_import', 'n_environment', 'n_product', 'n_product_type', 'n_scan_tool',
                  'n_finding_observation', 'n_vuln_intel', 'ai_review', 'n_note', 'n_review_case',
                  'n_finding_advisory_verdict', 'n_no_fix_auto_ra', 'n_sla_outcome', 'sync_snapshot',
                  'product_snapshot', 'scheduled_job_run', 'audit_log', 'n_false_positive', 'n_false_positive_finding',
                  'n_risk_acceptance', 'n_risk_acceptance_finding', 'dashboard_user']


def build(db, log):
    """Seed the whole data set into the current schema. Returns facts (counts, seconds) for the report."""
    from models import User
    from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool

    facts = {'scale': scale(), 'stages': {}}
    started_all = time.perf_counter()

    # Stage 0 (ORM, small): users, portfolios, projects, environments, scan tools.
    admin = User(id='perf_admin', name='Perf Admin', email='perf_admin@example.test')
    admin.role = 'admin'
    db.session.add(admin)
    for i in range(n('users') - 1):
        u = User(id=f'perf_user_{i}', name=f'Perf User {i}', email=f'perf_user_{i}@example.test')
        u.role = 'user'
        db.session.add(u)
    types = [NativeProduct(name=f'portfolio-{i:02d}') for i in range(n('product_types'))]
    db.session.add_all(types)
    tools = [NativeScanTool(name=name) for name in TOOL_NAMES]
    tools += [NativeScanTool(name=f'Perf Tool {i:03d}') for i in range(n('scan_tools') - len(TOOL_NAMES))]
    db.session.add_all(tools)
    db.session.flush()
    projects = [NativeProject(name=f'portfolio-{i % len(types):02d}-service-{i:03d}', prod_type_id=types[i % len(types)].id,
                              description=f'Perf project {i}')
                for i in range(n('projects'))]
    db.session.add_all(projects)
    db.session.flush()
    environments = []
    for i, p in enumerate(projects):
        environments.append(NativeEnvironment(name='Tag Release', product_id=p.id, project_id=None))
    extra = n('environments') - len(environments)
    for i in range(max(0, extra)):
        environments.append(NativeEnvironment(name='Main Branch', product_id=projects[i % len(projects)].id,
                                              project_id=None))
    db.session.add_all(environments)
    db.session.commit()
    facts['stages']['orm_small'] = {'projects': len(projects), 'environments': len(environments), 'tools': len(tools),
                                    'types': len(types)}
    log(f"stage orm_small: {facts['stages']['orm_small']}")

    db.session.execute(text('SELECT setseed(0.42)'))
    for stage, param, key in STAGES:
        started = time.perf_counter()
        params = {param: n(key)} if param else {}
        result = db.session.execute(text(SEED_SQL[stage]), params)
        db.session.commit()
        seconds = time.perf_counter() - started
        facts['stages'][stage] = {'rows': result.rowcount, 'seconds': round(seconds, 1), 'target': params.get(param)}
        log(f'stage {stage}: {result.rowcount} rows in {seconds:.1f} s (target {params.get(param)})')
    db.session.remove()

    started = time.perf_counter()
    with db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
        for table in ANALYZE_TABLES:
            conn.execute(text(f'VACUUM (ANALYZE) {table}'))
    facts['vacuum_analyze_seconds'] = round(time.perf_counter() - started, 1)
    facts['seed_seconds'] = round(time.perf_counter() - started_all, 1)
    log(f"seeded in {facts['seed_seconds']} s (VACUUM ANALYZE {facts['vacuum_analyze_seconds']} s)")
    return facts


def pick_ids(db):
    """Representative ids for the parametrised endpoints: the project with the most findings, and so on."""
    row = db.session.execute(text("""
        SELECT e.product_id, e.id AS environment_id, p.prod_type_id, count(*) AS findings
        FROM n_finding f JOIN n_test t ON t.id = f.test_id JOIN n_environment e ON e.id = t.environment_id
        JOIN n_product p ON p.id = e.product_id
        GROUP BY e.product_id, e.id, p.prod_type_id ORDER BY count(*) DESC LIMIT 1""")).mappings().first()
    finding = db.session.execute(text("""
        SELECT id, cve, cwe FROM n_finding
        WHERE active AND mitigated IS NULL AND NOT false_p AND NOT duplicate AND NOT risk_accepted AND cve IS NOT NULL
        ORDER BY id DESC LIMIT 1""")).mappings().first()
    small = db.session.execute(text("""
        SELECT e.product_id, count(*) AS findings
        FROM n_finding f JOIN n_test t ON t.id = f.test_id JOIN n_environment e ON e.id = t.environment_id
        GROUP BY e.product_id ORDER BY count(*) ASC LIMIT 1""")).mappings().first()
    table_sizes = db.session.execute(text("""
        SELECT relname, reltuples::bigint AS rows, pg_total_relation_size(oid) AS bytes
        FROM pg_class WHERE relkind = 'r' AND relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())
        ORDER BY pg_total_relation_size(oid) DESC LIMIT 25""")).mappings().all()
    return {
        'project_id': row['product_id'], 'environment_id': row['environment_id'], 'product_type_id': row['prod_type_id'],
        'biggest_project_findings': row['findings'], 'small_project_id': small['product_id'],
        'small_project_findings': small['findings'],
        'finding_id': finding['id'], 'cve': finding['cve'],
        'table_sizes': [dict(r) for r in table_sizes],
    }
