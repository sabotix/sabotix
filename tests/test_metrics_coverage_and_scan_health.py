"""Tests for MET-07: Scan Coverage Matrix and Scanner Run Health.

Verifies:
1. Freshness window and expected categories read from SettingsService with defaults.
2. Single SQL grouping classifies categories into:
   - 'current': recent successful scan within freshness days.
   - 'stale': older successful scan beyond freshness days.
   - 'failed': only failed attempts exist, or latest attempt failed with no prior success.
   - 'none': never scanned for an expected/mandatory category.
   - 'not_applicable': never scanned for an optional category.
3. Failure non-erasure principle: a recent failed scan attempt does NOT erase
   or overwrite a prior valid scan's last_success_at, but marks latest_failed=True.
4. Scope discipline: get_coverage_gaps_for_products strictly respects product_ids
   without leaking other projects.
5. Scanner run quality & health aggregation calculates total runs, successful runs,
   failed runs, success rate %, and tool-by-tool breakdown.
6. HTTP views: /metrics/operations and /config/scan-coverage render with correct badges and data.
"""
import os
import sys
import pytest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeTestImport, NativeScanTool
)
from services.coverage_service import (
    get_scan_coverage_matrix,
    get_scan_coverage_summary,
    get_coverage_gaps_for_products,
    get_scanner_health_metrics,
    get_scan_execution_health_metrics,
    get_freshness_threshold_days,
    get_expected_categories,
)
from services.settings_service import SettingsService


@pytest.fixture(scope="module")
def app_ctx():
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.app_context():
        yield app


@pytest.fixture(autouse=True)
def clean_tables(app_ctx):
    with app_ctx.app_context():
        db.session.rollback()
        yield
        db.session.rollback()
        from models.manual_scan import ManualScanJob, ManualScanTask
        db.session.query(ManualScanTask).delete()
        db.session.query(ManualScanJob).delete()
        db.session.query(NativeTestImport).delete()
        db.session.query(NativeTest).delete()
        db.session.query(NativeEnvironment).delete()
        db.session.query(NativeProject).delete()
        db.session.query(NativeProduct).delete()
        db.session.query(NativeScanTool).delete()
        db.session.query(User).filter(User.id.in_(['admin-tools-user', 'admin-cov-user', 'regular-cov-user'])).delete()
        db.session.commit()
        db.session.remove()


def _seed_matrix_data():
    now = datetime.now(timezone.utc)

    # Portfolio
    portfolio = NativeProduct(name="SecOps Platform")
    db.session.add(portfolio)
    db.session.commit()

    # Project Alpha
    proj_alpha = NativeProject(name="alpha-service", prod_type_id=portfolio.id)
    db.session.add(proj_alpha)
    db.session.commit()

    env_alpha = NativeEnvironment(name="Production", product_id=proj_alpha.id)
    db.session.add(env_alpha)
    db.session.commit()

    # Tools
    tool_trivy = NativeScanTool(name="Trivy Scan")  # SCA
    tool_gitleaks = NativeScanTool(name="Gitleaks Scan")  # Secrets
    tool_semgrep = NativeScanTool(name="Semgrep Scan")  # SAST
    tool_zap = NativeScanTool(name="ZAP Scan")  # DAST
    db.session.add_all([tool_trivy, tool_gitleaks, tool_semgrep, tool_zap])
    db.session.commit()

    # 1. Trivy (SCA) on Alpha: recent success (5 days ago) -> current
    test_trivy = NativeTest(
        environment_id=env_alpha.id,
        scan_tool_id=tool_trivy.id,
        title="Alpha Trivy",
        scan_date=(now - timedelta(days=5)).date()
    )
    db.session.add(test_trivy)
    db.session.commit()

    import_trivy = NativeTestImport(
        test_id=test_trivy.id,
        created=now - timedelta(days=5),
        status='ok'
    )
    db.session.add(import_trivy)

    # 2. Gitleaks (Secrets) on Alpha: old success (45 days ago) -> stale
    test_gitleaks = NativeTest(
        environment_id=env_alpha.id,
        scan_tool_id=tool_gitleaks.id,
        title="Alpha Gitleaks",
        scan_date=(now - timedelta(days=45)).date()
    )
    db.session.add(test_gitleaks)
    db.session.commit()

    import_gitleaks = NativeTestImport(
        test_id=test_gitleaks.id,
        created=now - timedelta(days=45),
        status='ok'
    )
    db.session.add(import_gitleaks)

    # 3. Semgrep (SAST) on Alpha: prior success 20 days ago, recent failed attempt 2 days ago
    # Non-erasure: last_success_at preserved (20 days ago), status='current', latest_failed=True
    test_semgrep = NativeTest(
        environment_id=env_alpha.id,
        scan_tool_id=tool_semgrep.id,
        title="Alpha Semgrep",
        scan_date=(now - timedelta(days=2)).date()
    )
    db.session.add(test_semgrep)
    db.session.commit()

    import_semgrep_ok = NativeTestImport(
        test_id=test_semgrep.id,
        created=now - timedelta(days=20),
        status='ok'
    )
    import_semgrep_fail = NativeTestImport(
        test_id=test_semgrep.id,
        created=now - timedelta(days=2),
        status='incomplete',
        diagnostics='Pipeline timed out'
    )
    db.session.add_all([import_semgrep_ok, import_semgrep_fail])

    # 4. ZAP (DAST) on Alpha: only a failed attempt (format_invalid) -> failed
    test_zap = NativeTest(
        environment_id=env_alpha.id,
        scan_tool_id=tool_zap.id,
        title="Alpha ZAP",
        scan_date=(now - timedelta(days=1)).date()
    )
    db.session.add(test_zap)
    db.session.commit()

    import_zap = NativeTestImport(
        test_id=test_zap.id,
        created=now - timedelta(days=1),
        status='format_invalid'
    )
    db.session.add(import_zap)

    # Project Beta: has no tests at all
    proj_beta = NativeProject(name="beta-service", prod_type_id=portfolio.id)
    db.session.add(proj_beta)
    db.session.commit()

    env_beta = NativeEnvironment(name="Production", product_id=proj_beta.id)
    db.session.add(env_beta)
    db.session.commit()

    db.session.commit()

    return {
        'portfolio': portfolio,
        'alpha': proj_alpha,
        'beta': proj_beta,
        'env_alpha': env_alpha,
        'env_beta': env_beta,
    }


def test_settings_service_policies_and_defaults(app_ctx):
    """Verify freshness threshold and expected categories defaults and overrides."""
    with app_ctx.app_context():
        ss = SettingsService()
        assert get_freshness_threshold_days() == 30
        assert get_expected_categories() == ['SCA', 'Secrets']

        ss.set('COVERAGE_FRESHNESS_DAYS', '14')
        ss.set('COVERAGE_EXPECTED_CATEGORIES', 'SAST, SCA, Secrets')

        assert get_freshness_threshold_days() == 14
        assert get_expected_categories() == ['SAST', 'SCA', 'Secrets']

        ss.set('COVERAGE_FRESHNESS_DAYS', '30')
        ss.set('COVERAGE_EXPECTED_CATEGORIES', 'SCA,Secrets')


def test_coverage_matrix_rich_status_and_non_erasure(app_ctx):
    """Verify classification of current, stale, failed, none, and failure non-erasure."""
    with app_ctx.app_context():
        data = _seed_matrix_data()
        matrix = get_scan_coverage_matrix(db.session)
        assert len(matrix) == 2

        alpha_item = next(item for item in matrix if item['project_id'] == data['alpha'].id)
        beta_item = next(item for item in matrix if item['project_id'] == data['beta'].id)

        # Alpha SCA: Trivy scanned 5 days ago (< 30 days) -> current
        sca_status = alpha_item['category_status']['SCA']
        assert sca_status['status'] == 'current'
        assert sca_status['last_success_at'] is not None
        assert sca_status['latest_failed'] is False
        assert 'Trivy Scan' in sca_status['tools']

        # Alpha Secrets: Gitleaks scanned 45 days ago (> 30 days) -> stale
        sec_status = alpha_item['category_status']['Secrets']
        assert sec_status['status'] == 'stale'
        assert sec_status['last_success_at'] is not None
        assert sec_status['latest_failed'] is False
        assert 'Gitleaks Scan' in sec_status['tools']

        # Alpha SAST: Semgrep scanned 20 days ago (ok), attempted 2 days ago (incomplete).
        # Must NOT erase prior valid scan: status='current', latest_failed=True
        sast_status = alpha_item['category_status']['SAST']
        assert sast_status['status'] == 'current'
        assert sast_status['latest_failed'] is True
        assert sast_status['last_attempt_status'] == 'incomplete'
        assert sast_status['last_success_at'] is not None
        assert 'Semgrep Scan' in sast_status['tools']

        # Alpha DAST: ZAP attempted 1 day ago (format_invalid), no success -> failed
        dast_status = alpha_item['category_status']['DAST']
        assert dast_status['status'] == 'failed'
        assert dast_status['latest_failed'] is True
        assert dast_status['last_success_at'] is None
        assert 'ZAP Scan' in dast_status['tools']

        # Alpha SBOM: not scanned, not in default expected -> not_applicable
        sbom_status = alpha_item['category_status']['SBOM']
        assert sbom_status['status'] == 'not_applicable'
        assert sbom_status['last_success_at'] is None

        # Beta has no tests:
        assert beta_item['category_status']['SCA']['status'] == 'none'
        assert beta_item['category_status']['Secrets']['status'] == 'none'
        assert beta_item['category_status']['SAST']['status'] == 'not_applicable'
        assert beta_item['category_status']['DAST']['status'] == 'not_applicable'
        assert beta_item['category_status']['SBOM']['status'] == 'not_applicable'


def test_scope_discipline_for_coverage_gaps(app_ctx):
    """Single project scope must not leak other projects' gaps, and stale scans count as gaps (MTQ-04)."""
    with app_ctx.app_context():
        data = _seed_matrix_data()
        alpha_id = data['alpha'].id
        beta_id = data['beta'].id

        # Alpha has SCA (current) and Secrets (stale, 45d ago) -> Secrets is a gap under fresh coverage policy
        gaps_alpha = get_coverage_gaps_for_products(db.session, product_ids=[alpha_id])
        assert len(gaps_alpha) == 1
        assert gaps_alpha[0]['project_id'] == alpha_id
        assert gaps_alpha[0]['missing_categories'] == ['Secrets']

        # Beta has neither SCA nor Secrets -> 1 gap
        gaps_beta = get_coverage_gaps_for_products(db.session, product_ids=[beta_id])
        assert len(gaps_beta) == 1
        assert gaps_beta[0]['project_id'] == beta_id
        assert set(gaps_beta[0]['missing_categories']) == {'SCA', 'Secrets'}


def test_coverage_summary_ratio_and_empty(app_ctx):
    """Summary calculates verified coverage ratio (pay/payda) and returns '—' when empty."""
    with app_ctx.app_context():
        # Empty scope
        empty_summary = get_scan_coverage_summary(db.session, product_ids=[])
        assert empty_summary['total_pairs'] == 0
        assert empty_summary['display_ratio'] == '—'
        assert empty_summary['display_percent'] == '—'
        assert empty_summary['coverage_rate'] is None

        # Seeded scope: Alpha (SCA current, Secrets stale) + Beta (SCA none, Secrets none)
        # Expected categories: ['SCA', 'Secrets'] -> 2 projects * 2 categories = 4 pairs
        # Current pairs: Alpha SCA = 1 pair
        _seed_matrix_data()
        summary = get_scan_coverage_summary(db.session)
        assert summary['total_pairs'] == 4
        assert summary['covered_pairs'] == 1
        assert summary['stale_pairs'] == 1
        assert summary['missing_pairs'] == 2
        assert summary['display_ratio'] == '1/4'
        assert summary['display_percent'] == '25.0%'
        assert summary['coverage_rate'] == 25.0
        assert summary['targets_fully_covered'] == 0
        assert summary['targets_with_gaps'] == 2


def test_multi_environment_coverage_partial_deficiency(app_ctx):
    """A project with multiple environments where only one is covered must NOT be marked fully covered (MTQ-04)."""
    with app_ctx.app_context():
        port = NativeProduct(name="MultiEnv Portfolio")
        db.session.add(port); db.session.flush()
        proj = NativeProject(name="service-multi-env", prod_type_id=port.id)
        db.session.add(proj); db.session.flush()

        env_prod = NativeEnvironment(name="Production", product_id=proj.id)
        env_stage = NativeEnvironment(name="Staging", product_id=proj.id)
        db.session.add_all([env_prod, env_stage]); db.session.flush()

        tool_trivy = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
        if not tool_trivy:
            tool_trivy = NativeScanTool(name="Trivy Scan")
            db.session.add(tool_trivy); db.session.flush()

        # Only Production has Trivy; Staging has NO scans
        t = NativeTest(environment_id=env_prod.id, scan_tool_id=tool_trivy.id, title="Prod Trivy",
                       scan_date=datetime.now(timezone.utc).date())
        db.session.add(t); db.session.flush()
        db.session.add(NativeTestImport(test_id=t.id, status='ok', created=datetime.now(timezone.utc)))
        db.session.commit()

        matrix = get_scan_coverage_matrix(db.session, product_ids=[proj.id])
        assert len(matrix) == 1
        p_row = matrix[0]
        # SCA is only in Production, missing in Staging -> status must be 'partial', NOT 'current'
        assert p_row['category_status']['SCA']['status'] == 'partial'
        assert p_row['categories']['SCA'] is False

        # Must be flagged as a gap
        gaps = get_coverage_gaps_for_products(db.session, product_ids=[proj.id])
        assert len(gaps) == 1
        assert 'SCA' in gaps[0]['missing_categories']


def test_scanner_health_metrics_aggregation(app_ctx):
    """Scanner run quality tracks total runs, success rate, and by-tool breakdown."""
    with app_ctx.app_context():
        _seed_matrix_data()
        health = get_scanner_health_metrics(db.session, days=30)

        # Runs within 30 days:
        # Trivy (5d ago, ok)
        # Semgrep (20d ago ok, 2d ago incomplete) -> 2 runs
        # ZAP (1d ago format_invalid) -> 1 run
        # Total = 4 runs
        assert health['total_runs'] == 4
        assert health['successful_runs'] == 2
        assert health['failed_runs'] == 2
        assert health['success_rate'] == 50.0

        tools_dict = health['tools']
        assert 'Trivy Scan' in tools_dict
        assert tools_dict['Trivy Scan']['total'] == 1
        assert tools_dict['Trivy Scan']['success'] == 1
        assert tools_dict['Trivy Scan']['failed'] == 0
        assert tools_dict['Trivy Scan']['success_rate'] == 100.0

        assert 'Semgrep Scan' in tools_dict
        assert tools_dict['Semgrep Scan']['total'] == 2
        assert tools_dict['Semgrep Scan']['success'] == 1
        assert tools_dict['Semgrep Scan']['failed'] == 1
        assert tools_dict['Semgrep Scan']['success_rate'] == 50.0

        assert 'ZAP Scan' in tools_dict
        assert tools_dict['ZAP Scan']['total'] == 1
        assert tools_dict['ZAP Scan']['success'] == 0
        assert tools_dict['ZAP Scan']['failed'] == 1
        assert tools_dict['ZAP Scan']['success_rate'] == 0.0

        # by_tool list should have 3 items
        assert len(health['by_tool']) == 3


def test_http_metrics_tools_tab_rendering(app_ctx):
    """GET /metrics/operations renders the scanner table and the full coverage matrix (MCON-04)."""
    with app_ctx.app_context():
        _seed_matrix_data()
        admin = User(id="admin-tools-user", name="Admin Tools", email="admin-tools@test.local")
        admin.role = "admin"
        db.session.add(admin)
        db.session.commit()

    client = app_ctx.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = "admin-tools-user"
        sess['_fresh'] = True

    resp = client.get('/metrics/operations?coverage=all')
    assert resp.status_code == 200
    html = resp.data.decode('utf-8')

    assert 'Scan runs by scanner' in html
    assert 'id="scannerTable"' in html
    assert 'Scan coverage' in html
    assert 'id="coverageTable"' in html
    assert 'alpha-service' in html
    assert 'Current' in html
    assert 'Stale' in html


def test_http_config_scan_coverage_non_admin_forbidden(app_ctx):
    """Test /config/scan-coverage aborts with 403 for regular user role."""
    with app_ctx.app_context():
        _seed_matrix_data()
        user = db.session.get(User, "regular-cov-user")
        if not user:
            user = User(id="regular-cov-user", name="Regular User", email="user-cov@test.local")
            db.session.add(user)
        user.role = "user"
        db.session.commit()

    client = app_ctx.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = "regular-cov-user"
        sess['_fresh'] = True

    resp = client.get('/config/scan-coverage')
    assert resp.status_code == 403


def test_http_config_scan_coverage_renders_for_admin(app_ctx):
    """Test /config/scan-coverage renders rich badges for admin role."""
    with app_ctx.app_context():
        _seed_matrix_data()
        admin = db.session.get(User, "admin-cov-user")
        if not admin:
            admin = User(id="admin-cov-user", name="Admin Cov", email="admin-cov@test.local")
            db.session.add(admin)
        admin.role = "admin"
        db.session.commit()

    client = app_ctx.test_client()
    with client.session_transaction() as sess:
        sess['_user_id'] = "admin-cov-user"
        sess['_fresh'] = True

    resp = client.get('/config/scan-coverage')
    assert resp.status_code == 200
    html = resp.data.decode('utf-8')

    assert 'Overview of security scanning tool coverage' in html
    assert 'Freshness: &le;' in html
    assert 'alpha-service' in html
    assert 'Current' in html
    assert 'Stale' in html


def test_legacy_import_status_unverified_and_upgrade(app_ctx):
    """Verifies that legacy imports produce 'unverified' status, do not count as clean scan,
    and upgrade to 'current' once a verified 'ok' import is recorded."""
    with app_ctx.app_context():
        now = datetime.now(timezone.utc)

        portfolio = NativeProduct(name="Legacy Platform")
        db.session.add(portfolio)
        db.session.flush()

        project = NativeProject(name="legacy-service", prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()

        env = NativeEnvironment(name="Production", product_id=project.id)
        db.session.add(env)
        db.session.flush()

        tool = NativeScanTool(name="Trivy Scan")  # Maps to SCA
        db.session.add(tool)
        db.session.flush()

        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Legacy Test")
        db.session.add(test)
        db.session.flush()

        # Seed only legacy import
        imp_legacy = NativeTestImport(test_id=test.id, created=now - timedelta(days=2), status='legacy')
        db.session.add(imp_legacy)
        db.session.commit()

        # Evaluate coverage matrix:
        matrix = get_scan_coverage_matrix(db.session, product_ids=[project.id])
        assert len(matrix) == 1
        item = matrix[0]

        # SCA category should be 'unverified':
        sca_info = item['category_status']['SCA']
        assert sca_info['status'] == 'unverified'
        assert sca_info['last_success_at'] is None
        assert sca_info['last_attempt_at'] is not None
        assert item['categories']['SCA'] is False

        # Scanner health check: legacy must NOT count in successful_runs
        health = get_scanner_health_metrics(db.session, product_ids=[project.id])
        assert health['total_runs'] == 1
        assert health['successful_runs'] == 0
        assert health['unverified_runs'] == 1
        assert health['success_rate'] == 0.0

        # Now add a verified 'ok' import
        imp_ok = NativeTestImport(test_id=test.id, created=now - timedelta(days=1), status='ok')
        db.session.add(imp_ok)
        db.session.commit()

        matrix_upgraded = get_scan_coverage_matrix(db.session, product_ids=[project.id])
        upgraded_sca = matrix_upgraded[0]['category_status']['SCA']
        assert upgraded_sca['status'] == 'current'
        assert upgraded_sca['last_success_at'] is not None
        assert matrix_upgraded[0]['categories']['SCA'] is True

        health_upgraded = get_scanner_health_metrics(db.session, product_ids=[project.id])
        assert health_upgraded['total_runs'] == 2
        assert health_upgraded['successful_runs'] == 1
        assert health_upgraded['unverified_runs'] == 1
        assert health_upgraded['success_rate'] == 50.0


def test_scan_execution_health_distinguishes_runner_failures_from_imports(app_ctx):
    """MTQ-05: Pre-import runner failures (crash, timeout, cancellation) are captured in execution health."""
    with app_ctx.app_context():
        from models.manual_scan import ManualScanJob, ManualScanTask
        now = datetime.now(timezone.utc)

        port = NativeProduct(name="Exec Portfolio")
        db.session.add(port); db.session.flush()
        proj = NativeProject(name="exec-project", prod_type_id=port.id)
        db.session.add(proj); db.session.flush()
        env = NativeEnvironment(name="Production", product_id=proj.id)
        db.session.add(env); db.session.flush()

        # Job 1: Succeeded
        j1 = ManualScanJob(environment_id=env.id, project_id=proj.id, ref="main", commit_sha="abc1",
                           status=ManualScanJob.STATUS_SUCCEEDED, created_at=now - timedelta(days=2))
        # Job 2: Failed before report import (e.g. runner crash, image pull backoff)
        j2 = ManualScanJob(environment_id=env.id, project_id=proj.id, ref="main", commit_sha="abc2",
                           status=ManualScanJob.STATUS_FAILED, error="ImagePullBackOff", created_at=now - timedelta(days=3))
        # Job 3: Timed out before report upload
        j3 = ManualScanJob(environment_id=env.id, project_id=proj.id, ref="main", commit_sha="abc3",
                           status=ManualScanJob.STATUS_TIMED_OUT, created_at=now - timedelta(days=4))
        # Job 4: Cancelled by user
        j4 = ManualScanJob(environment_id=env.id, project_id=proj.id, ref="main", commit_sha="abc4",
                           status=ManualScanJob.STATUS_CANCELLED, created_at=now - timedelta(days=5))
        # Job 5: In progress (active)
        j5 = ManualScanJob(environment_id=env.id, project_id=proj.id, ref="main", commit_sha="abc5",
                           status=ManualScanJob.STATUS_RUNNING, created_at=now - timedelta(hours=1))

        db.session.add_all([j1, j2, j3, j4, j5])
        db.session.commit()

        exec_metrics = get_scan_execution_health_metrics(db.session, product_ids=[proj.id], days=30)
        # Total jobs = 5, terminal completed = 4 (succeeded, failed, timed_out, cancelled)
        assert exec_metrics['total_jobs'] == 5
        assert exec_metrics['terminal_jobs'] == 4
        assert exec_metrics['succeeded'] == 1
        assert exec_metrics['failed'] == 1
        assert exec_metrics['timed_out'] == 1
        assert exec_metrics['cancelled'] == 1
        assert exec_metrics['active'] == 1
        # Success rate = 1 / 4 = 25.0%
        assert exec_metrics['success_rate'] == 25.0
        assert exec_metrics['display_ratio'] == "1/4"

        # Import health has 0 imports (since imports were never created for j2, j3, j4, j5)
        import_metrics = get_scanner_health_metrics(db.session, product_ids=[proj.id], days=30)
        assert import_metrics['total_runs'] == 0


def test_scan_execution_health_retry_and_multi_task_units(app_ctx):
    """MTQ-05: Retried job counts as 1 job; multi-task reports do not multiply the execution count."""
    with app_ctx.app_context():
        from models.manual_scan import ManualScanJob, ManualScanTask
        now = datetime.now(timezone.utc)

        port = NativeProduct(name="Retry Portfolio")
        db.session.add(port); db.session.flush()
        proj = NativeProject(name="retry-project", prod_type_id=port.id)
        db.session.add(proj); db.session.flush()
        env = NativeEnvironment(name="Production", product_id=proj.id)
        db.session.add(env); db.session.flush()

        # Job with attempt=2 (retried once) and 2 scanner tasks (trivy + gitleaks)
        job = ManualScanJob(environment_id=env.id, project_id=proj.id, ref="main", commit_sha="def1",
                            status=ManualScanJob.STATUS_SUCCEEDED, attempt=2, created_at=now - timedelta(days=1))
        db.session.add(job); db.session.flush()

        t1 = ManualScanTask(job_id=job.id, scanner="trivy", status=ManualScanTask.STATUS_SUCCEEDED)
        t2 = ManualScanTask(job_id=job.id, scanner="gitleaks", status=ManualScanTask.STATUS_SUCCEEDED)
        db.session.add_all([t1, t2])
        db.session.commit()

        exec_metrics = get_scan_execution_health_metrics(db.session, product_ids=[proj.id], days=30)
        # Unit integrity: exactly 1 execution job, not 2 or 3
        assert exec_metrics['total_jobs'] == 1
        assert exec_metrics['terminal_jobs'] == 1
        assert exec_metrics['succeeded'] == 1
        assert exec_metrics['success_rate'] == 100.0

        # Tasks breakdown tracks individual scanners
        assert len(exec_metrics['by_scanner']) == 2
        scanners = {s['scanner']: s for s in exec_metrics['by_scanner']}
        assert 'trivy' in scanners and scanners['trivy']['succeeded'] == 1
        assert 'gitleaks' in scanners and scanners['gitleaks']['succeeded'] == 1


def test_scan_execution_health_empty_denominator_not_100_percent(app_ctx):
    """MTQ-05: Empty execution scope does not display 100% success."""
    with app_ctx.app_context():
        exec_metrics = get_scan_execution_health_metrics(db.session, product_ids=[], days=30)
        assert exec_metrics['terminal_jobs'] == 0
        assert exec_metrics['success_rate'] is None
        assert exec_metrics['display_rate'] == "—"
        assert exec_metrics['display_ratio'] == "—"

