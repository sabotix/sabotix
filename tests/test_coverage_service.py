from tests import pg_support
import os
import pytest
from app import create_app
from models import db
from models.native import NativeProject, NativeEngagement, NativeEnvironment, NativeTest, NativeScanTool, NativeTestImport
from services.coverage_service import get_scan_coverage_matrix, get_coverage_gaps_for_products



@pytest.fixture
def app_ctx():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    with app.app_context():
        db.create_all()
        yield app


def _make_product_with_tools(name, tool_names):
    prod = NativeProject(name=name)
    db.session.add(prod); db.session.commit()

    proj = NativeEngagement(product_id=prod.id, name=f"{name} Project")
    db.session.add(proj); db.session.commit()

    env = NativeEnvironment(project_id=proj.id, product_id=prod.id, name="Production")
    db.session.add(env); db.session.commit()

    for tool_name in tool_names:
        tool = db.session.query(NativeScanTool).filter_by(name=tool_name).first()
        if not tool:
            tool = NativeScanTool(name=tool_name)
            db.session.add(tool); db.session.commit()
        t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name)
        db.session.add(t); db.session.commit()
        db.session.add(NativeTestImport(test_id=t.id, status='ok'))
    db.session.commit()
    return prod


def test_get_scan_coverage_matrix(app_ctx):
    with app_ctx.app_context():
        _make_product_with_tools("Payment Gateway", ["Trivy Scan", "Gitleaks Scan"])

        matrix = get_scan_coverage_matrix(db.session)
        assert len(matrix) == 1
        item = matrix[0]
        assert item['name'] == "Payment Gateway"
        assert item['categories']['SCA'] is True
        assert item['categories']['Secrets'] is True
        assert item['categories']['SAST'] is False
        assert item['categories']['DAST'] is False


def test_coverage_gaps_only_checks_secrets_and_sca(app_ctx):
    """Regression: the plan explicitly scoped the gap warning to Secrets/SCA
    only, to avoid firing on the (normal) absence of DAST/SBOM coverage —
    a product with both Secrets and SCA covered must NOT appear in gaps,
    even though it's missing SAST/DAST/SBOM."""
    with app_ctx.app_context():
        _make_product_with_tools("Payment Gateway", ["Trivy Scan", "Gitleaks Scan"])

        gaps = get_coverage_gaps_for_products(db.session)
        assert gaps == []


def test_coverage_gaps_flags_missing_secrets_or_sca(app_ctx):
    with app_ctx.app_context():
        # Has SAST only — missing both Secrets and SCA.
        _make_product_with_tools("Legacy App", ["SARIF"])
        # Has SCA but no Secrets scanning.
        _make_product_with_tools("Partial Coverage App", ["Trivy Scan"])

        gaps = get_coverage_gaps_for_products(db.session)
        gap_names = {g['name'] for g in gaps}
        assert "Legacy App" in gap_names
        assert "Partial Coverage App" in gap_names

        legacy_gap = next(g for g in gaps if g['name'] == "Legacy App")
        assert set(legacy_gap['missing_categories']) == {"Secrets", "SCA"}

        partial_gap = next(g for g in gaps if g['name'] == "Partial Coverage App")
        assert partial_gap['missing_categories'] == ["Secrets"]


def test_fully_covered_product_excluded_from_gaps(app_ctx):
    with app_ctx.app_context():
        _make_product_with_tools("Fully Covered", ["Trivy Scan", "Gitleaks Scan", "SARIF", "ZAP Scan", "CycloneDX SBOM"])
        _make_product_with_tools("Gapped", ["SARIF"])

        gaps = get_coverage_gaps_for_products(db.session)
        gap_names = {g['name'] for g in gaps}
        assert "Fully Covered" not in gap_names
        assert "Gapped" in gap_names


def test_custom_scan_type_does_not_break_matrix(app_ctx):
    """A Universal Parser / custom scan_type (not in SCAN_TYPE_CATEGORY)
    must land in the 'Custom' bucket, not crash the matrix build."""
    with app_ctx.app_context():
        prod = _make_product_with_tools("Custom Tool Product", ["Some In-House Scanner"])

        matrix = get_scan_coverage_matrix(db.session)
        item = next(i for i in matrix if i['id'] == prod.id)
        assert item['has_custom'] is True
        assert all(v is False for v in item['categories'].values())
        assert "Some In-House Scanner" in item['tools']


def test_product_ids_filter_is_none_aware(app_ctx):
    """Regression: `if product_ids:` treated an empty list the same as
    'no filter' and silently returned every product instead of none."""
    with app_ctx.app_context():
        _make_product_with_tools("Some Product", ["Trivy Scan"])

        assert get_scan_coverage_matrix(db.session, product_ids=[]) == []
        assert len(get_scan_coverage_matrix(db.session, product_ids=None)) == 1


def test_scan_coverage_route_renders_for_admin(app_ctx):
    """Regression: the route previously 500'd unconditionally (a Jinja
    {% block endtitle %} typo and a url_for() to a nonexistent endpoint) —
    no test ever exercised it through the Flask test client, which is why
    that shipped unnoticed."""
    with app_ctx.app_context():
        _make_product_with_tools("Route Test Product", ["Trivy Scan"])

    client = app_ctx.test_client()
    from models import User
    with app_ctx.app_context():
        admin = User(id="admin1", name="Admin", email="admin@test.com")
        admin.role = "admin"
        db.session.add(admin); db.session.commit()

    with client.session_transaction() as sess:
        sess["_user_id"] = "admin1"
        sess["_fresh"] = True

    resp = client.get("/config/scan-coverage")
    assert resp.status_code == 200
    assert b"Route Test Product" in resp.data
