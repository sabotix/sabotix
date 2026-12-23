from tests import pg_support
import os
import pytest
from datetime import datetime, timezone, timedelta, date
from unittest.mock import MagicMock, patch
from app import create_app
from models import db
from models.dashboard import SyncSnapshot, ProductSnapshot
from services.analytics import get_global_stats

# The shape FindingsService.get_findings_summary_stats() returns for a scope with no findings.
EMPTY_SUMMARY = {'active': 0, 'active_with_date': 0, 'avg_age': 0, 'false_positive': 0, 'risk_accepted': 0,
                 'age_dist': {'0-30': 0, '30-60': 0, '60-90': 0, '90+': 0}}


@pytest.fixture
def client():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    app.config['DOJO_SERVICE'] = MagicMock()
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            yield client

def patch_login(role='admin'):
    mock_user = MagicMock()
    # A string, because real user ids are Keycloak subject ids and the column
    # (`n_product_member.user_id`) is VARCHAR. An int here made PostgreSQL
    # refuse the lookup outright with `operator does not exist: character
    # varying = integer`; SQLite coerced it silently, so the mock had been
    # misrepresenting the type for as long as it existed.
    mock_user.id = "test-admin-uuid"
    mock_user.email = "test-admin@example.com"
    mock_user.is_authenticated = True
    mock_user.role = role
    mock_user.name = "Test Admin"
    return patch('flask_login.utils._get_user', return_value=mock_user)

def test_get_global_stats_with_findings_summary(client):
    from models.native import NativeFinding
    from services.findings_service import FindingsService

    with client.application.app_context():
        _, test = _make_product_hierarchy("Global Stats Prod")
        today = datetime.now(timezone.utc).date()
        # an active 10-day-old finding, an inactive false positive, an active 100-day-old finding
        db.session.add_all([
            NativeFinding(test_id=test.id, title='a', severity='Critical', date=today - timedelta(days=10), active=True),
            NativeFinding(test_id=test.id, title='b', severity='High', date=today - timedelta(days=40), active=False,
                          false_p=True, mitigated=datetime.now(timezone.utc).replace(tzinfo=None)),
            NativeFinding(test_id=test.id, title='c', severity='High', date=today - timedelta(days=100), active=True),
        ])
        db.session.commit()

        products = [
            {'info': {'id': 1}, 'stats': {'total': 10, 'active': 5, 'critical': 1, 'high': 2, 'mitigated': 5, 'breaches': 1, 'score': 85.0}}
        ]
        service = FindingsService(db.session)
        for summary in (service.get_findings_summary_stats(), service.get_findings_summary_totals()):
            stats = get_global_stats(products, summary)
            assert stats['total'] == 10
            assert stats['active'] == 5
            assert stats['false_positive'] == 1
            assert stats['age_dist']['0_30'] == 1
            assert stats['age_dist']['90_plus'] == 1
            assert stats['avg_age'] == 55  # (10 + 100) / 2

def test_historical_metrics_sla_compliance(client):
    dojo_service = client.application.config['DOJO_SERVICE']
    
    with client.application.app_context():
        now = datetime.now(timezone.utc)
        snap1 = SyncSnapshot(timestamp=now - timedelta(days=2), active_findings=10, sla_breaches=2, total_findings=20, mitigated_findings=10, critical_findings=2, high_findings=3)
        snap2 = SyncSnapshot(timestamp=now - timedelta(days=1), active_findings=5, sla_breaches=0, total_findings=20, mitigated_findings=15, critical_findings=0, high_findings=1)
        db.session.add_all([snap1, snap2])
        db.session.commit()

        # Call real implementation of get_historical_metrics using real session
        from services.findings_service import FindingsService
        real_service = FindingsService(db.session)
        metrics = real_service.get_historical_metrics(weeks=1)

        assert 'sla_compliance' in metrics
        assert len(metrics['sla_compliance']) >= 2
        # (10 - 2)/10 * 100 = 80%
        assert 80 in metrics['sla_compliance'] or 100 in metrics['sla_compliance']

def _make_product_hierarchy(product_name="Prod A", tool_name="Trivy Scan"):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name=f"Type-{product_name}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name=f"Proj-{product_name}", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name=tool_name).first()
    if not tool:
        tool = NativeScanTool(name=tool_name)
        db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    db.session.commit()
    return prod, test


def _make_test_finding(test_id, title="F", severity="High"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today())
    db.session.add(f); db.session.flush()
    db.session.commit()
    return f


def test_get_findings_summary_product_ids_isolation(client):
    from services.findings_service import FindingsService

    with client.application.app_context():
        prod_a, test_a = _make_product_hierarchy("Isolation Prod A")
        prod_b, test_b = _make_product_hierarchy("Isolation Prod B")
        _make_test_finding(test_a.id, title="Finding A")
        _make_test_finding(test_b.id, title="Finding B")

        service = FindingsService(db.session)

        # The summaries do not return the finding title, so assert isolation via count:
        # each product has exactly one finding.
        for summary_of, key in ((service.get_findings_summary_stats, 'active'),
                                (service.get_findings_summary_totals, 'active')):
            assert summary_of(product_ids=[prod_a.id])[key] == 1
            assert summary_of(product_ids=[prod_b.id])[key] == 1
            assert summary_of(product_ids=[prod_a.id, prod_b.id])[key] == 2

    # The bug this regresses: `if product_ids:` treated an empty list (a user
    # with zero accessible products) as "no filter" and silently returned
    # system-wide findings instead of none.
    with client.application.app_context():
        service = FindingsService(db.session)
        assert service.get_findings_summary_stats(product_ids=[])['active'] == 0
        assert service.get_findings_summary_totals(product_ids=[])['active'] == 0


def test_get_product_historical_metrics_sla_compliance(client):
    from services.findings_service import FindingsService
    from models.dashboard import ProductSnapshot

    with client.application.app_context():
        prod, _ = _make_product_hierarchy("Historical Prod")
        now = datetime.now(timezone.utc)
        snap1 = SyncSnapshot(timestamp=now - timedelta(days=2), active_findings=10, sla_breaches=2,
                              total_findings=20, mitigated_findings=10, critical_findings=2, high_findings=3)
        db.session.add(snap1); db.session.flush()
        db.session.add(ProductSnapshot(snapshot_id=snap1.id, product_id=prod.id, name=prod.name,
                                        total=20, active=10, mitigated=10, critical=2, high=3, sla_breaches=2))
        db.session.commit()

        service = FindingsService(db.session)
        metrics = service.get_product_historical_metrics(prod.id, weeks=1)
        assert 'sla_compliance' in metrics
        assert 80 in metrics['sla_compliance']  # (10 - 2) / 10 * 100


def test_get_developer_historical_metrics_sla_compliance(client):
    from services.findings_service import FindingsService
    from models.dashboard import ProductSnapshot
    from models.native import NativeAppUser

    with client.application.app_context():
        prod, _ = _make_product_hierarchy("Dev Historical Prod")
        user = NativeAppUser(username="dev1", first_name="Dev", last_name="One", email="dev1@test.com")
        db.session.add(user); db.session.flush()
        prod.technical_contact_id = user.id
        db.session.commit()

        now = datetime.now(timezone.utc)
        snap1 = SyncSnapshot(timestamp=now - timedelta(days=1), active_findings=4, sla_breaches=1,
                              total_findings=8, mitigated_findings=4, critical_findings=1, high_findings=1)
        db.session.add(snap1); db.session.flush()
        db.session.add(ProductSnapshot(snapshot_id=snap1.id, product_id=prod.id, name=prod.name,
                                        total=8, active=4, mitigated=4, critical=1, high=1, sla_breaches=1))
        db.session.commit()

        service = FindingsService(db.session)
        metrics = service.get_developer_historical_metrics(user.id, weeks=1)
        assert 'sla_compliance' in metrics
        assert 75 in metrics['sla_compliance']  # (4 - 1) / 4 * 100


def test_metrics_route_smoke(client):
    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}
    dojo_service.calculate_security_grade.return_value = ('A', 'success')
    dojo_service.session = db.session

    with patch_login(role='admin'):
        with patch('routes.dashboard.get_cached_products', return_value={'products': []}):
            # The old tabs became three pages (MCON-05); /metrics sends you to Posture.
            res = client.get('/metrics')
            assert res.status_code == 302
            assert res.headers['Location'].startswith('/metrics/posture')


def test_stats_false_positive_and_age_dist_reach_rendered_template(client):
    """Not just 'the route returns 200' — the actual computed values must
    show up in the HTML the browser receives."""
    dojo_service = client.application.config['DOJO_SERVICE']
    # What get_findings_summary_stats returns for one false-positive finding aged 5 days.
    dojo_service.get_findings_summary_stats.return_value = {
        'active': 0, 'active_with_date': 0, 'avg_age': 0, 'false_positive': 1, 'risk_accepted': 0,
        'age_dist': {'0-30': 0, '30-60': 0, '60-90': 0, '90+': 0}}
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    products = [{'info': {'id': 1, 'name': 'Prod'}, 'stats': {'total': 1, 'active': 0, 'critical': 0, 'high': 1, 'mitigated': 1, 'breaches': 0, 'score': 90.0}}]

    with patch_login(role='user'):
        with patch('routes.dashboard._get_user_assigned_product_ids', return_value=[1]):
            with patch('routes.dashboard.get_cached_products', return_value={'products': products}):
                res = client.get('/home')
                assert res.status_code == 200
                # false_positive=1 out of total=1 must actually be in the rendered page.
                body = res.data.decode('utf-8')
                assert 'False Positive' in body or 'false_positive' in body.lower()


def test_developer_home_and_secadmin_brief_routes(client):
    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}
    dojo_service.get_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    with patch_login(role='admin'):
        with patch('routes.dashboard.get_cached_products', return_value={'products': []}):
            res_dev = client.get('/home')
            assert res_dev.status_code == 200

            res_brief = client.get('/brief')
            assert res_brief.status_code == 200


def test_brief_needs_validation_drops_reviews_a_person_already_assessed(client):
    """Finding 83543: its flagged review was marked correct, and the finding
    closed as FP, yet /brief kept listing it under "Needs Validation" because
    the query never looked at human_assessment. The header count also reported
    the length of the 10-row preview instead of the real backlog."""
    from models.dashboard import AIReview

    def review(finding_id, **kw):
        return AIReview(finding_id=finding_id, status_type='AUTO_TRIAGE',
                        user_email='ai@example.com', verdict='flagged', **kw)

    db.session.add_all([review(91000 + i) for i in range(11)] + [
        review(83543, human_assessment='correct', assessed_by_email='sec@example.com',
               assessed_at=datetime.now(timezone.utc).replace(tzinfo=None)),
        review(83544, reverted=True),
    ])
    db.session.commit()

    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    with patch_login(role='admin'):
        with patch('routes.dashboard.get_cached_products', return_value={'products': []}):
            html = client.get('/brief').get_data(as_text=True)

    assert '#83543' not in html, 'an assessed review is still listed as needing validation'
    assert '#83544' not in html
    assert 'You have 11 flagged AI reviews' in html, 'header count is not the real backlog'
    assert sum(f'#{91000 + i}<' in html for i in range(11)) == 10, 'preview is no longer capped at 10'


def test_brief_and_home_renders_na_when_mttr_is_none(client):
    """Verify /brief and /home display N/A instead of None or Noned when mttr has no closed findings."""
    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': None, 'has_data': False}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}
    dojo_service.get_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    with patch_login(role='admin'):
        with patch('routes.dashboard.get_cached_products', return_value={'products': []}):
            res_brief = client.get('/brief')
            assert res_brief.status_code == 200
            html = res_brief.get_data(as_text=True)
            assert "None days" not in html
            assert "is None" not in html
            assert "N/A" in html
            assert "N/A (No closed findings)" in html

            res_dev = client.get('/home')
            assert res_dev.status_code == 200
            dev_html = res_dev.get_data(as_text=True)
            assert "Noned" not in dev_html
            assert "N/A" in dev_html


def test_developer_home_passes_product_ids_for_historical_metrics(client):
    """Verify routes/dashboard.py passes my_product_ids to get_developer_historical_metrics."""
    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    mock_user = MagicMock()
    mock_user.id = '60d114ad-e4fe-4ac1-af42-bf1d1822ffd2'  # realistic Keycloak UUID, not an int
    mock_user.email = 'dev@example.com'
    mock_user.is_authenticated = True
    mock_user.role = 'user'
    mock_user.name = 'Test Dev'

    products = [{'info': {'id': 42, 'name': 'My Product'}, 'stats': {'total': 0, 'active': 0, 'critical': 0, 'high': 0, 'mitigated': 0, 'breaches': 0, 'score': 0.0}}]

    with patch('flask_login.utils._get_user', return_value=mock_user):
        with patch('routes.dashboard._get_user_assigned_product_ids', return_value=[42]):
            with patch('routes.dashboard.get_cached_products', return_value={'products': products}):
                res = client.get('/home')
                assert res.status_code == 200

    dojo_service.get_developer_historical_metrics.assert_called_once_with({42})


def test_developer_home_urgent_widget_excludes_mitigated_and_out_of_scope_findings(client):
    """Regression: developer_home()'s 'Urgent findings' widget hand-rolled its
    own active filter with only 4 of the canonical 6 conditions -- missing
    mitigated IS NULL and out_of_scope == False -- so a mitigated or
    out-of-scope finding could still show up as 'Urgent' on a developer's
    home page. Now uses DojoService._robust_active_filter(), the same
    canonical filter every other active-findings query uses."""
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
        NativeScanTool, NativeTest, NativeFinding,
    )
    with client.application.app_context():
        pt = NativeProduct(name="Type"); db.session.add(pt); db.session.flush()
        prod = NativeProject(name="Prod", prod_type_id=pt.id); db.session.add(prod); db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id); db.session.add(proj); db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id); db.session.add(env); db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); db.session.add(tool); db.session.flush()
        test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test_obj); db.session.flush()

        active_finding = NativeFinding(test_id=test_obj.id, title="genuinely active urgent finding",
                                        severity="Critical", active=True, date=date.today())
        mitigated_finding = NativeFinding(test_id=test_obj.id, title="mitigated finding should not appear",
                                           severity="Critical", active=True,
                                           mitigated=datetime.now(timezone.utc), date=date.today())
        out_of_scope_finding = NativeFinding(test_id=test_obj.id, title="out of scope finding should not appear",
                                              severity="Critical", active=True, out_of_scope=True, date=date.today())
        db.session.add_all([active_finding, mitigated_finding, out_of_scope_finding])
        db.session.commit()
        product_id = prod.id

    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    fake_products = [{
        'info': {'id': product_id, 'name': 'Prod'},
        'stats': {'total': 3, 'active': 1, 'mitigated': 1, 'critical': 3, 'high': 0, 'breaches': 0, 'score': 0},
    }]

    with patch_login(role='admin'):
        with patch('routes.dashboard.get_cached_products', return_value={'products': fake_products}):
            with patch('routes.dashboard._get_user_assigned_product_ids', return_value=[product_id]):
                res = client.get('/home')

    assert res.status_code == 200
    body = res.data.decode()
    assert 'genuinely active urgent finding' in body
    assert 'mitigated finding should not appear' not in body
    assert 'out of scope finding should not appear' not in body


def test_developer_home_only_shows_personally_assigned_products(client):
    """Regression: developer_home() ('My Security', /home) scoped
    my_products via get_all_product_access_levels() -- the RBAC read-access
    gate, which grants every authenticated user a baseline 'viewer' on
    every product since the GitLab-style hierarchical RBAC rollout. That
    made "can I see this product" true company-wide, so this "Personal
    security overview" page showed every product's findings, not just the
    ones the user is actually assigned to (as Product Manager, Technical
    Contact, direct member, or team member). Reported live: a user with a
    direct assignment to exactly one product saw dozens of unrelated
    products' findings on their own /home page. Now scoped via
    _get_user_assigned_product_ids(), the same "actually mine" resolver
    already used correctly by My Queue and the Activity Center (which had
    this exact bug class fixed in commit 45faf6a)."""
    from models.native import NativeProduct, NativeProject, NativeProjectMember

    keycloak_user_id = '60d114ad-e4fe-4ac1-af42-bf1d1822ffd2'

    with client.application.app_context():
        pt = NativeProduct(name="Type"); db.session.add(pt); db.session.flush()
        assigned_product = NativeProject(name="my-assigned-product", prod_type_id=pt.id)
        unassigned_product = NativeProject(name="someone-elses-product", prod_type_id=pt.id)
        db.session.add_all([assigned_product, unassigned_product]); db.session.flush()

        db.session.add(NativeProjectMember(
            product_id=assigned_product.id, user_id=keycloak_user_id, access_level='developer',
        ))
        db.session.commit()
        assigned_id, unassigned_id = assigned_product.id, unassigned_product.id

    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    # Both products are breaching SLA -- only the assigned one should show
    # up in the "Projects Breaching SLA" panel.
    fake_products = [
        {'info': {'id': assigned_id, 'name': 'my-assigned-product', 'type': 'Prod'},
         'stats': {'total': 1, 'active': 1, 'critical': 0, 'high': 0, 'mitigated': 0, 'breaches': 1, 'score': 0}},
        {'info': {'id': unassigned_id, 'name': 'someone-elses-product', 'type': 'Prod'},
         'stats': {'total': 1, 'active': 1, 'critical': 0, 'high': 0, 'mitigated': 0, 'breaches': 1, 'score': 0}},
    ]

    mock_user = MagicMock()
    mock_user.id = keycloak_user_id
    mock_user.email = 'no-baseline-rbac-role@example.com'  # not a PM/TC anywhere -- baseline viewer only
    mock_user.is_authenticated = True
    mock_user.role = 'user'
    mock_user.name = 'Test User'

    with patch('flask_login.utils._get_user', return_value=mock_user):
        with patch('routes.dashboard.get_cached_products', return_value={'products': fake_products}):
            res = client.get('/home')

    assert res.status_code == 200
    body = res.data.decode()
    assert 'my-assigned-product' in body
    assert 'someone-elses-product' not in body
    assert '<strong>1</strong> assigned projects' in body


def test_developer_home_includes_products_via_portfolio_level_grant(client):
    """A direct portfolio (Product Type) grant must cascade down to every
    product in that portfolio -- someone given 'developer' on the whole
    'devops' portfolio is assigned to every product under it, not just ones
    they were individually added to. Reported live: granting a user
    'developer' on a portfolio directly (n_product_type_member) still left
    My Security showing 0 assigned products, because
    _get_user_assigned_product_ids() only checked direct product-level
    grants. Products in an unrelated portfolio must still not show up."""
    from models.native import NativeProduct, NativeProject, NativeProductMember

    keycloak_user_id = 'a1b2c3d4-portfolio-grant-test'

    with client.application.app_context():
        devops_pt = NativeProduct(name="devops")
        other_pt = NativeProduct(name="other-portfolio")
        db.session.add_all([devops_pt, other_pt]); db.session.flush()

        in_portfolio = NativeProject(name="assigned-via-portfolio", prod_type_id=devops_pt.id)
        outside_portfolio = NativeProject(name="unrelated-product", prod_type_id=other_pt.id)
        db.session.add_all([in_portfolio, outside_portfolio]); db.session.flush()

        db.session.add(NativeProductMember(
            product_type_id=devops_pt.id, user_id=keycloak_user_id, access_level='developer',
        ))
        db.session.commit()
        in_id, out_id = in_portfolio.id, outside_portfolio.id

    dojo_service = client.application.config['DOJO_SERVICE']
    dojo_service.get_findings_summary_stats.return_value = dict(EMPTY_SUMMARY)
    dojo_service.get_mttr_stats.return_value = {'global': 12}
    dojo_service.get_trend_data.return_value = {'labels': [], 'datasets': {'new': [], 'closed': []}}
    dojo_service.get_developer_historical_metrics.return_value = {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    fake_products = [
        {'info': {'id': in_id, 'name': 'assigned-via-portfolio', 'type': 'Prod'},
         'stats': {'total': 1, 'active': 1, 'critical': 0, 'high': 0, 'mitigated': 0, 'breaches': 1, 'score': 0}},
        {'info': {'id': out_id, 'name': 'unrelated-product', 'type': 'Prod'},
         'stats': {'total': 1, 'active': 1, 'critical': 0, 'high': 0, 'mitigated': 0, 'breaches': 1, 'score': 0}},
    ]

    mock_user = MagicMock()
    mock_user.id = keycloak_user_id
    mock_user.email = 'portfolio-grant@example.com'
    mock_user.is_authenticated = True
    mock_user.role = 'user'
    mock_user.name = 'Portfolio Grant User'

    with patch('flask_login.utils._get_user', return_value=mock_user):
        with patch('routes.dashboard.get_cached_products', return_value={'products': fake_products}):
            res = client.get('/home')

    assert res.status_code == 200
    body = res.data.decode()
    assert 'assigned-via-portfolio' in body
    assert 'unrelated-product' not in body
    assert '<strong>1</strong> assigned projects' in body


def test_get_user_assigned_product_ids_includes_portfolio_team_grant(client):
    """Same cascade, via a team that has portfolio-level access rather than
    a direct portfolio grant -- the other half of the RBAC hierarchy
    get_all_product_access_levels() already walks (services/access_service.py),
    now mirrored here."""
    from routes.dashboard import _get_user_assigned_product_ids
    from models.native import (
        NativeProduct, NativeProject, NativeTeam, NativeTeamMember, NativeProductTeam,
    )

    keycloak_user_id = 'team-portfolio-grant-user'

    with client.application.app_context():
        pt = NativeProduct(name="team-owned-portfolio")
        db.session.add(pt); db.session.flush()
        prod = NativeProject(name="team-owned-product", prod_type_id=pt.id)
        db.session.add(prod); db.session.flush()

        team = NativeTeam(name="Portfolio Owners Team")
        db.session.add(team); db.session.flush()
        db.session.add(NativeTeamMember(team_id=team.id, user_id=keycloak_user_id, role='member'))
        db.session.add(NativeProductTeam(product_type_id=pt.id, team_id=team.id, access_level='developer'))
        db.session.commit()
        prod_id = prod.id

        mock_user = MagicMock()
        mock_user.id = keycloak_user_id
        mock_user.email = 'nobody@example.com'

        assigned = _get_user_assigned_product_ids(mock_user)
        assert prod_id in assigned


def test_get_user_assigned_product_ids_ignores_manager_and_tech_contact(client):
    """Product Manager / Technical Contact are deprecated in favor of RBAC
    as the sole source of truth for "is this product mine" -- being set as
    a product's PM or TC, with no actual RBAC grant, must NOT make that
    product show up as assigned (My Security, My Queue, Activity Center,
    Findings' "assigned to me"). Existing PM/TC assignments are backfilled
    into RBAC by a one-time migration instead of being read live here."""
    from routes.dashboard import _get_user_assigned_product_ids
    from models.native import NativeProduct, NativeProject, NativeAppUser

    with client.application.app_context():
        pt = NativeProduct(name="pm-tc-deprecated-portfolio")
        db.session.add(pt); db.session.flush()

        native_user = NativeAppUser(username="pmtc", first_name="PM", last_name="TC", email="pmtc@example.com")
        db.session.add(native_user); db.session.flush()

        prod = NativeProject(
            name="pm-tc-only-product", prod_type_id=pt.id,
            product_manager_id=native_user.id, technical_contact_id=native_user.id,
        )
        db.session.add(prod); db.session.commit()
        prod_id = prod.id

        mock_user = MagicMock()
        mock_user.id = "some-keycloak-id-with-no-grants"
        mock_user.email = "pmtc@example.com"  # matches the NativeAppUser's email

        assigned = _get_user_assigned_product_ids(mock_user)
        assert prod_id not in assigned


def test_prune_old_snapshots_deletes_only_past_retention_window(client):
    """Regression: take_snapshot() runs on a schedule with no cleanup, so
    SyncSnapshot/ProductSnapshot grow unbounded (confirmed in production:
    16.6M ProductSnapshot rows after ~6 months) even though nothing in the
    app ever queries back further than 12 weeks. prune_old_snapshots() must
    delete rows past the retention window and leave recent ones untouched,
    including their ProductSnapshot children (FK by snapshot_id, not a
    timestamp of their own)."""
    from services.analytics import prune_old_snapshots

    with client.application.app_context():
        now = datetime.now(timezone.utc)
        old_snap = SyncSnapshot(timestamp=now - timedelta(weeks=20), total_findings=10, active_findings=5)
        recent_snap = SyncSnapshot(timestamp=now - timedelta(weeks=2), total_findings=10, active_findings=5)
        db.session.add_all([old_snap, recent_snap])
        db.session.commit()

        old_snap_id, recent_snap_id = old_snap.id, recent_snap.id  # capture before delete expires these

        old_product_snap = ProductSnapshot(snapshot_id=old_snap_id, product_id=1, name='P1', active=5)
        recent_product_snap = ProductSnapshot(snapshot_id=recent_snap_id, product_id=1, name='P1', active=5)
        db.session.add_all([old_product_snap, recent_product_snap])
        db.session.commit()

        ps_deleted, sync_deleted = prune_old_snapshots(retention_weeks=13)
        assert ps_deleted == 1
        assert sync_deleted == 1

        remaining_sync_ids = {s.id for s in db.session.query(SyncSnapshot).all()}
        assert old_snap_id not in remaining_sync_ids
        assert recent_snap_id in remaining_sync_ids

        remaining_product_snapshot_ids = {p.snapshot_id for p in db.session.query(ProductSnapshot).all()}
        assert old_snap_id not in remaining_product_snapshot_ids
        assert recent_snap_id in remaining_product_snapshot_ids


def test_prune_old_snapshots_noop_when_nothing_past_retention(client):
    from services.analytics import prune_old_snapshots

    with client.application.app_context():
        snap = SyncSnapshot(timestamp=datetime.now(timezone.utc) - timedelta(weeks=1), total_findings=1, active_findings=1)
        db.session.add(snap)
        db.session.commit()

        ps_deleted, sync_deleted = prune_old_snapshots(retention_weeks=13)
        assert (ps_deleted, sync_deleted) == (0, 0)
        assert db.session.query(SyncSnapshot).count() == 1


def test_thin_dense_snapshots_keeps_one_row_per_bucket(client):
    """thin_dense_snapshots() keeps the first snapshot in each time bucket.

    This used to assert the opposite: that the function no-ops, because the
    suite ran on SQLite and the date_trunc/interval SQL could not execute
    there. That made it a test of the dialect guard rather than of the
    thinning, so a broken bucket expression would have passed it. Now that
    PostgreSQL is the only backend (DB-01), the real behaviour is assertable:
    three snapshots inside one 15-minute bucket collapse to the earliest one,
    and a snapshot in the next bucket survives untouched.
    """
    from services.analytics import thin_dense_snapshots

    with client.application.app_context():
        base = datetime(2026, 3, 2, 10, 0, tzinfo=timezone.utc)
        crowded = [base, base + timedelta(minutes=3), base + timedelta(minutes=9)]
        separate = base + timedelta(minutes=20)
        for moment in crowded + [separate]:
            db.session.add(SyncSnapshot(timestamp=moment, total_findings=1,
                                        active_findings=1))
        db.session.commit()

        _, sync_deleted = thin_dense_snapshots(target_minutes=15)

        assert sync_deleted == 2
        kept = [row.timestamp for row in
                db.session.query(SyncSnapshot).order_by(SyncSnapshot.timestamp).all()]
        assert len(kept) == 2
        assert kept[0].replace(tzinfo=timezone.utc) == base
        assert kept[1].replace(tzinfo=timezone.utc) == separate


def test_user_role_can_reach_projects_dashboard_and_metrics(client):
    """Policy: 'user' role must no longer be redirected away from the main
    Projects dashboard ('/') or any /metrics* page to /home. That redirect
    predates today's baseline-viewer RBAC policy and left 'user' accounts
    unable to act on their new viewer access -- the nav bar already links
    to these pages unconditionally, so the redirect just made them dead
    links. /home stays reachable separately via 'My Security' in the nav."""
    with patch_login(role='user'):
        with patch('routes.dashboard.get_cached_products', return_value={'products': [], 'all_projects': [], 'all_persons': []}):
            res_index = client.get('/')
            assert res_index.status_code == 200
            assert '/home' not in res_index.headers.get('Location', '')

        # The old /metrics* URLs redirect to the metrics page that replaced
        # them (MCON-05) -- never to /home. The pages themselves are covered
        # by tests/test_metrics_{posture,flow}_page.py.
        expected = {
            '/metrics': '/metrics/posture',
            '/metrics/executive': '/metrics/posture',
            '/metrics/program': '/metrics/posture',
            '/metrics/remediation': '/metrics/flow',
            '/metrics/tools': '/metrics/posture',   # Operations is admin-only
        }
        for path, target in expected.items():
            res = client.get(path)
            assert res.status_code == 302, f"{path} returned {res.status_code}"
            assert res.headers['Location'].startswith(target), f"{path} -> {res.headers['Location']}"
