"""Independent reviewer regressions; disposable snapshot only."""
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest
from html.parser import HTMLParser
from werkzeug.datastructures import MultiDict
from models import db
from models.native import NativeEnvironment, NativeTestImport, NativeRiskAcceptance, NativeRiskAcceptanceFinding
from models.dashboard import AIReview
from tests import test_metrics_flow_service as flow_tests
from tests import test_metrics_operations_page as ops_tests
from tests import test_metrics_correctness_and_navigation as nav_tests


@pytest.fixture
def flow():
    case = flow_tests.ComputeFlowTestCase()
    case.setUp()
    yield case
    case.tearDown()


@pytest.fixture
def ops():
    case = ops_tests.OperationsPageTestCase()
    case.setUp()
    yield case
    case.tearDown()


@pytest.fixture
def nav():
    case = nav_tests.TestMetricsCorrectnessAndNavigation()
    case.setUp()
    yield case
    case.tearDown()


def test_null_human_assessment_counts_as_waiting(ops):
    from services.analytics import get_ai_review_stats
    db.session.add(AIReview(finding_id=ops.a_findings[0].id, status_type='false_p',
        user_email='review@example.test', verdict='confirmed', human_assessment=None,
        created_at=datetime.now(timezone.utc)-timedelta(days=1)))
    db.session.commit()
    stats = get_ai_review_stats(days=30, product_ids=[ops.alpha.id])
    assert stats['total'] == 1
    assert stats['unassessed_last_7d_count'] == 1


def test_two_real_fixes_are_two_transitions(flow):
    today = flow_tests.TODAY
    f = flow._finding(flow._test(), created=today-timedelta(days=40))
    flow._event(f, 'mitigated', today-timedelta(days=10))
    flow._event(f, 'reopened', today-timedelta(days=7))
    flow._event(f, 'mitigated', today-timedelta(days=2))
    flow._close(f, today-timedelta(days=2))
    db.session.commit()
    result = flow._flow()['totals']
    assert result['reopened'] == 1
    assert result['technical_fix'] == 2


def test_historical_mttr_uses_event_time_after_reopen(flow):
    today = flow_tests.TODAY
    f = flow._finding(flow._test(), created=today-timedelta(days=20))
    flow._close(f, today-timedelta(days=5))
    flow._event(f, 'mitigated', today-timedelta(days=5))
    db.session.commit()
    from services.metrics_flow_service import compute_mttr
    kwargs = dict(project_ids=[flow.project.id])
    before = compute_mttr(db.session, flow_tests.START, today-timedelta(days=3), **kwargs)
    flow._event(f, 'reopened', today-timedelta(days=1))
    f.active = True
    f.mitigated = None
    db.session.commit()
    after = compute_mttr(db.session, flow_tests.START, today-timedelta(days=3), **kwargs)
    assert after == before


def test_numeric_portfolio_name_does_not_also_match_id(nav):
    from routes.dashboard import read_finding_filters
    pa, a, _, _ = nav._create_hierarchy('Review A')
    pb, b, _, _ = nav._create_hierarchy('Review B')
    pb.name = str(pa.id)
    db.session.commit()
    filters = read_finding_filters(MultiDict({'product_type': pb.name}), nav.admin)
    assert set(filters['product_ids']) == {b.id}


def test_portfolio_scope_survives_apply(nav):
    pa, _, _, ta = nav._create_hierarchy('Review A')
    _, _, _, tb = nav._create_hierarchy('Review B')
    nav._finding(ta, title='Review scoped A')
    nav._finding(tb, title='Review unrelated B')
    nav.login_as(nav.admin)
    response = nav.client.get('/findings', query_string={'product_type': pa.name})
    assert response.status_code == 200
    class FormParser(HTMLParser):
        def __init__(self):
            super().__init__(); self.in_form = False; self.values = {}; self.select = None
        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == 'form': self.in_form = attrs.get('id') == 'workbenchFilterForm'
            if tag == 'input' and self.in_form: self.values[attrs.get('name')] = attrs.get('value', '')
            if tag == 'select' and self.in_form: self.select = attrs.get('name')
            if tag == 'option' and self.select:
                if self.select not in self.values or 'selected' in attrs:
                    self.values[self.select] = attrs.get('value', '')
        def handle_endtag(self, tag):
            if tag == 'form': self.in_form = False
            if tag == 'select': self.select = None
    parser = FormParser(); parser.feed(response.data.decode())
    values = parser.values
    assert b'Review unrelated B' not in response.data
    submitted = nav.client.get('/findings', query_string=values)
    assert submitted.status_code == 200
    assert b'Review unrelated B' not in submitted.data


def test_multi_environment_recovered_failure_not_latest_failed(flow):
    from services.coverage_service import get_scan_coverage_matrix
    second = NativeEnvironment(product_id=flow.project.id, name='Review Other')
    db.session.add(second); db.session.flush()
    now = datetime.now(timezone.utc)
    for env in (flow.env, second):
        t = flow._test(env=env)
        db.session.add(NativeTestImport(test_id=t.id, status='incomplete', created=now-timedelta(days=5)))
        db.session.add(NativeTestImport(test_id=t.id, status='ok', created=now-timedelta(days=1)))
    db.session.commit()
    row = get_scan_coverage_matrix(db.session, product_ids=[flow.project.id], raise_errors=True)[0]
    assert row['category_status']['SCA']['status'] == 'current'
    assert row['category_status']['SCA']['latest_failed'] is False


def test_execution_health_failure_is_visible(ops):
    with ops.client.session_transaction() as sess:
        sess['_user_id'] = str(ops.admin.id); sess['_fresh'] = True
    with patch('services.coverage_service.get_scan_execution_health_metrics', side_effect=RuntimeError('probe')):
        response = ops.client.get('/metrics/operations')
    assert response.status_code == 200
    assert b'data-unavailable="execution' in response.data or b'data-unavailable="runner' in response.data


def test_active_acceptance_survives_overlapping_expired_bundle(flow):
    from services.findings_service import FindingsService
    today = datetime.now(timezone.utc).date()
    f = flow._finding(flow._test(), created=today-timedelta(days=30), risk_accepted=True)
    old = NativeRiskAcceptance(name='old', status='approved', origin='human', expiration_date=today-timedelta(days=1))
    new = NativeRiskAcceptance(name='new', status='approved', origin='human', expiration_date=today+timedelta(days=30))
    db.session.add_all([old,new]); db.session.flush()
    db.session.add_all([NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id) for ra in (old,new)])
    db.session.commit()
    result = FindingsService(db.session).get_governance_metrics(product_ids=[flow.project.id])
    assert result['active_containers'] == 1
    assert result['active_findings'] == 1


def test_flow_accepted_stock_obeys_severity(ops):
    today = datetime.now(timezone.utc).date()
    f = ops.a_findings[0]
    f.risk_accepted = True
    ra = NativeRiskAcceptance(name='high only', status='approved', origin='human',
                             expiration_date=today+timedelta(days=30))
    db.session.add(ra); db.session.flush()
    db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
    db.session.commit()
    assert f.severity == 'High'
    with ops.client.session_transaction() as sess:
        sess['_user_id'] = str(ops.admin.id); sess['_fresh'] = True
    response = ops.client.get('/metrics/flow', query_string={'product_id':ops.alpha.id, 'severity':'Critical'})
    assert response.status_code == 200
    body = response.data.decode()
    card = body[body.index('Active accepted risk'):body.index('View accepted risk')]
    assert '0 findings across 0 approved risk acceptances' in card
