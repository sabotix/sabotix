"""Reviewer regressions for MTQ-07/09/10; disposable checkout only."""
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch
from urllib.parse import urlparse, parse_qsl
import pytest
from werkzeug.datastructures import MultiDict
from models import db
from models.native import NativeFinding, NativeVulnIntel, NativeTestImport
from tests import test_metrics_posture_page as posture_tests

@pytest.fixture
def page():
    case=posture_tests.PosturePageTestCase(); case.setUp()
    yield case
    case.tearDown()


def test_nonkev_epss_action_matches_its_count(page):
    from services.metrics_snapshot_service import compute_snapshot
    from routes.dashboard import _posture_next_actions, read_finding_filters
    from services.findings_service import FindingsService
    for cve,kev in [('CVE-REVIEW-BOTH',True),('CVE-REVIEW-EPSS',False)]:
        db.session.add(NativeVulnIntel(cve=cve,kev_listed=kev,epss_score=0.9))
        page._f(page.beta_dev,'High',cve=cve)
    db.session.commit()
    snap=compute_snapshot(db.session,project_ids=[page.beta.id])
    with page.app.test_request_context('/metrics/posture'):
        actions=_posture_next_actions(snap,{'product_id':page.beta.id},'environment')
        action=next(a for a in actions if 'non-KEV' in a['text'])
        args=MultiDict(parse_qsl(urlparse(action['url']).query))
        filters=read_finding_filters(args,page.admin)
        findings=FindingsService(db.session).get_all_findings(**filters)
    assert len(findings)==action['count']


def test_hidden_project_cannot_change_visible_action_deadline(page):
    from routes.dashboard import _posture_next_actions
    from services.metrics_snapshot_service import compute_snapshot
    # Developer sees beta only. Its urgent finding has a future deadline.
    page._f(page.beta_dev,'High',risk_level='urgent',sla_expiration_date=date.today()+timedelta(days=20))
    db.session.commit()
    snap=compute_snapshot(db.session,project_ids=[page.beta.id])
    with page.app.test_request_context('/metrics/posture'):
        before=next(a for a in _posture_next_actions(snap,{},'project') if 'urgent findings' in a['text'])
        hidden=NativeFinding.query.filter_by(test_id=page.tests[page.alpha_dev.id].id,risk_level='urgent').one()
        hidden.sla_expiration_date=date.today()-timedelta(days=50)
        db.session.commit()
        after=next(a for a in _posture_next_actions(snap,{},'project') if 'urgent findings' in a['text'])
    assert after['target_date']==before['target_date']


def test_severity_filter_does_not_certify_open_project_clean(page):
    # Beta has an open Low finding; no Critical finding. Its required SCA scan is current.
    db.session.add(NativeTestImport(test_id=page.tests[page.beta_dev.id].id,status='ok',created=datetime.now(timezone.utc)))
    db.session.commit()
    with patch('services.coverage_service.get_expected_categories',return_value=['SCA']):
        body=page._get('?severity=Critical')
    if 'Verified Clean:' in body:
        clean=body.split('Verified Clean:',1)[1].split('<details',1)[0]
        assert 'beta-web' not in clean


def test_coverage_query_error_is_visible_in_posture(page):
    # Exercise the actual matrix service's exception handler, not an invented response.
    with patch('services.coverage_service.select',side_effect=RuntimeError('review coverage outage')):
        body=page._get()
    lower=body.lower()
    assert 'coverage could not be loaded' in lower or 'coverage unavailable' in lower or 'coverage data could not be loaded' in lower


@pytest.mark.parametrize('query', ['high_epss=true', 'kev=true'])
def test_threat_intel_drilldown_renders(page, query):
    page._login(page.admin)
    response=page.client.get('/findings?' + query)
    assert response.status_code==200
