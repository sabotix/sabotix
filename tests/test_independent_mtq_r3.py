"""Additional independent re-review acceptance probes, synthetic data only."""
from datetime import timedelta
from html.parser import HTMLParser
import pytest
from models import db
from models.native import NativeVulnIntel
from tests import test_metrics_flow_service as ft
from tests import test_metrics_posture_page as pt
from services.metrics_flow_service import compute_mttr, compute_sla_outcomes, freeze_sla_outcomes

@pytest.fixture
def flow():
    case=ft.ComputeFlowTestCase();case.setUp()
    yield case
    case.tearDown()

@pytest.fixture
def page():
    case=pt.PosturePageTestCase();case.setUp()
    yield case
    case.tearDown()

def test_future_orphan_does_not_erase_past_mttr(flow):
    today=ft.TODAY
    f=flow._finding(flow._test(),created=today-timedelta(days=25))
    flow._close(f,today-timedelta(days=8));flow._event(f,'mitigated',today-timedelta(days=8));db.session.commit()
    kw=dict(project_ids=[flow.project.id])
    before=compute_mttr(db.session,ft.START,today-timedelta(days=6),**kw)
    assert before['overall']['count']==1
    flow._event(f,'reopened',today-timedelta(days=4));flow._close(f,today-timedelta(days=1),orphan=True);db.session.commit()
    after=compute_mttr(db.session,ft.START,today-timedelta(days=6),**kw)
    assert after==before

def test_reopen_before_deadline_is_not_timely_resolved(flow):
    flow._sla_on('High')
    today=ft.TODAY
    f=flow._finding(flow._test(),created=today-timedelta(days=25),sla_expiration_date=today-timedelta(days=8))
    flow._event(f,'mitigated',today-timedelta(days=15))
    flow._event(f,'reopened',today-timedelta(days=10))
    # Remains open through the deadline and today.
    db.session.commit()
    result=compute_sla_outcomes(db.session,ft.START,today,project_ids=[flow.project.id],today=today)
    assert result['overall']['due']==1
    assert result['overall']['met']==0

def test_false_positive_legacy_closure_is_not_mttr_fix(flow):
    today=ft.TODAY
    f=flow._finding(flow._test(),created=today-timedelta(days=20),false_p=True)
    flow._close(f,today-timedelta(days=5));db.session.commit()
    result=compute_mttr(db.session,ft.START,today,project_ids=[flow.project.id])
    assert result['overall']['count']==0

@pytest.mark.parametrize('query', ['high_epss=true','high_epss_only=true','kev=true'])
def test_intel_filter_survives_real_apply(page,query):
    db.session.add_all([NativeVulnIntel(cve='CVE-R3-BOTH',kev_listed=True,epss_score=.9),NativeVulnIntel(cve='CVE-R3-EPSS',kev_listed=False,epss_score=.9)])
    page._f(page.beta_dev,'High',cve='CVE-R3-BOTH',title='R3 both signals')
    page._f(page.beta_dev,'High',cve='CVE-R3-EPSS',title='R3 epss only')
    page._f(page.beta_dev,'High',title='R3 no intelligence')
    db.session.commit();page._login(page.admin)
    first=page.client.get('/findings?'+query);assert first.status_code==200
    class Controls(HTMLParser):
        def __init__(self):super().__init__();self.active=False;self.select=None;self.values={}
        def handle_starttag(self,tag,attrs):
            a=dict(attrs)
            if tag=='form':self.active=a.get('id')=='workbenchFilterForm'
            if tag=='input' and self.active and a.get('name'):self.values[a['name']]=a.get('value','')
            if tag=='select' and self.active:self.select=a.get('name')
            if tag=='option' and self.select and (self.select not in self.values or 'selected' in a):self.values[self.select]=a.get('value','')
        def handle_endtag(self,tag):
            if tag=='form':self.active=False
            if tag=='select':self.select=None
    form=Controls();form.feed(first.data.decode())
    second=page.client.get('/findings',query_string=form.values);assert second.status_code==200
    for label in [b'R3 both signals',b'R3 epss only',b'R3 no intelligence']:
        assert (label in first.data)==(label in second.data)
    assert b'R3 no intelligence' not in second.data

@pytest.mark.parametrize('field', ['severity', 'sla_expiration_date', 'false_p'])
def test_later_edit_does_not_rewrite_closed_sla_period(flow, field):
    flow._sla_on('High','Critical')
    today=ft.TODAY
    f=flow._finding(flow._test(),created=today-timedelta(days=25),sla_expiration_date=today-timedelta(days=8))
    flow._close(f,today-timedelta(days=10));flow._event(f,'mitigated',today-timedelta(days=10));db.session.commit()
    kw=dict(project_ids=[flow.project.id],severity='High',today=today)
    freeze_sla_outcomes(db.session, today=today)
    before=compute_sla_outcomes(db.session,ft.START,today-timedelta(days=6),**kw)
    assert before['overall']['due']==1
    value={'severity':'Critical','sla_expiration_date':today+timedelta(days=10),'false_p':True}[field]
    setattr(f,field,value);db.session.commit()
    after=compute_sla_outcomes(db.session,ft.START,today-timedelta(days=6),**kw)
    assert after==before

def test_period_comparison_partial_period_and_data_sufficiency(flow):
    from services.metrics_flow_service import compute_period_comparison
    today = ft.TODAY
    # Finding created 10 days ago with lifecycle telemetry
    f = flow._finding(flow._test(), created=today - timedelta(days=10))
    flow._event(f, 'created', today - timedelta(days=10))
    db.session.commit()

    # Query period ending today -> is_partial must be True
    comp_partial = compute_period_comparison(
        db.session, today - timedelta(days=7), today,
        project_ids=[flow.project.id], today=today
    )
    assert comp_partial['period_completion']['is_partial'] is True
    assert comp_partial['period_completion']['warning'] is not None

    # Query closed past period ending 5 days ago -> is_partial must be False
    comp_closed = compute_period_comparison(
        db.session, today - timedelta(days=12), today - timedelta(days=5),
        project_ids=[flow.project.id], today=today
    )
    assert comp_closed['period_completion']['is_partial'] is False
    assert comp_closed['period_completion']['warning'] is None

    # Prior window predates earliest finding event at today-10d -> insufficient prior data
    assert comp_closed['data_sufficiency']['is_sufficient'] is False
    assert comp_closed['data_sufficiency']['warning'] is not None

    # Window whose prior window is within telemetry range -> sufficient prior data
    comp_sufficient = compute_period_comparison(
        db.session, today - timedelta(days=5), today - timedelta(days=2),
        project_ids=[flow.project.id], today=today
    )
    assert comp_sufficient['data_sufficiency']['is_sufficient'] is True
    assert comp_sufficient['data_sufficiency']['warning'] is None
