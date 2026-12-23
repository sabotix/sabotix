"""Independent FDI review scenarios; synthetic data on disposable PostgreSQL.

Copied from `internal review evidence` — the
reviewer's own file, which the review README proposes running from here.

**Some of these are expected to fail, and that is the point.** The 2026-09-27
review assigned each probe to a task:

* `test_license_not_counted_as_open_vulnerability` → FDI-08 (FDI-R1) — passing.
* `test_license_cannot_trigger_ai_review` → FDI-08 (FDI-R2) — passing.
* `test_migration_updates_cached_tag_classification` (×2) → FDI-01 (FDI-R3) — open.
* `test_package_name_cannot_invent_license_policy` (×2) → FDI-04 (FDI-R4) — open.
* `test_latest_human_assessment_is_in_unified_panel` → FDI-03 (FDI-R5) — open.

Do not "fix" FDI-08 to turn the last three green: they are the open acceptance
items for FDI-01, FDI-04 and FDI-03. See
`internal review evidence FDI-08`.
"""
from unittest.mock import patch
import pytest
from flask import render_template_string
from models import db
from models.dashboard import AIReview, FindingClassification
from services.findings_service import FindingsService
from tests import test_fdi_04_per_type_content as page_tests

@pytest.fixture
def page():
    cls=page_tests.PerTypeContentContractTestCase
    cls.setUpClass()
    case=cls();case.setUp()
    yield case
    case.tearDown();cls.tearDownClass()

def test_license_not_counted_as_open_vulnerability(page):
    from services.metrics_snapshot_service import compute_snapshot
    f=page._make_finding(tags=['license'], title='License policy review')
    FindingsService(db.session).set_finding_classification(f.id,'license')
    snap=compute_snapshot(db.session,project_ids=[page.prod_id])
    assert snap['totals']['active']==0

def test_license_cannot_trigger_ai_review(page):
    from services.ai_review_service import should_trigger_ai_review
    f=page._make_finding(tags=['license'],title='License policy review')
    FindingsService(db.session).set_finding_classification(f.id,'license')
    settings={'AI_REVIEW_ENABLED':'1','OPENROUTER_ENABLED':'1','OPENAI_API_KEY':'synthetic-no-network'}
    with patch.dict(page.app.config,{'SETTINGS_SERVICE':settings}), patch('services.ai_review_service.get_quota_cooldown_until',return_value=None):
        assert should_trigger_ai_review(f.id) is False

@pytest.mark.parametrize('tag,expected',[('license','license'),('secret','secret')])
def test_migration_updates_cached_tag_classification(page,tag,expected):
    from services.migration_service import _migrate_127_reclassify_dast_and_secret_findings
    f=page._make_finding(tags=[tag],title='Cached classification')
    db.session.add(FindingClassification(finding_id=f.id,source_type='package'));db.session.commit()
    assert FindingsService(db.session)._determine_auto_classification(f)==expected
    _migrate_127_reclassify_dast_and_secret_findings(page.app)
    db.session.expire_all()
    assert db.session.query(FindingClassification).filter_by(finding_id=f.id).one().source_type==expected

@pytest.mark.parametrize('component',['commons-io','submit-client'])
def test_package_name_cannot_invent_license_policy(page,component):
    f=page._make_finding(title='License metadata missing',component_name=component,tags=['license'])
    category=render_template_string("{% import 'partials/components.html' as ui %}{{ ui.get_license_category(f) }}",f=f).strip()
    assert category=='unknown'

def test_latest_human_assessment_is_in_unified_panel(page):
    f=page._make_finding()
    db.session.add(AIReview(finding_id=f.id,status_type='AUTO_TRIAGE',verdict='confirmed',
        user_email='synthetic@example.test',reasoning='Automated reasoning',human_assessment='incorrect',
        assessed_by_email='reviewer@example.test'))
    db.session.commit()
    response=page.client.get(f'/finding/{f.id}')
    assert response.status_code==200
    panel=page._extract_assessment_section(response.data.decode())
    assert 'Incorrect' in panel and 'reviewer@example.test' in panel
