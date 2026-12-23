import json
from datetime import date
from unittest.mock import patch
import pytest


def test_secret_keeps_sla_and_import_ai_dispatch():
    from tests.test_fdi_08_trivy_license import TrivyLicenseImportTestCase
    from models import db, NativeFinding
    case = TrivyLicenseImportTestCase()
    case.setUp()
    try:
        payload = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app:v1', 'Results': [{'Target': 'config.env', 'Class': 'secret', 'Secrets': [{'Title': 'AWS access key', 'RuleID': 'aws-access-key', 'Severity': 'HIGH', 'StartLine': 1}]}]}).encode()
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), patch('services.ai_review_service.trigger_batch_ai_review') as ai:
            case._import(payload, commit_hash='a'*40, build_id='100', scan_date=date.today())
            finding = db.session.query(NativeFinding).one()
            assert finding.sla_expiration_date is not None, 'High secret lost its remediation deadline'
            assert ai.called, 'High secret lost import AI dispatch'
    finally:
        case.tearDown()


def test_license_does_not_enter_flow():
    from tests.test_metrics_flow_service import ComputeFlowTestCase, TODAY
    from models import db
    case = ComputeFlowTestCase()
    case.setUp()
    try:
        case._finding(case._test(), created=TODAY, tags=['trivy', 'license'])
        db.session.commit()
        totals = case._flow()['totals']
        assert totals['onboarding'] == 0, totals
    finally:
        case.tearDown()


@pytest.mark.parametrize('results', [None, []])
def test_unknown_clean_scan_cannot_close_license(results):
    from tests.test_fdi_08_trivy_license import TrivyLicenseImportTestCase, LICENSE_ONLY_REPORT
    from services.parsers.base import CLASS_LICENSE
    from models import db, NativeFinding
    case = TrivyLicenseImportTestCase()
    case.setUp()
    try:
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), patch('services.ai_review_service.trigger_batch_ai_review'):
            case._import(LICENSE_ONLY_REPORT, commit_hash='a'*40, build_id='100', scan_date=date.today())
            ids = [f.id for f in case._active_of_class(CLASS_LICENSE)]
            payload = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app:v1', 'Results': results}).encode()
            case._import(payload, commit_hash='b'*40, build_id='200', scan_date=date.today(), reimport=True, close_old_findings=True)
            assert all(db.session.get(NativeFinding, i).active for i in ids), 'unknown scan scope closed licence findings'
    finally:
        case.tearDown()
