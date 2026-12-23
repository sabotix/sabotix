import json
from datetime import date
from unittest.mock import patch
import pytest

@pytest.mark.parametrize('scope, expected', [('vuln', (0,2)), ('license', (1,0)), ('vuln,license', (0,0)), ('typo', (1,2))])
def test_declared_clean_scope_closes_only_declared_class(scope, expected):
    from tests.test_fdi_08_trivy_license import TrivyLicenseImportTestCase, LICENSE_ONLY_REPORT, VULN_REPORT
    case = TrivyLicenseImportTestCase()
    case.setUp()
    try:
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), patch('services.ai_review_service.trigger_batch_ai_review'):
            mixed = json.loads(LICENSE_ONLY_REPORT)
            mixed['Results'][0]['Vulnerabilities'] = json.loads(VULN_REPORT)['Results'][0]['Vulnerabilities']
            case._import(json.dumps(mixed).encode(), commit_hash='a'*40, build_id='100', scan_date=date.today())
            clean = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app:v1', 'Results': []}).encode()
            case._import(clean, commit_hash='b'*40, build_id='200', scan_date=date.today(), reimport=True, close_old_findings=True, scan_scope=scope)
            assert (len(case._active_of_class('vulnerability')), len(case._active_of_class('license'))) == expected
    finally:
        case.tearDown()


def test_absent_scope_is_not_replay_of_explicit_empty_scope():
    from tests.test_fdi_08_trivy_license import TrivyLicenseImportTestCase, LICENSE_ONLY_REPORT
    case = TrivyLicenseImportTestCase()
    case.setUp()
    try:
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), patch('services.ai_review_service.trigger_batch_ai_review'):
            case._import(LICENSE_ONLY_REPORT, commit_hash='a' * 40, build_id='100', scan_date=date.today())
            payload = json.loads(LICENSE_ONLY_REPORT)
            payload['Results'][0]['Licenses'] = payload['Results'][0]['Licenses'][:1]
            payload = json.dumps(payload).encode()
            options = dict(commit_hash='b' * 40, build_id='200', scan_date=date.today(),
                           reimport=True, close_old_findings=True)

            empty_scope = case._import(payload, scan_scope='', **options)
            assert len(case._active_of_class('license')) == 2

            inferred_scope = case._import(payload, **options)
            assert inferred_scope.id != empty_scope.id
            assert len(case._active_of_class('license')) == 1
    finally:
        case.tearDown()
