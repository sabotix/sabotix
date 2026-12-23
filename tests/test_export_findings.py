from tests import pg_support
import os
import json
import pytest
from datetime import date
from unittest.mock import MagicMock, patch


from app import create_app
from models import db
from models.native import (
    NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeTest, NativeScanTool, NativeFinding
)



@pytest.fixture
def client():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            yield client


def patch_login(role='admin', user_id='test-user'):
    mock_user = MagicMock()
    mock_user.id = user_id
    mock_user.email = "test-admin@example.com"
    mock_user.is_authenticated = True
    mock_user.role = role
    mock_user.name = "Test Admin"
    return patch('flask_login.utils._get_user', return_value=mock_user)


def _seed(app):
    with app.app_context():
        ptype = NativeProduct(name="Web Apps")
        db.session.add(ptype)
        db.session.flush()

        product = NativeProject(name="Checkout Service", prod_type_id=ptype.id)
        db.session.add(product)
        db.session.flush()

        project = NativeEngagement(product_id=product.id, name="checkout-repo",
                                 source_code_management_uri="https://gitlab.example.com/checkout-repo")
        db.session.add(project)
        db.session.flush()

        env = NativeEnvironment(project_id=project.id, product_id=product.id, name="prod", type="ci_cd",
                                 source_code_management_uri="https://gitlab.example.com/checkout-repo")
        db.session.add(env)
        db.session.flush()

        tool = NativeScanTool(name="Trivy")
        db.session.add(tool)
        sast_tool = NativeScanTool(name="Semgrep")
        db.session.add(sast_tool)
        db.session.flush()

        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, branch_tag="main",
                           commit_hash="abc1234", scan_date=date.today())
        db.session.add(test)
        sast_test = NativeTest(environment_id=env.id, scan_tool_id=sast_tool.id, branch_tag="main",
                                commit_hash="abc1234", scan_date=date.today())
        db.session.add(sast_test)
        db.session.flush()

        active_finding = NativeFinding(
            test_id=test.id, title="Prototype Pollution in lodash", severity="Critical",
            active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            description="lodash < 4.17.21 is vulnerable to prototype pollution.",
            mitigation="Upgrade lodash to >= 4.17.21.",
            cve="CVE-2021-9999", cwe="CWE-1321", component_name="lodash", component_version="4.17.15",
            file_path="package-lock.json", line=42, date=date.today(),
        )
        os_finding = NativeFinding(
            test_id=test.id, title="OpenSSL buffer overflow", severity="High",
            active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            description="OS package vulnerability in openssl.",
            mitigation="Upgrade the base image / apt package.",
            cve="CVE-2023-1111", component_name="openssl", component_version="1.1.1",
            date=date.today(),
        )
        mitigated_finding = NativeFinding(
            test_id=test.id, title="Old fixed issue", severity="Low",
            active=False, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            date=date.today(),
        )
        sast_finding = NativeFinding(
            test_id=sast_test.id, title="SQL Injection in checkout handler", severity="Critical",
            active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            description="User input reaches a raw SQL query unsanitized.",
            mitigation="Use parameterized queries.",
            cwe="CWE-89", file_path="services/checkout.py", line=88, date=date.today(),
        )
        db.session.add_all([active_finding, os_finding, mitigated_finding, sast_finding])
        db.session.commit()
        return product.id


def test_export_returns_active_findings_with_remediation_fields(client):
    product_id = _seed(client.application)
    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json")

    assert resp.status_code == 200
    assert resp.headers['Content-Type'].startswith('application/json')
    assert 'attachment' in resp.headers['Content-Disposition']

    payload = json.loads(resp.data)
    assert payload['export_meta']['product_name'] == "Checkout Service"
    assert payload['export_meta']['finding_count'] == 3  # mitigated one excluded by default

    finding = next(f for f in payload['findings'] if f['title'] == "Prototype Pollution in lodash")
    assert finding['mitigation'] == "Upgrade lodash to >= 4.17.21."
    assert finding['cve'] == "CVE-2021-9999"
    assert finding['file_path'] == "package-lock.json"
    assert finding['line'] == 42
    assert finding['repository_url'] == "https://gitlab.example.com/checkout-repo"
    assert finding['branch'] == "main"
    assert finding['commit_hash'] == "abc1234"
    assert finding['source'] == 'package'


def test_export_include_resolved_returns_all(client):
    product_id = _seed(client.application)
    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json?include_resolved=true")

    payload = json.loads(resp.data)
    assert payload['export_meta']['finding_count'] == 4


def test_export_source_type_filter(client):
    product_id = _seed(client.application)

    with patch_login('admin'):
        resp_pkg = client.get(f"/products/{product_id}/findings/export.json?source_type=package")
        resp_os = client.get(f"/products/{product_id}/findings/export.json?source_type=os")
        resp_sast = client.get(f"/products/{product_id}/findings/export.json?source_type=sast")

    pkg_payload = json.loads(resp_pkg.data)
    os_payload = json.loads(resp_os.data)
    sast_payload = json.loads(resp_sast.data)

    assert pkg_payload['export_meta']['finding_count'] == 1
    assert pkg_payload['findings'][0]['title'] == "Prototype Pollution in lodash"
    assert pkg_payload['export_meta']['filters']['source_type'] == 'package'

    assert os_payload['export_meta']['finding_count'] == 1
    assert os_payload['findings'][0]['title'] == "OpenSSL buffer overflow"
    assert os_payload['findings'][0]['source'] == 'os'

    # "Code Only" in the Export JSON modal -- added alongside OS/Package so a
    # coding agent can be handed first-party source findings on their own.
    assert sast_payload['export_meta']['finding_count'] == 1
    assert sast_payload['findings'][0]['title'] == "SQL Injection in checkout handler"
    assert sast_payload['findings'][0]['source'] == 'sast'
    assert sast_payload['export_meta']['filters']['source_type'] == 'sast'


def test_export_source_type_filter_dast_secret_license(client):
    product_id = _seed(client.application)
    with client.application.app_context():
        from models import db
        from models.native import NativeFinding, NativeTest, NativeScanTool, NativeEnvironment
        env = db.session.query(NativeEnvironment).filter_by(product_id=product_id).first()

        zap_tool = NativeScanTool(name="OWASP ZAP")
        gitleaks_tool = NativeScanTool(name="Gitleaks")
        license_tool = NativeScanTool(name="Trivy License")
        db.session.add_all([zap_tool, gitleaks_tool, license_tool])
        db.session.flush()

        test_zap = NativeTest(environment_id=env.id, scan_tool_id=zap_tool.id, scan_date=date.today())
        test_git = NativeTest(environment_id=env.id, scan_tool_id=gitleaks_tool.id, scan_date=date.today())
        test_lic = NativeTest(environment_id=env.id, scan_tool_id=license_tool.id, scan_date=date.today())
        db.session.add_all([test_zap, test_git, test_lic])
        db.session.flush()

        dast_f = NativeFinding(
            test_id=test_zap.id, title="XSS in search query", severity="High",
            active=True, file_path="https://example.com/search?q=test", date=date.today(),
        )
        secret_f = NativeFinding(
            test_id=test_git.id, title="AWS secret access key", severity="Critical",
            active=True, file_path="config/aws.env", line=12, date=date.today(),
        )
        license_f = NativeFinding(
            test_id=test_lic.id, title="GPL-3.0 copyleft violation", severity="Medium",
            active=True, file_path="package.json", tags=["license"], date=date.today(),
        )
        db.session.add_all([dast_f, secret_f, license_f])
        db.session.commit()

    with patch_login('admin'):
        resp_dast = client.get(f"/products/{product_id}/findings/export.json?source_type=dast")
        resp_secret = client.get(f"/products/{product_id}/findings/export.json?source_type=secret")
        resp_license = client.get(f"/products/{product_id}/findings/export.json?source_type=license")

    dast_data = json.loads(resp_dast.data)
    secret_data = json.loads(resp_secret.data)
    license_data = json.loads(resp_license.data)

    assert dast_data['export_meta']['filters']['source_type'] == 'dast'
    assert dast_data['export_meta']['finding_count'] == 1
    assert dast_data['findings'][0]['source'] == 'dast'

    assert secret_data['export_meta']['filters']['source_type'] == 'secret'
    assert secret_data['export_meta']['finding_count'] == 1
    assert secret_data['findings'][0]['source'] == 'secret'

    assert license_data['export_meta']['filters']['source_type'] == 'license'
    assert license_data['export_meta']['finding_count'] == 1
    assert license_data['findings'][0]['source'] == 'license'


def test_export_requires_login(client):
    resp = client.get("/products/1/findings/export.json")
    assert resp.status_code in (302, 401)


def test_export_unknown_product_404s(client):
    with patch_login('admin'):
        resp = client.get("/products/999999/findings/export.json")
    assert resp.status_code == 404


def test_export_requires_explicit_project_membership(client):
    product_id = _seed(client.application)

    with patch_login('user', 'outsider'):
        resp = client.get(f"/products/{product_id}/findings/export.json")
    assert resp.status_code == 404

    with client.application.app_context():
        from models.native import NativeProjectMember
        db.session.add(NativeProjectMember(
            product_id=product_id,
            user_id='member',
            access_level='viewer',
        ))
        db.session.commit()

    with patch_login('user', 'member'):
        resp = client.get(f"/products/{product_id}/findings/export.json")
    assert resp.status_code == 200


def test_export_hides_project_excluded_from_dashboard_scope(client):
    product_id = _seed(client.application)
    with client.application.app_context():
        product = db.session.get(NativeProject, product_id)
        product.product.name = "Research and Development"
        # The portfolio is excluded by the setting; no portfolio name is a code default (DASH-01).
        from models import SystemSetting
        db.session.merge(SystemSetting(key='EXCLUDED_TYPES', value="Research and Development"))
        db.session.commit()

    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json")
    assert resp.status_code == 404


def _dismiss_as_false_positive(app, title, justification, author_email="analyst@example.com"):
    """Mark the named finding FP through a real bundle, the way the UI does."""
    with app.app_context():
        from models.native import (NativeAppUser, NativeFalsePositive,
                                   NativeFalsePositiveFinding)
        author = NativeAppUser(username="analyst", first_name="An", last_name="Alyst",
                               email=author_email)
        db.session.add(author)
        db.session.flush()

        finding = db.session.query(NativeFinding).filter_by(title=title).one()
        finding.false_p = True
        finding.active = False
        bundle = NativeFalsePositive(name=f"FP for Finding #{finding.id}",
                                     justification=justification,
                                     created_by_id=author.id, owner_id=author.id)
        db.session.add(bundle)
        db.session.flush()
        db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id,
                                                  finding_id=finding.id))
        db.session.commit()
        return finding.id, bundle.id


def _add_ai_review(app, finding_id, **overrides):
    with app.app_context():
        from models.dashboard import AIReview
        fields = dict(finding_id=finding_id, status_type='AUTO_TRIAGE',
                      user_email='system@ai-review', verdict='flagged',
                      assessment='false_positive', confidence=0.97,
                      evidence_quality='inferred', reason_code='advisory_package_mismatch',
                      machine_verified=False, parse_mode='strict_json',
                      model_used='google-ai-studio:gemini-3.1-flash-lite',
                      reasoning='The advisory names a .NET package; this artifact is Java.')
        fields.update(overrides)
        review = AIReview(**fields)
        db.session.add(review)
        db.session.commit()
        return review.id


def test_export_carries_the_false_positive_justification_and_ai_reasoning(client):
    """The two things a reader cannot reconstruct from the finding row itself."""
    product_id = _seed(client.application)
    finding_id, _ = _dismiss_as_false_positive(
        client.application, "OpenSSL buffer overflow",
        "Base image is distroless; the vulnerable openssl binary is not shipped.")
    _add_ai_review(client.application, finding_id)

    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json?include_resolved=true")

    assert resp.status_code == 200
    payload = json.loads(resp.data)
    finding = next(f for f in payload['findings'] if f['id'] == finding_id)

    assert finding['false_positive']['is_false_positive'] is True
    decision = finding['false_positive']['decisions'][0]
    assert decision['justification'].startswith("Base image is distroless")
    assert decision['decided_by'] == "analyst@example.com"
    assert decision['decided_at']

    review = finding['ai_review']
    assert review['assessment'] == 'Likely false positive'
    assert review['verdict'] == 'flagged'
    assert review['flow'] == 'AUTO_TRIAGE'
    assert review['reasoning'].startswith("The advisory names a .NET package")
    assert review['confidence'] == 0.97
    assert review['machine_verified'] is False
    assert review['model'] == 'google-ai-studio:gemini-3.1-flash-lite'


def test_export_reports_no_decision_and_no_review_as_explicit_empties(client):
    """Shape stays predictable: a consumer reads the same keys on every row."""
    product_id = _seed(client.application)
    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json")

    payload = json.loads(resp.data)
    finding = next(f for f in payload['findings'] if f['title'] == "Prototype Pollution in lodash")
    assert finding['false_positive'] == {'is_false_positive': False, 'decisions': []}
    assert finding['ai_review'] is None


def test_export_does_not_quote_a_withdrawn_false_positive_justification(client):
    """A retired bundle is a decision the author took back."""
    product_id = _seed(client.application)
    finding_id, bundle_id = _dismiss_as_false_positive(
        client.application, "OpenSSL buffer overflow", "Turned out to be wrong.")
    with client.application.app_context():
        from datetime import datetime, timezone
        from models.native import NativeFalsePositive
        bundle = db.session.get(NativeFalsePositive, bundle_id)
        bundle.retired_at = datetime.now(timezone.utc)
        bundle.retired_reason = "Withdrawn on review."
        db.session.commit()

    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json?include_resolved=true")

    payload = json.loads(resp.data)
    finding = next(f for f in payload['findings'] if f['id'] == finding_id)
    assert finding['false_positive']['decisions'] == []


def test_export_ai_review_skips_the_failed_retry_sitting_on_top(client):
    """The sweep re-dispatches after a failure, so the newest row is often a
    placeholder rather than the review that produced a verdict."""
    product_id = _seed(client.application)
    with client.application.app_context():
        finding_id = db.session.query(NativeFinding).filter_by(
            title="Prototype Pollution in lodash").one().id
    _add_ai_review(client.application, finding_id, verdict='confirmed',
                   assessment='valid_finding', reasoning='Reachable and exploitable.')
    _add_ai_review(client.application, finding_id, verdict='failed', assessment=None,
                   reasoning=None, confidence=None)

    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json")

    payload = json.loads(resp.data)
    finding = next(f for f in payload['findings'] if f['id'] == finding_id)
    assert finding['ai_review']['verdict'] == 'confirmed'
    assert finding['ai_review']['assessment'] == 'Confirmed valid'


def test_export_says_machine_verified_only_while_todays_verdict_still_backs_it(client):
    """ADV-22: a coding agent reads 'machine_verified' as "our advisory data backed the call". A review stamped when
    it ran, whose finding's verdict is no longer a package mismatch, must not be exported as machine verified; the
    stamp it carried is kept beside it, and the instructions say what the two mean together."""
    from models.native import NativeFindingAdvisoryVerdict
    product_id = _seed(client.application)
    with client.application.app_context():
        changed_id = db.session.query(NativeFinding).filter_by(title="Prototype Pollution in lodash").one().id
        backed_id = db.session.query(NativeFinding).filter_by(title="OpenSSL buffer overflow").one().id
        db.session.add_all([NativeFindingAdvisoryVerdict(finding_id=changed_id, verdict='match'),
                            NativeFindingAdvisoryVerdict(finding_id=backed_id, verdict='mismatch',
                                                         content_result='absent')])
        db.session.commit()
    for finding_id in (changed_id, backed_id):
        _add_ai_review(client.application, finding_id, machine_verified=True, evidence_quality='authoritative')

    with patch_login('admin'):
        resp = client.get(f"/products/{product_id}/findings/export.json")

    assert resp.status_code == 200
    payload = json.loads(resp.data)
    by_id = {f['id']: f for f in payload['findings']}
    changed, backed = by_id[changed_id]['ai_review'], by_id[backed_id]['ai_review']
    assert (changed['machine_verified'], changed['machine_verified_when_reviewed']) == (False, True)
    assert (backed['machine_verified'], backed['machine_verified_when_reviewed']) == (True, True)
    instructions = payload['export_meta']['instructions']
    assert 'backs the call as of this export' in instructions
    assert 'machine_verified_when_reviewed' in instructions
