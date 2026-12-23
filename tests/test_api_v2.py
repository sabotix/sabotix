"""
Phase 3 — API v2 endpoint tests.
Uses Flask test client with per-test temp-file SQLite for proper isolation.
Documents the API import response shape.
"""
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("API_KEY", "test-secret-token")
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from app import create_app
from models import (
    db, NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeScanTool, NativeTest,
)
from services.findings_service import FindingsService


VALID_TRIVY = json.dumps({
    "Results": [{"Target": "app", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-2021-9999",
        "PkgName": "lodash",
        "InstalledVersion": "1.0.0",
        "Severity": "HIGH",
        "Description": "Test finding",
    }]}]
}).encode()

# A real Trivy clean report. Trivy writes its scan envelope on every run, so a
# bare {"Results": []} is not something the tool produces — and without the
# envelope an empty list proves nothing was scanned rather than that nothing was
# found, which is why it no longer carries close-old authority.
EMPTY_TRIVY = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app-image:latest",
    "ArtifactType": "container_image",
    "Results": [],
}).encode()

TOKEN = "test-secret-token"


def _multipart(content: bytes, filename: str = "scan.json",
               extra_fields: dict | None = None) -> dict:
    data = {
        "product_name": "TestProduct",
        "engagement_name": "TestProject",
        "environment": "dev",
        "scan_type": "Trivy Scan",
        "test_title": "Trivy Container Scan",
        "service": "test-product",
        "file": (io.BytesIO(content), filename),
    }
    if extra_fields:
        data.update(extra_fields)
    return data

from tests import pg_support


class APIv2TestCase(unittest.TestCase):

    def setUp(self):

        # Set env vars BEFORE create_app() — engines are built inside create_app() and
        # cache the URI at that point; overriding app.config afterwards has no effect.
        # create_app() also runs all migrations (010 creates native tables, 011 seeds SLA).
        pg_support.reset_schema()
        os.environ["API_KEY"] = TOKEN

        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()
        os.environ.pop("API_KEY", None)

    def _auth(self, style: str = "token") -> dict:
        if style == "token":
            return {"Authorization": f"Token {TOKEN}"}
        if style == "apikey":
            return {"X-API-Key": TOKEN}
        return {}

    # -----------------------------------------------------------------------
    # Authentication
    # -----------------------------------------------------------------------

    def test_missing_auth_returns_401(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 401)

    def test_wrong_token_returns_401(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers={"Authorization": "Token wrong-token"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_authorization_token_header_accepted(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth("token"),
        )
        self.assertEqual(resp.status_code, 201)

    def test_x_api_key_header_accepted(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth("apikey"),
        )
        self.assertEqual(resp.status_code, 201)

    def test_settings_backed_api_key_accepted(self):
        """The documented, UI-visible credential (Administration -> Application
        -> API_KEY) must authenticate /api/v2/* too, not just the legacy
        DOJO_TOKEN env var — that's the whole point of the fix."""
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('API_KEY', 'ui-configured-key', is_secret=True)

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers={"Authorization": "Token ui-configured-key"},
        )
        self.assertEqual(resp.status_code, 201)

    def test_settings_backed_api_key_via_x_api_key_header(self):
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('API_KEY', 'ui-configured-key', is_secret=True)

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers={"X-API-Key": "ui-configured-key"},
        )
        self.assertEqual(resp.status_code, 201)

    def test_api_key_still_works_when_settings_service_has_key(self):
        """API_KEY configured in settings or environment authenticates /api/v2/*."""
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers={"Authorization": f"Token {TOKEN}"},
        )
        self.assertEqual(resp.status_code, 201)

    def test_dojo_token_no_longer_accepted(self):
        """Legacy auth: DOJO_TOKEN env var is strictly rejected."""
        os.environ['DOJO_TOKEN'] = 'legacy-dojo-val'
        settings_service = self.app.config.get('SETTINGS_SERVICE')
        settings_service.set('API_KEY', 'ui-configured-key', is_secret=True)

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers={"Authorization": "Token legacy-dojo-val"},
        )
        self.assertEqual(resp.status_code, 401)
        os.environ.pop('DOJO_TOKEN', None)

    # -----------------------------------------------------------------------
    # POST /import-scan/
    # -----------------------------------------------------------------------

    def test_import_scan_returns_201(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)

    def test_import_scan_response_has_test_id(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        body = resp.get_json()
        self.assertIn("test", body)
        self.assertIsInstance(body["test"], int)

    def test_import_scan_response_has_finding_counts(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        body = resp.get_json()
        self.assertIn("statistics", body)
        stats = body["statistics"]
        self.assertIn("new", stats)
        self.assertIn("closed", stats)
        self.assertIn("reactivated", stats)
        self.assertIn("untouched", stats)
        self.assertEqual(stats["new"], 1)

    def test_import_scan_compatible_response_shape(self):
        # Verifies full standard import response shape.
        # Must return: {"test": N, "engagement": N, "product": N, "statistics": {new/closed/reactivated/untouched}}
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        body = resp.get_json()
        self.assertIn("test", body)
        self.assertIn("engagement", body)
        self.assertIn("product", body)
        self.assertIn("statistics", body)
        stats = body["statistics"]
        self.assertIn("new", stats)
        self.assertIn("closed", stats)
        self.assertIn("reactivated", stats)
        self.assertIn("untouched", stats)

    def _assert_unified_environment_response(self, legacy):
        from models.native import NativeTest
        from services.findings_service import FindingsService
        product = NativeProject(id=94, name='TestProduct')
        other = NativeProject(id=95, name='OtherProduct')
        db.session.add_all([product, other])
        db.session.flush()
        if legacy:
            db.session.add(NativeEngagement(id=188, product_id=94, name='Legacy'))
            db.session.flush()
        env = NativeEnvironment(id=163, product_id=94,
                                project_id=188 if legacy else None, name='TestProject')
        db.session.add(env)
        db.session.commit()
        before = (NativeProject.query.count(), NativeEnvironment.query.count(),
                  NativeEngagement.query.count())
        for build, endpoint in enumerate(('import-scan', 'reimport-scan'), start=100):
            with self.subTest(endpoint=endpoint, legacy=legacy):
                response = self.client.post(
                    f'/api/v2/{endpoint}/', headers=self._auth(),
                    data=_multipart(VALID_TRIVY, extra_fields={'build_id': str(build)}),
                    content_type='multipart/form-data')
                self.assertEqual(response.status_code, 201)
                body = response.get_json()
                self.assertEqual(body['engagement'], 163)
                self.assertEqual(body['environment_id'], 163)
                self.assertEqual(body['product'], 94)
                self.assertEqual(db.session.get(NativeTest, body['test']).environment_id, 163)
                self.assertIn('scan_status', body)
                self.assertIn('diagnostics', body)
                self.assertTrue({'new', 'closed', 'reactivated', 'untouched'} <= body['statistics'].keys())
                self.assertEqual(before, (NativeProject.query.count(), NativeEnvironment.query.count(),
                                          NativeEngagement.query.count()))
                service = FindingsService(db.session)
                findings = service.get_findings_for_product(
                    94, active_only=False, engagement_id=body['environment_id'])
                self.assertTrue(findings)
                self.assertFalse(service.get_findings_for_product(
                    95, active_only=False, engagement_id=body['environment_id']))

    def test_scan_response_uses_environment_id_not_legacy_engagement(self):
        self._assert_unified_environment_response(legacy=True)

    def test_scan_response_uses_environment_id_without_legacy_engagement(self):
        self._assert_unified_environment_response(legacy=False)

    def test_import_scan_missing_file_returns_400(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data={"product_name": "P", "engagement_name": "E", "scan_type": "Trivy Scan"},
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 400)

    def test_import_scan_missing_product_name_returns_400(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data={
                "engagement_name": "E",
                "scan_type": "Trivy Scan",
                "file": (io.BytesIO(VALID_TRIVY), "t.json"),
            },
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 400)

    def test_import_scan_unknown_scan_type_returns_400(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"scan_type": "Nonexistent Scanner"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 400)

    # SEC-10 (7): a ParseError describes the client's own file and is returned; any other ValueError is not.

    def _import_raising(self, endpoint, method, exc):
        from tests.leak_helpers import captured_logs
        with patch(f"services.import_service.ImportService.{method}", side_effect=exc), captured_logs() as logs:
            resp = self.client.post(f"/api/v2/{endpoint}/", data=_multipart(VALID_TRIVY),
                                    content_type="multipart/form-data", headers=self._auth())
        return resp, logs

    def test_import_scan_value_error_returns_a_reference_not_its_text(self):
        from tests.leak_helpers import FAKE_SECRET, assert_hidden
        resp, logs = self._import_raising("import-scan", "import_scan",
                                          ValueError(f"invalid input for query: {FAKE_SECRET}"))
        self.assertEqual(resp.status_code, 400)
        self.assertNotIn(FAKE_SECRET, resp.get_data(as_text=True))
        reference = assert_hidden(self, resp.get_json()["detail"], logs, contains="Import failed")
        self.assertEqual(resp.get_json()["correlation_id"], reference)

    def test_reimport_scan_value_error_returns_a_reference_not_its_text(self):
        from tests.leak_helpers import FAKE_SECRET, assert_hidden
        resp, logs = self._import_raising("reimport-scan", "reimport_scan",
                                          ValueError(f"invalid input for query: {FAKE_SECRET}"))
        self.assertEqual(resp.status_code, 400)
        self.assertNotIn(FAKE_SECRET, resp.get_data(as_text=True))
        assert_hidden(self, resp.get_json()["detail"], logs, contains="Import failed")

    def test_import_scan_parse_error_still_describes_the_file(self):
        from services.parsers import ParseError
        resp, _ = self._import_raising("import-scan", "import_scan",
                                       ParseError("not valid JSON: Expecting value: line 1 column 1"))
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()["detail"], "not valid JSON: Expecting value: line 1 column 1")

    def test_engagement_name_aliased_to_project(self):
        # engagement_name should be accepted as project_name alias for backward compatibility
        resp = self.client.post(
            "/api/v2/import-scan/",
            data={
                "product_name": "MyApp",
                "engagement_name": "my-project",  # no project_name field
                "environment": "dev",
                "scan_type": "Trivy Scan",
                "test_title": "Trivy Container Scan",
                "service": "my-project",
                "file": (io.BytesIO(VALID_TRIVY), "t.json"),
            },
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)

    def test_import_scan_with_optional_metadata(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "branch_tag": "main",
                "commit_hash": "abc123",
                "build_id": "build-99",
                "service": "auth-service",
                "tags": "ci,trivy",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)

    def test_lifecycle_import_rejects_missing_stream_identity(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "test_title": " ",
                "service": "",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 422)
        body = resp.get_json()
        self.assertEqual(body["scan_status"], "rejected")
        self.assertIn("test_title, service", body["detail"])
        self.assertEqual(db.session.query(NativeTest).count(), 0)

    def test_non_authoritative_import_may_omit_stream_identity(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "test_title": "",
                "service": "",
                "close_old_findings": "false",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        test = db.session.query(NativeTest).one()
        self.assertIsNone(test.title)
        self.assertIsNone(test.service)

    def test_import_scan_applies_product_type_name(self):
        """Regression: import_scan_api() (the fresh-import endpoint) never
        read product_type_name from the form at all, even though
        ImportService.import_scan() accepts it and reimport_scan_api()
        already read it — a real CI template sending it on a first import
        had the value silently dropped."""
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_type_name": "Backend Services"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        product = db.session.query(NativeProject).filter_by(name="TestProduct").first()
        self.assertIsNotNone(product.prod_type_id)
        prod_type = db.session.get(NativeProduct, product.prod_type_id)
        self.assertEqual(prod_type.name, "Backend Services")

    def test_import_scan_minimum_severity_filters_findings(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"minimum_severity": "Critical"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        # VALID_TRIVY's one finding is High severity -- below a Critical bar.
        body = resp.get_json()
        self.assertEqual(body["statistics"]["new"], 0)

    def test_import_scan_verified_true_sets_finding_verified(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"verified": "true"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        from models import NativeFinding
        finding = db.session.query(NativeFinding).first()
        self.assertTrue(finding.verified)

    def test_import_scan_stores_test_title_and_version(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "test_title": "Trivy Container Scan",
                "version": "1.2.3",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        from models import NativeTest
        test = db.session.query(NativeTest).first()
        self.assertEqual(test.title, "Trivy Container Scan")
        self.assertEqual(test.version, "1.2.3")

    def test_import_scan_stores_source_code_management_uri(self):
        """CI sends source_code_management_uri (CI_PROJECT_URL) on every
        import — it must be captured onto the NativeEngagement, not silently
        dropped like it previously was."""
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "source_code_management_uri": "https://gitlab.example.com/devops/dd-dashboard",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        env = db.session.query(NativeEnvironment).filter_by(name="TestProject").first()
        self.assertEqual(
            env.source_code_management_uri,
            "https://gitlab.example.com/devops/dd-dashboard",
        )

    # -----------------------------------------------------------------------
    # POST /reimport-scan/
    # -----------------------------------------------------------------------

    def test_reimport_scan_returns_201(self):
        # First import
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        # Reimport
        resp = self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)

    def test_lifecycle_reimport_rejects_incomplete_stream_identity(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(EMPTY_TRIVY, extra_fields={"service": ""}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(db.session.query(NativeTest).count(), 1)

    def test_reimport_scan_reports_untouched(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        body = resp.get_json()
        stats = body["statistics"]
        self.assertEqual(stats["untouched"], 1)
        self.assertEqual(stats["closed"], 0)

    def test_reimport_scan_applies_product_type_name(self):
        """Regression: reimport_scan_api() never read product_type_name from
        the form at all, even though import_scan_api() does and
        ImportService.reimport_scan() accepts it — a real CI template
        sending it on every reimport had the value silently dropped."""
        self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_type_name": "Backend Services"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        product = db.session.query(NativeProject).filter_by(name="TestProduct").first()
        self.assertIsNotNone(product.prod_type_id)
        prod_type = db.session.get(NativeProduct, product.prod_type_id)
        self.assertEqual(prod_type.name, "Backend Services")

    def test_reimport_scan_keeps_source_code_management_uri_and_proposes_the_new_one(self):
        # SEC-14: the stored address stays; the new one waits as a proposal for the Project's owner.
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "source_code_management_uri": "https://gitlab.example.com/old/path",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={
                "source_code_management_uri": "https://gitlab.example.com/new/path",
            }),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        env = db.session.query(NativeEnvironment).filter_by(name="TestProject").first()
        self.assertEqual(
            (env.source_code_management_uri, env.proposed_scm_uri),
            ("https://gitlab.example.com/old/path", "https://gitlab.example.com/new/path"),
        )

    def test_reimport_empty_scan_closes_previous_findings(self):
        # A run that wants to close what it no longer reports has to declare its
        # position in the day's runs; arrival order is not run order.
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"build_id": "1"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(EMPTY_TRIVY, extra_fields={"build_id": "2",
                                                       "scan_scope": "vuln"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        body = resp.get_json()
        self.assertEqual(body["statistics"]["closed"], 1)

    # -----------------------------------------------------------------------
    # GET readonly endpoints
    # -----------------------------------------------------------------------

    def test_get_products_requires_auth(self):
        resp = self.client.get("/api/v2/products/")
        self.assertEqual(resp.status_code, 401)

    def test_get_products_returns_list(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.get("/api/v2/products/", headers=self._auth())
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertIn("count", body)
        self.assertIn("results", body)
        self.assertEqual(body["count"], 1)
        self.assertEqual(body["results"][0]["name"], "TestProduct")

    def test_get_engagements_aliased_to_projects(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp_proj = self.client.get("/api/v2/projects/", headers=self._auth())
        resp_eng = self.client.get("/api/v2/engagements/", headers=self._auth())
        self.assertEqual(resp_proj.status_code, 200)
        self.assertEqual(resp_eng.status_code, 200)
        self.assertEqual(resp_proj.get_json()["count"], resp_eng.get_json()["count"])

    def test_modern_projects_and_environments_are_listed_with_native_ids_and_token_scope(self):
        from services.api_token_service import generate_api_token
        portfolio = NativeProduct(id=8100, name='Listing portfolio')
        db.session.add(portfolio)
        db.session.flush()
        allowed = NativeProject(id=8200, prod_type_id=portfolio.id, name='Modern allowed', description='visible')
        hidden = NativeProject(id=8201, prod_type_id=portfolio.id, name='Modern hidden', description='hidden')
        db.session.add_all([allowed, hidden])
        db.session.flush()
        environment = NativeEnvironment(product_id=allowed.id, name='Modern environment')
        outside = NativeEnvironment(product_id=hidden.id, name='Outside environment')
        db.session.add_all([environment, outside])
        db.session.commit()
        self.assertIsNone(environment.project_id)
        self.assertEqual(db.session.query(NativeEngagement).count(), 0)
        expected = {'id': allowed.id, 'product_id': portfolio.id, 'name': allowed.name, 'description': 'visible'}
        for endpoint in ('projects', 'engagements'):
            response = self.client.get(f'/api/v2/{endpoint}/', headers=self._auth())
            self.assertEqual(response.status_code, 200)
            self.assertIn(expected, response.get_json()['results'])
            self.assertEqual(response.get_json()['count'], 2)
        response = self.client.get('/api/v2/environments/', headers=self._auth())
        self.assertEqual(response.status_code, 200)
        self.assertIn({'id': environment.id, 'project_id': allowed.id, 'name': environment.name},
                      response.get_json()['results'])

        _, raw = generate_api_token('listing-read', scopes='read', project_ids=[allowed.id])
        headers = {'Authorization': f'Token {raw}'}
        for endpoint in ('projects', 'engagements'):
            response = self.client.get(f'/api/v2/{endpoint}/', headers=headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json(), {'count': 1, 'results': [expected]})
        response = self.client.get('/api/v2/environments/', headers=headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {'count': 1, 'results': [
            {'id': environment.id, 'project_id': allowed.id, 'name': environment.name}]})

    def test_get_environments_returns_list(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.get("/api/v2/environments/", headers=self._auth())
        body = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(body["results"][0]["name"], "TestProject")

    def test_get_findings_returns_list(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.get("/api/v2/findings/", headers=self._auth())
        body = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(body["count"], 1)

    def test_get_test_types_returns_scan_tools(self):
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp = self.client.get("/api/v2/test_types/", headers=self._auth())
        body = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(any(t["name"] == "Trivy Scan" for t in body["results"]))

    def test_get_findings_active_filter_works(self):
        # Import one finding, then close it via empty reimport.
        # GET /findings/?active=true must return 0 (filter is active).
        # GET /findings/ with no filter must return 1 (the closed finding).
        self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"build_id": "1"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.client.post(
            "/api/v2/reimport-scan/",
            # FDI-R6: `EMPTY_TRIVY` names no scan class, so the run must declare
            # what it scanned — which is what a real pipeline does. Without a
            # declaration it has no authority to close anything.
            data=_multipart(EMPTY_TRIVY, extra_fields={"build_id": "2",
                                                       "scan_scope": "vuln"}),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        resp_active = self.client.get("/api/v2/findings/?active=true", headers=self._auth())
        resp_all = self.client.get("/api/v2/findings/", headers=self._auth())
        self.assertEqual(resp_active.get_json()["count"], 0)
        self.assertEqual(resp_all.get_json()["count"], 1)

    # ------------------------------------------------------------------
    # Stream 05 — Import/Reimport API Error Contract Tests
    # ------------------------------------------------------------------

    def test_05a_missing_scan_type_reports_only_scan_type_import_and_reimport(self):
        for endpoint in ["/api/v2/import-scan/", "/api/v2/reimport-scan/"]:
            with self.subTest(endpoint=endpoint):
                data = {
                    "product_name": "TestProduct",
                    "engagement_name": "TestProject",
                    "file": (io.BytesIO(VALID_TRIVY), "scan.json"),
                }
                resp = self.client.post(endpoint, data=data, content_type="multipart/form-data", headers=self._auth())
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertEqual(body.get("missing_fields"), ["scan_type"])
                self.assertIn("scan_type", body.get("detail", ""))
                self.assertNotIn("product_name", body.get("detail", ""))
                self.assertNotIn("project_name", body.get("detail", ""))

    def test_05a_missing_product_name_reports_only_product_name_import_and_reimport(self):
        for endpoint in ["/api/v2/import-scan/", "/api/v2/reimport-scan/"]:
            with self.subTest(endpoint=endpoint):
                data = {
                    "engagement_name": "TestProject",
                    "scan_type": "Trivy Scan",
                    "file": (io.BytesIO(VALID_TRIVY), "scan.json"),
                }
                resp = self.client.post(endpoint, data=data, content_type="multipart/form-data", headers=self._auth())
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertEqual(body.get("missing_fields"), ["product_name"])
                self.assertIn("product_name", body.get("detail", ""))
                self.assertNotIn("scan_type", body.get("detail", ""))
                self.assertNotIn("project_name", body.get("detail", ""))

    def test_05a_missing_project_name_reports_synonym_import_and_reimport(self):
        for endpoint in ["/api/v2/import-scan/", "/api/v2/reimport-scan/"]:
            with self.subTest(endpoint=endpoint):
                data = {
                    "product_name": "TestProduct",
                    "scan_type": "Trivy Scan",
                    "file": (io.BytesIO(VALID_TRIVY), "scan.json"),
                }
                resp = self.client.post(endpoint, data=data, content_type="multipart/form-data", headers=self._auth())
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertEqual(body.get("missing_fields"), ["project_name"])
                detail = body.get("detail", "")
                self.assertIn("project_name", detail)
                self.assertIn("engagement_name", detail)
                self.assertNotIn("product_name", detail)
                self.assertNotIn("scan_type", detail)

    def test_05b_unrecognized_field_in_ignored_fields_on_rejected_lifecycle(self):
        # Typo 'test-title' instead of 'test_title' with close_old_findings=true
        data = _multipart(
            VALID_TRIVY,
            extra_fields={"test-title": "Typo Title", "close_old_findings": "true"},
        )
        data.pop("test_title", None)  # Ensure test_title is absent
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=data,
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        # Without test_title, lifecycle import rejects with 422
        # And ignored_fields must explicitly contain the typo!
        self.assertEqual(resp.status_code, 422)
        body = resp.get_json()
        self.assertEqual(body.get("scan_status"), "rejected")
        self.assertEqual(body.get("ignored_fields"), ["test-title"])
        self.assertIn("test_title", body.get("detail", ""))

    def test_05b_harmless_legacy_fields_do_not_produce_ignored_fields(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(
                VALID_TRIVY,
                extra_fields={
                    "auto_create_context": "true",
                    "apply_tags_to_findings": "true",
                    "deduplication_on_engagement": "true",
                },
            ),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertNotIn("ignored_fields", body)

    def test_05c_non_lifecycle_import_warns_and_creates_separate_stream(self):
        data = {
            "product_name": "TestProduct",
            "engagement_name": "TestProject",
            "environment": "dev",
            "scan_type": "Trivy Scan",
            "service": "test-service",
            # test_title omitted
            "close_old_findings": "false",
            "file": (io.BytesIO(VALID_TRIVY), "scan.json"),
        }
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=data,
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertTrue(body.get("stream_created"))
        self.assertIn("(untitled)", body.get("stream_label", ""))       # the API is English for everyone
        self.assertTrue(len(body.get("warnings", [])) > 0)
        self.assertTrue(any("test_title" in w for w in body.get("warnings", [])))

    def test_05d_stream_label_scan_stream_and_stream_created_lifecycle(self):
        # First import creates stream
        resp1 = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(
                VALID_TRIVY,
                extra_fields={
                    "test_title": "Container Security",
                    "service": "order-api",
                    "branch_tag": "main",
                    "build_id": "b1",
                },
            ),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp1.status_code, 201)
        body1 = resp1.get_json()
        self.assertTrue(body1.get("stream_created"))
        self.assertEqual(body1.get("stream_label"), "Container Security / order-api / main")
        scan_stream = body1.get("scan_stream", {})
        self.assertEqual(scan_stream.get("test_title"), "Container Security")
        self.assertEqual(scan_stream.get("service"), "order-api")
        self.assertEqual(scan_stream.get("branch_tag"), "main")
        self.assertEqual(scan_stream.get("scan_tool"), "Trivy Scan")
        self.assertIsNotNone(scan_stream.get("environment_id"))

        # Second import to same stream sets stream_created = False
        resp2 = self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(
                EMPTY_TRIVY,
                extra_fields={
                    "test_title": "Container Security",
                    "service": "order-api",
                    "branch_tag": "main",
                    "build_id": "b2",
                },
            ),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp2.status_code, 201)
        body2 = resp2.get_json()
        self.assertFalse(body2.get("stream_created"))
        self.assertEqual(body2.get("stream_label"), "Container Security / order-api / main")

    def test_05e_unexpected_internal_error_returns_500_with_correlation_id(self):
        from unittest.mock import patch
        from services.import_service import ImportService
        with patch.object(ImportService, "import_scan", side_effect=RuntimeError("Secret database error db_pass_987")):
            resp = self.client.post(
                "/api/v2/import-scan/",
                data=_multipart(VALID_TRIVY),
                content_type="multipart/form-data",
                headers=self._auth(),
            )
            self.assertEqual(resp.status_code, 500)
            body = resp.get_json()
            self.assertIn("correlation_id", body)
            self.assertTrue(len(body["correlation_id"]) >= 8)
            self.assertIn(body["correlation_id"], body.get("detail", ""))
            self.assertNotIn("Secret database error", body.get("detail", ""))
            self.assertNotIn("db_pass_987", body.get("detail", ""))

    def test_05e_scan_validation_error_still_returns_422_import(self):
        """Regression: ScanValidationError is a ValueError subclass, so it must
        be caught before the generic `except (ParseError, ValueError)` clause
        or it silently loses its 422 status and scan_status: rejected field."""
        from unittest.mock import patch
        from services.import_service import ImportService, ScanValidationError
        with patch.object(
            ImportService, "import_scan",
            side_effect=ScanValidationError("Report is above the configured size limit"),
        ):
            resp = self.client.post(
                "/api/v2/import-scan/",
                data=_multipart(VALID_TRIVY),
                content_type="multipart/form-data",
                headers=self._auth(),
            )
            self.assertEqual(resp.status_code, 422)
            body = resp.get_json()
            self.assertEqual(body.get("scan_status"), "rejected")

    def test_05e_scan_validation_error_still_returns_422_reimport(self):
        from unittest.mock import patch
        from services.import_service import ImportService, ScanValidationError
        with patch.object(
            ImportService, "reimport_scan",
            side_effect=ScanValidationError("Report contains too many findings"),
        ):
            resp = self.client.post(
                "/api/v2/reimport-scan/",
                data=_multipart(VALID_TRIVY),
                content_type="multipart/form-data",
                headers=self._auth(),
            )
            self.assertEqual(resp.status_code, 422)
            body = resp.get_json()
            self.assertEqual(body.get("scan_status"), "rejected")

    def test_05_backward_compatibility_payload_contract(self):
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY),
            content_type="multipart/form-data",
            headers=self._auth(),
        )
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        # Ensure all original fields exist and have correct types
        self.assertIn("test", body)
        self.assertIn("engagement", body)
        self.assertIn("environment_id", body)
        self.assertIn("product", body)
        self.assertIn("scan_status", body)
        self.assertIn("statistics", body)
        self.assertEqual(body["scan_status"], "ok")
        self.assertIn("new", body["statistics"])
        self.assertIn("closed", body["statistics"])
        self.assertIn("reactivated", body["statistics"])
        self.assertIn("untouched", body["statistics"])


if __name__ == "__main__":
    unittest.main()
