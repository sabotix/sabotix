"""SCANS-10: every refused v3/v2 import and preflight writes one n_upload_rejection row with its code.

What is never stored is checked on the whole row: the token (valid or not) and the report's bytes.
"""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

V3 = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'
V2_IMPORT = '/api/v2/import-scan/'
V2_REIMPORT = '/api/v2/reimport-scan/'
REPORT = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'secret-artifact-bytes-9f3a', 'Results': []}).encode()
BAD_TOKEN = 'sec_live_not-a-real-token-6d1c'


class UploadRejectionRecordTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        from services.api_token_service import generate_api_token
        self.db = db
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio); db.session.flush()
        self.project = NativeProject(name='contoso-anomaly-engine', prod_type_id=portfolio.id)
        db.session.add(self.project); db.session.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        db.session.add(self.env)
        db.session.commit()
        self.token, self.raw = generate_api_token('ci-contoso', scopes='import', all_projects=True)
        self.read_token, self.read_raw = generate_api_token('ci-readonly', scopes='read', all_projects=True)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------

    def _fields(self, file=True, **overrides):
        data = {'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine',
                'close_old_findings': 'true', 'scan_scope': 'vuln'}
        data.update(overrides)
        data = {k: v for k, v in data.items() if v is not None}
        if file:
            data['file'] = (io.BytesIO(REPORT), 'trivy-report.json')
        return data

    def _post(self, url, data, token='valid', header='Authorization'):
        from flask import g
        g.pop('api_token', None)   # the test's app context outlives each request
        headers = {}
        if token is not None:
            raw = {'valid': self.raw, 'read': self.read_raw}.get(token, token)
            headers = {header: f'Token {raw}' if header == 'Authorization' else raw}
        return self.client.post(url, data=data, content_type='multipart/form-data', headers=headers)

    def _rows(self):
        from models.dashboard import UploadRejection
        self.db.session.expire_all()
        return self.db.session.query(UploadRejection).order_by(UploadRejection.id).all()

    def _one(self):
        rows = self._rows()
        self.assertEqual(len(rows), 1, [(r.http_status, r.error_code) for r in rows])
        return rows[0]

    def _assert_nothing_secret(self, row, *secrets):
        from models.dashboard import UploadRejection
        values = ' '.join(str(getattr(row, c.name)) for c in UploadRejection.__table__.columns)
        for secret in secrets + (self.raw, self.read_raw, 'secret-artifact-bytes-9f3a', 'trivy-report.json'):
            self.assertNotIn(secret, values)

    # -- v3 import: every refusal -------------------------------------------

    def test_401_without_credentials(self):
        resp = self._post(V3, self._fields(), token=None)
        self.assertEqual(resp.status_code, 401)
        row = self._one()
        self.assertEqual((row.api_version, row.endpoint, row.http_status, row.error_code), ('v3', 'import', 401, 'auth_invalid'))
        self.assertFalse(row.auth_presented)
        self.assertIsNone(row.api_token_id)
        self.assertIsNone(row.api_token_prefix)
        # Fields are kept as sent even without a token, and resolved read-only.
        self.assertEqual((row.product_name, row.project_name, row.environment), ('contoso', 'contoso-anomaly-engine', 'Tag Release'))
        self.assertEqual((row.project_id, row.environment_id), (self.project.id, self.env.id))
        self._assert_nothing_secret(row)

    def test_401_invalid_token_keeps_no_part_of_it(self):
        resp = self._post(V3, self._fields(), token=BAD_TOKEN)
        self.assertEqual(resp.status_code, 401)
        row = self._one()
        self.assertEqual(row.error_code, 'auth_invalid')
        self.assertTrue(row.auth_presented)
        self.assertIsNone(row.api_token_id)
        self.assertIsNone(row.api_token_prefix)
        self._assert_nothing_secret(row, BAD_TOKEN, BAD_TOKEN[:12], BAD_TOKEN[:9])

    def test_x_api_key_header_counts_as_presented(self):
        self._post(V3, self._fields(), token=BAD_TOKEN, header='X-API-Key')
        self.assertTrue(self._one().auth_presented)

    def test_403_scope_is_recorded_under_the_token(self):
        resp = self._post(V3, self._fields(), token='read')
        self.assertEqual(resp.status_code, 403)
        row = self._one()
        self.assertEqual(row.error_code, 'scope_missing')
        self.assertEqual((row.api_token_id, row.api_token_prefix), (self.read_token.id, self.read_token.token_prefix))
        self._assert_nothing_secret(row)

    def _body_spies(self):
        """Spies on everything that would read the multipart body: the form parse and both file-stream factories."""
        import flask.wrappers
        import werkzeug.wrappers.request as wz
        from services import upload_rejection_service as svc
        return (mock.patch.object(flask.wrappers.Request, '_load_form_data', autospec=True,
                                  side_effect=flask.wrappers.Request._load_form_data),
                mock.patch.object(wz.Request, '_get_file_stream', autospec=True,
                                  side_effect=wz.Request._get_file_stream),
                mock.patch.object(svc, '_discarding_stream', side_effect=svc._discarding_stream))

    def test_429_auth_failure_guard_never_reads_the_body(self):
        load, stream, discard = self._body_spies()
        with load as form_parse, stream as file_stream, discard as discarding, \
                mock.patch('services.rate_limiter.record_and_check_auth_failure', return_value=(False, 'Too many')):
            resp = self._post(V3, self._fields(), token=BAD_TOKEN)
        self.assertEqual(resp.status_code, 429)
        self.assertFalse(form_parse.called)       # request.form was never touched ...
        self.assertFalse(file_stream.called)      # ... so no file stream was opened,
        self.assertFalse(discarding.called)       # not even the discarding one
        row = self._one()
        self.assertEqual((row.error_code, row.api_token_id, row.api_token_prefix), ('rate_limited', None, None))
        self.assertEqual((row.product_name, row.project_name, row.environment, row.project_id), (None,) * 4)
        self.assertTrue(row.auth_presented)       # from the header alone

    def test_429s_of_an_hour_are_one_row(self):
        with mock.patch('services.rate_limiter.record_and_check_auth_failure', return_value=(False, 'Too many')):
            self._post(V3, self._fields(project_name='a'), token=BAD_TOKEN)
            self._post(V3, self._fields(project_name='b'), token=BAD_TOKEN)
        self.assertEqual(self._one().occurrences, 2)

    def test_401_still_reads_the_fields_through_the_discarding_stream(self):
        load, stream, discard = self._body_spies()
        with load as form_parse, stream as file_stream, discard as discarding:
            self._post(V3, self._fields(), token=BAD_TOKEN)
        self.assertTrue(form_parse.called)
        self.assertTrue(discarding.called)
        self.assertFalse(file_stream.called)      # the report went to the discarding stream only
        self.assertEqual(self._one().project_name, 'contoso-anomaly-engine')

    def test_400_missing_fields(self):
        resp = self._post(V3, self._fields(product_name=None))
        self.assertEqual(resp.status_code, 400)
        row = self._one()
        self.assertEqual(row.error_code, 'missing_fields')
        self.assertEqual((row.api_token_id, row.api_token_prefix), (self.token.id, self.token.token_prefix))
        self.assertIsNone(row.product_name)
        self.assertEqual(row.project_id, self.project.id)
        self.assertIn('product_name', row.detail)

    def test_400_unknown_fields(self):
        resp = self._post(V3, self._fields(engagement_name='x'))
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self._one().error_code, 'unknown_fields')

    def test_422_field_invalid(self):
        resp = self._post(V3, self._fields(commit_hash='zz'))
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(self._one().error_code, 'field_invalid:commit_hash')

    def _raise_in_import(self, exc):
        with mock.patch('routes.api_v3.run_import', side_effect=exc):
            return self._post(V3, self._fields())

    def test_project_excluded(self):
        from services.project_policy_service import ProjectExcludedError, ProjectExclusionVerdict
        verdict = ProjectExclusionVerdict(is_excluded=True, reason_code='portfolio_excluded', reason_detail='x',
                                          requested_project_name='contoso-anomaly-engine')
        resp = self._raise_in_import(ProjectExcludedError(verdict))
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self._one().error_code, 'project_excluded:portfolio_excluded')

    def test_scan_validation(self):
        from services.import_service import ScanValidationError
        resp = self._raise_in_import(ScanValidationError('Report is 9 bytes, above the configured limit'))
        self.assertEqual(resp.status_code, 422)
        row = self._one()
        self.assertEqual(row.error_code, 'scan_validation')
        self.assertIn('above the configured limit', row.detail)

    def test_parse_error(self):
        from services.parsers import ParseError
        resp = self._raise_in_import(ParseError('not a Trivy report'))
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self._one().error_code, 'parse_error')

    def test_value_error_keeps_the_correlation_id(self):
        resp = self._raise_in_import(ValueError('internal text'))
        self.assertEqual(resp.status_code, 400)
        row = self._one()
        self.assertEqual(row.error_code, 'value_error')
        self.assertEqual(row.correlation_id, resp.get_json()['correlation_id'][:16])
        self.assertNotIn('internal text', row.detail)

    def test_500_keeps_the_correlation_id(self):
        resp = self._raise_in_import(RuntimeError('boom'))
        self.assertEqual(resp.status_code, 500)
        row = self._one()
        self.assertEqual((row.http_status, row.error_code), (500, 'internal_error'))
        self.assertEqual(row.correlation_id, resp.get_json()['correlation_id'])

    def test_success_writes_nothing(self):
        resp = self._post(PREFLIGHT, self._fields(file=False))
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertEqual(self._rows(), [])

    def test_format_invalid_import_is_an_import_not_a_rejection(self):
        with mock.patch('routes.api_v3.run_import', return_value=({'scan_status': 'format_invalid'}, 422)):
            resp = self._post(V3, self._fields())
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(self._rows(), [])
        # ... and the skip does not carry over to the next request.
        self._post(V3, self._fields(commit_hash='zz'))
        self.assertEqual(self._one().error_code, 'field_invalid:commit_hash')

    # -- preflight ----------------------------------------------------------

    def test_preflight_refusals(self):
        self._post(PREFLIGHT, self._fields(file=False, product_name='no-such-product'))
        self._post(PREFLIGHT, self._fields(file=False), token=None)
        rows = self._rows()
        self.assertEqual([(r.endpoint, r.http_status, r.error_code) for r in rows],
                         [('preflight', 422, 'field_invalid:product_name'), ('preflight', 401, 'auth_invalid')])

    def test_preflight_500(self):
        with mock.patch('routes.api_v3.preflight', side_effect=RuntimeError('x')):
            resp = self._post(PREFLIGHT, self._fields(file=False))
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(self._one().error_code, 'internal_error')

    # -- cleaning and limits (organizer decision 3) -------------------------

    def test_fields_are_one_line_and_capped(self):
        long = 'a' * 400
        self._post(V3, self._fields(test_title='line one\nFAKE 200 ok\r\x1b[31m‮evil', service=long,
                                    scan_type='s' * 300), token=None)
        row = self._one()
        self.assertEqual(row.test_title, 'line one FAKE 200 ok [31mevil')
        self.assertEqual(len(row.service), 255)
        self.assertEqual(len(row.scan_type), 100)

    def test_detail_is_capped_at_500(self):
        from services.import_service import ScanValidationError
        self._raise_in_import(ScanValidationError('x' * 2000))
        self.assertEqual(len(self._one().detail), 500)

    # -- v2 -----------------------------------------------------------------

    def _v2(self, **overrides):
        data = {'product_type_name': 'contoso', 'product_name': 'contoso-anomaly-engine',
                'engagement_name': 'Tag Release', 'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan',
                'service': 'anomaly-engine'}
        data.update(overrides)
        data = {k: v for k, v in data.items() if v is not None}
        data['file'] = (io.BytesIO(REPORT), 'trivy-report.json')
        return data

    def test_v2_fields_are_mapped_to_the_v3_names(self):
        resp = self._post(V2_IMPORT, self._v2(scan_type=None))
        self.assertEqual(resp.status_code, 400)
        row = self._one()
        self.assertEqual((row.api_version, row.endpoint, row.error_code), ('v2', 'import', 'missing_fields'))
        self.assertEqual((row.product_name, row.project_name, row.environment),
                         ('contoso', 'contoso-anomaly-engine', 'Tag Release'))
        self.assertEqual((row.project_id, row.environment_id), (self.project.id, self.env.id))

    def test_v2_project_name_wins_over_engagement_name(self):
        self._post(V2_REIMPORT, self._v2(project_name='Tag Release', engagement_name='Other', test_title=None))
        row = self._one()
        self.assertEqual((row.endpoint, row.http_status, row.error_code), ('reimport', 422, 'stream_identity_missing'))
        self.assertEqual(row.environment, 'Tag Release')

    def test_v2_401_and_errors(self):
        from services.import_service import ScanValidationError
        self._post(V2_IMPORT, self._v2(), token=None)
        with mock.patch('services.import_service.ImportService.import_scan',
                        side_effect=ScanValidationError('too big')):
            self._post(V2_IMPORT, self._v2())
        with mock.patch('services.import_service.ImportService.reimport_scan', side_effect=RuntimeError('x')):
            self._post(V2_REIMPORT, self._v2())
        self.assertEqual([(r.endpoint, r.error_code) for r in self._rows()],
                         [('import', 'auth_invalid'), ('import', 'scan_validation'), ('reimport', 'internal_error')])

    def test_other_v2_endpoints_are_not_uploads(self):
        from flask import g
        g.pop('api_token', None)
        self.assertEqual(self.client.get('/api/v2/products/').status_code, 401)
        self.assertEqual(self._rows(), [])


if __name__ == '__main__':
    unittest.main()
