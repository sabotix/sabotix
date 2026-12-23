"""CIH-01 part 2 (K2 b): the warnings of an accepted preflight or import are recorded in `n_upload_rejection` as
`http_status=200`, `error_code='warning:<kind>'`; no reader of refusals counts them (internal plan CIH-01).

What is never stored is checked on the whole row: the token, the report's bytes, the file name, and the text of the
warning (it quotes what the client sent, e.g. an address with credentials).
"""
import io
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

V3 = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'
REPORT = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'secret-artifact-bytes-9f3a', 'Results': []}).encode()
CREDENTIAL = 'secret-cred-77'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class WarningRecordingTest(unittest.TestCase):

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
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name='contoso-anomaly-engine', prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        db.session.add(self.env)
        db.session.commit()
        self.token, self.raw = generate_api_token('ci-contoso', scopes='import', all_projects=True)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def fields(self, file=False, **overrides):
        data = {'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Container Scan', 'service': 'anomaly-engine',
                'close_old_findings': 'true', 'scan_scope': 'vuln'}
        data.update(overrides)
        data = {k: v for k, v in data.items() if v is not None}
        if file:
            data['file'] = (io.BytesIO(REPORT), 'trivy-report.json')
        return data

    def post(self, url, data):
        from flask import g
        g.pop('api_token', None)   # the test's app context outlives each request
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {self.raw}'})

    def rows(self):
        from models.dashboard import UploadRejection
        self.db.session.expire_all()
        return self.db.session.query(UploadRejection).order_by(UploadRejection.id).all()

    def codes(self):
        return sorted((r.http_status, r.error_code) for r in self.rows())

    # -- the preflight -----------------------------------------------------------------------------------------

    def test_a_preflight_warning_writes_one_row_per_kind_and_nothing_else(self):
        response = self.post(PREFLIGHT, self.fields(
            environment='tag-release', repository_url=f'https://user:{CREDENTIAL}@git.example.com/contoso.git'))
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()['warnings'])
        self.assertEqual(self.codes(), [(200, 'warning:environment_similar'), (200, 'warning:repository_url')])
        for row in self.rows():
            self.assertEqual((row.api_version, row.endpoint), ('v3', 'preflight'))
            self.assertIsNone(row.detail)
            self.assertEqual((row.project_name, row.scan_type), ('contoso-anomaly-engine', 'Trivy Scan'))
            self.assertEqual(row.project_id, self.project.id)
            self.assertEqual(row.api_token_prefix, self.token.token_prefix)
            from models.dashboard import UploadRejection
            values = ' '.join(str(getattr(row, c.name)) for c in UploadRejection.__table__.columns)
            for secret in (CREDENTIAL, self.raw, 'secret-artifact-bytes-9f3a', 'trivy-report.json', 'git.example.com'):
                self.assertNotIn(secret, values)

    def test_the_same_warning_in_the_same_hour_is_one_row_with_a_count(self):
        data = dict(environment='tag-release')
        self.post(PREFLIGHT, self.fields(**data))
        self.post(PREFLIGHT, self.fields(**data))
        rows = self.rows()
        self.assertEqual([(r.error_code, r.occurrences) for r in rows], [('warning:environment_similar', 2)])

    def test_a_clean_preflight_writes_nothing_and_a_mark_does_not_reach_the_next_request(self):
        self.post(PREFLIGHT, self.fields(environment='tag-release'))
        self.assertEqual(len(self.rows()), 1)
        response = self.post(PREFLIGHT, self.fields())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.rows()), 1)

    # -- the import ---------------------------------------------------------------------------------------------

    def test_an_accepted_import_with_a_mark_writes_a_warning_row(self):
        from services.upload_rejection_service import mark_warning

        def run(session, req, provenance):
            mark_warning('source_root')
            mark_warning('source_root')          # once per kind
            mark_warning('content_index')
            return {'scan_status': 'ok', 'warnings': ['x']}, 201

        with mock.patch('routes.api_v3.run_import', side_effect=run):
            response = self.post(V3, self.fields(file=True))
        self.assertEqual(response.status_code, 201)
        self.assertEqual(self.codes(), [(200, 'warning:content_index'), (200, 'warning:source_root')])
        self.assertEqual({r.endpoint for r in self.rows()}, {'import'})

    def test_a_refused_import_writes_its_refusal_and_no_warning(self):
        from services.import_v3_service import V3ImportError
        from services.upload_rejection_service import mark_warning

        def run(session, req, provenance):
            mark_warning('source_root')
            raise V3ImportError(422, 'refused after a warning', field='scan_scope')

        with mock.patch('routes.api_v3.run_import', side_effect=run):
            response = self.post(V3, self.fields(file=True))
        self.assertEqual(response.status_code, 422)
        self.assertEqual([r.http_status for r in self.rows()], [422])

    def test_a_format_invalid_import_writes_no_warning(self):
        from services.upload_rejection_service import mark_warning

        def run(session, req, provenance):
            mark_warning('format_invalid')
            return {'scan_status': 'format_invalid'}, 422

        with mock.patch('routes.api_v3.run_import', side_effect=run):
            self.assertEqual(self.post(V3, self.fields(file=True)).status_code, 422)
        self.assertEqual(self.rows(), [])

    def test_an_unknown_kind_is_ignored_and_outside_a_request_nothing_is_marked(self):
        from services.upload_rejection_service import mark_warning

        def run(session, req, import_project_ids=None):
            mark_warning('not-a-kind')
            return {'warnings': []}

        with mock.patch('routes.api_v3.preflight', side_effect=run):
            self.assertEqual(self.post(PREFLIGHT, self.fields()).status_code, 200)
        self.assertEqual(self.rows(), [])
        from flask import g
        mark_warning('source_root')            # no request context here: no mark, no error
        self.assertIsNone(getattr(g, 'upload_rejection_warnings', None))

    def test_a_warning_row_is_never_written_for_another_endpoint(self):
        from flask import Blueprint
        from services.upload_rejection_service import mark_warning, record_response
        probe = Blueprint('cih_probe', __name__)

        @probe.route('/cih-probe')
        def route():
            mark_warning('source_root')
            return 'ok'

        probe.after_request(record_response)
        self.app.register_blueprint(probe)
        self.assertEqual(self.client.get('/cih-probe').status_code, 200)
        self.assertEqual(self.rows(), [])

    # -- the readers of refusals ignore warnings ------------------------------------------------------------------

    def warn(self, kind='source_root', *, now=None, n=1):
        from services.upload_rejection_service import WARNING_CODE_PREFIX, WARNING_STATUS, record_rejection
        for _ in range(n):
            record_rejection(api_version='v3', endpoint='import', http_status=WARNING_STATUS,
                             error_code=WARNING_CODE_PREFIX + kind, token=self.token,
                             fields={'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine',
                                     'environment': 'Tag Release', 'test_title': 'Trivy Container Scan',
                                     'service': 'anomaly-engine', 'scan_type': 'Trivy Scan'}, now=now)

    def test_the_operations_reader_does_not_count_warnings(self):
        from services.upload_rejection_service import upload_rejections
        self.warn(n=5)
        result = upload_rejections(self.db.session, project_ids=[self.project.id], days=7, include_unresolved=True)
        self.assertEqual((result['total'], result['by_project'], result['by_token'], result['unresolved']),
                         (0, [], [], []))

    def test_the_project_panel_reader_does_not_list_warnings(self):
        from services.upload_rejection_service import stream_rejections
        self.warn(n=2)
        self.assertEqual(stream_rejections(self.db.session, project_id=self.project.id, coverage=[]), [])

    def test_the_digest_reader_does_not_report_warnings_as_new_refusals(self):
        from services.upload_rejection_service import new_rejections
        self.warn(n=2)
        self.assertEqual(new_rejections(self.db.session, since=_now() - timedelta(days=1)), [])

    def test_the_health_rows_read_them_as_warnings_not_refusals(self):
        from services import ci_upload_health_service as health
        self.warn('not_counted', n=3)
        rows = health.rows(self.db.session)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['warnings_7d'], rows[0]['rejections_30d'], rows[0]['status']), (3, 0, 'none'))

    def test_the_same_retention_prunes_warnings(self):
        from services.upload_rejection_service import prune
        self.warn(now=_now() - timedelta(days=40))
        self.warn('not_counted')
        self.assertEqual(len(self.rows()), 2)
        self.assertEqual(prune(self.db.session, days=30), 1)
        self.assertEqual([r.error_code for r in self.rows()], ['warning:not_counted'])

    def test_labels_are_the_pages_text_and_an_unknown_code_shows_its_kind(self):
        from services.upload_rejection_service import WARNING_KINDS, warning_label
        for kind, label in WARNING_KINDS.items():
            self.assertEqual(warning_label(f'warning:{kind}'), label)
        self.assertEqual(warning_label('warning:something_new'), 'something_new')


if __name__ == '__main__':
    unittest.main()
