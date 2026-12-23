"""IMPORT-FIELD-WIDTHS: an over-long identity or stream field is a 422 naming the field, never an opaque 500.

v2 and v3 uploads used to check no length; a value one character over its column raised `DataError` at the flush.
Every field is tried at its column width (accepted) and one over (refused, naming the field and the width, never the
value, and writing no row).
"""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

TOKEN = 'field-widths-token'
V2_URLS = ('/api/v2/import-scan/', '/api/v2/reimport-scan/')
V3_URL = '/api/v3/import-scan/'
V3_PREFLIGHT_URL = '/api/v3/import-scan/preflight/'

TRIVY = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
    'Results': [{'Target': 'app', 'Class': 'lang-pkgs', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2021-9999', 'PkgName': 'lodash', 'InstalledVersion': '1.0.0',
        'Severity': 'HIGH', 'Description': 'Test finding'}]}],
}).encode()

REPO_PREFIX = 'https://example.com/'


def _repo(length, char='a'):
    return REPO_PREFIX + char * (length - len(REPO_PREFIX))


#: (field, width) for v3; values are built by `_value`.
V3_FIELDS = (('product_name', 255), ('project_name', 255), ('environment', 255), ('test_title', 500),
             ('service', 200), ('branch_tag', 150), ('build_id', 150), ('version', 100), ('repository_url', 500))
V2_FIELDS = (('product_type_name', 255), ('product_name', 255), ('engagement_name', 255), ('test_title', 500),
             ('service', 200), ('branch_tag', 150), ('commit_hash', 150), ('build_id', 150), ('version', 100),
             ('source_code_management_uri', 500))


def _value(field, length, salt=0):
    """`length` characters for `field`; `salt` (0 or 1) keeps the second v2 endpoint's names apart from the first's."""
    if field == 'build_id':
        return '1' * length
    if field in ('repository_url', 'source_code_management_uri'):
        return _repo(length, 'ab'[salt])
    if field == 'commit_hash':
        return 'ab'[salt] * length
    return (field[0].upper() if salt else field[0]) * length


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _post(self, url, data):
        data = {k: v for k, v in data.items() if v is not None}
        data['file'] = (io.BytesIO(TRIVY), 'trivy.json')
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def _rows(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeTest
        self.db.session.expire_all()
        return tuple(self.db.session.query(model).count()
                     for model in (NativeProduct, NativeProject, NativeEnvironment, NativeTest))

    def _assert_refused(self, resp, field, width, value):
        body = resp.get_json()
        self.assertEqual(resp.status_code, 422, body)
        self.assertEqual(body['field'], field)
        self.assertEqual(body['scan_status'], 'rejected')
        self.assertIn(field, body['detail'])
        self.assertIn(str(width), body['detail'])
        self.assertNotIn(value, resp.get_data(as_text=True))


class V2FieldWidthsTestCase(_Base):

    def _fields(self, n, **overrides):
        data = {
            'product_type_name': f'portfolio-{n}',
            'product_name': f'product-{n}',
            'engagement_name': f'project-{n}',
            'environment': 'dev',
            'scan_type': 'Trivy Scan',
            'test_title': 'Trivy Container Scan',
            'service': 'svc',
        }
        data.update(overrides)
        return data

    def test_each_field_is_accepted_at_its_width_and_refused_one_over(self):
        n = 0
        for salt, url in enumerate(V2_URLS):
            for field, width in V2_FIELDS:
                n += 1
                with self.subTest(url=url, field=field, at='limit'):
                    resp = self._post(url, self._fields(n, **{field: _value(field, width, salt)}))
                    self.assertEqual(resp.status_code, 201, resp.get_json())
                n += 1
                with self.subTest(url=url, field=field, at='limit+1'):
                    value = _value(field, width + 1, salt)
                    before = self._rows()
                    resp = self._post(url, self._fields(n, **{field: value}))
                    self._assert_refused(resp, field, width, value)
                    self.assertEqual(self._rows(), before)

    def test_project_name_is_measured_like_engagement_name(self):
        value = 'p' * 256
        before = self._rows()
        resp = self._post(V2_URLS[0], self._fields(1, engagement_name=None, project_name=value))
        self._assert_refused(resp, 'project_name', 255, value)
        self.assertEqual(self._rows(), before)

    def test_an_unused_engagement_name_is_not_measured(self):
        resp = self._post(V2_URLS[0], self._fields(1, project_name='project-x', engagement_name='e' * 400))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_surrounding_blanks_do_not_count_for_the_stripped_fields(self):
        resp = self._post(V2_URLS[0], self._fields(1, branch_tag='  ' + 'b' * 150 + '  '))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_an_address_that_is_ignored_has_no_width_to_exceed(self):
        resp = self._post(V2_URLS[0], self._fields(1, source_code_management_uri='ssh://git@host/' + 'a' * 600))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_an_address_is_measured_after_credentials_and_query_are_removed(self):
        address = 'https://user:pw@example.com/' + 'a' * 470 + '?' + 'q' * 100
        resp = self._post(V2_URLS[0], self._fields(1, source_code_management_uri=address))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_the_refusal_is_recorded_with_the_field(self):
        from models.dashboard import UploadRejection
        self._post(V2_URLS[0], self._fields(1, branch_tag='b' * 151))
        self.db.session.expire_all()
        codes = [row.error_code for row in self.db.session.query(UploadRejection).all()]
        self.assertEqual(codes, ['field_invalid:branch_tag'])


class V3FieldWidthsTestCase(_Base):

    def setUp(self):
        super().setUp()
        from models.native import NativeProduct
        self.db.session.add_all([NativeProduct(name='contoso'), NativeProduct(name='p' * 255)])
        self.db.session.commit()

    def _fields(self, n, **overrides):
        data = {
            'product_name': 'contoso',
            'project_name': f'contoso-project-{n}',
            'environment': f'env-{n}',
            'scan_type': 'Trivy Scan',
            'scan_scope': 'vuln,secret',
            'test_title': 'Trivy Container Scan',
            'service': 'svc',
            'close_old_findings': 'true',
        }
        data.update(overrides)
        return data

    def test_each_field_is_accepted_at_its_width_and_refused_one_over(self):
        n = 0
        for field, width in V3_FIELDS:
            n += 1
            with self.subTest(field=field, at='limit'):
                resp = self._post(V3_URL, self._fields(n, **{field: _value(field, width)}))
                self.assertEqual(resp.status_code, 201, resp.get_json())
            n += 1
            with self.subTest(field=field, at='limit+1'):
                value = _value(field, width + 1)
                before = self._rows()
                resp = self._post(V3_URL, self._fields(n, **{field: value}))
                self._assert_refused(resp, field, width, value)
                self.assertEqual(self._rows(), before)

    def test_commit_hash_keeps_its_own_limit_of_64(self):
        resp = self._post(V3_URL, self._fields(1, commit_hash='a' * 64))
        self.assertEqual(resp.status_code, 201, resp.get_json())
        before = self._rows()
        resp = self._post(V3_URL, self._fields(2, commit_hash='a' * 65))
        self.assertEqual(resp.status_code, 422)
        self.assertEqual(resp.get_json()['field'], 'commit_hash')
        self.assertEqual(self._rows(), before)

    def test_the_preflight_refuses_the_same_way(self):
        value = 'b' * 151
        before = self._rows()
        resp = self._post(V3_PREFLIGHT_URL, self._fields(1, branch_tag=value))
        self._assert_refused(resp, 'branch_tag', 150, value)
        self.assertEqual(self._rows(), before)

    def test_an_address_that_is_ignored_has_no_width_to_exceed(self):
        resp = self._post(V3_URL, self._fields(1, repository_url='ssh://git@host/' + 'a' * 600))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_build_id_with_a_superscript_digit_is_a_422_naming_the_field(self):
        for value in ('²', '12³'):
            with self.subTest(value=value):
                before = self._rows()
                resp = self._post(V3_URL, self._fields(1, build_id=value))
                body = resp.get_json()
                self.assertEqual(resp.status_code, 422, body)
                self.assertEqual(body['field'], 'build_id')
                self.assertNotIn(value, resp.get_data(as_text=True))
                self.assertEqual(self._rows(), before)

    def test_build_id_with_non_ascii_decimal_digits_is_a_422_naming_the_field(self):
        """`isdecimal()` takes the digits of other scripts; a CI pipeline id is ASCII."""
        for value in ('١٢٣', '12٣', '१२'):   # Arabic-Indic, mixed, Devanagari
            with self.subTest(value=value):
                before = self._rows()
                resp = self._post(V3_URL, self._fields(1, build_id=value))
                body = resp.get_json()
                self.assertEqual(resp.status_code, 422, body)
                self.assertEqual(body['field'], 'build_id')
                self.assertNotIn(value, resp.get_data(as_text=True))
                self.assertEqual(self._rows(), before)

    def test_build_id_in_ascii_digits_is_still_accepted(self):
        resp = self._post(V3_URL, self._fields(1, build_id='123456'))
        self.assertEqual(resp.status_code, 201, resp.get_json())

    def test_a_very_long_digit_string_is_a_422_not_a_generic_400(self):
        value = '9' * 5000
        before = self._rows()
        resp = self._post(V3_URL, self._fields(1, build_id=value))
        self._assert_refused(resp, 'build_id', 150, value)
        self.assertEqual(self._rows(), before)

    def test_build_id_must_still_be_positive(self):
        for value in ('0', '-5', 'abc'):
            with self.subTest(value=value):
                resp = self._post(V3_URL, self._fields(1, build_id=value))
                self.assertEqual(resp.status_code, 422)
                self.assertEqual(resp.get_json()['field'], 'build_id')


def too_long(field, width):
    from services.import_field_limits import too_long_sentence
    return too_long_sentence(field, width)


class ImportServiceFieldWidthsTestCase(_Base):
    """The UI and a manual scan reach `ImportService` without the routes' check: the same refusal, before any write."""

    def _import(self, n, **overrides):
        from services.import_service import ImportService
        args = dict(product_name=f'product-{n}', project_name=f'project-{n}', environment_name=f'project-{n}',
                    scan_type='Trivy Scan', file_obj=io.BytesIO(TRIVY), filename='trivy.json',
                    product_type_name=f'portfolio-{n}', test_title='Trivy Container Scan', service='svc',
                    close_old_findings=False)
        args.update(overrides)
        return ImportService(self.db.session).import_scan(**args)

    def test_each_field_is_accepted_at_its_width_and_refused_one_over(self):
        from services.import_service import FieldTooLongError, ScanValidationError
        # `project_name` is the Environment here (v2's names), `product_name` the Project.
        fields = (('product_type_name', 255), ('product_name', 255), ('project_name', 255), ('test_title', 500),
                  ('service', 200), ('branch_tag', 150), ('commit_hash', 150), ('build_id', 150), ('version', 100),
                  ('source_code_management_uri', 500))
        n = 0
        for field, width in fields:
            n += 1
            with self.subTest(field=field, at='limit'):
                self._import(n, **{field: _value(field, width)})
                self.db.session.rollback()
            n += 1
            with self.subTest(field=field, at='limit+1'):
                value = _value(field, width + 1)
                before = self._rows()
                with self.assertRaises(FieldTooLongError) as caught:
                    self._import(n, **{field: value})
                self.assertIsInstance(caught.exception, ScanValidationError)
                self.assertEqual(str(caught.exception), too_long(field, width))
                self.assertNotIn(value, str(caught.exception))
                self.assertEqual(self._rows(), before)

    def test_the_text_is_turkish_for_a_turkish_viewer_and_never_holds_the_value(self):
        from flask_babel import force_locale
        from services.import_service import FieldTooLongError
        value = 'b' * 151
        with self.assertRaises(FieldTooLongError) as caught:
            self._import(1, branch_tag=value)
        with self.app.test_request_context():
            with force_locale('tr'):
                text = caught.exception.user_message()
        self.assertNotEqual(text, str(caught.exception))
        self.assertIn('branch_tag', text)
        self.assertIn('150', text)
        self.assertNotIn(value, text)

    def test_surrounding_blanks_and_an_ignored_address_do_not_count(self):
        self._import(1, branch_tag='  ' + 'b' * 150 + '  ')
        self.db.session.rollback()
        self._import(2, source_code_management_uri='ssh://user@host/' + 'a' * 600)

    def test_missing_values_are_not_measured(self):
        self._import(1, branch_tag=None, version=None, commit_hash=None, build_id=None, product_type_name=None)


class ManualScanFieldWidthsTestCase(unittest.TestCase):
    """A manual scan's ref may be 255 characters; the Environment's `branch_tag` holds 150."""

    def setUp(self):
        from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

        class _Case(ManualScanTestBase):
            def runTest(self):
                pass

        self.case = _Case()
        self.case.setUp()
        self.addCleanup(self.case.tearDown)
        self.case.enable_manual_scans()
        self.transport = FakeK8sTransport()

    def _run(self, ref):
        import hashlib
        from models import db
        from services import scan_runner_service as runner
        from tests.manual_scan_test_utils import TRIVY_REPORT
        case = self.case
        job = case.enqueue(scope_paths='services/api', ref=ref)
        result = runner.dispatch_job(db.session, job, k8s_client=case.k8s_client(self.transport))
        self.assertTrue(result['dispatched'], result)
        task = job.tasks[0]
        token = self.transport.secret_data(f'mscan-callback-{job.id}-{job.attempt}')['token']
        resp = case.client.post(
            case.report_url(job.id, task.id),
            data=case.multipart(TRIVY_REPORT, attempt=task.attempt, report_kind='trivy_report', exit_code=0,
                                checksum_sha256=hashlib.sha256(TRIVY_REPORT).hexdigest()),
            headers={'Authorization': f'Bearer {token}'}, content_type='multipart/form-data')
        return job, task, resp

    def test_a_ref_over_the_branch_width_is_rejected_with_the_field_named(self):
        from models import db
        from models.manual_scan import ManualScanReport, ManualScanTask
        from models.native import NativeTestImport
        ref = 'b' * 151
        job, task, resp = self._run(ref)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        body = resp.get_json()
        self.assertEqual(body['scan_status'], 'rejected')
        self.assertEqual(body['detail'], too_long('branch_tag', 150))
        self.assertNotIn(ref, resp.get_data(as_text=True))
        db.session.expire_all()
        receipt = db.session.get(ManualScanReport, body['receipt_id'])
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)
        self.assertEqual(receipt.error, too_long('branch_tag', 150))
        # Kept with its msgid and values, so the scan page shows it in the viewer's language.
        task = db.session.get(ManualScanTask, task.id)
        self.assertEqual(task.error_i18n['params'], {'field': 'branch_tag', 'limit': 150})
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_a_ref_at_the_branch_width_is_imported(self):
        job, task, resp = self._run('b' * 150)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual(resp.get_json()['scan_status'], 'ok')


class FieldLimitTableTestCase(unittest.TestCase):

    def test_the_widths_come_from_the_model_columns(self):
        from services.import_field_limits import V2_LIMITS, V3_LIMITS, width
        v3 = {limit.field: width(limit) for limit in V3_LIMITS}
        v2 = {limit.field: width(limit) for limit in V2_LIMITS}
        self.assertEqual(v3, dict(V3_FIELDS) | {'commit_hash': 150})
        self.assertEqual(v2, dict(V2_FIELDS) | {'project_name': 255})

    def test_non_text_and_missing_values_are_skipped(self):
        from services.import_field_limits import V3_LIMITS, first_over_limit
        self.assertIsNone(first_over_limit(V3_LIMITS, {'service': None, 'version': 12345, 'branch_tag': ''}))
        self.assertEqual(first_over_limit(V3_LIMITS, {'service': 's' * 201}), ('service', 200))


if __name__ == '__main__':
    unittest.main()
