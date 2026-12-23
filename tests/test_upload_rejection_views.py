"""SCANS-10: refused uploads on /metrics/operations and on the project page's Scan coverage panel."""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.dashboard import UploadRejection
from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest,
                           NativeTestImport)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class UploadRejectionViewsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.api_token_service import generate_api_token

        self.admin = User(id='admin-r', name='Admin', email='admin@r.test'); self.admin.role = 'admin'
        self.dev = User(id='dev-r', name='Dev', email='dev@r.test'); self.dev.role = 'developer'
        db.session.add_all([self.admin, self.dev])
        portfolio = NativeProduct(name='Rej Portfolio'); db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name='alpha-api', prod_type_id=portfolio.id)
        self.beta = NativeProject(name='beta-web', prod_type_id=portfolio.id)
        db.session.add_all([self.alpha, self.beta]); db.session.flush()
        self.env = NativeEnvironment(name='Development', product_id=self.alpha.id)
        db.session.add(self.env); db.session.flush()
        self.trivy = NativeScanTool(name='Trivy Scan', aliases=['Trivy'])
        db.session.add(self.trivy); db.session.flush()
        test = NativeTest(environment_id=self.env.id, scan_tool_id=self.trivy.id, title='Trivy Container Scan',
                          service='api', scan_date=date.today())
        db.session.add(test); db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, status='ok'))
        db.session.commit()
        self.token, _raw = generate_api_token('ci-alpha', scopes='import', all_projects=True)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _row(self, project=None, env=None, age=timedelta(hours=1), token=None, n=1, code='missing_fields',
             status=400, **fields):
        at = _now() - age
        row = UploadRejection(
            bucket_start=at.replace(minute=0, second=0, microsecond=0), fingerprint=os.urandom(32).hex(),
            first_at=at, last_at=at, occurrences=n, api_version='v3', endpoint='import', http_status=status,
            error_code=code, detail='sent <b>bold</b>', api_token_id=token.id if token else None,
            api_token_prefix=token.token_prefix if token else None, auth_presented=token is not None,
            project_id=project.id if project else None, environment_id=env.id if env else None, **fields)
        db.session.add(row); db.session.commit()
        return row

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _ops(self, qs=''):
        self._login(self.admin)
        res = self.client.get('/metrics/operations' + qs)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    # -- Operations page ----------------------------------------------------

    def test_empty_window_says_so(self):
        html = self._ops()
        self.assertIn('data-section="upload-rejections"', html)
        self.assertIn('data-rejections="none"', html)

    def test_by_project_by_token_and_unresolved(self):
        self._row(self.alpha, self.env, token=self.token, n=3, project_name='alpha-api', environment='Development',
                  test_title='Trivy Container Scan', service='api', scan_type='Trivy')
        self._row(self.alpha, None, token=self.token, n=2, code='field_invalid:scan_type', status=422,
                  project_name='alpha-api', test_title='Other', scan_type='Nope')
        self._row(None, None, n=4, code='auth_invalid', status=401, product_name=None, project_name='ghost-proj-zq7')
        self._row(self.beta, None, age=timedelta(days=20), n=9, project_name='beta-web')   # outside 7 days
        html = self._ops('?days=7')
        self.assertIn('data-rejection-total="9"', html)
        self.assertIn(f'data-rejection-project="{self.alpha.id}"', html)
        self.assertNotIn(f'data-rejection-project="{self.beta.id}"', html)
        self.assertIn('422 field_invalid:scan_type', html)          # the latest refusal of alpha
        self.assertIn(f'data-rejection-token="{self.token.id}"', html)
        self.assertIn('ci-alpha', html)
        self.assertIn('data-rejection-token="none"', html)          # unauthenticated
        self.assertIn('data-rejections="unresolved"', html)
        self.assertIn('ghost-proj-zq7', html)
        self.assertIn('(empty)', html)                               # an empty product_name is shown

    def test_project_filter_narrows_and_hides_unresolved(self):
        self._row(self.alpha, self.env, token=self.token, project_name='alpha-api')
        self._row(self.beta, None, project_name='beta-web', code='auth_invalid', status=401)
        self._row(None, None, project_name='ghost-proj-zq7', code='auth_invalid', status=401)
        html = self._ops(f'?product_id={self.beta.id}')
        self.assertIn(f'data-rejection-project="{self.beta.id}"', html)
        self.assertNotIn(f'data-rejection-project="{self.alpha.id}"', html)
        self.assertNotIn('data-rejections="unresolved"', html)
        self.assertNotIn('ghost-proj-zq7', html)
        self.assertNotIn('ci-alpha', html)

    def test_sent_values_are_escaped(self):
        self._row(None, None, project_name='<script>alert(1)</script>', code='auth_invalid', status=401)
        html = self._ops()
        self.assertNotIn('<script>alert(1)</script>', html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)
        self.assertNotIn('<b>bold</b>', html)

    def test_a_failed_query_reads_unavailable(self):
        with mock.patch('services.upload_rejection_service.upload_rejections', side_effect=RuntimeError('x')):
            html = self._ops()
        self.assertIn('data-unavailable="rejected uploads"', html)
        self.assertNotIn('data-rejections="none"', html)

    # -- project page -------------------------------------------------------

    def _project(self, user):
        self._login(user)
        res = self.client.get(f'/project/{self.alpha.id}')   # any signed-in user has viewer access
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    def test_chip_on_the_matching_stream_and_the_rest_listed(self):
        # Matches the stream: same environment, title, service; 'Trivy' is an alias of 'Trivy Scan'.
        self._row(self.alpha, self.env, token=self.token, n=3, code='field_invalid:scan_scope', status=422,
                  environment='Development', test_title='Trivy Container Scan', service='api', scan_type='Trivy')
        # A new stream's first upload: no stream to sit on.
        self._row(self.alpha, self.env, token=self.token, n=2, environment='Development', test_title='Gitleaks',
                  service='api', scan_type='Gitleaks Scan')
        # Older than 7 days: not shown.
        self._row(self.alpha, self.env, token=self.token, age=timedelta(days=8), environment='Development',
                  test_title='Old', service='api', scan_type='Old Scan')
        html = self._project(self.admin)
        self.assertIn('data-stream-rejections="3"', html)
        self.assertIn('3 rejected · last: 422 field_invalid:scan_scope', html)
        self.assertIn('data-recent-rejections="1"', html)
        self.assertIn('Gitleaks', html)
        self.assertNotIn('>Old<', html)
        self.assertIn('ci-alpha', html)

    # -- late streams (second half) -----------------------------------------

    def _late_nightly(self, env=None, title='Nightly base'):
        last = _now() - timedelta(days=4)
        for i in range(12):
            test = NativeTest(environment_id=(env or self.env).id, scan_tool_id=self.trivy.id, title=title,
                              service='api', scan_date=date.today())
            db.session.add(test); db.session.flush()
            db.session.add(NativeTestImport(test_id=test.id, status='ok', created=last - timedelta(days=i)))
        db.session.commit()

    def test_operations_lists_late_streams(self):
        html = self._ops()
        self.assertIn('data-late="none"', html)
        self._late_nightly()
        html = self._ops()
        self.assertIn('data-late-count="1"', html)
        self.assertIn('Nightly base / api', html)
        self.assertIn('Late after 3× the usual interval, at least 48 h', html)

    def test_operations_late_scope_follows_the_project_filter(self):
        self._late_nightly()
        html = self._ops(f'?product_id={self.beta.id}')
        self.assertNotIn('data-late-count', html)

    def test_operations_late_detection_off(self):
        from models.dashboard import SystemSetting
        db.session.add(SystemSetting(key='STREAM_LATE_ENABLED', value='false')); db.session.commit()
        self._late_nightly()
        self.assertIn('data-late="off"', self._ops())

    def test_operations_late_query_failure_reads_unavailable(self):
        with mock.patch('services.stream_cadence_service.late_streams', side_effect=RuntimeError('x')):
            html = self._ops()
        self.assertIn('data-unavailable="late streams"', html)

    def test_project_page_marks_the_late_stream(self):
        self._late_nightly()
        html = self._project(self.dev)
        self.assertIn('data-stream-late', html)
        self.assertIn('Late: expected ~24 h, last run 4 d ago', html)

    def test_token_name_only_for_admins(self):
        self._row(self.alpha, self.env, token=self.token, environment='Development', test_title='New',
                  scan_type='X')
        html = self._project(self.dev)
        self.assertIn('data-recent-rejections="1"', html)
        self.assertNotIn('ci-alpha', html)
        self.assertIn('CI token', html)


if __name__ == '__main__':
    unittest.main()
