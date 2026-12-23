"""Shared fixtures for the manual scan test suite.

Kept out of the `test_*.py` files so the four phase suites describe behaviour
rather than re-deriving a database, a GitLab and a Kubernetes API every time.
Nothing here asserts anything.
"""

import base64
import io
import json
import os
import unittest

from app import create_app
from models import db, SystemSetting
from tests import pg_support
from models.dashboard import User
from models.native import NativeEnvironment, NativeProduct, NativeProject

#: A real Trivy JSON report with one finding. The envelope matters: Trivy writes
#: it on every run, and the scan-completeness contract reads it.
TRIVY_REPORT = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "src",
    "ArtifactType": "filesystem",
    "Results": [{
        "Target": "package-lock.json",
        "Class": "lang-pkgs",
        "Type": "npm",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2021-4242",
            "PkgName": "lodash",
            "InstalledVersion": "1.0.0",
            "Severity": "HIGH",
            "Title": "Prototype pollution",
            "Description": "test finding",
        }],
    }],
}).encode()

#: A syntactically valid JSON document that is not a Trivy report.
NOT_A_TRIVY_REPORT = json.dumps({"nothing": "here"}).encode()

TRIVY_SHA = 'a' * 40

#: Settings the feature reads once the toggle is on. The default (disabled) is
#: asserted separately.
ENABLED_SETTINGS = {
    'MANUAL_SCAN_ENABLED': 'true',
    'MANUAL_SCAN_CALLBACK_BASE_URL': 'http://secops-center.default.svc.cluster.local',
    'MANUAL_SCAN_CLONE_TOKEN': 'glpat-read-only-repo-scoped',
    'MANUAL_SCAN_NAMESPACE': 'scan-runner',
    'MANUAL_SCAN_SCANNERS': 'Trivy',
    'MANUAL_SCAN_AGENT_IMAGE': 'registry.example:5000/secops/scan-runner:1.0.0',
    'MANUAL_SCAN_AGENT_IMAGE_DIGEST': 'sha256:' + 'a' * 64,
    'MANUAL_SCAN_JOB_TIMEOUT_MINUTES': '60',
    'MANUAL_SCAN_CALLBACK_GRACE_MINUTES': '10',
    'MANUAL_SCAN_MAX_ATTEMPTS': '2',
    'MANUAL_SCAN_LEASE_SECONDS': '300',
    'MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS': '120',
    'GITLAB_URL': 'https://gitlab.example.com',
}


class FakeGitLabService:
    """A GitLabService-shaped double: the two lookups enqueue actually makes."""

    def __init__(self, sha=TRIVY_SHA, paths=None, truncated=False, resolvable=True):
        self.sha = sha
        self.paths = list(paths if paths is not None else [
            'package-lock.json', 'npm-shrinkwrap.json', 'services/api/poetry.lock',
            'services/api/Dockerfile', 'README.md',
        ])
        self.truncated = truncated
        self.resolvable = resolvable
        self.resolved = []

    def resolve_ref(self, project_path, ref):
        self.resolved.append((project_path, ref))
        return self.sha if self.resolvable else None

    def list_repository_tree(self, project_path, ref, recursive=True, max_pages=None, scope_paths=None):
        return list(self.paths), self.truncated


class FakeK8sTransport:
    """An in-memory Kubernetes API.

    Enough of the API to prove the dispatch/adopt/delete logic: Jobs and Secrets
    in dicts, with the status codes the real server answers with.
    """

    def __init__(self):
        self.jobs = {}
        self.secrets = {}
        #: The runner pods a GET of the pods collection lists, and its status: 200, or 403 for a dispatcher
        #: Role without pods read (the reconcile sweep then keeps the Job condition as its message).
        self.pods = []
        self.pods_status = 200
        self.calls = []
        self.fail_job_create = False

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        if method == 'GET' and '/pods?' in path:
            if self.pods_status != 200:
                return self.pods_status, {'message': 'pods is forbidden: User "system:serviceaccount:scan-runner:'
                                                     'dd-dashboard" cannot list resource "pods"'}
            return 200, {'items': list(self.pods)}
        if '/secrets' in path:
            if method == 'POST':
                # A create is a POST to the collection: the name lives in the
                # body, not in the path.
                name = ((body or {}).get('metadata') or {}).get('name') or 'secrets'
                if name in self.secrets:
                    return 409, {'message': 'already exists'}
                self.secrets[name] = body
                return 201, body
            name = path.rsplit('/', 1)[-1].split('?')[0]
            if method == 'PUT':
                self.secrets[name] = body
                return 200, body
            if method == 'DELETE':
                self.secrets.pop(name, None)
                return 200, {'status': 'Success'}
        if '/jobs' in path:
            if method == 'POST':
                if self.fail_job_create:
                    return 500, {'message': 'submit failed'}
                name = body['metadata']['name']
                if name in self.jobs:
                    return 409, {'message': 'already exists'}
                self.jobs[name] = dict(body, status={'active': 1})
                return 201, self.jobs[name]
            name = path.rsplit('/', 1)[-1].split('?')[0]
            if method == 'GET':
                if path.split('?')[0].rstrip('/').endswith('/jobs'):
                    return 200, {'items': list(self.jobs.values())}
                if name in self.jobs:
                    return 200, self.jobs[name]
                return 404, {'message': 'not found'}
            if method == 'DELETE':
                self.jobs.pop(name, None)
                return 200, {'status': 'Success'}
        return 404, {'message': 'unhandled'}

    # helpers the tests use to drive the cluster's state
    def complete(self, name):
        self.jobs[name]['status'] = {'conditions': [{'type': 'Complete', 'status': 'True'}]}

    def fail(self, name, message='pod failed'):
        self.jobs[name]['status'] = {
            'conditions': [{'type': 'Failed', 'status': 'True', 'message': message}]}

    def remove(self, name):
        self.jobs.pop(name, None)

    def secret_data(self, name):
        return {key: base64.b64decode(value).decode()
                for key, value in (self.secrets.get(name, {}).get('data') or {}).items()}


class ManualScanTestBase(unittest.TestCase):
    """A per-test app over a freshly emptied PostgreSQL schema.

    This used to be a temp SQLite file per test. DB-01 made PostgreSQL the only
    supported backend, so the equivalent clean slate is dropping and recreating
    this worker's schema; `create_app()` then builds the tables into it exactly
    as it does at startup.
    """

    def setUp(self):
        os.environ['TESTING'] = '1'
        pg_support.reset_schema()

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        # flask-login's session protection compares a hash of (remote_addr,
        # user agent) against the `_id` stored with the session and treats a
        # mismatch as an anonymous user. The test client's session is written
        # directly (`login()` below) so it has no `_id`, and a *second* request
        # from a non-empty session would then be read as logged out. Protection
        # is about a cookie being replayed from another address, which is not
        # what any of these tests are about.
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        self.gitlab = FakeGitLabService()
        self.app.config['GITLAB_SERVICE'] = self.gitlab

        self.enabled = False
        self.seed_hierarchy()

    def tearDown(self):
        db.session.remove()
        db.engine.dispose()
        self.ctx.pop()

    # -- seeding -----------------------------------------------------------
    def enable_manual_scans(self, **overrides):
        values = dict(ENABLED_SETTINGS)
        values.update(overrides)
        for key, value in values.items():
            setting = db.session.get(SystemSetting, key)
            if setting is None:
                db.session.add(SystemSetting(key=key, value=value, is_secret=False))
            else:
                setting.value = value
        db.session.commit()
        self.enabled = True

    def disable_manual_scans(self):
        setting = db.session.get(SystemSetting, 'MANUAL_SCAN_ENABLED')
        if setting is None:
            db.session.add(SystemSetting(key='MANUAL_SCAN_ENABLED', value='false'))
        else:
            setting.value = 'false'
        db.session.commit()
        self.enabled = False

    def seed_hierarchy(self, scm_uri='https://gitlab.example.com/secops/demo-service'):
        self.portfolio = NativeProduct(name='DemoPortfolio')
        db.session.add(self.portfolio)
        db.session.flush()

        self.project = NativeProject(name='demo-service', prod_type_id=self.portfolio.id)
        db.session.add(self.project)
        db.session.flush()

        # product_id is the authorization identity: set directly, exactly as
        # every environment created after the engagement merge does.
        self.environment = NativeEnvironment(
            name='Tag Release', product_id=self.project.id,
            source_code_management_uri=scm_uri)
        db.session.add(self.environment)
        db.session.flush()

        self.maintainer = User(id='user-maintainer', name='Maintainer',
                               email='maintainer@example.com')
        self.maintainer.role = 'user'
        db.session.add(self.maintainer)
        db.session.commit()
        self.grant_maintainer(self.maintainer)

    def grant_maintainer(self, user):
        from models.native import NativeProjectMember
        db.session.add(NativeProjectMember(product_id=self.project.id,
                                           user_id=user.id, access_level='maintainer'))
        db.session.commit()

    def make_user(self, user_id, role='user', email=None):
        user = User(id=user_id, name=user_id, email=email or f'{user_id}@example.com')
        user.role = role
        db.session.add(user)
        db.session.commit()
        return user

    # -- helpers -----------------------------------------------------------
    def two_slot_candidates(self, environment=None):
        """Two persisted jobs, for tests that race them for the active slot.

        `ManualScanActiveSlot.job_id` is a foreign key. Tests that want to talk
        about the primary-key race still need both jobs to exist, otherwise
        PostgreSQL rejects the insert for the wrong reason entirely.
        """
        from models.manual_scan import ManualScanJob
        target = environment if environment is not None else self.environment
        jobs = []
        for _ in range(2):
            job = ManualScanJob(environment_id=target.id,
                                project_id=self.project.id,
                                status=ManualScanJob.STATUS_QUEUED,
                                requested_by_id=self.maintainer.id,
                                ref='main', commit_sha=TRIVY_SHA)
            db.session.add(job)
            jobs.append(job)
        db.session.commit()
        return jobs

    def enqueue(self, environment=None, **kwargs):
        from services import manual_scan_scm_service as scm
        kwargs.setdefault('ref', 'main')
        kwargs.setdefault('gitlab_service', self.gitlab)
        target = environment if environment is not None else self.environment
        return scm.prepare_and_enqueue(db.session, target, **kwargs)

    def k8s_client(self, transport=None):
        from services.k8s_scan_job_service import K8sApiClient
        return K8sApiClient(namespace='scan-runner', transport=transport)

    def multipart(self, payload, **fields):
        data = {key: str(value) for key, value in fields.items()}
        data['file'] = (io.BytesIO(payload), 'report.json')
        return data

    def report_url(self, job_id, task_id):
        return f'/api/manual-scans/{job_id}/tasks/{task_id}/reports'

    def login(self, user_id):
        """Authenticate the test client as `user_id`.

        The tests/conftest.py harness drops flask_login's cached `g._login_user` at the start of every request, so a
        test may mix anonymous and signed-in requests.
        """
        with self.client.session_transaction() as session:
            session['_user_id'] = user_id
            session['_fresh'] = True
