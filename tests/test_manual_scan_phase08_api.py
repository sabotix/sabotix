"""Phase 08 — API-triggered manual scans.

Tests that the new endpoints work with the ``scan`` scope, that existing
``read,import,gate`` tokens cannot trigger scans, and that error conditions
produce the right HTTP status codes.
"""

import json

from sqlalchemy import event

from models import db
from services.api_token_service import generate_api_token, resolve_api_token
from tests.manual_scan_test_utils import TRIVY_SHA, ManualScanTestBase
class TestManualScanApiTrigger(ManualScanTestBase):
    """POST /api/v2/manual-scans/ — trigger a scan via API token."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self._token_value = None

    def _make_token(self, scopes='read,import,gate'):
        """Create an ApiToken and return its raw value."""
        _, raw = generate_api_token(
            name=f'test-{scopes.replace(",","-")}',
            scopes=scopes,
            created_by_email='api-test@example.com',
            project_ids=[self.project.id],          # TOK-01: a token acts on its projects only
        )
        db.session.commit()
        self._token_value = raw
        return raw

    def _auth_header(self, raw_token=None):
        value = raw_token or self._token_value
        return {'Authorization': f'Token {value}'}

    def _post_scan(self, body=None, token=None, **overrides):
        """Helper to POST /api/v2/manual-scans/."""
        headers = {}
        if token is not False:
            headers.update(self._auth_header(token or self._token_value))
        payload = {
            'environment_id': self.environment.id,
            'ref': 'main',
        }
        if body:
            payload.update(body)
        payload.update(overrides)
        return self.client.post(
            '/api/v2/manual-scans/',
            data=json.dumps(payload),
            content_type='application/json',
            headers=headers,
        )

    # -- happy path ---------------------------------------------------------

    def test_trigger_with_scan_scope_returns_201(self):
        """Token bearing ``scan`` scope can trigger a scan."""
        self._make_token(scopes='read,scan')
        resp = self._post_scan()
        assert resp.status_code == 201, resp.get_json()
        data = resp.get_json()
        assert data['status'] == 'queued'
        assert data['environment_id'] == self.environment.id
        assert data['ref'] == 'main'

    def test_admin_is_no_longer_a_scope(self):
        """TOK-01 K5: ``admin`` used to imply every scope; a token can no longer be made with it."""
        import pytest
        from services.api_token_service import UnknownScopeError
        with pytest.raises(UnknownScopeError):
            self._make_token(scopes='admin')

    def test_trigger_with_scope_overrides_works(self):
        """Scopes, scanner and ref override flow through to the job."""
        self._make_token(scopes='read,scan')
        resp = self._post_scan(body={
            'scope': 'src/client',
            'scanner': 'Trivy',
        })
        assert resp.status_code == 201, resp.get_json()
        data = resp.get_json()
        assert data['ref'] == 'main'
        assert 'Trivy' in data['scanners']
# -- auth failures ------------------------------------------------------

    def test_trigger_no_token_returns_401(self):
        """Request without any auth header yields 401."""
        resp = self._post_scan(token=False)
        assert resp.status_code == 401

    def test_trigger_with_read_only_scope_returns_403(self):
        """Default ``read,import,gate`` token cannot trigger a scan."""
        self._make_token(scopes='read,import,gate')
        resp = self._post_scan()
        assert resp.status_code == 403
        data = resp.get_json()
        assert 'scan' in data.get('detail', '')

    def test_trigger_without_any_scope_returns_403(self):
        """A token with no scope at all is refused."""
        self._make_token(scopes='')
        resp = self._post_scan()
        assert resp.status_code == 403

    def test_default_token_does_not_gain_scan_scope(self):
        """Verify that an existing default-scope token gets 403 — no scope
        creep from adding the ``scan`` vocabulary."""
        self._make_token(scopes='read,import,gate')
        resp = self._post_scan()
        assert resp.status_code == 403
        assert 'scan' in resp.get_json().get('detail', '')
# -- validation failures ------------------------------------------------

    def test_trigger_missing_ref_returns_400(self):
        self._make_token(scopes='read,scan')
        # Override the default ref to empty to trigger the validation
        resp = self._post_scan(body={'ref': ''})
        assert resp.status_code == 400

    def test_trigger_rejects_non_array_semgrep_rulesets(self):
        self._make_token(scopes='read,scan')
        resp = self._post_scan(body={
            'scanner': 'Semgrep',
            'semgrep_rulesets': 'p/security-audit',
        })
        assert resp.status_code == 400
        assert 'array of strings' in resp.get_json()['detail']

    def test_trigger_rejects_semgrep_rulesets_for_another_scanner(self):
        self._make_token(scopes='read,scan')
        resp = self._post_scan(body={
            'scanner': 'Trivy',
            'semgrep_rulesets': ['p/security-audit'],
        })
        assert resp.status_code == 409
        assert 'only be supplied' in resp.get_json()['detail']

    def test_trigger_unknown_environment_returns_404(self):
        self._make_token(scopes='read,scan')
        resp = self._post_scan(body={'environment_id': 99999, 'ref': 'main'})
        assert resp.status_code == 404

    def test_trigger_disabled_returns_403(self):
        """When MANUAL_SCAN_ENABLED is false, even a valid token gets 403."""
        self.disable_manual_scans()
        self._make_token(scopes='read,scan')
        resp = self._post_scan()
        assert resp.status_code == 403

    def test_trigger_duplicate_environment_returns_409(self):
        """A second scan for the same environment while one is active → 409."""
        self._make_token(scopes='read,scan')
        # First scan succeeds
        resp1 = self._post_scan()
        assert resp1.status_code == 201
        # Second should be refused
        resp2 = self._post_scan()
        assert resp2.status_code == 409
        data = resp2.get_json()
        assert 'already' in data.get('detail', '').lower()

    # -- audit attribution --------------------------------------------------

    def test_trigger_audit_row_names_the_token_not_anonymous(self):
        """The audit row must identify the token in its structured fields.

        There is no authenticated session on an API request, so an audit call
        that does not pass an explicit actor falls back to `current_user`,
        finds none, and writes `user_name='anonymous'` with role `'unknown'`.
        The token identity is stored as its name, immutable numeric id and
        masked prefix. Its creator email is deliberately not copied into the
        actor email: provisioning a credential does not prove who initiated a
        later machine request.
        """
        from models.dashboard import AuditLog

        self._make_token(scopes='read,scan')
        token = resolve_api_token(self._token_value)
        resp = self._post_scan()
        assert resp.status_code == 201, resp.get_json()
        job_id = resp.get_json()['id']

        entry = (db.session.query(AuditLog)
                 .filter_by(action='api_manual_scan_triggered',
                            target_id=str(job_id))
                 .one())

        assert entry.user_name == 'test-read-scan'
        assert entry.user_name != 'anonymous'
        assert entry.user_email == ''
        assert entry.user_role == 'api_token'
        assert entry.actor_type == 'api_token'
        assert entry.api_token_id == token.id
        assert entry.api_token_prefix == token.token_prefix
        # NULL on purpose: `user_id` is a foreign key to `dashboard_user.id`,
        # and a token is not a user. Putting the job's `api:<name>` principal
        # here violates the constraint, and log_action swallows the failure —
        # the row would disappear instead of naming the token.
        assert entry.user_id is None

    def test_trigger_rolls_back_job_when_audit_insert_fails(self):
        from models.dashboard import AuditLog
        from models.manual_scan import ManualScanActiveSlot, ManualScanJob

        self._make_token(scopes='read,scan')
        before = db.session.query(ManualScanJob).count()

        def reject_audit(_mapper, _connection, _target):
            raise RuntimeError('injected manual scan audit failure')

        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            response = self._post_scan()
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)

        assert response.status_code == 500
        db.session.expire_all()
        assert db.session.query(ManualScanJob).count() == before
        assert db.session.get(ManualScanActiveSlot, self.environment.id) is None


class TestManualScanApiStatus(ManualScanTestBase):
    """GET /api/v2/manual-scans/<id>/ — query scan status via API token."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self._token_value = None
        # Create a job to query
        from services import manual_scan_scm_service as scm
        self.job = scm.prepare_and_enqueue(
            db.session, self.environment, ref='main',
            requested_by=self.maintainer, gitlab_service=self.gitlab,
        )

    def _make_token(self, scopes='read'):
        _, raw = generate_api_token(
            name=f'test-read-{scopes.replace(",","-")}',
            scopes=scopes,
            created_by_email='api-test@example.com',
            project_ids=[self.project.id],          # TOK-01: a token acts on its projects only
        )
        db.session.commit()
        self._token_value = raw
        return raw

    def _auth_header(self):
        return {'Authorization': f'Token {self._token_value}'}

    def _get_status(self, job_id=None):
        target = job_id if job_id is not None else self.job.id
        return self.client.get(
            f'/api/v2/manual-scans/{target}/',
            headers=self._auth_header(),
        )

    def test_status_with_read_scope_returns_200(self):
        self._make_token(scopes='read')
        resp = self._get_status()
        assert resp.status_code == 200, resp.get_json()
        data = resp.get_json()
        assert data['id'] == self.job.id
        assert data['status'] == 'queued'
        assert 'tasks' in data

    def test_status_with_an_all_projects_read_token_returns_200(self):
        """TOK-01: was the `admin` super-scope case; an all-projects `read` token reads any job."""
        _, raw = generate_api_token(name='read-everything', scopes='read', all_projects=True)
        db.session.commit()
        self._token_value = raw
        resp = self._get_status()
        assert resp.status_code == 200

    def test_status_no_token_returns_401(self):
        self._make_token(scopes='read')
        resp = self.client.get(f'/api/v2/manual-scans/{self.job.id}/')
        assert resp.status_code == 401

    def test_status_not_found_returns_404(self):
        self._make_token(scopes='read')
        resp = self._get_status(job_id=99999)
        assert resp.status_code == 404
