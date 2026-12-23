"""AUDIT-10: audit rows written on the API path name the API token that caused them.

Before, the CI gate and the "marked back in development" row were written without an actor, so every one of them was
`anonymous` whichever token called. The legacy shared key is `api_token` with no token id and the prefix `legacy`.
The two project-exclusion rows already carried the import's actor; they are pinned here with the rest.
"""
import io
import json
import os
from unittest.mock import patch

import pytest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

LEGACY_KEY = 'legacy-shared-key-for-audit10-tests'
TRIVY = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'img', 'Results': [{
    'Target': 'requirements.txt', 'Class': 'lang-pkgs', 'Type': 'pip',
    'Vulnerabilities': [{'VulnerabilityID': 'CVE-2026-9999', 'PkgName': 'requests', 'InstalledVersion': '2.25.0',
                         'FixedVersion': '2.26.0', 'Severity': 'High', 'Title': 't', 'Description': 'd'}]}]}).encode()


class Env:
    pass


@pytest.fixture
def env():
    pg_support.reset_schema()
    from app import create_app
    app = create_app()
    app.config['TESTING'] = True
    e = Env()
    e.app, e.client = app, app.test_client()
    with app.app_context():
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        from services.api_token_service import generate_api_token
        settings = app.config['SETTINGS_SERVICE']
        settings.set('EXCLUDED_TYPES', 'Research and Development', 'Excluded types')
        settings.set('INCLUDED_PROJECTS', '', 'Included project exceptions')
        settings.set('API_KEY', LEGACY_KEY, is_secret=True)
        excluded = NativeProduct(name='Research and Development')
        allowed = NativeProduct(name='Core Banking')
        db.session.add_all([excluded, allowed]); db.session.flush()
        blocked = NativeProject(name='Project-45', prod_type_id=excluded.id)
        parked = NativeProject(name='Parked-App', prod_type_id=allowed.id, out_of_development=True)
        live = NativeProject(name='Banking-App', prod_type_id=allowed.id)
        db.session.add_all([blocked, parked, live]); db.session.flush()
        db.session.add_all([NativeEnvironment(product_id=p.id, name='Production') for p in (blocked, parked, live)])
        db.session.commit()
        e.parked_id, e.live_id = parked.id, live.id
        # TOK-01: a token with no project scope reaches nothing. This test is about who the audit row names, so the
        # token may reach every project.
        token, e.raw = generate_api_token('ci-contoso', scopes='import,gate', all_projects=True)
        e.token_id, e.token_prefix = token.id, token.token_prefix
    yield e
    with app.app_context():
        from models import db
        db.session.remove()


def _auth(env, kind):
    return {'Authorization': f"Token {env.raw if kind == 'token' else LEGACY_KEY}"}


def _import(env, kind, project, portfolio):
    data = {'scan_type': 'Trivy Scan', 'product_type_name': portfolio, 'product_name': project,
            'project_name': 'Production', 'test_title': 'Trivy Container Scan', 'service': 'main-service',
            'file': (io.BytesIO(TRIVY), 'trivy.json')}
    return env.client.post('/api/v2/import-scan/', data=data, content_type='multipart/form-data',
                           headers=_auth(env, kind))


def _last(env, action):
    with env.app.app_context():
        from models import db
        from models.dashboard import AuditLog
        row = db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id.desc()).first()
        assert row is not None, f'no {action} audit row'
        return {c: getattr(row, c) for c in ('actor_type', 'api_token_id', 'api_token_prefix', 'user_role', 'detail')}


def _assert_actor(env, row, kind):
    assert row['actor_type'] == 'api_token'
    assert row['user_role'] == 'api_token'
    if kind == 'token':
        assert (row['api_token_id'], row['api_token_prefix']) == (env.token_id, env.token_prefix)
    else:
        assert (row['api_token_id'], row['api_token_prefix']) == (None, 'legacy')


@pytest.mark.parametrize('kind', ['token', 'legacy'])
def test_gate_evaluation_names_the_token(env, kind):
    res = env.client.get(f'/api/v2/gate/?product_id={env.live_id}', headers=_auth(env, kind))
    assert res.status_code == 200

    row = _last(env, 'api_gate_eval')
    _assert_actor(env, row, kind)
    expected = f'via token #{env.token_id} (ci-contoso, ' if kind == 'token' else 'via legacy API key ('
    assert expected in row['detail']
    assert 'passed=True' in row['detail']


@pytest.mark.parametrize('kind', ['token', 'legacy'])
def test_back_in_development_row_names_the_token(env, kind):
    res = _import(env, kind, 'Parked-App', 'Core Banking')
    assert res.status_code == 201, res.get_json()

    row = _last(env, 'product_settings_update')
    _assert_actor(env, row, kind)
    assert 'Marked back in development' in row['detail']


@pytest.mark.parametrize('kind', ['token', 'legacy'])
def test_exclusion_before_parsing_names_the_token(env, kind):
    res = _import(env, kind, 'Project-45', 'Research and Development')
    assert res.status_code == 403

    _assert_actor(env, _last(env, 'scan_import_rejected'), kind)


@pytest.mark.parametrize('kind', ['token', 'legacy'])
def test_exclusion_at_commit_names_the_token(env, kind):
    from services.project_policy_service import ProjectPolicyService
    with env.app.app_context():
        from models import db
        from models.native import NativeProject
        verdict = ProjectPolicyService.evaluate_project(
            db.session.get(NativeProject, env.live_id), excluded_types=['Core Banking'], included_projects=[])

    with patch.object(ProjectPolicyService, 'lock_and_evaluate_project', return_value=verdict):
        res = _import(env, kind, 'Banking-App', 'Core Banking')
    assert res.status_code == 403

    row = _last(env, 'scan_import_rejected')
    _assert_actor(env, row, kind)
    assert 'concurrent project exclusion' in row['detail']
