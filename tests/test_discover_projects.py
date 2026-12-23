from tests import pg_support
import os
import pytest
from unittest.mock import MagicMock, patch
from app import create_app
from models import db
from models.native import NativeProduct, NativeProject, NativeEngagement, NativeEnvironment



@pytest.fixture
def client():
    pg_support.reset_schema()
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    mock_gitlab = MagicMock()
    mock_gitlab.gitlab_url = "https://gitlab.example.com"
    mock_gitlab.DISCOVERY_MAX_PAGES = 50
    app.config['GITLAB_SERVICE'] = mock_gitlab
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            yield client

def _detail(pid, path):
    return {'id': pid, 'path_with_namespace': path, 'namespace_full_path': path.rsplit('/', 1)[0],
            'name': path.rsplit('/', 1)[-1], 'web_url': f"https://gitlab.example.com/{path}",
            'default_branch': 'main'}


def patch_login():
    mock_user = MagicMock()
    mock_user.is_authenticated = True
    mock_user.role = 'admin'
    return patch('flask_login.utils._get_user', return_value=mock_user)

def test_discover_projects_get_list(client):
    gitlab_service = client.application.config['GITLAB_SERVICE']
    gitlab_service.list_project_details.return_value = ([_detail(1, "secops/app-repo")], False)

    with patch_login():
        with patch('utils.auth.get_gitlab_token', return_value='test-pat'):
            res = client.get('/config/discover-projects')
            assert res.status_code == 200
            assert b"secops/app-repo" in res.data

def test_discover_projects_is_imported_flag(client):
    """Test that existing imported projects show as already imported."""
    gitlab_service = client.application.config['GITLAB_SERVICE']
    gitlab_service.list_project_details.return_value = ([_detail(2, "secops/existing-repo")], False)

    with client.application.app_context():
        pt = NativeProduct(name="Secops")
        db.session.add(pt)
        db.session.commit()
        prod = NativeProject(name="Existing Repo", prod_type_id=pt.id)
        db.session.add(prod)
        db.session.commit()
        proj = NativeEngagement(product_id=prod.id, name="Existing Repo", source_code_management_uri="https://gitlab.example.com/secops/existing-repo")
        db.session.add(proj)
        db.session.commit()

    with patch_login():
        with patch('utils.auth.get_gitlab_token', return_value='test-pat'):
            res = client.get('/config/discover-projects')
            assert res.status_code == 200
            assert b"Imported" in res.data
            assert b"New" not in res.data.split(b"secops/existing-repo", 1)[1].split(b"</tr>", 1)[0]

def test_discover_projects_review_shows_ci_names_and_writes_nothing(client):
    """Selecting projects opens the review screen with the CI template's names (DISC-01); nothing is written yet."""
    gitlab_service = client.application.config['GITLAB_SERVICE']
    gitlab_service.get_project_detail.side_effect = lambda token, pid: _detail(3, "devsecops/payment-api")

    with patch_login():
        with patch('utils.auth.get_gitlab_token', return_value='test-pat'):
            res = client.post('/config/discover-projects', data={'project_ids': ['3']})
            assert res.status_code == 200
            assert b'value="devsecops-payment-api"' in res.data
            assert b'value="devsecops"' in res.data
            assert b'value="Development"' in res.data

            with client.application.app_context():
                assert db.session.query(NativeProduct).count() == 0
                assert db.session.query(NativeProject).count() == 0
