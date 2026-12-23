import unittest
from unittest.mock import patch, MagicMock
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User

from tests import pg_support


class TestKeycloakServiceSync(unittest.TestCase):
    @patch.dict(os.environ, {
        'FLASK_SECRET_KEY': 'test-secret'
    })
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_service(self):
        from services.keycloak_service import KeycloakService
        return KeycloakService(MagicMock())

    def test_sync_sets_role_from_groups(self):
        """Happy path: a user in the 'admin' Keycloak group gets role='admin'."""
        kc = self._make_service()
        kc.get_all_users = MagicMock(return_value=[
            {'id': 'kc-1', 'email': 'a@example.com', 'firstName': 'A', 'lastName': 'One'}
        ])
        kc.get_user_groups = MagicMock(return_value=[{'name': '/admin'}])

        kc.sync_local_users(db.session)

        user = db.session.get(User, 'kc-1')
        self.assertEqual(user.role, 'admin')

    def test_sync_reads_the_last_path_segment_like_a_sign_in(self):
        """LOGIN-04 P2-2: the admin API gives group paths; a nested group (`/Dashboard/sec-admin`) is matched by its
        leaf, the same rule the sign-in applies to the `groups` claim, so the two never disagree. Precedence: admin
        over sec-admin over product-owner; an unrelated group is `user`."""
        kc = self._make_service()
        kc.get_all_users = MagicMock(return_value=[
            {'id': 'kc-nested', 'email': 'n@example.com', 'firstName': 'N', 'lastName': 'Ested'},
            {'id': 'kc-two', 'email': 't@example.com', 'firstName': 'T', 'lastName': 'Wo'},
            {'id': 'kc-plain', 'email': 'p@example.com', 'firstName': 'P', 'lastName': 'Lain'},
        ])
        groups = {
            'kc-nested': [{'name': 'sec-admin', 'path': '/Dashboard/sec-admin'}],
            'kc-two': [{'name': 'product-owner', 'path': '/product-owner'}, {'name': 'admin', 'path': '/Teams/admin'}],
            'kc-plain': [{'name': 'developers', 'path': '/developers'}],
        }
        kc.get_user_groups = MagicMock(side_effect=lambda kc_id: groups[kc_id])

        kc.sync_local_users(db.session)

        self.assertEqual(db.session.get(User, 'kc-nested').role, 'sec_admin')
        self.assertEqual(db.session.get(User, 'kc-two').role, 'admin')
        self.assertEqual(db.session.get(User, 'kc-plain').role, 'user')

    def test_failed_group_fetch_does_not_demote_existing_admin(self):
        """Regression: a transient Keycloak API failure for one user (the
        15-way — now 5-way — concurrent fan-out makes this a real risk, not
        hypothetical) used to default that user to role='user' and the write
        loop applied it unconditionally, silently demoting a real admin on
        the next /config/users page load. A failed fetch must leave the
        existing role untouched instead of assuming the worst case."""
        existing = User(id='kc-1', email='a@example.com', name='A One')
        existing.role = 'admin'
        db.session.add(existing)
        db.session.commit()

        kc = self._make_service()
        kc.get_all_users = MagicMock(return_value=[
            {'id': 'kc-1', 'email': 'a@example.com', 'firstName': 'A', 'lastName': 'One'}
        ])
        kc.get_user_groups = MagicMock(side_effect=Exception("Keycloak timeout"))

        kc.sync_local_users(db.session)

        user = db.session.get(User, 'kc-1')
        self.assertEqual(user.role, 'admin')

    def test_failed_group_fetch_for_brand_new_user_defaults_to_user(self):
        """A brand-new local user has no prior role to preserve, so a failed
        fetch still has to land somewhere sane rather than leaving role
        unset."""
        kc = self._make_service()
        kc.get_all_users = MagicMock(return_value=[
            {'id': 'kc-2', 'email': 'b@example.com', 'firstName': 'B', 'lastName': 'Two'}
        ])
        kc.get_user_groups = MagicMock(side_effect=Exception("Keycloak timeout"))

        kc.sync_local_users(db.session)

        user = db.session.get(User, 'kc-2')
        self.assertIsNotNone(user)
        self.assertEqual(user.role, 'user')

    @patch.dict(os.environ, {}, clear=False)
    def test_sync_reads_db_settings_from_worker_threads(self):
        """Regression: sync_local_users() fans group-fetches out across a
        ThreadPoolExecutor. Those worker threads have no Flask app context of
        their own, and SettingsService.get() silently falls back to (empty)
        environment variables when has_app_context() is false — so even with
        Keycloak credentials correctly saved in the DB-backed settings, every
        per-user group fetch failed with "credentials are not configured"
        while the DB-context'ed get_all_users() call worked fine. Uses a real
        SettingsService (DB-backed, like production's KeycloakService(SettingsService()))
        and the real _get_admin_token()/get_user_groups() HTTP path, only
        mocking at the requests layer, so this exercises the exact thread
        boundary that broke."""
        os.environ.pop('KEYCLOAK_CLIENT_ID', None)
        os.environ.pop('KEYCLOAK_CLIENT_SECRET', None)

        from services.settings_service import SettingsService
        from services.keycloak_service import KeycloakService
        settings = SettingsService()
        settings.set('KEYCLOAK_URL', 'https://keycloak.example.com')
        settings.set('KEYCLOAK_REALM', 'secops')
        settings.set('KEYCLOAK_CLIENT_ID', 'secops-dash')
        settings.set('KEYCLOAK_CLIENT_SECRET', 'db-stored-secret', is_secret=True)

        kc = KeycloakService(settings)
        kc.get_all_users = MagicMock(return_value=[
            {'id': 'kc-3', 'email': 'c@example.com', 'firstName': 'C', 'lastName': 'Three'}
        ])

        mock_token_resp = MagicMock(status_code=200)
        mock_token_resp.json.return_value = {'access_token': 'fake-token'}
        mock_groups_resp = MagicMock()
        mock_groups_resp.json.return_value = [{'name': '/admin'}]
        mock_groups_resp.raise_for_status.return_value = None

        with patch('services.keycloak_service.requests.post', return_value=mock_token_resp), \
             patch('services.keycloak_service.requests.get', return_value=mock_groups_resp):
            kc.sync_local_users(db.session)

        user = db.session.get(User, 'kc-3')
        self.assertIsNotNone(user)
        self.assertEqual(user.role, 'admin')

    def test_sync_does_not_touch_deactivated_users(self):
        existing = User(id='kc-1', email='a@example.com', name='A One')
        existing.role = 'deactivated'
        db.session.add(existing)
        db.session.commit()

        kc = self._make_service()
        kc.get_all_users = MagicMock(return_value=[
            {'id': 'kc-1', 'email': 'a@example.com', 'firstName': 'A', 'lastName': 'One'}
        ])
        kc.get_user_groups = MagicMock(return_value=[{'name': '/admin'}])

        kc.sync_local_users(db.session)

        user = db.session.get(User, 'kc-1')
        self.assertEqual(user.role, 'deactivated')


if __name__ == '__main__':
    unittest.main()
