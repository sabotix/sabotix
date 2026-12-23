"""KC-01: creating users and resetting passwords from User Management, with Keycloak mocked at the HTTP layer.

`FakeKeycloak` stands in for the Admin REST API behind `requests` in services/keycloak_service.py: it keeps users,
groups and memberships, answers 201/409/403 the way Keycloak does, and records every call with its timeout. The
service, the routes, the template and the login callback are the real ones.

The critical point of the plan is the role surviving the first sign-in: routes/auth.py derives the role from the
token's groups, so a user created without the role's group would drop to 'user'. `RoleSurvivesLoginTest` signs the
created user in with exactly the groups the fake realm holds for them.
"""
import logging
import os
import re
import sys
import unittest
import uuid
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.leak_helpers import captured_logs

KC_URL = 'https://kc.example.test'
REALM = 'secops'
ADMIN_PREFIX = f'/admin/realms/{REALM}'


class FakeResponse:
    def __init__(self, status_code, body=None, headers=None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.text = '' if body is None else str(body)

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f'{self.status_code} Client Error', response=self)


class FakeKeycloak:
    """The parts of the Keycloak Admin REST API the service uses."""

    def __init__(self, groups=('admin', 'sec-admin', 'product-owner')):
        self.groups = {name: str(uuid.uuid4()) for name in groups}
        self.users = {}          # id -> representation
        self.passwords = {}      # id -> credential dict last set
        self.members = {}        # id -> set of group names
        self.calls = []          # (method, path, timeout)
        self.forbidden = set()   # (method, path regex) answered with 403

    # -- seeding ---------------------------------------------------------------
    def add_user(self, email, groups=()):
        kc_id = str(uuid.uuid4())
        self.users[kc_id] = {'id': kc_id, 'username': email, 'email': email, 'enabled': True,
                             'firstName': 'Existing', 'requiredActions': []}
        self.members[kc_id] = set(groups)
        return kc_id

    def token_groups(self, kc_id):
        """The `groups` claim Keycloak's group mapper would put into this user's token."""
        return [f'/{name}' for name in sorted(self.members.get(kc_id, ()))]

    def admin_calls(self, method=None):
        return [c for c in self.calls if c[1].startswith(ADMIN_PREFIX) and (method is None or c[0] == method)]

    # -- transport -------------------------------------------------------------
    def handle(self, method, url, params=None, json=None, data=None, headers=None, timeout=None, **_):
        path = urlparse(url).path
        self.calls.append((method, path, timeout))
        for f_method, pattern in self.forbidden:
            if f_method == method and re.fullmatch(pattern, path):
                return FakeResponse(403, {'error': 'unknown_error'})
        if path == f'/realms/{REALM}/protocol/openid-connect/token':
            return FakeResponse(200, {'access_token': 'fake-admin-token'})
        if not path.startswith(ADMIN_PREFIX):
            return FakeResponse(404)
        rest = path[len(ADMIN_PREFIX):]
        params = params or {}

        if rest == '/groups' and method == 'GET':
            name = params.get('search')
            return FakeResponse(200, [{'id': gid, 'name': n} for n, gid in self.groups.items() if n == name])
        if rest == '/users' and method == 'POST':
            email = json['email']
            if any(u['email'] == email or u['username'] == json['username'] for u in self.users.values()):
                return FakeResponse(409, {'errorMessage': 'User exists with same email'})
            kc_id = str(uuid.uuid4())
            rep = {k: v for k, v in json.items() if k != 'credentials'}
            rep['id'] = kc_id
            self.users[kc_id] = rep
            self.passwords[kc_id] = dict(json['credentials'][0])
            self.members[kc_id] = set()
            return FakeResponse(201, None, {'Location': f'{KC_URL}{ADMIN_PREFIX}/users/{kc_id}'})
        if rest == '/users' and method == 'GET':
            email = (params.get('email') or '').lower()
            return FakeResponse(200, [dict(u) for u in self.users.values() if u['email'].lower() == email])

        m = re.fullmatch(r'/users/([^/]+)(/.*)?', rest)
        if not m or m.group(1) not in self.users:
            return FakeResponse(404, {'error': 'User not found'})
        kc_id, tail = m.group(1), m.group(2) or ''
        if tail == '' and method == 'GET':
            return FakeResponse(200, dict(self.users[kc_id]))
        if tail == '' and method == 'PUT':
            self.users[kc_id] = dict(json)
            return FakeResponse(204)
        if tail == '' and method == 'DELETE':
            del self.users[kc_id]
            self.members.pop(kc_id, None)
            return FakeResponse(204)
        if tail == '/reset-password' and method == 'PUT':
            self.passwords[kc_id] = dict(json)
            return FakeResponse(204)
        if tail == '/groups' and method == 'GET':
            return FakeResponse(200, [{'id': self.groups[n], 'name': n} for n in sorted(self.members[kc_id])])
        g = re.fullmatch(r'/groups/([^/]+)', tail)
        if g:
            name = next(n for n, gid in self.groups.items() if gid == g.group(1))
            if method == 'PUT':
                self.members[kc_id].add(name)
            elif method == 'DELETE':
                self.members[kc_id].discard(name)
            return FakeResponse(204)
        return FakeResponse(405)

    def patches(self):
        def bind(method):
            return lambda url, **kw: self.handle(method, url, **kw)
        return [patch(f'services.keycloak_service.requests.{name.lower()}', side_effect=bind(name))
                for name in ('GET', 'POST', 'PUT', 'DELETE')]


class FakeSettings:
    def __init__(self, **values):
        self.values = {'KEYCLOAK_URL': KC_URL, 'KEYCLOAK_REALM': REALM,
                       'KEYCLOAK_CLIENT_ID': 'secops-dash', 'KEYCLOAK_CLIENT_SECRET': 'not-a-real-secret'}
        self.values.update(values)

    def get(self, key, default=None):
        return self.values.get(key, default)


class ProvisioningTestBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False

    def setUp(self):
        from models import db, User
        from models.dashboard import AuditLog
        from services.keycloak_service import KeycloakService
        self.db = db
        with self.app.app_context():
            db.create_all()
            db.session.query(AuditLog).delete()
            db.session.query(User).delete()
            for uid, role in (('kc01-admin', 'admin'), ('kc01-secadmin', 'sec_admin'), ('kc01-user', 'user')):
                u = User(uid, f'{role} person', f'{uid}@example.com')
                u.role = role
                db.session.add(u)
            db.session.commit()
            db.session.remove()
        self.kc = FakeKeycloak()
        # The seeded local users have legacy (non-UUID) ids: the service finds their Keycloak account by e-mail.
        for uid in ('kc01-admin', 'kc01-secadmin', 'kc01-user'):
            self.kc.add_user(f'{uid}@example.com')
        for p in self.kc.patches():
            p.start()
            self.addCleanup(p.stop)
        self.app.config['KEYCLOAK_SERVICE'] = KeycloakService(FakeSettings())
        self.client = self.app.test_client()
        self.login('kc01-admin')

    def login(self, uid, client=None):
        with (client or self.client).session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
            sess.pop('_flashes', None)

    def flashes(self):
        with self.client.session_transaction() as sess:
            return ' '.join(str(message) for _category, message in sess.pop('_flashes', []))

    def local_user(self, **by):
        from models import User
        with self.app.app_context():
            user = User.query.filter_by(**by).first()
            row = None if user is None else {'id': user.id, 'role': user.role, 'email': user.email, 'name': user.name}
            self.db.session.remove()
        return row

    def audit_rows(self):
        from models.dashboard import AuditLog
        with self.app.app_context():
            rows = [(r.action, r.target_id, r.detail or '') for r in AuditLog.query.order_by(AuditLog.id).all()]
            self.db.session.remove()
        return rows

    def create(self, email='new.person@example.com', name='New Person', role='po', otp=False):
        data = {'email': email, 'name': name, 'role': role}
        if otp:
            data['require_otp'] = '1'
        return self.client.post('/config/users/new', data=data)

    def shown_password(self, resp):
        match = re.search(r'data-one-time-password>([^<]+)<', resp.get_data(as_text=True))
        return match.group(1) if match else None


class CreateUserTest(ProvisioningTestBase):

    def test_create_writes_keycloak_first_then_the_local_row_with_its_group(self):
        resp = self.create(email='New.Person@Example.com', role='po')
        self.assertEqual(resp.status_code, 200)
        new_ids = [i for i, u in self.kc.users.items() if u['email'] == 'new.person@example.com']
        self.assertEqual(len(new_ids), 1)
        kc_id, rep = new_ids[0], self.kc.users[new_ids[0]]
        self.assertEqual((rep['username'], rep['email'], rep['enabled']), ('new.person@example.com',) * 2 + (True,))
        self.assertEqual(rep['requiredActions'], [])
        self.assertTrue(self.kc.passwords[kc_id]['temporary'])
        self.assertEqual(self.kc.members[kc_id], {'product-owner'})
        # The POST to Keycloak comes before the group, and the local row carries Keycloak's id.
        methods = [(m, p) for m, p, _t in self.kc.admin_calls() if m != 'GET']
        self.assertEqual(methods[0], ('POST', f'{ADMIN_PREFIX}/users'))
        self.assertEqual(self.local_user(email='new.person@example.com'),
                         {'id': kc_id, 'role': 'po', 'email': 'new.person@example.com', 'name': 'New Person'})
        # The password on the page is the one Keycloak got.
        self.assertEqual(self.shown_password(resp), self.kc.passwords[kc_id]['value'])
        self.assertIn('user_created', [a for a, _t, _d in self.audit_rows()])

    def test_every_keycloak_call_has_a_timeout(self):
        self.create()
        self.client.post('/config/users/kc01-user/reset-password', data={'require_otp': '1'})
        self.assertTrue(self.kc.calls)
        self.assertEqual([c for c in self.kc.calls if not c[2]], [])

    def test_otp_required_action_on_and_off(self):
        self.create(email='otp.on@example.com', otp=True)
        self.create(email='otp.off@example.com', otp=False)
        by_email = {u['email']: u for u in self.kc.users.values()}
        self.assertEqual(by_email['otp.on@example.com']['requiredActions'], ['CONFIGURE_TOTP'])
        self.assertEqual(by_email['otp.off@example.com']['requiredActions'], [])

    def test_user_role_gets_no_group(self):
        self.create(email='plain@example.com', role='user')
        kc_id = self.local_user(email='plain@example.com')['id']
        self.assertEqual(self.kc.members[kc_id], set())
        self.assertEqual(self.local_user(email='plain@example.com')['role'], 'user')

    def test_an_existing_keycloak_account_is_onboarded_not_an_error(self):
        kc_id = self.kc.add_user('exists@example.com', groups={'sec-admin'})
        resp = self.create(email='exists@example.com', name='Exists Already', role='po')
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(self.kc.users), 4)               # the three seeded accounts and this one
        self.assertNotIn(kc_id, self.kc.passwords)            # its password untouched
        self.assertEqual(self.kc.members[kc_id], {'product-owner'})
        self.assertEqual(self.local_user(email='exists@example.com')['id'], kc_id)
        self.assertEqual(self.local_user(email='exists@example.com')['role'], 'po')
        self.assertIn('already had a Keycloak account', self.flashes())
        detail = [d for a, _t, d in self.audit_rows() if a == 'user_created'][0]
        self.assertIn('Linked the existing Keycloak account', detail)

    def test_an_address_that_is_already_a_local_user_is_refused_before_keycloak(self):
        self.create(email='kc01-user@example.com')
        self.assertEqual(self.kc.admin_calls(), [])
        self.assertIn('already exists', self.flashes())

    def test_invalid_input_is_refused_before_keycloak(self):
        for data in ({'email': 'not-an-address', 'name': 'X', 'role': 'po'},
                     {'email': 'a@example.com', 'name': '', 'role': 'po'},
                     {'email': 'a@example.com', 'name': 'X', 'role': 'deactivated'}):
            self.client.post('/config/users/new', data=data)
        self.assertEqual(self.kc.calls, [])
        self.assertIsNone(self.local_user(email='a@example.com'))

    def test_a_403_names_the_manage_users_permission_and_writes_nothing(self):
        self.kc.forbidden.add(('POST', f'{ADMIN_PREFIX}/users'))
        resp = self.create()
        self.assertEqual(resp.status_code, 302)
        self.assertIn('manage-users', self.flashes())
        self.assertIsNone(self.local_user(email='new.person@example.com'))
        self.assertNotIn('user_created', [a for a, _t, _d in self.audit_rows()])

    def test_a_403_on_the_group_deletes_the_new_account_again(self):
        self.kc.forbidden.add(('PUT', f'{ADMIN_PREFIX}/users/[^/]+/groups/[^/]+'))
        self.create(role='admin')
        self.assertIn('manage-users', self.flashes())
        self.assertEqual([u for u in self.kc.users.values() if u['email'] == 'new.person@example.com'], [])
        self.assertIn('DELETE', [m for m, _p, _t in self.kc.admin_calls()])
        self.assertIsNone(self.local_user(email='new.person@example.com'))

    def test_a_missing_group_is_named_and_nothing_is_created(self):
        self.kc.groups.pop('product-owner')
        self.create(role='po')
        self.assertIn('product-owner', self.flashes())
        self.assertEqual(self.kc.admin_calls('POST'), [])
        self.assertIsNone(self.local_user(email='new.person@example.com'))

    def test_keycloak_not_configured_is_a_clear_message(self):
        from services.keycloak_service import KeycloakService
        self.app.config['KEYCLOAK_SERVICE'] = KeycloakService(FakeSettings(KEYCLOAK_CLIENT_SECRET=None))
        self.create()
        self.assertIn('Keycloak is not configured', self.flashes())
        self.assertEqual(self.kc.calls, [])


class RoleSurvivesLoginTest(ProvisioningTestBase):
    """routes/auth.py sets the role from the token's groups at every sign-in; the created user's must match."""

    def _first_login(self, email, groups):
        oauth = MagicMock()
        kc_id = self.local_user(email=email)['id']
        oauth.keycloak.authorize_access_token.return_value = {
            'id_token': 'fake-id-token',
            'userinfo': {'sub': kc_id, 'preferred_username': email, 'email': email, 'groups': groups},
        }
        with patch('routes.auth.oauth', oauth):
            resp = self.app.test_client().get('/auth/callback')
        self.assertEqual(resp.status_code, 302)
        return self.local_user(email=email)

    def test_each_role_survives_the_first_sign_in(self):
        for role in ('admin', 'sec_admin', 'po', 'user'):
            with self.subTest(role=role):
                email = f'{role.replace("_", "-")}.new@example.com'
                self.create(email=email, role=role)
                kc_id = self.local_user(email=email)['id']
                after = self._first_login(email, self.kc.token_groups(kc_id))
                self.assertEqual(after['role'], role)
                self.assertEqual(after['id'], kc_id)

    def test_without_the_group_the_first_sign_in_would_drop_the_role(self):
        """The control: the same login with no groups demotes, which is what the group assignment prevents."""
        self.create(email='control@example.com', role='admin')
        self.assertEqual(self._first_login('control@example.com', [])['role'], 'user')


class NewAccountWhatsNewTest(ProvisioningTestBase):
    """ONBOARD-01 S1: a new account starts with the running release as dismissed, so it is shown no older one."""

    VERSION = '9.9.9'

    def version(self, **kwargs):
        return patch('utils.helpers.get_app_version', **(kwargs or {'return_value': self.VERSION}))

    def dismissed(self, email):
        from models import User
        with self.app.app_context():
            value = User.query.filter_by(email=email).one().whats_new_dismissed_version
            self.db.session.remove()
        return value

    def _sign_in(self, sub, email):
        oauth = MagicMock()
        oauth.keycloak.authorize_access_token.return_value = {
            'id_token': 'fake-id-token',
            'userinfo': {'sub': sub, 'preferred_username': email, 'email': email, 'email_verified': True,
                         'groups': []},
        }
        with patch('routes.auth.oauth', oauth):
            resp = self.app.test_client().get('/auth/callback')
        self.assertEqual(resp.status_code, 302)

    def test_add_user_stores_the_running_release(self):
        with self.version():
            self.create(email='fresh@example.com')
            self.kc.add_user('linked@example.com')
            self.create(email='linked@example.com')          # an existing Keycloak account, onboarded
        self.assertEqual(self.dismissed('fresh@example.com'), self.VERSION)
        self.assertEqual(self.dismissed('linked@example.com'), self.VERSION)

    def test_a_first_sign_in_stores_it_and_an_existing_row_is_left_alone(self):
        with self.version():
            self._sign_in(str(uuid.uuid4()), 'first.sign.in@example.com')
            self._sign_in('kc01-user', 'kc01-user@example.com')
        self.assertEqual(self.dismissed('first.sign.in@example.com'), self.VERSION)
        self.assertIsNone(self.dismissed('kc01-user@example.com'))

    def test_the_row_the_sync_and_the_sign_in_build_carries_it(self):
        from services.user_identity import new_user
        with self.app.app_context(), self.version():
            plain = new_user(self.db.session, 'subject-new', 'New', 'new@example.com')
            taken = new_user(self.db.session, 'kc01-user', 'Other', 'other@example.com')   # the id is in use
            self.db.session.remove()
        self.assertEqual((plain.whats_new_dismissed_version, taken.whats_new_dismissed_version),
                         (self.VERSION, self.VERSION))

    def test_an_unusable_version_stores_nothing_and_the_account_is_still_created(self):
        cases = (('unreadable', {'side_effect': OSError('gone')}),
                 ('the fallback', {'return_value': '0.2.62'}),
                 ('not a version', {'return_value': 'unknown'}),
                 ('longer than the column', {'return_value': '9.9.9+' + 'x' * 40}))
        for number, (name, kwargs) in enumerate(cases):
            with self.subTest(name):
                email = f'unusable{number}@example.com'
                with self.version(**kwargs):
                    self.assertEqual(self.create(email=email).status_code, 200)
                self.assertIsNone(self.dismissed(email))

    def test_dev_login_stamps_a_new_row_only(self):
        self.app.debug = True
        self.addCleanup(setattr, self.app, 'debug', False)
        with self.version():
            self.app.test_client().get('/auth/dev_login')
        self.assertEqual(self.dismissed('dev@example.com'), self.VERSION)
        with self.version(return_value='9.9.10'):
            self.app.test_client().get('/auth/dev_login')
        self.assertEqual(self.dismissed('dev@example.com'), self.VERSION)


class ResetPasswordTest(ProvisioningTestBase):

    def setUp(self):
        super().setUp()
        from models import User
        self.target_kc_id = self.kc.add_user('target@example.com', groups={'product-owner'})
        with self.app.app_context():
            u = User(self.target_kc_id, 'Target Person', 'target@example.com')
            u.role = 'po'
            self.db.session.add(u)
            self.db.session.commit()
            self.db.session.remove()

    def reset(self, otp=False):
        return self.client.post(f'/config/users/{self.target_kc_id}/reset-password',
                                data={'require_otp': '1'} if otp else {})

    def test_reset_sets_a_temporary_password_and_shows_it_once(self):
        resp = self.reset()
        self.assertEqual(resp.status_code, 200)
        credential = self.kc.passwords[self.target_kc_id]
        self.assertTrue(credential['temporary'])
        self.assertEqual(credential['type'], 'password')
        self.assertEqual(self.shown_password(resp), credential['value'])
        self.assertIn('no-store', resp.headers['Cache-Control'])
        self.assertIn('will not be shown again', resp.get_data(as_text=True))
        self.assertIn(('user_password_reset', 'target@example.com'),
                      [(a, t) for a, t, _d in self.audit_rows()])

    def test_otp_off_leaves_the_required_actions_alone(self):
        self.reset(otp=False)
        self.assertEqual([p for m, p, _t in self.kc.admin_calls('PUT') if p.endswith(self.target_kc_id)], [])
        self.assertEqual(self.kc.users[self.target_kc_id]['requiredActions'], [])

    def test_otp_on_adds_configure_totp_and_keeps_the_representation(self):
        self.reset(otp=True)
        rep = self.kc.users[self.target_kc_id]
        self.assertEqual(rep['requiredActions'], ['CONFIGURE_TOTP'])
        self.assertEqual((rep['email'], rep['firstName']), ('target@example.com', 'Existing'))

    def test_a_403_names_the_manage_users_permission(self):
        self.kc.forbidden.add(('PUT', f'{ADMIN_PREFIX}/users/[^/]+/reset-password'))
        resp = self.reset()
        self.assertEqual(resp.status_code, 302)
        self.assertIn('manage-users', self.flashes())
        self.assertNotIn('user_password_reset', [a for a, _t, _d in self.audit_rows()])

    def test_an_unknown_user_is_404(self):
        self.assertEqual(self.client.post('/config/users/nobody/reset-password').status_code, 404)
        self.assertEqual(self.kc.calls, [])


class AccessAndCsrfTest(ProvisioningTestBase):

    def test_sec_admin_and_user_are_refused(self):
        for uid in ('kc01-secadmin', 'kc01-user'):
            with self.subTest(uid=uid):
                self.login(uid)
                create = self.create(email=f'{uid}.made@example.com', role='admin')
                reset = self.client.post('/config/users/kc01-admin/reset-password')
                for resp in (create, reset):
                    self.assertEqual(resp.status_code, 302)
                    self.assertNotIn('/config/users', resp.headers['Location'])
                self.assertIsNone(self.local_user(email=f'{uid}.made@example.com'))
        self.assertEqual(self.kc.calls, [])

    def test_sec_admin_sees_no_create_or_reset_controls(self):
        self.login('kc01-secadmin')
        html = self.client.get('/config/users').get_data(as_text=True)
        self.assertNotIn('createUserModal', html)
        self.assertNotIn('data-reset-url', html)
        self.login('kc01-admin')
        html = self.client.get('/config/users').get_data(as_text=True)
        self.assertIn('id="createUserModal"', html)
        self.assertIn('/config/users/kc01-user/reset-password', html)

    def test_both_forms_need_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            self.assertEqual(self.create().status_code, 400)
            self.assertEqual(self.client.post('/config/users/kc01-user/reset-password').status_code, 400)
            self.assertEqual(self.kc.calls, [])
            # The page's own token works.
            page = self.client.get('/config/users').get_data(as_text=True)
            token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
            resp = self.client.post('/config/users/new', data={
                'csrf_token': token, 'email': 'with.token@example.com', 'name': 'With Token', 'role': 'user'})
            self.assertEqual(resp.status_code, 200)
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False


class PasswordNeverKeptTest(ProvisioningTestBase):

    def _everything_kept(self):
        """Text of every place a password could linger: audit rows, the session, the cache."""
        kept = [repr(self.audit_rows())]
        with self.client.session_transaction() as sess:
            kept.append(repr(dict(sess)))
        cache = self.app.config.get('CACHE')
        backend = getattr(cache, 'cache', None)
        kept.append(repr(getattr(backend, '_cache', {})))
        return '\n'.join(kept)

    def test_no_password_in_logs_audit_session_or_cache(self):
        with captured_logs(level=logging.DEBUG) as logs:
            created = self.create(otp=True)
            reset = self.client.post('/config/users/kc01-user/reset-password')
        passwords = [self.shown_password(created), self.shown_password(reset)]
        self.assertNotIn(None, passwords)
        kept = self._everything_kept()
        log_text = '\n'.join(logs)
        self.assertIn('KC-01', log_text)                      # the capture did see the service's own lines
        for password in passwords:
            self.assertNotIn(password, log_text)
            self.assertNotIn(password, kept)
        actions = [a for a, _t, _d in self.audit_rows()]
        self.assertIn('user_created', actions)

    def test_no_password_in_any_cookie(self):
        resp = self.create()
        password = self.shown_password(resp)
        cookies = ' '.join(resp.headers.getlist('Set-Cookie'))
        self.assertNotIn(password, cookies)

    def test_the_display_response_is_no_store(self):
        resp = self.create()
        self.assertEqual(resp.status_code, 200)
        self.assertIn('no-store', resp.headers['Cache-Control'])
        self.assertIn('will not be shown again', resp.get_data(as_text=True))
        self.assertIn('data-replace-url="/config/users"', resp.get_data(as_text=True))

    def test_the_password_cannot_be_retrieved_a_second_time(self):
        resp = self.create()
        password = self.shown_password(resp)
        self.assertTrue(password)
        # The page again, as a reload after the history swap does.
        again = self.client.get('/config/users')
        self.assertEqual(again.status_code, 200)
        self.assertNotIn(password, again.get_data(as_text=True))
        self.assertNotIn('data-one-time-password', again.get_data(as_text=True))
        # A resubmitted form creates nothing and shows nothing.
        resubmitted = self.create()
        self.assertEqual(resubmitted.status_code, 302)
        self.assertEqual(len(self.kc.users), 4)
        self.assertNotIn(password, resubmitted.get_data(as_text=True) + self.flashes())
        self.assertNotIn(password, self._everything_kept())


class TurkishTest(ProvisioningTestBase):
    """The new texts render in Turkish for a user who picked it (the catalogue carries them)."""

    def setUp(self):
        super().setUp()
        from models import User
        with self.app.app_context():
            self.db.session.get(User, 'kc01-admin').locale = 'tr'
            self.db.session.commit()
            self.db.session.remove()

    def test_the_one_time_panel_and_the_forms_are_in_turkish(self):
        html = self.create().get_data(as_text=True)
        for text in ('Kullanıcı oluşturuldu', 'Geçici parola', 'bir daha gösterilmeyecek', 'Kullanıcı ekle',
                     'Parolayı sıfırla', 'OTP kurulumu zorunlu'):
            self.assertIn(text, html)

    def test_the_permission_message_is_in_turkish(self):
        self.kc.forbidden.add(('POST', f'{ADMIN_PREFIX}/users'))
        self.create()
        self.assertIn('manage-users yetkisi yok', self.flashes())


class TemporaryPasswordTest(unittest.TestCase):

    def test_each_password_has_every_class_and_differs(self):
        from services.keycloak_service import generate_temporary_password, _PASSWORD_CLASSES, TEMP_PASSWORD_LENGTH
        seen = set()
        for _ in range(50):
            pw = generate_temporary_password()
            self.assertEqual(len(pw), TEMP_PASSWORD_LENGTH)
            for pool in _PASSWORD_CLASSES:
                self.assertTrue(any(c in pool for c in pw), pool)
            seen.add(pw)
        self.assertEqual(len(seen), 50)

    def test_the_result_repr_hides_the_password(self):
        from services.keycloak_service import ProvisionedUser
        result = ProvisionedUser('id', 'e@example.com', 'E', 'user', False, False, temporary_password='Secret-123')
        self.assertNotIn('Secret-123', repr(result))


if __name__ == '__main__':
    unittest.main()
