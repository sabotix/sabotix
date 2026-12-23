"""KC-02: the display name is the real name, and nothing is matched on it.

Part 1 (helper): `utils.display_name` order name -> given + family -> login name -> e-mail.
Part 2 (sign-in, sync): JIT creation, a returning user and `sync_local_users` use that helper.
Part 3 (identity): `n_app_user` is resolved by e-mail only, so two people with the same real
name are never mixed up -- one test per caller family (status change, note, risk acceptance).
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from utils.display_name import resolve_display_name, split_display_name


class DisplayNameHelperTests(unittest.TestCase):
    def test_name_claim_wins(self):
        self.assertEqual(resolve_display_name(name='Ayse Yilmaz', given_name='A', family_name='B',
                                              username='ayse', email='a@example.com'), 'Ayse Yilmaz')

    def test_given_and_family_when_name_missing(self):
        self.assertEqual(resolve_display_name(name=None, given_name='Ayse', family_name='Yilmaz',
                                              username='ayse', email='a@example.com'), 'Ayse Yilmaz')

    def test_only_one_of_given_or_family(self):
        self.assertEqual(resolve_display_name(given_name='Ayse', username='u'), 'Ayse')
        self.assertEqual(resolve_display_name(family_name='Yilmaz', username='u'), 'Yilmaz')

    def test_username_when_no_real_name(self):
        self.assertEqual(resolve_display_name(username='ayse.y', email='a@example.com'), 'ayse.y')

    def test_email_is_the_last_resort(self):
        self.assertEqual(resolve_display_name(username=None, email='a@example.com'), 'a@example.com')

    def test_whitespace_is_trimmed_and_skipped(self):
        self.assertEqual(resolve_display_name(name='  Ayse Yilmaz  '), 'Ayse Yilmaz')
        self.assertEqual(resolve_display_name(name='   ', given_name=' Ayse ', family_name='  ',
                                              username='u'), 'Ayse')
        self.assertEqual(resolve_display_name(name='  ', given_name='', family_name=None,
                                              username='   ', email=' a@example.com '), 'a@example.com')

    def test_never_an_empty_name(self):
        self.assertIsNone(resolve_display_name(name='  ', given_name='', family_name=None,
                                               username='', email=None))
        self.assertIsNone(resolve_display_name())

    def test_non_string_values_are_ignored(self):
        self.assertEqual(resolve_display_name(name=42, given_name=None, username='u'), 'u')

    def test_split_display_name(self):
        self.assertEqual(split_display_name('Ayse Yilmaz'), ('Ayse', 'Yilmaz'))
        self.assertEqual(split_display_name('Mary Ann Smith'), ('Mary Ann', 'Smith'))
        self.assertEqual(split_display_name('Cher'), ('Cher', ''))

    def test_split_display_name_ignores_an_email_fallback(self):
        self.assertEqual(split_display_name('a@example.com', 'a@example.com'), ('', ''))
        self.assertEqual(split_display_name('A@Example.com', 'a@example.com'), ('', ''))
        self.assertEqual(split_display_name(None), ('', ''))
        self.assertEqual(split_display_name('   '), ('', ''))


class _AppCase(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()


class SignInNameTests(_AppCase):
    def setUp(self):
        super().setUp()
        self.oauth = MagicMock()
        self.patcher = patch('routes.auth.oauth', self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        super().tearDown()

    def _sign_in(self, **claims):
        info = {'sub': 'kc-sub-1', 'email': 'ayse@example.com', 'groups': []}
        info.update(claims)
        self.oauth.keycloak.authorize_access_token.return_value = {'id_token': 'x', 'userinfo': info}
        return self.client.get('/auth/callback')

    def _stored_name(self, email='ayse@example.com'):
        from models import User
        self.db.session.expire_all()
        return self.db.session.query(User).filter_by(email=email).one().name

    def test_jit_prefers_the_name_claim_over_the_login_name(self):
        # A KC-01 user: the login name is the e-mail address.
        self._sign_in(name='Ayse Yilmaz', preferred_username='ayse@example.com',
                      given_name='A', family_name='Y')
        self.assertEqual(self._stored_name(), 'Ayse Yilmaz')

    def test_jit_falls_back_to_given_and_family_name(self):
        self._sign_in(preferred_username='ayse@example.com', given_name='Ayse', family_name='Yilmaz')
        self.assertEqual(self._stored_name(), 'Ayse Yilmaz')

    def test_jit_falls_back_to_login_name_then_email(self):
        self._sign_in(preferred_username='ayse.y')
        self.assertEqual(self._stored_name(), 'ayse.y')

    def test_jit_falls_back_to_email(self):
        self._sign_in()
        self.assertEqual(self._stored_name(), 'ayse@example.com')

    def test_jit_trims_whitespace(self):
        self._sign_in(name='  Ayse Yilmaz \n', preferred_username='ayse')
        self.assertEqual(self._stored_name(), 'Ayse Yilmaz')

    def test_blank_name_claim_is_not_stored(self):
        self._sign_in(name='   ', preferred_username='ayse.y')
        self.assertEqual(self._stored_name(), 'ayse.y')

    def test_returning_user_gets_the_real_name_on_the_next_sign_in(self):
        from models import User
        # What the old code left behind: the login name stored as the name.
        self.db.session.add(User('kc-sub-1', 'ayse@example.com', 'ayse@example.com'))
        self.db.session.commit()
        self._sign_in(name='Ayse Yilmaz', preferred_username='ayse@example.com')
        self.assertEqual(self._stored_name(), 'Ayse Yilmaz')

    def test_returning_user_keeps_a_changed_claim_in_sync(self):
        self._sign_in(name='Ayse Yilmaz', preferred_username='ayse@example.com')
        self._sign_in(name='Ayse Demir', preferred_username='ayse@example.com')
        self.assertEqual(self._stored_name(), 'Ayse Demir')


class SyncNameTests(_AppCase):
    def _kc(self, users):
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=users)
        kc.get_user_groups = MagicMock(return_value=[])
        return kc

    def _names(self):
        from models import User
        self.db.session.expire_all()
        return {u.id: u.name for u in self.db.session.query(User).all()}

    def test_new_rows_use_the_same_order_as_a_sign_in(self):
        kc = self._kc([
            {'id': 'k1', 'email': 'a@example.com', 'firstName': ' Ayse ', 'lastName': 'Yilmaz', 'username': 'a@example.com'},
            {'id': 'k2', 'email': 'b@example.com', 'firstName': '', 'lastName': '', 'username': 'bob'},
            {'id': 'k3', 'email': 'c@example.com', 'username': ''},
            {'id': 'k4', 'email': 'd@example.com', 'firstName': 'Dilek', 'username': 'd@example.com'},
        ])
        kc.sync_local_users(self.db.session)
        self.assertEqual(self._names(), {'k1': 'Ayse Yilmaz', 'k2': 'bob', 'k3': 'c@example.com', 'k4': 'Dilek'})

    def test_sync_does_not_rewrite_the_name_of_an_existing_user(self):
        from models import User
        self.db.session.add(User('k1', 'Ayse Demir', 'a@example.com'))
        self.db.session.commit()
        kc = self._kc([{'id': 'k1', 'email': 'a@example.com', 'firstName': 'Ayse', 'lastName': 'Yilmaz'}])
        kc.sync_local_users(self.db.session)
        self.assertEqual(self._names(), {'k1': 'Ayse Demir'})


def _hierarchy(db, name):
    from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest)
    pt = NativeProduct(name=f"Type {name}")
    db.session.add(pt)
    db.session.flush()
    prod = NativeProject(name=name, prod_type_id=pt.id)
    db.session.add(prod)
    db.session.flush()
    env = NativeEnvironment(name="dev", product_id=prod.id)
    db.session.add(env)
    db.session.flush()
    tool = NativeScanTool(name="Trivy Scan")
    db.session.add(tool)
    db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    return prod, test


def _finding(db, test_id, title):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity="High", date=date.today(), risk_level="medium")
    db.session.add(f)
    db.session.flush()
    return f


class SameNameDifferentPeopleTests(_AppCase):
    """Two people called "Ahmet Yilmaz". Their n_app_user rows differ by e-mail only."""

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeAppUser, NativeProjectMember
        from services.findings_service import FindingsService
        self.dojo = FindingsService(self.db.session)

        self.a = User('ua', 'Ahmet Yilmaz', 'ahmet.a@example.com')
        self.b = User('ub', 'Ahmet Yilmaz', 'ahmet.b@example.com')
        self.requester = User('ur', 'Requester', 'requester@example.com')
        for u in (self.a, self.b, self.requester):
            u.role = 'user'
            self.db.session.add(u)
        self.db.session.flush()
        # A already has a native row whose username holds the old display name; B has none yet.
        self.native_a = NativeAppUser(email='ahmet.a@example.com', username='Ahmet Yilmaz',
                                      first_name='Ahmet', last_name='Yilmaz')
        self.native_req = NativeAppUser(email='requester@example.com', username='requester',
                                        first_name='Req', last_name='')
        self.db.session.add_all([self.native_a, self.native_req])
        self.db.session.commit()

        self.prod, self.test = _hierarchy(self.db, 'Prod KC02')
        self.db.session.add(NativeProjectMember(product_id=self.prod.id, user_id='ur', access_level='developer'))
        self.db.session.add(NativeProjectMember(product_id=self.prod.id, user_id='ub', access_level='maintainer'))
        self.db.session.commit()

    def _native(self, email):
        from models.native import NativeAppUser
        return self.db.session.query(NativeAppUser).filter_by(email=email).one()

    def _authors(self, finding_id):
        from models.native import NativeNote
        self.db.session.expire_all()
        return [n.author_id for n in self.db.session.query(NativeNote).filter_by(finding_id=finding_id)]

    def test_status_change_is_attributed_to_the_right_person(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import system_actor
        f = _finding(self.db, self.test.id, 'status')
        self.db.session.commit()

        ok, err = transition_finding_status(
            self.db.session, f.id, 'false_p', True, actor=system_actor('test'),
            actor_email=self.b.email, actor_name=self.b.name, reason='not reachable',
            dojo_service=self.dojo, commit=True)
        self.assertTrue(ok, err)

        native_b = self._native('ahmet.b@example.com')
        self.assertNotEqual(native_b.id, self.native_a.id)
        self.assertEqual(self._authors(f.id), [native_b.id])
        # A new row carries a stable key, not the display name, and the real name.
        self.assertEqual(native_b.username, 'ahmet.b@example.com')
        self.assertEqual((native_b.first_name, native_b.last_name), ('Ahmet', 'Yilmaz'))

    def test_status_change_without_a_dojo_service_creates_a_row_by_email(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import system_actor
        f = _finding(self.db, self.test.id, 'status2')
        self.db.session.commit()
        ok, err = transition_finding_status(
            self.db.session, f.id, 'false_p', True, actor=system_actor('test'),
            actor_email=self.b.email, actor_name=self.b.name, reason='r', commit=True)
        self.assertTrue(ok, err)
        self.assertEqual(self._authors(f.id), [self._native('ahmet.b@example.com').id])

    def test_existing_row_with_an_old_display_name_username_resolves_by_email(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import system_actor
        f = _finding(self.db, self.test.id, 'status3')
        self.db.session.commit()
        ok, err = transition_finding_status(
            self.db.session, f.id, 'false_p', True, actor=system_actor('test'),
            actor_email='AHMET.A@example.com', actor_name='Somebody Else', reason='r',
            dojo_service=self.dojo, commit=True)
        self.assertTrue(ok, err)
        self.assertEqual(self._authors(f.id), [self.native_a.id])

    def test_notes_and_native_ids_follow_the_email(self):
        f = _finding(self.db, self.test.id, 'note')
        self.db.session.commit()

        id_b = self.dojo.resolve_auth_user_id(self.b.email, display_name=self.b.name)
        id_a = self.dojo.resolve_auth_user_id(self.a.email, display_name=self.a.name)
        self.assertEqual(id_a, self.native_a.id)
        self.assertNotEqual(id_b, id_a)
        self.assertTrue(self.dojo.add_finding_note(f.id, 'from B', id_b))
        self.assertEqual(self._authors(f.id), [id_b])

        # The config-route family (uploads, requests) uses resolve_native_user_id.
        self.assertEqual(self.dojo.resolve_native_user_id(self.b.email, display_name=self.b.name), id_b)
        self.assertEqual(self.dojo.resolve_native_user_id(self.a.email, display_name=self.a.name), id_a)
        # Asking again never creates a second row.
        self.assertEqual(self.dojo.resolve_auth_user_id(self.b.email, display_name=self.b.name), id_b)
        from models.native import NativeAppUser
        self.assertEqual(self.db.session.query(NativeAppUser).filter_by(email=self.b.email).count(), 1)

    def test_username_is_never_a_way_in(self):
        # A caller passing somebody else's username with a new e-mail must get a new row.
        new_id = self.dojo.resolve_auth_user_id('new.person@example.com', 'Ahmet Yilmaz')
        self.assertNotEqual(new_id, self.native_a.id)

    def test_system_identity_is_still_stable(self):
        first = self.dojo.resolve_auth_user_id('ai-review@secops.local', 'AI-Review-Bot')
        self.assertEqual(self.dojo.resolve_auth_user_id('ai-review@secops.local', 'AI-Review-Bot'), first)

    def test_risk_acceptance_approval_note_is_attributed_to_the_approver(self):
        from services.risk_approval_service import approve_request, create_pending_request
        f = _finding(self.db, self.test.id, 'ra')
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo, [f.id], name='RA', proof='p')
        self.assertIsNotNone(ra)

        ok, reason = approve_request(self.db.session, ra.id, self.b, self.dojo, app=None)
        self.assertTrue(ok, reason)

        native_b = self._native('ahmet.b@example.com')
        self.assertNotEqual(native_b.id, self.native_a.id)
        self.assertIn(native_b.id, self._authors(f.id))
        self.assertNotIn(self.native_a.id, self._authors(f.id))

    def test_review_queue_owner_lookup_is_email_only(self):
        from routes.dashboard import _native_user_id
        self.assertEqual(_native_user_id(self.a), self.native_a.id)
        self.assertIsNone(_native_user_id(self.b))  # no row yet, and the lookup never creates one
        self.assertIsNone(_native_user_id(MagicMock(email=None, name='Ahmet Yilmaz')))


if __name__ == '__main__':
    unittest.main()
