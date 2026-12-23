"""A deactivated person's API tokens: the Users page warns and offers revocation (owner decision 2026-10-18).

- The Users page lists the active tokens of deactivated people (by `created_by_email`, case-insensitive): not revoked
  ones, not a live person's, not a system token; deactivating a person revokes nothing and flashes the count.
- "Revoke all" revokes exactly those tokens, one audit row each with the acting human; nothing without the click; a
  person who is not deactivated, a manager and a user can do nothing; a failed audit write rolls everything back and
  no exception text reaches the page; per-token revoke returns to the Users page (same-site `next` only).
- The API Tokens page marks active tokens whose creator is deactivated.
"""
import os
import unittest
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


class DeactivatedCreatorTokensTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        for uid, name, email, role in (
                ('adm', 'Alice Admin', 'alice@example.com', 'admin'),
                ('sec', 'Sam Sec', 'sam@example.com', 'sec_admin'),
                ('mgr', 'Mia Manager', 'mia@example.com', 'manager'),
                ('usr', 'Uma User', 'uma@example.com', 'user'),
                ('gone', 'Gina Gone', 'Gina.Gone@Example.com', 'deactivated'),
                ('gone2', 'Gus Gone', 'gus@example.com', 'deactivated'),
                ('live', 'Lee Live', 'lee@example.com', 'sec_admin')):
            user = User(id=uid, name=name, email=email)
            user.role = role
            user.locale = 'en'
            db.session.add(user)
        db.session.commit()
        self.gone_tokens = [self._token('gone-import', 'gina.gone@example.com'),
                            self._token('gone-gate', 'GINA.GONE@EXAMPLE.COM', scopes='read,gate')]
        self.revoked = self._token('gone-old', 'gina.gone@example.com', active=False)
        self.gus_token = self._token('gus-token', 'gus@example.com')
        self.live_token = self._token('lee-token', 'lee@example.com')
        self.system_token = self._token('system-token', None)
        self.client = self.app.test_client()
        self._login('adm')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, uid, client=None):
        client = client or self.client
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def _token(self, name, email, scopes='read,import', active=True):
        from services.api_token_service import generate_api_token, revoke_api_token
        token, _raw = generate_api_token(name=name, scopes=scopes, created_by_email=email, all_projects=True)
        if not active:
            revoke_api_token(token.id)
        return token.id

    def _active(self, token_id):
        from models import ApiToken
        self.db.session.expire_all()
        return self.db.session.get(ApiToken, token_id).is_active

    def _audit(self, action='revoke_api_token'):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def _page(self, path='/config/users'):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    # -- the warning ---------------------------------------------------------------------------------------------

    def test_the_users_page_lists_the_active_tokens_of_deactivated_creators_only(self):
        html = self._page()
        self.assertIn('data-deactivated-creator-tokens', html)
        self.assertIn('data-deactivated-creator="gone"', html)
        self.assertIn('data-deactivated-creator="gone2"', html)
        for token_id in self.gone_tokens + [self.gus_token]:
            self.assertIn(f'data-deactivated-token="{token_id}"', html)
        for token_id in (self.revoked, self.live_token, self.system_token):
            self.assertNotIn(f'data-deactivated-token="{token_id}"', html)
        self.assertIn('Revoke all (2)', html)
        self.assertIn('Revoke all (1)', html)
        self.assertIn('All projects', html)          # the scope summary is the token page's chips
        self.assertNotIn('sec_live_', html)          # no secret material

    def test_no_card_when_no_deactivated_person_has_an_active_token(self):
        from services.api_token_service import revoke_tokens_of_deactivated_creator
        from models import User
        from utils.audit import human_actor
        actor = human_actor(self.db.session.get(User, 'adm'))
        for uid in ('gone', 'gone2'):
            revoke_tokens_of_deactivated_creator(self.db.session.get(User, uid), actor)
        self.assertNotIn('data-deactivated-creator-tokens', self._page())

    def test_deactivating_revokes_nothing_and_flashes_the_count(self):
        self._token('uma-token', 'UMA@example.com')
        self._token('uma-token-2', 'uma@example.com')
        response = self.client.post('/config/users/usr/role', data={'role': 'deactivated'}, follow_redirects=True)
        text = response.get_data(as_text=True)
        self.assertIn('Uma User created 2 active API tokens, which still work.', text)
        self.assertIn('data-deactivated-creator="usr"', text)
        from models import ApiToken
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(ApiToken).filter(ApiToken.is_active.is_(True)).count(), 7)
        self.assertEqual(self._audit(), [])

    # -- Revoke all ----------------------------------------------------------------------------------------------

    def test_revoke_all_revokes_exactly_that_persons_active_tokens_and_audits_each(self):
        response = self.client.post('/config/users/gone/revoke-tokens', follow_redirects=True)
        self.assertIn('Revoked 2 API tokens created by Gina Gone.', response.get_data(as_text=True))
        for token_id in self.gone_tokens:
            self.assertFalse(self._active(token_id))
        for token_id in (self.gus_token, self.live_token, self.system_token):
            self.assertTrue(self._active(token_id))
        rows = self._audit()
        self.assertEqual(sorted(r.target_id for r in rows), sorted(str(i) for i in self.gone_tokens))
        for row in rows:
            self.assertEqual((row.user_id, row.target_type, row.actor_type), ('adm', 'api_token', 'human'))
            self.assertIn('its creator is deactivated', row.detail)
            self.assertNotIn('@', row.detail)
        from models import ApiToken
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(ApiToken, self.gone_tokens[0]).revoked_at)

    def _nameless(self, uid, role):
        from models import User
        user = User(id=uid, name=None, email=f'{uid}@example.com')
        user.role = role
        user.locale = 'en'
        self.db.session.add(user)
        self.db.session.commit()

    def test_a_person_without_a_name_is_shown_by_e_mail_in_the_revoke_flashes(self):
        self._nameless('nameless', 'deactivated')
        self._token('nameless-token', 'nameless@example.com')
        text = self.client.post('/config/users/nameless/revoke-tokens', follow_redirects=True).get_data(as_text=True)
        self.assertIn('Revoked 1 API token created by nameless@example.com.', text)
        text = self.client.post('/config/users/nameless/revoke-tokens', follow_redirects=True).get_data(as_text=True)
        self.assertIn('nameless@example.com has no active API tokens.', text)
        self.assertNotIn('None has no', text)
        self.assertNotIn('by None', text)

    def test_the_deactivation_warning_names_a_person_without_a_name_by_e_mail(self):
        self._nameless('nameless2', 'user')
        self._token('nameless2-token', 'nameless2@example.com')
        text = self.client.post('/config/users/nameless2/role', data={'role': 'deactivated'},
                                follow_redirects=True).get_data(as_text=True)
        self.assertIn('nameless2@example.com created 1 active API token, which still works.', text)
        self.assertNotIn('None created', text)

    def test_nothing_is_revoked_without_the_click(self):
        self._page()
        self._page('/config/api-tokens')
        for token_id in self.gone_tokens + [self.gus_token]:
            self.assertTrue(self._active(token_id))
        self.assertEqual(self._audit(), [])

    def test_revoke_all_for_a_person_who_is_not_deactivated_revokes_nothing(self):
        response = self.client.post('/config/users/live/revoke-tokens', follow_redirects=True)
        self.assertIn('Only the tokens of a deactivated user can be revoked here.', response.get_data(as_text=True))
        self.assertTrue(self._active(self.live_token))
        self.assertEqual(self._audit(), [])

    def test_sec_admin_may_revoke_all(self):
        self._login('sec')
        self.assertIn('data-deactivated-creator-tokens', self._page())
        self.client.post('/config/users/gone/revoke-tokens')
        self.assertFalse(self._active(self.gone_tokens[0]))
        self.assertEqual({r.user_id for r in self._audit()}, {'sec'})

    def test_a_manager_and_a_user_see_nothing_and_revoke_nothing(self):
        for uid in ('mgr', 'usr'):
            with self.subTest(uid=uid):
                client = self.app.test_client()
                self._login(uid, client)
                page = client.get('/config/users')
                self.assertEqual(page.status_code, 302)
                self.assertNotIn('data-deactivated', page.get_data(as_text=True))
                response = client.post('/config/users/gone/revoke-tokens')
                # A manager's POST is refused by the central read-only guard (403), a user's by the route (302).
                self.assertIn(response.status_code, (302, 403))
                for token_id in self.gone_tokens:
                    self.assertTrue(self._active(token_id))
        self.assertEqual(self._audit(), [])

    def test_a_post_without_a_csrf_token_is_refused(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        response = self.client.post('/config/users/gone/revoke-tokens')
        self.assertEqual(response.status_code, 400)
        self.assertTrue(self._active(self.gone_tokens[0]))

    def test_a_failed_audit_write_rolls_the_revocations_back_and_shows_no_exception_text(self):
        with patch('utils.audit.log_action', side_effect=RuntimeError('secret-boom-detail')):
            response = self.client.post('/config/users/gone/revoke-tokens', follow_redirects=True)
        text = response.get_data(as_text=True)
        self.assertNotIn('secret-boom-detail', text)
        self.assertIn('The API tokens could not be revoked.', text)
        for token_id in self.gone_tokens:
            self.assertTrue(self._active(token_id))

    # -- one token ---------------------------------------------------------------------------------------------

    def test_a_single_revoke_from_the_users_page_returns_there(self):
        response = self.client.post(f'/config/api-tokens/{self.gone_tokens[0]}/revoke',
                                    data={'next': '/config/users'})
        self.assertEqual(response.headers['Location'], '/config/users')
        self.assertFalse(self._active(self.gone_tokens[0]))
        self.assertTrue(self._active(self.gone_tokens[1]))
        self.assertEqual([r.target_id for r in self._audit()], [str(self.gone_tokens[0])])

    def test_a_single_revoke_and_its_audit_row_commit_together(self):
        """A failed audit insert leaves the token active, answers with a fixed message and still honours `next`."""
        with patch('utils.audit.log_action', side_effect=RuntimeError('secret-boom-detail')):
            response = self.client.post(f'/config/api-tokens/{self.gone_tokens[0]}/revoke',
                                        data={'next': '/config/users'}, follow_redirects=True)
        text = response.get_data(as_text=True)
        self.assertNotIn('secret-boom-detail', text)
        self.assertIn('The API token could not be revoked.', text)
        self.assertTrue(self._active(self.gone_tokens[0]))
        self.assertEqual(self._audit(), [])
        response = self.client.post(f'/config/api-tokens/{self.gone_tokens[0]}/revoke', data={'next': '/config/users'})
        self.assertEqual(response.headers['Location'], '/config/users')
        self.assertFalse(self._active(self.gone_tokens[0]))
        rows = self._audit()
        self.assertEqual([r.target_id for r in rows], [str(self.gone_tokens[0])])
        self.assertEqual(rows[0].user_id, 'adm')

    def test_revoking_the_same_token_twice_writes_one_audit_row(self):
        url = f'/config/api-tokens/{self.gone_tokens[0]}/revoke'
        self.client.post(url)
        response = self.client.post(url, follow_redirects=True)
        self.assertIn('API Token not found or already revoked.', response.get_data(as_text=True))
        self.assertEqual([r.target_id for r in self._audit()], [str(self.gone_tokens[0])])

    def test_revoke_all_after_another_administrator_revoked_one_audits_only_its_own(self):
        """The list was read before the other administrator's commit: the conditional UPDATE matches no row for that
        token, so it gets no second audit row and the count is what this call revoked."""
        from models import User
        from services import api_token_service
        from utils.audit import human_actor
        user = self.db.session.get(User, 'gone')
        stale = api_token_service.active_tokens_of_deactivated_creator(user)
        self.assertEqual(sorted(t.id for t in stale), sorted(self.gone_tokens))
        self.assertTrue(api_token_service.revoke_api_token(stale[0].id))
        with patch.object(api_token_service, 'active_tokens_of_deactivated_creator', return_value=stale):
            revoked = api_token_service.revoke_tokens_of_deactivated_creator(user, human_actor(
                self.db.session.get(User, 'adm')))
        self.assertEqual(revoked, 1)
        self.assertEqual([r.target_id for r in self._audit()], [str(stale[1].id)])
        for token_id in self.gone_tokens:
            self.assertFalse(self._active(token_id))

    def test_revoke_all_run_twice_writes_one_row_per_token(self):
        for _ in range(2):
            self.client.post('/config/users/gone/revoke-tokens')
        self.assertEqual(sorted(r.target_id for r in self._audit()), sorted(str(i) for i in self.gone_tokens))

    # -- create (the same pattern on the same page) -------------------------------------------------------------

    def test_a_created_token_and_its_audit_row_commit_together(self):
        from models import ApiToken
        data = {'name': 'audited-new', 'scopes': ['read'], 'all_projects': '1'}
        with patch('utils.audit.log_action', side_effect=RuntimeError('secret-boom-detail')):
            response = self.client.post('/config/api-tokens/create', data=data, follow_redirects=True)
        text = response.get_data(as_text=True)
        self.assertNotIn('secret-boom-detail', text)
        self.assertNotRegex(text, r'sec_live_[0-9a-f]{40}')
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.query(ApiToken).filter_by(name='audited-new').first())
        self.assertEqual(self._audit('create_api_token'), [])
        self.client.post('/config/api-tokens/create', data=data)
        token = self.db.session.query(ApiToken).filter_by(name='audited-new').one()
        rows = self._audit('create_api_token')
        self.assertEqual([(r.target_id, r.user_id) for r in rows], [(str(token.id), 'adm')])

    def test_the_revoke_redirect_ignores_an_outside_next(self):
        for target in ('https://evil.example/x', '//evil.example', '/\\evil.example'):
            with self.subTest(target=target):
                response = self.client.post(f'/config/api-tokens/{self.gus_token}/revoke', data={'next': target})
                self.assertTrue(response.headers['Location'].endswith('/config/api-tokens'))

    # -- the badge ---------------------------------------------------------------------------------------------

    def test_the_tokens_page_marks_active_tokens_whose_creator_is_deactivated(self):
        html = self._page('/config/api-tokens')
        self.assertEqual(html.count('data-creator-deactivated'), 3)
        self.assertIn('Creator deactivated', html)
        self.client.post('/config/users/gone/revoke-tokens')
        html = self._page('/config/api-tokens')
        self.assertEqual(html.count('data-creator-deactivated'), 1)       # only Gus's token is left

    def test_the_badge_is_in_turkish_for_a_turkish_user(self):
        from models import User
        self.db.session.get(User, 'adm').locale = 'tr'
        self.db.session.commit()
        html = self._page('/config/api-tokens')
        self.assertIn('Oluşturan devre dışı', html)
        self.assertNotIn('Creator deactivated', html)
        self.assertIn('Tümünü geri al (2)', self._page())


class WhatsNewEntryTestCase(unittest.TestCase):

    def test_the_entry_is_for_admin_and_sec_admin_and_names_no_clock_time_or_path(self):
        from services.whats_new import ENTRIES
        entries = [e for e in ENTRIES if e.version == '0.8.19' and e.link_endpoint == 'config.users']
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(set(entry.roles), {'admin', 'sec_admin'})
        text = f'{entry.title} {entry.body}'
        self.assertNotIn('/api/', text)
        import re
        self.assertIsNone(re.search(r'\b\d{1,2}[:.]\d{2}\b', text))


if __name__ == '__main__':
    unittest.main()
