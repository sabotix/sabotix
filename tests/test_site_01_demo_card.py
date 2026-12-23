"""SITE-01: the public demo's card asking a visitor for a star and a comment (services/demo_mode.ask_card).

The server decides who is sent it: the demo's shared account, and only when the product names a public repository. When
a browser shows it (after five pages, never again once closed) is static/js/demo_ask.js's, which this does not run.
"""
import os
import unittest
from unittest import mock

from tests import pg_support

VISITOR = 'visitor@example.com'
REPOSITORY = 'https://code.example.com/upstream/dashboard'
COMMENT = 'https://social.example.com/posts/1'
CARD = 'id="demoAsk"'
#: The card, its script and its own address: none of it may reach a page that has no card. (The repository address is
#: also the footer's source link, on every page.)
TRACES = (CARD, 'demo_ask.js', 'data-demo-ask', COMMENT)


class DemoAskCard(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from models import db
            from models.dashboard import User
            for uid, email, role in (('shared', VISITOR, 'manager'), ('admin', 'admin@example.com', 'admin')):
                user = User(uid, uid, email)
                user.role = role
                db.session.add(user)
            db.session.commit()

    def setUp(self):
        for patcher in (
                mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR, 'DEMO_LINKEDIN_URL': COMMENT}),
                # A private tree holds a placeholder here; the public export writes the address.
                mock.patch('services.product_identity.SOURCE_REPOSITORY_URL', REPOSITORY)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def page(self, uid=None, path='/', locale=None):
        client = self.app.test_client()
        if uid:
            with client.session_transaction() as session:
                session['_user_id'] = uid
                session['_fresh'] = True
        if locale:
            client.post('/preferences/locale', data={'locale': locale})
        response = client.get(path)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def card(self, **kwargs):
        text = self.page('shared', **kwargs)
        self.assertIn(CARD, text)
        return text.split(CARD, 1)[1].split('</section>', 1)[0]

    def assertNoCard(self, text):
        self.assertEqual([trace for trace in TRACES if trace in text], [])

    def test_the_shared_account_is_asked_for_a_star_and_a_comment(self):
        card = self.card()
        self.assertIn(f'href="{REPOSITORY}"', card)
        self.assertIn(f'href="{COMMENT}"', card)
        self.assertIn('Star on GitHub', card)
        self.assertIn('Comment on LinkedIn', card)
        self.assertIn('and so does a comment on LinkedIn', card)
        self.assertIn('hidden>', card.split('\n', 1)[0])   # the script decides when it is seen

    def test_without_a_linkedin_address_nothing_speaks_of_linkedin(self):
        for address in ('', 'javascript:alert(1)', 'social.example.com/posts/1'):
            with self.subTest(address=address), mock.patch.dict(os.environ, {'DEMO_LINKEDIN_URL': address}):
                card = self.card()
                self.assertIn(f'href="{REPOSITORY}"', card)
                self.assertIn('a star on GitHub helps a lot. Criticism is welcome too.', card)
                self.assertNotIn('LinkedIn', card)
                self.assertNotIn('javascript:', card)

    def test_it_is_in_turkish_for_a_turkish_visitor(self):
        card = self.card(locale='tr')
        for text in ('Buraya kadar geldiyseniz, teşekkürler.', 'tek kişi geliştiriyor', 'yıldız ver', 'yorum yaz',
                     'aria-label="Kapat"'):
            self.assertIn(text, card)

    def test_no_other_account_is_sent_it(self):
        self.assertNoCard(self.page('admin'))

    def test_the_sign_in_page_has_none(self):
        self.assertNoCard(self.page(path='/auth/login'))

    def test_an_installation_that_is_no_demo_has_none(self):
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': ''}):
            self.assertNoCard(self.page('shared'))

    def test_without_a_public_repository_there_is_no_card(self):
        # Not even where an operator names a source address of their own: the star is asked for the product.
        with mock.patch('services.product_identity.SOURCE_REPOSITORY_URL', ''), \
                mock.patch.dict(os.environ, {'SOURCE_CODE_URL': 'https://git.example.com/our/fork'}):
            self.assertNoCard(self.page('shared'))


if __name__ == '__main__':
    unittest.main()
