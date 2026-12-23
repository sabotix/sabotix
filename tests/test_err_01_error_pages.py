"""ERR-01: our own 404, 403 and 500 pages (internal plan ERR-01).

- Each is a "finding card" in the app's language, localised, from local assets.
- The 404 body never depends on the request: two unknown addresses, a project or
  a finding that does not exist, and an excluded project seen without access all
  answer byte-identical bodies (MT-08 compares them). The one exception is the
  excluded project's policy note for someone who already has access to it.
- The 500 page stands alone: no base.html, no database, no current_user; it
  shows a logged reference and never the exception's text, and falls back to
  plain text if it cannot render.
- API, `.json`, XHR and JSON-accepting requests get JSON, not a page.
"""
import os
import re
import unittest
from unittest.mock import patch

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ERROR_TEMPLATES = ('templates/errors/404.html', 'templates/errors/403.html', 'templates/errors/500.html',
                   'templates/errors/_card.html')
REFERENCE = re.compile(r'data-error-reference="([0-9a-f]{12})"')


class _ErrorPagesTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from flask import abort
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None

        def forbidden():
            abort(403)

        def boom():
            raise RuntimeError('ERR01-SECRET-DETAIL select * from n_finding')

        self.app.add_url_rule('/__err01/forbidden', 'err01_forbidden', forbidden)
        self.app.add_url_rule('/__err01/boom', 'err01_boom', boom)
        self.app.add_url_rule('/api/v1/__err01/boom', 'err01_api_boom', boom)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import User, db
        self.db = db
        self.admin = self.user('err01admin', 'admin')
        self.member = self.user('err01user', 'user')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def user(self, uid, role, locale=None):
        from models import User
        user = User(id=uid, name=uid, email=f'{uid}@example.test')
        user.role = role
        user.locale = locale
        self.db.session.add(user)
        self.db.session.commit()
        return user

    def client(self, user=None):
        client = self.app.test_client()
        if user is not None:
            with client.session_transaction() as sess:
                sess['_user_id'] = user.id
                sess['_fresh'] = True
        return client


class ErrorPageTest(_ErrorPagesTest):

    def test_404_is_our_page(self):
        res = self.client(self.member).get('/no/such/page')
        self.assertEqual(res.status_code, 404)
        html = res.get_data(as_text=True)
        self.assertIn('This page is a false positive.', html)
        self.assertIn('SEC-404', html)
        self.assertIn('Cannot reproduce', html)
        self.assertIn('<html lang="en"', html)

    def test_403_is_our_page(self):
        res = self.client(self.member).get('/__err01/forbidden')
        self.assertEqual(res.status_code, 403)
        html = res.get_data(as_text=True)
        self.assertIn('Least privilege, working as intended.', html)
        self.assertIn('SEC-403', html)

    def test_the_pages_speak_turkish(self):
        turk = self.user('err01tr', 'user', locale='tr')
        client = self.client(turk)
        page_404 = client.get('/no/such/page').get_data(as_text=True)
        self.assertIn('Bu sayfa bir yanlış pozitif.', page_404)
        self.assertIn('<html lang="tr"', page_404)
        self.assertIn('En az yetki ilkesi iş başında.', client.get('/__err01/forbidden').get_data(as_text=True))

    def test_an_unknown_address_is_not_echoed_and_two_answer_the_same(self):
        client = self.client(self.member)
        first = client.get('/unknown-err01-alpha?id=4242')
        second = client.get('/unknown-err01-beta/99')
        self.assertEqual(first.data, second.data)
        self.assertNotIn(b'err01-alpha', first.data)
        self.assertNotIn(b'4242', first.data)
        self.assertNotIn(b'csrf', first.data.lower())


class ServerErrorTest(_ErrorPagesTest):

    def setUp(self):
        super().setUp()
        # Production behaviour: an uncaught exception becomes a 500, not a test failure.
        self.app.config['PROPAGATE_EXCEPTIONS'] = False

    def test_500_shows_a_logged_reference_and_never_the_exception(self):
        with self.assertLogs('utils.errors', level='ERROR') as logs:
            res = self.client(self.member).get('/__err01/boom')
        self.assertEqual(res.status_code, 500)
        html = res.get_data(as_text=True)
        self.assertIn('Critical finding. Ours, not yours.', html)
        self.assertNotIn('ERR01-SECRET-DETAIL', html)
        self.assertNotIn('n_finding', html)
        reference = REFERENCE.search(html).group(1)
        logged = '\n'.join(logs.output)
        self.assertIn(reference, logged)
        self.assertIn('ERR01-SECRET-DETAIL', logged)

    def test_500_renders_when_the_branding_cannot_be_read(self):
        from services.branding_service import DEFAULT_SITE_NAME
        with patch('services.branding_service.BrandingService.get_site_name', side_effect=RuntimeError('db down')), \
                self.assertLogs('utils.errors', level='ERROR'):
            res = self.client(self.member).get('/__err01/boom')
        self.assertEqual(res.status_code, 500)
        html = res.get_data(as_text=True)
        self.assertIn('Critical finding. Ours, not yours.', html)
        self.assertIn(DEFAULT_SITE_NAME, html)

    def test_500_falls_back_to_plain_text_when_the_page_cannot_render(self):
        with patch('routes.errors._render_card', side_effect=RuntimeError('template broke')), \
                self.assertLogs('utils.errors', level='ERROR') as logs:
            res = self.client(self.member).get('/__err01/boom')
        self.assertEqual(res.status_code, 500)
        self.assertTrue(res.content_type.startswith('text/plain'))
        body = res.get_data(as_text=True)
        self.assertNotIn('ERR01-SECRET-DETAIL', body)
        reference = re.search(r'([0-9a-f]{12})', body).group(1)
        self.assertIn(reference, '\n'.join(logs.output))


class JsonClientTest(_ErrorPagesTest):

    def setUp(self):
        super().setUp()
        self.app.config['PROPAGATE_EXCEPTIONS'] = False

    def test_api_and_json_clients_get_json(self):
        client = self.client(self.member)
        for path, headers in (('/api/v1/no-such-route', {}), ('/no/such/page', {'X-Requested-With': 'XMLHttpRequest'}),
                              ('/no/such/page', {'Accept': 'application/json'}), ('/scans/999999/status.json', {})):
            with self.subTest(path=path, headers=headers):
                res = client.get(path, headers=headers)
                self.assertEqual(res.status_code, 404)
                self.assertEqual(res.get_json(), {'error': 'not_found'})

    def test_a_json_500_carries_the_reference_only(self):
        with self.assertLogs('utils.errors', level='ERROR') as logs:
            res = self.client(self.member).get('/api/v1/__err01/boom')
        self.assertEqual(res.status_code, 500)
        body = res.get_json()
        self.assertEqual(body['error'], 'internal_error')
        self.assertRegex(body['reference'], r'^[0-9a-f]{12}$')
        self.assertNotIn('ERR01-SECRET-DETAIL', res.get_data(as_text=True))
        self.assertIn(body['reference'], '\n'.join(logs.output))

    def test_a_browser_still_gets_the_page(self):
        res = self.client(self.member).get('/no/such/page', headers={'Accept': 'text/html,application/xhtml+xml,*/*'})
        self.assertIn('text/html', res.content_type)


class ProjectNotFoundTest(_ErrorPagesTest):
    """routes/projects.py rendered 404.html with the id ("Project ID 12 not found")."""

    def test_a_missing_project_or_finding_is_the_generic_404(self):
        client = self.client(self.admin)
        unknown = client.get('/no/such/page').data
        for path in ('/project/987654', '/finding/987654'):
            with self.subTest(path=path):
                res = client.get(path)
                self.assertEqual(res.status_code, 404)
                self.assertEqual(res.data, unknown)
                self.assertNotIn(b'987654', res.data)


class TemplateHygieneTest(unittest.TestCase):

    def read(self, name):
        with open(os.path.join(ROOT, name), encoding='utf-8') as fh:
            return fh.read()

    def test_local_assets_and_no_inline_script(self):
        for name in ERROR_TEMPLATES:
            with self.subTest(template=name):
                source = self.read(name)
                self.assertIsNone(re.search(r'(?:src|href)="(?:https?:)?//', source), 'an external URL')
                self.assertIsNone(re.search(r'<script(?![^>]*\bsrc=)[^>]*>', source), 'an inline script')
                self.assertIsNone(re.search(r'\son[a-z]+="', source), 'an inline event handler')

    def test_every_icon_is_in_the_sprite(self):
        sprite = self.read('static/icons/lucide.svg')
        for name in ERROR_TEMPLATES:
            for icon in re.findall(r"icon\('([a-z0-9-]+)'", self.read(name)):
                with self.subTest(template=name, icon=icon):
                    self.assertIn(f'id="{icon}"', sprite)

    def test_the_old_template_is_gone(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, 'templates', '404.html')))


if __name__ == '__main__':
    unittest.main()
