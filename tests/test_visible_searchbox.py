import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from app import create_app
from models import db, User
from services.migration_service import run_migrations

from tests import pg_support


class TestVisibleSearchbox(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        run_migrations(self.app)

        self.admin = User(id="admin-user-1", name="Admin User", email="admin@example.com")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def test_searchbox_rendered_on_multiple_pages(self):
        self._login()
        pages = [
            '/',
            '/findings',
            '/config/products',
            '/metrics/posture',
            '/config/rules',
        ]
        for url in pages:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200, f"Page {url} failed with {res.status_code}")
            html = res.get_data(as_text=True)

            # Global Search input container and input element
            self.assertIn('id="globalSearchInput"', html, f"globalSearchInput missing on {url}")
            self.assertIn('id="globalSearchResults"', html, f"globalSearchResults missing on {url}")
            self.assertIn('placeholder="Search projects, packages, developers, #finding…"', html, f"placeholder missing on {url}")
            self.assertIn('global-search-bar', html, f"global-search-bar class missing on {url}")
            self.assertIn('no-print', html, f"no-print class missing on {url}")

            # Cmd+K palette modal retained
            self.assertIn('id="cmdPaletteModal"', html, f"cmdPaletteModal missing on {url}")
            self.assertIn('id="cmdSearchInput"', html, f"cmdSearchInput missing on {url}")
            self.assertIn('id="cmdResults"', html, f"cmdResults missing on {url}")

            # Shared JS bundle loaded on page
            self.assertIn("js/secops.js", html, f"secops.js missing on {url}")

        # Verify JS functions & group headers in consolidated secops.js
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "secops.js")) as fh:
            js_content = fh.read()
        self.assertIn('performGlobalSearch', js_content)
        self.assertIn('renderSearchResults', js_content)
        self.assertIn('setupSearchInput', js_content)
        # Group headers come from the message catalog (I18N-06): SecOps.t('search.products') etc.
        for group in ('products', 'projects', 'people', 'findings'):
            self.assertIn(f"t('search.{group}')", js_content)
        self.assertIn('portfolio', js_content)

    def test_searchbox_contains_keyboard_shortcut_hint(self):
        self._login()
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('Ctrl', html)
        self.assertIn('K', html)
        self.assertIn('cmd-shortcut-hint', html)

    def test_searchbox_rendered_for_standard_user(self):
        user = User(id="std-user-1", name="Dev User", email="dev@example.com")
        user.role = "user"
        db.session.add(user)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

        res = self.client.get('/findings')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('id="globalSearchInput"', html)
        self.assertIn('id="globalSearchResults"', html)

    def test_topbar_month_selector_renders_and_preserves_query_params(self):
        self._login()
        res = self.client.get('/findings?severity=Critical&status=active')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn('id="topbarMonthForm"', html)
        self.assertIn('name="month"', html)
        self.assertIn('name="severity" value="Critical"', html)
        self.assertIn('name="status" value="active"', html)

    def test_topbar_breadcrumbs_derived_from_page_title(self):
        self._login()
        pages = [
            ('/', 'Projects'),
            ('/findings', 'Findings Workbench'),
            ('/config/products', 'Project management'),
            ('/metrics/posture', 'Security Posture'),
            ('/teams', 'Team management'),
        ]
        for url, expected_crumb in pages:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200, f"Failed on {url}")
            html = res.get_data(as_text=True)
            self.assertIn('topbar-breadcrumb', html)
            self.assertIn(expected_crumb, html, f"Breadcrumb text '{expected_crumb}' not found on {url}")

    def test_single_mobile_nav_toggle_button(self):
        self._login()
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertEqual(html.count('class="mobile-nav-toggle'), 1)


if __name__ == '__main__':
    unittest.main()

