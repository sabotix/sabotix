"""FDI-07 follow-ups: findings from the combined acceptance (internal review evidence FDI-07).

B1: a dialog opened from script (the what's-new window) left keyboard focus on <body> in WebKit when it closed. The
behaviour is checked in a real browser by internal review evidence FDI-07;
the test here holds the one handler in place.

B3: the finding page read DASHBOARD_URL from the database on every request, uncached. `get_dashboard_url` (still the
one reader, SET-05) now keeps the value in the app cache, and a save on the settings page clears it with the branding
cache it already clears.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import sql_counter


class DashboardUrlCacheTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import SystemSetting, User, db
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
        self.db = db
        admin = User(id='fdi07f-admin', name='Admin', email='admin@fdi07f.test')
        admin.role = 'admin'
        portfolio = NativeProduct(name='fdi07f-portfolio')
        db.session.add_all([admin, portfolio, SystemSetting(key='DASHBOARD_URL', value='https://old.fdi07f.example')])
        db.session.flush()
        project = NativeProject(name='fdi07f-project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='prod', product_id=project.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title='x', severity='High', date=date.today(), active=True,
                                false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        db.session.add(finding)
        db.session.commit()
        self.finding_id = finding.id
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'fdi07f-admin'
            sess['_fresh'] = True
        # The link is in the issue form, which a configured tracker shows (as in test_set_05_dashboard_url).
        token = patch.dict(os.environ, {'GITLAB_API_TOKEN': 'test-gitlab-token'})
        token.start()
        self.addCleanup(token.stop)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _page(self):
        from sqlalchemy.engine import Engine
        with sql_counter.statements(Engine, kinds=('select',)) as seen:
            html = self.client.get(f'/finding/{self.finding_id}').get_data(as_text=True)
        statements = seen.records
        reads = [p for s, p in statements if 'system_setting' in s and 'DASHBOARD_URL' in str(p)]
        return html, len(statements), len(reads)

    def test_a_warm_finding_page_does_not_read_the_url_from_the_database(self):
        first_html, _first, first_reads = self._page()
        self.assertIn(f'(https://old.fdi07f.example/finding/{self.finding_id})', first_html)
        self.assertEqual(first_reads, 1, 'the first request fills the cache')
        _html, warm, warm_reads = self._page()
        self.assertEqual(warm_reads, 0)
        _html, again, _reads = self._page()
        # An upper bound, not equality: other caches (SimpleCache without Valkey, per-request memoisation) can still
        # settle after the second request, so the exact total varies by environment. What must not happen is that a
        # later request costs more; the claim itself is warm_reads == 0 above.
        self.assertLessEqual(again, warm)

    def test_a_url_changed_on_the_settings_page_shows_on_the_next_page(self):
        self._page()
        res = self.client.post('/config/settings/update', data={
            'DASHBOARD_URL': 'https://new.fdi07f.example', 'active_category': 'application'})
        self.assertIn(res.status_code, (200, 302))
        html, _count, _reads = self._page()
        self.assertIn(f'(https://new.fdi07f.example/finding/{self.finding_id})', html)
        self.assertNotIn('old.fdi07f.example', html)

    def test_an_explicit_settings_object_is_read_as_it_is(self):
        """Background callers (reports) pass their own settings; that read is not cached."""
        from services.settings_service import get_dashboard_url

        class Settings:
            @staticmethod
            def get(key, default=None):
                return 'https://explicit.fdi07f.example'
        self._page()
        self.assertEqual(get_dashboard_url(Settings()), 'https://explicit.fdi07f.example')


class ModalFocusReturnTest(unittest.TestCase):

    def test_one_handler_returns_focus_for_every_dialog(self):
        from pathlib import Path
        js = (Path(__file__).resolve().parent.parent / 'static' / 'js' / 'secops.js').read_text()
        start = js.index('function initModalFocusReturn()')
        body = js[start:js.index('\n}\n', start)]
        self.assertIn("document.addEventListener('show.bs.modal'", body)     # every dialog, not one by id
        self.assertIn("document.addEventListener('hidden.bs.modal'", body)
        self.assertIn("querySelector('main')", body)                           # the fallback when no opener is left
        self.assertIn('\ninitModalFocusReturn();', js)


if __name__ == '__main__':
    unittest.main()
