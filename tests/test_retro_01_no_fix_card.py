"""RETRO-01 part 4 (organizer decision A): No-Fix is shown on the Retroactive actions page, not run by it.

No-Fix already goes over existing findings every night and has its own "run now" (the No-Fix page's claimed
sweep). Its decision is a live registry answer and its check commits and claims on its own, so it is not a kind:
the page shows its queue health -- read by the same function the No-Fix page uses -- says the check needs the
registries, and links to the No-Fix page to run it.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support


class RetroNoFixCardTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            admin = User(id='rnf_admin', name='rnf_admin', email='rnf_admin@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            portfolio = NativeProduct(name='RetroNoFixPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='retronofix-service', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Trivy Scan')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_no_fix_auto_ra'))
            conn.execute(text('DELETE FROM n_finding'))
        from models.native import NativeFinding
        for n in range(3):
            db.session.add(NativeFinding(test_id=self.test_id, title=f'lodash {n}', severity='High',
                                         date=date.today(), active=True, false_p=False, duplicate=False,
                                         out_of_scope=False, risk_accepted=False))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _page(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'rnf_admin'
            sess['_fresh'] = True
        response = client.get('/config/retroactive-actions/')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_one_reader_for_the_queue_health(self):
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary, get_no_fix_queue_health
        health = get_no_fix_queue_health(self.db.session)
        self.assertEqual(health['untracked_active_findings'], 3)
        self.assertEqual(health, get_no_fix_auto_ra_summary(self.db.session)['queue_health'])

    def test_the_page_shows_no_fix_and_links_to_its_sweep(self):
        body = self._page()
        self.assertIn('data-retro-card="no_fix"', body)
        self.assertIn('data-no-fix-untracked="3"', body)
        self.assertIn('href="/config/no-fix-auto-ra"', body)
        self.assertIn('needs the package registries', body)

    def test_it_is_not_a_retro_kind(self):
        from services import retro_service
        self.assertNotIn('no_fix', {kind.key for kind in retro_service.kinds()})
        self.assertNotIn('data-retro-kind="no_fix"', self._page())


if __name__ == '__main__':
    unittest.main()
