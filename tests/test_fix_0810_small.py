"""0.8.10 small fixes: the coverage page's `partial` state, the leaderboard highlight, one concurrency default."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class CoveragePartialTest(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        db.create_all()
        admin = User(id='f810-admin', name='Admin', email='admin@f810.test')
        admin.role, admin.locale = 'admin', 'en'
        admin.whats_new_dismissed_version = '99.0.0'
        db.session.add(admin)
        db.session.commit()
        self.addCleanup(db.session.remove)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'f810-admin'
            sess['_fresh'] = True

    def _page(self, status):
        from services.coverage_service import CATEGORIES
        matrix = [{
            'id': 1, 'project_id': 1, 'name': 'mixed-project', 'categories': {}, 'tools': [],
            'category_status': {cat: {'status': status, 'last_success_at': None, 'last_attempt_at': None,
                                      'last_attempt_status': None, 'latest_failed': False}
                                for cat in CATEGORIES},
        }]
        with mock.patch('services.coverage_service.get_scan_coverage_matrix', return_value=matrix):
            resp = self.client.get('/config/scan-coverage')
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def test_partial_status_has_its_own_label_not_n_a(self):
        html = self._page('partial')
        self.assertIn('Partial', html)
        self.assertIn('Some environments of this project are not in the same state', html)
        row = html[html.index('mixed-project'):]
        row = row[:row.index('</tr>')]
        self.assertNotIn('N/A', row)
        self.assertIn('<span>Partial</span>', row)       # the shared chip (COV-UX-01)

    def test_unknown_status_still_reads_n_a(self):
        html = self._page('not_applicable')
        row = html[html.index('mixed-project'):]
        self.assertIn('N/A', row[:row.index('</tr>')])


class LeaderboardHighlightTest(unittest.TestCase):
    def test_highlight_describes_people_not_teams(self):
        from services.whats_new import HIGHLIGHTS
        item = next(h for h in HIGHLIGHTS if h.key == 'leaderboard')
        text = f'{item.title} {item.body}'.lower()
        self.assertNotIn('each team', text)
        self.assertNotIn('the teams', text)
        self.assertIn('people', text)


class ConcurrencyDefaultTest(unittest.TestCase):
    def test_one_default_everywhere(self):
        from routes.config import SETTINGS_META, SETTINGS_SHOWN_DEFAULTS
        from services import ai_review_jobs
        default = ai_review_jobs.DEFAULT_MAX_CONCURRENT_JOBS
        self.assertEqual(SETTINGS_SHOWN_DEFAULTS['AI_REVIEW_MAX_CONCURRENT_JOBS'], str(default))
        help_text = next(str(row[1]) for row in SETTINGS_META if row[0] == 'AI_REVIEW_MAX_CONCURRENT_JOBS')
        self.assertIn(f'default: {default};', help_text)


if __name__ == '__main__':
    unittest.main()
