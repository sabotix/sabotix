"""The Renovate page's "Projects by Stale MRs" panel lists every project with its open MR count and oldest MR's age.

The redesign of 2026-08-29 rewrote the panel to read `project_stats` rows (slug, count, max_age_days,
max_age_str), but the route never passed them: the panel showed "No Stale MRs" whatever the MRs were.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


def _mr(path, age, title):
    return {'project_path': path, 'project_name': path.split('/')[-1], 'age_days': age, 'title': title,
            'web_url': f'https://gitlab.example/{path}/-/merge_requests/1'}


class RenovateProjectStatsTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        db.create_all()
        admin = User(id="admin_renovate_stats", name="Admin", email="admin_renovate_stats@test.com")
        admin.role = "admin"
        db.session.add(admin)
        db.session.commit()
        self.app.config["SETTINGS_SERVICE"].set("RENOVATE_REFRESH_ENABLED", "1")
        from routes.renovate import RENOVATE_CACHE_KEY
        self.app.config["CACHE"].set(RENOVATE_CACHE_KEY, {
            'mrs': [_mr('grp/alpha', 3, 'Update a'), _mr('grp/alpha', 40, 'Update b'), _mr('grp/beta', 10, 'Update c')],
            'projects': ['grp/alpha', 'grp/beta'],
            'last_update': '2026-09-30T00:00:00+00:00',
        }, timeout=60)
        self.cache_key = RENOVATE_CACHE_KEY

    def tearDown(self):
        self.app.config["CACHE"].delete(self.cache_key)
        self.db.session.remove()
        self.ctx.pop()

    def _panel_rows(self):
        with self.app.test_client() as client:
            with client.session_transaction() as sess:
                sess["_user_id"] = "admin_renovate_stats"
                sess["_fresh"] = True
            body = client.get("/renovate").get_data(as_text=True)
        rows = re.findall(r'<tr class="project-row[^"]*"[^>]*data-slug="([^"]+)"[^>]*>(.*?)</tr>', body, re.S)
        return [(slug, [re.sub(r'<[^>]+>', '', c).strip() for c in re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)])
                for slug, row in rows], body

    def test_every_project_has_a_row_with_count_and_oldest_age(self):
        rows, body = self._panel_rows()
        self.assertNotIn('No Stale MRs', body)
        self.assertEqual(rows, [
            ('grp-alpha', ['grp-alpha', '2', '1 month']),   # a 40-day MR: critical, so first
            ('grp-beta', ['grp-beta', '1', '1 week']),
        ])


if __name__ == "__main__":
    unittest.main()
