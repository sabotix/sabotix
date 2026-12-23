"""UX loose ends: the no-fix auto-RA page has no inline style, and creating a team opens the new team's page.

The first class reads the template and the stylesheet as text. The second posts to /teams as an admin, a sec_admin and a
person without either role, and checks where each lands and what is stored.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
NO_FIX_TEMPLATE = ROOT / 'templates' / 'config' / 'no_fix_auto_ra_dashboard.html'
COMPONENTS_CSS = ROOT / 'static' / 'css' / 'components.css'

#: Inline styles the page must keep, each with its reason. None today.
KEPT_INLINE_STYLES = ()


class NoFixPageSourceTest(unittest.TestCase):

    def test_no_inline_style_is_left_apart_from_the_kept_ones(self):
        html = NO_FIX_TEMPLATE.read_text(encoding='utf-8')
        found = re.findall(r'\sstyle="[^"]*"', html)
        self.assertEqual(sorted(found), sorted(KEPT_INLINE_STYLES))

    def test_every_class_that_replaced_a_style_is_defined_with_its_old_size(self):
        html = NO_FIX_TEMPLATE.read_text(encoding='utf-8')
        css = COMPONENTS_CSS.read_text(encoding='utf-8')
        used = set(re.findall(r'\bfs-rem-\d+\b', html))
        self.assertEqual(used, {'fs-rem-65', 'fs-rem-70', 'fs-rem-75', 'fs-rem-85'})
        for name, size in (('fs-rem-65', '0.65rem'), ('fs-rem-70', '0.7rem'),
                           ('fs-rem-75', '0.75rem'), ('fs-rem-85', '0.85rem')):
            self.assertRegex(css, r'\.%s\s*\{\s*font-size:\s*%s;\s*\}' % (name, re.escape(size)))

    def test_no_raw_hex_colour_in_the_new_css_block(self):
        css = COMPONENTS_CSS.read_text(encoding='utf-8')
        block = css.split('/* UX-LE:', 1)[1].split('.border-line', 1)[0]
        self.assertIsNone(re.search(r'#[0-9a-fA-F]{3,8}\b', block))


class TeamCreateTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.app.config['GITLAB_SERVICE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        self.users = {}
        for role in ('admin', 'sec_admin', 'viewer'):
            user = User(id='uxle-' + role, name='Uxle ' + role, email='uxle-%s@test.com' % role)
            user.role, user.locale = role, 'en'
            db.session.add(user)
            self.users[role] = user
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def login(self, role):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.users[role].id
            sess['_fresh'] = True

    def team(self, name):
        from models import NativeTeam
        return self.db.session.query(NativeTeam).filter_by(name=name).first()

    def test_admin_create_redirects_to_the_new_team_page(self):
        self.login('admin')
        resp = self.client.post('/teams', data={'name': 'Uxle Team', 'description': 'd'})
        team = self.team('Uxle Team')
        self.assertIsNotNone(team)
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith('/teams/%s' % team.id), resp.headers['Location'])

    def test_the_team_page_opens_with_the_success_flash(self):
        self.login('sec_admin')
        resp = self.client.post('/teams', data={'name': 'Uxle Sec Team'}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('Team created successfully.', html)
        self.assertIn('Uxle Sec Team', html)

    def test_a_refused_create_stays_on_the_list(self):
        self.login('admin')
        self.client.post('/teams', data={'name': 'Uxle Dup'})
        resp = self.client.post('/teams', data={'name': 'Uxle Dup'})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith('/teams'), resp.headers['Location'])
        resp = self.client.post('/teams', data={'name': '  '})
        self.assertTrue(resp.headers['Location'].endswith('/teams'), resp.headers['Location'])

    def test_a_person_without_the_role_is_refused_and_nothing_is_stored(self):
        self.login('viewer')
        resp = self.client.post('/teams', data={'name': 'Uxle Refused'})
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(resp.headers['Location'].endswith('/teams'))
        self.assertNotIn('/teams/', resp.headers['Location'])
        self.assertIsNone(self.team('Uxle Refused'))


if __name__ == '__main__':
    unittest.main()
