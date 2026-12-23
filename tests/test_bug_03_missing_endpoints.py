"""BUG-03: marking a finding that does not exist as false positive was a 500.

`mark_finding_false_positive` answered a missing finding with
`redirect(url_for('projects.projects_list'))`, an endpoint that does not exist,
so `url_for` raised `BuildError` and the user got a 500 instead of the flash.
Admins and sec_admins reach the view without the access decorator's lookup, so
for them it was the only answer.

The second test reads every literal endpoint name handed to `url_for` (and to
the sidebar's `nav_url` / `metrics_url`) in routes/ and templates/ and checks
the application has it: a name that is not an endpoint is a 500 waiting for its
branch to run.
"""
import os
import re
import unittest

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENDPOINT_CALL = re.compile(r"""\b(?:url_for|nav_url|metrics_url)\(\s*['"]([A-Za-z_][\w.]*)['"]""")


def endpoint_literals():
    """{(endpoint, 'file:line')} of every literal endpoint in routes/, templates/ and app.py."""
    found = set()
    paths = [os.path.join(ROOT, 'app.py')]
    for top in ('routes', 'templates'):
        for directory, _dirs, files in os.walk(os.path.join(ROOT, top)):
            paths += [os.path.join(directory, f) for f in files if f.endswith(('.py', '.html'))]
    for path in paths:
        with open(path, encoding='utf-8') as fh:
            for number, line in enumerate(fh, 1):
                for name in ENDPOINT_CALL.findall(line):
                    found.add((name, f'{os.path.relpath(path, ROOT)}:{number}'))
    return found


class Bug03Test(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import User, db
        self.db = db
        admin = User(id='bug03admin', name='Admin', email='bug03admin@example.test')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_a_missing_finding_is_a_flash_not_a_500(self):
        res = self.client.post('/finding/987654/false-positive', data={'justification': 'not real'})
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers['Location'].endswith('/'), res.headers['Location'])
        with self.client.session_transaction() as sess:
            self.assertIn(('danger', 'Finding not found.'), sess.get('_flashes', []))

    def test_every_literal_endpoint_exists(self):
        endpoints = set(self.app.view_functions)
        missing = sorted(f'{where}: {name}' for name, where in endpoint_literals() if name not in endpoints)
        self.assertEqual(missing, [])


if __name__ == '__main__':
    unittest.main()
