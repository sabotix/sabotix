"""SET-05 (4): DASHBOARD_URL has one reader, and bulk issue creation uses it.

Before, bulk issue creation (routes/projects.py) read only the value the
environment gave at boot, so a URL set on the settings page never reached the
issues it created; eleven other places spelled out "settings, then boot value"
by hand.
"""
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support
from tests.test_bulk_issue_creation import _make_finding, _make_hierarchy


class FakeSettings:
    def __init__(self, url):
        self.url = url

    def get(self, key, default=None):
        return self.url if key == 'DASHBOARD_URL' else default


class HelperTest(unittest.TestCase):

    def test_source_order(self):
        from flask import Flask
        from services.settings_service import get_dashboard_url
        app = Flask(__name__)
        app.config['DASHBOARD_URL'] = 'https://boot.example'
        with app.app_context():
            self.assertEqual(get_dashboard_url(FakeSettings('https://db.example')), 'https://db.example')
            self.assertEqual(get_dashboard_url(FakeSettings(None)), 'https://boot.example')
            app.config['DASHBOARD_URL'] = ''
            self.assertEqual(get_dashboard_url(FakeSettings(None)), 'http://localhost:5001')
            self.assertEqual(get_dashboard_url(FakeSettings(None), fallback=''), '')


class _DashboardUrlAppCase(unittest.TestCase):
    """An app whose database says https://db.set05.example and whose boot value says env.set05.example."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['DASHBOARD_URL'] = 'https://env.set05.example'
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import SystemSetting, User, db
        from models.native import NativeAppUser
        self.db = db
        user = User(id='user_set05d', name='User SET05D', email='set05d@test.com')
        user.role = 'admin'
        db.session.add(user)
        db.session.add(NativeAppUser(email='set05d@test.com', first_name='U', last_name='S', username='set05d'))
        db.session.add(SystemSetting(key='DASHBOARD_URL', value='https://db.set05.example'))
        db.session.commit()
        token = patch.dict(os.environ, {'GITLAB_API_TOKEN': 'test-gitlab-token'})
        token.start()
        self.addCleanup(token.stop)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()


class BulkIssueDashboardUrlTest(_DashboardUrlAppCase):

    def test_bulk_issue_links_use_the_settings_page_url(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'user_set05d'
            sess['_fresh'] = True
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        self.db.session.commit()
        res = self.client.post('/projects/bulk', data={
            'action': 'create_issue',
            'finding_ids': json.dumps([finding.id]),
            'project_path': 'group/project',
        })
        self.assertIn(res.status_code, (200, 302))
        # INTG-02 part B: the route queues the creation; the URL travels in the obligation's payload.
        from models.native import NativeLifecycleOutbox
        from services.issue_delivery_service import EVENT_CREATE
        (row,) = self.db.session.query(NativeLifecycleOutbox).filter_by(event_type=EVENT_CREATE).all()
        self.assertEqual(row.aggregate_id, finding.id)
        self.assertEqual(json.loads(row.payload_json)['dashboard_url'], 'https://db.set05.example')


class FindingPageLinkTest(_DashboardUrlAppCase):
    """The finding page's "View in Dashboard" link used the context processor's boot value."""

    def test_view_in_dashboard_link_uses_the_settings_page_url(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'user_set05d'
            sess['_fresh'] = True
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        self.db.session.commit()
        html = self.client.get(f'/finding/{finding.id}').get_data(as_text=True)
        self.assertIn(f'(https://db.set05.example/finding/{finding.id})', html)
        self.assertNotIn('env.set05.example', html)
        # A page that no longer receives dashboard_url from the context still renders.
        self.assertEqual(self.client.get('/findings').status_code, 200)


class OneReaderGuardTest(unittest.TestCase):

    def test_no_hand_written_dashboard_url_reads(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        offenders = []
        for path in [root / 'app.py'] + sorted((root / 'routes').glob('*.py')) + sorted((root / 'services').rglob('*.py')):
            rel = path.relative_to(root).as_posix()
            if rel in ('services/settings_service.py', 'services/migration_service.py', 'routes/config.py'):
                continue
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                if "'DASHBOARD_URL'" in line:
                    # The one allowed line is app.py's boot write. A read of the boot value
                    # anywhere else -- the context processor had one -- is an offender.
                    if rel == 'app.py' and line.strip().startswith("app.config['DASHBOARD_URL'] ="):
                        continue
                    offenders.append(f'{rel}:{lineno}')
        self.assertEqual(offenders, [])


if __name__ == '__main__':
    unittest.main()
