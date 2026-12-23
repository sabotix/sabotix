"""PARSE-06: parser health on /config/parsers, the Operations chip, and the What's new entry."""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                           NativeTest, NativeTestImport)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class ParserHealthViewsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.admin = User(id='ph-admin', name='A', email='a@ph.test'); self.admin.role = 'admin'
        self.sec = User(id='ph-sec', name='S', email='s@ph.test'); self.sec.role = 'sec_admin'
        self.dev = User(id='ph-dev', name='D', email='d@ph.test'); self.dev.role = 'developer'
        db.session.add_all([self.admin, self.sec, self.dev])
        portfolio = NativeProduct(name='phv'); db.session.add(portfolio); db.session.flush()
        project = NativeProject(name='phv-api', prod_type_id=portfolio.id); db.session.add(project); db.session.flush()
        self.env = NativeEnvironment(name='Nightly', product_id=project.id); db.session.add(self.env)
        db.session.flush()
        self.semgrep = db.session.query(NativeScanTool).filter_by(name='Semgrep').first() \
            or NativeScanTool(name='Semgrep', category='sast', parser_key='Semgrep')
        db.session.add(self.semgrep); db.session.flush()
        test = NativeTest(environment_id=self.env.id, scan_tool_id=self.semgrep.id, title='Semgrep', service='api',
                          scan_date=date.today(), created=_now() - timedelta(days=2))
        db.session.add(test); db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, status='ok', created=_now() - timedelta(days=2)))
        for i in range(40):
            db.session.add(NativeFinding(test_id=test.id, title=f'<b>rule {i}</b>', severity='Medium',
                                         file_path='a.py', cwe='79'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _get(self, path, user=None):
        self._login(user or self.admin)
        return self.client.get(path)

    def test_parsers_page_shows_the_check_and_why(self):
        html = self._get('/config/parsers').data.decode()
        self.assertIn('data-section="parser-health"', html)
        self.assertIn('data-parser-health-row="Semgrep" data-status="check"', html)
        self.assertIn('All 40 open findings are Medium.', html)
        self.assertNotIn('<b>rule', html)                   # titles are never shown, let alone unescaped

    def test_security_admins_see_it_developers_do_not(self):
        self.assertEqual(self._get('/config/parsers', self.sec).status_code, 200)
        self.assertNotEqual(self._get('/config/parsers', self.dev).status_code, 200)

    def test_the_daily_snapshot_is_what_the_page_shows(self):
        from models.dashboard import SystemSetting
        from services.parser_health_service import SNAPSHOT_KEY
        snapshot = {'computed_at': _now().isoformat(timespec='seconds'), 'scanners': [
            {'tool_id': 1, 'name': 'From the snapshot', 'category': 'sca', 'status': 'healthy', 'reasons': [],
             'open': 1, 'recent': 0, 'imports': 1, 'severity_words': 'counted'}]}
        db.session.add(SystemSetting(key=SNAPSHOT_KEY, value=json.dumps(snapshot))); db.session.commit()
        html = self._get('/config/parsers').data.decode()
        self.assertIn('From the snapshot', html)
        self.assertNotIn('data-parser-health-row="Semgrep"', html)

    def test_a_failure_reads_unavailable(self):
        with mock.patch('services.parser_health_service.compute', side_effect=RuntimeError('x')):
            html = self._get('/config/parsers').data.decode()
        self.assertIn('data-unavailable="parser health"', html)

    def test_operations_marks_the_scanner(self):
        html = self._get('/metrics/operations').data.decode()
        self.assertIn('data-parser-check="Semgrep"', html)
        self.assertIn('/config/parsers#parser-health', html)

    def test_operations_survives_a_failure(self):
        with mock.patch('services.parser_health_service.compute', side_effect=RuntimeError('x')):
            resp = self._get('/metrics/operations')
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('data-parser-check', resp.data.decode())

    def test_whats_new_entry_is_for_admins(self):
        from services.whats_new import ENTRIES
        [entry] = [e for e in ENTRIES if e.version == '0.7.8' and e.link_endpoint == 'config.list_parsers']
        self.assertEqual(entry.roles, ('admin', 'sec_admin'))
        self.assertEqual(entry.icon, 'activity')


if __name__ == '__main__':
    unittest.main()
