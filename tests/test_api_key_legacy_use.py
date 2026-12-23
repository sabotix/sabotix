"""API_KEY removal preparation: a request the shared API_KEY authenticates is logged and counted, and the hourly
`legacy_api_key_used` audit row carries the count, so production shows whether any client still uses the key."""
import unittest
from datetime import datetime, timedelta, timezone

from app import create_app
from models import db
from models.dashboard import AuditLog
from services import api_token_service


class LegacyApiKeyUseTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()
        db.create_all()
        from services.settings_service import SettingsService
        SettingsService().set('API_KEY', 'legacy-test-key')
        api_token_service._RECORD_LEGACY_USE = True
        api_token_service._legacy_use.update(count=0, since=None, last_row=None)

    def tearDown(self):
        api_token_service._RECORD_LEGACY_USE = False
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _rows(self):
        return (db.session.query(AuditLog).filter(AuditLog.action == api_token_service.LEGACY_USE_AUDIT_ACTION)
                .order_by(AuditLog.id).all())

    def test_first_use_writes_one_row_and_later_uses_wait_for_the_hour(self):
        with self.assertLogs('services.api_token_service', level='WARNING') as logs:
            for _ in range(3):
                res = self.client.get('/api/v2/products/', headers={'X-API-Key': 'legacy-test-key'})
                self.assertEqual(res.status_code, 200)
        self.assertEqual(sum('shared API_KEY' in line and '/api/v2/products/' in line for line in logs.output), 3)
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        self.assertIn('authenticated 1 request(s)', rows[0].detail)
        self.assertIn('/api/v2/products/', rows[0].detail)
        self.assertNotIn('legacy-test-key', rows[0].detail)
        self.assertEqual(rows[0].api_token_prefix, 'legacy')
        self.assertIsNone(rows[0].api_token_id)
        self.assertEqual(api_token_service._legacy_use['count'], 2)

    def test_the_next_row_after_an_hour_reports_the_count_since_the_last(self):
        start = datetime(2026, 10, 16, 10, 0, tzinfo=timezone.utc)
        token = api_token_service.LegacyTokenWrapper()
        api_token_service._note_legacy_use(token, now=start)
        for minute in (5, 30, 59):
            api_token_service._note_legacy_use(token, now=start + timedelta(minutes=minute))
        api_token_service._note_legacy_use(token, now=start + timedelta(hours=1, minutes=1))
        rows = self._rows()
        self.assertEqual(len(rows), 2)
        self.assertIn('authenticated 4 request(s) in this process since 2026-10-16 10:05 UTC', rows[1].detail)
        self.assertEqual(api_token_service._legacy_use['count'], 0)

    def test_a_line_break_in_the_path_does_not_reach_the_log_or_the_audit_text(self):
        # No route takes such a path (a 404 comes before authentication), so the request context is built directly.
        with self.app.test_request_context('/api/v2/products/%0Afake%0D'), \
                self.assertLogs('services.api_token_service', level='WARNING') as logs:
            api_token_service._note_legacy_use(api_token_service.LegacyTokenWrapper())
        self.assertTrue(all('\n' not in line and '\r' not in line for line in logs.output))
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        self.assertNotIn('\n', rows[0].detail)
        self.assertIn('/api/v2/products/?fake?', rows[0].detail)

    def test_a_real_token_writes_nothing(self):
        from services.api_token_service import generate_api_token
        _, raw = generate_api_token('ci', scopes='read', all_projects=True)
        res = self.client.get('/api/v2/products/', headers={'X-API-Key': raw})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self._rows(), [])
        self.assertEqual(api_token_service._legacy_use['count'], 0)


if __name__ == '__main__':
    unittest.main()
