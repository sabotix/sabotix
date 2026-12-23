"""SET-02 group E: AI Review / Limits, on Settings → AI Review (security_config; prompt logging admin only)."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_registry as registry

ROOT = Path(__file__).resolve().parent.parent
GROUP = 'ai-review|Limits'
GROUP_E = {'AI_REVIEW_DAILY_TOKEN_BUDGET', 'AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET', 'AI_REVIEW_CACHE_TTL_SECONDS',
           'AI_REVIEW_MAX_CODE_CHARS', 'AI_REVIEW_MAX_DESCRIPTION_CHARS', 'AI_REVIEW_MAX_NOTE_CHARS',
           'AI_REVIEW_MAX_PROMPT_CHARS', 'AI_REVIEW_LOG_PROMPTS', 'AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS',
           'AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS'}


class GroupERegistryTestCase(unittest.TestCase):

    def test_group_e_is_registered_whole(self):
        specs = registry.specs_in(registry.AI_LIMITS_PAGE)
        self.assertEqual({s.key for s in specs}, GROUP_E)
        roles = {s.key: s.edit_role for s in specs}
        self.assertEqual(roles.pop('AI_REVIEW_LOG_PROMPTS'), 'admin')
        self.assertEqual(set(roles.values()), {'security_config'})
        log = registry.spec_for('AI_REVIEW_LOG_PROMPTS')
        self.assertTrue(log.confirm and 'source code' in log.warning)

    def test_the_budget_keys_are_not_masked_as_secrets(self):
        # Their names contain TOKEN; SET-05's list is explicit, so they stay readable.
        from routes.config import SECRET_SETTING_KEYS
        self.assertFalse({'AI_REVIEW_DAILY_TOKEN_BUDGET', 'AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET'} & SECRET_SETTING_KEYS)
        self.assertFalse(any(registry.spec_for(k).secret for k in GROUP_E))

    def test_a_cache_lifetime_of_zero_keeps_answers_without_expiry(self):
        # The plan asked what 0 means in code: ai_budget_service.store_answer writes expires_at=None for ttl 0,
        # and read_cache treats a missing expiry as "does not expire". The field says so.
        source = (ROOT / 'services/ai_budget_service.py').read_text()
        self.assertIn('expires_at=now + timedelta(seconds=ttl) if ttl > 0 else None', source)
        self.assertIn('if row.expires_at is not None and row.expires_at <= _now():', source)
        self.assertIn('0 keeps answers without expiry', registry.spec_for('AI_REVIEW_CACHE_TTL_SECONDS').help)

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import ai_budget_service, ai_review_service
        for key, value in ai_budget_service.SETTING_DEFAULTS.items():
            with self.subTest(key):
                self.assertEqual(value, registry.default_of(key))
        self.assertEqual(ai_review_service.PROMPT_TOTAL_BUDGET_DEFAULT, registry.default_of('AI_REVIEW_MAX_PROMPT_CHARS'))
        source = (ROOT / 'services/ai_review_service.py').read_text()
        for literal in ("'AI_REVIEW_MAX_DESCRIPTION_CHARS', 3000", "'AI_REVIEW_MAX_NOTE_CHARS', 4000",
                        "'AI_REVIEW_MAX_CODE_CHARS', 40000", "'AI_REVIEW_LOG_PROMPTS'), False"):
            self.assertNotIn(literal, source)

    def test_the_log_retention_fallback_is_the_registry_default(self):
        source = (ROOT / 'services/scan_log_service.py').read_text()
        self.assertNotIn('retention_days = 30', source)
        self.assertNotIn('days = 30', source)
        # the fallback moved into _retention_expiry (the incremental log archive, migration 256): both the
        # missing value and an unreadable one fall back to the registry default
        self.assertIn("settings._get('MANUAL_SCAN_LOG_RETENTION_DAYS', default_of('MANUAL_SCAN_LOG_RETENTION_DAYS'))", source)
        self.assertIn("days = default_of('MANUAL_SCAN_LOG_RETENTION_DAYS')", source)


class GroupESaveTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='e-admin', name='A', email='a@e.test'); self.admin.role = 'admin'
        self.sec = User(id='e-sec', name='S', email='s@e.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _save(self, user=None, **changes):
        data = {'group': GROUP}
        for spec in registry.specs_in(registry.AI_LIMITS_PAGE):
            value = registry.to_page(spec, registry.current(spec)[0])
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        self._login(user or self.admin)
        return self.client.post('/config/settings/registry/save', data=data)

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def _page(self, user=None):
        self._login(user or self.admin)
        resp = self.client.get('/config/settings/ai-review')
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode()

    def test_the_section_is_on_the_ai_review_tab(self):
        html = self._page(self.sec)
        self.assertIn(f'data-registry-group="{GROUP}"', html)
        self.assertRegex(html, r'id="reg-AI_REVIEW_LOG_PROMPTS"[^>]*disabled')      # admin only
        self.assertNotRegex(html, r'id="reg-AI_REVIEW_DAILY_TOKEN_BUDGET"[^>]*disabled')

    def test_a_security_admin_saves_budgets_but_not_prompt_logging(self):
        self._save(self.sec, AI_REVIEW_DAILY_TOKEN_BUDGET='500000', AI_REVIEW_LOG_PROMPTS='true',
                   confirm__AI_REVIEW_LOG_PROMPTS='yes')
        self.assertEqual(self._row('AI_REVIEW_DAILY_TOKEN_BUDGET'), '500000')
        self.assertIsNone(self._row('AI_REVIEW_LOG_PROMPTS'))

    def test_prompt_logging_needs_the_confirmation_step(self):
        self._save(AI_REVIEW_LOG_PROMPTS='true')
        self.assertIsNone(self._row('AI_REVIEW_LOG_PROMPTS'))
        self.assertIn('data-confirmation="AI_REVIEW_LOG_PROMPTS"', self._page())
        self._save(AI_REVIEW_LOG_PROMPTS='true', confirm__AI_REVIEW_LOG_PROMPTS='yes')
        self.assertEqual(self._row('AI_REVIEW_LOG_PROMPTS'), 'true')

    def test_the_project_budget_is_at_most_the_daily_one(self):
        self._save(AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET='900')         # daily is 0 (no limit): allowed
        self.assertEqual(self._row('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET'), '900')
        self._save(AI_REVIEW_DAILY_TOKEN_BUDGET='500')                 # would leave project 900 > daily 500
        self.assertIsNone(self._row('AI_REVIEW_DAILY_TOKEN_BUDGET'))
        self.assertIn('Must be at most the daily budget (500).', self._page())
        self._save(AI_REVIEW_DAILY_TOKEN_BUDGET='1000')
        self.assertEqual(self._row('AI_REVIEW_DAILY_TOKEN_BUDGET'), '1000')

    def test_the_wait_is_at_most_the_lease(self):
        self._save(AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS='300')          # lease is 120
        self.assertIsNone(self._row('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS'))
        self._save(AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS='300', AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS='600')
        self.assertEqual(self._row('AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS'), '300')

    def test_bounds_and_the_next_read(self):
        self._save(AI_REVIEW_MAX_PROMPT_CHARS='100')                    # below 5000
        self.assertIsNone(self._row('AI_REVIEW_MAX_PROMPT_CHARS'))
        self._save(AI_REVIEW_MAX_CODE_CHARS='20000', AI_REVIEW_CACHE_TTL_SECONDS='0')
        from services.ai_budget_service import _setting
        from services.ai_review_service import _prompt_budget
        self.assertEqual(_prompt_budget('AI_REVIEW_MAX_CODE_CHARS', 40000), 20000)
        self.assertEqual(_setting('AI_REVIEW_CACHE_TTL_SECONDS'), 0)


if __name__ == '__main__':
    unittest.main()
