"""ONBOARD-01 part F: AI cards on the Weekly Brief and Operations metrics pages.

Covers acceptance points 1 to 4:
1. Weekly Brief (`/brief`), when `ai_review_state.state().shows_as_off` AND no
   `AIReview` row exists in the last 90 days: the "AI Oversight" item and the
   "AI Review Accuracy & Trust Metrics" and "Flagged AI Reviews" cards are
   replaced by one line with the specification sentence, and "AI and Human
   triagers are in sync!" is absent.
2. When an `AIReview` row exists in that 90-day window (AI review was used and
   later turned off), or the state is `ready`, `paused` or `unknown`, `/brief`
   renders as today.
3. Operations metrics (`/metrics/operations`): its "AI review" card writes the
   same one line under the same condition, and renders as today otherwise.
4. `admin` and `sec_admin` see the "Settings › AI review" link beside the line;
   other roles (such as `manager`) do not.

SQL statement guarantees (measured with `tests/sql_counter.py`):
* `_has_recent_ai_review` is one `EXISTS` statement with a date bound on
  `ai_review.created_at`;
* it is sent only when `shows_as_off` is True (one call per request, zero in
  `ready`, `paused` and `unknown`);
* in state `ready`, neither page adds any SQL statement.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from services import ai_review_state
from services.ai_review_state import NO_PROVIDER, OFF, PAUSED, READY, UNKNOWN, AiState
from tests import pg_support, sql_counter


OFF_SENTENCE = (
    "AI review is off on this installation, so there is nothing to report here."
)
SETTINGS_LINK_LABEL = "Settings › AI review"
SETTINGS_HREF = 'href="/config/settings/ai-review"'

_AI_SETTING_KEYS = (
    'AI_REVIEW_ENABLED',
    'OPENROUTER_ENABLED',
    'OPENAI_API_KEY',
    'OPENROUTER_API_KEY',
    'GOOGLE_AI_STUDIO_API_KEY',
    'CUSTOM_OPENAI_ENABLED',
    'CUSTOM_OPENAI_API_KEY',
    'CUSTOM_OPENAI_ENDPOINT',
    'CUSTOM_OPENAI_MODEL',
    'AI_GATEWAY_ENABLED',
    'AI_GATEWAY_ACKNOWLEDGED_AT',
    'AI_GATEWAY_NOTICE_VERSION',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__CUSTOM_OPENAI',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY',
)


class AiCardsWithoutAiTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()

        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import User, db
            from models.native import (
                NativeAppUser,
                NativeEnvironment,
                NativeFinding,
                NativeProduct,
                NativeProject,
                NativeScanTool,
                NativeTest,
            )

            for uid, name, email, role in (
                ("onbf_admin", "Admin User", "onbf_admin@test.example", "admin"),
                ("onbf_sec", "Sec Admin", "onbf_sec@test.example", "sec_admin"),
                ("onbf_mgr", "Manager User", "onbf_mgr@test.example", "manager"),
            ):
                u = User(id=uid, name=name, email=email)
                u.role = role
                db.session.add(u)
                db.session.add(NativeAppUser(
                    email=email, first_name=name, last_name="", username=uid,
                ))

            portfolio = NativeProduct(name="Portfolio-ONBF")
            db.session.add(portfolio)
            db.session.flush()

            project = NativeProject(name="project-onbf", prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()

            env = NativeEnvironment(name="main", product_id=project.id)
            db.session.add(env)
            db.session.flush()

            tool = (
                NativeScanTool.query.filter_by(name="Trivy Scan").first()
                or NativeScanTool(name="Trivy Scan")
            )
            db.session.add(tool)
            db.session.flush()

            test_obj = NativeTest(
                title="SCA Scan",
                environment_id=env.id,
                scan_tool_id=tool.id,
                scan_date=date.today(),
            )
            db.session.add(test_obj)
            db.session.flush()

            finding = NativeFinding(
                test_id=test_obj.id,
                title="CVE-2026-30001 in requests",
                severity="High",
                date=date.today(),
                file_path="requirements.txt",
                component_name="requests",
                component_version="2.31.0",
                cve="CVE-2026-30001",
                active=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                risk_accepted=False,
            )
            db.session.add(finding)
            db.session.commit()

            cls.project_id = project.id
            cls.finding_id = finding.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._clear_reviews()
        self._reset_ai_config()

    def tearDown(self):
        self._clear_reviews()
        self._reset_ai_config()
        self.db.session.remove()
        self.ctx.pop()

    def _clear_cache(self):
        cache = self.app.config.get('CACHE')
        if cache is not None:
            cache.clear()

    def _forget_settings_memo(self):
        from flask import g
        g.pop('_settings_request_memo', None)

    def _reset_ai_config(self):
        from models.dashboard import SystemSetting
        for key in _AI_SETTING_KEYS:
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)
        self.db.session.commit()
        self._forget_settings_memo()
        self._clear_cache()

    def _clear_reviews(self):
        from models.dashboard import AIReview
        self.db.session.query(AIReview).delete(synchronize_session=False)
        self.db.session.commit()
        self._clear_cache()

    def _add_review(self, *, days_ago=5, verdict='flagged', status_type='AUTO_TRIAGE'):
        from models.dashboard import AIReview
        created_at = (
            datetime.now(timezone.utc) - timedelta(days=days_ago)
        ).replace(tzinfo=None)
        row = AIReview(
            finding_id=self.finding_id,
            status_type=status_type,
            user_email='system@ai-review',
            user_name='AI-Review-Bot',
            verdict=verdict,
            reverted=False,
            created_at=created_at,
        )
        self.db.session.add(row)
        self.db.session.commit()
        self._clear_cache()
        return row

    def _login(self, user_id="onbf_admin", client=None):
        target = client or self.client
        with target.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def _get_html(self, path, user_id="onbf_admin", client=None):
        target = client or self.client
        self._login(user_id, client=target)
        self._forget_settings_memo()
        resp = target.get(path)
        self.assertEqual(resp.status_code, 200, (path, user_id))
        return resp.data.decode("utf-8")

    @staticmethod
    def _off_line_block(html):
        match = re.search(r'<p\b[^>]*data-ai-cards-off[^>]*>.*?</p>', html, re.S)
        return match.group(0) if match else None

    @staticmethod
    def _ops_ai_card_slice(html):
        start = html.index('id="aiHeading"')
        end = html.index('id="rejectionsHeading"', start)
        return html[start:end]

    # ------------------------------------------------------------------
    # Acceptance point 1: Weekly Brief when shows_as_off & no 90d row
    # ------------------------------------------------------------------

    def test_brief_shows_as_off_without_recent_reviews_replaces_oversight_and_cards(self):
        cases = (
            ("unset_default", lambda: None),
            ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
            ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
        )
        for label, setup in cases:
            with self.subTest(case=label):
                self._reset_ai_config()
                setup()
                html = self._get_html("/brief", "onbf_admin")
                self.assertIn('data-ai-cards-off', html)
                self.assertEqual(html.count(OFF_SENTENCE), 1)
                self.assertNotIn("AI Oversight", html)
                self.assertNotIn("Trust Metrics (Last 90 Days)", html)
                self.assertNotIn("Trust Metrics (Last 90 Days)", html)
                self.assertNotIn("Flagged AI Reviews", html)
                self.assertNotIn("AI and Human triagers are in sync!", html)
                # Non-AI parts of the brief remain intact.
                self.assertIn("Security Weekly Brief", html)
                self.assertIn("Strategic Focus", html)
                self.assertIn("Backlog Reduction", html)
                self.assertIn("MTTR Target", html)
                self.assertIn("SLA Compliance Trend", html)

    def test_brief_shows_as_off_with_only_review_older_than_90_days_shows_off_line(self):
        self._add_review(days_ago=95, verdict='flagged')
        for label, setup in (
            ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
            ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
        ):
            with self.subTest(case=label):
                self._reset_ai_config()
                setup()
                html = self._get_html("/brief", "onbf_admin")
                self.assertIn('data-ai-cards-off', html)
                self.assertIn(OFF_SENTENCE, html)
                self.assertNotIn("AI Oversight", html)
                self.assertNotIn("Trust Metrics (Last 90 Days)", html)
                self.assertNotIn("Flagged AI Reviews", html)
                self.assertNotIn("AI and Human triagers are in sync!", html)

    # ------------------------------------------------------------------
    # Acceptance point 2: Weekly Brief with 90d row or ready/paused/unknown
    # ------------------------------------------------------------------

    def test_brief_shows_as_off_with_recent_review_renders_as_today(self):
        for days_ago in (10, 89):
            self._clear_reviews()
            self._add_review(days_ago=days_ago, verdict='flagged')
            for label, setup in (
                ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
                ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
            ):
                with self.subTest(days_ago=days_ago, case=label):
                    self._reset_ai_config()
                    setup()
                    html = self._get_html("/brief", "onbf_admin")
                    self.assertNotIn('data-ai-cards-off', html)
                    self.assertNotIn(OFF_SENTENCE, html)
                    self.assertIn("AI Oversight", html)
                    self.assertIn("Trust Metrics (Last 90 Days)", html)
                    self.assertIn("Flagged AI Reviews", html)
                    self.assertIn(f"#{self.finding_id}</td>", html)

    def test_brief_ready_paused_and_unknown_render_as_today_without_reviews(self):
        # Real settings for `ready`.
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')
        ready_html = self._get_html("/brief", "onbf_admin")
        self.assertNotIn('data-ai-cards-off', ready_html)
        self.assertNotIn(OFF_SENTENCE, ready_html)
        self.assertIn("AI Oversight", ready_html)
        self.assertIn("Trust Metrics (Last 90 Days)", ready_html)
        self.assertIn("Flagged AI Reviews", ready_html)
        self.assertIn("AI and Human triagers are in sync!", ready_html)

        # `paused` and `unknown`.
        for kind in (PAUSED, UNKNOWN):
            with self.subTest(kind=kind):
                with patch('services.ai_review_state.state', return_value=AiState(kind)):
                    html = self._get_html("/brief", "onbf_admin")
                self.assertNotIn('data-ai-cards-off', html)
                self.assertNotIn(OFF_SENTENCE, html)
                self.assertIn("AI Oversight", html)
                self.assertIn("Trust Metrics (Last 90 Days)", html)
                self.assertIn("Flagged AI Reviews", html)
                self.assertIn("AI and Human triagers are in sync!", html)

    # ------------------------------------------------------------------
    # Acceptance point 3: Operations metrics "AI review" card
    # ------------------------------------------------------------------

    def test_operations_shows_as_off_without_recent_reviews_writes_one_line(self):
        cases = (
            ("unset_default", lambda: None),
            ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
            ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
        )
        for label, setup in cases:
            with self.subTest(case=label):
                self._reset_ai_config()
                setup()
                html = self._get_html("/metrics/operations", "onbf_admin")
                card = self._ops_ai_card_slice(html)
                self.assertIn('data-ai-cards-off', card)
                self.assertIn(OFF_SENTENCE, card)
                self.assertNotIn("No AI reviews in the last", card)
                self.assertNotIn('data-ai="total"', card)

    def test_operations_shows_as_off_with_only_review_older_than_90_days_writes_one_line(self):
        self._add_review(days_ago=95, verdict='confirmed')
        for label, setup in (
            ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
            ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
        ):
            with self.subTest(case=label):
                self._reset_ai_config()
                setup()
                html = self._get_html("/metrics/operations", "onbf_admin")
                card = self._ops_ai_card_slice(html)
                self.assertIn('data-ai-cards-off', card)
                self.assertIn(OFF_SENTENCE, card)
                self.assertNotIn("No AI reviews in the last", card)

    def test_operations_shows_as_off_with_recent_review_renders_as_today(self):
        self._add_review(days_ago=10, verdict='confirmed')
        for label, setup in (
            ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
            ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
        ):
            with self.subTest(case=label):
                self._reset_ai_config()
                setup()
                html = self._get_html("/metrics/operations", "onbf_admin")
                card = self._ops_ai_card_slice(html)
                self.assertNotIn('data-ai-cards-off', card)
                self.assertNotIn(OFF_SENTENCE, card)
                self.assertIn('data-ai="total"', card)

        # A row inside the 90-day window but outside `?days=30` still keeps today's card.
        self._clear_reviews()
        self._add_review(days_ago=45, verdict='confirmed')
        self._reset_ai_config()
        self.settings.set('AI_REVIEW_ENABLED', '0')
        html = self._get_html("/metrics/operations?days=30", "onbf_admin")
        card = self._ops_ai_card_slice(html)
        self.assertNotIn('data-ai-cards-off', card)
        self.assertNotIn(OFF_SENTENCE, card)
        self.assertIn("No AI reviews in the last 30 days.", card)

    def test_operations_ready_paused_and_unknown_render_as_today_without_reviews(self):
        # Real settings for `ready`.
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')
        ready_card = self._ops_ai_card_slice(self._get_html("/metrics/operations", "onbf_admin"))
        self.assertNotIn('data-ai-cards-off', ready_card)
        self.assertNotIn(OFF_SENTENCE, ready_card)
        self.assertIn("No AI reviews in the last 30 days.", ready_card)

        for kind in (PAUSED, UNKNOWN):
            with self.subTest(kind=kind):
                with patch('services.ai_review_state.state', return_value=AiState(kind)):
                    card = self._ops_ai_card_slice(self._get_html("/metrics/operations", "onbf_admin"))
                self.assertNotIn('data-ai-cards-off', card)
                self.assertNotIn(OFF_SENTENCE, card)
                self.assertIn("No AI reviews in the last 30 days.", card)

    # ------------------------------------------------------------------
    # Acceptance point 4: Role-scoped "Settings › AI review" link
    # ------------------------------------------------------------------

    def test_staff_see_settings_link_and_manager_does_not_on_both_pages(self):
        for state_label, setup in (
            ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
            ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
        ):
            self._reset_ai_config()
            setup()
            for path in ("/brief", "/metrics/operations"):
                for staff_uid in ("onbf_admin", "onbf_sec"):
                    with self.subTest(state=state_label, path=path, user=staff_uid):
                        html = self._get_html(path, staff_uid)
                        block = self._off_line_block(html)
                        self.assertIsNotNone(block)
                        self.assertIn(OFF_SENTENCE, block)
                        self.assertIn(SETTINGS_LINK_LABEL, block)
                        self.assertIn(SETTINGS_HREF, block)

                with self.subTest(state=state_label, path=path, user="onbf_mgr"):
                    html = self._get_html(path, "onbf_mgr")
                    block = self._off_line_block(html)
                    self.assertIsNotNone(block)
                    self.assertIn(OFF_SENTENCE, block)
                    self.assertNotIn(SETTINGS_LINK_LABEL, block)
                    self.assertNotIn(SETTINGS_HREF, block)
                    self.assertNotIn(SETTINGS_LINK_LABEL, html)

    # ------------------------------------------------------------------
    # SQL statement cost & single-EXISTS guarantees
    # ------------------------------------------------------------------

    def test_has_recent_ai_review_is_one_exists_statement_with_date_bound(self):
        from routes.dashboard import _has_recent_ai_review

        with sql_counter.statements(self.db.engine) as seen:
            self.assertFalse(_has_recent_ai_review())
        statements = [' '.join(s.upper().split()) for s in seen]
        self.assertEqual(len(statements), 1, statements)
        self.assertIn('EXISTS', statements[0])
        self.assertIn('AI_REVIEW', statements[0])
        self.assertIn('CREATED_AT >=', statements[0])
        self.assertNotIn('JOIN', statements[0])

        # A row older than 90 days does not match the date bound.
        self._add_review(days_ago=95)
        with sql_counter.statements(self.db.engine) as seen_old:
            self.assertFalse(_has_recent_ai_review())
        self.assertEqual(len(seen_old), 1)

        # A row within 90 days matches in one statement.
        self._add_review(days_ago=10)
        with sql_counter.statements(self.db.engine) as seen_recent:
            self.assertTrue(_has_recent_ai_review())
        self.assertEqual(len(seen_recent), 1)

    def test_no_statement_is_added_in_ready_state_on_both_pages(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')

        for path in ("/brief", "/metrics/operations"):
            with self.subTest(path=path):
                client = self.app.test_client()
                self._login("onbf_admin", client=client)
                # First two requests settle one-shot session blocks (locale prompt, What's new, hints).
                for _ in range(2):
                    self._forget_settings_memo()
                    self.assertEqual(client.get(path).status_code, 200)

                # Real `ready` state: `_has_recent_ai_review` is never called and no statement is added.
                self._forget_settings_memo()
                with patch('routes.dashboard._has_recent_ai_review',
                           side_effect=AssertionError('asked')) as asked:
                    with sql_counter.statements(self.db.engine) as real_stmts:
                        resp = client.get(path)
                self.assertEqual(resp.status_code, 200)
                asked.assert_not_called()
                ai_exists = [
                    s for s in real_stmts
                    if 'EXISTS' in s.upper() and 'AI_REVIEW' in s.upper()
                ]
                self.assertEqual(ai_exists, [], ai_exists)

                # Baseline with `state()` patched (zero DB reads from state() or _has_recent_ai_review).
                self._forget_settings_memo()
                with patch('services.ai_review_state.state', return_value=AiState(READY)), \
                        patch('routes.dashboard._has_recent_ai_review',
                              side_effect=AssertionError('asked')):
                    with sql_counter.statements(self.db.engine) as baseline_stmts:
                        resp_base = client.get(path)
                self.assertEqual(resp_base.status_code, 200)
                self.assertEqual(len(real_stmts), len(baseline_stmts), path)

    def test_paused_and_unknown_never_query_recent_ai_review(self):
        for path in ("/brief", "/metrics/operations"):
            for kind in (PAUSED, UNKNOWN):
                with self.subTest(path=path, kind=kind):
                    with patch('services.ai_review_state.state', return_value=AiState(kind)), \
                            patch('routes.dashboard._has_recent_ai_review',
                                  side_effect=AssertionError('asked')) as asked:
                        self._get_html(path, "onbf_admin")
                    asked.assert_not_called()

    def test_shows_as_off_computes_state_once_and_costs_one_exists_statement(self):
        from routes import dashboard as dashboard_routes

        self._add_review(days_ago=10, verdict='confirmed')
        self.settings.set('AI_REVIEW_ENABLED', '0')
        real_state = ai_review_state.state
        real_recent = dashboard_routes._has_recent_ai_review

        for path in ("/brief", "/metrics/operations"):
            with self.subTest(path=path):
                client = self.app.test_client()
                self._login("onbf_admin", client=client)
                for _ in range(2):
                    self._forget_settings_memo()
                    self.assertEqual(client.get(path).status_code, 200)

                self._forget_settings_memo()
                with patch('services.ai_review_state.state', wraps=real_state) as spy_state, \
                        patch('routes.dashboard._has_recent_ai_review', wraps=real_recent) as spy_recent, \
                        patch('requests.Session.request', side_effect=AssertionError('outbound call')), \
                        patch('requests.request', side_effect=AssertionError('outbound call')), \
                        patch('requests.get', side_effect=AssertionError('outbound call')), \
                        patch('requests.post', side_effect=AssertionError('outbound call')):
                    with sql_counter.statements(self.db.engine) as with_check:
                        resp = client.get(path)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(spy_state.call_count, 1)
                self.assertEqual(spy_recent.call_count, 1)

                # Same page rendered with `_has_recent_ai_review` stubbed out: differs by exactly 1 statement.
                self._forget_settings_memo()
                with patch('routes.dashboard._has_recent_ai_review', return_value=True):
                    with sql_counter.statements(self.db.engine) as without_check:
                        resp_stub = client.get(path)
                self.assertEqual(resp_stub.status_code, 200)
                self.assertEqual(len(with_check), len(without_check) + 1, path)


if __name__ == '__main__':
    unittest.main()
