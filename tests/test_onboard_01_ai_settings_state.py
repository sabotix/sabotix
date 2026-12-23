"""
ONBOARD-01 part E: Settings › AI review status band, "What is sent" inventory
disclosure, Project/Environment scope note, and Risk Acceptance list pre-check
omission when AI review shows as off.

Covers acceptance points 1 to 5:
1. Settings › AI review (`/config/settings/ai-review`):
   - `off`: `ui.status_band` (tone `info`, `kind='ai_review_off'`) with the
     installation-off sentence.
   - `no_provider`: `ui.status_band` (tone `warning`,
     `kind='ai_review_no_provider'`) with the no-provider sentence.
   - `ready`, `paused`, `unknown`: no new status band.
2. In every state, at the start of the General tab: a paragraph headed
   "What is sent", the provider-choice sentence, and a link to the guide page
   `findings/ai-review`; every field named in the paragraph exists in
   `services/ai_prompt_inventory.py`, and the masked fields match its
   `redacted=True` set.
3. Project management (`/config/products`) and Environments
   (`/config/products/<id>/environments`): when `shows_as_off`, one line of
   note above the table while the per-row chips stay unchanged; in other
   states, no note.
4. Risk acceptance list (`/risk-acceptances/`): when a pending request has no
   pre-check row and `shows_as_off`, the "AI pre-check" box is omitted; when
   a pre-check row exists or in other states, today's text is rendered.
5. No setting value, default, or save behaviour changes.
"""
import html as html_lib
import os
import re
import sys
import unittest
from datetime import date, timedelta
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from services import ai_prompt_inventory as inventory
from services import ai_review_state
from services.ai_review_state import NO_PROVIDER, OFF, PAUSED, READY, UNKNOWN, AiState
from tests import pg_support


ROOT = Path(__file__).resolve().parent.parent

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
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__CUSTOM_OPENAI',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY',
)

OFF_BAND_SENTENCE = (
    "AI review is off. Nothing is sent to a model, and every other part of the "
    "dashboard works without it. To use it, connect a provider below, then turn it on."
)
NO_PROVIDER_BAND_SENTENCE = (
    "AI review is on, but no provider is connected, so nothing is sent. "
    "Add a key under a provider tab, then select Test Connection."
)
WHAT_IS_SENT_HEADING = "What is sent"
WHAT_IS_SENT_BODY = (
    "A review sends the provider you connect the finding's title, severity, "
    "description, CWE and scanner name; for source findings, the file path, "
    "line, code snippet, commit and branch; for dependency findings, the "
    "package name, version, CVE and advisory evidence; and for a decision "
    "review, the person's name and note. Keys and passwords found in the "
    "description, code snippet and note are masked by pattern first; this is "
    "not a guarantee that none is left."
)
PROVIDER_CHOICE_SENTENCE = (
    "You can connect a hosted provider with your own key, or a model you run "
    "yourself through the Custom OpenAI-Compatible tab."
)
SCOPE_NOTE_SENTENCE = (
    "AI review is off for the whole installation, so the per-Project values "
    "below have no effect yet."
)
RA_PRECHECK_HEADING = "AI pre-check · advisory only"
RA_PRECHECK_EMPTY_TEXT = (
    "No pre-check result is available. AI review may be disabled for this "
    "scope; the human approval workflow remains authoritative."
)


class _SettingsFormParser(HTMLParser):
    """Collect the fields a browser submits from `#settingsForm`."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.fields = []
        self._in_form = False
        self._depth = 0
        self._select = None
        self._select_value = None
        self._first_option = None
        self._textarea = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form' and a.get('id') == 'settingsForm':
            self._in_form, self._depth = True, 1
            return
        if not self._in_form:
            return
        if tag == 'form':
            self._depth += 1
        if tag == 'input' and a.get('name') and 'disabled' not in a:
            kind = a.get('type', 'text')
            if kind in ('checkbox', 'radio') and 'checked' not in a:
                return
            if kind in ('file', 'submit', 'button'):
                return
            self.fields.append((a['name'], a.get('value', '')))
        elif tag == 'select' and 'disabled' not in a:
            self._select, self._select_value, self._first_option = a.get('name'), None, None
        elif tag == 'option' and self._select:
            value = a.get('value', '')
            if self._first_option is None:
                self._first_option = value
            if 'selected' in a:
                self._select_value = value
        elif tag == 'textarea' and a.get('name') and 'disabled' not in a:
            self._textarea, self._text = a['name'], []

    def handle_endtag(self, tag):
        if not self._in_form:
            return
        if tag == 'form':
            self._depth -= 1
            if self._depth == 0:
                self._in_form = False
        elif tag == 'select' and self._select:
            value = self._select_value if self._select_value is not None else self._first_option
            self.fields.append((self._select, value or ''))
            self._select = None
        elif tag == 'textarea' and self._textarea:
            self.fields.append((self._textarea, ''.join(self._text)))
            self._textarea = None

    def handle_data(self, data):
        if self._textarea:
            self._text.append(data)


def _form_of(html):
    parser = _SettingsFormParser()
    parser.feed(html)
    return parser.fields


def _with_fields(fields, **changes):
    edited, seen = [], set()
    for name, value in fields:
        if name in changes and name not in seen:
            edited.append((name, changes[name]))
            seen.add(name)
        else:
            edited.append((name, value))
    return edited


class AiSettingsStateTestCase(unittest.TestCase):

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
                NativeEngagement,
                NativeEnvironment,
                NativeFinding,
                NativeProduct,
                NativeProject,
                NativeProjectMember,
                NativeScanTool,
                NativeTest,
            )

            users = [
                ("onbe_admin", "Admin User", "onbe_admin@test.example", "admin", None),
                ("onbe_sec", "Sec Admin", "onbe_sec@test.example", "sec_admin", None),
                ("onbe_dev", "Developer User", "onbe_dev@test.example", "user", "developer"),
            ]
            app_users = {}
            for uid, name, email, role, _access in users:
                u = User(id=uid, name=name, email=email)
                u.role = role
                db.session.add(u)
                au = NativeAppUser(email=email, first_name=name, last_name="", username=uid)
                db.session.add(au)
                app_users[uid] = au
            db.session.flush()

            portfolio = NativeProduct(name="Portfolio-ONBE")
            db.session.add(portfolio)
            db.session.flush()

            proj_global = NativeProject(name="proj-onbe-global", prod_type_id=portfolio.id, ai_review_enabled=None)
            proj_enabled = NativeProject(name="proj-onbe-enabled", prod_type_id=portfolio.id, ai_review_enabled=True)
            proj_disabled = NativeProject(name="proj-onbe-disabled", prod_type_id=portfolio.id, ai_review_enabled=False)
            db.session.add_all([proj_global, proj_enabled, proj_disabled])
            db.session.flush()

            db.session.add(NativeProjectMember(
                product_id=proj_global.id, user_id="onbe_dev", access_level="developer",
            ))

            eng = NativeEngagement(name="Eng-ONBE", product_id=proj_global.id)
            db.session.add(eng)
            db.session.flush()

            env_global = NativeEnvironment(
                name="env-global", project_id=eng.id, product_id=proj_global.id, ai_review_enabled=None,
            )
            env_enabled = NativeEnvironment(
                name="env-enabled", project_id=eng.id, product_id=proj_global.id, ai_review_enabled=True,
            )
            env_disabled = NativeEnvironment(
                name="env-disabled", project_id=eng.id, product_id=proj_global.id, ai_review_enabled=False,
            )
            db.session.add_all([env_global, env_enabled, env_disabled])
            db.session.flush()

            tool = (NativeScanTool.query.filter_by(name="Trivy Scan").first()
                    or NativeScanTool(name="Trivy Scan"))
            db.session.add(tool)
            db.session.flush()

            test_obj = NativeTest(
                title="SCA Scan",
                environment_id=env_global.id,
                scan_tool_id=tool.id,
                scan_date=date.today(),
            )
            db.session.add(test_obj)
            db.session.flush()

            finding = NativeFinding(
                test_id=test_obj.id,
                title="CVE-2026-20001 in urllib3",
                severity="High",
                date=date.today(),
                file_path="requirements.txt",
                component_name="urllib3",
                component_version="2.0.0",
                cve="CVE-2026-20001",
                active=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                risk_accepted=False,
            )
            db.session.add(finding)
            db.session.commit()

            cls.portfolio_id = portfolio.id
            cls.proj_global_id = proj_global.id
            cls.proj_enabled_id = proj_enabled.id
            cls.proj_disabled_id = proj_disabled.id
            cls.env_global_id = env_global.id
            cls.env_enabled_id = env_enabled.id
            cls.env_disabled_id = env_disabled.id
            cls.test_id = test_obj.id
            cls.finding_id = finding.id
            cls.dev_author_id = app_users["onbe_dev"].id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._reset_ai_config()

    def tearDown(self):
        self._cleanup_ra_rows()
        self._reset_ai_config()
        self.db.session.remove()
        self.ctx.pop()

    def _forget_settings_memo(self):
        from flask import g
        g.pop('_settings_request_memo', None)

    def _reset_ai_config(self):
        from models.dashboard import SystemSetting
        from models.native import NativeEnvironment, NativeProject

        for key in _AI_SETTING_KEYS:
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)

        for pid, val in (
            (self.proj_global_id, None),
            (self.proj_enabled_id, True),
            (self.proj_disabled_id, False),
        ):
            proj = self.db.session.get(NativeProject, pid)
            if proj is not None:
                proj.ai_review_enabled = val

        for eid, val in (
            (self.env_global_id, None),
            (self.env_enabled_id, True),
            (self.env_disabled_id, False),
        ):
            env = self.db.session.get(NativeEnvironment, eid)
            if env is not None:
                env.ai_review_enabled = val

        self.db.session.commit()
        self._forget_settings_memo()

    def _cleanup_ra_rows(self):
        from models.dashboard import AIReview
        from models.native import (
            NativeRiskAcceptance,
            NativeRiskAcceptanceFinding,
            NativeRiskAcceptanceRevision,
        )
        self.db.session.query(AIReview).delete(synchronize_session=False)
        self.db.session.query(NativeRiskAcceptanceFinding).delete(synchronize_session=False)
        self.db.session.query(NativeRiskAcceptanceRevision).delete(synchronize_session=False)
        self.db.session.query(NativeRiskAcceptance).delete(synchronize_session=False)
        self.db.session.commit()

    def _login(self, user_id="onbe_admin"):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def _get_html(self, path, user_id="onbe_admin"):
        self._login(user_id)
        self._forget_settings_memo()
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, (path, user_id))
        return resp.data.decode("utf-8")

    def _create_pending_ra(self, name="Pending RA ONBE", with_precheck=False, reasoning="Precheck reasoning text."):
        from models.dashboard import AIReview
        from models.native import (
            NativeRiskAcceptance,
            NativeRiskAcceptanceFinding,
            NativeRiskAcceptanceRevision,
        )
        from services.ai_review_service import RA_PRECHECK_FLOW

        ra = NativeRiskAcceptance(
            name=name,
            status='pending',
            proof="Compensating firewall rule.",
            expiration_date=date.today() + timedelta(days=30),
            created_by_id=self.dev_author_id,
            owner_id=self.dev_author_id,
        )
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(
            risk_acceptance_id=ra.id,
            finding_id=self.finding_id,
        ))
        rev = NativeRiskAcceptanceRevision(
            risk_acceptance_id=ra.id,
            revision_no=1,
            status='pending',
            name=ra.name,
            proof=ra.proof,
            expiration_date=ra.expiration_date,
            requested_by_id=self.dev_author_id,
        )
        rev.set_finding_ids([self.finding_id])
        self.db.session.add(rev)
        self.db.session.flush()
        if with_precheck:
            self.db.session.add(AIReview(
                finding_id=self.finding_id,
                status_type=RA_PRECHECK_FLOW,
                decision_ref=f"ra_precheck:{rev.id}",
                user_email='system@ai-review',
                user_name='AI-Review-Bot',
                verdict='confirmed',
                assessment='support_risk_acceptance',
                reasoning=reasoning,
                reverted=False,
            ))
        self.db.session.commit()
        return ra, rev

    @staticmethod
    def _general_tab_slice(html):
        start = html.index('id="section-General"')
        end = html.index('</section>', start)
        return html[start:end]

    @staticmethod
    def _status_band_block(html, kind):
        marker = f'data-status-band="{kind}"'
        pos = html.index(marker)
        start = html.rindex('<div ', 0, pos)
        depth = 0
        for m in re.finditer(r'</?div\b', html[start:]):
            if m.group(0) == '<div':
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    end = start + html[start:].index('>', m.start()) + 1
                    return html[start:end]
        raise AssertionError(f"Unclosed status band {kind}")

    # ------------------------------------------------------------------
    # Acceptance point 1: Settings › AI review status band
    # ------------------------------------------------------------------

    def test_settings_ai_review_off_shows_info_status_band(self):
        # Default (unset) is off; explicit '0' is also off.
        for setup in (lambda: None, lambda: self.settings.set('AI_REVIEW_ENABLED', '0')):
            self._reset_ai_config()
            setup()
            for uid in ("onbe_admin", "onbe_sec"):
                html = self._get_html("/config/settings/ai-review", uid)
                self.assertIn('data-status-band="ai_review_off"', html, uid)
                band = self._status_band_block(html, "ai_review_off")
                self.assertIn("status-band-info", band, uid)
                self.assertIn('role="status"', band, uid)
                self.assertIn(OFF_BAND_SENTENCE, band, uid)
                self.assertNotIn('data-status-band="ai_review_no_provider"', html, uid)
                self.assertNotIn(NO_PROVIDER_BAND_SENTENCE, html, uid)

    def test_settings_ai_review_no_provider_shows_warning_status_band(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        for uid in ("onbe_admin", "onbe_sec"):
            html = self._get_html("/config/settings/ai-review", uid)
            self.assertIn('data-status-band="ai_review_no_provider"', html, uid)
            band = self._status_band_block(html, "ai_review_no_provider")
            self.assertIn("status-band-warning", band, uid)
            self.assertIn('role="status"', band, uid)
            self.assertIn(NO_PROVIDER_BAND_SENTENCE, band, uid)
            self.assertNotIn('data-status-band="ai_review_off"', html, uid)
            self.assertNotIn(OFF_BAND_SENTENCE, html, uid)

    def test_settings_ai_review_adds_no_band_in_ready_paused_or_unknown(self):
        # Ready via real settings.
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')
        ready_html = self._get_html("/config/settings/ai-review")
        self.assertNotIn('data-status-band="ai_review_off"', ready_html)
        self.assertNotIn('data-status-band="ai_review_no_provider"', ready_html)
        self.assertNotIn(OFF_BAND_SENTENCE, ready_html)
        self.assertNotIn(NO_PROVIDER_BAND_SENTENCE, ready_html)

        # Paused and unknown via state() patch.
        for kind in (PAUSED, UNKNOWN):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_html("/config/settings/ai-review")
            self.assertNotIn('data-status-band="ai_review_off"', html, kind)
            self.assertNotIn('data-status-band="ai_review_no_provider"', html, kind)
            self.assertNotIn(OFF_BAND_SENTENCE, html, kind)
            self.assertNotIn(NO_PROVIDER_BAND_SENTENCE, html, kind)

    def test_other_settings_categories_do_not_render_ai_band_or_disclosure(self):
        self.settings.set('AI_REVIEW_ENABLED', '0')
        html = self._get_html("/config/settings/application")
        self.assertNotIn('data-status-band="ai_review_off"', html)
        self.assertNotIn('data-status-band="ai_review_no_provider"', html)
        self.assertNotIn('data-ai-what-is-sent', html)

    def test_settings_ai_review_computes_state_once_without_outbound_calls(self):
        self.settings.set('AI_REVIEW_ENABLED', '0')
        real_state = ai_review_state.state
        with patch('services.ai_review_state.state', wraps=real_state) as spy_state, \
                patch('requests.Session.request', side_effect=AssertionError('outbound call')), \
                patch('requests.request', side_effect=AssertionError('outbound call')), \
                patch('requests.get', side_effect=AssertionError('outbound call')), \
                patch('requests.post', side_effect=AssertionError('outbound call')):
            self._get_html("/config/settings/ai-review")
        self.assertEqual(spy_state.call_count, 1)

    # ------------------------------------------------------------------
    # Acceptance point 2: "What is sent" paragraph, guide link, inventory
    # ------------------------------------------------------------------

    def test_what_is_sent_and_guide_link_shown_at_start_of_general_tab_in_every_state(self):
        # Verify the target guide page exists in both languages.
        for lang in ("en", "tr"):
            self.assertTrue(
                (ROOT / "userdocs" / "content" / lang / "findings" / "ai-review.md").is_file(),
                f"userdocs/content/{lang}/findings/ai-review.md missing",
            )

        for kind in (OFF, NO_PROVIDER, READY, PAUSED, UNKNOWN):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_html("/config/settings/ai-review")
            general = self._general_tab_slice(html)
            self.assertIn('data-ai-what-is-sent', general, kind)
            self.assertIn(WHAT_IS_SENT_HEADING, general, kind)
            self.assertIn(WHAT_IS_SENT_BODY, html_lib.unescape(general), kind)
            self.assertIn(PROVIDER_CHOICE_SENTENCE, general, kind)
            self.assertIn('data-ai-guide-link', general, kind)
            self.assertIn('href="/docs/en/findings/ai-review.html"', general, kind)
            # "What is sent" appears at the start of the General tab, before the AI_REVIEW_ENABLED field.
            self.assertLess(general.index('data-ai-what-is-sent'), general.index('name="AI_REVIEW_ENABLED"'), kind)

    def test_what_is_sent_paragraph_fields_exist_in_prompt_inventory(self):
        html = self._get_html("/config/settings/ai-review")
        match = re.search(r'data-ai-what-is-sent-body>(.*?)</p>', html, re.S)
        self.assertIsNotNone(match, "rendered What is sent body paragraph not found")
        rendered_body = " ".join(html_lib.unescape(match.group(1)).split())
        self.assertEqual(rendered_body, WHAT_IS_SENT_BODY)

        all_finding_fields = {
            f.name for b in inventory.BUILDERS.values() for f in b.finding
        }
        all_arg_fields = {
            f.name for b in inventory.BUILDERS.values() for f in b.arguments
        }
        all_evidence_keys = {
            k for b in inventory.BUILDERS.values() for k in b.evidence_keys
        }
        all_inventory_names = all_finding_fields | all_arg_fields | all_evidence_keys

        # Every field/concept named in the first sentence maps to real inventory entries.
        # Tuple: (exact phrase in rendered paragraph, expected inventory names that must exist)
        named_fields = (
            ("title", ("title",)),
            ("severity", ("severity",)),
            ("description", ("description",)),
            ("CWE", ("cwe",)),
            ("scanner name", ("test.scan_tool.name",)),
            ("file path", ("file_path",)),
            ("line", ("line",)),
            ("code snippet", ("code_snippet",)),
            ("commit and branch", ("source_ref",)),
            ("package name", ("component_name", "finding_package")),
            ("version", ("component_version", "installed_version")),
            ("CVE", ("cve", "resolved_cve")),
            ("advisory evidence", ("advisory_id", "advisory_ids", "affected_packages")),
            ("the person's name", ("user_name",)),
            ("and note.", ("user_note",)),
        )

        first_sentence, second_sentence = rendered_body.split(". ", 1)
        first_sentence_with_dot = first_sentence + "."
        for phrase, inv_names in named_fields:
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, first_sentence_with_dot)
                for inv_name in inv_names:
                    self.assertIn(inv_name, all_inventory_names, f"{inv_name} missing from ai_prompt_inventory")

        # Verify the source_ref docstring still describes commit and branch.
        source_ref_fields = [
            f for b in inventory.BUILDERS.values() for f in b.arguments if f.name == 'source_ref'
        ]
        self.assertTrue(source_ref_fields)
        for sf in source_ref_fields:
            self.assertIn("commit", sf.source.lower())
            self.assertIn("branch", sf.source.lower())

        # Every field claimed as pattern-masked in the second sentence must match
        # the exact set of `redacted=True` fields in services/ai_prompt_inventory.py.
        redacted_inventory_fields = {
            f.name
            for b in inventory.BUILDERS.values()
            for f in (b.finding + b.arguments)
            if f.redacted
        }
        masked_phrase_to_inventory = {
            "description": "description",
            "code snippet": "code_snippet",
            "note": "user_note",
        }
        self.assertIn("Keys and passwords found in the description, code snippet and note are masked", second_sentence)
        self.assertEqual(set(masked_phrase_to_inventory.values()), redacted_inventory_fields)

    # ------------------------------------------------------------------
    # Acceptance point 3: Project management and Environments lists
    # ------------------------------------------------------------------

    def test_products_and_environments_show_note_above_table_when_shows_as_off_and_keep_chips(self):
        paths = (
            "/config/products",
            f"/config/products/{self.proj_global_id}/environments",
        )
        for path in paths:
            # Capture baseline chips when ready.
            self._reset_ai_config()
            self.settings.set('AI_REVIEW_ENABLED', '1')
            self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')
            ready_html = self._get_html(path)
            self.assertNotIn('data-ai-scope-note', ready_html, path)
            self.assertNotIn(SCOPE_NOTE_SENTENCE, ready_html, path)
            for chip_text in ('<span class="chip text-muted">Global</span>',
                              '<span class="chip text-success">Enabled</span>',
                              '<span class="chip text-danger">Disabled</span>'):
                self.assertIn(chip_text, ready_html, (path, chip_text))

            # In `off` and `no_provider` (`shows_as_off`), the note sits above the table and chips do not change.
            for label, setup in (
                ("off", lambda: self.settings.set('AI_REVIEW_ENABLED', '0')),
                ("no_provider", lambda: self.settings.set('AI_REVIEW_ENABLED', '1')),
            ):
                self._reset_ai_config()
                setup()
                real_state = ai_review_state.state
                with patch('services.ai_review_state.state', wraps=real_state) as spy_state, \
                        patch('requests.Session.request', side_effect=AssertionError('outbound call')), \
                        patch('requests.request', side_effect=AssertionError('outbound call')):
                    html = self._get_html(path)
                self.assertEqual(spy_state.call_count, 1, (path, label))
                self.assertIn('data-ai-scope-note', html, (path, label))
                self.assertIn(SCOPE_NOTE_SENTENCE, html, (path, label))
                self.assertLess(html.index('data-ai-scope-note'), html.index('<table'), (path, label))
                for chip_text in ('<span class="chip text-muted">Global</span>',
                                  '<span class="chip text-success">Enabled</span>',
                                  '<span class="chip text-danger">Disabled</span>'):
                    self.assertIn(chip_text, html, (path, label, chip_text))

    def test_products_and_environments_omit_note_in_ready_paused_unknown(self):
        paths = (
            "/config/products",
            f"/config/products/{self.proj_global_id}/environments",
        )
        for path in paths:
            for kind in (READY, PAUSED, UNKNOWN):
                with patch('services.ai_review_state.state', return_value=AiState(kind)):
                    html = self._get_html(path)
                self.assertNotIn('data-ai-scope-note', html, (path, kind))
                self.assertNotIn(SCOPE_NOTE_SENTENCE, html, (path, kind))

    # ------------------------------------------------------------------
    # Acceptance point 4: Risk acceptance list pre-check box
    # ------------------------------------------------------------------

    def test_ra_list_omits_precheck_box_without_row_when_shows_as_off(self):
        self._create_pending_ra(name="RA Without Precheck", with_precheck=False)

        for kind in (OFF, NO_PROVIDER):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_html("/risk-acceptances/?status=pending")
            self.assertIn("RA Without Precheck", html, kind)
            self.assertNotIn(RA_PRECHECK_HEADING, html, kind)
            self.assertNotIn(RA_PRECHECK_EMPTY_TEXT, html, kind)

        for kind in (READY, PAUSED, UNKNOWN):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_html("/risk-acceptances/?status=pending")
            self.assertIn("RA Without Precheck", html, kind)
            self.assertIn(RA_PRECHECK_HEADING, html, kind)
            self.assertIn(RA_PRECHECK_EMPTY_TEXT, html, kind)

    def test_ra_list_keeps_precheck_box_when_row_exists_in_every_state(self):
        self._create_pending_ra(
            name="RA With Precheck",
            with_precheck=True,
            reasoning="Verified firewall blocks external access.",
        )

        for kind in (OFF, NO_PROVIDER, READY, PAUSED, UNKNOWN):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_html("/risk-acceptances/?status=pending")
            self.assertIn("RA With Precheck", html, kind)
            self.assertIn(RA_PRECHECK_HEADING, html, kind)
            self.assertIn("Verified firewall blocks external access.", html, kind)

    def test_ra_list_computes_state_once_for_multiple_requests_with_no_outbound_call(self):
        self._create_pending_ra(name="RA One", with_precheck=False)
        self._create_pending_ra(name="RA Two", with_precheck=False)
        self.settings.set('AI_REVIEW_ENABLED', '0')
        real_state = ai_review_state.state
        with patch('services.ai_review_state.state', wraps=real_state) as spy_state, \
                patch('requests.Session.request', side_effect=AssertionError('outbound call')), \
                patch('requests.request', side_effect=AssertionError('outbound call')):
            html = self._get_html("/risk-acceptances/?status=pending")
        self.assertEqual(spy_state.call_count, 1)
        self.assertIn("RA One", html)
        self.assertIn("RA Two", html)
        self.assertNotIn(RA_PRECHECK_HEADING, html)

    # ------------------------------------------------------------------
    # Acceptance point 5: No setting value, default or save changes
    # ------------------------------------------------------------------

    def test_ai_review_defaults_and_settings_save_behaviour_unchanged(self):
        from werkzeug.datastructures import MultiDict
        from models.dashboard import SystemSetting

        # Default AI_REVIEW_ENABLED is off (False) without any DB row.
        self.assertIsNone(self.db.session.get(SystemSetting, 'AI_REVIEW_ENABLED'))
        self.assertFalse(self.settings.get_bool('AI_REVIEW_ENABLED', False))
        self.assertEqual(ai_review_state.state(self.settings), AiState(OFF))

        # Saving the rendered unchanged AI review settings page writes nothing.
        html = self._get_html("/config/settings/ai-review")
        before = {r.key: r.value for r in self.db.session.query(SystemSetting).all()}
        resp = self.client.post('/config/settings/update', data=MultiDict(_form_of(html)))
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        after = {r.key: r.value for r in self.db.session.query(SystemSetting).all()}
        self.assertEqual(after, before)
        with self.client.session_transaction() as sess:
            flashes = ' | '.join(msg for _cat, msg in sess.pop('_flashes', []))
        self.assertIn('No changes to save.', flashes)

        # Turning AI_REVIEW_ENABLED on saves normally and transitions state to no_provider.
        fields = _with_fields(_form_of(html), AI_REVIEW_ENABLED='1')
        resp = self.client.post('/config/settings/update', data=MultiDict(fields))
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self._forget_settings_memo()
        self.assertEqual(self.db.session.get(SystemSetting, 'AI_REVIEW_ENABLED').value, '1')
        self.assertEqual(ai_review_state.state(self.settings), AiState(NO_PROVIDER))

        # Saving an OpenRouter key transitions state to ready.
        html2 = self._get_html("/config/settings/ai-review")
        fields2 = _with_fields(_form_of(html2), OPENAI_API_KEY='sk-onbe-save-test')
        resp = self.client.post('/config/settings/update', data=MultiDict(fields2))
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self._forget_settings_memo()
        self.assertIsNotNone(self.db.session.get(SystemSetting, 'OPENAI_API_KEY'))
        self.assertEqual(self.settings.get('OPENAI_API_KEY'), 'sk-onbe-save-test')
        self.assertEqual(ai_review_state.state(self.settings), AiState(READY))

    def test_project_and_environment_ai_review_save_unchanged(self):
        from models.native import NativeEnvironment, NativeProject

        self._login("onbe_admin")
        # Toggle project ai_review_enabled from None -> True -> False -> None.
        for posted, expected in (('1', True), ('0', False), ('', None)):
            resp = self.client.post('/config/products', data={
                'action': 'edit',
                'id': str(self.proj_global_id),
                'name': 'proj-onbe-global',
                'prod_type_id': str(self.portfolio_id),
                'dedup_scope': 'environment',
                'criticality': 'none',
                'data_classification': 'internal',
                'ai_review_enabled': posted,
            })
            self.assertEqual(resp.status_code, 302)
            self.db.session.expire_all()
            proj = self.db.session.get(NativeProject, self.proj_global_id)
            self.assertIs(proj.ai_review_enabled, expected, posted)

        # Toggle environment ai_review_enabled from None -> True -> False -> None.
        for posted, expected in (('1', True), ('0', False), ('', None)):
            resp = self.client.post(f'/config/products/{self.proj_global_id}/environments', data={
                'action': 'edit',
                'id': str(self.env_global_id),
                'name': 'env-global',
                'type': 'ci_cd',
                'status': 'active',
                'ai_review_enabled': posted,
            })
            self.assertEqual(resp.status_code, 302)
            self.db.session.expire_all()
            env = self.db.session.get(NativeEnvironment, self.env_global_id)
            self.assertIs(env.ai_review_enabled, expected, posted)


if __name__ == '__main__':
    unittest.main()
