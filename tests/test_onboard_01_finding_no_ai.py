"""
ONBOARD-01 part C: finding page behaviour without AI review.

Covers acceptance points 2 to 7:
2. Finding without a review row in `off`: "Off" badge and off sentence; no
   "Not yet reviewed" anywhere in the response; admin & sec_admin see the
   "Settings › AI review" link beside the sentence, other roles do not.
3. Same finding in `no_provider` (second sentence), `ready` + scope allowed
   ("Not yet reviewed"), `ready` + `finding_ai_scope_allows` False ("AI review
   is off for this Project."), and `paused`/`unknown` (today's text).
4. A finding that already has an AIReview row (every verdict) renders
   identically in all five states.
5. Admin/SecAdmin "Your False Positive and Risk Accepted decisions will be
   retained even if AI disagrees." box is omitted when `shows_as_off`, shown
   otherwise.
6. Pending Risk Acceptance: without a pre-check row and `shows_as_off`, the
   "AI pre-check" notice is omitted and "Awaiting approval from a maintainer
   or Security Admin." remains; with a pre-check row, the box renders as today.
7. License (`classification == 'license'`) and `not_applicable` branches are
   unchanged in every state.
"""
import os
import re
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from services.ai_review_state import NO_PROVIDER, OFF, PAUSED, READY, UNKNOWN, AiState
from tests import pg_support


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


class FindingPageWithoutAiTestCase(unittest.TestCase):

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
                NativeProduct,
                NativeProject,
                NativeProjectMember,
                NativeScanTool,
                NativeTest,
            )

            users = [
                ("onb_admin", "Admin User", "onb_admin@test.example", "admin", None),
                ("onb_sec", "Sec Admin", "onb_sec@test.example", "sec_admin", None),
                ("onb_po", "Product Owner", "onb_po@test.example", "po", "owner"),
                ("onb_maint", "Maintainer User", "onb_maint@test.example", "user", "maintainer"),
                ("onb_dev", "Developer User", "onb_dev@test.example", "user", "developer"),
            ]
            app_users = {}
            for uid, name, email, role, _access in users:
                u = User(id=uid, name=name, email=email)
                u.role = role
                db.session.add(u)
                au = NativeAppUser(email=email, first_name=name, last_name="", username=uid)
                db.session.add(au)
                app_users[uid] = au

            bot = NativeAppUser(
                email="ai-review@secops.local",
                first_name="AI",
                last_name="Review-Bot",
                username="AI-Review-Bot",
            )
            db.session.add(bot)
            db.session.flush()

            product = NativeProduct(name="Portfolio-ONB01")
            db.session.add(product)
            db.session.flush()

            project = NativeProject(name="project-onb01", prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()

            for uid, _name, _email, _role, access in users:
                if access:
                    db.session.add(NativeProjectMember(
                        product_id=project.id, user_id=uid, access_level=access,
                    ))

            eng = NativeEngagement(name="Eng-ONB01", product_id=project.id)
            db.session.add(eng)
            db.session.flush()

            env = NativeEnvironment(name="main", project_id=eng.id, product_id=project.id)
            db.session.add(env)
            db.session.flush()

            tool = (NativeScanTool.query.filter_by(name="Trivy Scan").first()
                    or NativeScanTool(name="Trivy Scan"))
            db.session.add(tool)
            db.session.flush()

            test_obj = NativeTest(
                title="SCA Scan",
                environment_id=env.id,
                scan_tool_id=tool.id,
                scan_date=date.today(),
            )
            db.session.add(test_obj)
            db.session.commit()

            cls.product_id = product.id
            cls.project_id = project.id
            cls.env_id = env.id
            cls.test_id = test_obj.id
            cls.bot_author_id = bot.id
            cls.dev_author_id = app_users["onb_dev"].id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._reset_ai_config()

    def tearDown(self):
        self._reset_ai_config()
        self.db.session.remove()
        self.ctx.pop()

    def _reset_ai_config(self):
        from models.dashboard import SystemSetting
        from models.native import NativeEnvironment, NativeProduct, NativeProject

        for key in _AI_SETTING_KEYS:
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)
        product = self.db.session.get(NativeProduct, self.product_id)
        project = self.db.session.get(NativeProject, self.project_id)
        env = self.db.session.get(NativeEnvironment, self.env_id)
        if product is not None:
            product.ai_review_enabled = None
        if project is not None:
            project.ai_review_enabled = None
        if env is not None:
            env.ai_review_enabled = None
        self.db.session.commit()

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def _make_finding(self, **overrides):
        from models.native import NativeFinding
        data = dict(
            test_id=self.test_id,
            title="CVE-2026-10001 in requests",
            severity="High",
            date=date.today(),
            file_path="requirements.txt",
            component_name="requests",
            component_version="2.31.0",
            cve="CVE-2026-10001",
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
        )
        data.update(overrides)
        finding = NativeFinding(**data)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _get_finding_html(self, finding_id, user_id="onb_admin"):
        self._login(user_id)
        resp = self.client.get(f"/finding/{finding_id}")
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode("utf-8")

    @staticmethod
    def _ai_card_slice(html):
        start = html.index('id="ai-assessment"')
        end = html.index('>Change Status</h2>', start)
        return html[start:end]

    @staticmethod
    def _assessment_slice(html):
        start = html.index('<section id="assessment"')
        end = html.index('>Change Status</h2>', start)
        return html[start:end]

    # Acceptance point 2 ---------------------------------------------------

    def test_off_state_badge_sentence_no_not_yet_reviewed_and_role_link(self):
        self.settings.set('AI_REVIEW_ENABLED', '0')
        finding = self._make_finding()

        for staff_uid in ("onb_admin", "onb_sec"):
            html = self._get_finding_html(finding.id, staff_uid)
            card = self._ai_card_slice(html)
            self.assertNotIn("Not yet reviewed", html)
            self.assertIn(">Off</span>", card)
            self.assertIn("AI review is off on this installation. People triage this finding.", card)
            self.assertIn("Settings › AI review", card)
            self.assertIn('href="/config/settings/ai-review"', card)

        for other_uid in ("onb_po", "onb_maint", "onb_dev"):
            html = self._get_finding_html(finding.id, other_uid)
            card = self._ai_card_slice(html)
            self.assertNotIn("Not yet reviewed", html)
            self.assertIn(">Off</span>", card)
            self.assertIn("AI review is off on this installation. People triage this finding.", card)
            self.assertNotIn("Settings › AI review", card)
            self.assertNotIn("/config/settings/ai-review", card)

    # Acceptance point 3 ---------------------------------------------------

    def test_no_provider_shows_second_sentence_and_staff_link(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        finding = self._make_finding()

        admin_html = self._get_finding_html(finding.id, "onb_admin")
        admin_card = self._ai_card_slice(admin_html)
        self.assertNotIn("Not yet reviewed", admin_html)
        self.assertIn(">Off</span>", admin_card)
        self.assertIn(
            "AI review is on, but no provider is connected, so nothing is sent to a model.",
            admin_card,
        )
        self.assertIn("Settings › AI review", admin_card)

        dev_html = self._get_finding_html(finding.id, "onb_dev")
        dev_card = self._ai_card_slice(dev_html)
        self.assertNotIn("Not yet reviewed", dev_html)
        self.assertIn(
            "AI review is on, but no provider is connected, so nothing is sent to a model.",
            dev_card,
        )
        self.assertNotIn("Settings › AI review", dev_card)

    def test_ready_with_scope_open_keeps_not_yet_reviewed(self):
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')
        finding = self._make_finding()

        html = self._get_finding_html(finding.id, "onb_admin")
        card = self._ai_card_slice(html)
        self.assertIn("Not yet reviewed", card)
        self.assertNotIn("AI review is off on this installation", card)
        self.assertNotIn("AI review is off for this Project.", card)

    def test_ready_with_project_scope_off_shows_project_off_sentence(self):
        from models.native import NativeProject
        self.settings.set('AI_REVIEW_ENABLED', '1')
        self.settings.set('OPENROUTER_API_KEY', 'sk-test-ready')
        project = self.db.session.get(NativeProject, self.project_id)
        project.ai_review_enabled = False
        self.db.session.commit()

        finding = self._make_finding()
        html = self._get_finding_html(finding.id, "onb_admin")
        card = self._ai_card_slice(html)
        self.assertNotIn("Not yet reviewed", html)
        self.assertIn(">Off</span>", card)
        self.assertIn("AI review is off for this Project.", card)
        self.assertNotIn("Settings › AI review", card)

    def test_paused_and_unknown_keep_not_yet_reviewed(self):
        finding = self._make_finding()
        for kind in (PAUSED, UNKNOWN):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_finding_html(finding.id, "onb_admin")
            card = self._ai_card_slice(html)
            self.assertIn("Not yet reviewed", card, kind)

    # Acceptance point 4 ---------------------------------------------------

    def test_existing_review_rows_render_identically_in_every_state(self):
        from models.dashboard import AIReview
        from services.ai_review_service import (
            NOT_APPLICABLE_REASON,
            VERDICT_LICENCE_LIMIT,
            VERDICT_NOT_APPLICABLE,
            VERDICT_SCOPE_DISABLED,
            VERDICT_SUPERSEDED,
        )

        verdict_cases = [
            ('confirmed', 'AUTO_TRIAGE', 'valid', 'Confirmed by model.'),
            ('flagged', 'AUTO_TRIAGE', 'false_positive', 'Likely false positive.'),
            ('needs_review', 'AUTO_TRIAGE', None, 'Evidence insufficient.'),
            ('agree', 'false_p', 'uphold_false_positive', 'Agreed with dismissal.'),
            ('disagree', 'false_p', 'overturn_false_positive', 'Disagreed with dismissal.'),
            ('pending', 'AUTO_TRIAGE', None, None),
            ('failed', 'AUTO_TRIAGE', None, 'Model call timed out.'),
            (VERDICT_NOT_APPLICABLE, 'AUTO_TRIAGE', None, NOT_APPLICABLE_REASON),
            (VERDICT_SCOPE_DISABLED, 'AUTO_TRIAGE', None, 'Scope disabled.'),
            (VERDICT_SUPERSEDED, 'false_p', None, 'Superseded by newer question.'),
            (VERDICT_LICENCE_LIMIT, 'AUTO_TRIAGE', None, 'Licence limit reached.'),
        ]

        for verdict, status_type, assessment, reasoning in verdict_cases:
            finding = self._make_finding(title=f"Finding with verdict {verdict}")
            review = AIReview(
                finding_id=finding.id,
                status_type=status_type,
                user_email='system@ai-review',
                user_name='AI-Review-Bot',
                verdict=verdict,
                assessment=assessment,
                reasoning=reasoning,
                reverted=False,
                confidence=0.85 if verdict in ('confirmed', 'flagged', 'agree', 'disagree') else None,
            )
            self.db.session.add(review)
            self.db.session.commit()

            rendered = {}
            for kind in (READY, OFF, NO_PROVIDER, PAUSED, UNKNOWN):
                with patch('services.ai_review_state.state', return_value=AiState(kind)):
                    html = self._get_finding_html(finding.id, "onb_dev")
                rendered[kind] = re.sub(
                    r'name="csrf_token" value="[^"]*"',
                    'name="csrf_token" value="<TOKEN>"',
                    self._assessment_slice(html),
                )

            baseline = rendered[READY]
            for kind in (OFF, NO_PROVIDER, PAUSED, UNKNOWN):
                self.assertEqual(rendered[kind], baseline, f"verdict={verdict}, state={kind}")

    # Acceptance point 5 ---------------------------------------------------

    def test_admin_privilege_sentence_omitted_when_shows_as_off(self):
        finding = self._make_finding()
        sentence = "Your False Positive and Risk Accepted decisions will be retained even if AI disagrees."

        for staff_uid in ("onb_admin", "onb_sec"):
            for kind in (OFF, NO_PROVIDER):
                with patch('services.ai_review_state.state', return_value=AiState(kind)):
                    html = self._get_finding_html(finding.id, staff_uid)
                self.assertNotIn(sentence, html, (staff_uid, kind))

            for kind in (READY, PAUSED, UNKNOWN):
                with patch('services.ai_review_state.state', return_value=AiState(kind)):
                    html = self._get_finding_html(finding.id, staff_uid)
                self.assertIn(sentence, html, (staff_uid, kind))

    # Acceptance point 6 ---------------------------------------------------

    def _attach_pending_ra(self, finding):
        from models.native import (
            NativeRiskAcceptance,
            NativeRiskAcceptanceFinding,
            NativeRiskAcceptanceRevision,
        )
        ra = NativeRiskAcceptance(
            name=f"Pending RA for #{finding.id}",
            status='pending',
            proof="Compensating network control.",
            expiration_date=date.today() + timedelta(days=30),
            created_by_id=self.dev_author_id,
            owner_id=self.dev_author_id,
        )
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(
            risk_acceptance_id=ra.id,
            finding_id=finding.id,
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
        rev.set_finding_ids([finding.id])
        self.db.session.add(rev)
        self.db.session.commit()
        return ra, rev

    def test_pending_ra_without_precheck_omits_ai_notice_when_shows_as_off(self):
        finding = self._make_finding()
        self._attach_pending_ra(finding)

        for kind in (OFF, NO_PROVIDER):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_finding_html(finding.id, "onb_admin")
            self.assertNotIn("AI pre-check · advisory only", html, kind)
            self.assertNotIn("AI pre-check was not queued or AI review is disabled for this finding.", html, kind)
            self.assertNotIn("AI cannot approve or reject the request.", html, kind)
            self.assertIn("Awaiting approval from a maintainer or Security Admin.", html, kind)

        for kind in (READY, PAUSED, UNKNOWN):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_finding_html(finding.id, "onb_admin")
            self.assertIn("AI pre-check was not queued or AI review is disabled for this finding.", html, kind)
            self.assertIn(
                "Awaiting approval from a maintainer or Security Admin. AI cannot approve or reject the request.",
                html,
                kind,
            )

    def test_pending_ra_with_precheck_row_keeps_box_when_shows_as_off(self):
        from models.dashboard import AIReview
        from services.ai_review_service import RA_PRECHECK_FLOW

        finding = self._make_finding()
        _ra, rev = self._attach_pending_ra(finding)
        self.db.session.add(AIReview(
            finding_id=finding.id,
            status_type=RA_PRECHECK_FLOW,
            decision_ref=f"ra_precheck:{rev.id}",
            user_email='system@ai-review',
            user_name='AI-Review-Bot',
            verdict='confirmed',
            assessment='support_risk_acceptance',
            reasoning='Network isolation covers this endpoint.',
            reverted=False,
        ))
        self.db.session.commit()

        for kind in (OFF, NO_PROVIDER):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                html = self._get_finding_html(finding.id, "onb_admin")
            self.assertIn("AI pre-check · advisory only", html, kind)
            self.assertIn("Network isolation covers this endpoint.", html, kind)
            self.assertIn(
                "Awaiting approval from a maintainer or Security Admin. AI cannot approve or reject the request.",
                html,
                kind,
            )

    # Acceptance point 7 ---------------------------------------------------

    def test_license_and_not_applicable_branches_unchanged(self):
        from models.dashboard import AIReview, FindingClassification
        from services.ai_review_service import (
            NOT_APPLICABLE_REASON,
            SECRET_NOT_APPLICABLE_REASON,
            VERDICT_NOT_APPLICABLE,
        )

        # License finding (no AIReview row).
        lic_finding = self._make_finding(
            title="GPL-3.0-only in example-pkg",
            cve=None,
            tags=["license"],
        )
        self.db.session.add(FindingClassification(finding_id=lic_finding.id, source_type='license'))
        self.db.session.commit()

        # Secret not_applicable finding.
        secret_finding = self._make_finding(
            title="AWS access key",
            cve=None,
            file_path="config.yaml",
            component_name=None,
            tags=["secret"],
        )
        self.db.session.add(AIReview(
            finding_id=secret_finding.id,
            status_type='AUTO_TRIAGE',
            user_email='system@ai-review',
            user_name='AI-Review-Bot',
            verdict=VERDICT_NOT_APPLICABLE,
            reasoning=SECRET_NOT_APPLICABLE_REASON,
            reverted=False,
        ))

        # No-evidence (DAST) not_applicable finding.
        dast_finding = self._make_finding(
            title="Missing security header",
            cve=None,
            file_path="",
            component_name=None,
        )
        self.db.session.add(AIReview(
            finding_id=dast_finding.id,
            status_type='AUTO_TRIAGE',
            user_email='system@ai-review',
            user_name='AI-Review-Bot',
            verdict=VERDICT_NOT_APPLICABLE,
            reasoning=NOT_APPLICABLE_REASON,
            reverted=False,
        ))
        self.db.session.commit()

        for kind in (OFF, NO_PROVIDER):
            with patch('services.ai_review_state.state', return_value=AiState(kind)):
                lic_html = self._get_finding_html(lic_finding.id, "onb_admin")
                sec_html = self._get_finding_html(secret_finding.id, "onb_admin")
                dast_html = self._get_finding_html(dast_finding.id, "onb_admin")

            self.assertIn("AI: not applicable to licenses", lic_html, kind)
            self.assertIn("License findings are not AI-reviewed.", lic_html, kind)
            self.assertNotIn("AI review is off on this installation", lic_html, kind)
            self.assertNotIn("no provider is connected", lic_html, kind)

            self.assertIn('data-ai-na-kind="secret"', sec_html, kind)
            self.assertIn("AI review is not used for secret-scanner findings", sec_html, kind)
            self.assertNotIn("AI review is off on this installation", sec_html, kind)

            self.assertIn('data-ai-na-kind="no_evidence"', dast_html, kind)
            self.assertIn("AI review does not apply to this finding", dast_html, kind)
            self.assertNotIn("AI review is off on this installation", dast_html, kind)


if __name__ == '__main__':
    unittest.main()
