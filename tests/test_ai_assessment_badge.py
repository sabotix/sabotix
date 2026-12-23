"""The AI verdict vocabulary is flow-dependent; reading it flat inverts it.

`verdict` means opposite things on the two review paths:

  AUTO_TRIAGE    the AI reviews the FINDING.
                 confirmed -> real finding | flagged -> probably a false positive
  false_p /      the AI reviews a HUMAN'S DECISION to dismiss the finding.
  risk_accepted  confirmed -> the dismissal was right
                 flagged   -> the dismissal was wrong and gets reverted

The sidebar badge mapped `flagged -> "AI: Likely False Positive"` for every
flow, so a finding whose False Positive had just been OVERTURNED as improper
displayed "AI: Likely False Positive" beside a note saying the exact opposite.
"""

from tests import pg_support
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.dashboard import AIReview
from models.native import (
    NativeProject, NativeEngagement, NativeEnvironment, NativeTest,
    NativeScanTool, NativeFinding,
)
from services.ai_review_service import describe_ai_assessment



class TestDescribeAIAssessment(unittest.TestCase):
    """The semantics, isolated from any rendering."""

    def test_auto_triage_flagged_means_likely_false_positive(self):
        d = describe_ai_assessment('AUTO_TRIAGE', 'flagged')
        self.assertEqual(d['label'], 'Likely false positive')

    def test_auto_triage_confirmed_means_the_finding_is_real(self):
        d = describe_ai_assessment('AUTO_TRIAGE', 'confirmed')
        self.assertEqual(d['label'], 'Confirmed valid')
        self.assertEqual(d['tone'], 'positive')

    def test_flagged_false_p_means_NOT_a_false_positive(self):
        """The inversion that shipped: this is the opposite of AUTO_TRIAGE."""
        d = describe_ai_assessment('false_p', 'flagged', reverted=True)
        self.assertEqual(d['label'], 'Not a false positive')
        self.assertEqual(d['tone'], 'negative')
        self.assertNotIn('Likely false positive', d['label'])

    def test_flagged_false_p_kept_by_secadmin_is_marked_as_kept(self):
        d = describe_ai_assessment('false_p', 'flagged', reverted=False)
        self.assertEqual(d['label'], 'Not a false positive (kept)')

    def test_confirmed_false_p_means_the_dismissal_was_right(self):
        d = describe_ai_assessment('false_p', 'confirmed')
        self.assertEqual(d['label'], 'False positive confirmed')
        # Not "positive": the AI agreeing a finding is junk is not good news.
        self.assertEqual(d['tone'], 'neutral')

    def test_risk_acceptance_verdicts_never_mention_false_positives(self):
        for verdict, reverted in (('confirmed', False), ('flagged', True), ('flagged', False)):
            d = describe_ai_assessment('risk_accepted', verdict, reverted=reverted)
            self.assertNotIn('false positive', d['label'].lower(),
                             f"risk_accepted/{verdict} leaked false-positive wording")
            self.assertIn('Risk acceptance', d['label'])

    def test_pending_and_failed_have_nothing_to_report(self):
        for verdict in ('pending', 'failed', None, ''):
            self.assertIsNone(describe_ai_assessment('false_p', verdict))


class TestAIAssessmentBadgeRendering(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin-aibadge", name="Admin", email="admin@aibadge.test")
        self.admin.role = "admin"
        db.session.add(self.admin)

        prod = NativeProject(name="Badge Project")
        db.session.add(prod); db.session.commit()
        eng = NativeEngagement(product_id=prod.id, name="eng")
        db.session.add(eng); db.session.commit()
        env = NativeEnvironment(project_id=eng.id, product_id=prod.id, name="Production")
        db.session.add(env); db.session.commit()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.commit()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy Scan")
        db.session.add(test); db.session.commit()

        self.finding = NativeFinding(
            test_id=test.id, title="CVE-2025-15649 in IO::Uncompress::Unzip",
            severity="High", date=date.today() - timedelta(days=1),
            active=True, verified=True, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False,
            component_name="IO-Compress",
        )
        db.session.add(self.finding); db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _review(self, status_type, verdict, reverted=False, minutes_ago=0, note=None):
        db.session.add(AIReview(
            finding_id=self.finding.id, status_type=status_type,
            user_email='reviewer@example.com', user_name='Jane Reviewer',
            verdict=verdict, reverted=reverted, reasoning='reasoning text',
            created_at=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
        ))
        db.session.commit()
        if note:
            # The per-note chips only render against an actual AI-Review-Bot
            # note, the same way production writes one in _handle_verdict.
            ds = self.app.config['DOJO_SERVICE']
            author_id = ds.resolve_auth_user_id('ai-review@secops.local', 'AI-Review-Bot')
            ds.add_finding_note(self.finding.id, note, author_id)

    def _badge(self):
        body = self.client.get(f'/finding/{self.finding.id}').data.decode()
        # The badge is a link to the Decision card now, not a bare span.
        m = re.search(r'AI Assessment</span>.*?AI: ([^<]+)</(?:span|a)>', body, re.S)
        return m.group(1).strip() if m else None

    def test_overturned_false_positive_does_not_claim_a_false_positive(self):
        """The reported case: AI confirmed the finding, a human marked it FP,
        the AI overturned that -- and the badge said "Likely False Positive"."""
        self._review('AUTO_TRIAGE', 'confirmed', minutes_ago=60)
        self._review('false_p', 'flagged', reverted=True, minutes_ago=0)

        badge = self._badge()
        self.assertEqual(badge, 'Not a false positive')

    def test_auto_triage_flagged_still_reads_as_a_likely_false_positive(self):
        self._review('AUTO_TRIAGE', 'flagged')
        self.assertEqual(self._badge(), 'Likely false positive')

    def test_human_can_apply_structured_ai_false_positive_recommendation(self):
        from models.dashboard import AuditLog
        from models.native import NativeFalsePositiveFinding

        review = AIReview(
            finding_id=self.finding.id,
            status_type='AUTO_TRIAGE',
            user_email='system@ai-review',
            user_name='AI-Review-Bot',
            verdict='flagged',
            assessment='false_positive',
            confidence=0.98,
            evidence_quality='authoritative',
            reason_code='advisory_package_mismatch',
            evidence_json='{}',
            missing_evidence_json='[]',
            prompt_version='structured-v1',
            parse_mode='strict_json',
            machine_verified=True,
            reasoning='Reviewed advisory names a different package.',
        )
        db.session.add(review)
        db.session.commit()

        body = self.client.get(f'/finding/{self.finding.id}').data.decode()
        # FP-DECISION-CARD-01: the page offers the decision card; the apply route itself still answers.
        self.assertNotIn('Review & apply AI recommendation', body)
        self.assertIn('data-fpdc-check="ai"', body)

        response = self.client.post(
            f'/finding/{self.finding.id}/ai-review/{review.id}/apply-false-positive',
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        db.session.refresh(self.finding)
        db.session.refresh(review)
        self.assertTrue(self.finding.false_p)
        self.assertFalse(self.finding.active)
        self.assertEqual(review.human_assessment, 'correct')
        self.assertIsNotNone(
            db.session.query(NativeFalsePositiveFinding)
            .filter_by(finding_id=self.finding.id)
            .first()
        )
        self.assertIsNotNone(
            db.session.query(AuditLog)
            .filter_by(action='ai_false_positive_applied', target_id=str(self.finding.id))
            .first()
        )

    def test_interactive_flagged_review_cannot_be_applied_as_ai_fp(self):
        review = AIReview(
            finding_id=self.finding.id,
            status_type='false_p',
            user_email='analyst@example.com',
            verdict='flagged',
            assessment='reject_false_positive',
            reasoning='This is a real vulnerability.',
        )
        db.session.add(review)
        db.session.commit()

        response = self.client.post(
            f'/finding/{self.finding.id}/ai-review/{review.id}/apply-false-positive',
            follow_redirects=True,
        )
        self.assertIn(b'not an applicable false-positive recommendation', response.data)
        db.session.refresh(self.finding)
        self.assertFalse(self.finding.false_p)

    def test_rejected_risk_acceptance_does_not_mention_false_positives(self):
        self._review('risk_accepted', 'flagged', reverted=True)
        self.assertEqual(self._badge(), 'Risk acceptance rejected')

    def test_confirmed_dismissal_is_not_a_green_confirmed_chip(self):
        """A false_p review the AI agreed with must not display the same
        green CONFIRMED chip the AUTO_TRIAGE flow uses for a valid finding."""
        self._review('false_p', 'confirmed',
                     note="\U0001F916 AI Review \u2014 Decision Confirmed\n\n"
                          "The False Positive decision by Jane Reviewer has been confirmed as correct.")
        body = self.client.get(f'/finding/{self.finding.id}').data.decode()
        self.assertIn('DISMISSAL UPHELD', body)
        # The AUTO_TRIAGE chip must not be what a dismissal review shows.
        self.assertNotIn('>CONFIRMED', body)

    def test_badge_falls_back_when_the_review_is_still_pending(self):
        self._review('false_p', 'pending')
        body = self.client.get(f'/finding/{self.finding.id}').data.decode()
        # FDI-03/12: the badge lives in the Assessment summary strip now; the
        # old "AI Assessment" metadata card it was anchored on is gone. A
        # pending review must read as in progress there, never as a verdict.
        strip = re.search(r'<div data-assessment-summary.*?</div>\s*</div>', body, re.S).group(0)
        self.assertIn('AI In Progress', strip)
        self.assertNotRegex(strip, r'AI: (Likely false positive|Confirmed|True positive)')


if __name__ == '__main__':
    unittest.main()


class TestModelProvenance(unittest.TestCase):
    """`model_used` records WHO WE CALLED as a prefix; the UI was stripping it.

    OpenRouter reports the upstream that actually served a request, so
    _call_llm() stores "openrouter:<model> via <upstream>". Rendering that as
    `split('/')[-1]` deleted the "openrouter:" prefix and left
    "gemini-3.7-flash via Google AI Studio" — reading as a direct Google AI
    Studio call on a request that went to OpenRouter.
    """

    def test_openrouter_with_upstream_names_both(self):
        from services.ai_review_service import describe_model_used
        d = describe_model_used('openrouter:google/gemini-3.7-flash via Google AI Studio')
        self.assertEqual(d['provider'], 'OpenRouter')
        self.assertEqual(d['upstream'], 'Google AI Studio')
        self.assertEqual(d['model'], 'gemini-3.7-flash')

    def test_openrouter_without_upstream_still_names_openrouter(self):
        from services.ai_review_service import describe_model_used
        d = describe_model_used('openrouter:z-ai/glm-5.2')
        self.assertEqual(d['provider'], 'OpenRouter')
        self.assertIsNone(d['upstream'])
        self.assertEqual(d['model'], 'glm-5.2')

    def test_direct_google_call_is_not_confused_with_a_routed_one(self):
        from services.ai_review_service import describe_model_used
        direct = describe_model_used('google-ai-studio:gemini-3.1-flash-lite')
        routed = describe_model_used('openrouter:google/gemini-3.1-flash-lite via Google AI Studio')
        self.assertEqual(direct['provider'], 'Google AI Studio')
        self.assertIsNone(direct['upstream'])
        self.assertEqual(routed['provider'], 'OpenRouter')
        self.assertNotEqual(direct['provider'], routed['provider'])

    def test_legacy_rows_claim_no_provider(self):
        from services.ai_review_service import describe_model_used
        d = describe_model_used('google/gemini-3-flash-preview')
        self.assertIsNone(d['provider'])
        self.assertEqual(d['model'], 'gemini-3-flash-preview')
        self.assertIsNone(describe_model_used(None))
        self.assertIsNone(describe_model_used(''))


class TestModelProvenanceFilter(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def _render(self, value):
        from flask import render_template_string
        return render_template_string("{{ v|model_provenance }}", v=value)

    def test_routed_call_credits_openrouter_first(self):
        out = self._render('openrouter:google/gemini-3.7-flash via Google AI Studio')
        self.assertEqual(out, 'gemini-3.7-flash · OpenRouter → Google AI Studio')
        # The bug: this exact text implied a direct Google AI Studio call.
        self.assertNotEqual(out, 'gemini-3.7-flash via Google AI Studio')

    def test_direct_call_reads_as_direct(self):
        self.assertEqual(self._render('google-ai-studio:gemini-3.1-flash-lite'),
                         'gemini-3.1-flash-lite · Google AI Studio')

    def test_legacy_row_makes_no_provider_claim(self):
        out = self._render('z-ai/glm-5.2:free')
        self.assertEqual(out, 'glm-5.2:free')
        self.assertNotIn('OpenRouter', out)
        self.assertNotIn('Google', out)

    def test_missing_value_is_unknown(self):
        self.assertEqual(self._render(None), 'Unknown')


class TestAiReviewNotePairing(unittest.TestCase):
    """Notes were paired to reviews by POSITION, not content.

    finding.html matched a note to its review with `{% set current_review = r %}`
    inside a `{% for %}` — which in Jinja does not escape the loop, so the match
    was dead code and every note fell through to `ai_reviews[0]`, the NEWEST row.
    On #164824 (one successful review, then 17 failed retries) that attached the
    completed review's note to a failed row: wrong verdict chip, wrong model, and
    the assessment buttons posting the failed row's id — which is how a human
    "Correct" assessment ended up stored against a verdict that never happened.
    """

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models.native import NativeAppUser
        self.admin = User(id="admin-pairing", name="Jane Reviewer", email="jane@pairing.test")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.add(NativeAppUser(email='ai-review@secops.local', first_name='AI',
                                     last_name='Review-Bot', username='AI-Review-Bot'))
        db.session.commit()

        prod = NativeProject(name="Pairing Project")
        db.session.add(prod); db.session.commit()
        eng = NativeEngagement(product_id=prod.id, name="eng")
        db.session.add(eng); db.session.commit()
        env = NativeEnvironment(project_id=eng.id, product_id=prod.id, name="Production")
        db.session.add(env); db.session.commit()
        tool = NativeScanTool(name="Dependency Check Scan")
        db.session.add(tool); db.session.commit()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="DC")
        db.session.add(test); db.session.commit()

        self.finding = NativeFinding(
            test_id=test.id, title="netty-codec-memcache | CVE-2026-47691",
            severity="Critical", date=date.today() - timedelta(days=12),
            active=True, verified=True, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, component_name="netty-codec-memcache",
        )
        db.session.add(self.finding); db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _build_one_success_then_failures(self, failures=17):
        """The exact shape of #164824."""
        reasoning = ("The CVE-2026-47691 vulnerability is in DnsResolveContext, which lives "
                     "in the netty-resolver-dns module - NOT in netty-codec-memcache.")
        good = AIReview(
            finding_id=self.finding.id, status_type='AUTO_TRIAGE',
            user_email='system@ai-review', user_name='AI-Review-Bot',
            verdict='flagged', reverted=False, reasoning=reasoning,
            model_used='openrouter:google/gemini-3.7-flash via Google AI Studio',
            created_at=datetime.now(timezone.utc) - timedelta(hours=6),
        )
        db.session.add(good); db.session.commit()

        ds = self.app.config['DOJO_SERVICE']
        author_id = ds.resolve_auth_user_id('ai-review@secops.local', 'AI-Review-Bot')
        ds.add_finding_note(
            self.finding.id,
            "\U0001F916 AI Auto-Triage: Potential False Positive identified.\n\n"
            f"Reasoning: {reasoning}", author_id)

        for i in range(failures):
            db.session.add(AIReview(
                finding_id=self.finding.id, status_type='AUTO_TRIAGE',
                user_email='system@ai-review', user_name='AI-Review-Bot',
                verdict='failed', reverted=False,
                reasoning='The AI model call failed or returned an empty response',
                created_at=datetime.now(timezone.utc) - timedelta(minutes=60 - i),
            ))
        db.session.commit()
        return good

    def test_note_is_paired_to_the_review_whose_reasoning_it_carries(self):
        good = self._build_one_success_then_failures()
        body = self.client.get(f'/finding/{self.finding.id}').data.decode()

        # The assessment form must post the COMPLETED review's id, not the
        # newest failed row's.
        self.assertIn(f'name="review_id" value="{good.id}"', body)
        # And the note must show the flagged chip, not a failed row's blank.
        self.assertIn('POTENTIAL FALSE POSITIVE', body)

    def test_failed_banner_does_not_contradict_a_completed_review(self):
        self._build_one_success_then_failures()
        body = self.client.get(f'/finding/{self.finding.id}').data.decode()

        self.assertIn('Latest AI review attempt failed', body)
        self.assertNotIn('AI Review Failed', body)

    def test_a_genuine_total_failure_still_says_so(self):
        for i in range(3):
            db.session.add(AIReview(
                finding_id=self.finding.id, status_type='AUTO_TRIAGE',
                user_email='system@ai-review', user_name='AI-Review-Bot',
                verdict='failed', reverted=False, reasoning='boom',
                created_at=datetime.now(timezone.utc) - timedelta(minutes=i),
            ))
        db.session.commit()
        body = self.client.get(f'/finding/{self.finding.id}').data.decode()

        self.assertIn('AI Review Failed', body)
        self.assertNotIn('Latest AI review attempt failed', body)

    def test_assessor_is_shown_by_name_not_email(self):
        good = self._build_one_success_then_failures(failures=0)
        good.human_assessment = 'correct'
        good.assessed_by_email = self.admin.email
        db.session.commit()

        body = self.client.get(f'/finding/{self.finding.id}').data.decode()
        self.assertIn('by Jane Reviewer', body)
        self.assertNotIn(f'by {self.admin.email}', body)
