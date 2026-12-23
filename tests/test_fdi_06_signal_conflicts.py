"""
FDI-06: signal conflicts made visible.

Part A (no database) pins each conflict rule with one positive and one negative
case, plus the two global contracts: nothing is emitted when the signals agree,
and license findings never emit anything.

Part B renders the real finding page to prove the notice is actually wired: a
conflicting finding draws it, a clean one draws nothing at all.
"""
import os
import re
import sys
import unittest
from datetime import date
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support  # noqa: E402
from services.signal_conflict_service import (  # noqa: E402
    CONFLICT_ADVISORY_MISMATCH_VS_AI_VALID,
    CONFLICT_AI_FP_VS_ADVISORY_MATCH,
    CONFLICT_AI_FP_VS_KEV,
    CONFLICT_FP_MARKED_THEN_KEV,
    TONE,
    ai_confirms_valid,
    ai_recommends_false_positive,
    detect_signal_conflicts,
)


def _review(verdict, status_type='AUTO_TRIAGE', assessment=None, reverted=False):
    return SimpleNamespace(verdict=verdict, status_type=status_type,
                           assessment=assessment, reverted=reverted)


def _intel(kev=False, kev_date_added=None, epss=0.0):
    return SimpleNamespace(kev=kev, kev_date_added=kev_date_added, epss=epss)


def _advisory(verdict, packages=None):
    return SimpleNamespace(verdict=verdict, advisory_packages=packages or [])


def _codes(conflicts):
    return [c['code'] for c in conflicts]


class SignalConflictRuleTestCase(unittest.TestCase):
    """Part A — the pure rule function, no database and no app."""

    # -- Rule 1: AI false positive vs CISA KEV ------------------------------

    def test_rule1_positive_ai_fp_while_kev_listed(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            resolved_intel=_intel(kev=True),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertIn(CONFLICT_AI_FP_VS_KEV, _codes(conflicts))
        self.assertIn('CISA KEV', conflicts[0]['message'])

    def test_rule1_negative_cve_not_in_kev(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            resolved_intel=_intel(kev=False),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertNotIn(CONFLICT_AI_FP_VS_KEV, _codes(conflicts))

    def test_rule1_negative_ai_confirms_the_finding(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            resolved_intel=_intel(kev=True),
            completed_review=_review('confirmed'),
        )
        self.assertNotIn(CONFLICT_AI_FP_VS_KEV, _codes(conflicts))

    def test_rule1_suppressed_once_the_finding_is_dismissed(self):
        """AI agreeing with a decision that was already taken is not a conflict."""
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': True},
            resolved_intel=_intel(kev=True),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertNotIn(CONFLICT_AI_FP_VS_KEV, _codes(conflicts))
        self.assertIn(CONFLICT_FP_MARKED_THEN_KEV, _codes(conflicts))

    # -- Rule 2: AI false positive vs advisory match ------------------------

    def test_rule2_positive_ai_fp_while_advisory_names_the_package(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('match', [{'name': 'log4j-core'}]),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertIn(CONFLICT_AI_FP_VS_ADVISORY_MATCH, _codes(conflicts))

    def test_rule2_negative_advisory_is_a_mismatch(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('mismatch', [{'name': 'langchain-core'}]),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertNotIn(CONFLICT_AI_FP_VS_ADVISORY_MATCH, _codes(conflicts))

    def test_rule2_negative_no_advisory_verdict(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertNotIn(CONFLICT_AI_FP_VS_ADVISORY_MATCH, _codes(conflicts))

    # -- Rule 3: advisory mismatch vs AI "it is real" -----------------------

    def test_rule3_positive_mismatch_but_ai_calls_it_valid(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('mismatch', [{'name': 'langchain-core'}]),
            completed_review=_review('confirmed'),
        )
        self.assertIn(CONFLICT_ADVISORY_MISMATCH_VS_AI_VALID, _codes(conflicts))
        # The named package is carried into the message.
        message = next(c['message'] for c in conflicts
                       if c['code'] == CONFLICT_ADVISORY_MISMATCH_VS_AI_VALID)
        self.assertIn('langchain-core', message)

    def test_rule3_negative_mismatch_and_ai_also_says_fp(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('mismatch', [{'name': 'langchain-core'}]),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertNotIn(CONFLICT_ADVISORY_MISMATCH_VS_AI_VALID, _codes(conflicts))

    def test_rule3_negative_ai_agrees_with_the_advisory(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('match', [{'name': 'log4j-core'}]),
            completed_review=_review('confirmed'),
        )
        self.assertEqual(conflicts, [])

    # -- Rule 4: false positive marked, CVE later entered KEV ---------------

    def test_rule4_positive_kev_added_after_the_fp_decision(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': True},
            resolved_intel=_intel(kev=True, kev_date_added=date(2026, 5, 1)),
            fp_decided_at='2026-01-15T10:00:00+00:00',
        )
        self.assertIn(CONFLICT_FP_MARKED_THEN_KEV, _codes(conflicts))
        message = conflicts[0]['message']
        self.assertIn('2026-01-15', message)
        self.assertIn('2026-05-01', message)

    def test_rule4_positive_without_dates_states_the_present_tense(self):
        """No KEV date or no decision date: still fires, but cannot say 'after'."""
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': True},
            resolved_intel=_intel(kev=True),
        )
        self.assertIn(CONFLICT_FP_MARKED_THEN_KEV, _codes(conflicts))
        self.assertIn('is now in CISA KEV', conflicts[0]['message'])

    def test_rule4_negative_cve_is_not_in_kev(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': True},
            resolved_intel=_intel(kev=False),
            fp_decided_at='2026-01-15T10:00:00+00:00',
        )
        self.assertNotIn(CONFLICT_FP_MARKED_THEN_KEV, _codes(conflicts))

    def test_rule4_negative_kev_predates_the_fp_decision(self):
        """KEV was already known when the decision was taken: not 'after'."""
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': True},
            resolved_intel=_intel(kev=True, kev_date_added=date(2025, 3, 1)),
            fp_decided_at='2026-01-15T10:00:00+00:00',
        )
        message = conflicts[0]['message']
        self.assertIn('is now in CISA KEV', message)
        self.assertNotIn('after the false-positive decision', message)

    # -- Global contracts ---------------------------------------------------

    def test_no_conflict_emits_nothing_at_all(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('match', [{'name': 'log4j-core'}]),
            resolved_intel=_intel(kev=True, kev_date_added=date(2021, 12, 10)),
            completed_review=_review('confirmed'),
        )
        self.assertEqual(conflicts, [])

    def test_license_findings_never_conflict(self):
        """License findings are not vulnerabilities (FDI-00 Decision 7)."""
        conflicts = detect_signal_conflicts(
            classification='license',
            finding={'false_p': True},
            advisory_verdict=_advisory('mismatch', [{'name': 'gpl-dependency'}]),
            resolved_intel=_intel(kev=True, kev_date_added=date(2026, 5, 1)),
            completed_review=_review('flagged', assessment='false_positive'),
            fp_decided_at='2026-01-15T10:00:00+00:00',
        )
        self.assertEqual(conflicts, [])

    def test_every_message_carries_the_warning_tone_not_a_severity(self):
        conflicts = detect_signal_conflicts(
            classification='package',
            finding={'false_p': False},
            advisory_verdict=_advisory('match', [{'name': 'log4j-core'}]),
            resolved_intel=_intel(kev=True),
            completed_review=_review('flagged', assessment='false_positive'),
        )
        self.assertTrue(conflicts)
        for conflict in conflicts:
            self.assertEqual(conflict['tone'], TONE)
            self.assertTrue(conflict['message'])

    # -- Predicates ---------------------------------------------------------

    def test_ai_recommends_false_positive_is_flow_aware(self):
        self.assertTrue(ai_recommends_false_positive(
            _review('flagged', assessment='false_positive')))
        # Same verdict on the false_p flow means the OPPOSITE thing.
        self.assertFalse(ai_recommends_false_positive(
            _review('flagged', status_type='false_p')))
        self.assertFalse(ai_recommends_false_positive(_review('confirmed')))
        self.assertFalse(ai_recommends_false_positive(None))

    def test_ai_confirms_valid_is_flow_aware(self):
        self.assertTrue(ai_confirms_valid(_review('confirmed')))
        self.assertFalse(ai_confirms_valid(_review('confirmed', status_type='risk_accepted')))
        self.assertFalse(ai_confirms_valid(_review('flagged', assessment='false_positive')))


class SignalConflictRenderTestCase(unittest.TestCase):
    """Part B — the notice is wired into the real finding page."""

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

            from models import db, User
            from models.native import (
                NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
                NativeEnvironment, NativeScanTool, NativeTest, NativeProjectMember,
            )

            admin = User(id="admin_fdi6", name="Admin FDI6", email="admin_fdi6@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.flush()
            db.session.add(NativeAppUser(email="admin_fdi6@test.com", first_name="Admin",
                                         last_name="FDI6", username="admin_fdi6"))

            pt = NativeProduct(name="Type FDI6")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="Prod FDI6", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            proj = NativeEngagement(name="Proj FDI6", product_id=prod.id)
            db.session.add(proj)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name="Trivy Scan")
            db.session.add(tool)
            db.session.flush()
            test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                                  scan_date=date.today())
            db.session.add(test_obj)
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=prod.id, user_id=admin.id,
                                               access_level="admin"))
            db.session.commit()
            cls.admin_id = admin.id
            cls.test_id = test_obj.id
            db.session.remove()

    @classmethod
    def tearDownClass(cls):
        from models import db
        with cls.app.app_context():
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._login(self.admin_id)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def _make_finding(self, **kwargs):
        from models.native import NativeFinding
        defaults = {
            "test_id": self.test_id,
            "title": "Sample Finding",
            "severity": "High",
            "date": date.today(),
            "component_name": "log4j-core",
            "component_version": "2.14.1",
            "active": True,
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "risk_accepted": False,
        }
        defaults.update(kwargs)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _extract_assessment_section(self, html):
        match = re.search(r'<section id="assessment"[^>]*>(.*?)</section>', html, re.DOTALL)
        self.assertIsNotNone(match, "Assessment section not found in rendered HTML")
        return match.group(1)

    def test_conflicting_finding_draws_the_notice(self):
        """AI says false positive, CISA KEV says actively exploited: both shown."""
        from models.dashboard import AIReview
        from models.native import NativeVulnIntel

        f = self._make_finding(cve="CVE-2099-0001", kev_listed=False)
        self.db.session.add(NativeVulnIntel(
            cve="CVE-2099-0001", epss_score=0.42, kev_listed=True,
            kev_date_added=date(2026, 5, 1),
        ))
        self.db.session.add(AIReview(
            finding_id=f.id, verdict="flagged", status_type="AUTO_TRIAGE",
            assessment="false_positive", user_email="system@ai-review",
            reasoning="Only reachable from test code",
        ))
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)

        # The notice is drawn, at the top of the panel, and the summary strip
        # marks that a conflict exists rather than claiming the signals agree.
        self.assertIn('data-signal-conflicts', assessment)
        self.assertIn("Signal conflict:", assessment)
        self.assertIn("Signal conflict (1)", assessment)
        self.assertIn("AI suggests a false positive, but the CVE is in CISA KEV", assessment)
        # The notice carries the warning tone, not a severity colour.
        self.assertNotIn("var(--sev-critical)", assessment.split('data-signal-conflicts')[1][:600])

    def test_clean_finding_draws_nothing(self):
        """No conflict means no marker, no chip, no empty box."""
        f = self._make_finding(cve="CVE-2099-0002", kev_listed=False)

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)

        self.assertNotIn('data-signal-conflicts', assessment)
        self.assertNotIn("Signal conflict:", assessment)
        self.assertNotIn("Signal conflict (", assessment)


if __name__ == "__main__":
    unittest.main()
