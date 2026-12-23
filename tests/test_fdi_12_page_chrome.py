"""
FDI-12: page chrome around the Assessment panel.

* The Decision card is a compact strip, present only for a decided finding.
* The sidebar Prioritisation card is gone; its itemised breakdown lives in the
  priority modal, and no hard-coded threshold ("urgent ≥ 700") is left.
* The panel speaks English and shows no internal plan references.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

_TURKISH = re.compile(r"[çğıöşüÇĞİÖŞÜ]")


class PageChromeTest(unittest.TestCase):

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
            from models.native import (NativeAppUser, NativeProduct, NativeProject, NativeEngagement,
                                       NativeEnvironment, NativeScanTool, NativeTest, NativeProjectMember)
            admin = User(id="admin_fdi12", name="Admin FDI12", email="admin_fdi12@test.com")
            admin.role = "admin"
            db.session.add(admin)
            author = NativeAppUser(email="analyst12@fd.test", first_name="Ana", last_name="Lyst", username="analyst12")
            db.session.add(author)
            pt = NativeProduct(name="Type FDI12")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="Prod FDI12", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            eng = NativeEngagement(name="Eng FDI12", product_id=prod.id)
            db.session.add(eng)
            db.session.flush()
            env = NativeEnvironment(name="Tag Release", project_id=eng.id, product_id=prod.id)
            db.session.add(env)
            tool = (NativeScanTool.query.filter_by(name="Trivy Scan").first()  # get-or-create: the IAV-01 catalog may already have written this row (ensure_defaults)
                    or NativeScanTool(name="Trivy Scan"))
            db.session.add(tool)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.add(NativeProjectMember(product_id=prod.id, user_id=admin.id, access_level="admin"))
            db.session.commit()
            cls.admin_id, cls.test_id, cls.author_id = admin.id, test.id, author.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_id)
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, **kw):
        from models.native import NativeFinding
        base = dict(test_id=self.test_id, title="CVE-2021-44228 in log4j-core", severity="Critical",
                    date=date.today(), component_name="log4j-core", component_version="2.14.1",
                    cve="CVE-2021-44228", cwe="502", cvssv3_score=10.0, active=True, false_p=False,
                    duplicate=False, out_of_scope=False, risk_accepted=False)
        base.update(kw)
        f = NativeFinding(**base)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _page(self, f):
        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode("utf-8")

    # Decision -------------------------------------------------------------

    def test_an_open_finding_has_no_decision_strip(self):
        self.assertNotIn('id="decision"', self._page(self._finding()))

    def test_a_false_positive_is_one_compact_strip_without_a_card_header(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        f = self._finding(active=False, false_p=True)
        for i, text in enumerate(("First reasoning.", "Latest reasoning: distroless image.")):
            b = NativeFalsePositive(name=f"FP {i}", created_by_id=self.author_id, owner_id=self.author_id,
                                    justification=text)
            self.db.session.add(b)
            self.db.session.flush()
            self.db.session.add(NativeFalsePositiveFinding(false_positive_id=b.id, finding_id=f.id))
        self.db.session.commit()

        html = self._page(f)
        strip = html[html.index('id="decision"'):html.index('<!-- Description Section -->')]
        self.assertEqual(strip.count('data-decision="false-positive"'), 1)
        self.assertNotIn('card-header', strip)
        self.assertIn("Dismissed as false positive", strip)
        self.assertIn("+1 earlier", strip)
        self.assertIn('href="#activity"', strip)

    def test_a_risk_acceptance_strip_links_to_the_acceptance(self):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        f = self._finding(active=False, risk_accepted=True)
        ra = NativeRiskAcceptance(name="Q4 upgrade window", status='approved', proof="Not reachable.",
                                  security_recommendation="WAF blocks JNDI strings.",
                                  expiration_date=date.today() + timedelta(days=30),
                                  created_by_id=self.author_id, approved_by_id=self.author_id,
                                  approved_at=datetime(2026, 9, 20))
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        self.db.session.commit()

        html = self._page(f)
        strip = html[html.index('id="decision"'):html.index('<!-- Description Section -->')]
        self.assertIn("Risk accepted · Q4 upgrade window", strip)
        self.assertIn(f"/risk-acceptances/{ra.id}/edit", strip)
        self.assertIn("Compensating controls:", strip)

    # One priority source --------------------------------------------------

    def test_the_prioritisation_card_is_gone_and_its_breakdown_is_in_the_modal(self):
        html = self._page(self._finding())
        self.assertNotIn(">Prioritisation</h2>", html)
        self.assertNotIn("urgent &ge; 700", html)
        self.assertNotIn("urgent ≥ 700", html)
        modal = html[html.index('id="priorityGuideModal"'):]
        self.assertIn("data-priority-breakdown", modal)
        for label in ("Exploitability", "Internet Accessible", "Handles Auth"):
            self.assertIn(label, modal)
        # The Threat block links to that modal for the full list.
        self.assertIn('data-bs-target="#priorityGuideModal"', html[html.index('data-threat-tier'):])

    def test_no_engine_is_said_in_the_threat_block(self):
        from services.threat_assessment_service import assess_threat
        from services.threat_intel_service import ResolvedIntel
        assessment = assess_threat(classification='package', finding={'cve': 'CVE-1'},
                                   resolved_intel=ResolvedIntel(0.5, False, 'vuln_intel', 'vuln_intel', True),
                                   priority_breakdown=[], priority=None)
        with self.app.test_request_context():
            module = self.app.jinja_env.get_template('partials/components.html').module
            html = str(module.threat_block(assessment))
        self.assertIn('data-priority-summary="no-engine"', html)
        self.assertIn("No scoring engine is assigned to this project", html)

    # Source classification: a badge in the summary, edited on the edit page --

    def test_the_summary_strip_names_the_classification_next_to_the_signals(self):
        html = self._page(self._finding(file_path="Java"))
        summary = html[html.index('data-assessment-summary'):]
        summary = summary[:summary.index('</div>\n\n</div>')]
        self.assertIn('data-classification-badge="package"', summary)
        self.assertIn("Package", summary)

    def test_the_finding_page_has_no_classification_buttons(self):
        f = self._finding(file_path="Java")
        html = self._page(f)
        self.assertNotIn(f"/finding/{f.id}/classify", html)
        self.assertNotIn("Source Classification", html)

    def test_the_edit_page_changes_the_classification_with_the_other_fields(self):
        from models.dashboard import FindingClassification
        from models.native import NativeNote
        f = self._finding(file_path="Java")
        self._page(f)       # the finding page stores the automatic classification
        edit = self.client.get(f"/finding/{f.id}/edit").data.decode("utf-8")
        self.assertIn('data-source-classification', edit)
        self.assertEqual(edit.count('name="source_type"'), 6)
        self.assertRegex(edit, r'value="package" autocomplete="off" checked')
        self.assertNotIn('<fieldset', edit)

        form = {"title": f.title, "severity": f.severity, "description": "d", "source_type": "sast",
                "component_name": f.component_name, "component_version": f.component_version,
                "cve": f.cve, "cwe": f.cwe, "cvssv3_score": "10.0"}
        resp = self.client.post(f"/finding/{f.id}/edit", data=form)
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(FindingClassification.query.filter_by(finding_id=f.id).one().source_type, "sast")
        note = NativeNote.query.filter_by(finding_id=f.id).order_by(NativeNote.id.desc()).first()
        self.assertIn("source_classification", note.entry)
        # Recorded as a person's classification, as POST /classify records it:
        # migration 127's reclassification leaves exactly these rows alone.
        from models.dashboard import AuditLog
        self.assertGreaterEqual(
            AuditLog.query.filter_by(action="classify_finding", target_id=str(f.id)).count(), 1)

    def test_an_unknown_classification_changes_nothing(self):
        from models.dashboard import FindingClassification
        f = self._finding(file_path="Java")
        self._page(f)
        form = {"title": "Changed title", "severity": f.severity, "description": "d", "source_type": "nonsense"}
        resp = self.client.post(f"/finding/{f.id}/edit", data=form)
        self.assertEqual(resp.status_code, 200)
        self.db.session.expire_all()
        self.assertEqual(FindingClassification.query.filter_by(finding_id=f.id).one().source_type, "package")
        from models.native import NativeFinding
        self.assertEqual(self.db.session.get(NativeFinding, f.id).title, "CVE-2021-44228 in log4j-core")

    # Layout E: content left, every control right; confidence meter; verification ----

    def _ai_review(self, f, confidence, verdict='confirmed', assessment='true_positive'):
        from models.dashboard import AIReview
        self.db.session.add(AIReview(finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                                     verdict=verdict, assessment=assessment, confidence=confidence,
                                     evidence_quality='inferred', reason_code='advisory_match',
                                     machine_verified=False, model_used='google-ai-studio:gemini-test',
                                     reasoning='The package and version match the advisory.'))
        self.db.session.commit()

    @staticmethod
    def _columns(html):
        split = html.index('<!-- RIGHT COLUMN (SIDEBAR) -->')
        return html[html.index('<!-- LEFT COLUMN -->'):split], html[split:html.index('<!-- EDIT NOTE MODAL -->')]

    @staticmethod
    def _section(html, marker):
        start = html.index(marker)
        return html[start:html.index('</section>', start)]

    def test_the_decision_column_is_the_panel_then_ai_then_change_status(self):
        """The specific decisions record why (identity verdict, AI feedback);
        Change Status only closes, so it comes last."""
        f = self._finding(file_path="Java")
        self._ai_review(f, 0.97)
        left, right = self._columns(self._page(f))
        for marker in ('id="assessment"', 'id="ai-assessment"', '>Change Status</h2>'):
            self.assertIn(marker, right)
            self.assertNotIn(marker, left)
        self.assertLess(right.index('id="assessment"'), right.index('id="ai-assessment"'))
        self.assertLess(right.index('id="ai-assessment"'), right.index('>Change Status</h2>'))
        panel = self._section(right, '<section id="assessment"')
        self.assertNotIn('id="ai-assessment"', panel)
        self.assertIn('data-classification-badge', panel)      # the summary strip stays in the panel

    def test_threat_analysis_is_a_content_card_after_technical_context(self):
        html = self._page(self._finding(file_path="Java"))
        left, right = self._columns(html)
        self.assertNotIn('data-threat-tier', right)
        threat = self._section(left, '<section id="threat"')
        self.assertIn('data-threat-tier=', threat)
        self.assertRegex(threat, r'(?s)<h2[^>]*>.*?Threat Analysis\s*</h2>')
        self.assertLess(left.index('<!-- Technical Context Section -->'), left.index('<section id="threat"'))
        self.assertLess(left.index('<section id="threat"'), left.index('id="activity"'))

    def test_environment_build_and_verification_sit_in_technical_context(self):
        from services.verification_service import SOURCE_IMPORT
        from models.native import NativeTest
        f = self._finding(file_path="Java", verified=True,
                          verified_source=SOURCE_IMPORT, verified_at=datetime(2026, 9, 14))
        test = self.db.session.get(NativeTest, self.test_id)      # the build is the scan's, not the finding's
        test.build_id = "25730"
        self.db.session.commit()
        try:
            html = self._page(f)
        finally:
            test.build_id = None
            self.db.session.commit()
        left, right = self._columns(html)
        technical = self._section(left, '<!-- Technical Context Section -->')
        self.assertIn('>Environment<', technical)
        self.assertIn('>Build ID<', technical)
        self.assertIn('25730', technical)
        self.assertIn('data-verification-row', technical)
        description = self._section(left, '<!-- Description Section -->')
        self.assertNotIn('Build ID', description)
        self.assertNotIn('>Environment<', description)
        self.assertNotIn('data-verification-row', right)

    def test_the_developer_guide_opens_from_the_page_head(self):
        html = self._page(self._finding(file_path="Java"))
        head = html[:html.index('<!-- TWO COLUMNS (MAIN + SIDEBAR) -->')]
        button = head[head.index('data-remediation-guide') - 300:head.index('How to remediate')]
        self.assertIn('data-bs-target="#statusHelpModal"', button)
        self.assertIn('id="statusHelpModal"', html)

    def test_the_first_resolve_step_fits_the_finding_type(self):
        from services.findings_service import FindingsService
        cases = (
            ("secret", dict(title="AWS key", file_path="cfg.json", line=3, cve=None, component_name=None,
                            component_version=None), "Revoke and rotate the credential"),
            ("license", dict(title="GPL-3.0-only", license_category="reciprocal", cve=None),
             "against the open-source policy"),
            ("dast", dict(title="XSS", file_path="https://app.test/search", cve=None, component_name=None,
                          component_version=None, dast_evidence={"method": "GET", "param": "q"}), "Fix how"),
            ("sast", dict(title="SQLi", file_path="orders/views.py", line=88, cve=None, component_name=None,
                          component_version=None), "Patch vulnerable code in"),
        )
        for classification, kw, expected in cases:
            f = self._finding(**kw)
            FindingsService(self.db.session).set_finding_classification(f.id, classification)
            self.db.session.commit()
            html = self._page(f)
            step = html[html.index('data-resolve-step="fix"'):]
            step = re.sub(r"<[^>]+>", "", step[:step.index('</p>')])
            self.assertIn(expected, step, classification)
            if classification != "sast":
                self.assertNotIn("Patch vulnerable code", step, classification)

    def test_notes_do_not_name_the_ai_model(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates", "finding.html")
        self.assertNotIn("model_provenance", open(path, encoding="utf-8").read())

    def test_bg_surface_is_defined(self):
        """Used ~140 times and undefined until 2026-09-27 (Bootstrap has none)."""
        css_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "static", "css", "components.css")
        self.assertRegex(open(css_path, encoding="utf-8").read(),
                         r"\.bg-surface \{ background-color: var\(--surface\) !important; \}")

    def test_the_decision_column_sticks_and_scrolls_instead_of_squashing(self):
        _, right = self._columns(self._page(self._finding(file_path="Java")))
        self.assertRegex(right, r'<div class="[^"]*\bfinding-rail\b')
        css_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "static", "css", "components.css")
        css = open(css_path, encoding="utf-8").read()
        rail = css[css.index('.finding-rail {'):]
        rail = rail[:rail.index('}')]
        for rule in ('position: sticky', 'max-height:', 'overflow-y: auto'):
            self.assertIn(rule, rail)
        # A flex column under a max-height shrinks its cards, and they clip.
        self.assertRegex(css, r'\.finding-rail > \* \{\s*flex-shrink: 0;')

    def test_the_ai_reasoning_is_printed_once_beside_a_false_positive_recommendation(self):
        f = self._finding(file_path="Java")
        self._ai_review(f, 0.9, verdict='flagged', assessment='false_positive')
        page = self._page(f)
        # FP-DECISION-CARD-01 (69ab15a3): the reasoning is the decision card's AI check Details; the AI Assessment
        # card points at the decision card instead of printing it again. Once on the whole page.
        self.assertIn('data-fpdc-check="ai"', page)
        self.assertIn('data-fpdc-details="ai"', page)
        card = page[page.index('id="ai-assessment"'):page.index('>Change Status</h2>')]
        self.assertNotIn('Review AI reasoning', card)
        self.assertIn('data-fpdc-pointer', card)
        self.assertEqual(card.count('The package and version match the advisory.'), 0)
        self.assertEqual(page.count('The package and version match the advisory.'), 1)

    def test_confidence_is_a_meter_coloured_by_value_without_the_model_name(self):
        for confidence, colour in ((0.97, 'var(--ok)'), (0.7, 'var(--sev-medium)'), (0.4, 'var(--sev-high)')):
            f = self._finding(file_path="Java")
            self._ai_review(f, confidence)
            html = self._page(f)
            card = html[html.index('id="ai-assessment"'):]
            pct = round(confidence * 100)
            self.assertIn(f'data-ai-confidence="{pct}"', card)
            self.assertIn(f'aria-valuenow="{pct}"', card)
            meter = card[card.index('role="meter"'):card.index('% confidence</span>')]
            self.assertIn(f"background: {colour}", meter, confidence)
            self.assertNotIn("gemini-test", card)

    def test_the_verification_row_never_starts_its_detail_with_a_separator(self):
        from services.verification_service import SOURCE_IMPORT
        # Verified at import: a date but no person — the case that rendered " · 2026-09-14".
        f = self._finding(verified=True, verified_source=SOURCE_IMPORT, verified_at=datetime(2026, 9, 14))
        html = self._page(f)
        row = html[html.index('data-verification-row'):]
        row = row[:row.index('</div>')]
        self.assertIn("2026-09-14", row)
        self.assertNotRegex(row, r'>\s*·')

    def test_the_fractional_spacing_utilities_are_escaped_so_they_match(self):
        """`.p-2.5` is not a selector a browser can match (the rule is dropped);
        `.p-2\\.5` is. Every fractional utility must be the escaped form."""
        css_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "static", "css", "components.css")
        css = open(css_path, encoding="utf-8").read()
        self.assertIsNone(re.search(r"^\.[a-z]+-\d\.5 \{", css, re.M), "unescaped fractional selector")
        for cls in ("gap-1", "gap-2", "p-2", "py-0", "mt-0", "px-2"):
            self.assertIn(f"\n.{cls}\\.5 {{", css)

    # English, no internal labels -----------------------------------------

    def test_the_assessment_panel_is_english_without_internal_labels(self):
        for kw in ({}, {"tags": ["license"], "title": "GPL-3.0-only", "license_category": "reciprocal", "cve": None},
                   {"tags": ["secret"], "title": "AWS key", "file_path": "cfg.json", "cve": None}):
            html = self._page(self._finding(**kw))
            start = html.index('<section id="assessment"')
            panel = html[start:html.index("Change Status", start)] + self._section(html, '<section id="threat"')
            text = re.sub(r"<[^>]+>", " ", panel)
            for label in ("Karar", "FDI-", "Signal Strip", "Uygulanamaz", "Veri yok"):
                self.assertNotIn(label, text, kw)
            self.assertIsNone(_TURKISH.search(text), (kw, _TURKISH.search(text)))


if __name__ == "__main__":
    unittest.main()
