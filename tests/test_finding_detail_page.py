"""Finding detail page: say why a finding is in its state, and where it lives.

Team feedback on the page, 2026-09-25:

1. A tag was rendered into `onclick="removeTag('{{ tag }}')"`. Jinja escapes
   `'` to `&#39;`, but the browser decodes that back to `'` before the handler
   is parsed, so a tag containing a quote ran as script for everyone who opened
   the finding — stored XSS from any project member who can add a tag.
2. Every closed state read as one grey "Inactive", and the reasons — the
   dismissal's justification, the acceptance's terms, the AI's reading — were a
   modal, a tooltip and a timeline entry several cards down.
3. The project and environment ids that the CI API asks for were printed
   nowhere; people read them out of the URL. The environment was labelled
   with the retired term "Engagement", and the portfolio never rendered at all
   (the template read `product_type`, the service returns `product_type_name`).
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeAppUser, NativeFalsePositive, NativeFalsePositiveFinding,
    NativeRiskAcceptance, NativeRiskAcceptanceFinding,
)
from services.finding_state_service import describe_finding_state


class DescribeFindingStateTestCase(unittest.TestCase):
    """Pure: no database."""

    def test_each_closed_state_is_named(self):
        cases = [
            ({'false_p': True}, 'false_positive'),
            ({'risk_accepted': True}, 'risk_accepted'),
            ({'duplicate': True}, 'duplicate'),
            ({'out_of_scope': True}, 'out_of_scope'),
            ({'mitigated_date': datetime(2026, 9, 1)}, 'fixed'),
            ({'active': True}, 'open'),
            ({}, 'closed'),
        ]
        for finding, key in cases:
            with self.subTest(key=key):
                self.assertEqual(describe_finding_state(finding)['key'], key)

    def test_a_human_decision_outranks_the_rescan_that_followed_it(self):
        state = describe_finding_state({'false_p': True, 'mitigated_date': datetime(2026, 9, 1)})
        self.assertEqual(state['label'], 'False positive')


class FindingDetailPageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        self.admin = User(id="admin-fd", name="Admin", email="admin@fd.test")
        self.admin.role = "admin"
        db.session.add(self.admin)
        self.author = NativeAppUser(email="analyst@fd.test", first_name="An",
                                    last_name="Alyst", username="analyst-fd")
        db.session.add(self.author)

        self.portfolio = NativeProduct(name="Payments Portfolio")
        db.session.add(self.portfolio); db.session.flush()
        self.project = NativeProject(name="payments-api", prod_type_id=self.portfolio.id)
        db.session.add(self.project); db.session.flush()
        self.env = NativeEnvironment(product_id=self.project.id, name="Tag Release")
        db.session.add(self.env); db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
        self.test_obj = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id,
                                   title="Trivy Scan", scan_date=date.today())
        db.session.add(self.test_obj)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _finding(self, **overrides):
        fields = dict(test_id=self.test_obj.id, title="CVE-2026-1000 in openssl",
                      severity="High", date=date.today() - timedelta(days=5),
                      active=True, false_p=False, duplicate=False, out_of_scope=False,
                      risk_accepted=False, component_name="openssl",
                      component_version="3.0.1")
        fields.update(overrides)
        f = NativeFinding(**fields)
        db.session.add(f); db.session.commit()
        return f

    def _page(self, finding):
        resp = self.client.get(f"/finding/{finding.id}")
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    # 1. Stored XSS through a tag -------------------------------------------

    def test_a_tag_with_a_quote_is_data_not_script(self):
        payload = "x');alert(document.domain);//"
        f = self._finding(tags=[payload])
        html = self._page(f)

        self.assertNotIn("removeTag('", html,
                         "a tag must never be interpolated into an inline handler")
        self.assertIn('data-tag-remove="x&#39;);alert(document.domain);//"', html)

    def test_the_finding_page_has_no_inline_event_handlers(self):
        """The no-inline-JS rule. The page's own markup, not base.html's."""
        f = self._finding(tags=["prod"])
        html = self._page(f)
        start = html.index('<!-- PAGE HEAD -->')
        end = html.index('<!-- EDIT NOTE MODAL -->')
        self.assertIsNone(re.search(r'\son(click|change|submit)=', html[start:end]))

    # 2. State and the reasons for it ---------------------------------------

    def test_an_open_finding_reads_open_and_has_no_empty_decision_card(self):
        html = self._page(self._finding())
        self.assertIn('data-finding-state="open"', html)
        self.assertNotIn('id="decision"', html)

    def test_a_fixed_finding_reads_fixed(self):
        f = self._finding(active=False, mitigated=datetime.now(timezone.utc).replace(tzinfo=None))
        self.assertIn('data-finding-state="fixed"', self._page(f))

    def test_a_false_positive_shows_who_dismissed_it_and_why(self):
        f = self._finding(active=False, false_p=True)
        bundle = NativeFalsePositive(
            name=f"FP for #{f.id}", created_by_id=self.author.id, owner_id=self.author.id,
            justification="Distroless base image; the openssl binary is not shipped.")
        db.session.add(bundle); db.session.flush()
        db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=f.id))
        db.session.commit()

        html = self._page(f)
        self.assertIn('data-finding-state="false_positive"', html)
        self.assertIn('href="#decision"', html)
        card = html[html.index('id="decision"'):html.index('<!-- Description Section -->')]
        self.assertIn("Distroless base image; the openssl binary is not shipped.", card)
        self.assertIn("analyst@fd.test", card)

    def test_a_withdrawn_dismissal_is_not_quoted_as_the_reason(self):
        f = self._finding(active=False, false_p=True)
        bundle = NativeFalsePositive(
            name="withdrawn", justification="Old reasoning, since taken back.",
            created_by_id=self.author.id, retired_at=datetime(2026, 9, 1))
        db.session.add(bundle); db.session.flush()
        db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=f.id))
        db.session.commit()

        html = self._page(f)
        self.assertNotIn("Old reasoning, since taken back.", html)
        self.assertIn("No live false-positive record carries a justification", html)

    def test_a_risk_acceptance_shows_its_terms_and_expiry(self):
        f = self._finding(active=False, risk_accepted=True)
        ra = NativeRiskAcceptance(
            name="Accepted until the Q4 base-image bump", status='approved',
            proof="Not reachable: the service has no TLS listener.",
            security_recommendation="Egress restricted by NetworkPolicy.",
            expiration_date=date.today() + timedelta(days=30),
            created_by_id=self.author.id, approved_by_id=self.author.id,
            approved_at=datetime(2026, 9, 20))
        db.session.add(ra); db.session.flush()
        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        db.session.commit()

        html = self._page(f)
        self.assertIn('data-finding-state="risk_accepted"', html)
        card = html[html.index('id="decision"'):html.index('<!-- Description Section -->')]
        self.assertIn("Not reachable: the service has no TLS listener.", card)
        self.assertIn("Egress restricted by NetworkPolicy.", card)
        self.assertIn((date.today() + timedelta(days=30)).strftime('%Y-%m-%d'), card)

    def test_ai_reasoning_is_on_the_page_not_only_in_a_tooltip(self):
        from models.dashboard import AIReview
        f = self._finding()
        db.session.add(AIReview(
            finding_id=f.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
            verdict='flagged', assessment='false_positive', confidence=0.9,
            evidence_quality='inferred', reason_code='advisory_package_mismatch',
            machine_verified=False, model_used='gemini-test',
            reasoning='The advisory names a .NET package; this artifact is Java.'))
        db.session.commit()

        html = self._page(f)
        # FDI-03 / FDI-00 Decision 5: the AI's reading moved out of #decision
        # (which is now only the human FP/RA decision). Since 2026-09-27 it is
        # its own AI Assessment card under Change Status. An open finding with
        # an AI review therefore has no #decision section at all, and the
        # reasoning is asserted where it actually renders.
        self.assertNotIn('id="decision"', html)
        ai_card = re.search(r'(<div id="ai-assessment".*?)<!-- EDIT NOTE MODAL -->',
                            html, re.DOTALL).group(1)
        # FP-DECISION-CARD-01 (69ab15a3): the reasoning is printed in the decision card's AI check (visible text, in
        # its Details), and the AI Assessment card points at it instead of printing it a second time.
        decision_card = re.search(r'(id="fpDecisionCard".*?data-fpdc-check="ai".*?</details>)', html, re.DOTALL).group(1)
        self.assertIn("The advisory names a .NET package; this artifact is Java.", decision_card)
        self.assertEqual(html.count("The advisory names a .NET package; this artifact is Java."), 1)
        self.assertIn('data-fpdc-pointer', ai_card)
        # AMB-03: an unverified mismatch claim is labelled as the model's own.
        self.assertIn("the advisory data did not confirm it", ai_card)
        self.assertNotIn('title="The advisory names', html)

    # 3. Where it lives, and the ids the API asks for -------------------------

    def test_breadcrumb_names_portfolio_project_and_environment(self):
        html = self._page(self._finding())
        start = html.index('aria-label="breadcrumb"')
        crumbs = html[start:html.index('</nav>', start)]
        self.assertIn("Payments Portfolio", crumbs)
        self.assertIn(f'href="/project/{self.project.id}"', crumbs)
        self.assertIn(f'href="/project/{self.project.id}?environment_id={self.env.id}"', crumbs)
        self.assertIn("Tag Release", crumbs)

    def test_project_and_environment_ids_are_copyable(self):
        f = self._finding()
        html = self._page(f)
        self.assertIn(f'data-copy="{f.id}"', html)
        self.assertIn(f'data-copy="{self.project.id}"', html)
        self.assertIn(f'data-copy="{self.env.id}"', html)
        self.assertNotIn('>Engagement<', html)

    def test_project_page_prints_project_and_environment_ids(self):
        resp = self.client.get(f"/project/{self.project.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn(f'aria-label="Copy Project ID {self.project.id}"', html)
        self.assertIn(f'aria-label="Copy Env ID {self.env.id}"', html)


if __name__ == '__main__':
    unittest.main()
