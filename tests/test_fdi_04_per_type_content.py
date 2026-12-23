"""
FDI-04: Type-based content contract for Assessment Panel (Threat block: FDI-09; copy: FDI-12).

Validates that:
1. SCA/PyPI mismatch finding renders package mismatch advisory details; without a live
   intel row the Threat verdict is "No threat intel yet" and import-time values are labelled.
2. SCA match + KEV finding renders verified advisory and the "Actively exploited" verdict.
3. OS package finding renders OS package identity and signals without advisory verdict.
4. SAST (Semgrep) finding renders code location, rule ID and a weakness profile; EPSS/KEV
   rows are not drawn, one line says why they do not apply.
5. DAST (ZAP) finding without CVE renders structured endpoint, request and evidence
   fields safely, and an "Observed on a running application" verdict without feed rows.
6. DAST finding with CVE (e.g. Nuclei) renders live KEV / EPSS indicators.
7. License (Trivy) finding renders a Policy block with the structured license category,
   no priority summary and no exploit-feed rows; AI review is marked not applicable.
8. Secret finding renders secret rule/title, commit/ref, rotation warning banner and an
   Exposure verdict whose next step is rotation; no KEV/EPSS in the summary.
9. No type renders unstyled empty boxes or raw "None" strings inside #assessment.
"""
import os
import re
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class PerTypeContentContractTestCase(unittest.TestCase):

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

            # Admin user
            admin = User(id="admin_fdi4", name="Admin FDI4", email="admin_fdi4@test.com")
            admin.role = "admin"
            db.session.add(admin)
            db.session.flush()
            admin_native = NativeAppUser(email="admin_fdi4@test.com", first_name="Admin", last_name="FDI4", username="admin_fdi4")
            db.session.add(admin_native)

            # Hierarchy
            pt = NativeProduct(name="Type FDI4")
            db.session.add(pt)
            db.session.flush()
            prod = NativeProject(name="Prod FDI4", prod_type_id=pt.id)
            db.session.add(prod)
            db.session.flush()
            proj = NativeEngagement(name="Proj FDI4", product_id=prod.id)
            db.session.add(proj)
            db.session.flush()
            env = NativeEnvironment(name="prod", project_id=proj.id, product_id=prod.id)
            db.session.add(env)
            db.session.flush()

            # Scan tools
            trivy_tool = NativeScanTool(name="Trivy Scan")
            semgrep_tool = NativeScanTool(name="Semgrep Scan")
            zap_tool = NativeScanTool(name="OWASP ZAP")
            db.session.add_all([trivy_tool, semgrep_tool, zap_tool])
            db.session.flush()

            test_trivy = NativeTest(environment_id=env.id, scan_tool_id=trivy_tool.id, scan_date=date.today())
            test_semgrep = NativeTest(environment_id=env.id, scan_tool_id=semgrep_tool.id, scan_date=date.today())
            test_zap = NativeTest(environment_id=env.id, scan_tool_id=zap_tool.id, scan_date=date.today())
            db.session.add_all([test_trivy, test_semgrep, test_zap])
            db.session.flush()

            db.session.add(NativeProjectMember(product_id=prod.id, user_id=admin.id, access_level="admin"))
            db.session.commit()

            cls.admin_id = admin.id
            cls.test_trivy_id = test_trivy.id
            cls.test_semgrep_id = test_semgrep.id
            cls.test_zap_id = test_zap.id
            cls.prod_id = prod.id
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
            "test_id": self.test_trivy_id,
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
        """Everything the page draws to assess the finding: the Assessment panel,
        the Threat Analysis card (content column since layout E, 2026-09-27) and
        the AI Assessment card (its own card in the decision column)."""
        match = re.search(r'<section id="assessment"[^>]*>(.*?)</section>', html, re.DOTALL)
        self.assertIsNotNone(match, "Assessment section <section id=\"assessment\"> not found in rendered HTML")
        threat = re.search(r'<section id="threat"[^>]*>(.*?)</section>', html, re.DOTALL)
        self.assertIsNotNone(threat, "Threat Analysis card not found in rendered HTML")
        ai = re.search(r'(<div id="ai-assessment".*?)<!-- EDIT NOTE MODAL -->', html, re.DOTALL)
        self.assertIsNotNone(ai, "AI Assessment card not found in rendered HTML")
        return match.group(1) + threat.group(1) + ai.group(1)

    def _extract_technical_context(self, html):
        """Technical Context: since layout E (2026-09-27) it carries the SAST,
        DAST, secret and licence identity that used to be a card in the
        decision column, with no field drawn as "N/A"."""
        match = re.search(r'<section[^>]*data-technical-context[^>]*>(.*?)</section>', html, re.DOTALL)
        self.assertIsNotNone(match, "Technical Context not found in rendered HTML")
        return match.group(1)

    def _assert_no_identity_card(self, html):
        """SAST/DAST/secret/licence identity has nothing to decide, so the
        decision column no longer draws an identity card for it."""
        self.assertNotIn('id="advisoryIdentityCard"', html)
        self.assertNotIn("N/A", self._extract_technical_context(html))

    def _extract_summary_strip(self, assessment_html):
        """Extracts the top summary strip (`data-assessment-summary`)."""
        # FDI-12: the strip is found by its data attribute; the "Signal Strip"
        # label it used to be anchored on was an internal name shown to users.
        match = re.search(r'(<div data-assessment-summary.*?</div>\s*</div>)', assessment_html, re.DOTALL)
        self.assertIsNotNone(match, "Summary strip not found in assessment section")
        return match.group(1)

    def _assert_no_raw_none(self, assessment_html):
        """Asserts that raw 'None' text does not appear in user-facing labels or values."""
        matches = re.findall(r'(?:>|\s)None(?:<|\s)', assessment_html)
        self.assertEqual(matches, [], f"Found raw 'None' text in #assessment section: {matches}")

    def test_1_sca_pypi_mismatch(self):
        """1. SCA finding with advisory package mismatch renders mismatch warning,
        relocated risk notice, live intel, and no raw 'None'."""
        from models.native import NativeFindingAdvisoryVerdict
        f = self._make_finding(
            component_name="langchain",
            component_version="0.0.350",
            cve="CVE-2023-44467",
            cwe="20",
            cvssv3_score=8.5,
            epss_score=0.12,
            kev_listed=False,
        )
        adv = NativeFindingAdvisoryVerdict(
            finding_id=f.id,
            verdict="mismatch",
            advisory_ids=["GHSA-xxxx-yyyy-zzzz", "CVE-2023-44467"],
            advisory_packages=[{"name": "langchain-core", "ecosystem": "PyPI"}],
        )
        self.db.session.add(adv)
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary strip
        self.assertIn("Package Mismatch", summary)
        self.assertNotIn("EPSS", summary)
        self.assertNotIn("CVSS", summary)

        # Identity block
        self.assertIn("Advisory Package Identity", assessment)
        self.assertIn("langchain-core", assessment)
        self.assertIn("langchain", assessment)
        self.assertIn("Relocated risk (same test)", assessment)

        # Threat block (FDI-09): no live intel row, so the tier is "unknown".
        # The finding's own EPSS is the value when first found (FDI-10) and is
        # not shown as today's EPSS.
        self.assertIn("CVE-2023-44467", assessment)
        self.assertIn('data-threat-tier="unknown"', assessment)
        self.assertIn("No threat intel yet", assessment)
        self.assertNotIn("12.0%", assessment)

        self._assert_no_raw_none(assessment)

    def test_2_sca_match_with_kev(self):
        """2. SCA finding with advisory match and live KEV renders active exploitation
        badges, EPSS likelihood, and verified match identity."""
        from models.native import NativeFindingAdvisoryVerdict
        f = self._make_finding(
            component_name="log4j-core",
            component_version="2.14.1",
            cve="CVE-2021-44228",
            cwe="502",
            cvssv3_score=10.0,
            epss_score=0.34,
            kev_listed=True,
        )
        adv = NativeFindingAdvisoryVerdict(
            finding_id=f.id,
            verdict="match",
            advisory_ids=["GHSA-j2ge-4vd9-79pq"],
            advisory_packages=[{"name": "log4j-core", "ecosystem": "Maven"}],
        )
        self.db.session.add(adv)
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary strip
        self.assertNotIn("CISA KEV", summary)
        self.assertNotIn("EPSS", summary)
        self.assertIn("Advisory Match", summary)

        # Identity block
        self.assertIn("Advisory check: the CVE and the package", assessment)
        self.assertIn("match exactly", assessment)

        # Threat block (FDI-09)
        self.assertIn('data-threat-tier="active"', assessment)
        self.assertIn("Actively exploited", assessment)

        self._assert_no_raw_none(assessment)

    def test_3_os_package(self):
        """3. OS package finding renders OS package identity, component & version,
        and threat signals."""
        from services.findings_service import FindingsService
        f = self._make_finding(
            component_name="openssl",
            component_version="1.1.1f-1ubuntu2",
            cve="CVE-2022-0778",
            cwe="400",
            cvssv3_score=7.5,
            epss_score=0.08,
            kev_listed=False,
            file_path="var/lib/dpkg/status",
        )
        svc = FindingsService(self.db.session)
        svc.set_finding_classification(f.id, "os")
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary strip
        self.assertNotIn("EPSS", summary)
        self.assertNotIn("CVSS", summary)

        # Identity block: OS Package badge shown
        self.assertIn("OS Package", assessment)
        self.assertIn("openssl", assessment)

        # Threat block
        self.assertIn("CVE-2022-0778", assessment)
        self.assertIn("CWE-400", assessment)

        self._assert_no_raw_none(assessment)

    def test_4_semgrep_sast(self):
        """4. Semgrep SAST finding renders code location, rule ID, CWE, and explicitly
        draws a weakness profile without EPSS/KEV rows, and no KEV/EPSS chips in summary."""
        from services.findings_service import FindingsService
        f = self._make_finding(
            test_id=self.test_semgrep_id,
            title="Insecure deserialization via pickle",
            unique_id_from_tool="python.lang.security.deserialization.avoid-pickle",
            file_path="src/backend/processor.py",
            line=42,
            cwe="502",
            cvssv3_score=6.8,
            tags=["OWASP-A08:2025"],
        )
        svc = FindingsService(self.db.session)
        svc.set_finding_classification(f.id, "sast")
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary identifies the class only; detailed threat fields render once below.
        self.assertIn("SAST", summary)
        self.assertNotIn("CWE-502", summary)
        self.assertNotIn("CVSS", summary)
        self.assertNotIn("CISA KEV", summary)
        self.assertNotIn("EPSS", summary)

        # Identity in Technical Context: scanner id, file location, line 42
        technical = self._extract_technical_context(html)
        self.assertIn("Scanner ID", technical)
        self.assertIn("python.lang.security.deserialization.avoid-pickle", technical)
        self.assertIn("src/backend/processor.py", technical)
        self.assertIn("Line 42", technical)
        self._assert_no_identity_card(html)

        # Threat block (FDI-09): a weakness profile; one line says why EPSS/KEV
        # do not apply instead of a stack of "not applicable" rows.
        self.assertIn('data-threat-tier="weakness"', assessment)
        self.assertIn("Deserialization of untrusted data in first-party code", assessment)
        self.assertIn("they do not apply to your own code", assessment)
        self.assertNotIn('data-evidence="EPSS"', assessment)
        self.assertNotIn('data-evidence="CISA KEV"', assessment)

        self._assert_no_raw_none(assessment)

    def test_5_zap_dast_without_cve(self):
        """5. ZAP DAST renders structured request/evidence safely without a CVE."""
        from services.findings_service import FindingsService
        f = self._make_finding(
            test_id=self.test_zap_id,
            title="Cross-Site Scripting (Reflected)",
            file_path="https://target.corp.net/search",
            cwe="79",
            cvssv3_score=6.1,
            tags=["OWASP-A05:2025"],
            dast_evidence={
                "uri": "https://target.corp.net/search",
                "method": "POST",
                "param": "q",
                "attack": "<script>alert(1)</script>",
                "evidence": "reflected-marker",
            },
        )
        svc = FindingsService(self.db.session)
        svc.set_finding_classification(f.id, "dast")
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary identifies the class only; endpoint/taxonomy render once below.
        self.assertIn("DAST", summary)
        self.assertNotIn("https://target.corp.net/search", summary)
        self.assertNotIn("CWE-79", summary)
        self.assertNotIn("CISA KEV", summary)

        # Technical Context: structured request and evidence, escaped by Jinja.
        technical = self._extract_technical_context(html)
        self.assertIn("https://target.corp.net/search", technical)
        self.assertIn("HTTP Method", technical)
        self.assertIn("Parameter", technical)
        self.assertIn("POST", technical)
        self.assertIn(">q<", technical)
        self.assertIn("Attack", technical)
        self.assertIn("Evidence", technical)
        self.assertIn("reflected-marker", technical)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", technical)
        self.assertNotIn(">Component<", technical)        # nothing to show, so not drawn
        self._assert_no_identity_card(html)

        # Threat block (FDI-09): observed on a running app; no CVE, so no feeds.
        self.assertIn('data-threat-tier="observed"', assessment)
        self.assertIn("Observed on a running application", assessment)
        self.assertIn("No CVE assigned, so EPSS and CISA KEV do not apply.", assessment)
        self.assertNotIn('data-evidence="EPSS"', assessment)
        # Reflected XSS is OWASP 2025 A05 Injection (A03:2025 is Software Supply Chain Failures, FDI-07 B4).
        self.assertIn("A05:2025", assessment)
        self.assertIn("Injection", assessment)
        self.assertNotIn("Supply Chain", assessment)

        self._assert_no_raw_none(assessment)

    def test_6_dast_with_cve(self):
        """6. DAST finding with CVE (e.g. Nuclei template) renders live KEV & EPSS."""
        from services.findings_service import FindingsService
        from models.native import NativeVulnIntel
        # Live intel, not the finding's own columns: since FDI-10 the EPSS column
        # is the first-found value and is never shown as today's EPSS.
        self.db.session.add(NativeVulnIntel(cve="CVE-2019-0193", epss_score=0.45, kev_listed=True))
        self.db.session.commit()
        f = self._make_finding(
            test_id=self.test_zap_id,
            title="Apache Solr Remote Code Execution",
            file_path="https://target.corp.net/solr/admin",
            cve="CVE-2019-0193",
            cwe="94",
            cvssv3_score=8.8,
            epss_score=0.45,
            kev_listed=True,
        )
        svc = FindingsService(self.db.session)
        svc.set_finding_classification(f.id, "dast")
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary identifies DAST; live values render once in Threat Intel.
        self.assertIn("DAST", summary)
        self.assertNotIn("CISA KEV", summary)
        self.assertNotIn("EPSS", summary)

        # Threat block shows live indicators
        self.assertIn("CVE-2019-0193", assessment)
        self.assertIn('data-threat-tier="active"', assessment)
        self.assertIn("Actively exploited", assessment)
        self.assertIn("45.0%", assessment)

        self._assert_no_raw_none(assessment)

    def test_7_trivy_license(self):
        """7. Trivy license finding renders policy block with derived category,
        draws a Policy block without exploit feeds or priority, and marks AI review
        as not applicable (FDI-00 Decision 7)."""
        from services.findings_service import FindingsService
        f = self._make_finding(
            title="GPL-3.0 license detected",
            component_name="gpl-dependency",
            component_version="1.4.0",
            file_path="requirements.txt",
            severity="Medium",
            tags=["license", "trivy-license"],
            license_category="restricted",
        )
        svc = FindingsService(self.db.session)
        svc.set_finding_classification(f.id, "license")
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary strip (FDI-12, English): category badge, policy notice, AI n/a
        self.assertIn("LICENSE: RESTRICTED", summary.upper())
        self.assertIn("Not a vulnerability (policy)", summary)
        self.assertIn("AI: not applicable to licenses", summary)
        self.assertNotIn("Karar", summary)

        # Package identity in Technical Context; the licence is the page title.
        technical = self._extract_technical_context(html)
        self.assertIn("gpl-dependency", technical)
        self.assertIn("1.4.0", technical)
        self.assertIn("requirements.txt", technical)
        self.assertIn("GPL-3.0 license detected", html)
        self._assert_no_identity_card(html)

        # Policy block (FDI-09): not a vulnerability, so no priority summary
        # and no exploit-feed rows at all.
        self.assertIn('data-threat-tier="policy"', assessment)
        self.assertIn("A policy finding, not a vulnerability.", assessment)
        self.assertNotIn("data-priority-summary", assessment)
        self.assertNotIn('data-evidence="EPSS"', assessment)

        # AI block: FDI-00 Decision 7, said in user terms, not by its plan number
        self.assertIn("License findings are not AI-reviewed.", assessment)
        self.assertNotIn("FDI-00", assessment)

        self._assert_no_raw_none(assessment)

    def test_8_secret_exposure(self):
        """8. Secret finding renders secret rule/title, commit/ref or file location,
        rotation warning banner, an Exposure verdict with rotation first, and no KEV/EPSS in summary."""
        from services.findings_service import FindingsService
        f = self._make_finding(
            title="AWS Access Key ID exposed in repository",
            unique_id_from_tool="aws-access-key-id",
            file_path="config/credentials.json",
            line=15,
            severity="Critical",
            tags=["secret", "gitleaks"],
        )
        svc = FindingsService(self.db.session)
        svc.set_finding_classification(f.id, "secret")
        self.db.session.commit()

        resp = self.client.get(f"/finding/{f.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        assessment = self._extract_assessment_section(html)
        summary = self._extract_summary_strip(assessment)

        # Summary strip: Secret Exposure badge, Rotation Required chip, no KEV
        self.assertIn("Secret Exposure", summary)
        self.assertIn("Rotation Required", summary)
        self.assertNotIn("CISA KEV", summary)

        # Identity in Technical Context; the old red banner's advice is the
        # Exposure next step's note now.
        technical = self._extract_technical_context(html)
        self.assertIn("aws-access-key-id", technical)
        self.assertIn("config/credentials.json", technical)
        self.assertIn("Line 15", technical)
        self.assertNotIn(">Component<", technical)        # nothing to show, so not drawn
        self.assertIn("revoke it now and review the access logs", assessment)
        self._assert_no_identity_card(html)

        # Exposure block (FDI-09): the next step is rotation; exploit feeds do
        # not apply and are not drawn.
        self.assertIn('data-threat-tier="exposure"', assessment)
        self.assertIn("Treat the credential as compromised", assessment)
        self.assertIn("Rotate the credential first", assessment)
        self.assertNotIn('data-evidence="EPSS"', assessment)

        self._assert_no_raw_none(assessment)


if __name__ == "__main__":
    unittest.main()
