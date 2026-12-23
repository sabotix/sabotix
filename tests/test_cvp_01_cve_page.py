"""
CVP-01: `/cve/<CVE-ID>`, the in-app CVE page built from this install's data.

Pins the route (normalization, 404 on a malformed id, login), the viewer scope
of the "In our environment" box (None = everything, [] = nothing and no
project name), robust-active counting, projects resolved through
`NativeEnvironment.product_id`, live intel over finding columns, escaping and
the http(s)-only link rule, no network access while rendering, and a SELECT
count that does not grow with the number of findings.

The CVE's own content is read from all of its findings, closed ones and
projects outside the viewer's scope included; that read may select CVE-level
columns only, and nothing identifying a hidden project may reach the page.
Migration 134 (the full `n_finding.cve` index behind that read) can run twice.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import sql_counter

CVE = "CVE-2026-59822"
BIG = "CVE-2026-10001"      # same shape, many more findings: the SELECT budget
QUIET = "CVE-2026-20002"    # only closed findings and a live intel row
LEAK = "CVE-2026-30003"     # open in alpha; open and closed in "hidden", which a scoped viewer cannot see
UNSEEN = "CVE-2026-99999"
# CVP-11: CVEs no scanner reported, so no finding at all. What the page shows for each comes from stored sources.
KEV_ONLY = "CVE-2026-41001"     # a KEV flag and the `kev` source record (CISA's own words)
EPSS_ONLY = "CVE-2026-41002"    # one EPSS score and nothing else
NVD_ONLY = "CVE-2026-41003"     # an NVD record (api) with dates, status, products, repositories
MAP_ONLY = "CVE-2026-41004"     # no NVD record, only the product map's rows
NVD_SCANNER = "CVE-2026-41005"  # the scanner fallback row: products, no dates
NVD_CONTENT = "CVE-2026-41006"  # CVP-11 C/D: NVD's own `nvd` source record (description, CVSS, CWE, references)
NO_TEXT = "CVE-2026-41007"      # CVP-12: one open finding in alpha with no description text, and nothing else
NVD_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"

# Everything that would identify the hidden project's findings. None of it may
# reach a viewer whose scope excludes that project.
HIDDEN_TRACES = ("cvp01-hidden", "hidden-component-cvp01", "HIDDEN-TITLE-cvp01", "/srv/hidden-cvp01/requirements.txt",
                 # User-editable text (edit_finding, manual findings): scoped like everything else.
                 "HIDDEN-DESC-cvp01", "hidden-cvp01.internal")

SCRIPT = '<script>alert("cvp01")</script>'
# The app ages findings against the UTC date (utils.helpers.calculate_age).
TODAY = datetime.now(timezone.utc).date()


class CvePageTest(unittest.TestCase):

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
            from models.native import (NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
                                       NativeScanTool, NativeTest, NativeFinding, NativeVulnIntel,
                                       NativeAdvisoryIntel, NativeFindingAdvisoryVerdict)
            admin = User(id="admin_cvp01", name="Admin CVP01", email="admin_cvp01@test.com")
            admin.role = "admin"
            db.session.add(admin)
            plain = User(id="user_cvp01", name="User CVP01", email="user_cvp01@test.com")
            plain.role = "user"
            db.session.add(plain)
            pt = NativeProduct(name="Type CVP01")
            db.session.add(pt)
            trivy = (NativeScanTool.query.filter_by(name="Trivy Scan").first()
                     or NativeScanTool(name="Trivy Scan"))
            dc = (NativeScanTool.query.filter_by(name="Dependency Check Scan").first()
                  or NativeScanTool(name="Dependency Check Scan"))
            db.session.add_all([trivy, dc])
            db.session.flush()

            cls.project_ids, cls.tests = [], {}
            for name in ("alpha", "bravo", "charlie", "hidden"):
                prod = NativeProject(name=f"cvp01-{name}", prod_type_id=pt.id)
                db.session.add(prod)
                db.session.flush()
                if name == "charlie":
                    # Created after the engagement merge: no engagement at all,
                    # only product_id. Resolving through .engagement misses it.
                    env = NativeEnvironment(name="prod", project_id=None, product_id=prod.id)
                else:
                    eng = NativeEngagement(name=f"e-{name}", product_id=prod.id)
                    db.session.add(eng)
                    db.session.flush()
                    env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
                db.session.add(env)
                db.session.flush()
                for tool in (trivy, dc):
                    t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                    db.session.add(t)
                    db.session.flush()
                    cls.tests[(name, tool.name)] = t.id
                cls.project_ids.append(prod.id)

            def add(project, cve=CVE, tool="Trivy Scan", **kw):
                base = dict(test_id=cls.tests[(project, tool)], title=f"{cve} in litellm-enterprise",
                            severity="High", date=TODAY - timedelta(days=10),
                            component_name="litellm-enterprise", component_version="0.1.19", cve=cve,
                            description="LiteLLM MCP authentication bypass.", cvssv3_score=8.2,
                            refs="https://avd.aquasec.com/nvd/cve-2026-59822",
                            active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
                base.update(kw)
                f = NativeFinding(**base)
                db.session.add(f)
                db.session.flush()
                return f

            # CVE: alpha 3 open, bravo 1 open, charlie (post-merge env) 1 open.
            first = add("alpha", created=datetime(2026, 8, 11, 9, 0))
            add("alpha")
            add("alpha", tool="Dependency Check Scan",
                description="A second scanner's wording of the same flaw.",
                refs="See https://github.com/advisories/GHSA-7488-6r32-c95q and javascript:alert(1)")
            add("bravo", description=f"Payload {SCRIPT} in the text.")
            add("charlie")
            # Not open risk: none of these may be counted anywhere.
            add("bravo", false_p=True)
            add("bravo", risk_accepted=True)
            add("bravo", duplicate=True)
            add("bravo", out_of_scope=True)
            add("bravo", active=False, mitigated=datetime(2026, 9, 1))
            # CVP-12: a finding with no description text is still something this install holds.
            add("alpha", cve=NO_TEXT, description="")
            # An import-time KEV column must not draw a KEV band (FDI-02).
            add("alpha", cve=QUIET, kev_listed=True, active=False, mitigated=datetime(2026, 9, 1))

            for _ in range(20):
                add("alpha", cve=BIG)
            add("bravo", cve=BIG, description="Different text")
            add("charlie", cve=BIG, tool="Dependency Check Scan")

            # The hidden project: a closed CVE finding (read by the unscoped
            # content query) and, for LEAK, an open one with a package-identity
            # mismatch (read by the scoped identity warning).
            hidden = dict(title="HIDDEN-TITLE-cvp01", component_name="hidden-component-cvp01",
                          file_path="/srv/hidden-cvp01/requirements.txt",
                          description="HIDDEN-DESC-cvp01: internal note typed into a hidden finding.",
                          refs="https://hidden-cvp01.internal/ticket/1")
            add("hidden", active=False, mitigated=datetime(2026, 9, 1), **hidden)
            add("alpha", cve=LEAK)
            add("hidden", cve=LEAK, active=False, mitigated=datetime(2026, 9, 1), **hidden)
            leaky = add("hidden", cve=LEAK, **hidden)
            db.session.add(NativeFindingAdvisoryVerdict(finding_id=leaky.id, cve=LEAK, verdict="mismatch",
                                                        ecosystem="pypi", package_name="hidden-component-cvp01"))
            db.session.add(NativeFindingAdvisoryVerdict(finding_id=first.id, cve=CVE, verdict="mismatch",
                                                        ecosystem="pypi", package_name="litellm-enterprise"))

            db.session.add(NativeVulnIntel(cve=CVE, epss_score=0.008, kev_listed=True,
                                           kev_date_added=date(2026, 9, 2), kev_due_date=date(2026, 9, 16),
                                           kev_ransomware_use="Unknown"))
            db.session.add(NativeVulnIntel(cve=QUIET, epss_score=0.02, kev_listed=False))

            # CVP-11: stored sources for CVEs with no finding.
            from models.native import NativeCveSourceRecord, NativeNvdCve, NativeNvdProductCve
            db.session.add(NativeVulnIntel(cve=KEV_ONLY, epss_score=0.5, kev_listed=True,
                                           kev_date_added=date(2026, 10, 20), kev_due_date=date(2026, 11, 10),
                                           kev_ransomware_use="Known"))
            db.session.add(NativeCveSourceRecord(
                cve=KEV_ONLY, source="kev", title="Acme Gateway Authentication Bypass",
                description="Acme Gateway contains an authentication bypass that lets a remote attacker act as admin.",
                cwe_ids=["CWE-287"],
                extra={"required_action": "Apply the vendor update.", "vendor_project": "Acme",
                       "product": "Gateway", "notes": "https://acme.example/advisory ; <b>bold</b> note"}))
            db.session.add(NativeVulnIntel(cve=EPSS_ONLY, epss_score=0.0123, kev_listed=False))
            db.session.add(NativeNvdCve(
                cve=NVD_ONLY, source="api", vuln_status="Awaiting Analysis",
                published_at=datetime(2026, 10, 21, 17, 15), last_modified_at=datetime(2026, 10, 22, 9, 0),
                app_matches=[{"cpe": "cpe:2.3:a:oracle:java_se:*:*:*:*:*:*:*:*", "vendor": "oracle",
                              "product": "java_se", "version": "*", "versionStartIncluding": "17.0.1",
                              "versionEndIncluding": "17.0.8"},
                             {"cpe": "cpe:2.3:a:oracle:java_se:*:*:*:*:*:*:*:*", "vendor": "oracle",
                              "product": "java_se", "version": "*", "versionEndExcluding": "11.0.21"},
                             {"cpe": "cpe:2.3:a:oracle:graalvm:*:*:*:*:*:*:*:*", "vendor": "oracle",
                              "product": "graalvm", "version": "*"}],
                app_products=["oracle:graalvm", "oracle:java_se"], app_product_count=2,
                patch_repos=[{"repo": "github.com/acme/jsse", "url": "https://github.com/acme/jsse/commit/abc123"},
                             {"repo": "evil", "url": "javascript:alert('cvp04b')"}],
                ref_repos=[{"repo": "gitlab.com/acme/other", "url": "https://gitlab.com/acme/other"}],
                cna_packages=[{"packageName": "jsse-core", "vendor": "oracle", "product": "java_se",
                               "versions": [{"version": "1.0", "lessThan": "1.4", "status": "affected"},
                                            {"version": "1.4", "status": "unaffected"}]}]))
            db.session.add(NativeNvdProductCve(product="oracle:java_se", cve=MAP_ONLY, vuln_status="Received",
                                               last_modified_at=datetime(2026, 10, 22, 8, 0), app_product_count=2,
                                               source="feed:7", as_of=datetime(2026, 10, 22, 6, 0)))
            db.session.add(NativeNvdProductCve(product="oracle:graalvm", cve=MAP_ONLY, vuln_status="Received",
                                               last_modified_at=datetime(2026, 10, 22, 8, 0), app_product_count=2,
                                               source="feed:7", as_of=datetime(2026, 10, 22, 6, 0)))
            db.session.add(NativeNvdCve(
                cve=NVD_SCANNER, source="scanner:dependency-check",
                app_matches=[{"cpe": "cpe:2.3:a:zeta:widget:1.2:*:*:*:*:*:*:*", "vendor": "zeta", "product": "widget",
                              "version": "1.2"}],
                app_products=["zeta:widget"], app_product_count=1))
            # CVP-11: the record the NVD content sync (or Fetch from NVD) stores, shaped after CVE-2026-91403's.
            db.session.add(NativeCveSourceRecord(
                cve=NVD_CONTENT, source="nvd",
                description="Vulnerability in the Oracle Java SE product of Oracle Java SE (component: JSSE).",
                published_at=datetime(2026, 10, 21, 22, 16), modified_at=datetime(2026, 10, 21, 22, 16),
                cvss=[{"version": "3.1", "score": 9.1, "vector": NVD_VECTOR, "provider": "secalert_us@oracle.com",
                       "severity": "Critical", "nvd_type": "Primary"}],
                cwe_ids=["CWE-295"],
                reference_links=[{"url": "https://www.oracle.com/security-alerts/alert-cve-2026-41006.html",
                                  "type": "", "tags": []},
                                 {"url": "javascript:alert('cvp11')", "type": "", "tags": []}],
                extra={"vuln_status": "Received", "description_provider": "nvd"}))
            for advisory in ("GHSA-7488-6r32-c95q", "PYSEC-2026-3479"):
                db.session.add(NativeAdvisoryIntel(
                    advisory_id=advisory, cve=CVE, ecosystem="PyPI", package_name="litellm",
                    first_patched_version="1.84.0", source="osv",
                    summary="LiteLLM: MCP Authentication Bypass via OAuth2 Passthrough Fallback",
                    advisory_url=f"https://osv.dev/vulnerability/{advisory}"))
            db.session.commit()
            cls.admin_id = admin.id
            cls.user_id = plain.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_id)
            sess["_fresh"] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, cve=CVE, scope="unset"):
        if scope == "unset":
            resp = self.client.get(f"/cve/{cve}")
        else:
            with patch("services.portfolio_reach_service.viewer_scope", return_value=scope):
                resp = self.client.get(f"/cve/{cve}")
        return resp, resp.data.decode("utf-8")

    # --- route ---------------------------------------------------------------

    def test_issue_rule_links_list_and_role_gated_single_select(self):
        from models import User
        from models.native import NativeIssueRule, NativeProject
        from lxml.html import fromstring
        user = self.db.session.get(User, self.admin_id)
        original_role, original_locale = user.role, user.locale
        portfolio = self.db.session.get(NativeProject, self.project_ids[0]).prod_type_id
        rules = [NativeIssueRule(name=f'Named CVE rule {i}', cves=[CVE], cwes=[],
                                 scope_type=('installation', 'project', 'portfolio')[i % 3],
                                 scope_id=(None, self.project_ids[0], portfolio)[i % 3],
                                 enabled=i != 0, mode='dry_run' if i % 2 else 'live') for i in range(6)]
        rules.append(NativeIssueRule(name='Unrelated CVE rule', cves=[BIG], scope_type='installation', scope_id=None))
        self.db.session.add_all(rules)
        self.db.session.commit()
        ids = [r.id for r in rules]
        try:
            for role in ('admin', 'sec_admin', 'manager', 'po', 'user'):
                user.role = role
                self.db.session.commit()
                for cve in (CVE, UNSEEN):
                    with self.subTest(role=role, cve=cve):
                        with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
                            response, body = self._get(cve)
                        allowed = role in ('admin', 'sec_admin')
                        self.assertEqual('data-create-issue-rule' in body, allowed)
                        reads = [s for s in seen if 'n_issue_rule' in s]
                        self.assertEqual(len(reads), int(allowed), reads)
                        self.assertEqual('data-identifier-rules' in body, allowed and cve == CVE)
                        if allowed:
                            link = fromstring(body).xpath('//*[@data-create-issue-rule]')[0].get('href')
                            self.assertIn('scope=installation', link)
                            self.assertIn('cves=' + cve, link)
                            self.assertEqual(response.status_code, 404 if cve == UNSEEN else 200)
                        if allowed and cve == CVE:
                            section = fromstring(body).xpath('//*[@data-identifier-rules]')[0]
                            self.assertEqual(len(section.xpath('.//*[@data-identifier-rule]')), 5)
                            for label in ('Off', 'Dry run', 'Live', '+1 more', 'All projects', 'Project', 'Product',
                                          'cvp01-alpha', 'Type CVP01'):
                                self.assertIn(label, section.text_content())
                            self.assertNotIn('Named CVE rule 5', section.text_content())
                            self.assertNotIn('Unrelated CVE rule', section.text_content())
            user.role, user.locale = 'admin', 'tr'
            self.db.session.commit()
            from flask_babel import refresh
            refresh()
            self.assertIn("Bu CVE'yi anan issue kuralları", fromstring(self._get()[1]).text_content())
            user.locale = 'en'
            self.db.session.commit()
            refresh()
            for advisory in ('GHSA-aaaa-bbbb-cccc', 'PYSEC-2099-9999'):
                self.assertNotIn('data-create-issue-rule', self._get(advisory)[1])
        finally:
            user.role, user.locale = original_role, original_locale
            self.db.session.query(NativeIssueRule).filter(NativeIssueRule.id.in_(ids)).delete(synchronize_session=False)
            self.db.session.commit()

    def test_a_valid_id_renders(self):
        resp, html = self._get()
        self.assertEqual(resp.status_code, 200)
        self.assertIn(f'data-cve-page="{CVE}"', html)

    def test_a_malformed_id_is_404(self):
        # A valid GHSA id is not malformed since ADV-12 (it opens the advisory page; see
        # tests/test_adv_12_ghsa_only_findings.py); one outside GitHub's alphabet still is.
        for bad in ("CVE-26-1", "CVE-2026-12", "GHSA-aaaa-bbbb-cccc", "not-a-cve", "CVE-2026-1234x"):
            with self.subTest(bad=bad):
                self.assertEqual(self.client.get(f"/cve/{bad}").status_code, 404)

    def test_a_lowercase_id_redirects_to_the_canonical_one(self):
        resp = self.client.get(f"/cve/{CVE.lower()}")
        self.assertEqual(resp.status_code, 301)
        self.assertTrue(resp.headers["Location"].endswith(f"/cve/{CVE}"))

    def test_login_is_required(self):
        anonymous = self.app.test_client()
        resp = anonymous.get(f"/cve/{CVE}")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/auth/login", resp.headers["Location"])

    # --- CVP-12: a CVE this install knows nothing about is a 404 with an empty state ----------------------

    def _get_as(self, user_id, cve):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user_id
        try:
            resp = self.client.get(f"/cve/{cve}")
        finally:
            with self.client.session_transaction() as sess:
                sess["_user_id"] = str(self.admin_id)
        return resp, resp.data.decode("utf-8")

    def test_an_unknown_cve_is_404_with_the_empty_state_and_the_upstream_links(self):
        resp, html = self._get(UNSEEN)
        self.assertEqual(resp.status_code, 404)
        self.assertIn("data-cve-unseen", html)
        self.assertIn("Not seen in this install", html)
        self.assertIn(f"This install holds no record of {UNSEEN}: no scan has reported it, and it is not in our KEV, "
                      "EPSS, advisory or NVD data.", html)
        self.assertIn("It may be newly published (KEV, EPSS and NVD data arrive within a day or two) or it may not "
                      "exist.", html)
        self.assertIn(f"https://nvd.nist.gov/vuln/detail/{UNSEEN}", html)
        self.assertIn(f"https://www.cve.org/CVERecord?id={UNSEEN}", html)

    def test_the_empty_state_draws_none_of_the_detail_sections(self):
        _, html = self._get(UNSEEN)
        for marker in ('data-section="description"', 'data-section="severity"', 'data-section="packages"',
                       'data-section="weaknesses"', 'data-section="references"', 'data-section="environment"',
                       'data-section="threat-intel"', 'data-section="sources"', "data-kev-band",
                       "Published and modified dates not recorded"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, html)

    def test_the_fetch_button_stays_on_the_empty_state_for_admin_and_not_for_a_regular_user(self):
        resp, html = self._get(UNSEEN)
        self.assertEqual(resp.status_code, 404)
        self.assertIn("data-nvd-fetch", html)
        self.assertIn(f"/cve/{UNSEEN}/fetch-nvd", html)
        resp, html = self._get_as(self.user_id, UNSEEN)
        self.assertEqual(resp.status_code, 404)
        self.assertIn("data-cve-unseen", html)
        self.assertNotIn("data-nvd-fetch", html)

    def test_a_scoped_viewer_gets_the_scoped_wording(self):
        resp, html = self._get(UNSEEN, scope=[self.project_ids[0]])
        self.assertEqual(resp.status_code, 404)
        self.assertIn("Not seen in the projects you can access", html)
        self.assertIn(f"No scan in the projects you can access has reported {UNSEEN}", html)

    def test_a_cve_known_only_by_an_epss_row_is_200(self):
        resp, html = self._get(EPSS_ONLY)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)

    def test_a_cve_known_only_by_an_nvd_content_record_is_200(self):
        for scope in ("unset", []):
            with self.subTest(scope=scope):
                resp, html = self._get(NVD_CONTENT, scope=scope)
                self.assertEqual(resp.status_code, 200)
                self.assertNotIn("data-cve-unseen", html)

    def test_every_other_source_makes_the_cve_known(self):
        # KEV (live row and source record), the NVD API row, the product map, the scanner fallback row, closed
        # findings only, and an advisory row (CVE has one too, but QUIET and the rest need none).
        for cve in (KEV_ONLY, NVD_ONLY, MAP_ONLY, NVD_SCANNER, QUIET, CVE):
            with self.subTest(cve=cve):
                self.assertEqual(self._get(cve)[0].status_code, 200)

    def test_a_finding_without_description_text_makes_the_cve_known(self):
        # The old check read the scanner texts, so a finding that carried none counted as nothing.
        resp, html = self._get(NO_TEXT)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)
        # Findings are viewer-scoped: a viewer who cannot see alpha is told the install holds nothing for them.
        resp, html = self._get(NO_TEXT, scope=[self.project_ids[1]])
        self.assertEqual(resp.status_code, 404)
        self.assertIn("data-cve-unseen", html)

    def test_a_loader_that_fails_is_not_read_as_nothing(self):
        with patch("services.cve_page_service._load_advisories", side_effect=RuntimeError("boom")):
            resp, html = self._get(UNSEEN)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)

    def test_the_known_check_reads_only_what_the_page_loaded(self):
        from services.cve_page_service import CvePage, build_cve_page
        page = CvePage(cve=UNSEEN)
        self.assertEqual((page.seen, page.unknown), (False, True))
        for attribute, value in (("scanners", ["Trivy"]), ("packages", [object()]), ("has_intel_row", True),
                                 ("record_sources", ["NVD"]), ("nvd", object())):
            with self.subTest(attribute=attribute):
                page = CvePage(cve=UNSEEN)
                setattr(page, attribute, value)
                self.assertEqual((page.seen, page.unknown), (True, False))
        failed = CvePage(cve=UNSEEN, load_failed=True)
        self.assertEqual((failed.seen, failed.unknown), (False, False))
        built = build_cve_page(self.db.session, UNSEEN, product_ids=None)
        with sql_counter.statements(self.db.engine) as seen:
            self.assertTrue(built.unknown)
            self.assertFalse(built.seen)
        self.assertEqual(seen, [])

    # --- counting and scope ----------------------------------------------------

    def test_admin_counts_open_findings_in_every_project(self):
        from services.cve_page_service import load_environment
        env = load_environment(self.db.session, CVE, None)
        self.assertEqual((env.open_findings, env.projects, env.environments), (5, 3, 3))
        self.assertEqual([p.name for p in env.top_projects], ["cvp01-alpha", "cvp01-bravo", "cvp01-charlie"])
        self.assertEqual(env.oldest_open_days, 10)

    def test_the_post_merge_environment_is_counted_through_product_id(self):
        from services.cve_page_service import load_environment
        env = load_environment(self.db.session, CVE, [self.project_ids[2]])
        self.assertEqual((env.open_findings, env.projects), (1, 1))

    def test_a_scope_narrows_the_box_and_names_only_its_projects(self):
        resp, html = self._get(scope=[self.project_ids[1]])
        self.assertIn('data-env-findings="1"', html)
        self.assertIn('data-env-projects="1"', html)
        self.assertIn("cvp01-bravo", html)
        self.assertNotIn("cvp01-alpha", html)
        self.assertNotIn("cvp01-charlie", html)
        self.assertIn("Counts cover only the projects you can access.", html)

    def test_an_empty_scope_is_nothing_and_leaks_no_project_name(self):
        resp, html = self._get(scope=[])
        self.assertEqual(resp.status_code, 200)
        self.assertIn('data-env-findings="0"', html)
        for name in ("cvp01-alpha", "cvp01-bravo", "cvp01-charlie"):
            self.assertNotIn(name, html)
        # The CVE's public content is still there.
        self.assertIn("LiteLLM: MCP Authentication Bypass", html)

    def test_an_empty_scope_issues_no_environment_query(self):
        from services.cve_page_service import load_environment
        with sql_counter.statements(self.db.engine) as seen:
            env = load_environment(self.db.session, CVE, [])
        self.assertEqual((env.open_findings, env.projects), (0, 0))
        self.assertEqual(seen, [])

    def test_two_viewers_in_a_row_see_their_own_counts(self):
        _, first = self._get(scope=[self.project_ids[0]])
        _, second = self._get(scope=[self.project_ids[1]])
        _, third = self._get(scope=None)
        self.assertIn('data-env-findings="3"', first)
        self.assertIn('data-env-findings="1"', second)
        self.assertIn('data-env-findings="5"', third)

    def test_a_failing_scope_lookup_fails_closed(self):
        with patch("services.portfolio_reach_service.viewer_scope", side_effect=RuntimeError("boom")):
            html = self.client.get(f"/cve/{CVE}").data.decode("utf-8")
        self.assertIn('data-env-findings="0"', html)
        self.assertNotIn("cvp01-alpha", html)

    def test_closed_findings_feed_the_content_but_never_the_counts(self):
        from services.cve_page_service import build_cve_page
        page = build_cve_page(self.db.session, CVE, product_ids=None)
        # 11 findings carry the CVE; 5 are open. false_p, risk_accepted,
        # duplicate, out_of_scope and the mitigated ones are text sources only.
        self.assertEqual(sum(t.findings for t in page.texts), 11)
        self.assertEqual(page.environment.open_findings, 5)

    def test_a_cve_with_only_closed_findings_still_has_its_content(self):
        _, html = self._get(QUIET)
        self.assertIn("LiteLLM MCP authentication bypass.", html)
        self.assertIn("8.2", html)
        self.assertIn('data-env-findings="0"', html)

    # --- nothing from a project outside the viewer's scope ---------------------

    def test_no_trace_of_a_hidden_project_reaches_a_scoped_viewer(self):
        for cve in (CVE, LEAK):
            with self.subTest(cve=cve):
                _, html = self._get(cve, scope=[self.project_ids[0]])
                for trace in HIDDEN_TRACES:
                    self.assertNotIn(trace, html)
        # On LEAK the only mismatch is the hidden project's, so no warning at all.
        _, html = self._get(LEAK, scope=[self.project_ids[0]])
        self.assertNotIn("data-identity-warning", html)

    def test_hidden_user_text_reaches_only_an_unscoped_viewer(self):
        _, html = self._get(CVE, scope=None)
        self.assertIn("HIDDEN-DESC-cvp01", html)
        self.assertIn('href="https://hidden-cvp01.internal/ticket/1"', html)

    def test_an_empty_scope_reads_no_finding_content(self):
        from services.cve_page_service import CvePage, _load_content
        page = CvePage(cve=CVE)
        with sql_counter.statements(self.db.engine) as seen:
            _load_content(self.db.session, page, [])
        self.assertEqual(seen, [])
        self.assertEqual((page.texts, page.description, page.cvss_score), ([], '', None))

    def test_a_scope_narrows_the_content_too(self):
        from services.cve_page_service import build_cve_page
        page = build_cve_page(self.db.session, CVE, product_ids=[self.project_ids[1]])
        # bravo: 1 open + false_p, risk_accepted, duplicate, out_of_scope, mitigated.
        self.assertEqual(sum(t.findings for t in page.texts), 6)

    def test_the_identity_warning_is_scoped(self):
        _, html = self._get(LEAK, scope=None)
        self.assertIn("data-identity-warning", html)
        self.assertIn("hidden-component-cvp01", html)
        _, html = self._get(LEAK, scope=[])
        self.assertNotIn("hidden-component-cvp01", html)

    def test_the_content_query_selects_no_project_level_column(self):
        """The unscoped read may only touch CVE-level columns (CVP-01 review condition)."""
        from services.cve_page_service import CvePage, _load_content
        with sql_counter.statements(self.db.engine) as seen:
            _load_content(self.db.session, CvePage(cve=CVE), None)
        self.assertEqual(len(seen), 1)
        select_list = seen[0].split(" FROM ")[0]
        for column in ("title", "component_name", "component_version", "file_path", "product_id",
                       "environment_id", "n_environment", "n_product.", "steps_to_reproduce", "mitigation"):
            self.assertNotIn(column, select_list)

    # --- content -----------------------------------------------------------------

    def test_content_comes_from_findings_advisories_and_live_intel(self):
        _, html = self._get()
        self.assertIn("LiteLLM: MCP Authentication Bypass via OAuth2 Passthrough Fallback", html)
        self.assertIn("GHSA-7488-6r32-c95q", html)
        self.assertIn("PYSEC-2026-3479", html)
        self.assertIn("1.84.0", html)
        self.assertIn("data-kev-band", html)
        self.assertIn("EPSS 0.8%", html)
        self.assertIn("Reported by 2 scanners", html)
        self.assertIn("data-compare-sources", html)
        self.assertIn("View 5 open findings", html)
        self.assertIn(f"/findings?cve={CVE}", html)

    def test_the_identity_warning_names_the_reported_package(self):
        _, html = self._get()
        self.assertIn("data-identity-warning", html)
        self.assertIn("litellm-enterprise", html)
        self.assertIn("advisory_verdict=mismatch", html)

    def test_a_finding_kev_column_does_not_draw_the_band(self):
        """QUIET's only finding carries kev_listed=True; the live row says not listed."""
        resp, html = self._get(QUIET)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-kev-band", html)
        self.assertIn("Not listed", html)
        self.assertNotIn("Not seen in this install", html)

    def test_references_are_merged_and_only_http_becomes_a_link(self):
        _, html = self._get()
        self.assertIn('href="https://avd.aquasec.com/nvd/cve-2026-59822"', html)
        self.assertIn('href="https://github.com/advisories/GHSA-7488-6r32-c95q"', html)
        self.assertIn('href="https://osv.dev/vulnerability/PYSEC-2026-3479"', html)
        self.assertNotIn('href="javascript:', html)
        self.assertEqual(html.count('href="https://avd.aquasec.com/nvd/cve-2026-59822"'), 1)

    def test_scanner_text_is_escaped(self):
        """bravo's text carries a <script>; it is one of the texts under "Compare sources"."""
        _, html = self._get()
        self.assertNotIn(SCRIPT, html)
        self.assertIn("&lt;script&gt;alert(", html)

    def test_extract_urls_keeps_only_http_and_https(self):
        from services.cve_page_service import extract_urls
        self.assertEqual(
            extract_urls("a https://x.test/a). b http://y.test/b, javascript:alert(1) data:text/html,x ftp://z"),
            ["https://x.test/a", "http://y.test/b"])

    # --- CVP-11: a CVE no scanner reported shows what stored sources hold -----

    def test_a_kev_only_cve_shows_cisas_words_each_labelled(self):
        resp, html = self._get(KEV_ONLY)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)
        self.assertNotIn("data-description-none", html)
        self.assertIn("Acme Gateway Authentication Bypass", html)                 # KEV vulnerabilityName
        self.assertIn("lets a remote attacker act as admin", html)                # KEV shortDescription
        self.assertIn("From CISA KEV", html)                                       # the description's label
        self.assertIn("Apply the vendor update.", html)
        self.assertRegex(html, r'data-kev-product[^>]*>.*?Acme\s*·\s*Gateway')     # vendor and product, now read
        self.assertIn("data-kev-notes", html)
        self.assertIn("https://acme.example/advisory", html)
        self.assertIn("Oct 20, 2026", html)                                        # date added
        self.assertIn("Nov 10, 2026", html)                                        # due date
        self.assertIn("CWE-287", html)
        self.assertIn("50.0%", html)                                               # EPSS

    def test_kev_notes_are_text_never_markup(self):
        _, html = self._get(KEV_ONLY)
        self.assertNotIn("<b>bold</b>", html)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt; note", html)

    def test_an_epss_only_cve_shows_the_score_and_says_nothing_describes_it(self):
        resp, html = self._get(EPSS_ONLY)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)           # an intel row is something this install holds
        self.assertIn("data-description-none", html)
        self.assertIn("1.2%", html)
        self.assertNotIn("data-kev-band", html)
        self.assertNotIn('data-section="nvd-products"', html)

    def test_an_nvd_record_gives_dates_status_products_and_repositories(self):
        resp, html = self._get(NVD_ONLY)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)
        self.assertIn("Oct 21, 2026", html)                  # published
        self.assertIn("Oct 22, 2026", html)                  # modified
        self.assertIn("(NVD)", html)                         # the dates are labelled with their source
        self.assertRegex(html, r'data-nvd-status[^>]*>.*?Awaiting Analysis')
        self.assertIn('data-section="nvd-products"', html)
        self.assertIn("oracle:java_se", html)
        self.assertIn("oracle:graalvm", html)
        self.assertIn("&gt;= 17.0.1 &lt;= 17.0.8", html)     # a range its CPE entries state
        self.assertIn("&lt; 11.0.21", html)
        self.assertIn("all versions", html)                  # graalvm: an entry with no bound
        self.assertIn("jsse-core", html)                     # the CNA's package, from the stored row
        self.assertIn("&lt; 1.4", html)
        self.assertIn('href="https://github.com/acme/jsse/commit/abc123"', html)
        self.assertIn('href="https://gitlab.com/acme/other"', html)
        self.assertNotIn("javascript:alert", html)           # only http(s) becomes a link
        self.assertIn("data-description-none", html)         # NVD's text is not stored: nothing invented
        self.assertIn("No CVSS score recorded.", html)

    def test_the_product_map_stands_in_when_there_is_no_nvd_record(self):
        resp, html = self._get(MAP_ONLY)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("data-cve-unseen", html)
        self.assertIn("NVD · product map", html)
        self.assertIn("oracle:java_se", html)
        self.assertIn("oracle:graalvm", html)
        self.assertIn("Received", html)
        self.assertIn("Oct 22, 2026", html)                  # the map's last-modified date

    def test_the_scanner_fallback_row_names_products_but_gives_no_date(self):
        resp, html = self._get(NVD_SCANNER)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Dependency-Check · NVD entries", html)
        self.assertIn("zeta:widget", html)
        self.assertIn("Published and modified dates not recorded", html)

    def test_nvd_and_kev_content_is_not_viewer_scoped(self):
        # Feed data is platform data (module docstring): an empty scope still reads it, and still reads no finding.
        for cve, needle in ((NVD_ONLY, "oracle:java_se"), (KEV_ONLY, "Acme Gateway Authentication Bypass")):
            with self.subTest(cve=cve):
                resp, html = self._get(cve, scope=[])
                self.assertEqual(resp.status_code, 200)
                self.assertIn(needle, html)
                self.assertIn("No open findings for this CVE in the projects you can access.", html)

    def test_a_cve_without_an_nvd_record_draws_no_nvd_card(self):
        # CVE has findings and no NVD record: the page is what it was.
        _, html = self._get(CVE)
        self.assertNotIn('data-section="nvd-products"', html)

    def test_nvd_content_shows_for_a_cve_without_findings(self):
        # CVP-11: a CVE no scanner reported, held only as NVD's own record: description, CVSS, CWE, dates and
        # references, each labelled NVD; not viewer-scoped (NVD's data).
        for scope in ("unset", []):
            with self.subTest(scope=scope):
                resp, html = self._get(NVD_CONTENT, scope=scope)
                self.assertEqual(resp.status_code, 200)
                self.assertNotIn("data-cve-unseen", html)
                self.assertNotIn("data-description-none", html)
                self.assertIn("Vulnerability in the Oracle Java SE product of Oracle Java SE", html)
                self.assertIn("From NVD", html)
                self.assertRegex(html, r"CVSS 3\.1 · Primary")       # NVD's record calls the CNA's score Primary
                self.assertIn("9.1", html)
                self.assertIn(NVD_VECTOR, html)
                self.assertIn("CWE-295", html)
                self.assertIn("(NVD)", html)
                self.assertIn("Oct 21, 2026", html)
                self.assertIn('href="https://www.oracle.com/security-alerts/alert-cve-2026-41006.html"', html)
                self.assertNotIn("javascript:alert", html)

    def test_the_range_text_helpers(self):
        from services.cve_page_service import ALL_VERSIONS, _nvd_products, _range_text
        self.assertEqual(_range_text({"cpe": "x", "version": "*"}), ALL_VERSIONS)
        self.assertEqual(_range_text({"version": "*"}), "")
        self.assertEqual(_range_text({"cpe": "x", "version": "1.2"}), "1.2")
        self.assertEqual(_range_text({"versionStartExcluding": "1", "versionEndExcluding": "2"}), "> 1 < 2")
        self.assertEqual(_range_text({"version": "1.0", "lessThanOrEqual": "1.9"}), "<= 1.9")
        self.assertEqual(_range_text(None), "")
        products, more = _nvd_products([{"vendor": "a", "product": "b", "cpe": "c", "version": "*"}], ["x:y"], 30)
        self.assertEqual([p.product for p in products], ["a:b", "x:y"])
        self.assertEqual(more, 20)           # the record names 30; the card's cap is MAX_NVD_PRODUCTS (10), so 20 are not listed

    # --- no network, fixed query count ---------------------------------------

    def test_rendering_makes_no_outbound_call(self):
        import socket
        def refuse(*a, **k):
            raise AssertionError("outbound network call while rendering the CVE page")
        with patch("requests.sessions.Session.request", side_effect=refuse), \
                patch("urllib.request.urlopen", side_effect=refuse), \
                patch.object(socket, "create_connection", side_effect=refuse):
            for cve in (CVE, UNSEEN, QUIET, KEV_ONLY, EPSS_ONLY, NVD_ONLY, MAP_ONLY, NVD_SCANNER, NVD_CONTENT):
                with self.subTest(cve=cve):
                    self.assertEqual(self.client.get(f"/cve/{cve}").status_code, 404 if cve == UNSEEN else 200)

    def _selects(self, cve):
        self.client.get(f"/cve/{cve}")      # warm app-level caches (branding, settings)
        with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
            self.client.get(f"/cve/{cve}")
        return len(seen)

    def test_the_select_count_does_not_grow_with_findings(self):
        self.assertEqual(self._selects(CVE), self._selects(BIG))

    def test_the_stored_sources_add_a_fixed_number_of_selects(self):
        # A CVE with no NVD record reads the product map (one more SELECT); one with a record reads only the record.
        # Whatever the source, the count is the same for the same path. CVP-11: NVD's content is a source record, read
        # by the one SELECT that reads every source record, and the admin's Fetch from NVD button reads no setting.
        baseline = self._selects(UNSEEN)
        # CVP-12: the unknown CVE (baseline, a 404 with the empty state) reads exactly what a known one reads.
        for cve in (KEV_ONLY, EPSS_ONLY, MAP_ONLY, CVE, NVD_CONTENT, NO_TEXT):
            with self.subTest(cve=cve):
                self.assertEqual(self._selects(cve), baseline)
        for cve in (NVD_ONLY, NVD_SCANNER):
            with self.subTest(cve=cve):
                self.assertEqual(self._selects(cve), baseline - 1)

    def test_migration_134_can_run_twice(self):
        from services.migration_service import _migrate_134_add_finding_cve_index
        from sqlalchemy import text
        _migrate_134_add_finding_cve_index(self.app)
        _migrate_134_add_finding_cve_index(self.app)
        n = sum(1 for name in pg_support.index_names(self.db.session, 'n_finding') if name == 'ix_n_finding_cve')
        self.assertEqual(n, 1)


if __name__ == "__main__":
    unittest.main()
