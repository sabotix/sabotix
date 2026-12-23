from tests import pg_support
import os
import sys
import unittest
from datetime import datetime, date, timezone, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import (
    db, NativeProduct, NativeProject, NativeEngagement, NativeEnvironment, NativeTest, 
    NativeFinding, NativeAppUser, NativeNote
)
from services.findings_service import FindingsService



def _test_actor():
    """AUDIT-08: a status change always names its principal; these tests act as a job."""
    from utils.audit import system_actor
    return system_actor("test")

class TestFindingsService(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.service = FindingsService(db.session)
        self.setup_data()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def setup_data(self):
        # 1. Create a test product (NativeProject)
        self.product = NativeProject(name="Test Product", description="Test product description")
        db.session.add(self.product)
        db.session.commit()

        # 2. Create project (NativeEngagement)
        self.project = NativeEngagement(product_id=self.product.id, name="Test Project")
        db.session.add(self.project)
        db.session.commit()

        # 3. Create environment (product_id set directly, matching post-merge
        # ImportService/migration-061-backfilled data shape -- project_id is
        # kept too since some assertions still exercise the legacy path)
        self.environment = NativeEnvironment(project_id=self.project.id, product_id=self.product.id, name="staging")
        db.session.add(self.environment)
        db.session.commit()

        # 4. Create test
        self.test = NativeTest(environment_id=self.environment.id, title="Trivy Scan")
        db.session.add(self.test)
        db.session.commit()

        # 5. Create finding
        self.finding = NativeFinding(
            test_id=self.test.id,
            title="CVE-2026-9999",
            severity="Critical",
            active=True,
            date=date.today(),
            created=datetime.now(timezone.utc)
        )
        db.session.add(self.finding)
        db.session.commit()

    def test_robust_active_filter(self):
        """Test canonical active filter rules."""
        active_filter = self.service._robust_active_filter()
        findings = db.session.query(NativeFinding).filter(active_filter).all()
        self.assertEqual(len(findings), 1)
        
        # Verify inactive finding is filtered
        self.finding.active = False
        db.session.commit()
        findings = db.session.query(NativeFinding).filter(active_filter).all()
        self.assertEqual(len(findings), 0)

    def test_toggle_finding_status_false_positive(self):
        """Test toggle rules for false positives."""
        # Turn on false positive
        success = self.service.toggle_finding_status(self.finding.id, 'false_p', True, actor=_test_actor())
        self.assertTrue(success)
        
        db.session.refresh(self.finding)
        self.assertTrue(self.finding.false_p)
        self.assertFalse(self.finding.active)
        self.assertFalse(self.finding.verified)

        # Turn off false positive
        success = self.service.toggle_finding_status(self.finding.id, 'false_p', False, actor=_test_actor())
        self.assertTrue(success)
        
        db.session.refresh(self.finding)
        self.assertFalse(self.finding.false_p)
        self.assertTrue(self.finding.active)

    def test_toggle_finding_status_risk_accepted(self):
        """Test toggle rules for risk acceptance."""
        success = self.service.toggle_finding_status(self.finding.id, 'risk_accepted', True, actor=_test_actor())
        self.assertTrue(success)
        
        db.session.refresh(self.finding)
        self.assertTrue(self.finding.risk_accepted)
        self.assertFalse(self.finding.active)

        success = self.service.toggle_finding_status(self.finding.id, 'risk_accepted', False, actor=_test_actor())
        self.assertTrue(success)
        
        db.session.refresh(self.finding)
        self.assertFalse(self.finding.risk_accepted)
        self.assertTrue(self.finding.active)

    def test_toggle_finding_status_mitigate_reactivate(self):
        """Test active state closure/re-opening thresholds."""
        # Mitigate
        success = self.service.toggle_finding_status(self.finding.id, 'active', False, actor=_test_actor())
        self.assertTrue(success)
        
        db.session.refresh(self.finding)
        self.assertFalse(self.finding.active)
        self.assertIsNotNone(self.finding.mitigated)

        # Reactivate
        success = self.service.toggle_finding_status(self.finding.id, 'active', True, actor=_test_actor())
        self.assertTrue(success)
        
        db.session.refresh(self.finding)
        self.assertTrue(self.finding.active)
        self.assertIsNone(self.finding.mitigated)
        
    def test_resolve_gitlab_path_prefers_project_scm_uri(self):
        """CI sends source_code_management_uri on every import — it must win
        over a ProjectMapping row for the same product name, since it's the
        reliable, always-current value GitLab itself provides."""
        from models import ProjectMapping
        # INTG-01 (H8): only an address on the configured GitLab host resolves to a GitLab path.
        self.app.config['SETTINGS_SERVICE'].set('GITLAB_URL', 'https://gitlab.example.com')
        self.project.source_code_management_uri = "https://gitlab.example.com/devops/dd-dashboard"
        db.session.add(ProjectMapping(product_name=self.product.name, gitlab_path="conflicting/path"))
        db.session.commit()

        path = self.service.resolve_gitlab_path(self.product.name)
        self.assertEqual(path, "devops/dd-dashboard")

    def test_resolve_gitlab_path_falls_back_to_project_mapping(self):
        """No project SCM URI set -> falls back to the admin-entered
        ProjectMapping override, preserving existing behavior."""
        from models import ProjectMapping
        db.session.add(ProjectMapping(product_name=self.product.name, gitlab_path="mapped/path"))
        db.session.commit()

        path = self.service.resolve_gitlab_path(self.product.name)
        self.assertEqual(path, "mapped/path")

    def test_resolve_gitlab_path_falls_back_to_heuristic(self):
        """Neither a project SCM URI nor a ProjectMapping row exists ->
        falls back to the legacy name-heuristic, preserving existing
        behavior for products that predate this change."""
        path = self.service.resolve_gitlab_path("group-project")
        self.assertEqual(path, "group/project")

    def test_resolve_native_user_id(self):
        """Test dynamic auto-creation of missing contact profiles."""
        user_id = self.service.resolve_native_user_id(
            email="bot@example.com",
            username="bot",
            first_name="Bot",
            last_name="Reviewer"
        )
        self.assertIsNotNone(user_id)
        
        # Verify retrieval
        user = db.session.get(NativeAppUser, user_id)
        self.assertEqual(user.email, "bot@example.com")

    def test_get_finding_by_id_includes_cve_cwe_cvss_epss_kev(self):
        """Regression: get_finding_by_id()'s returned dict never included
        cve/cwe/cvssv3_score/epss_score/kev_listed at all, even though
        NativeFinding has all five columns -- the finding detail page's CVE
        badge, CWE badge, and CVSS/EPSS/KEV display all silently rendered
        nothing as a result."""
        self.finding.cve = "CVE-2026-9999"
        self.finding.cwe = "79"
        self.finding.cvssv3_score = 8.9
        self.finding.epss_score = 0.42
        self.finding.kev_listed = True
        db.session.commit()

        result = self.service.get_finding_by_id(self.finding.id)
        self.assertEqual(result['cve'], "CVE-2026-9999")
        self.assertEqual(result['cwe'], "79")
        self.assertEqual(result['cvssv3_score'], 8.9)
        self.assertEqual(result['epss_score'], 0.42)
        self.assertTrue(result['kev_listed'])

    def test_get_finding_by_id_includes_file_path_and_line(self):
        """Regression: get_finding_by_id()'s returned dict never included
        file_path/line at all, even though NativeFinding has both columns --
        the finding detail page's file-path block (templates/finding.html,
        gated on {% if finding.file_path %}) silently never rendered,
        regardless of whether the underlying scan (e.g. Trivy secret
        detection) actually reported a path."""
        self.finding.file_path = "/app/.compose/.env.dev"
        self.finding.line = 25
        db.session.commit()

        result = self.service.get_finding_by_id(self.finding.id)
        self.assertEqual(result['file_path'], "/app/.compose/.env.dev")
        self.assertEqual(result['line'], 25)

    def test_get_findings_for_product_includes_cve_and_cvss(self):
        """Same gap as get_finding_by_id(), for the project page's findings
        list -- without 'cve' in this dict, the project page's
        bulk_lookup_vuln_intel(f.get('cve') for f in raw_findings) call
        always yielded an empty map (every f.get('cve') was None), so EPSS/KEV
        never factored into project-page priority scoring either."""
        self.finding.cve = "CVE-2026-9999"
        self.finding.cvssv3_score = 7.2
        db.session.commit()

        results = self.service.get_findings_for_product(self.product.id)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['cve'], "CVE-2026-9999")
        self.assertEqual(results[0]['cvssv3_score'], 7.2)

    def test_get_all_findings_default_sort_is_priority_desc(self):
        """Default sort_by='priority' orders by priority score, not date."""
        low_priority_new = NativeFinding(
            test_id=self.test.id, title="low priority new", severity="Low",
            active=True, priority=10, date=date.today(), created=datetime.now(timezone.utc)
        )
        high_priority_old = NativeFinding(
            test_id=self.test.id, title="high priority old", severity="Critical",
            active=True, priority=900, date=date(2020, 1, 1), created=datetime.now(timezone.utc)
        )
        db.session.add_all([low_priority_new, high_priority_old])
        db.session.commit()

        results = self.service.get_all_findings(sort_by='priority')
        self.assertEqual(results[0]['title'], "high priority old")

    def test_get_all_findings_age_sort_orders_by_date_ascending(self):
        """sort_by='age' must genuinely re-query by date ASC, not just
        re-sort whatever the priority-first query already fetched -- with
        more matching findings than `limit`, a naive client-side re-sort
        would miss a genuinely old, low-priority finding like this one."""
        old_low_priority = NativeFinding(
            test_id=self.test.id, title="ancient low priority", severity="Low",
            active=True, priority=1, date=date(2015, 1, 1), created=datetime.now(timezone.utc)
        )
        new_high_priority = NativeFinding(
            test_id=self.test.id, title="brand new critical", severity="Critical",
            active=True, priority=999, date=date.today(), created=datetime.now(timezone.utc)
        )
        db.session.add_all([old_low_priority, new_high_priority])
        db.session.commit()

        # limit is smaller than the total active row count on purpose --
        # a priority-first query capped at 2 rows would never include the
        # old, low-priority finding.
        results = self.service.get_all_findings(sort_by='age', limit=2)
        self.assertEqual(results[0]['title'], "ancient low priority")

    def test_get_all_findings_age_sort_excludes_non_robust_active(self):
        """The age sort inherits the former /oldest page's active-only
        restriction -- a mitigated finding's age isn't an outstanding-risk
        signal worth surfacing."""
        mitigated_old = NativeFinding(
            test_id=self.test.id, title="mitigated ancient finding", severity="Critical",
            active=True, mitigated=datetime.now(timezone.utc), date=date(2010, 1, 1),
            created=datetime.now(timezone.utc)
        )
        db.session.add(mitigated_old)
        db.session.commit()

        results = self.service.get_all_findings(sort_by='age')
        titles = [r['title'] for r in results]
        self.assertNotIn("mitigated ancient finding", titles)

    def test_get_all_products_historical_sparklines(self):
        from models.dashboard import SyncSnapshot, ProductSnapshot
        snap = SyncSnapshot(timestamp=datetime.now(timezone.utc))
        db.session.add(snap)
        db.session.commit()

        ps = ProductSnapshot(snapshot_id=snap.id, product_id=self.product.id, active=15, critical=2, high=5)
        db.session.add(ps)
        db.session.commit()

        sparklines = self.service.get_all_products_historical_sparklines(weeks=4)
        self.assertIn(self.product.id, sparklines)
        self.assertEqual(sparklines[self.product.id], [15])

    def test_weighted_mttr_stats_and_delta(self):
        d1 = date.today() - timedelta(days=4)
        m1 = datetime.combine(date.today() - timedelta(days=2), datetime.min.time())
        f1 = NativeFinding(
            test_id=self.test.id, title="crit 1", severity="Critical",
            active=False, mitigated=m1, date=d1
        )
        d2 = date.today() - timedelta(days=11)
        m2 = datetime.combine(date.today() - timedelta(days=1), datetime.min.time())
        f2 = NativeFinding(
            test_id=self.test.id, title="low 1", severity="Low",
            active=False, mitigated=m2, date=d2
        )
        db.session.add_all([f1, f2])
        db.session.commit()

        end_d = date.today()
        start_d = end_d - timedelta(days=30)
        mttr = self.service.get_mttr_stats(start_date=start_d, end_date=end_d)
        self.assertIn('global', mttr)
        self.assertIn('by_severity', mttr)

    def test_get_all_findings_actionability_filters(self):
        f_crit = NativeFinding(
            test_id=self.test.id, title="Critical Active", severity="Critical",
            active=True, verified=True, false_p=False, date=date.today() - timedelta(days=5)
        )
        f_high_unverified = NativeFinding(
            test_id=self.test.id, title="High Untriaged", severity="High",
            active=True, verified=False, false_p=False, date=date.today() - timedelta(days=45)
        )
        f_fp = NativeFinding(
            test_id=self.test.id, title="False Positive", severity="Medium",
            active=False, verified=True, false_p=True, date=date.today() - timedelta(days=10)
        )
        db.session.add_all([f_crit, f_high_unverified, f_fp])
        db.session.commit()

        # Severity filter
        crit_res = [r for r in self.service.get_all_findings(severity="Critical") if r['title'] == "Critical Active"]
        self.assertEqual(len(crit_res), 1)

        # Verified filter (untriaged)
        unverified_res = [r for r in self.service.get_all_findings(verified=False) if r['title'] == "High Untriaged"]
        self.assertEqual(len(unverified_res), 1)

        # False positive filter
        fp_res = self.service.get_all_findings(false_p=True)
        self.assertEqual(len(fp_res), 1)
        self.assertEqual(fp_res[0]['title'], "False Positive")

        # Age bucket filter
        age_res = self.service.get_all_findings(age_bucket="30-60")
        self.assertEqual(len(age_res), 1)
        self.assertEqual(age_res[0]['title'], "High Untriaged")

    def test_get_all_products_kev_count_reflects_current_vuln_intel(self):
        """Product list's KEV badge needs a per-product count of active
        findings whose CVE is currently KEV-listed. Must join NativeVulnIntel
        live (not trust NativeFinding.kev_listed, which is only
        opportunistically set at import time and can go stale)."""
        from models.native import NativeVulnIntel

        self.finding.cve = "CVE-2023-44487"
        db.session.add(NativeVulnIntel(cve="CVE-2023-44487", epss_score=0.9, kev_listed=True))

        non_kev_finding = NativeFinding(
            test_id=self.test.id, title="non-kev finding", severity="High",
            active=True, cve=None, date=date.today(), created=datetime.now(timezone.utc)
        )
        db.session.add(non_kev_finding)
        db.session.commit()

        products = self.service.get_all_products()
        product = next(p for p in products if p['info']['id'] == self.product.id)
        self.assertEqual(product['stats']['kev_count'], 1)

    def test_get_all_products_kev_count_zero_when_no_kev_findings(self):
        products = self.service.get_all_products()
        product = next(p for p in products if p['info']['id'] == self.product.id)
        self.assertEqual(product['stats']['kev_count'], 0)

    def test_scm_link_uses_any_project_with_a_real_uri_not_just_the_first(self):
        """A product can have multiple NativeProjects (e.g. 'Tag Release'
        alongside 'Development'), and the relationship has no guaranteed
        order -- previously _enrich_product only ever checked
        p.projects[0], so a product could have a perfectly good SCM link on
        a different project and still show none on the dashboard."""
        # self.project ("Test Project") has no source_code_management_uri.
        other_project = NativeEngagement(
            product_id=self.product.id, name="Tag Release",
            source_code_management_uri="https://gitlab.example.com/org/repo",
        )
        db.session.add(other_project)
        db.session.commit()

        products = self.service.get_all_products(gitlab_url="https://gitlab.example.com")
        product = next(p for p in products if p['info']['id'] == self.product.id)
        self.assertEqual(product['info']['scm_url'], "https://gitlab.example.com/org/repo")

    def test_scm_link_falls_back_to_project_mapping_when_no_project_has_a_uri(self):
        from models.dashboard import ProjectMapping
        db.session.add(ProjectMapping(product_name=self.product.name, gitlab_path="org/manually-mapped"))
        db.session.commit()

        products = self.service.get_all_products(gitlab_url="https://gitlab.example.com")
        product = next(p for p in products if p['info']['id'] == self.product.id)
        self.assertEqual(product['info']['scm_url'], "https://gitlab.example.com/org/manually-mapped")

    def test_project_mapping_dojo_name_synonym_compatibility(self):
        from models.dashboard import ProjectMapping
        mapping = ProjectMapping(dojo_name="legacy-product", gitlab_path="org/legacy")
        self.assertEqual(mapping.product_name, "legacy-product")
        self.assertEqual(mapping.dojo_name, "legacy-product")
        mapping.dojo_name = "updated-product"
        self.assertEqual(mapping.product_name, "updated-product")

    def test_scm_link_absent_when_no_uri_and_no_mapping(self):
        products = self.service.get_all_products(gitlab_url="https://gitlab.example.com")
        product = next(p for p in products if p['info']['id'] == self.product.id)
        self.assertIsNone(product['info']['scm_url'])

    def test_search_product_portfolios_match(self):
        portfolio = NativeProduct(name="Contoso Portfolio", description="Contoso Suite")
        db.session.add(portfolio)
        db.session.commit()

        results = self.service.search_product_portfolios("Contoso")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], portfolio.id)
        self.assertEqual(results[0]['name'], "Contoso Portfolio")

    def test_search_product_portfolios_empty(self):
        self.assertEqual(self.service.search_product_portfolios(""), [])
        self.assertEqual(self.service.search_product_portfolios(None), [])

    def test_search_product_portfolios_limit(self):
        p1 = NativeProduct(name="Batch Port 1")
        p2 = NativeProduct(name="Batch Port 2")
        p3 = NativeProduct(name="Batch Port 3")
        db.session.add_all([p1, p2, p3])
        db.session.commit()

        results = self.service.search_product_portfolios("Batch Port", limit=2)
        self.assertEqual(len(results), 2)

    def test_search_developers_name_match(self):
        from models.dashboard import User
        user = User(id="dev-1", name="John Developer", email="john@example.com")
        user.role = "developer"
        db.session.add(user)
        db.session.commit()

        results = self.service.search_developers("John")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], "dev-1")
        self.assertEqual(results[0]['name'], "John Developer")
        self.assertEqual(results[0]['email'], "john@example.com")

    def test_search_developers_email_match(self):
        from models.dashboard import User
        user = User(id="dev-2", name="Jane Doe", email="janedoe@company.com")
        user.role = "user"
        db.session.add(user)
        db.session.commit()

        results = self.service.search_developers("janedoe@company")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], "dev-2")
        self.assertEqual(results[0]['email'], "janedoe@company.com")

    def test_search_developers_deactivated_excluded(self):
        from models.dashboard import User
        user = User(id="dev-deact", name="Deactivated Dev", email="deact@example.com")
        user.role = "deactivated"
        db.session.add(user)
        db.session.commit()

        results = self.service.search_developers("Deactivated")
        self.assertEqual(results, [])

    def test_search_developers_empty_query(self):
        self.assertEqual(self.service.search_developers(""), [])
        self.assertEqual(self.service.search_developers(None), [])

    def test_search_developers_name_fallback_to_email(self):
        from models.dashboard import User
        user = User(id="dev-no-name", name=None, email="alice.smith@example.com")
        user.role = "developer"
        db.session.add(user)
        db.session.commit()

        results = self.service.search_developers("alice.smith")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['name'], "alice.smith")

    def test_search_finding_by_id_found(self):
        results = self.service.search_finding_by_id(str(self.finding.id))
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], self.finding.id)
        self.assertEqual(results[0]['title'], self.finding.title)
        self.assertEqual(results[0]['severity'], self.finding.severity)
        self.assertEqual(results[0]['component_name'], self.finding.component_name)

    def test_search_finding_by_id_not_found(self):
        results = self.service.search_finding_by_id("9999999")
        self.assertEqual(results, [])

    def test_search_finding_by_id_hash_prefix(self):
        """"#12345".isdigit() is False -- the '#' isn't a digit -- so the
        GitHub/GitLab/Jira "#<id>" convention users expect fell through to the
        empty branch and searched nothing. A leading '#' must be stripped
        before the digit/CVE checks."""
        results = self.service.search_finding_by_id(f"#{self.finding.id}")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], self.finding.id)

    def test_search_finding_by_cve_exact(self):
        self.finding.cve = "CVE-2024-49203"
        self.finding.component_name = "express"
        db.session.commit()

        results = self.service.search_finding_by_id("CVE-2024-49203")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], self.finding.id)
        self.assertEqual(results[0]['component_name'], "express")

    def test_search_finding_by_cve_partial(self):
        self.finding.cve = "CVE-2024-49203"
        db.session.commit()

        results = self.service.search_finding_by_id("CVE-2024")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], self.finding.id)

    def test_search_finding_by_cve_case_insensitive(self):
        self.finding.cve = "CVE-2024-49203"
        db.session.commit()

        results = self.service.search_finding_by_id("cve-2024-49203")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['id'], self.finding.id)

    def test_search_finding_by_cve_multiple_and_limit(self):
        self.finding.cve = "CVE-2024-1111"
        finding2 = NativeFinding(
            test_id=self.test.id,
            title="Another finding",
            cve="CVE-2024-1111",
            severity="High",
            active=True,
            date=date.today(),
            created=datetime.now(timezone.utc)
        )
        finding3 = NativeFinding(
            test_id=self.test.id,
            title="Third finding",
            cve="CVE-2024-1111",
            severity="Medium",
            active=True,
            date=date.today(),
            created=datetime.now(timezone.utc)
        )
        db.session.add_all([finding2, finding3])
        db.session.commit()

        results_all = self.service.search_finding_by_id("CVE-2024-1111", limit=10)
        self.assertEqual(len(results_all), 3)

        results_limited = self.service.search_finding_by_id("CVE-2024-1111", limit=2)
        self.assertEqual(len(results_limited), 2)

    def test_search_finding_by_id_non_digit_non_cve_no_db_query(self):
        from unittest.mock import patch
        with patch.object(self.service.session, 'query') as mock_query:
            self.assertEqual(self.service.search_finding_by_id("lodash"), [])
            self.assertEqual(self.service.search_finding_by_id("abc"), [])
            self.assertEqual(self.service.search_finding_by_id(""), [])
            self.assertEqual(self.service.search_finding_by_id(None), [])
            mock_query.assert_not_called()

    def test_get_finding_counts_fast_sql_aggregation(self):
        """Verify get_finding_counts computes exact counts in SQL across risk levels,
        KEV intel, and SLA breach status without hydrating full ORM lists."""
        from models.native import NativeVulnIntel, SLAProjectConfig

        # Add distinct risk levels and KEV
        f_urgent = NativeFinding(
            test_id=self.test.id, title="Urgent KEV finding", severity="Critical",
            risk_level="urgent", active=True, cve="CVE-2024-9999", date=date.today(),
            created=datetime.now(timezone.utc)
        )
        db.session.add(f_urgent)
        db.session.add(NativeVulnIntel(cve="CVE-2024-9999", epss_score=0.95, kev_listed=True))

        # Add SLA breach
        f_breached = NativeFinding(
            test_id=self.test.id, title="Breached finding", severity="High",
            risk_level="needs_action", active=True, date=date.today() - timedelta(days=20),
            sla_expiration_date=date.today() - timedelta(days=5),
            created=datetime.now(timezone.utc)
        )
        db.session.add(f_breached)
        db.session.add(SLAProjectConfig(
            product_id=self.product.id, severity="High", enabled=True, days=14
        ))
        db.session.commit()

        counts = self.service.get_finding_counts()
        self.assertGreaterEqual(counts['total'], 2)
        self.assertGreaterEqual(counts['urgent'], 1)
        self.assertGreaterEqual(counts['needs_action'], 1)
        self.assertGreaterEqual(counts['kev'], 1)
        self.assertGreaterEqual(counts['sla_breached'], 1)

        # Scoped to product
        scoped_counts = self.service.get_finding_counts(product_id=self.product.id)
        self.assertEqual(scoped_counts['urgent'], 1)
        self.assertEqual(scoped_counts['kev'], 1)
        self.assertEqual(scoped_counts['sla_breached'], 1)

if __name__ == '__main__':
    unittest.main()

