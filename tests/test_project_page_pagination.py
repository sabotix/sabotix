import unittest
from datetime import date, datetime, timedelta
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeTest, NativeFinding, NativeScanTool
)

class TestProjectPagePagination(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.admin = User(id="admin1", name="Admin User", email="admin@test.com")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.commit()

        self.seed_data()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def seed_data(self):
        ptype = NativeProduct(name="SecOps Products")
        db.session.add(ptype)
        db.session.flush()

        product = NativeProject(name="Billing Core", prod_type_id=ptype.id)
        db.session.add(product)
        db.session.flush()
        self.product = product

        project = NativeEngagement(product_id=product.id, name="billing-service")
        db.session.add(project)
        db.session.flush()

        env = NativeEnvironment(project_id=project.id, product_id=product.id, name="prod", type="ci_cd")
        db.session.add(env)
        db.session.flush()

        trivy = NativeScanTool(name="Trivy")
        semgrep = NativeScanTool(name="Semgrep")
        db.session.add_all([trivy, semgrep])
        db.session.flush()

        test1 = NativeTest(environment_id=env.id, scan_tool_id=trivy.id, scan_date=date.today())
        test2 = NativeTest(environment_id=env.id, scan_tool_id=semgrep.id, scan_date=date.today())
        db.session.add_all([test1, test2])
        db.session.flush()

        today = date.today()
        for i in range(12):
            f = NativeFinding(
                test_id=test1.id if i % 2 == 0 else test2.id,
                title=f"Vulnerability #{i+1:02d}",
                severity="Critical" if i < 3 else ("High" if i < 7 else "Medium"),
                active=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                risk_accepted=False,
                priority=1000 - (i * 50),
                risk_level="urgent" if i < 3 else "needs_action",
                date=today - timedelta(days=i),
                component_name=f"pkg-{i}",
                component_version="1.0.0",
                file_path="requirements.txt" if i == 0 else "/usr/lib/os-release",
            )
            db.session.add(f)

        db.session.commit()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def test_dojo_service_get_findings_for_product_pagination(self):
        dojo_service = self.app.config['DOJO_SERVICE']
        findings, total = dojo_service.get_findings_for_product(
            self.product.id,
            page=1,
            per_page=5,
            return_total=True
        )
        self.assertEqual(total, 12)
        self.assertEqual(len(findings), 5)

        # Page 2
        findings_p2, total_p2 = dojo_service.get_findings_for_product(
            self.product.id,
            page=2,
            per_page=5,
            return_total=True
        )
        self.assertEqual(total_p2, 12)
        self.assertEqual(len(findings_p2), 5)
        self.assertNotEqual(findings[0]['id'], findings_p2[0]['id'])

        # Page 3
        findings_p3, total_p3 = dojo_service.get_findings_for_product(
            self.product.id,
            page=3,
            per_page=5,
            return_total=True
        )
        self.assertEqual(total_p3, 12)
        self.assertEqual(len(findings_p3), 2)

    def test_dojo_service_get_findings_for_product_filters(self):
        dojo_service = self.app.config['DOJO_SERVICE']

        # Severity filter
        crits, total_crit = dojo_service.get_findings_for_product(
            self.product.id,
            severity='Critical',
            page=1,
            per_page=50,
            return_total=True
        )
        self.assertEqual(total_crit, 3)
        self.assertEqual(len(crits), 3)

        # Tool filter
        trivy_findings, total_trivy = dojo_service.get_findings_for_product(
            self.product.id,
            tool_name='Trivy',
            page=1,
            per_page=50,
            return_total=True
        )
        self.assertEqual(total_trivy, 6)
        self.assertEqual(len(trivy_findings), 6)

        # Search query filter
        q_findings, total_q = dojo_service.get_findings_for_product(
            self.product.id,
            search_query='Vulnerability #02',
            page=1,
            per_page=50,
            return_total=True
        )
        self.assertEqual(total_q, 1)
        self.assertEqual(q_findings[0]['title'], 'Vulnerability #02')

        # Source filter must run before count and pagination. The first seeded
        # finding is a language package; the other eleven are OS findings.
        package_findings, total_package = dojo_service.get_findings_for_product(
            self.product.id,
            source_filter='package',
            page=1,
            per_page=5,
            return_total=True,
        )
        self.assertEqual(total_package, 1)
        self.assertEqual([f['title'] for f in package_findings], ['Vulnerability #01'])

        os_findings, total_os = dojo_service.get_findings_for_product(
            self.product.id,
            source_filter='os',
            page=1,
            per_page=5,
            return_total=True,
        )
        self.assertEqual(total_os, 11)
        self.assertEqual(len(os_findings), 5)

        # A saved analyst classification takes precedence over the automatic
        # metadata-based result.
        from models.dashboard import FindingClassification
        overridden = NativeFinding.query.filter_by(title='Vulnerability #02').one()
        db.session.add(FindingClassification(
            finding_id=overridden.id,
            source_type='package',
        ))
        db.session.commit()

        package_findings, total_package = dojo_service.get_findings_for_product(
            self.product.id,
            source_filter='package',
            page=1,
            per_page=5,
            return_total=True,
        )
        self.assertEqual(total_package, 2)
        self.assertEqual(
            {f['title'] for f in package_findings},
            {'Vulnerability #01', 'Vulnerability #02'},
        )

    def test_project_page_source_filter_is_applied(self):
        self.login_admin()
        res = self.client.get(f'/project/{self.product.id}?source=package')

        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Vulnerability #01', res.data)
        self.assertNotIn(b'Vulnerability #02', res.data)
        self.assertIn(b'<span id="findingCount">1</span> items', res.data)

    def test_project_page_route_renders_pagination(self):
        self.login_admin()
        res = self.client.get(f'/project/{self.product.id}?page=1')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Showing", res.data)
        self.assertIn(b"of", res.data)
        self.assertIn(b"12", res.data)

    def test_mitigated_status_filter_rows_are_visible(self):
        """Regression: the findings table row carried a static
        `{% if not f.active %}style="display: none;"{% endif %}` with no
        corresponding JS to ever un-hide it (filterFindings() is called by
        the severity pills but is never defined anywhere) -- so every row
        for a non-active finding rendered invisible regardless of which
        status the user explicitly filtered by. Confirmed live: filtering
        a project's findings by status=Mitigated returned the correct
        total count and pagination, but the table body was empty on
        screen. Only the status='Active' case (where the server-side
        query already excludes non-active findings, so the condition is a
        no-op) should ever apply the inline hide."""
        mitigated = NativeFinding(
            test_id=NativeTest.query.first().id,
            title="Mitigated Finding XYZ",
            severity="High",
            active=False,
            mitigated=datetime.now(),
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            priority=500,
            risk_level="needs_action",
            date=date.today(),
        )
        db.session.add(mitigated)
        db.session.commit()

        self.login_admin()
        res = self.client.get(f'/project/{self.product.id}?status=Mitigated')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Mitigated Finding XYZ", res.data)
        # Scoped to this finding's own <tr>/<div> opening tag (a shared
        # component elsewhere on the page legitimately uses
        # style="display: none;" for unrelated hidden form fields) --
        # data-mitigated="true" appears once per row, close to the
        # conditional hide attribute within the same opening tag.
        idx = res.data.index(b'data-mitigated="true"')
        row_window = res.data[idx:idx + 400]
        self.assertNotIn(b'display: none', row_window)

    def test_project_page_linked_issues_independent_of_pagination(self):
        from models.dashboard import IssueLink
        # Add 60 findings so that finding 55 is on page 2 (per_page=50)
        test = NativeTest.query.first()
        today = date.today()
        findings_batch = []
        for i in range(13, 65):
            f = NativeFinding(
                test_id=test.id,
                title=f"Vulnerability #{i:02d}",
                severity="High",
                active=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                risk_accepted=False,
                priority=400,
                risk_level="medium",
                date=today,
            )
            findings_batch.append(f)
        db.session.add_all(findings_batch)
        db.session.flush()

        # Link an issue to finding #55 (which is beyond page 1's 50 items)
        target_finding = findings_batch[45] # finding #58
        link = IssueLink(
            finding_id=target_finding.id,
            gitlab_issue_iid=42,
            gitlab_issue_url="https://gitlab.example.com/secops/issue/42",
            status="opened"
        )
        db.session.add(link)
        db.session.commit()

        self.login_admin()
        # Request Page 1
        res = self.client.get(f'/project/{self.product.id}?page=1')
        self.assertEqual(res.status_code, 200)
        # Even though target_finding is on page 2, the Linked Issues accordion on page 1 must show it
        self.assertIn(b"https://gitlab.example.com/secops/issue/42", res.data)
        self.assertIn(b"#42", res.data)

if __name__ == '__main__':
    unittest.main()
