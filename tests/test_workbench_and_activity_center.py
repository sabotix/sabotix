import unittest
from datetime import date, timedelta
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeTest, NativeFinding, NativeProjectMember, NativeRiskAcceptance,
    NativeTestImport, NativeAppUser,
)

class TestWorkbenchAndActivityCenter(unittest.TestCase):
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
        # The SLA-breached preset needs an enabled Critical policy. Migration 011 seeds one, but under xdist a
        # worker can lose the database-wide migration lock and skip migrations for this module; seed it here.
        from models.native import SLAInstanceConfig
        sla = db.session.query(SLAInstanceConfig).filter_by(severity='Critical').first()
        if sla is None:
            sla = SLAInstanceConfig(severity='Critical', days=7)
            db.session.add(sla)
        sla.enabled = True

        ptype = NativeProduct(name="SecOps Products")
        db.session.add(ptype)
        db.session.flush()

        product = NativeProject(name="Payment Gateway", prod_type_id=ptype.id)
        db.session.add(product)
        db.session.flush()
        self.product = product

        project = NativeEngagement(product_id=product.id, name="payment-service")
        db.session.add(project)
        db.session.flush()

        env = NativeEnvironment(project_id=project.id, product_id=product.id, name="prod", type="ci_cd")
        db.session.add(env)
        db.session.flush()

        test = NativeTest(environment_id=env.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()

        today = date.today()
        # Create critical finding that is SLA breached (expired 10 days ago)
        f1 = NativeFinding(
            test_id=test.id,
            title="SQL Injection in Auth",
            severity="Critical",
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            priority=950,
            risk_level="urgent",
            date=today - timedelta(days=100),
            sla_expiration_date=today - timedelta(days=10),
            cve="CVE-2026-9999",
            component_name="auth-core"
        )
        # Create medium finding
        f2 = NativeFinding(
            test_id=test.id,
            title="Weak TLS Configuration",
            severity="Medium",
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            priority=350,
            risk_level="medium",
            date=today - timedelta(days=5),
            sla_expiration_date=today + timedelta(days=25),
            cve="CVE-2026-8888",
            component_name="nginx"
        )
        db.session.add_all([f1, f2])
        db.session.flush()
        self.f2 = f2

        # Add a pending risk acceptance
        ra = NativeRiskAcceptance(
            name="Temporary TLS acceptance",
            status="pending",
            notes="Pending approval for legacy clients"
        )
        ra.findings.append(f2)
        db.session.add(ra)

        # Assign user to product
        db.session.add(NativeProjectMember(
            product_id=product.id,
            user_id=self.admin.id,
            access_level='maintainer'
        ))
        db.session.commit()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def test_activity_center_api(self):
        self.login_admin()
        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn('breaches', data)
        self.assertIn('pending_ra', data)
        self.assertIn('recent_scans', data)
        self.assertIn('total_badge_count', data)
        self.assertGreaterEqual(len(data['breaches']), 1)
        self.assertGreaterEqual(len(data['pending_ra']), 1)
        self.assertEqual(data['pending_ra'][0]['name'], "Temporary TLS acceptance")

    def test_activity_center_survives_a_pending_ra_that_has_a_requester(self):
        """Regression: the endpoint read `ra.owner.name`, but NativeAppUser has
        no `name` column -- it stores username/first_name/last_name/email. The
        seeded RA above has no owner, so the existing tests never touched that
        branch and the whole endpoint 500'd in dev as soon as a pending request
        actually had a requester."""
        requester = NativeAppUser(
            username="jdoe", first_name="Jane", last_name="Doe",
            email="jane.doe@test.com",
        )
        db.session.add(requester)
        db.session.flush()

        ra = NativeRiskAcceptance(
            name="Accepted with a requester",
            status="pending",
            notes="has an owner",
            owner_id=requester.id,
        )
        ra.findings.append(self.f2)
        db.session.add(ra)
        db.session.commit()

        self.login_admin()
        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)

        named = [r for r in res.get_json()['pending_ra']
                 if r['name'] == "Accepted with a requester"]
        self.assertEqual(len(named), 1)
        self.assertEqual(named[0]['requester_name'], "Jane Doe")

    def test_activity_center_requester_falls_back_when_name_parts_are_empty(self):
        """No first/last name -> username, and failing that the email local part.
        Never an AttributeError and never a blank string."""
        bare = NativeAppUser(username="svc-bot", email="svc-bot@test.com")
        db.session.add(bare)
        db.session.flush()

        ra = NativeRiskAcceptance(
            name="Raised by a service account",
            status="pending",
            created_by_id=bare.id,
        )
        ra.findings.append(self.f2)
        db.session.add(ra)
        db.session.commit()

        self.login_admin()
        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)

        named = [r for r in res.get_json()['pending_ra']
                 if r['name'] == "Raised by a service account"]
        self.assertEqual(len(named), 1)
        self.assertEqual(named[0]['requester_name'], "svc-bot")

    def test_activity_center_admin_strictly_scoped_breaches(self):
        """Admin only sees SLA breaches for products they are personally assigned to, not unassigned products."""
        # Create an unrelated product with an active breach where admin is NOT a member
        ptype2 = NativeProduct(name="Other Portfolio")
        db.session.add(ptype2)
        db.session.flush()

        prod_unrelated = NativeProject(name="Unrelated App", prod_type_id=ptype2.id)
        db.session.add(prod_unrelated)
        db.session.flush()

        proj2 = NativeEngagement(product_id=prod_unrelated.id, name="unrelated-api")
        db.session.add(proj2)
        db.session.flush()

        env2 = NativeEnvironment(project_id=proj2.id, product_id=prod_unrelated.id, name="prod", type="ci_cd")
        db.session.add(env2)
        db.session.flush()

        test2 = NativeTest(environment_id=env2.id, scan_date=date.today())
        db.session.add(test2)
        db.session.flush()

        f_unrelated = NativeFinding(
            test_id=test2.id,
            title="Unrelated SLA Breach",
            severity="Critical",
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            priority=999,
            risk_level="urgent",
            date=date.today() - timedelta(days=50),
            sla_expiration_date=date.today() - timedelta(days=20),
            cve="CVE-2026-0001",
            component_name="other-core"
        )
        db.session.add(f_unrelated)
        db.session.commit()

        self.login_admin()
        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        breach_titles = [b['title'] for b in data['breaches']]
        self.assertIn("SQL Injection in Auth", breach_titles)
        self.assertNotIn("Unrelated SLA Breach", breach_titles)

    def test_activity_center_admin_zero_assigned_products_empty_breaches(self):
        """Admin with zero assigned products sees an empty breaches array (not all breaches, not error)."""
        # Create an admin user with no product ties
        admin2 = User(id="admin-unassigned", name="Detached Admin", email="detached@test.com")
        admin2.role = "admin"
        db.session.add(admin2)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(admin2.id)
            sess['_fresh'] = True

        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['breaches'], [])

    def test_activity_center_pending_ra_strictly_scoped(self):
        """Pending risk acceptances only appear if covering at least one finding from an assigned product."""
        # Create an unrelated product with its own pending RA
        ptype_other = NativeProduct(name="Other RA Portfolio")
        db.session.add(ptype_other)
        db.session.flush()

        prod_other = NativeProject(name="Unrelated RA Prod", prod_type_id=ptype_other.id)
        db.session.add(prod_other)
        db.session.flush()

        proj_other = NativeEngagement(product_id=prod_other.id, name="unrelated-ra-proj")
        db.session.add(proj_other)
        db.session.flush()

        env_other = NativeEnvironment(project_id=proj_other.id, product_id=prod_other.id, name="prod", type="ci_cd")
        db.session.add(env_other)
        db.session.flush()

        test_other = NativeTest(environment_id=env_other.id, scan_date=date.today())
        db.session.add(test_other)
        db.session.flush()

        f_other = NativeFinding(
            test_id=test_other.id,
            title="Unrelated Finding for RA",
            severity="High",
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            priority=500,
            risk_level="high",
            date=date.today(),
            cve="CVE-2026-7777",
            component_name="other-pkg"
        )
        db.session.add(f_other)
        db.session.flush()

        ra_unrelated = NativeRiskAcceptance(
            name="Unrelated Product RA",
            status="pending",
            notes="Should NOT be visible to admin who is only assigned to Payment Gateway"
        )
        ra_unrelated.findings.append(f_other)
        db.session.add(ra_unrelated)
        db.session.commit()

        self.login_admin()
        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        ra_names = [ra['name'] for ra in data['pending_ra']]
        # Admin is assigned to Payment Gateway (which has "Temporary TLS acceptance"), but not Unrelated RA Prod
        self.assertIn("Temporary TLS acceptance", ra_names)
        self.assertNotIn("Unrelated Product RA", ra_names)

    def test_activity_center_recent_scans_strictly_scoped(self):
        """Recent scans only show imports for assigned products."""
        # 1. Create a scan import for Payment Gateway (assigned)
        imp_assigned = NativeTestImport(
            test_id=self.product.engagements[0].environments[0].tests[0].id,
            findings_new=3,
            findings_untouched=10
        )
        db.session.add(imp_assigned)

        # 2. Create an unrelated product and an import for it
        ptype_other = NativeProduct(name="Scan Other Portfolio")
        db.session.add(ptype_other)
        db.session.flush()

        prod_other = NativeProject(name="Unrelated Scan Prod", prod_type_id=ptype_other.id)
        db.session.add(prod_other)
        db.session.flush()

        proj_other = NativeEngagement(product_id=prod_other.id, name="unrelated-scan-proj")
        db.session.add(proj_other)
        db.session.flush()

        env_other = NativeEnvironment(project_id=proj_other.id, product_id=prod_other.id, name="prod", type="ci_cd")
        db.session.add(env_other)
        db.session.flush()

        test_other = NativeTest(environment_id=env_other.id, scan_date=date.today())
        db.session.add(test_other)
        db.session.flush()

        imp_unrelated = NativeTestImport(
            test_id=test_other.id,
            findings_new=5,
            findings_untouched=20
        )
        db.session.add(imp_unrelated)
        db.session.commit()

        self.login_admin()
        res = self.client.get('/api/activity-center')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        scan_prod_names = [s['product_name'] for s in data['recent_scans']]
        self.assertIn("Payment Gateway", scan_prod_names)
        self.assertNotIn("Unrelated Scan Prod", scan_prod_names)



    def test_findings_workbench_presets(self):
        self.login_admin()

        # All findings
        res = self.client.get('/findings')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"SQL Injection in Auth", res.data)
        self.assertIn(b"Weak TLS Configuration", res.data)
        self.assertIn(b"Findings Workbench", res.data)

        # SLA Breached preset
        res_sla = self.client.get('/findings?preset=sla_breached')
        self.assertEqual(res_sla.status_code, 200)
        self.assertIn(b"SQL Injection in Auth", res_sla.data)

        # Assigned to me preset
        res_me = self.client.get('/findings?preset=assigned_to_me')
        self.assertEqual(res_me.status_code, 200)
        self.assertIn(b"Payment Gateway", res_me.data)

if __name__ == '__main__':
    unittest.main()

