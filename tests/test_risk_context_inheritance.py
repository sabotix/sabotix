"""
tests/test_risk_context_inheritance.py
Validates Risk Context inheritance from Product (NativeProduct) to Project (NativeProject).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeFinding,
    NativePrioritizationEngine, NativeScanTool
)
from services.priority_service import PriorityService, compute_priority, compute_priority_breakdown


from tests import pg_support


class TestRiskContextInheritance(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Set in setUpClass, not at module import: pytest imports every test
        # module during collection, so an assignment out here would redirect
        # DATABASE_URL for whichever module happens to build its app next — the
        # kind of cross-module coupling that makes a suite fail in one order and
        # pass in another.
        #
        # The shared test configuration already points the app at this worker's
        # schema, and refuses to inherit a DATABASE_URL from the developer's
        # shell. Emptying the schema is all this needs.
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.client = cls.app.test_client()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.rollback()
        self.ctx.pop()

    def test_migration_096_adopts_only_unconfigured_existing_projects(self):
        """The 095 rollout left every existing child opted out. Blank/default
        children should follow their Product; real project overrides must not
        be silently replaced."""
        from services.migration_service import (
            _migrate_096_default_unconfigured_projects_to_risk_context_inheritance,
        )

        portfolio = NativeProduct(
            name="portfolio-migration-096",
            criticality="very_high",
            data_classification="secret",
            internet_accessible=True,
        )
        db.session.add(portfolio)
        db.session.flush()
        blank = NativeProject(
            name="migration-096-blank",
            prod_type_id=portfolio.id,
            inherit_risk_context=False,
            criticality="none",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        custom = NativeProject(
            name="migration-096-custom",
            prod_type_id=portfolio.id,
            inherit_risk_context=False,
            criticality="high",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        db.session.add_all([blank, custom])
        db.session.commit()

        _migrate_096_default_unconfigured_projects_to_risk_context_inheritance(self.app)
        _migrate_096_default_unconfigured_projects_to_risk_context_inheritance(self.app)
        db.session.expire_all()

        self.assertTrue(db.session.get(NativeProject, blank.id).inherit_risk_context)
        self.assertFalse(db.session.get(NativeProject, custom.id).inherit_risk_context)

    def test_new_projects_inherit_risk_context_by_default(self):
        portfolio = NativeProduct(name="portfolio-default-inheritance")
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(
            name="project-default-inheritance",
            prod_type_id=portfolio.id,
        )
        db.session.add(project)
        db.session.flush()

        self.assertTrue(project.inherit_risk_context)

    def test_migration_095_adds_the_columns_to_a_database_that_lacks_them(self):
        """create_app() runs db.create_all() before the migrations, so asserting
        that the columns exist proves only that the models declare them: this
        test passed with migration 095 deleted from the registry entirely.

        So the columns are dropped first and the migration is asked to put them
        back — which is the job it actually has on an existing database.
        """
        import sqlalchemy as sa

        from services.migration_service import _migrate_095_add_product_risk_context_and_project_inheritance

        product_columns = {
            'criticality', 'data_classification', 'compliance_scope',
            'has_auth', 'external_audience', 'internet_accessible',
        }

        with db.engine.begin() as connection:
            for column in product_columns:
                connection.execute(sa.text(f'ALTER TABLE n_product_type DROP COLUMN {column}'))
            connection.execute(sa.text('ALTER TABLE n_product DROP COLUMN inherit_risk_context'))

        inspector = sa.inspect(db.engine)
        inspector.clear_cache()
        self.assertEqual(
            product_columns & {c['name'] for c in inspector.get_columns('n_product_type')},
            set(), 'precondition: the columns should be gone before the migration runs')

        # Registered as well as correct: called directly this would still pass
        # with 095 removed from run_migrations()' list, and then a real database
        # would never get the columns.
        from models import Migration
        self.assertIsNotNone(
            Migration.query.filter_by(
                name='095_add_product_risk_context_and_project_inheritance').first(),
            'migration 095 is not registered in run_migrations()')

        _migrate_095_add_product_risk_context_and_project_inheritance(self.app)

        inspector = sa.inspect(db.engine)
        inspector.clear_cache()
        restored = {c['name'] for c in inspector.get_columns('n_product_type')}
        for column in product_columns:
            self.assertIn(column, restored, f"Column '{column}' missing from 'n_product_type'")
        self.assertIn('inherit_risk_context',
                      {c['name'] for c in inspector.get_columns('n_product')})

    def test_product_risk_context_persistence(self):
        """Verify creating and updating a NativeProduct with risk context."""
        prod = NativeProduct(
            name="test-product-risk-ctx",
            description="Test Product Description",
            criticality="high",
            data_classification="confidential",
            compliance_scope=["pci", "hipaa"],
            has_auth=True,
            external_audience=True,
            internet_accessible=True,
        )
        db.session.add(prod)
        db.session.commit()

        loaded = db.session.get(NativeProduct, prod.id)
        self.assertEqual(loaded.criticality, "high")
        self.assertEqual(loaded.data_classification, "confidential")
        self.assertEqual(loaded.compliance_scope, ["pci", "hipaa"])
        self.assertTrue(loaded.has_auth)
        self.assertTrue(loaded.external_audience)
        self.assertTrue(loaded.internet_accessible)

    def test_project_effective_risk_context_inheritance(self):
        """Verify NativeProject.get_effective_risk_context() with and without inheritance."""
        prod = NativeProduct(
            name="portfolio-finance",
            criticality="very_high",
            data_classification="secret",
            compliance_scope=["pci", "sox"],
            has_auth=True,
            external_audience=True,
            internet_accessible=True,
        )
        db.session.add(prod)
        db.session.flush()

        # Project 1: Inherit from product = True
        proj_inherited = NativeProject(
            name="finance-payment-api",
            prod_type_id=prod.id,
            inherit_risk_context=True,
            criticality="low",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        db.session.add(proj_inherited)

        # Project 2: Inherit from product = False (custom override)
        proj_custom = NativeProject(
            name="finance-internal-worker",
            prod_type_id=prod.id,
            inherit_risk_context=False,
            criticality="low",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        db.session.add(proj_custom)
        db.session.commit()

        # Check Project 1 (inherited)
        ctx_inh = proj_inherited.get_effective_risk_context()
        self.assertEqual(ctx_inh['criticality'], "very_high")
        self.assertEqual(ctx_inh['data_classification'], "secret")
        self.assertEqual(ctx_inh['compliance_scope'], ["pci", "sox"])
        self.assertTrue(ctx_inh['has_auth'])
        self.assertTrue(ctx_inh['external_audience'])
        self.assertTrue(ctx_inh['internet_accessible'])

        self.assertEqual(proj_inherited.effective_criticality, "very_high")
        self.assertEqual(proj_inherited.effective_data_classification, "secret")
        self.assertEqual(proj_inherited.effective_compliance_scope, ["pci", "sox"])
        self.assertTrue(proj_inherited.effective_has_auth)
        self.assertTrue(proj_inherited.effective_external_audience)
        self.assertTrue(proj_inherited.effective_internet_accessible)

        # Check Project 2 (custom)
        ctx_cust = proj_custom.get_effective_risk_context()
        self.assertEqual(ctx_cust['criticality'], "low")
        self.assertEqual(ctx_cust['data_classification'], "internal")
        self.assertEqual(ctx_cust['compliance_scope'], [])
        self.assertFalse(ctx_cust['has_auth'])
        self.assertFalse(ctx_cust['external_audience'])
        self.assertFalse(ctx_cust['internet_accessible'])

        self.assertEqual(proj_custom.effective_criticality, "low")
        self.assertEqual(proj_custom.effective_data_classification, "internal")
        self.assertEqual(proj_custom.effective_compliance_scope, [])
        self.assertFalse(proj_custom.effective_has_auth)
        self.assertFalse(proj_custom.effective_external_audience)
        self.assertFalse(proj_custom.effective_internet_accessible)

    def test_scoring_uses_inherited_risk_context(self):
        """Verify priority scoring produces different results based on inherited risk context."""
        engine = db.session.query(NativePrioritizationEngine).filter_by(is_default=True).first()
        if not engine:
            engine = NativePrioritizationEngine(
                name="Default Scoring Engine",
                is_default=True,
                weights={
                    "severity": 25, "exploitability": 20, "criticality": 12,
                    "data_classification": 10, "compliance": 8, "environment": 2,
                    "has_auth": 5, "external_audience": 3, "internet_accessible": 15
                }
            )
            db.session.add(engine)
            db.session.flush()

        prod = NativeProduct(
            name="portfolio-internet-facing",
            criticality="very_high",
            data_classification="secret",
            compliance_scope=["pci"],
            has_auth=True,
            external_audience=True,
            internet_accessible=True,
        )
        db.session.add(prod)
        db.session.flush()

        proj_inh = NativeProject(
            name="service-inherited",
            prod_type_id=prod.id,
            inherit_risk_context=True,
            criticality="none",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        proj_cust = NativeProject(
            name="service-custom",
            prod_type_id=prod.id,
            inherit_risk_context=False,
            criticality="none",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        db.session.add_all([proj_inh, proj_cust])
        db.session.commit()

        class MockFinding:
            def __init__(self):
                self.severity = 'High'
                self.cvssv3_score = None
                self.epss_score = 0.0
                self.kev_listed = False
                self.cve = None

        f = MockFinding()

        # Score with inherited project
        score_inh, breakdown_inh = compute_priority_breakdown(f, proj_inh, engine)
        # Score with custom project
        score_cust, breakdown_cust = compute_priority_breakdown(f, proj_cust, engine)

        # Inherited project has very_high criticality, secret data, auth, external, internet_accessible
        # So score_inh MUST be significantly higher than score_cust
        self.assertGreater(score_inh, score_cust)

        # Verify specific component contributions in breakdown
        net_comp_inh = next(c for c in breakdown_inh if c['key'] == 'internet_accessible')
        net_comp_cust = next(c for c in breakdown_cust if c['key'] == 'internet_accessible')
        self.assertEqual(net_comp_inh['raw_score'], 100)
        self.assertEqual(net_comp_cust['raw_score'], 0)

    def test_dojo_service_enrich_product_includes_inheritance(self):
        """Verify DojoService._enrich_product includes inherit_risk_context and effective values."""
        prod = NativeProduct(
            name="portfolio-enrich",
            criticality="high",
            data_classification="confidential",
            compliance_scope=["gdpr"],
            has_auth=True,
            external_audience=False,
            internet_accessible=True,
        )
        db.session.add(prod)
        db.session.flush()

        proj = NativeProject(
            name="enrich-service",
            prod_type_id=prod.id,
            inherit_risk_context=True,
            criticality="low",
            data_classification="internal",
            compliance_scope=[],
            has_auth=False,
            external_audience=False,
            internet_accessible=False,
        )
        db.session.add(proj)
        db.session.commit()

        from services.findings_service import FindingsService
        svc = FindingsService(db.session)
        enriched = svc._enrich_product(
            p=proj,
            counts=(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            last_import=None,
            oldest_date=None,
            dojo_url="http://dojo",
            gitlab_url="http://gitlab",
        )

        info = enriched['info']
        self.assertTrue(info['inherit_risk_context'])
        self.assertEqual(info['criticality'], 'high')
        self.assertEqual(info['data_classification'], 'confidential')
        self.assertEqual(info['compliance_scope'], ['gdpr'])
        self.assertTrue(info['has_auth'])
        self.assertTrue(info['internet_accessible'])
        self.assertEqual(info['raw_criticality'], 'low')


if __name__ == '__main__':
    unittest.main()
