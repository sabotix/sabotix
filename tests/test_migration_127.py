"""
tests/test_migration_127.py — Verification of DAST/Secret reclassification migration (FDI-01).
"""
import os
import unittest
from datetime import date
from sqlalchemy import text

from tests import pg_support


class Migration127TestCase(unittest.TestCase):
    """Verify migration 127 reclassifies DAST and Secret findings idempotently,
    respecting manual overrides in audit_log."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_migration_127_reclassifies_dast_and_secrets(self):
        from models.native import NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest, NativeFinding
        from models.dashboard import FindingClassification
        from utils.audit import log_action

        # Set up hierarchy
        pt = NativeProduct(name="Test Portfolio")
        self.db.session.add(pt); self.db.session.flush()
        proj = NativeProject(name="Test Project", prod_type_id=pt.id)
        self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="prod", product_id=proj.id)
        self.db.session.add(env); self.db.session.flush()

        # Tools
        zap_tool = NativeScanTool(name="OWASP ZAP")
        git_tool = NativeScanTool(name="Gitleaks Scanner")
        self.db.session.add_all([zap_tool, git_tool])
        self.db.session.flush()

        test_zap = NativeTest(environment_id=env.id, scan_tool_id=zap_tool.id, scan_date=date.today())
        test_git = NativeTest(environment_id=env.id, scan_tool_id=git_tool.id, scan_date=date.today())
        self.db.session.add_all([test_zap, test_git])
        self.db.session.flush()

        # Findings
        f_zap = NativeFinding(test_id=test_zap.id, title="ZAP Finding", severity="High", date=date.today())
        f_git = NativeFinding(test_id=test_git.id, title="Secret Finding", severity="Critical", file_path="config.py", date=date.today())
        f_manual = NativeFinding(test_id=test_zap.id, title="Manual Overridden ZAP", severity="Low", date=date.today())
        self.db.session.add_all([f_zap, f_git, f_manual])
        self.db.session.flush()

        # Prior to migration, they were cached as 'os'
        c_zap = FindingClassification(finding_id=f_zap.id, source_type='os')
        c_git = FindingClassification(finding_id=f_git.id, source_type='os')
        c_manual = FindingClassification(finding_id=f_manual.id, source_type='os')
        self.db.session.add_all([c_zap, c_git, c_manual])
        self.db.session.commit()

        # Record manual override for f_manual
        log_action('classify_finding', target_type='finding', target_id=f_manual.id,
                   detail=f"Classified finding #{f_manual.id} as os", session=self.db.session, commit=True)

        # Run migration 127
        from services.migration_service import _migrate_127_reclassify_dast_and_secret_findings
        _migrate_127_reclassify_dast_and_secret_findings(self.app)

        # Verify
        self.db.session.expire_all()
        c_zap_after = self.db.session.query(FindingClassification).filter_by(finding_id=f_zap.id).first()
        c_git_after = self.db.session.query(FindingClassification).filter_by(finding_id=f_git.id).first()
        c_manual_after = self.db.session.query(FindingClassification).filter_by(finding_id=f_manual.id).first()

        self.assertEqual(c_zap_after.source_type, 'dast')
        self.assertEqual(c_git_after.source_type, 'secret')
        # Manual override in audit_log was preserved
        self.assertEqual(c_manual_after.source_type, 'os')

    def test_migration_127_is_idempotent(self):
        from services.migration_service import _migrate_127_reclassify_dast_and_secret_findings
        # Must execute cleanly a second time
        _migrate_127_reclassify_dast_and_secret_findings(self.app)


if __name__ == '__main__':
    unittest.main()
