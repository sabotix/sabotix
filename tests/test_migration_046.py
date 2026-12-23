"""
services/migration_service.py::_migrate_046_backfill_dependency_check_components

Regression: DependencyCheckParser used to dump the raw fileName into
component_name and never set component_version, so existing findings are a
mix of correctly-split ("hono"/"4.12.18") and "name:version" jammed into
component_name with component_version empty ("react-router:7.18.1"/"").
This migration splits the jammed ones — important not just for display but
for reimport dedup, which matches on component_name+component_version+cve.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Migration046TestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        # run_migrations already applies 046 as part of normal startup — undo
        # its effect on a couple of hand-built rows below so each test can
        # exercise it fresh and deterministically.
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _make_dep_check_finding(self, component_name, component_version=""):
        from models.native import (
            NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
            NativeScanTool, NativeTest, NativeFinding,
        )
        pt = NativeProduct(name="Type"); self.db.session.add(pt); self.db.session.flush()
        prod = NativeProject(name="Prod", prod_type_id=pt.id); self.db.session.add(prod); self.db.session.flush()
        proj = NativeEngagement(name="Proj", product_id=prod.id); self.db.session.add(proj); self.db.session.flush()
        env = NativeEnvironment(name="dev", project_id=proj.id); self.db.session.add(env); self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).filter_by(name="Dependency Check Scan").first()
        if not tool:
            tool = NativeScanTool(name="Dependency Check Scan")
            self.db.session.add(tool); self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test); self.db.session.flush()
        f = NativeFinding(
            test_id=test.id, title="x", severity="High", date=date.today(),
            component_name=component_name, component_version=component_version,
        )
        self.db.session.add(f); self.db.session.commit()
        return f

    def test_splits_jammed_component_name(self):
        from services.migration_service import _migrate_046_backfill_dependency_check_components
        f = self._make_dep_check_finding("react-router:7.18.1", "")

        _migrate_046_backfill_dependency_check_components(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.component_name, "react-router")
        self.assertEqual(f.component_version, "7.18.1")

    def test_leaves_already_split_finding_untouched(self):
        from services.migration_service import _migrate_046_backfill_dependency_check_components
        f = self._make_dep_check_finding("hono", "4.12.18")

        _migrate_046_backfill_dependency_check_components(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.component_name, "hono")
        self.assertEqual(f.component_version, "4.12.18")

    def test_leaves_bare_component_name_with_no_colon_untouched(self):
        from services.migration_service import _migrate_046_backfill_dependency_check_components
        f = self._make_dep_check_finding("lodash-4.17.15.tgz", "")

        _migrate_046_backfill_dependency_check_components(self.app)

        self.db.session.refresh(f)
        self.assertEqual(f.component_name, "lodash-4.17.15.tgz")
        self.assertEqual(f.component_version, "")


if __name__ == "__main__":
    unittest.main()
