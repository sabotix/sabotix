"""
FDI-11: "this CVE is also open in N other projects" on the finding page.

Pins the count's scope (robust-active only, other projects only, viewer scope
narrows and an empty scope is "nothing", never "everything"), the per-viewer
cache, the rendered line, the SELECT budget on a warm cache, and that
migration 130 can run twice.
"""
import os
import sys
import unittest
from datetime import date, datetime
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import sql_counter

CVE = "CVE-2021-44228"


class PortfolioReachTest(unittest.TestCase):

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
                                       NativeScanTool, NativeTest, NativeFinding)
            admin = User(id="admin_fdi11", name="Admin FDI11", email="admin_fdi11@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type FDI11")
            db.session.add(pt)
            tool = (NativeScanTool.query.filter_by(name="Trivy Scan").first()  # get-or-create: the IAV-01 catalog may already have written this row (ensure_defaults)
                    or NativeScanTool(name="Trivy Scan"))
            db.session.add(tool)
            db.session.flush()
            cls.project_ids, tests = [], []
            for name in ("current", "other-a", "other-b", "other-c"):
                prod = NativeProject(name=f"p-{name}", prod_type_id=pt.id)
                db.session.add(prod)
                db.session.flush()
                eng = NativeEngagement(name=f"e-{name}", product_id=prod.id)
                db.session.add(eng)
                db.session.flush()
                env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
                db.session.add(env)
                db.session.flush()
                t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(t)
                db.session.flush()
                cls.project_ids.append(prod.id)
                tests.append(t.id)

            def add(test_id, **kw):
                base = dict(test_id=test_id, title="Log4Shell", severity="Critical", date=date.today(),
                            component_name="log4j-core", component_version="2.14.1", cve=CVE,
                            active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
                base.update(kw)
                f = NativeFinding(**base)
                db.session.add(f)
                db.session.flush()
                return f

            cls.current_finding = add(tests[0]).id
            add(tests[0])                                   # same project: never counted
            add(tests[1]); add(tests[1])                    # other-a: 2 open
            add(tests[2])                                   # other-b: 1 open
            add(tests[2], false_p=True)                     # not open risk
            add(tests[2], mitigated=datetime(2026, 9, 1), active=False)
            add(tests[3], duplicate=True)                   # other-c: only a duplicate
            add(tests[3], cve="CVE-2099-0001")              # other CVE
            db.session.commit()
            cls.admin_id = admin.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _count(self, product_ids):
        from services.portfolio_reach_service import count_open_elsewhere
        return count_open_elsewhere(self.db.session, CVE, current_project_id=self.project_ids[0],
                                    product_ids=product_ids)

    def test_counts_only_open_findings_in_other_projects(self):
        self.assertEqual(self._count(None), {'findings': 3, 'projects': 2})

    def test_a_scope_narrows_the_count(self):
        self.assertEqual(self._count([self.project_ids[2]]), {'findings': 1, 'projects': 1})

    def test_an_empty_scope_is_nothing_not_everything(self):
        """[] means "sees nothing": zeros, and no query at all — never the unscoped count."""
        with sql_counter.statements(self.db.engine) as seen:
            self.assertEqual(self._count([]), {'findings': 0, 'projects': 0})
        self.assertEqual(seen, [])

    def test_the_cache_is_per_viewer(self):
        from types import SimpleNamespace
        from services.portfolio_reach_service import portfolio_reach
        cache = self.app.config['CACHE']
        cache.set(f"portfolio_reach:{CVE}:someone-else", {'findings': 99, 'projects': 9})
        viewer = SimpleNamespace(id='admin_fdi11', role='admin')
        result = portfolio_reach(self.db.session, cache, cve=CVE, current_project_id=self.project_ids[0], user=viewer)
        self.assertEqual(result, {'findings': 3, 'projects': 2})

    def test_a_failed_query_draws_nothing_and_does_not_break_the_session(self):
        from services import portfolio_reach_service as svc
        with patch.object(svc, 'func') as broken:
            broken.count.side_effect = RuntimeError("boom")
            self.assertIsNone(svc.count_open_elsewhere(self.db.session, CVE, current_project_id=None, product_ids=None))
        # The session is still usable afterwards.
        self.assertEqual(self._count(None)['projects'], 2)

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin_id)
            sess["_fresh"] = True

    def test_the_page_shows_the_line_and_links_to_the_filtered_list(self):
        self._login()
        html = self.client.get(f"/finding/{self.current_finding}").data.decode("utf-8")
        self.assertIn("data-portfolio-reach", html)
        self.assertIn("Also open in <strong class=\"fw-semibold\">2 other projects</strong>", html)
        self.assertIn("· 3 findings", html)
        self.assertIn(f"/findings?cve={CVE}", html)

    def test_warm_cache_adds_no_select(self):
        self._login()
        self.client.get(f"/finding/{self.current_finding}")     # warm every cache

        def count(stub):
            with sql_counter.statements(self.db.engine, kinds=("select",)) as seen:
                if stub:
                    with patch("services.portfolio_reach_service.portfolio_reach",
                               return_value={'findings': 3, 'projects': 2}):
                        self.client.get(f"/finding/{self.current_finding}")
                else:
                    self.client.get(f"/finding/{self.current_finding}")
            return len(seen)

        self.assertEqual(count(stub=False), count(stub=True))

    def test_migration_130_can_run_twice(self):
        from services.migration_service import _migrate_130_add_finding_open_cve_index
        from sqlalchemy import text
        _migrate_130_add_finding_open_cve_index(self.app)
        _migrate_130_add_finding_open_cve_index(self.app)
        n = sum(1 for name in pg_support.index_names(self.db.session, 'n_finding') if name == 'ix_n_finding_cve_open')
        self.assertEqual(n, 1)


if __name__ == "__main__":
    unittest.main()
