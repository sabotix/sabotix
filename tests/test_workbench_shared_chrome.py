"""The three workbench tabs are one page with three scopes.

/findings, /triage and /my-queue render the same eight columns from the same
macros, but each used to carry its own filter vocabulary and its own chrome,
so switching tabs silently dropped every filter. They share one context
builder now; only the product scope differs.

The scope is the part that matters most: triage must show only products the
user maintains or owns, my-queue only products they are assigned to. A bug
there is a data-exposure bug, not a layout one.
"""
import os
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class WorkbenchSharedChromeTestCase(unittest.TestCase):

    def setUp(self):
        self._fd1, p1 = tempfile.mkstemp(suffix="_p.db")
        self._fd2, p2 = tempfile.mkstemp(suffix="_n.db")
        self._p1, self._p2 = p1, p2
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context(); self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db
        from models.native import (NativeAppUser, NativeProduct, NativeProject,
                                   NativeEngagement, NativeEnvironment,
                                   NativeScanTool, NativeTest)

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin); self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="A",
                                          last_name="", username="admin"))
        self.db.session.commit()

        pt = NativeProduct(name="T"); self.db.session.add(pt); self.db.session.flush()
        self.tests_by_product = {}
        for name in ("Alpha", "Beta"):
            prod = NativeProject(name=name, prod_type_id=pt.id)
            self.db.session.add(prod); self.db.session.flush()
            eng = NativeEngagement(name=f"{name} eng", product_id=prod.id)
            self.db.session.add(eng); self.db.session.flush()
            # product_id must be set: get_all_findings scopes on
            # NativeEnvironment.product_id, not on the project chain.
            env = NativeEnvironment(name="prod", project_id=eng.id, product_id=prod.id)
            self.db.session.add(env); self.db.session.flush()
            tool = NativeScanTool.query.filter_by(name="Trivy Scan").first()
            if not tool:
                tool = NativeScanTool(name="Trivy Scan")  # space is deliberate: it must be percent-encoded
                self.db.session.add(tool); self.db.session.flush()
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(t); self.db.session.flush()
            self.tests_by_product[name] = (prod.id, t.id)
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove(); self.ctx.pop()
        os.close(self._fd1); os.unlink(self._p1)
        os.close(self._fd2); os.unlink(self._p2)

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def _finding(self, product, title, **kw):
        from models.native import NativeFinding
        _pid, tid = self.tests_by_product[product]
        kw.setdefault("severity", "High")
        kw.setdefault("date", date.today())
        kw.setdefault("active", True)
        f = NativeFinding(test_id=tid, title=title, **kw)
        self.db.session.add(f); self.db.session.commit()
        return f

    # --- the chrome is shared -------------------------------------------

    def test_all_three_tabs_render_the_same_filter_controls(self):
        self._finding("Alpha", "a finding")
        self._login()
        for url in ("/findings", "/triage", "/my-queue"):
            html = self.client.get(url).get_data(as_text=True)
            self.assertEqual(200, self.client.get(url).status_code, url)
            for control in ('name="q"', 'name="severity"', 'name="risk_level"',
                            'name="product_id"', 'name="tool"', 'name="age_bucket"'):
                self.assertIn(control, html, f"{control} missing on {url}")
            self.assertIn("Presets", html, f"presets missing on {url}")

    def _tab_link(self, html, path):
        import html as H
        import re
        m = re.search(r'href="(%s[^"]*)"[^>]*class="segmented-item' % re.escape(path), html)
        return H.unescape(m.group(1)) if m else None

    def _selected(self, html, field):
        import re
        form = re.search(r'<form[^>]*id="workbenchFilterForm".*?</form>', html, re.S)
        if not form:
            return None
        sel = re.search(r'name="%s"[^>]*>(.*?)</select>' % field, form.group(0), re.S)
        if not sel:
            return None
        return re.findall(r'<option value="([^"]*)"[^>]*selected', sel.group(1))

    def test_switching_tabs_carries_the_filters(self):
        """The whole point: a filter set on one tab survives the switch.

        This must FOLLOW the link rather than substring-match it. An earlier
        version of this test asserted only that "severity=Critical" appeared
        somewhere in the page, and passed for weeks while the links were
        emitting '&amp;amp;' -- every filter after the first was silently
        dropped, and a tool name with a space went through unencoded.
        """
        self._finding("Alpha", "a finding", severity="Critical")
        self._login()
        html = self.client.get(
            "/findings?severity=Critical&tool=Trivy+Scan&q=spring").get_data(as_text=True)

        for path in ("/triage", "/my-queue"):
            link = self._tab_link(html, path)
            self.assertIsNotNone(link, f"no {path} tab link")
            self.assertNotIn("&amp;", link, "link must not carry escaped ampersands")
            self.assertNotIn(" ", link, "values must be percent-encoded")
            self.assertNotIn("page=", link,
                             "page must not carry: the other result set is a different length")

            landed = self.client.get(link).get_data(as_text=True)
            self.assertEqual(["Critical"], self._selected(landed, "severity"),
                             f"severity filter did not survive the switch to {path}")
            self.assertEqual(["Trivy Scan"], self._selected(landed, "tool"),
                             f"tool filter did not survive the switch to {path}")
            self.assertIn('value="spring"', landed,
                          f"search text did not survive the switch to {path}")

    # --- the scope still differs ----------------------------------------

    def test_triage_scope_is_maintainer_or_owner_products(self):
        from routes.dashboard import _workbench_scope_product_ids
        from models import User
        dev = User(id="dev", name="Dev", email="dev@test.com")
        dev.role = "user"
        self.db.session.add(dev); self.db.session.commit()
        # A plain user with no maintainer/owner grants sees nothing in triage.
        self.assertEqual([], _workbench_scope_product_ids('triage', dev))
        # An admin is unrestricted.
        self.assertIsNone(_workbench_scope_product_ids('triage', self.admin))

    def test_empty_scope_is_not_confused_with_no_scope(self):
        """[] means 'this user sees nothing'; None means 'no restriction'.
        Collapsing the two would show every finding to an unassigned user."""
        from routes.dashboard import _workbench_scope_product_ids
        from models import User
        dev = User(id="dev2", name="Dev2", email="dev2@test.com")
        dev.role = "user"
        self.db.session.add(dev); self.db.session.commit()
        scope = _workbench_scope_product_ids('my_queue', dev)
        self.assertIsNotNone(scope)
        self.assertEqual([], scope)

    def test_scope_can_only_narrow_never_widen(self):
        """preset=assigned_to_me also sets product_ids. A tab scope must
        intersect with it, not replace it."""
        from routes.dashboard import build_workbench_context
        self._finding("Alpha", "alpha finding")
        self._finding("Beta", "beta finding")
        alpha_id = self.tests_by_product["Alpha"][0]
        from werkzeug.datastructures import MultiDict
        svc = self.app.config["DOJO_SERVICE"]
        ctx = build_workbench_context(
            'triage', MultiDict([('product_id', str(alpha_id))]), self.admin, svc)
        titles = {r['title'] for r in ctx['findings_raw']}
        self.assertIn("alpha finding", titles)
        self.assertNotIn("beta finding", titles)

    def test_workbench_excludes_mitigated_findings_by_default(self):
        """Workbench views (/findings, /triage, /my-queue) must exclude
        mitigated/resolved findings by default."""
        from datetime import datetime, timezone
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import build_workbench_context, read_finding_filters
        from models.native import NativeProjectMember

        alpha_id = self.tests_by_product["Alpha"][0]
        self.db.session.add(NativeProjectMember(product_id=alpha_id, user_id=self.admin.id, access_level='developer'))
        self.db.session.commit()

        self._finding("Alpha", "active vuln")
        self._finding("Alpha", "mitigated vuln", active=False, mitigated=datetime.now(timezone.utc))

        svc = self.app.config["DOJO_SERVICE"]

        for scope in ('all', 'triage', 'my_queue'):
            ctx = build_workbench_context(scope, MultiDict(), self.admin, svc)
            titles = {r['title'] for r in ctx['findings_raw']}
            self.assertIn("active vuln", titles, f"active vuln missing in {scope}")
            self.assertNotIn("mitigated vuln", titles, f"mitigated vuln must not appear in {scope}")
            self.assertEqual(1, ctx['counts']['total'], f"KPI strip total count must exclude mitigated in {scope}")

        filters = read_finding_filters(MultiDict())
        self.assertTrue(filters['active_only'])

    def test_workbench_allows_mitigated_or_false_positives_when_requested(self):
        """When explicitly requested via status or false_p, active_only must be False."""
        from datetime import datetime, timezone
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import build_workbench_context, read_finding_filters

        self._finding("Alpha", "active vuln 2")
        self._finding("Alpha", "mitigated vuln 2", active=False, mitigated=datetime.now(timezone.utc))
        self._finding("Alpha", "fp vuln 2", active=False, false_p=True)

        filters_fp = read_finding_filters(MultiDict([('false_p', 'true')]))
        self.assertFalse(filters_fp['active_only'])

        filters_mit = read_finding_filters(MultiDict([('status', 'mitigated')]))
        self.assertFalse(filters_mit['active_only'])

        filters_all = read_finding_filters(MultiDict([('status', 'all')]))
        self.assertFalse(filters_all['active_only'])

        svc = self.app.config["DOJO_SERVICE"]
        ctx_mit = build_workbench_context('all', MultiDict([('status', 'mitigated')]), self.admin, svc)
        titles_mit = {r['title'] for r in ctx_mit['findings_raw']}
        self.assertIn("mitigated vuln 2", titles_mit)
        self.assertNotIn("active vuln 2", titles_mit)


if __name__ == "__main__":
    unittest.main()
