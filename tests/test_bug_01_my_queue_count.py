"""BUG-01: the sidebar "My queue" badge counts the user's queue.

The count joined through the legacy engagement and named `NativeProject.product_id`, which does not exist; the
AttributeError was swallowed and the badge never showed. It now is /my-queue's own total:

- a user with open findings in an assigned project sees the badge with that number;
- a finding in an environment created after the merge (no engagement, `project_id` NULL) counts;
- mitigated, false-positive, risk-accepted, duplicate and out-of-scope findings do not;
- the badge equals the /my-queue total for the same user, and a user with no assignment sees no badge;
- when the count fails the page still renders without the badge, and the failure is logged;
- the count is cached per user.
"""
import os
import re
import sys
import unittest
from datetime import date
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

# The sidebar's /my-queue link element, then a numeric badge inside it (not any badge later on the page).
QUEUE_LINK = re.compile(r'<a href="[^"]*/my-queue[^"]*"[^>]*>(.*?)</a>', re.S)
COUNT = re.compile(r'<span class="badge[^"]*"[^>]*>(\d+)</span>')


def queue_badge(html):
    link = QUEUE_LINK.search(html)
    assert link is not None, "no /my-queue link in the sidebar"
    m = COUNT.search(link.group(1))
    return int(m.group(1)) if m else None


class MyQueueCountTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest,
                                   NativeProjectMember)
        self.db = db
        db.create_all()
        self.dev = User(id="bug01-dev", name="Dev", email="bug01-dev@test.com")
        self.dev.role, self.dev.locale = "user", "en"
        self.other = User(id="bug01-other", name="Other", email="bug01-other@test.com")
        self.other.role, self.other.locale = "user", "en"
        db.session.add_all([self.dev, self.other])
        portfolio = NativeProduct(name="bug01-portfolio")
        db.session.add(portfolio); db.session.flush()
        self.mine = NativeProject(name="bug01-mine", prod_type_id=portfolio.id)
        self.theirs = NativeProject(name="bug01-theirs", prod_type_id=portfolio.id)
        db.session.add_all([self.mine, self.theirs]); db.session.flush()
        db.session.add(NativeProjectMember(product_id=self.mine.id, user_id=self.dev.id, access_level="developer"))
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
        # Post-merge environments: product_id set, no engagement.
        self.tests = {}
        for project in (self.mine, self.theirs):
            env = NativeEnvironment(name="Development", product_id=project.id, project_id=None)
            db.session.add(env); db.session.flush()
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="t", scan_date=date.today())
            db.session.add(t); db.session.flush()
            self.tests[project.id] = t
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, project, **flags):
        from models.native import NativeFinding
        fields = dict(test_id=self.tests[project.id].id, title="f", severity="High", date=date.today(), active=True,
                      false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False, mitigated=None)
        fields.update(flags)
        self.db.session.add(NativeFinding(**fields))
        self.db.session.commit()

    def _page(self, user):
        from flask_babel import refresh
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True
        return client.get("/findings")

    def _badge(self, user):
        resp = self._page(user)
        self.assertEqual(resp.status_code, 200)
        return queue_badge(resp.data.decode())

    def _my_queue_total(self, user):
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import build_workbench_context
        with self.app.test_request_context("/my-queue"):
            return build_workbench_context("my_queue", MultiDict(), user, self.app.config["DOJO_SERVICE"])["total_count"]

    def _seed_mix(self):
        for _ in range(3):
            self._finding(self.mine)
        self._finding(self.mine, active=False, mitigated=date.today())
        self._finding(self.mine, false_p=True)
        self._finding(self.mine, risk_accepted=True)
        self._finding(self.mine, duplicate=True)
        self._finding(self.mine, out_of_scope=True)
        self._finding(self.theirs)  # not assigned

    def test_badge_shows_the_open_findings_of_assigned_projects(self):
        self._seed_mix()
        self.assertEqual(self._badge(self.dev), 3)

    def test_badge_equals_the_my_queue_total(self):
        self._seed_mix()
        self.assertEqual(self._badge(self.dev), self._my_queue_total(self.dev))
        self.assertEqual(self._my_queue_total(self.dev), 3)

    def test_no_assignment_no_badge(self):
        self._seed_mix()
        self.assertIsNone(self._badge(self.other))
        self.assertEqual(self._my_queue_total(self.other), 0)

    def test_a_failure_hides_the_badge_and_is_logged(self):
        self._seed_mix()
        with mock.patch("routes.dashboard.my_queue_count", side_effect=RuntimeError("boom")):
            with self.assertLogs(self.app.logger, level="ERROR") as logs:
                resp = self._page(self.dev)
        self.assertEqual(resp.status_code, 200)
        self.assertIsNone(queue_badge(resp.data.decode()))
        self.assertTrue(any("my-queue count failed" in line for line in logs.output), logs.output)

    def test_count_is_cached_per_user(self):
        from routes.dashboard import my_queue_count
        store = {}
        cache = mock.Mock()
        cache.get.side_effect = store.get
        cache.set.side_effect = lambda k, v, timeout=None: store.__setitem__(k, v)
        self.app.config["CACHE"] = cache
        service = self.app.config["DOJO_SERVICE"]
        self._finding(self.mine)
        with self.app.test_request_context("/"):
            self.assertEqual(my_queue_count(self.dev, service), 1)
            self._finding(self.mine)
            self.assertEqual(my_queue_count(self.dev, service), 1)   # served from the cache
            self.assertEqual(my_queue_count(self.other, service), 0)  # its own key
        # Only this feature's entries: committing a finding also moves the product aggregate's generation on
        # (services/products_cache.py), a write to the same cache that is not the badge's.
        mine = [c for c in cache.set.call_args_list if c.args[0].startswith("my_queue_count:")]
        self.assertEqual(mine[0].kwargs["timeout"], 60)
        self.assertEqual(sorted(k for k in store if k.startswith("my_queue_count:")),
                         [f"my_queue_count:v1:{self.dev.id}", f"my_queue_count:v1:{self.other.id}"])


if __name__ == "__main__":
    unittest.main()
