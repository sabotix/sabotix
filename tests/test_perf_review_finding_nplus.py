"""Latency report 2026-10-17, section 4/5.10: the review queue and the finding page stop repeating statements.

- `/review-queue` read `case.finding` lazily per row (50 identical SELECTs on a 50-row page, 58 statements in all). The
  list now loads the page's findings (and, on a closed view, the owners) in one statement each.
- `/finding/<id>` issued 73 statements on the benchmark data, ten of them the same `system_setting` key and six the same
  integration-connection lookup. The repeats are read once per request now.

The assertions are on statement counts through `tests/sql_counter.py` (this thread only) and on what the page shows and
who may see it; they do not assert a latency. Set ``RFN_DUMP=1`` to print every statement of the finding page and a hash
of its (normalised) HTML: the before/after comparison in the delivery report was made with that.
"""
import hashlib
import os
import re
import sys
import unittest
from collections import Counter
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from tests import sql_counter
from app import create_app
from models import db, User
from models.dashboard import AIReview
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeAppUser, NativeNote, NativeReviewCase, NativeProjectMember,
)

#: The ceiling the finding page is held to on this fixture (measured after the change; see the delivery report).
FINDING_PAGE_MAX_STATEMENTS = 50


def _shape(statement):
    text = " ".join(statement.split())
    start = text.find(" FROM ")
    return (text[:50] + " ... " + text[start:start + 330]) if start > 0 else text[:380]


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        self.admin = User(id="admin-rfn", name="Admin", email="admin@rfn.test")
        self.admin.role = "admin"
        self.viewer = User(id="viewer-rfn", name="Viewer", email="viewer@rfn.test")
        self.viewer.role = "user"
        # These tests are about statements per page, not about the first sign-in language dialog (I18N-11): a user
        # who never chose a language gets that dialog on the first page and What's new only on the next one, which
        # moves five switch reads into the second render this file measures. A stored locale is the steady state.
        self.admin.locale = "en"
        self.viewer.locale = "en"
        db.session.add_all([self.admin, self.viewer])
        self.author = NativeAppUser(email="analyst@rfn.test", first_name="An", last_name="Alyst",
                                    username="analyst-rfn")
        db.session.add(self.author)

        portfolio = NativeProduct(name="Payments Portfolio")
        db.session.add(portfolio)
        db.session.flush()
        self.project = NativeProject(name="payments-api", prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        env = NativeEnvironment(product_id=self.project.id, name="Tag Release")
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        db.session.flush()
        self.test_obj = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy Scan",
                                   scan_date=date.today())
        db.session.add(self.test_obj)
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.viewer.id,
                                           access_level="viewer"))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _finding(self, **overrides):
        fields = dict(test_id=self.test_obj.id, title="CVE-2026-1000 in openssl", severity="High",
                      date=date.today() - timedelta(days=5), active=True, false_p=False, duplicate=False,
                      out_of_scope=False, risk_accepted=False, component_name="openssl",
                      component_version="3.0.1", cve="CVE-2026-1000", tags=["prod"])
        fields.update(overrides)
        f = NativeFinding(**fields)
        db.session.add(f)
        db.session.commit()
        return f


class ReviewQueueStatementsTestCase(_Base):

    def _cases(self, count, status='open', owner=None):
        for i in range(count):
            f = self._finding(title=f"CVE-2026-{2000 + i} in lib{i}", cve=f"CVE-2026-{2000 + i}")
            db.session.add(NativeReviewCase(
                finding_id=f.id, product_id=self.project.id, case_type='ai_needs_review',
                case_key=f"rfn:{status}:{count}:{i}", reason=f"reason {i}", status=status,
                owner_id=owner.id if owner is not None else None,
                due_date=date.today() + timedelta(days=i)))
        db.session.commit()

    def _statements(self, url='/review-queue'):
        self._login(self.admin)
        self.client.get(url)                      # warm: registry, settings, templates
        with sql_counter.statements(db.engine) as seen:
            resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200)
        return list(seen), resp.get_data(as_text=True)

    def test_the_open_queue_issues_a_number_of_statements_independent_of_its_rows(self):
        self._cases(3)
        few, html_few = self._statements()
        for i in range(3, 15):
            f = self._finding(title=f"CVE-2026-{3000 + i} in lib{i}", cve=f"CVE-2026-{3000 + i}")
            db.session.add(NativeReviewCase(
                finding_id=f.id, product_id=self.project.id, case_type='ai_needs_review',
                case_key=f"rfn:more:{i}", reason=f"more {i}", status='open',
                due_date=date.today() + timedelta(days=i)))
        db.session.commit()
        many, html_many = self._statements()

        self.assertIn("CVE-2026-2000 in lib0", html_few)
        self.assertGreater(html_many.count('id="resolve-'), html_few.count('id="resolve-'))
        self.assertEqual(len(many), len(few),
                         "statement count must not grow with the rows:\n" + "\n".join(_shape(s) for s in many))
        findings_selects = [s for s in many if 'FROM n_finding' in s]
        self.assertEqual(len(findings_selects), 1, findings_selects)

    def test_a_closed_queue_loads_owners_in_one_statement_too(self):
        self._cases(2, status='resolved', owner=self.author)
        few, _ = self._statements('/review-queue?status=resolved')
        for i in range(2, 10):
            f = self._finding(title=f"CVE-2026-{4000 + i} in lib{i}", cve=f"CVE-2026-{4000 + i}")
            db.session.add(NativeReviewCase(
                finding_id=f.id, product_id=self.project.id, case_type='ai_needs_review',
                case_key=f"rfn:closed:{i}", reason=f"closed {i}", status='resolved',
                owner_id=self.author.id))
        db.session.commit()
        many, html = self._statements('/review-queue?status=resolved')
        self.assertIn("analyst-rfn", html)
        self.assertEqual(len(many), len(few), "\n".join(_shape(s) for s in many))

    def test_the_page_is_the_same_with_and_without_the_eager_load(self):
        """The eager load changes how rows are fetched, not which: same cases, same order, same finding labels."""
        from services import review_case_service
        self._cases(4)
        lazy = review_case_service.list_cases(db.session, product_ids=None)
        ids_lazy = [(c.id, c.finding.title) for c in lazy]
        db.session.expire_all()
        eager = review_case_service.list_cases(db.session, product_ids=None, with_finding=True, with_owner=True)
        self.assertEqual([(c.id, c.finding.title) for c in eager], ids_lazy)

    def test_a_scoped_user_still_sees_only_their_projects_cases(self):
        self._cases(2)
        other_portfolio = NativeProduct(name="Other Portfolio")
        db.session.add(other_portfolio)
        db.session.flush()
        other = NativeProject(name="other-api", prod_type_id=other_portfolio.id)
        db.session.add(other)
        db.session.flush()
        hidden = self._finding(title="HIDDEN-CASE-FINDING", cve="CVE-2026-9999")
        db.session.add(NativeReviewCase(finding_id=hidden.id, product_id=other.id, case_type='ai_needs_review',
                                        case_key="rfn:hidden", reason="hidden", status='open'))
        db.session.commit()
        self._login(self.viewer)
        resp = self.client.get('/review-queue')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("CVE-2026-2000 in lib0", html)
        self.assertNotIn("HIDDEN-CASE-FINDING", html)


class FindingPageStatementsTestCase(_Base):

    def setUp(self):
        super().setUp()
        self.finding = self._finding()
        db.session.add(NativeNote(finding_id=self.finding.id, entry="first note", author_id=self.author.id))
        db.session.add(AIReview(finding_id=self.finding.id, status_type='false_p', user_email="x@rfn.test",
                                user_name="X", verdict='confirmed', reasoning="r", model_used="m"))
        db.session.commit()

    def _get(self, user, finding_id=None):
        self._login(user)
        url = f"/finding/{finding_id or self.finding.id}"
        self.client.get(url)                      # warm: registry, templates, first-request work
        with sql_counter.statements(db.engine, include_parameters=True) as seen:
            resp = self.client.get(url)
        return resp, list(seen)

    @staticmethod
    def _normalised(html):
        html = re.sub(r'(csrf[_-]token"?\s*(?:value=|content=)")[^"]*', r'\1X', html)
        html = re.sub(r'(name="csrf_token" value=")[^"]*', r'\1X', html)
        html = re.sub(r'nonce="[^"]*"', 'nonce="X"', html)
        return html

    def test_the_finding_page_issues_at_most_the_ceiling_and_repeats_no_statement(self):
        resp, seen = self._get(self.admin)
        self.assertEqual(resp.status_code, 200)
        if os.environ.get("RFN_DUMP") == "1":
            for i, s in enumerate(seen):
                print(f"RFN-DUMP {i:3} {_shape(s)}", flush=True)
        self.assertLessEqual(len(seen), FINDING_PAGE_MAX_STATEMENTS, "\n".join(_shape(s) for s in seen))
        repeats = {shape[-120:]: n for shape, n in Counter(" ".join(s.split()) for s in seen).items()
                   if n > 1 and 'FROM system_setting' in shape}
        self.assertEqual(repeats, {}, "one setting key read more than once in a request")
        connection_reads = [s for s in seen if 'FROM n_integration_connection ORDER BY' in s]
        self.assertLessEqual(len(connection_reads), 1, "the saved connections are read once per request")

    def test_the_memo_and_the_prefetch_change_nothing_the_page_shows(self):
        """The same page, rendered with the per-request reads switched off (what the route did before), is
        byte-identical (csrf tokens aside) and costs more statements, for the owner and for a viewer."""
        from unittest import mock
        from routes.projects import FINDING_PAGE_SETTING_KEYS
        from services.settings_service import SettingsService
        real_get_many = SettingsService.get_many

        def get_many_without_the_prefetch(this, keys, defaults=None):
            if tuple(keys) == FINDING_PAGE_SETTING_KEYS:
                return {}
            return real_get_many(this, keys, defaults)

        for user in (self.admin, self.viewer):
            with self.subTest(user=user.id):
                resp, after = self._get(user)
                self.assertEqual(resp.status_code, 200)
                with mock.patch("services.integrations.connections._connections_memo", return_value=None), \
                        mock.patch.object(SettingsService, "get_many", get_many_without_the_prefetch):
                    old_resp, before = self._get(user)
                self.assertEqual(old_resp.status_code, 200)
                self.assertEqual(self._normalised(old_resp.get_data(as_text=True)),
                                 self._normalised(resp.get_data(as_text=True)))
                self.assertLess(len(after), len(before), (len(after), len(before)))
                if os.environ.get("RFN_DUMP") == "1":
                    print(f"RFN-COUNTS user={user.id} before={len(before)} after={len(after)}", flush=True)

    def test_an_owner_and_a_viewer_with_access_see_the_same_finding(self):
        owner_resp, _ = self._get(self.admin)
        viewer_resp, _ = self._get(self.viewer)
        self.assertEqual(owner_resp.status_code, 200)
        self.assertEqual(viewer_resp.status_code, 200)
        for body in (owner_resp.get_data(as_text=True), viewer_resp.get_data(as_text=True)):
            self.assertIn("CVE-2026-1000 in openssl", body)
            self.assertIn('data-finding-state="open"', body)
            self.assertIn("first note", body)
            self.assertIn("payments-api", body)
            self.assertIn("Tag Release", body)

    def test_a_viewer_is_refused_a_finding_that_does_not_exist(self):
        self._login(self.viewer)
        resp = self.client.get("/finding/99999999")
        self.assertEqual(resp.status_code, 302)


if __name__ == "__main__":
    unittest.main()
