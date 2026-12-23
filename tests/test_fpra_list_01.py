"""FPRA-LIST-01: the False Positives and Risk Acceptances lists are scoped to what the viewer may read, and filter by
Product and Project (internal plan FPRA-LIST-01).

- A viewer of one Project does not see another Project's bundle: not its row, not the count, not its findings.
- A bundle that spans a readable and an unreadable Project is listed, with only the readable findings in its modal
  and "n of m findings" on its count.
- admin, sec_admin and manager see everything; a person with no grant sees nothing.
- The Product and Project filters narrow both lists and offer only readable Projects; the old `product_id` links of the
  Risk Acceptance list still work; the filters survive the status tabs and the pagination.
- The list pages do not issue a statement per bundle.
"""
import os
import re
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support, sql_counter


class _ListsApp(unittest.TestCase):
    """Portfolio P1 holds projects A and A2, portfolio P2 holds B. `viewer` has a viewer grant on A only; `both` has
    one on A and B; `nobody` has none. Bundles: one per Project, plus one spanning A and B."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        run_migrations(cls.app)

        from models import NativeAppUser, User, db
        from models.native import (NativeEnvironment, NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding,
                                   NativeProduct, NativeProject, NativeProjectMember, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding, NativeScanTool, NativeTest)
        cls.db = db
        for uid, role in (("adm", "admin"), ("sec", "sec_admin"), ("mgr", "manager"), ("viewer", "user"),
                          ("both", "user"), ("nobody", "user")):
            u = User(id=uid, name=f"{uid} person", email=f"{uid}@example.com")
            u.role = role
            db.session.add(u)
            db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=uid))
        db.session.flush()
        cls.creator_id = db.session.query(NativeAppUser.id).filter_by(username="adm").scalar()

        cls.p1 = NativeProduct(name="Fpra Product One")
        cls.p2 = NativeProduct(name="Fpra Product Two")
        db.session.add_all([cls.p1, cls.p2])
        db.session.flush()
        tool = NativeScanTool(name="Trivy Fpra")
        db.session.add(tool)
        db.session.flush()
        cls.tool_id = tool.id
        cls.projects = {}
        cls.findings = {}
        for key, product in (("a", cls.p1), ("a2", cls.p1), ("b", cls.p2)):
            project = NativeProject(name=f"fpra-project-{key}", prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name="production", product_id=project.id)
            db.session.add(env)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            finding = NativeFinding(test_id=test.id, title=f"FINDING-TITLE-{key.upper()}", severity="High",
                                    date=date.today(), active=True)
            db.session.add(finding)
            db.session.flush()
            cls.projects[key] = project
            cls.findings[key] = finding
        db.session.add(NativeProjectMember(product_id=cls.projects["a"].id, user_id="viewer", access_level="viewer"))
        db.session.add(NativeProjectMember(product_id=cls.projects["a"].id, user_id="both", access_level="viewer"))
        db.session.add(NativeProjectMember(product_id=cls.projects["b"].id, user_id="both", access_level="viewer"))

        def fp(name, keys):
            row = NativeFalsePositive(name=name, justification=f"why {name}")
            db.session.add(row)
            db.session.flush()
            for key in keys:
                db.session.add(NativeFalsePositiveFinding(false_positive_id=row.id, finding_id=cls.findings[key].id))
            return row

        def ra(name, keys):
            row = NativeRiskAcceptance(name=name, proof="p", status="approved", created_by_id=cls.creator_id)
            db.session.add(row)
            db.session.flush()
            for key in keys:
                db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=row.id,
                                                           finding_id=cls.findings[key].id))
            return row

        cls.fp = {"a": fp("FPBUNDLE-A", ["a"]), "a2": fp("FPBUNDLE-A2", ["a2"]), "b": fp("FPBUNDLE-B", ["b"]),
                  "ab": fp("FPBUNDLE-AB", ["a", "b"])}
        cls.ra = {"a": ra("RABUNDLE-A", ["a"]), "a2": ra("RABUNDLE-A2", ["a2"]), "b": ra("RABUNDLE-B", ["b"]),
                  "ab": ra("RABUNDLE-AB", ["a", "b"])}
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.client = self.app.test_client()

    def login(self, uid):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def page(self, uid, path):
        self.login(uid)
        res = self.client.get(path)
        self.assertEqual(res.status_code, 200, path)
        return res.get_data(as_text=True)

    def names(self, body, prefix):
        """The bundle names that have a row in the table (a bundle name is also printed in its modal)."""
        rows = body.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        return set(re.findall(rf"{prefix}[A-Z0-9]+", rows))

    def total(self, body):
        """The bundle total of the False Positives header chip."""
        return int(re.search(r'<span class="m fw-semibold">(\d+)</span> Bundle', body).group(1))

    def option_ids(self, body, select_name):
        select = body.split(f'name="{select_name}"', 1)[1].split("</select>", 1)[0]
        return set(int(v) for v in re.findall(r'<option value="(\d+)"', select))


class FalsePositiveListScopeTestCase(_ListsApp):

    def test_a_viewer_of_one_project_sees_only_that_projects_bundles(self):
        body = self.page("viewer", "/false-positives/")
        self.assertEqual(self.names(body, "FPBUNDLE-"), {"FPBUNDLE-A", "FPBUNDLE-AB"})
        self.assertNotIn("FPBUNDLE-B", body)
        self.assertNotIn("FPBUNDLE-A2", body)
        self.assertNotIn("FINDING-TITLE-B", body)
        self.assertNotIn(f'href="/finding/{self.findings["b"].id}"', body)

    def test_the_count_is_the_scoped_count(self):
        self.assertEqual(self.total(self.page("viewer", "/false-positives/")), 2)
        self.assertEqual(self.total(self.page("both", "/false-positives/")), 3)
        self.assertEqual(self.total(self.page("adm", "/false-positives/")), 4)

    def test_pagination_counts_only_visible_bundles(self):
        body = self.page("viewer", "/false-positives/?per_page=1")
        self.assertEqual(self.total(body), 2)
        self.assertIn("page=2", body)
        self.assertNotIn("page=3", body)

    def test_a_bundle_across_a_readable_and_an_unreadable_project_shows_only_the_readable_findings(self):
        body = self.page("viewer", "/false-positives/")
        modal = body.split(f'id="fpDetailsModal{self.fp["ab"].id}"', 1)[1].split('id="fpWithdrawModal', 1)[0]
        self.assertIn("FINDING-TITLE-A", modal)
        self.assertNotIn("FINDING-TITLE-B", modal)
        self.assertIn("Linked Findings (1 of 2 visible)", modal)
        self.assertIn("1 of 2 findings", body)
        # a bundle whose withdrawal needs the right on a Project the viewer cannot read is not offered one
        self.assertNotIn(f'id="fpWithdrawModal{self.fp["ab"].id}"', body)

    def test_a_person_with_both_projects_sees_the_whole_bundle(self):
        body = self.page("both", "/false-positives/")
        modal = body.split(f'id="fpDetailsModal{self.fp["ab"].id}"', 1)[1].split('id="fpWithdrawModal', 1)[0]
        self.assertIn("FINDING-TITLE-A", modal)
        self.assertIn("FINDING-TITLE-B", modal)
        self.assertNotIn("of 2 visible", modal)

    def test_a_person_with_no_grant_sees_nothing(self):
        body = self.page("nobody", "/false-positives/")
        self.assertEqual(self.names(body, "FPBUNDLE-"), set())
        self.assertEqual(self.total(body), 0)
        self.assertNotIn("FINDING-TITLE", body)

    def test_admin_sec_admin_and_manager_see_everything(self):
        for uid in ("adm", "sec", "mgr"):
            with self.subTest(uid=uid):
                body = self.page(uid, "/false-positives/")
                self.assertEqual(self.names(body, "FPBUNDLE-"),
                                 {"FPBUNDLE-A", "FPBUNDLE-A2", "FPBUNDLE-B", "FPBUNDLE-AB"})
                self.assertEqual(self.total(body), 4)

    def test_a_manager_is_offered_no_withdrawal(self):
        body = self.page("mgr", "/false-positives/")
        self.assertNotIn('id="fpWithdrawModal', body)
        self.assertNotIn("/remove-finding/", body)


class FalsePositiveListFilterTestCase(_ListsApp):

    def test_the_project_filter_narrows_the_list(self):
        body = self.page("adm", f"/false-positives/?product_id={self.projects['a'].id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), {"FPBUNDLE-A", "FPBUNDLE-AB"})
        self.assertEqual(self.total(body), 2)

    def test_the_product_filter_narrows_the_list(self):
        body = self.page("adm", f"/false-positives/?product_type_id={self.p1.id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), {"FPBUNDLE-A", "FPBUNDLE-A2", "FPBUNDLE-AB"})
        body = self.page("adm", f"/false-positives/?product_type_id={self.p2.id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), {"FPBUNDLE-B", "FPBUNDLE-AB"})

    def test_product_and_project_together_must_agree(self):
        body = self.page("adm", f"/false-positives/?product_type_id={self.p2.id}&product_id={self.projects['a'].id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), set())
        body = self.page("adm", f"/false-positives/?product_type_id={self.p1.id}&product_id={self.projects['a'].id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), {"FPBUNDLE-A", "FPBUNDLE-AB"})

    def test_the_filter_never_widens_what_a_viewer_may_read(self):
        body = self.page("viewer", f"/false-positives/?product_type_id={self.p2.id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), set())
        body = self.page("viewer", f"/false-positives/?product_type_id={self.p1.id}")
        self.assertEqual(self.names(body, "FPBUNDLE-"), {"FPBUNDLE-A", "FPBUNDLE-AB"})

    def test_a_project_the_viewer_cannot_read_is_not_found(self):
        self.login("viewer")
        self.assertEqual(self.client.get(f"/false-positives/?product_id={self.projects['b'].id}").status_code, 404)
        self.assertEqual(self.client.get("/false-positives/?product_id=999999").status_code, 404)

    def test_the_choices_are_only_what_the_viewer_may_read(self):
        body = self.page("viewer", "/false-positives/")
        self.assertEqual(self.option_ids(body, "product_id"), {self.projects["a"].id})
        self.assertEqual(self.option_ids(body, "product_type_id"), {self.p1.id})
        body = self.page("both", "/false-positives/")
        self.assertEqual(self.option_ids(body, "product_id"), {self.projects["a"].id, self.projects["b"].id})
        body = self.page("adm", "/false-positives/")
        self.assertEqual(self.option_ids(body, "product_id"), {p.id for p in self.projects.values()})
        self.assertEqual(self.option_ids(body, "product_type_id"), {self.p1.id, self.p2.id})

    def test_a_chosen_product_is_selected_and_every_project_carries_its_product_for_the_control_to_narrow_by(self):
        # SELECTOR-STD-01 P9: the control (`ui.scope_select`) embeds every readable Project with its Product and
        # narrows the list in the browser; the page's own filter (the bundles listed) is unchanged and tested above.
        body = self.page("adm", f"/false-positives/?product_type_id={self.p1.id}")
        self.assertIn(f'<option value="{self.p1.id}" selected>', body)
        select = body.split('name="product_id"', 1)[1].split("</select>", 1)[0]
        product_of = {int(pid): int(ptid) for pid, ptid in re.findall(r'<option value="(\d+)" data-product="(\d+)"', select)}
        self.assertEqual(product_of[self.projects["a"].id], self.p1.id)
        self.assertEqual(product_of[self.projects["a2"].id], self.p1.id)
        self.assertEqual(set(product_of), {p.id for p in self.projects.values()})

    def test_the_filters_survive_the_pagination(self):
        body = self.page("adm", f"/false-positives/?product_type_id={self.p1.id}&per_page=1")
        self.assertEqual(self.total(body), 3)
        links = re.findall(r'href="([^"]*page=2[^"]*)"', body)
        self.assertTrue(links, "no link to page 2")
        self.assertTrue(all(f"product_type_id={self.p1.id}" in link for link in links), links)

    def test_the_filter_form_has_no_inline_script_and_an_apply_button(self):
        body = self.page("adm", "/false-positives/")
        form = body.split('id="scopeFilterForm"', 1)[1].split("</form>", 1)[0]
        self.assertNotIn("onchange", form)
        self.assertNotIn("onclick", form)
        self.assertIn('type="submit"', form)


class RiskAcceptanceListTestCase(_ListsApp):

    def test_a_viewer_sees_only_readable_bundles_and_findings(self):
        body = self.page("viewer", "/risk-acceptances/?status=approved")
        self.assertEqual(self.names(body, "RABUNDLE-"), {"RABUNDLE-A", "RABUNDLE-AB"})
        modal = body.split(f'id="detailsModal{self.ra["ab"].id}"', 1)[1].split('id="detailsModal', 1)[0]
        self.assertIn("FINDING-TITLE-A", modal)
        self.assertNotIn("FINDING-TITLE-B", modal)
        self.assertIn("Linked Findings (1 of 2 visible)", modal)
        self.assertNotIn("FINDING-TITLE-B", body)

    def test_admin_sec_admin_and_manager_see_everything(self):
        for uid in ("adm", "sec", "mgr"):
            with self.subTest(uid=uid):
                body = self.page(uid, "/risk-acceptances/?status=approved")
                self.assertEqual(self.names(body, "RABUNDLE-"),
                                 {"RABUNDLE-A", "RABUNDLE-A2", "RABUNDLE-B", "RABUNDLE-AB"})

    def test_a_person_with_no_grant_sees_nothing(self):
        body = self.page("nobody", "/risk-acceptances/?status=approved")
        self.assertEqual(self.names(body, "RABUNDLE-"), set())

    def test_the_old_project_link_still_works(self):
        body = self.page("adm", f"/risk-acceptances/?status=approved&product_id={self.projects['a'].id}")
        self.assertEqual(self.names(body, "RABUNDLE-"), {"RABUNDLE-A", "RABUNDLE-AB"})
        # the Project option carries data-product / data-context after its value (ui.scope_select)
        self.assertRegex(body, r'<option value="%s"[^>]*\sselected' % self.projects["a"].id)

    def test_the_old_product_spellings_still_work(self):
        for query in (f"product_type_id={self.p2.id}", f"prod_type_id={self.p2.id}", "product_type=Fpra%20Product%20Two",
                      "type=Fpra%20Product%20Two"):
            with self.subTest(query=query):
                body = self.page("adm", f"/risk-acceptances/?status=approved&{query}")
                self.assertEqual(self.names(body, "RABUNDLE-"), {"RABUNDLE-B", "RABUNDLE-AB"})

    def test_a_product_that_does_not_exist_lists_nothing(self):
        body = self.page("adm", "/risk-acceptances/?status=approved&product_type=No%20Such%20Product")
        self.assertEqual(self.names(body, "RABUNDLE-"), set())

    def test_a_project_the_viewer_cannot_read_is_not_found(self):
        self.login("viewer")
        self.assertEqual(self.client.get(f"/risk-acceptances/?product_id={self.projects['b'].id}").status_code, 404)

    def test_the_choices_are_only_what_the_viewer_may_read(self):
        body = self.page("viewer", "/risk-acceptances/?status=approved")
        self.assertEqual(self.option_ids(body, "product_id"), {self.projects["a"].id})
        self.assertEqual(self.option_ids(body, "product_type_id"), {self.p1.id})

    def test_the_status_tabs_and_the_pagination_carry_the_filters(self):
        body = self.page("adm", f"/risk-acceptances/?status=approved&product_type_id={self.p1.id}&per_page=1")
        hrefs = re.findall(r'href="([^"]*)"', body)
        for tab in ("pending", "approved", "rejected"):
            with self.subTest(tab=tab):
                self.assertTrue(any(f"status={tab}" in h and f"product_type_id={self.p1.id}" in h for h in hrefs),
                                f"the {tab} tab drops the filter")
        pages = re.findall(r'href="([^"]*page=2[^"]*)"', body)
        self.assertTrue(pages)
        self.assertTrue(all(f"product_type_id={self.p1.id}" in p for p in pages), pages)

    def test_the_tab_counts_follow_the_filter(self):
        body = self.page("adm", f"/risk-acceptances/?status=approved&product_id={self.projects['a2'].id}")
        self.assertIn("RABUNDLE-A2", body)
        self.assertEqual(self.names(body, "RABUNDLE-"), {"RABUNDLE-A2"})

    def test_a_manager_is_offered_no_write_control(self):
        body = self.page("mgr", "/risk-acceptances/?status=approved")
        self.assertIn("RABUNDLE-A", body)
        self.assertNotIn(f"/risk-acceptances/{self.ra['a'].id}/expire", body)
        self.assertNotIn(f"/risk-acceptances/{self.ra['a'].id}/edit", body)
        self.assertNotIn(f"/risk-acceptances/{self.ra['a'].id}/delete", body)


class PendingRevisionPrecheckTestCase(_ListsApp):
    """The AI pre-check of a pending revision names its finding and quotes the evidence, so it follows the finding's
    Project, not the bundle's visible links (a revision can propose a finding that is not linked yet)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from models.dashboard import AIReview
        from models.native import NativeRiskAcceptanceFinding, NativeRiskAcceptance, NativeRiskAcceptanceRevision
        from services.ai_review_service import RA_PRECHECK_FLOW
        db = cls.db
        ra = NativeRiskAcceptance(name="RABUNDLE-PENDING", proof="p", status="pending",
                                  created_by_id=cls.creator_id)
        db.session.add(ra)
        db.session.flush()
        for key in ("a", "b"):
            db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=cls.findings[key].id))
        rev = NativeRiskAcceptanceRevision(risk_acceptance_id=ra.id, revision_no=1, status="pending",
                                           name="RABUNDLE-PENDING", proof="p",
                                           requested_by_id=cls.creator_id)
        # a2 is proposed by the revision but not linked to the bundle yet
        rev.set_finding_ids([cls.findings[k].id for k in ("a", "b", "a2")])
        db.session.add(rev)
        db.session.flush()
        for key in ("a", "b", "a2"):
            db.session.add(AIReview(finding_id=cls.findings[key].id, status_type=RA_PRECHECK_FLOW,
                                    user_email="adm@example.com", verdict="confirmed",
                                    reasoning=f"REASONING-ON-{key.upper()}", decision_ref=f"ra_precheck:{rev.id}"))
        db.session.commit()
        cls.pending_ra_id = ra.id

    def test_a_viewer_gets_no_precheck_of_a_finding_in_a_project_they_cannot_read(self):
        body = self.page("viewer", "/risk-acceptances/?status=pending")
        self.assertIn("RABUNDLE-PENDING", body)
        self.assertIn("REASONING-ON-A", body)
        self.assertNotIn("REASONING-ON-B", body)
        self.assertNotIn(f"Finding #{self.findings['b'].id}<", body)
        self.assertNotIn(f'href="/finding/{self.findings["b"].id}"', body)

    def test_the_precheck_chip_counts_visible_reviews_over_visible_findings(self):
        body = self.page("viewer", "/risk-acceptances/?status=pending")
        self.assertIn('<span class="chip">1/1</span>', body)  # of a, b and a2 the viewer reads a only
        body = self.page("both", "/risk-acceptances/?status=pending")
        self.assertIn('<span class="chip">2/2</span>', body)

    def test_a_person_with_every_project_reads_every_precheck(self):
        for uid in ("adm", "mgr"):
            with self.subTest(uid=uid):
                body = self.page(uid, "/risk-acceptances/?status=pending")
                for key in ("A", "B", "A2"):
                    self.assertIn(f"REASONING-ON-{key}", body)
                self.assertIn('<span class="chip">3/3</span>', body)

    def test_a_partly_visible_bundle_and_a_manager_are_offered_no_change(self):
        body = self.page("viewer", "/risk-acceptances/?status=pending")
        self.assertNotIn(f"/risk-acceptances/{self.pending_ra_id}/edit", body)
        self.assertNotIn(f"/risk-acceptances/{self.pending_ra_id}/delete", body)
        body = self.page("viewer", "/risk-acceptances/?status=approved")
        self.assertNotIn(f"/risk-acceptances/{self.ra['ab'].id}/edit", body)
        self.assertNotIn(f"/risk-acceptances/{self.ra['ab'].id}/delete", body)
        self.assertIn(f"/risk-acceptances/{self.ra['a'].id}/edit", body)
        self.assertNotIn("Request New RA", self.page("mgr", "/risk-acceptances/?status=approved"))
        self.assertIn("Request New RA", self.page("viewer", "/risk-acceptances/?status=approved"))


class ListStatementBoundTestCase(_ListsApp):
    """More bundles on the page must not mean more statements."""

    def _selects(self, uid, path):
        self.login(uid)
        self.assertEqual(self.client.get(path).status_code, 200)  # warm the caches that are not the list's
        with sql_counter.statements(self.db.engine, kinds=("select", "with")) as seen:
            res = self.client.get(path)
        self.assertEqual(res.status_code, 200)
        return len(seen)

    def _add_bundles(self, count):
        from models.native import (NativeFalsePositive, NativeFalsePositiveFinding, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding)
        for index in range(count):
            fp = NativeFalsePositive(name=f"FPBUNDLE-X{index}", justification="bulk")
            ra = NativeRiskAcceptance(name=f"RABUNDLE-X{index}", proof="p", status="approved",
                                      created_by_id=self.creator_id)
            self.db.session.add_all([fp, ra])
            self.db.session.flush()
            for key in ("a", "b"):
                self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                               finding_id=self.findings[key].id))
                self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                                finding_id=self.findings[key].id))
        self.db.session.commit()

    def test_the_statement_count_does_not_grow_with_the_bundles(self):
        paths = (("/false-positives/?per_page=100", "FPBUNDLE-X"), ("/risk-acceptances/?status=approved&per_page=100",
                                                                     "RABUNDLE-X"))
        for uid in ("adm", "viewer"):
            before = {path: self._selects(uid, path) for path, _ in paths}
            self._add_bundles(6)
            after = {path: self._selects(uid, path) for path, _ in paths}
            for path, _ in paths:
                with self.subTest(uid=uid, path=path):
                    self.assertLessEqual(after[path], before[path], (before, after))
                    self.assertLessEqual(after[path], 40, after)


if __name__ == "__main__":
    unittest.main()
