"""
Lifecycle 01 — Finding mutasyonlarında nesne bazlı yetkilendirme testleri.

Test Senaryoları:
1. Viewer, developer-own, developer-foreign, maintainer, admin, sec_admin matrisi:
   - /projects/bulk (mitigated, false_p, create_issue)
2. Karışık (own + foreign) liste atomik reddedilir:
   - Hiçbir finding durumu değişmez, note eklenmez, bundle oluşmaz, issue thread başlamaz.
3. Yetkisiz veya geçersiz / bulunamayan explicit hedef:
   - Atomik ret, hiçbir mutasyon yapılmaz.
4. RA ve FP remove-finding işlemlerinde junction üyeliği doğrulaması:
   - Bundle'a ait olmayan finding için remove çağrıldığında durum değiştirilmez.
5. Çok-projeli FP bundle yetkilendirmesi:
   - Bundle kapsamındaki projelerden birinde yetki eksikse maintainer işlemi engellenir.
6. Manuel finding (new_finding) sahte / yabancı environment_id doğrulaması:
   - URL'deki product_id ile uyuşmayan environment_id reddedilir.
7. ID listesine tip, tekilleştirme ve sınır (BULK_SELECT_ALL_CAP) kontrolleri.
"""
import os
import sys
import json
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Lifecycle01MutationAuthorizationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db, User
        self.db = db

        from models.native import (
            NativeAppUser, NativeProduct, NativeProject,
            NativeEnvironment, NativeScanTool, NativeTest, NativeFinding,
            NativeProjectMember, NativeFalsePositive, NativeFalsePositiveFinding,
            NativeRiskAcceptance, NativeRiskAcceptanceFinding
        )

        # Users
        self.admin = User(id="admin1", name="Admin User", email="admin@test.com")
        self.admin.role = "admin"

        self.sec_admin = User(id="secadmin1", name="Sec Admin User", email="secadmin@test.com")
        self.sec_admin.role = "sec_admin"

        self.dev_user = User(id="dev1", name="Dev User", email="dev@test.com")
        self.dev_user.role = "user"

        self.maintainer_user = User(id="maint1", name="Maintainer User", email="maint@test.com")
        self.maintainer_user.role = "user"

        self.viewer_user = User(id="viewer1", name="Viewer User", email="viewer@test.com")
        self.viewer_user.role = "user"

        self.db.session.add_all([
            self.admin, self.sec_admin, self.dev_user, self.maintainer_user, self.viewer_user
        ])
        self.db.session.flush()

        native_users = []
        for u in [self.admin, self.sec_admin, self.dev_user, self.maintainer_user, self.viewer_user]:
            native = NativeAppUser(
                email=u.email, first_name=u.name, last_name="", username=u.id
            )
            self.db.session.add(native)
            native_users.append(native)
        self.db.session.flush()
        # `n_risk_acceptance.owner_id` and `n_false_positive.owner_id` are real
        # foreign keys to n_app_user, so the tests below have to use an id that
        # exists. They used to pass the literal 1, which worked only because
        # SQLite did not enforce the reference -- on PostgreSQL the insert is
        # rejected outright, and the id here is assigned by the sequence anyway.
        self.app_user_id = native_users[0].id

        # Product Portfolio
        self.portfolio = NativeProduct(name="Portfolio Alpha")
        self.db.session.add(self.portfolio)
        self.db.session.flush()

        # Project 1 (Own project for dev_user and maintainer_user)
        self.proj1 = NativeProject(name="Project 1", prod_type_id=self.portfolio.id)
        self.db.session.add(self.proj1)
        self.db.session.flush()

        # Project 2 (Foreign project where dev_user has no grant)
        self.proj2 = NativeProject(name="Project 2", prod_type_id=self.portfolio.id)
        self.db.session.add(self.proj2)
        self.db.session.flush()

        # Memberships:
        # dev_user is developer on proj1
        self.db.session.add(NativeProjectMember(
            product_id=self.proj1.id, user_id=self.dev_user.id, access_level="developer"
        ))
        # maintainer_user is maintainer on proj1
        self.db.session.add(NativeProjectMember(
            product_id=self.proj1.id, user_id=self.maintainer_user.id, access_level="maintainer"
        ))
        # dev_user and maintainer_user have NO grant on proj2 (defaults to viewer)
        # viewer_user has NO explicit grants (defaults to viewer everywhere)

        # Environments
        self.env1 = NativeEnvironment(name="env1", product_id=self.proj1.id, type="ci_cd", status="active")
        self.env2 = NativeEnvironment(name="env2", product_id=self.proj2.id, type="ci_cd", status="active")
        self.db.session.add_all([self.env1, self.env2])
        self.db.session.flush()

        # Scan Tools & Tests
        tool = NativeScanTool(name="Trivy")
        self.db.session.add(tool)
        self.db.session.flush()

        self.test1 = NativeTest(environment_id=self.env1.id, scan_tool_id=tool.id, scan_date=date.today())
        self.test2 = NativeTest(environment_id=self.env2.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add_all([self.test1, self.test2])
        self.db.session.flush()

        # Findings
        # f1 in proj1
        self.f1 = NativeFinding(
            test_id=self.test1.id, title="Vuln in Proj 1", severity="High",
            active=True, false_p=False, risk_accepted=False, date=date.today()
        )
        # f2 in proj1
        self.f2 = NativeFinding(
            test_id=self.test1.id, title="Another Vuln in Proj 1", severity="Medium",
            active=True, false_p=False, risk_accepted=False, date=date.today()
        )
        # f_foreign in proj2
        self.f_foreign = NativeFinding(
            test_id=self.test2.id, title="Vuln in Proj 2", severity="High",
            active=True, false_p=False, risk_accepted=False, date=date.today()
        )
        self.db.session.add_all([self.f1, self.f2, self.f_foreign])
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    # -------------------------------------------------------------------------
    # 1. Matris testleri: Viewer vs Developer vs Maintainer vs Admin/SecAdmin
    # -------------------------------------------------------------------------

    def test_viewer_cannot_bulk_mitigate_or_fp_or_create_issue(self):
        self._login(self.viewer_user)
        from models.native import NativeFinding

        # Try mitigated
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f1.id]),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Access denied", resp.get_data(as_text=True))

        f = self.db.session.get(NativeFinding, self.f1.id)
        self.assertTrue(f.active, "Viewer must not be able to mitigate finding")

        # Try false_p
        resp = self.client.post("/projects/bulk", data={
            "action": "false_p",
            "finding_ids": json.dumps([self.f1.id]),
            "note": "test note",
        }, follow_redirects=True)
        self.assertIn("Access denied", resp.get_data(as_text=True))
        f = self.db.session.get(NativeFinding, self.f1.id)
        self.assertFalse(f.false_p, "Viewer must not be able to mark false positive")

        # Try create_issue: nothing is queued for the delivery job (INTG-02 part B) either.
        from models.native import NativeLifecycleOutbox
        resp = self.client.post("/projects/bulk", data={
            "action": "create_issue",
            "finding_ids": json.dumps([self.f1.id]),
            "project_path": "group/p1",
        }, follow_redirects=True)
        self.assertIn("Access denied", resp.get_data(as_text=True))
        self.assertEqual(self.db.session.query(NativeLifecycleOutbox).filter_by(event_type='issue_create').count(), 0)

    def test_developer_can_bulk_action_on_own_project(self):
        self._login(self.dev_user)
        from models.native import NativeFinding

        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f1.id]),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        f = self.db.session.get(NativeFinding, self.f1.id)
        self.assertFalse(f.active, "Developer on own project should be able to mitigate")

    def test_developer_cannot_bulk_action_on_foreign_project(self):
        self._login(self.dev_user)
        from models.native import NativeFinding

        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f_foreign.id]),
        }, follow_redirects=True)
        self.assertIn("Access denied", resp.get_data(as_text=True))

        f = self.db.session.get(NativeFinding, self.f_foreign.id)
        self.assertTrue(f.active, "Developer must not be able to mutate foreign project findings")

    def test_admin_and_sec_admin_can_bulk_action_globally(self):
        from models.native import NativeFinding

        # Admin
        self._login(self.admin)
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f_foreign.id]),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        f = self.db.session.get(NativeFinding, self.f_foreign.id)
        self.assertFalse(f.active, "Admin should be able to mutate findings globally")

        # Reopen for sec_admin test
        f.active = True
        self.db.session.commit()

        # Sec Admin
        self._login(self.sec_admin)
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f_foreign.id]),
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        f = self.db.session.get(NativeFinding, self.f_foreign.id)
        self.assertFalse(f.active, "Sec Admin should be able to mutate findings globally")

    # -------------------------------------------------------------------------
    # 2. Karışık (own + foreign) liste ATOMİK reddedilir
    # -------------------------------------------------------------------------

    def test_mixed_own_and_foreign_list_rejected_atomically(self):
        self._login(self.dev_user)
        from models.native import NativeFinding, NativeFalsePositive

        # dev_user owns f1, but does not own f_foreign
        resp = self.client.post("/projects/bulk", data={
            "action": "false_p",
            "finding_ids": json.dumps([self.f1.id, self.f_foreign.id]),
            "note": "mixed triage attempt",
        }, follow_redirects=True)

        self.assertIn("Access denied", resp.get_data(as_text=True))

        # Check atomic guarantee: f1 MUST NOT have been modified
        f1 = self.db.session.get(NativeFinding, self.f1.id)
        f_for = self.db.session.get(NativeFinding, self.f_foreign.id)

        self.assertFalse(f1.false_p, "f1 must not be marked false_p")
        self.assertTrue(f1.active, "f1 must remain active")
        self.assertFalse(f_for.false_p, "f_foreign must not be marked false_p")
        self.assertTrue(f_for.active, "f_foreign must remain active")

        # No FP bundle should have been created
        fps = self.db.session.query(NativeFalsePositive).all()
        self.assertEqual(len(fps), 0, "No FP bundle should be created on rejected mixed batch")

    # -------------------------------------------------------------------------
    # 3. Bulunamayan veya geçersiz hedef içeren istek atomik reddedilir
    # -------------------------------------------------------------------------

    def test_invalid_or_nonexistent_finding_id_rejected_atomically(self):
        self._login(self.dev_user)
        from models.native import NativeFinding

        # f1 is valid, 999999 does not exist
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f1.id, 999999]),
        }, follow_redirects=True)

        self.assertIn("Access denied: one or more selected findings could not be found or verified", resp.get_data(as_text=True))

        f1 = self.db.session.get(NativeFinding, self.f1.id)
        self.assertTrue(f1.active, "f1 must not be mitigated when batch has non-existent finding")

    def test_malformed_finding_ids_payload_rejected(self):
        self._login(self.dev_user)

        # Non-JSON or non-array
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": "not-json",
        }, follow_redirects=True)
        self.assertIn("Invalid finding selection", resp.get_data(as_text=True))

        # Array with non-integers
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps(["abc", "def"]),
        }, follow_redirects=True)
        self.assertIn("Invalid finding selection", resp.get_data(as_text=True))

        # Array with booleans (which are int subclass in python)
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([True, False]),
        }, follow_redirects=True)
        self.assertIn("Invalid finding selection", resp.get_data(as_text=True))

    # -------------------------------------------------------------------------
    # 3b. Rework R1 — ID sözleşmesi dönüştürmeden ÖNCE doğrulanır
    # -------------------------------------------------------------------------

    def _assert_no_mutation(self, findings, action='mitigated'):
        """Every mutation surface a bulk action can touch is still untouched."""
        from models.native import (NativeFinding, NativeRiskAcceptanceFinding,
                                   NativeFalsePositiveFinding)
        for f in findings:
            fresh = self.db.session.get(NativeFinding, f.id)
            self.assertTrue(fresh.active, f"finding #{f.id} was mutated by a rejected batch")
            self.assertFalse(fresh.false_p)
            self.assertFalse(fresh.risk_accepted)
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).count(), 0)
        self.assertEqual(self.db.session.query(NativeFalsePositiveFinding).count(), 0)

    def test_fractional_id_is_rejected_not_truncated(self):
        """R1: `int(1.9)` truncated to 1, so a body naming a finding that does
        not exist mutated finding #1 instead of being refused."""
        self._login(self.dev_user)
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f1.id + 0.9]),
        }, follow_redirects=True)
        self.assertIn("Invalid finding selection", resp.get_data(as_text=True))
        self._assert_no_mutation([self.f1])

    def test_integral_float_is_still_rejected(self):
        """1.0 is not the contract either. Accepting it is what makes 1.9 look
        like a near-miss to round instead of a request to refuse."""
        self._login(self.dev_user)
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([float(self.f1.id)]),
        }, follow_redirects=True)
        self.assertIn("Invalid finding selection", resp.get_data(as_text=True))
        self._assert_no_mutation([self.f1])

    def test_one_bad_element_rejects_the_whole_batch(self):
        """A batch is the set the caller named; applying the valid half of a
        malformed request applies it to a set nobody asked for."""
        self._login(self.dev_user)
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([self.f1.id, self.f2.id + 0.5]),
        }, follow_redirects=True)
        self.assertIn("Invalid finding selection", resp.get_data(as_text=True))
        self._assert_no_mutation([self.f1, self.f2])

    def test_every_bulk_action_rejects_a_fractional_id(self):
        """The guard is in the shared parse, so it must hold for every action —
        including the ones that create bundles or dispatch outbound work."""
        self._login(self.dev_user)
        for action in ('mitigated', 'false_p', 'risk_accepted', 'create_issue'):
            with self.subTest(action=action):
                resp = self.client.post("/projects/bulk", data={
                    "action": action,
                    "note": "bulk note",
                    "finding_ids": json.dumps([self.f1.id + 0.9]),
                }, follow_redirects=True)
                self.assertIn("Invalid finding selection", resp.get_data(as_text=True))
        self._assert_no_mutation([self.f1])

    def test_non_ascii_and_padded_numeric_strings(self):
        """A form field is untyped, so plain digit strings stay supported —
        but str.isdigit() also accepts superscripts and full-width digits that
        int() then converts, which is a different number than was typed."""
        self._login(self.dev_user)

        # Accepted: a plain ASCII digit string, whitespace tolerated.
        resp = self.client.post("/projects/bulk", data={
            "action": "mitigated",
            "finding_ids": json.dumps([f" {self.f1.id} "]),
        }, follow_redirects=True)
        self.assertNotIn("Invalid finding selection", resp.get_data(as_text=True))
        from models.native import NativeFinding
        self.assertFalse(self.db.session.get(NativeFinding, self.f1.id).active)

        # Rejected: anything that only looks like a number.
        for bad in ("\u00b9", "\uff11", "1_0", "+1", "1e3", "0x1"):
            with self.subTest(value=bad):
                resp = self.client.post("/projects/bulk", data={
                    "action": "mitigated",
                    "finding_ids": json.dumps([bad]),
                }, follow_redirects=True)
                self.assertIn("Invalid finding selection", resp.get_data(as_text=True))

    def test_negative_zero_and_structured_ids_rejected(self):
        self._login(self.dev_user)
        for bad in ([-1], [0], [[self.f1.id]], [{"id": self.f1.id}], [None]):
            with self.subTest(value=bad):
                resp = self.client.post("/projects/bulk", data={
                    "action": "mitigated",
                    "finding_ids": json.dumps(bad),
                }, follow_redirects=True)
                self.assertIn("Invalid finding selection", resp.get_data(as_text=True))
        self._assert_no_mutation([self.f1])

    # -------------------------------------------------------------------------
    # 4. RA ve FP remove-finding işlemlerinde junction doğrulaması
    # -------------------------------------------------------------------------

    def test_remove_finding_from_ra_requires_junction_membership(self):
        self._login(self.maintainer_user)
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeFinding

        # Create approved RA containing only f1
        ra = NativeRiskAcceptance(
            name="RA Test Bundle", status="approved",
            owner_id=self.app_user_id, created_by_id=self.app_user_id
        )
        self.db.session.add(ra)
        self.db.session.flush()

        raf = NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=self.f1.id)
        self.db.session.add(raf)
        self.f1.risk_accepted = True
        self.f1.active = False

        # f2 is active and NOT in this RA
        self.f2.risk_accepted = True
        self.f2.active = False
        self.db.session.commit()

        # Attempt to call remove-finding on f2 (which is NOT in ra)
        resp = self.client.post(f"/risk-acceptances/{ra.id}/remove-finding/{self.f2.id}", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("is not part of this Risk Acceptance bundle", resp.get_data(as_text=True))

        # f2 must remain unchanged!
        f2 = self.db.session.get(NativeFinding, self.f2.id)
        self.assertTrue(f2.risk_accepted, "f2 status must not be modified by unauthorized remove")
        self.assertFalse(f2.active, "f2 active status must not be modified by unauthorized remove")

        # Calling remove-finding on f1 (which IS in ra) should succeed and reopen f1
        resp = self.client.post(f"/risk-acceptances/{ra.id}/remove-finding/{self.f1.id}", follow_redirects=True)
        self.assertIn("removed from Risk Acceptance", resp.get_data(as_text=True))

        f1 = self.db.session.get(NativeFinding, self.f1.id)
        self.assertFalse(f1.risk_accepted)
        self.assertTrue(f1.active)

    def test_remove_finding_from_fp_requires_junction_membership(self):
        self._login(self.maintainer_user)
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding

        fp = NativeFalsePositive(
            name="FP Test Bundle", justification="Test",
            owner_id=self.app_user_id, created_by_id=self.app_user_id
        )
        self.db.session.add(fp)
        self.db.session.flush()

        fpf = NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.f1.id)
        self.db.session.add(fpf)
        self.f1.false_p = True
        self.f1.active = False

        # f2 is NOT in this FP bundle
        self.f2.false_p = True
        self.f2.active = False
        self.db.session.commit()

        # Attempt to remove f2 from fp bundle
        resp = self.client.post(f"/false-positives/{fp.id}/remove-finding/{self.f2.id}", follow_redirects=True)
        self.assertIn("is not part of this False Positive bundle", resp.get_data(as_text=True))

        f2 = self.db.session.get(NativeFinding, self.f2.id)
        self.assertTrue(f2.false_p, "f2 must not be modified")
        self.assertFalse(f2.active, "f2 active flag must not be modified")

        # Now remove f1 (valid member)
        resp = self.client.post(f"/false-positives/{fp.id}/remove-finding/{self.f1.id}", follow_redirects=True)
        self.assertIn("removed from False Positive bundle", resp.get_data(as_text=True))

        self.db.session.expire_all()
        f1 = self.db.session.get(NativeFinding, self.f1.id)
        self.assertFalse(f1.false_p)
        self.assertTrue(f1.active)

    # -------------------------------------------------------------------------
    # 5. Çok-projeli FP bundle yetkilendirmesi
    # -------------------------------------------------------------------------

    def test_multi_project_fp_bundle_blocks_partial_privilege_user(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding

        # Create multi-project FP bundle containing f1 (proj1) and f_foreign (proj2)
        fp = NativeFalsePositive(name="Multi Project FP", justification="Multi test", owner_id=self.app_user_id, created_by_id=self.app_user_id)
        self.db.session.add(fp)
        self.db.session.flush()

        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.f1.id))
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.f_foreign.id))
        self.db.session.commit()

        # maintainer_user is maintainer on proj1, but only viewer on proj2
        self._login(self.maintainer_user)

        # Attempt to delete the multi-project bundle
        resp = self.client.post(f"/false-positives/{fp.id}/delete", follow_redirects=True)
        self.assertIn("Access denied: insufficient privileges on all projects covered by this bundle", resp.get_data(as_text=True))

        # Bundle must still exist
        bundle = self.db.session.get(NativeFalsePositive, fp.id)
        self.assertIsNotNone(bundle, "Multi-project bundle must not be deleted by partial-privilege user")

    def test_multi_project_fp_bundle_allows_admin_delete(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding

        # Create multi-project FP bundle containing f1 (proj1) and f_foreign (proj2)
        fp = NativeFalsePositive(name="Multi Project FP Admin", justification="Multi test", owner_id=self.app_user_id, created_by_id=self.app_user_id)
        self.db.session.add(fp)
        self.db.session.flush()

        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.f1.id))
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.f_foreign.id))
        self.db.session.commit()

        # Admin can delete it
        self._login(self.admin)
        resp = self.client.post(f"/false-positives/{fp.id}/delete", follow_redirects=True)
        self.assertIn("withdrawn", resp.get_data(as_text=True))
        bundle = self.db.session.get(NativeFalsePositive, fp.id)
        self.assertIsNotNone(bundle)
        self.assertIsNotNone(bundle.retired_at)

    # -------------------------------------------------------------------------
    # 6. Manuel finding (new_finding) sahte environment_id doğrulaması
    # -------------------------------------------------------------------------

    def test_new_finding_rejects_foreign_environment_id(self):
        self._login(self.dev_user)
        from models.native import NativeFinding

        # dev_user is developer on proj1.
        # Try to post new finding to /product/proj1/finding/new, but pass environment_id of proj2 (env2)
        resp = self.client.post(f"/product/{self.proj1.id}/finding/new", data={
            "title": "Hacked Finding",
            "severity": "High",
            "description": "Exploit attempt",
            "environment_id": str(self.env2.id), # foreign environment!
        }, follow_redirects=True)

        # SELECTOR-STD-01 P10 (A19): the picker's set is asked first; an Environment of another Project is a 403
        self.assertEqual(resp.status_code, 403)

        hacked = self.db.session.query(NativeFinding).filter_by(title="Hacked Finding").first()
        self.assertIsNone(hacked, "Finding must not be created with mismatched environment_id")

    def test_new_finding_succeeds_with_valid_environment_id(self):
        self._login(self.dev_user)
        from models.native import NativeFinding

        resp = self.client.post(f"/product/{self.proj1.id}/finding/new", data={
            "title": "Valid Manual Finding",
            "severity": "Medium",
            "description": "Legitimate manual finding",
            "environment_id": str(self.env1.id), # valid environment for proj1
        }, follow_redirects=True)

        self.assertIn("Finding created successfully", resp.get_data(as_text=True))
        created = self.db.session.query(NativeFinding).filter_by(title="Valid Manual Finding").first()
        self.assertIsNotNone(created)
        self.assertEqual(created.severity, "Medium")


if __name__ == "__main__":
    unittest.main()
