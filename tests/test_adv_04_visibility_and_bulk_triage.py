"""
tests/test_adv_04_visibility_and_bulk_triage.py — Tests for ADV-04 verdict visibility & bulk triage.

Verifies:
1. Finding page renders Advisory Package Identity card with package mismatch, advisory link, and sibling relocation link.
2. Finding page renders warning when advisory package is not present in the same test.
3. Finding page renders undecided / no local advisory without recommending false positive.
4. Workbench filters and preset ('advisory_mismatch' / advisory_verdict='mismatch') return matching findings.
5. Bulk FP triage marks findings false positive via mark_false_positive, records human_action on NativeFindingAdvisoryVerdict, and audits.
6. Bulk FP triage rejects Maven findings with a clear error and does not mutate them (PyPI-only guard).
7. Unauthorized user without developer privileges is rejected atomically with the Access denied message.
8. Single finding triage endpoint (/finding/<id>/advisory-verdict/triage) handles agree and disagree.
"""

import json
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch
from werkzeug.datastructures import MultiDict

from app import create_app
from models import db, User
from models.dashboard import ScheduledJobClaim, AuditLog
from models.native import (
    NativeFinding,
    NativeTest,
    NativeEnvironment,
    NativeProject,
    NativeProduct,
    NativeScanTool,
    NativeAdvisoryIntel,
    NativeFindingAdvisoryVerdict,
    NativeAppUser,
    NativeProjectMember,
)
from routes.dashboard import read_finding_filters
from services.advisory_verdict_service import (
    evaluate_single_finding,
    recompute_advisory_verdicts,
)
from services.migration_service import run_migrations
from tests import pg_support


class TestAdvisoryVerdictVisibilityAndBulkTriage(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)

            # Seed users
            dev = User(id="dev_user", name="Developer User", email="dev@example.com")
            dev.role = "user"
            db.session.add(dev)

            outsider = User(id="outsider_user", name="Outsider User", email="outsider@example.com")
            outsider.role = "user"
            db.session.add(outsider)

            admin = User(id="admin_user", name="Admin User", email="admin@example.com")
            admin.role = "admin"
            db.session.add(admin)

            db.session.flush()

            for u in (dev, outsider, admin):
                db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
            db.session.flush()

            cls.developer_id = "dev_user"
            cls.outsider_id = "outsider_user"
            cls.admin_id = "admin_user"

            # Seed hierarchy
            cls.product = NativeProduct(name="Test-Portfolio-ADV04")
            db.session.add(cls.product)
            db.session.flush()

            cls.project = NativeProject(name="test-project-adv04", prod_type_id=cls.product.id)
            db.session.add(cls.project)
            db.session.flush()

            # Assign developer access to cls.project
            db.session.add(NativeProjectMember(product_id=cls.project.id, user_id=cls.developer_id, access_level="developer"))

            cls.env = NativeEnvironment(name="Production", product_id=cls.project.id)
            db.session.add(cls.env)
            db.session.flush()

            cls.scan_tool = NativeScanTool(name="Trivy-ADV04")
            db.session.add(cls.scan_tool)
            db.session.flush()

            cls.test = NativeTest(
                title="SCA Scan",
                environment_id=cls.env.id,
                scan_tool_id=cls.scan_tool.id,
                scan_date=date.today(),
            )
            db.session.add(cls.test)
            db.session.commit()
            cls.test_id = cls.test.id
            cls.project_id = cls.project.id
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.developer = db.session.get(User, self.developer_id)
        self.outsider = db.session.get(User, self.outsider_id)
        self.admin = db.session.get(User, self.admin_id)

    def tearDown(self):
        db.session.rollback()
        try:
            from sqlalchemy import text
            db.session.execute(text("DELETE FROM n_note"))
            db.session.execute(text("DELETE FROM n_finding_advisory_verdict"))
            db.session.execute(text("DELETE FROM n_false_positive_finding"))
            db.session.execute(text("DELETE FROM n_false_positive"))
            db.session.execute(text("DELETE FROM n_finding_lifecycle_event"))
            db.session.execute(text("DELETE FROM n_finding_observation"))
            db.session.execute(text("DELETE FROM n_no_fix_auto_ra"))
            db.session.execute(text("DELETE FROM n_review_case"))
            db.session.execute(text("DELETE FROM n_risk_acceptance_finding"))
            db.session.execute(text("DELETE FROM finding_classification"))
            db.session.execute(text("DELETE FROM issue_link"))
            db.session.execute(text("DELETE FROM ai_review_job"))
            db.session.execute(text("DELETE FROM ai_review"))
            db.session.execute(text("DELETE FROM n_finding"))
            db.session.execute(text("DELETE FROM n_advisory_intel"))
            db.session.execute(text("DELETE FROM scheduled_job_claim"))
            db.session.execute(text("DELETE FROM audit_log"))
            db.session.commit()
        except Exception as e:
            import logging
            logging.getLogger().warning(f"Error during tearDown cleanup: {e}")
            db.session.rollback()
        finally:
            db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        user_id = getattr(user, 'id', user)
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user_id)
            sess["_fresh"] = True

    def _create_finding(self, component_name, component_version, cve, file_path='requirements.txt', test_id=None):
        f = NativeFinding(
            title=f"Vulnerability in {component_name}",
            severity='High',
            active=True,
            mitigated=None,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            component_name=component_name,
            component_version=component_version,
            cve=cve,
            file_path=file_path,
            test_id=test_id or self.test_id,
            date=date.today(),
        )
        db.session.add(f)
        db.session.flush()
        return f

    def _create_advisory(self, advisory_id, cve, ecosystem, package_name):
        existing = db.session.query(NativeAdvisoryIntel).filter_by(
            advisory_id=advisory_id, cve=cve, ecosystem=ecosystem, package_name=package_name
        ).first()
        if existing:
            return existing
        a = NativeAdvisoryIntel(
            advisory_id=advisory_id,
            cve=cve,
            ecosystem=ecosystem,
            package_name=package_name,
            source='osv',
        )
        db.session.add(a)
        db.session.flush()
        return a

    # -------------------------------------------------------------------------
    # 1. Finding page tests
    # -------------------------------------------------------------------------

    def test_finding_details_renders_advisory_verdict_block_without_ai_review(self):
        """A finding with no AI review must render the deterministic Advisory Package Identity block."""
        # Target finding: langchain-text-splitters
        f_target = self._create_finding('langchain-text-splitters', '0.0.1', 'CVE-2026-44843')
        # Sibling in same test: langchain-core
        f_sibling = self._create_finding('langchain-core', '0.3.80', 'CVE-2026-44843')
        # Advisory names langchain-core
        self._create_advisory('GHSA-pjwx-r37v-7724', 'CVE-2026-44843', 'pypi', 'langchain-core')
        db.session.commit()

        # Recompute verdicts
        recompute_advisory_verdicts(session=db.session)

        self._login_as(self.developer)
        res = self.client.get(f"/finding/{f_target.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')

        # Must contain advisory card
        self.assertIn("Advisory Package Identity", html)
        self.assertIn("Package Mismatch", html)
        self.assertIn("GHSA-pjwx-r37v-7724", html)
        self.assertIn("langchain-core", html)
        self.assertIn("langchain-text-splitters", html)
        # Sibling relocation link
        self.assertIn(f"/finding/{f_sibling.id}", html)

    def test_finding_details_shows_warning_when_sibling_not_in_test(self):
        """When the advisory package is not in the test, a warning must be displayed."""
        f_proxy = self._create_finding('litellm-proxy-extras', '1.0.0', 'CVE-2024-9999')
        self._create_advisory('GHSA-litellm-vuln', 'CVE-2024-9999', 'pypi', 'litellm')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        self._login_as(self.developer)
        res = self.client.get(f"/finding/{f_proxy.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')

        self.assertIn("Advisory Package Identity", html)
        self.assertIn("Package Mismatch", html)
        self.assertIn("The advisory's package is not in this test; the scanner may never have seen it", html)

    def test_finding_details_undecided_and_no_local_advisory(self):
        """No local advisory or undecided status must state no decision without proposing FP."""
        f_unknown = self._create_finding('custom-pkg', '1.0.0', 'CVE-2099-0001')
        db.session.commit()

        self._login_as(self.developer)
        res = self.client.get(f"/finding/{f_unknown.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')

        self.assertIn("No Local Advisory", html)
        self.assertIn("No deterministic false positive is suggested", html)

    # -------------------------------------------------------------------------
    # 2. Workbench filters & Presets
    # -------------------------------------------------------------------------

    def test_workbench_filters_and_preset_filter_by_advisory_mismatch(self):
        """read_finding_filters with preset='advisory_mismatch' or advisory_verdict='mismatch' matches correctly."""
        # 1 match finding
        f_match = self._create_finding('requests', '2.25.0', 'CVE-2023-32681')
        self._create_advisory('GHSA-j8r2-6x86-q33q', 'CVE-2023-32681', 'pypi', 'requests')

        # 1 mismatch finding
        f_mismatch = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        findings_service = self.app.config.get('FINDINGS_SERVICE') or self.app.config['DOJO_SERVICE']

        # Query via preset
        filters_preset = read_finding_filters(MultiDict({'preset': 'advisory_mismatch'}), self.developer)
        self.assertEqual(filters_preset['advisory_verdict'], 'mismatch')
        results, total = findings_service.get_all_findings(return_total=True, **filters_preset)
        self.assertEqual(total, 1)
        self.assertEqual(results[0]['id'], f_mismatch.id)

        # Query via explicit advisory_verdict
        filters_verdict = read_finding_filters(MultiDict({'advisory_verdict': 'mismatch'}), self.developer)
        results2, total2 = findings_service.get_all_findings(return_total=True, **filters_verdict)
        self.assertEqual(total2, 1)
        self.assertEqual(results2[0]['id'], f_mismatch.id)

        # Query match
        filters_match = read_finding_filters(MultiDict({'advisory_verdict': 'match'}), self.developer)
        results3, total3 = findings_service.get_all_findings(return_total=True, **filters_match)
        self.assertEqual(total3, 1)
        self.assertEqual(results3[0]['id'], f_match.id)

    # -------------------------------------------------------------------------
    # 3. Bulk triage & actions
    # -------------------------------------------------------------------------

    def test_bulk_action_false_positive_with_advisory_verdict(self):
        """Bulk FP on PyPI mismatch findings marks them FP, records human_action, and audits."""
        f1 = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')

        f2 = self._create_finding('langchain-text-splitters', '0.0.1', 'CVE-2026-44843')
        self._create_advisory('GHSA-cve-2026-44843', 'CVE-2026-44843', 'pypi', 'langchain-core')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        self._login_as(self.developer)
        res = self.client.post('/projects/bulk', data={
            'action': 'false_p',
            'finding_ids': json.dumps([f1.id, f2.id]),
            'note': 'Component name misattributed by scanner',
            'project_id': str(self.project_id),
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        # Check findings are closed as false positive
        db.session.expire_all()
        refreshed_f1 = db.session.get(NativeFinding, f1.id)
        refreshed_f2 = db.session.get(NativeFinding, f2.id)
        self.assertTrue(refreshed_f1.false_p)
        self.assertFalse(refreshed_f1.active)
        self.assertTrue(refreshed_f2.false_p)
        self.assertFalse(refreshed_f2.active)

        # Check human action is recorded on NativeFindingAdvisoryVerdict
        v1 = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f1.id).first()
        v2 = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f2.id).first()
        self.assertEqual(v1.human_action, 'dismiss_fp')
        self.assertEqual(v1.human_action_notes, 'Component name misattributed by scanner')
        self.assertEqual(v2.human_action, 'dismiss_fp')
        self.assertEqual(v2.human_action_notes, 'Component name misattributed by scanner')

        # Check audit log entries
        audits = db.session.query(AuditLog).filter(
            AuditLog.action == 'mark_false_positive'
        ).all()
        audit_fids = {a.target_id for a in audits}
        self.assertIn(str(f1.id), audit_fids)
        self.assertIn(str(f2.id), audit_fids)

    def test_bulk_action_rejects_maven_finding_in_advisory_triage(self):
        """Bulk FP must reject Maven findings when advisory triage is indicated (PyPI-only guard)."""
        f_pypi = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229', file_path='requirements.txt')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')

        f_maven = self._create_finding('org.apache.commons:commons-lang3', '3.12.0', 'CVE-2021-9999', file_path='pom.xml')
        self._create_advisory('GHSA-maven-diff', 'CVE-2021-9999', 'maven', 'io.netty:netty-codec-dns')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        self._login_as(self.developer)
        res = self.client.post('/projects/bulk', data={
            'action': 'false_p',
            'finding_ids': json.dumps([f_pypi.id, f_maven.id]),
            'note': 'Bulk false positive attempt',
            'advisory_triage': '1',
            'project_id': str(self.project_id),
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        # Neither finding should be mutated
        db.session.expire_all()
        refreshed_pypi = db.session.get(NativeFinding, f_pypi.id)
        refreshed_maven = db.session.get(NativeFinding, f_maven.id)
        self.assertFalse(refreshed_pypi.false_p)
        self.assertTrue(refreshed_pypi.active)
        self.assertFalse(refreshed_maven.false_p)
        self.assertTrue(refreshed_maven.active)

    def test_bulk_action_unauthorized_user_is_rejected_without_changes(self):
        """Rejected atomically, with the message, per the Lifecycle-01 bulk contract.

        A bare 403 used to be asserted here; it dropped the flashed reason and broke
        tests/test_lifecycle_01_mutation_authorization.py, the accepted contract.
        """
        f = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        db.session.commit()

        # Login as outsider (has no membership in self.project)
        self._login_as(self.outsider)
        res = self.client.post('/projects/bulk', data={
            'action': 'false_p',
            'finding_ids': json.dumps([f.id]),
            'note': 'Unauthorized bulk FP',
            'project_id': str(self.project_id),
        }, follow_redirects=True)
        self.assertIn('Access denied', res.get_data(as_text=True))
        db.session.expire_all()
        refreshed = db.session.get(NativeFinding, f.id)
        self.assertFalse(refreshed.false_p)
        self.assertTrue(refreshed.active)

    # -------------------------------------------------------------------------
    # 4. Single finding triage route
    # -------------------------------------------------------------------------

    def test_single_finding_agree_is_atomic_with_its_decision_and_audit(self):
        """If the audit row cannot be written, the finding is not FP and no decision is recorded.

        The FP and the decision used to be two commits with a best-effort audit, so
        a failure after the first left a false positive that ADV-06's precision
        measurement never saw.
        """
        f = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        self._login_as(self.developer)

        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            res = self.client.post(f'/finding/{f.id}/advisory-verdict/triage', data={
                'action': 'agree', 'notes': 'Confirmed mismatch',
            }, follow_redirects=True)

        self.assertIn('could not be saved', res.get_data(as_text=True))
        db.session.expire_all()
        self.assertFalse(db.session.get(NativeFinding, f.id).false_p)
        verdict = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f.id).one()
        self.assertIsNone(verdict.human_action)

    def test_single_finding_decision_is_audited_as_the_person(self):
        f = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        self._login_as(self.developer)

        self.client.post(f'/finding/{f.id}/advisory-verdict/triage',
                         data={'action': 'disagree', 'notes': 'Relevant after all'})

        row = db.session.query(AuditLog).filter_by(action='advisory_verdict_disagree').one()
        self.assertEqual(row.actor_type, 'human')
        self.assertEqual(row.user_id, self.developer.id)

    def test_single_finding_advisory_triage_agree_and_disagree(self):
        """Single finding triage route handles 'agree' (marks FP) and 'disagree' (keeps active)."""
        f_agree = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')

        f_disagree = self._create_finding('langchain-text-splitters', '0.0.1', 'CVE-2026-44843')
        self._create_advisory('GHSA-cve-2026-44843', 'CVE-2026-44843', 'pypi', 'langchain-core')
        db.session.commit()

        recompute_advisory_verdicts(session=db.session)

        self._login_as(self.developer)

        # 1. Agree
        res1 = self.client.post(f'/finding/{f_agree.id}/advisory-verdict/triage', data={
            'action': 'agree',
            'notes': 'Confirmed mismatch via advisory verification',
        }, follow_redirects=True)
        self.assertEqual(res1.status_code, 200)

        db.session.expire_all()
        refreshed_agree = db.session.get(NativeFinding, f_agree.id)
        self.assertTrue(refreshed_agree.false_p)
        self.assertFalse(refreshed_agree.active)

        v_agree = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f_agree.id).first()
        self.assertEqual(v_agree.human_action, 'dismiss_fp')
        self.assertEqual(v_agree.human_action_notes, 'Confirmed mismatch via advisory verification')

        # 2. Disagree
        res2 = self.client.post(f'/finding/{f_disagree.id}/advisory-verdict/triage', data={
            'action': 'disagree',
            'notes': 'Vulnerability confirmed relevant despite package naming difference',
        }, follow_redirects=True)
        self.assertEqual(res2.status_code, 200)

        db.session.expire_all()
        refreshed_disagree = db.session.get(NativeFinding, f_disagree.id)
        self.assertFalse(refreshed_disagree.false_p)
        self.assertTrue(refreshed_disagree.active)

        v_disagree = db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f_disagree.id).first()
        self.assertEqual(v_disagree.human_action, 'disagree')
        self.assertEqual(v_disagree.human_action_notes, 'Vulnerability confirmed relevant despite package naming difference')

    # -------------------------------------------------------------------------
    # Human decision from the page (ADV-04 rework, 2026-09-26). ADV-06 measures
    # precision from these records, and before this the page offered no way to
    # record a disagreement at all.
    # -------------------------------------------------------------------------

    def _mismatch_finding(self):
        f = self._create_finding('langchain-postgres', '0.0.1', 'CVE-2023-46229')
        self._create_advisory('GHSA-cve-2023-46229', 'CVE-2023-46229', 'pypi', 'langchain')
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        return f

    def _match_finding(self):
        f = self._create_finding('langchain-core', '0.3.80', 'CVE-2026-44843')
        self._create_advisory('GHSA-pjwx-r37v-7724', 'CVE-2026-44843', 'pypi', 'langchain-core')
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        return f

    def _switch_user(self, user):
        self._login_as(user)

    def _verdict(self, finding_id):
        db.session.expire_all()
        return db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding_id).one()

    def test_page_offers_agree_and_disagree_on_an_undecided_mismatch(self):
        f = self._mismatch_finding()
        self._login_as(self.developer)
        html = self.client.get(f'/finding/{f.id}').get_data(as_text=True)
        # FP-DECISION-CARD-01: an undecided mismatch is decided on the decision card; "This check is wrong" posts the
        # disagreement to the triage route.
        self.assertNotIn('id="advisoryTriageForm"', html)
        self.assertIn('id="fpDecisionForm"', html)
        self.assertIn(f'formaction="/finding/{f.id}/advisory-verdict/triage"', html)
        self.assertIn('value="false_positive"', html)
        self.assertIn('value="disagree"', html)

    def test_viewer_sees_no_form_and_cannot_post_a_decision(self):
        viewer = User(id="viewer_adv04", name="Viewer", email="viewer-adv04@example.com")
        viewer.role = "user"
        db.session.add(viewer)
        db.session.add(NativeAppUser(email=viewer.email, first_name="Viewer", last_name="", username=viewer.id))
        db.session.add(NativeProjectMember(product_id=self.project_id, user_id=viewer.id, access_level="viewer"))
        f = self._mismatch_finding()
        self._switch_user(viewer)

        page = self.client.get(f'/finding/{f.id}')
        self.assertEqual(page.status_code, 200)
        self.assertNotIn('id="advisoryTriageForm"', page.get_data(as_text=True))

        self.client.post(f'/finding/{f.id}/advisory-verdict/triage',
                         data={'action': 'disagree', 'notes': 'not a viewer decision'})
        self.assertIsNone(self._verdict(f.id).human_action)

    def test_a_match_verdict_cannot_be_triaged_as_a_mismatch(self):
        """Agreeing on a match used to close it as an 'Advisory Mismatch FP'."""
        f = self._match_finding()
        self.assertEqual(self._verdict(f.id).verdict, 'match')
        self._login_as(self.developer)

        self.assertNotIn('id="advisoryTriageForm"', self.client.get(f'/finding/{f.id}').get_data(as_text=True))
        self.client.post(f'/finding/{f.id}/advisory-verdict/triage',
                         data={'action': 'agree', 'notes': 'should not apply'})
        db.session.expire_all()
        self.assertFalse(db.session.get(NativeFinding, f.id).false_p)
        self.assertIsNone(self._verdict(f.id).human_action)

    def test_the_first_decision_stands_and_is_shown(self):
        f = self._mismatch_finding()
        self._login_as(self.developer)
        self.client.post(f'/finding/{f.id}/advisory-verdict/triage',
                         data={'action': 'disagree', 'notes': 'The advisory package is shaded in here'})
        self.client.post(f'/finding/{f.id}/advisory-verdict/triage',
                         data={'action': 'agree', 'notes': 'changed my mind'})

        verdict = self._verdict(f.id)
        self.assertEqual(verdict.human_action, 'disagree')
        self.assertFalse(db.session.get(NativeFinding, f.id).false_p)
        html = self.client.get(f'/finding/{f.id}').get_data(as_text=True)
        self.assertIn('id="advisoryHumanDecision"', html)
        self.assertNotIn('id="advisoryTriageForm"', html)

    def test_disagree_without_a_reason_records_nothing(self):
        f = self._mismatch_finding()
        self._login_as(self.developer)
        self.client.post(f'/finding/{f.id}/advisory-verdict/triage', data={'action': 'disagree', 'notes': '  '})
        self.assertIsNone(self._verdict(f.id).human_action)

    @patch('services.ai_review_service.should_trigger_ai_review', return_value=False)
    def test_false_positive_from_the_modal_records_agreement_on_a_mismatch(self, _ai):
        f = self._mismatch_finding()
        self._login_as(self.developer)
        self.client.post(f'/finding/{f.id}/false-positive', data={'justification': 'Wrong package entirely'})

        db.session.expire_all()
        self.assertTrue(db.session.get(NativeFinding, f.id).false_p)
        verdict = self._verdict(f.id)
        self.assertEqual(verdict.human_action, 'dismiss_fp')
        self.assertEqual(verdict.human_action_notes, 'Wrong package entirely')
        self.assertEqual(verdict.human_action_by_id, self.developer_id)

    @patch('services.ai_review_service.should_trigger_ai_review', return_value=False)
    def test_false_positive_on_a_match_records_no_mismatch_decision(self, _ai):
        """A person marking a match FP says nothing about mismatch precision."""
        f = self._match_finding()
        self._login_as(self.developer)
        self.client.post(f'/finding/{f.id}/false-positive', data={'justification': 'Not reachable'})

        db.session.expire_all()
        self.assertTrue(db.session.get(NativeFinding, f.id).false_p)
        self.assertIsNone(self._verdict(f.id).human_action)

    @patch('services.ai_review_service.should_trigger_ai_review', return_value=False)
    def test_false_positive_from_the_row_quick_action_records_agreement(self, _ai):
        f = self._mismatch_finding()
        self._login_as(self.developer)
        res = self.client.post(f'/finding/{f.id}/status',
                               data={'type': 'false_p', 'value': 'true', 'note': 'Quick FP from the queue'},
                               headers={'X-Requested-With': 'XMLHttpRequest'})
        self.assertTrue(res.get_json()['success'])

        db.session.expire_all()
        self.assertTrue(db.session.get(NativeFinding, f.id).false_p)
        self.assertEqual(self._verdict(f.id).human_action, 'dismiss_fp')

    def test_a_package_named_by_two_advisories_is_listed_once(self):
        f = self._create_finding('litellm-enterprise', '0.1.0', 'CVE-2026-49468')
        self._create_advisory('GHSA-46cm-pfwv-cgf8', 'CVE-2026-49468', 'pypi', 'litellm')
        self._create_advisory('PYSEC-2026-387', 'CVE-2026-49468', 'pypi', 'litellm')
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        self._login_as(self.developer)
        html = self.client.get(f'/finding/{f.id}').get_data(as_text=True)
        self.assertIn('Package Mismatch', html)
        self.assertNotIn('litellm, litellm', html)
