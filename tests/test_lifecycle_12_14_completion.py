"""Behavioral completion tests. All provider and registry work is mocked."""
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from test_lifecycle_12_durable_ai_review_jobs import _DurableJobsBase


class AutoFPFenceTest(_DurableJobsBase):
    def _setup_job(self):
        from models.dashboard import AIReview
        from services import ai_review_jobs as jobs
        f = self._finding()
        review = AIReview(finding_id=f.id, status_type='AUTO_TRIAGE',
                          user_email='system@test.local', user_name='Test bot',
                          verdict='flagged', assessment='false_positive',
                          confidence=.99, reason_code='advisory_package_mismatch',
                          reasoning='authoritative mismatch')
        self.db.session.add(review)
        self.db.session.commit()
        job, _ = jobs.enqueue(self.db.session, finding_id=f.id, flow='AUTO_TRIAGE',
                              review_id=review.id, evidence_fingerprint=jobs.evidence_fingerprint(f))
        owner = jobs.claim_job(self.db.session, job.id)
        return f, review, job, owner

    def _apply(self, f, review, job, owner):
        from services.ai_review_service import _maybe_auto_apply_false_positive
        with patch('services.ai_review_service.get_auto_fp_gate_status', return_value={'eligible': True}), \
             patch('utils.async_sync.trigger_finding_sync'):
            return _maybe_auto_apply_false_positive(self.app, self.app.config['DOJO_SERVICE'],
                                                    f, review, job_id=job.id, job_owner=owner)

    def test_live_job_applies_fp(self):
        f, review, job, owner = self._setup_job()
        self.assertTrue(self._apply(f, review, job, owner))
        self.db.session.refresh(f)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)

    def test_reclaimed_job_cannot_apply_fp(self):
        f, review, job, owner = self._setup_job()
        job.lease_owner = 'new-worker'
        self.db.session.commit()
        self.assertFalse(self._apply(f, review, job, owner))
        self.db.session.refresh(f)
        self.assertFalse(f.false_p)

    def test_expired_job_cannot_apply_fp(self):
        f, review, job, owner = self._setup_job()
        job.lease_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
        self.db.session.commit()
        self.assertFalse(self._apply(f, review, job, owner))

    def test_changed_evidence_cannot_apply_fp(self):
        f, review, job, owner = self._setup_job()
        f.component_version = 'new evidence'
        self.db.session.commit()
        self.assertFalse(self._apply(f, review, job, owner))

    def test_new_human_decision_cannot_be_overwritten_even_if_gate_is_eligible(self):
        f, review, job, owner = self._setup_job()
        f.active = False
        f.risk_accepted = True
        self.db.session.commit()
        self.assertFalse(self._apply(f, review, job, owner))
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.false_p)

    def test_superseded_job_cannot_apply_fp(self):
        f, review, job, owner = self._setup_job()
        job.status = 'superseded'
        self.db.session.commit()
        self.assertFalse(self._apply(f, review, job, owner))

    def test_audit_failure_rolls_back_fp_and_bundle(self):
        from models.native import NativeFalsePositiveFinding
        from models.dashboard import AuditLog
        f, review, job, owner = self._setup_job()
        add = self.db.session.add
        def fail_audit(obj, *args, **kwargs):
            if isinstance(obj, AuditLog) and obj.action == 'ai_false_positive_auto_applied':
                raise RuntimeError('audit unavailable')
            return add(obj, *args, **kwargs)
        with patch.object(self.db.session, 'add', side_effect=fail_audit):
            self.assertFalse(self._apply(f, review, job, owner))
        self.db.session.refresh(f)
        self.assertTrue(f.active)
        self.assertFalse(f.false_p)
        self.assertEqual(self.db.session.query(NativeFalsePositiveFinding).count(), 0)

    def test_the_audit_row_names_the_bot_and_carries_no_address(self):
        """SEC-08: the row was built by hand with a fixed `127.0.0.1` and no actor; a system job has no client address."""
        from models.dashboard import AuditLog
        f, review, job, owner = self._setup_job()
        self.assertTrue(self._apply(f, review, job, owner))
        row = (self.db.session.query(AuditLog)
               .filter_by(action='ai_false_positive_auto_applied', target_id=str(f.id)).one())
        self.assertIsNone(row.ip_address)
        self.assertEqual(row.actor_type, 'system')
        self.assertEqual(row.user_name, 'AI Review Bot')
        self.assertEqual(row.user_role, 'system')
        self.assertEqual(row.target_type, 'finding')

    def test_an_audit_row_that_cannot_be_built_rolls_back_the_fp(self):
        """The decision and its audit row commit together: no FP without its row."""
        from models.native import NativeFalsePositiveFinding
        from models.dashboard import AuditLog
        from utils import audit
        f, review, job, owner = self._setup_job()
        real_build = audit.build_audit_entry

        def fail_for_the_auto_fp_row(action, *args, **kwargs):
            if action == 'ai_false_positive_auto_applied':
                raise RuntimeError('audit unavailable')
            return real_build(action, *args, **kwargs)
        with patch('utils.audit.build_audit_entry', side_effect=fail_for_the_auto_fp_row):
            self.assertFalse(self._apply(f, review, job, owner))
        self.db.session.refresh(f)
        self.assertTrue(f.active)
        self.assertFalse(f.false_p)
        self.assertEqual(self.db.session.query(NativeFalsePositiveFinding).count(), 0)
        self.assertEqual(self.db.session.query(AuditLog)
                         .filter_by(action='ai_false_positive_auto_applied').count(), 0)

    def test_dispatch_carries_claim_identity(self):
        from services.ai_review_service import _run_auto_triage_job
        f, review, job, owner = self._setup_job()
        with patch('services.ai_review_service._review_one_batch_finding', return_value='success') as run:
            _run_auto_triage_job(self.app, job)
        self.assertEqual(run.call_args.kwargs['job_id'], job.id)
        self.assertEqual(run.call_args.kwargs['job_owner'], owner)


class LegacyRevalidationTest(_DurableJobsBase):
    def test_unknown_retries_then_hands_off_without_changing_finding(self):
        from models.native import NativeNoFixAutoRA, NativeReviewCase
        from services import no_fix_auto_ra_service as svc
        f = self._finding()
        row = NativeNoFixAutoRA(finding_id=f.id, ecosystem='pypi', package_name='demo',
                                installed_version='1', status='active')
        self.db.session.add(row)
        self.db.session.commit()

        from services.registry_clients import RegistryCheckResult
        # Exercise the actual checker, its claim, classifier and commits. Only
        # eligibility and outbound registry I/O are mocked; no CVE means the
        # real classifier must return unknown rather than invent evidence.
        with patch.object(svc, 'is_no_fix_eligible', return_value=(True, '', None)), \
             patch.object(svc, '_registry_check_spec', return_value=('test', [], None)), \
             patch.object(svc, '_run_registry_check_spec',
                          return_value=RegistryCheckResult(ok=True, latest_version=None)):
            for i in range(svc._LEGACY_REVALIDATION_MAX_PASSES):
                self.assertEqual(len(svc.legacy_rows_needing_revalidation(self.db.session)), 1)
                result = svc.revalidate_legacy_rows(self.db.session, self.app.config['DOJO_SERVICE'])
                self.assertEqual(result['settled'], 0)
        self.assertEqual(result['escalated'], 1)
        self.assertEqual(svc.legacy_rows_needing_revalidation(self.db.session), [])
        case = self.db.session.query(NativeReviewCase).one()
        self.assertEqual(case.finding_id, f.id)
        self.assertIsNotNone(case.due_date)
        self.db.session.refresh(f)
        self.assertTrue(f.active)


class BranchPolicyTest(unittest.TestCase):
    def _classify(self, policy):
        from services.no_fix_outcome import classify
        advisory = {'lookup_status': 'found', 'package_match': True,
                    'fetched_at': datetime.now(timezone.utc).isoformat(),
                    'affected_packages': [{'ecosystem': 'pip', 'name': 'demo',
                        'vulnerable_version_range': '>=1.0, <2.0', 'first_patched_version': '2.0'}]}
        return classify(registry_result=SimpleNamespace(ok=True, latest_version='2.0'),
                        advisory=advisory, ecosystem='pypi', package_name='demo',
                        installed_version='1.0', publication_check=lambda _: True,
                        branch_policy=policy)

    def test_unknown_support_is_explicit_not_a_compatibility_promise(self):
        outcome, _, evidence = self._classify('advisory_scoped')
        self.assertEqual(outcome, 'confirmed_fix_available')
        self.assertEqual(evidence['vendor_branch_support'], 'unknown')
        self.assertEqual(evidence['upgrade_compatibility'], 'requires_manual_review')

    def test_cross_line_patch_requires_review_under_backport_policy(self):
        self.assertEqual(self._classify('same_release_line')[0], 'newer_release_needs_review')

    def test_manual_and_invalid_policies_do_not_confirm_fix(self):
        self.assertEqual(self._classify('manual')[0], 'newer_release_needs_review')
        self.assertEqual(self._classify('typo')[0], 'unknown')
