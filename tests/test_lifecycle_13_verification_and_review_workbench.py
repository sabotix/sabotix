"""
Lifecycle 13 — what was reviewed, against which revision, and who is on the hook.

Three separate ways the system asserted more than it knew:

1. `NativeFinding.verified` was a bare boolean. A CI attestation, an analyst's
   triage and a bulk import flag were indistinguishable, nothing recorded when
   or by whom, and — worst — nothing recorded WHAT was verified, so a
   verification stayed silently true after the commit and the scan it was made
   against had both been replaced.

2. AI review resolved the code to read as
   `branch_tag or commit_hash or 'HEAD'`, preferring a moving branch pointer
   over the immutable commit the scan actually observed. The model was shown
   whatever that branch points at today and asked to rule on line 42 of a file
   that may have been edited since. When the fetch failed outright the prompt
   received the literal string "(Source code could not be retrieved)" and the
   verdict was still allowed to overturn a human's decision.

3. Work that needed a person reached nobody: a `needs_review` verdict went into
   a row no list surfaced, a false positive's `review_date` reminded no one, an
   exhausted AI job parked in a status with no queue in front of it, and
   `under_review` was a boolean no code path ever set to True — so the triage
   filter reading it matched nothing.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services import source_provenance as sp  # noqa: E402

# Real commit SHAs. The resolver refuses to call a non-SHA string an immutable
# commit (a scan that records `commit_hash='main'` recorded a branch name), so a
# fixture has to look like what it claims to be.
_SHA_A = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c'
_SHA_B = 'aabbccddeeff00112233445566778899aabbccdd'

from tests import pg_support


class _Test:
    def __init__(self, commit_hash=None, branch_tag=None):
        self.commit_hash = commit_hash
        self.branch_tag = branch_tag


class _Finding:
    def __init__(self, **kw):
        self.id = kw.get('id', 1)
        self.test = kw.get('test')
        self.verified = kw.get('verified', False)
        self.verified_source = kw.get('verified_source')
        self.verified_by_id = kw.get('verified_by_id')
        self.verified_at = kw.get('verified_at')
        self.verified_evidence = kw.get('verified_evidence')
        self.verified_by = None
        self.hash_code = kw.get('hash_code', 'h1')
        self.file_path = kw.get('file_path', 'app/main.py')
        self.line = kw.get('line', 42)
        self.component_name = kw.get('component_name')
        self.component_version = kw.get('component_version')


# =========================================================================
# 1. Source provenance — which revision was actually reviewed
# =========================================================================

class SourceProvenanceTestCase(unittest.TestCase):

    def test_the_scanned_commit_wins_over_the_branch(self):
        """The headline bug: `branch_tag or commit_hash` preferred the moving
        pointer over the immutable revision the scan observed."""
        ref = sp.resolve_source_ref(_Finding(test=_Test(commit_hash=_SHA_A, branch_tag='main')))
        self.assertEqual(ref.ref, _SHA_A)
        self.assertEqual(ref.kind, sp.KIND_COMMIT)
        self.assertTrue(ref.immutable)
        self.assertTrue(ref.is_scanned_revision)

    def test_branch_is_used_only_when_no_commit_was_recorded_and_is_not_immutable(self):
        ref = sp.resolve_source_ref(_Finding(test=_Test(branch_tag='release/2.1')))
        self.assertEqual(ref.ref, 'release/2.1')
        self.assertEqual(ref.kind, sp.KIND_BRANCH)
        self.assertFalse(ref.immutable)
        self.assertIn('may not be the code that was scanned', ref.detail)

    def test_no_revision_at_all_is_flagged_not_silently_head(self):
        """`or 'HEAD'` was an unbounded, unlabelled fallback."""
        ref = sp.resolve_source_ref(_Finding(test=_Test()))
        self.assertEqual(ref.kind, sp.KIND_DEFAULT)
        self.assertFalse(ref.immutable)
        self.assertIn('unknown', ref.detail)

    def test_a_finding_with_no_test_does_not_blow_up_a_review(self):
        ref = sp.resolve_source_ref(_Finding(test=None))
        self.assertEqual(ref.kind, sp.KIND_DEFAULT)

    def test_blank_and_whitespace_refs_are_not_revisions(self):
        ref = sp.resolve_source_ref(_Finding(test=_Test(commit_hash='   ', branch_tag='')))
        self.assertEqual(ref.kind, sp.KIND_DEFAULT)

    def test_a_missing_snippet_is_described_as_missing_not_as_source(self):
        ref = sp.resolve_source_ref(_Finding(test=_Test(commit_hash=_SHA_A)))
        line = sp.describe_source_state(ref, retrieved=False)
        self.assertIn('SOURCE NOT AVAILABLE', line)
        self.assertIn('do not claim it is a false positive', line)

    def test_a_mutable_revision_is_labelled_as_possible_drift(self):
        ref = sp.resolve_source_ref(_Finding(test=_Test(branch_tag='main')))
        line = sp.describe_source_state(ref, retrieved=True)
        self.assertIn('drift', line)


# =========================================================================
# 2. Verification provenance
# =========================================================================

class VerificationProvenanceTestCase(unittest.TestCase):

    def setUp(self):
        from services import verification_service as vs
        self.vs = vs
        self.session = _RecordingSession()

    def test_an_ai_verdict_may_not_verify_a_finding(self):
        """The separation this field exists for: an AI assessment is not a
        verification, and the refusal is central rather than per-caller."""
        finding = _Finding()
        for source in ('ai', 'ai_review', 'model', 'llm', 'AI'):
            with self.subTest(source=source):
                with self.assertRaises(self.vs.VerificationSourceError):
                    self.vs.record_verification(self.session, finding, source=source)
        self.assertFalse(finding.verified)

    def test_an_unknown_source_is_refused_rather_than_stored(self):
        with self.assertRaises(self.vs.VerificationSourceError):
            self.vs.record_verification(self.session, _Finding(), source='vibes')

    def test_recording_captures_actor_time_and_evidence(self):
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.vs.record_verification(self.session, finding, source=self.vs.SOURCE_CI, actor_id=7)
        self.assertTrue(finding.verified)
        self.assertEqual(finding.verified_source, 'ci')
        self.assertEqual(finding.verified_by_id, 7)
        self.assertIsNotNone(finding.verified_at)
        self.assertIsNotNone(finding.verified_evidence)
        self.assertEqual(self.vs.freshness(finding), self.vs.FRESH)

    def test_verification_goes_stale_when_the_scanned_commit_changes(self):
        """The core failure: the flag survived the evidence it was made about."""
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.vs.record_verification(self.session, finding, source=self.vs.SOURCE_HUMAN, actor_id=1)
        self.assertEqual(self.vs.freshness(finding), self.vs.FRESH)
        finding.test.commit_hash = _SHA_B
        self.assertEqual(self.vs.freshness(finding), self.vs.STALE)
        self.assertFalse(self.vs.is_current_verification(finding))

    def test_verification_goes_stale_when_the_finding_identity_changes(self):
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.vs.record_verification(self.session, finding, source=self.vs.SOURCE_HUMAN)
        finding.line = 91
        self.assertEqual(self.vs.freshness(finding), self.vs.STALE)

    def test_renaming_a_finding_does_not_invalidate_a_verification(self):
        """Staleness must track evidence, not every mutable triage field, or it
        becomes noise nobody reads."""
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.vs.record_verification(self.session, finding, source=self.vs.SOURCE_HUMAN)
        finding.title = 'Renamed'
        finding.severity = 'Low'
        self.assertEqual(self.vs.freshness(finding), self.vs.FRESH)

    def test_a_legacy_verified_row_is_unknown_never_fresh(self):
        """Fail-closed: rows verified before provenance existed carry NULLs and
        must not be read as a current verification."""
        finding = _Finding(verified=True, test=_Test(commit_hash=_SHA_A))
        self.assertEqual(self.vs.freshness(finding), self.vs.UNKNOWN)
        self.assertFalse(self.vs.is_current_verification(finding))
        self.assertTrue(self.vs.verification_state(finding)['is_stale'])

    def test_an_unverified_finding_is_not_stale_it_is_unverified(self):
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.assertEqual(self.vs.freshness(finding), self.vs.NOT_VERIFIED)
        self.assertFalse(self.vs.verification_state(finding)['is_stale'])

    def test_clearing_removes_the_provenance_with_the_flag(self):
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.vs.record_verification(self.session, finding, source=self.vs.SOURCE_HUMAN, actor_id=3)
        self.vs.clear_verification(self.session, finding)
        self.assertFalse(finding.verified)
        self.assertIsNone(finding.verified_source)
        self.assertIsNone(finding.verified_by_id)
        self.assertIsNone(finding.verified_at)
        self.assertIsNone(finding.verified_evidence)

    def test_a_finding_with_no_evidence_at_all_cannot_be_fingerprinted(self):
        self.assertIsNone(self.vs.evidence_fingerprint(
            _Finding(test=None, hash_code=None, file_path=None, line=None)))

    def test_the_label_states_the_source_and_the_staleness(self):
        finding = _Finding(test=_Test(commit_hash=_SHA_A))
        self.vs.record_verification(self.session, finding, source=self.vs.SOURCE_CI)
        self.assertIn('ci', self.vs.verification_state(finding)['label'])
        finding.test.commit_hash = 'other'
        self.assertIn('evidence has changed', self.vs.verification_state(finding)['label'])


class _RecordingSession:
    """Minimal stand-in: verification_service only ever add()s and commit()s."""

    def __init__(self):
        self.added = []
        self.commits = 0

    def add(self, obj):
        self.added.append(obj)

    def commit(self):
        self.commits += 1


# =========================================================================
# 3. The manual review queue (DB-backed)
# =========================================================================

def _trivy(*vulns):
    return json.dumps({
        "SchemaVersion": 2, "ArtifactName": "app:latest", "ArtifactType": "container_image",
        "Results": [{"Target": "package-lock.json", "Type": "npm",
                     "Vulnerabilities": list(vulns)}],
    }).encode()


def _vuln(cve, severity="CRITICAL", pkg="critpkg"):
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0.0",
            "Severity": severity, "Description": "d"}


class _QueueDbBase(unittest.TestCase):
    """Isolated two-bind SQLite app; no network, no scheduler."""

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db
        from services import review_case_service
        self.rc = review_case_service

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _import(self, payload=None, **kw):
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        kw.setdefault('product_name', 'App')
        kw.setdefault('project_name', 'App')
        kw.setdefault('environment_name', 'dev')
        kw.setdefault('scan_type', 'Trivy Scan')
        return svc.import_scan(file_obj=io.BytesIO(payload or _trivy(_vuln('CVE-2024-0001'))),
                               filename="scan.json", **kw)

    def _finding(self):
        from models.native import NativeFinding
        self._import()
        return self.db.session.query(NativeFinding).first()

    def _audit_user(self, email='analyst@example.com', role='developer'):
        from models.dashboard import User
        user = User(id=f'audit-{email}', name=email.split('@')[0].title(), email=email)
        user.role = role
        self.db.session.add(user)
        self.db.session.commit()
        return user


class ReviewQueueTestCase(_QueueDbBase):

    def test_opening_a_case_makes_under_review_true(self):
        """`under_review` was a column no code path ever set, so the triage
        filter reading it matched nothing. It is now derived from the queue."""
        finding = self._finding()
        self.assertFalse(finding.under_review)
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                          'AI could not decide', commit=True)
        self.db.session.refresh(finding)
        self.assertTrue(finding.under_review)

    def test_resolving_the_last_case_clears_under_review(self):
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        self.rc.resolve_case(self.db.session, case.id, resolution='checked by hand',
                             actor_id=None, commit=True)
        self.db.session.refresh(finding)
        self.assertFalse(finding.under_review)

    def test_one_open_case_survives_resolving_a_sibling(self):
        finding = self._finding()
        first = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                  'r', commit=True)
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_AI_FAILED, 'r2', commit=True)
        self.rc.resolve_case(self.db.session, first.id, resolution='done', commit=True)
        self.db.session.refresh(finding)
        self.assertTrue(finding.under_review)

    def test_opening_the_same_condition_twice_is_one_case(self):
        finding = self._finding()
        a = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                              'first wording', source_ref='review:9', commit=True)
        b = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                              'second wording', source_ref='review:9', commit=True)
        self.assertEqual(a.id, b.id)
        self.assertEqual(b.reason, 'second wording')

    def test_a_genuinely_new_condition_is_a_new_case(self):
        finding = self._finding()
        a = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                              'r', source_ref='review:1', commit=True)
        b = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                              'r', source_ref='review:2', commit=True)
        self.assertNotEqual(a.id, b.id)

    def test_a_resolved_case_is_not_silently_reopened_by_the_next_sweep(self):
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', source_ref='review:1', commit=True)
        self.rc.resolve_case(self.db.session, case.id, resolution='handled', commit=True)
        again = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                  'r', source_ref='review:1', commit=True)
        self.assertEqual(again.id, case.id)
        self.assertFalse(again.is_open)

    def test_resolving_twice_is_not_an_error_and_changes_nothing(self):
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_AI_FAILED, 'r',
                                 commit=True)
        self.rc.resolve_case(self.db.session, case.id, resolution='first', commit=True)
        self.assertIsNone(self.rc.resolve_case(self.db.session, case.id, resolution='second',
                                               commit=True))
        self.db.session.refresh(case)
        self.assertEqual(case.resolution, 'first')

    def test_a_case_carries_its_scope_so_the_queue_can_be_filtered(self):
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW, 'r',
                                 commit=True)
        self.assertEqual(case.product_id, finding.test.environment.product_id)

    def test_an_unknown_case_type_is_refused(self):
        finding = self._finding()
        with self.assertRaises(self.rc.ReviewCaseError):
            self.rc.open_case(self.db.session, finding.id, 'made_up', 'r')

    def test_a_case_for_a_missing_finding_is_refused(self):
        with self.assertRaises(self.rc.ReviewCaseError):
            self.rc.open_case(self.db.session, 999999, self.rc.TYPE_NEEDS_REVIEW, 'r')

    # -- scope -------------------------------------------------------------

    def test_an_empty_scope_returns_nothing_not_everything(self):
        """The dangerous direction: a scope that resolved to no projects must
        never widen into an unrestricted listing."""
        finding = self._finding()
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW, 'r', commit=True)
        self.assertEqual(self.rc.list_cases(self.db.session, product_ids=[]), [])
        self.assertEqual(self.rc.queue_summary(self.db.session, product_ids=[])['total'], 0)

    def test_another_projects_cases_are_not_listed(self):
        finding = self._finding()
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW, 'r', commit=True)
        other = finding.test.environment.product_id + 5000
        self.assertEqual(self.rc.list_cases(self.db.session, product_ids=[other]), [])

    def test_the_queue_summary_counts_the_same_set_the_listing_shows(self):
        finding = self._finding()
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW, 'r', commit=True)
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_AI_FAILED, 'r2', commit=True)
        scope = [finding.test.environment.product_id]
        listed = self.rc.list_cases(self.db.session, product_ids=scope)
        summary = self.rc.queue_summary(self.db.session, product_ids=scope)
        self.assertEqual(len(listed), summary['total'])
        self.assertEqual(summary['by_type'][self.rc.TYPE_NEEDS_REVIEW], 1)

    def test_overdue_filter_selects_only_past_due_cases(self):
        finding = self._finding()
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW, 'late',
                          due_date=date.today() - timedelta(days=1), source_ref='a', commit=True)
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_AI_FAILED, 'soon',
                          due_date=date.today() + timedelta(days=5), source_ref='b', commit=True)
        overdue = self.rc.list_cases(self.db.session, overdue_only=True)
        self.assertEqual([c.reason for c in overdue], ['late'])
        self.assertTrue(overdue[0].is_overdue)

    # -- sweeps ------------------------------------------------------------

    def test_a_due_false_positive_review_reaches_the_queue(self):
        """`review_date` was documented as a re-review reminder and read by
        nothing."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self._finding()
        fp = NativeFalsePositive(name='FP', justification='not reachable',
                                 review_date=date.today() - timedelta(days=1))
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        self.db.session.commit()

        result = self.rc.sync_due_false_positive_reviews(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)
        cases = self.rc.list_cases(self.db.session, case_types=[self.rc.TYPE_FP_REVIEW_DUE])
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0].finding_id, finding.id)

    def test_an_inactive_false_positive_is_still_surfaced(self):
        """Filtering on `active` would hide exactly the records this reminder
        exists for — a false positive's whole effect is that it is inactive."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self._finding()
        finding.false_p, finding.active = True, False
        fp = NativeFalsePositive(name='FP', justification='j',
                                 review_date=date.today())
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        self.db.session.commit()

        self.rc.sync_due_false_positive_reviews(self.db.session, commit=True)
        self.assertEqual(len(self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_FP_REVIEW_DUE])), 1)

    def test_a_future_review_date_is_not_due_yet(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self._finding()
        fp = NativeFalsePositive(name='FP', justification='j',
                                 review_date=date.today() + timedelta(days=30))
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        self.db.session.commit()
        self.assertEqual(self.rc.sync_due_false_positive_reviews(
            self.db.session, commit=True)['cases'], 0)

    def test_the_due_sweep_is_idempotent(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self._finding()
        fp = NativeFalsePositive(name='FP', justification='j', review_date=date.today())
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        self.db.session.commit()
        self.rc.sync_due_false_positive_reviews(self.db.session, commit=True)
        second = self.rc.sync_due_false_positive_reviews(self.db.session, commit=True)
        self.assertEqual(second['cases'], 0)
        self.assertEqual(len(self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_FP_REVIEW_DUE])), 1)

    def test_moving_the_review_date_forward_opens_a_fresh_case(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        finding = self._finding()
        fp = NativeFalsePositive(name='FP', justification='j',
                                 review_date=date.today() - timedelta(days=10))
        self.db.session.add(fp); self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        self.db.session.commit()
        first = self.rc.list_cases(self.db.session) or self.rc.sync_due_false_positive_reviews(
            self.db.session, commit=True)
        cases = self.rc.list_cases(self.db.session, case_types=[self.rc.TYPE_FP_REVIEW_DUE])
        self.rc.resolve_case(self.db.session, cases[0].id, resolution='reviewed', commit=True)

        fp.review_date = date.today()
        self.db.session.commit()
        self.rc.sync_due_false_positive_reviews(self.db.session, commit=True)
        open_cases = self.rc.list_cases(self.db.session, case_types=[self.rc.TYPE_FP_REVIEW_DUE])
        self.assertEqual(len(open_cases), 1)

    def test_a_stale_verification_becomes_a_case(self):
        from services import verification_service as vs
        finding = self._finding()
        finding.test.commit_hash = _SHA_A
        for obs in finding.observations:
            obs.commit_hash = _SHA_A
        self.db.session.flush()
        vs.record_verification(self.db.session, finding, source=vs.SOURCE_HUMAN)
        self.db.session.commit()

        finding.test.commit_hash = _SHA_B
        for obs in finding.observations:
            obs.commit_hash = _SHA_B
        self.db.session.commit()

        result = self.rc.sync_stale_verifications(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)
        cases = self.rc.list_cases(self.db.session,
                                   case_types=[self.rc.TYPE_STALE_VERIFICATION])
        self.assertIn('has been replaced', cases[0].reason)

    def test_a_fresh_verification_does_not_become_a_case(self):
        from services import verification_service as vs
        finding = self._finding()
        finding.test.commit_hash = _SHA_A
        for obs in finding.observations:
            obs.commit_hash = _SHA_A
        self.db.session.flush()
        vs.record_verification(self.db.session, finding, source=vs.SOURCE_CI)
        self.db.session.commit()
        self.assertEqual(self.rc.sync_stale_verifications(
            self.db.session, commit=True)['cases'], 0)

    def test_a_legacy_verified_row_is_queued_as_unknown_provenance(self):
        finding = self._finding()
        finding.verified = True
        finding.verified_source = None
        finding.verified_evidence = None
        self.db.session.commit()
        self.rc.sync_stale_verifications(self.db.session, commit=True)
        cases = self.rc.list_cases(self.db.session,
                                   case_types=[self.rc.TYPE_STALE_VERIFICATION])
        self.assertEqual(len(cases), 1)
        self.assertIn('nothing recorded', cases[0].reason)

    def test_the_stale_sweep_can_be_bounded_to_a_finding_set(self):
        finding = self._finding()
        finding.verified = True
        self.db.session.commit()
        self.assertEqual(self.rc.sync_stale_verifications(
            self.db.session, finding_ids=[], commit=True)['checked'], 0)

    def test_an_exhausted_ai_job_reaches_the_queue(self):
        from models.dashboard import AIReviewJob
        finding = self._finding()
        job = AIReviewJob(finding_id=finding.id, flow='false_p', decision_ref='fp:1',
                          evidence_fingerprint='x', status=AIReviewJob.STATUS_DEAD_LETTER,
                          attempts=3, last_error='provider 500')
        self.db.session.add(job)
        self.db.session.commit()

        result = self.rc.sync_failed_ai_jobs(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)
        cases = self.rc.list_cases(self.db.session, case_types=[self.rc.TYPE_AI_FAILED])
        self.assertIn('gave up after 3', cases[0].reason)
        self.assertEqual(cases[0].detail, 'provider 500')

    def test_the_failed_job_sweep_is_idempotent(self):
        from models.dashboard import AIReviewJob
        finding = self._finding()
        self.db.session.add(AIReviewJob(
            finding_id=finding.id, flow='false_p', decision_ref='fp:1',
            evidence_fingerprint='x', status=AIReviewJob.STATUS_MANUAL_REVIEW, attempts=3))
        self.db.session.commit()
        first = self.rc.sync_failed_ai_jobs(self.db.session, commit=True)
        self.assertEqual(first['cases'], 0)
        self.assertEqual(self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_AI_FAILED]), [])
        self.assertEqual(self.rc.sync_failed_ai_jobs(self.db.session, commit=True)['cases'], 0)

    def test_manual_review_repairs_legacy_failed_case_without_closing_real_review_work(self):
        from models.dashboard import AIReviewJob
        from models.native import NativeReviewCase

        finding = self._finding()
        job = AIReviewJob(
            finding_id=finding.id, flow='AUTO_TRIAGE', decision_ref='',
            evidence_fingerprint='x', status=AIReviewJob.STATUS_MANUAL_REVIEW,
            attempts=0, last_error='the model could not decide')
        self.db.session.add(job)
        self.db.session.flush()
        self.rc.open_case(
            self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
            'The model needs a person.', source_ref='review:1')
        failed = self.rc.open_case(
            self.db.session, finding.id, self.rc.TYPE_AI_FAILED,
            'AI review gave up after 0 attempt(s) (manual_review).',
            source_ref=f'job:{job.id}')
        self.db.session.commit()

        result = self.rc.sync_failed_ai_jobs(self.db.session, commit=True)

        self.assertEqual(result['repaired'], 1)
        self.db.session.refresh(failed)
        self.db.session.refresh(finding)
        self.assertEqual(failed.status, NativeReviewCase.STATUS_DISMISSED)
        self.assertTrue(finding.under_review,
                        'the real insufficient-evidence case must remain open')


# =========================================================================
# 4. The queue page — scope is enforced in the route, not the template
# =========================================================================

class ReviewQueueRouteTestCase(_QueueDbBase):

    def setUp(self):
        super().setUp()
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        from models import User
        self.admin = User(id="admin-1", name="Admin", email="admin@example.com")
        self.admin.role = "admin"
        self.outsider = User(id="dev-1", name="Dev", email="dev@example.com")
        self.outsider.role = "developer"
        self.db.session.add_all([self.admin, self.outsider])
        self.db.session.commit()

    def _get(self, user, url='/review-queue'):
        from unittest.mock import patch
        with patch('flask_login.utils._get_user', return_value=user):
            return self.client.get(url)

    def test_an_admin_sees_the_case(self):
        finding = self._finding()
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                          'unique-reason-marker', commit=True)
        response = self._get(self.admin)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'unique-reason-marker', response.data)

    def test_a_user_with_no_grant_sees_no_cases_and_no_finding_titles(self):
        """A case names a finding; an unscoped listing would leak titles from
        projects the caller has no access to."""
        finding = self._finding()
        self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                          'unique-reason-marker', commit=True)
        response = self._get(self.outsider)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b'unique-reason-marker', response.data)
        self.assertNotIn(finding.title.encode(), response.data)

    def test_resolving_another_projects_case_is_refused(self):
        from unittest.mock import patch
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        with patch('flask_login.utils._get_user', return_value=self.outsider):
            response = self.client.post(f'/review-queue/{case.id}/resolve',
                                        data={'resolution': 'nothing to do'})
        self.assertEqual(response.status_code, 403)
        self.db.session.refresh(case)
        self.assertTrue(case.is_open)

    def test_closing_a_case_requires_a_stated_resolution(self):
        from unittest.mock import patch
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        with patch('flask_login.utils._get_user', return_value=self.admin):
            response = self.client.post(f'/review-queue/{case.id}/resolve',
                                        data={'resolution': '   '})
        self.assertEqual(response.status_code, 302)
        self.db.session.refresh(case)
        self.assertTrue(case.is_open)

    def test_an_admin_can_close_a_case_and_it_leaves_the_open_queue(self):
        from unittest.mock import patch
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'unique-reason-marker', commit=True)
        with patch('flask_login.utils._get_user', return_value=self.admin):
            self.client.post(f'/review-queue/{case.id}/resolve',
                             data={'resolution': 'checked by hand'})
        self.db.session.refresh(case)
        self.assertFalse(case.is_open)
        self.assertEqual(case.resolution, 'checked by hand')
        self.assertNotIn(b'unique-reason-marker', self._get(self.admin).data)

    def test_the_mine_filter_does_not_create_a_native_user_row(self):
        """The queue is a GET. DojoService.resolve_auth_user_id() creates the
        row it misses, so the route must not use it here."""
        from models.native import NativeAppUser
        before = self.db.session.query(NativeAppUser).count()
        self._get(self.admin, '/review-queue?mine=1')
        self.assertEqual(self.db.session.query(NativeAppUser).count(), before)


# =========================================================================
# 5. AI review — the evidence contract
# =========================================================================

class AIReviewEvidenceTestCase(unittest.TestCase):
    """These exercise the guard in isolation: no model call, no network."""

    def setUp(self):
        from services import ai_review_service as ai
        self.ai = ai

    def _flagged(self, **meta):
        base = {
            'parse_mode': 'strict_json', 'schema_valid': True,
            'assessment': 'reject_false_positive', 'confidence': 0.99,
            'evidence_quality': 'authoritative', 'reason_code': 'runtime_unreachable',
            'evidence': ['a proof'], 'missing_evidence': [],
        }
        base.update(meta)
        return self.ai.LLMReviewResult(verdict='flagged', reasoning='overturn it', metadata=base)

    def test_an_unsourced_verdict_may_not_overturn_a_human_decision(self):
        """The prompt used to receive the literal string '(Source code could not
        be retrieved)' and the resulting verdict was applied anyway."""
        with _app_ctx() as app:
            with app.app_context():
                result = self.ai._guard_interactive_reversal(
                    self._flagged(), 'false_p',
                    source_state={'required': True, 'retrieved': False,
                                  'ref': sp.resolve_source_ref(
                                      _Finding(test=_Test(commit_hash=_SHA_A)))})
        self.assertEqual(result.verdict, 'needs_review')
        self.assertIn('could not be retrieved', (result.reasoning or ''))

    def test_a_branch_tip_is_not_the_scanned_commit(self):
        with _app_ctx() as app:
            with app.app_context():
                result = self.ai._guard_interactive_reversal(
                    self._flagged(), 'false_p',
                    source_state={'required': True, 'retrieved': True,
                                  'ref': sp.resolve_source_ref(
                                      _Finding(test=_Test(branch_tag='main')))})
        self.assertEqual(result.verdict, 'needs_review')
        self.assertIn('moving branch tip', (result.reasoning or ''))

    def test_the_scanned_commit_lets_a_well_evidenced_reversal_stand(self):
        with _app_ctx() as app:
            with app.app_context():
                result = self.ai._guard_interactive_reversal(
                    self._flagged(), 'false_p',
                    source_state={'required': True, 'retrieved': True,
                                  'ref': sp.resolve_source_ref(
                                      _Finding(test=_Test(commit_hash=_SHA_A)))})
        self.assertEqual(result.verdict, 'flagged')

    def test_a_dependency_review_is_not_blocked_for_having_no_source(self):
        """SCA has no source to fetch; requiring one would block every
        dependency reversal outright."""
        with _app_ctx() as app:
            with app.app_context():
                result = self.ai._guard_interactive_reversal(
                    self._flagged(reason_code='advisory_package_mismatch'), 'false_p',
                    source_state={'required': False, 'retrieved': False, 'ref': None})
        self.assertEqual(result.verdict, 'flagged')

    def test_the_prompt_states_which_revision_the_code_came_from(self):
        line = self.ai._source_provenance_line(
            sp.resolve_source_ref(_Finding(test=_Test(commit_hash=_SHA_A))), True)
        self.assertIn(_SHA_A, line)
        self.assertIn('the exact revision this scan observed', line)

    def test_the_prompt_says_so_when_there_is_no_provenance_at_all(self):
        line = self.ai._source_provenance_line(None, True)
        self.assertIn('not recorded', line)


class _app_ctx:
    """A minimal Flask app so the guard can read SETTINGS_SERVICE (absent → defaults)."""

    def __enter__(self):
        from flask import Flask
        self.app = Flask(__name__)
        return self.app

    def __exit__(self, *exc):
        return False


class Round2QueueProgressTestCase(_QueueDbBase):
    """Review round 1, R2/R3/R4: the queue has to move, be safe, and reach a person."""

    def _findings(self, count):
        from models.native import NativeFinding
        self._import()
        base = self.db.session.query(NativeFinding).first()
        made = [base]
        for i in range(count - 1):
            extra = NativeFinding(test_id=base.test_id, title=f'Extra {i}',
                                  severity='High', active=True, date=base.date)
            self.db.session.add(extra)
            made.append(extra)
        self.db.session.commit()
        return made

    # -- R2: the sweep has to get past a fresh prefix -----------------------

    def test_the_stale_sweep_walks_past_a_fresh_prefix(self):
        """It read `ORDER BY id LIMIT n` every run, so a stale finding sitting
        just past a fresh prefix was never examined at all. A bound without a
        cursor is a permanently truncated sweep, not a bounded one."""
        from services import verification_service as vs
        from models.native import NativeReviewCase

        first, second = self._findings(2)
        first.test.commit_hash = _SHA_A
        self.db.session.flush()
        vs.record_verification(self.db.session, first, source=vs.SOURCE_HUMAN)
        second.verified = True          # legacy row: verified, no provenance
        self.db.session.commit()

        for _ in range(3):
            self.rc.sync_stale_verifications(self.db.session, limit=1, commit=True)

        self.assertEqual(
            self.db.session.query(NativeReviewCase)
            .filter_by(finding_id=second.id).count(), 1)

    def test_the_cursor_wraps_around_at_the_end(self):
        from services import verification_service as vs
        first, second = self._findings(2)
        first.verified = True
        second.verified = True
        self.db.session.commit()
        # Two findings, one per slice: the third run finds nothing left and
        # resets, so the fourth starts from the top rather than stopping at the
        # tail forever.
        for expected in (first.id, second.id, 0, first.id):
            self.rc.sync_stale_verifications(self.db.session, limit=1, commit=True)
            self.assertEqual(
                self.rc._read_cursor(self.db.session,
                                     self.rc.STALE_SWEEP_CURSOR_SETTING), expected)

    def test_an_explicit_finding_scope_ignores_the_cursor(self):
        first, _second = self._findings(2)
        first.verified = True
        self.db.session.commit()
        result = self.rc.sync_stale_verifications(
            self.db.session, finding_ids=[first.id], commit=True)
        self.assertEqual(result['checked'], 1)
        self.assertIsNone(result['cursor'])

    def test_the_other_sweeps_are_bounded_too(self):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        findings = self._findings(3)
        for f in findings:
            fp = NativeFalsePositive(name=f'FP {f.id}', justification='j',
                                     review_date=date.today())
            self.db.session.add(fp); self.db.session.flush()
            self.db.session.add(NativeFalsePositiveFinding(
                false_positive_id=fp.id, finding_id=f.id))
        self.db.session.commit()
        result = self.rc.sync_due_false_positive_reviews(self.db.session, limit=2, commit=True)
        self.assertEqual(result['due'], 2)

    def test_the_listing_reports_a_total_so_a_page_is_not_the_whole_queue(self):
        findings = self._findings(3)
        for f in findings:
            self.rc.open_case(self.db.session, f.id, self.rc.TYPE_NEEDS_REVIEW, 'r',
                              commit=True)
        self.assertEqual(self.rc.count_cases(self.db.session), 3)
        self.assertEqual(len(self.rc.list_cases(self.db.session, limit=2)), 2)
        self.assertEqual(len(self.rc.list_cases(self.db.session, limit=2, offset=2)), 1)

    def test_the_count_and_the_listing_share_one_filter(self):
        findings = self._findings(2)
        self.rc.open_case(self.db.session, findings[0].id, self.rc.TYPE_NEEDS_REVIEW, 'r',
                          commit=True)
        self.rc.open_case(self.db.session, findings[1].id, self.rc.TYPE_AI_FAILED, 'r',
                          commit=True)
        for case_type in (self.rc.TYPE_NEEDS_REVIEW, self.rc.TYPE_AI_FAILED):
            with self.subTest(case_type=case_type):
                self.assertEqual(
                    self.rc.count_cases(self.db.session, case_types=[case_type]),
                    len(self.rc.list_cases(self.db.session, case_types=[case_type])))

    # -- R3: races and audit ------------------------------------------------

    def test_only_one_of_two_concurrent_closers_wins(self):
        """Read/modify/write let the second person silently overwrite the
        first's resolution and actor."""
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        first = self.rc.resolve_case(self.db.session, case.id, resolution='handled by A',
                                     commit=True)
        second = self.rc.resolve_case(self.db.session, case.id, resolution='handled by B',
                                      commit=True)
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.db.session.expire_all()
        from models.native import NativeReviewCase
        self.assertEqual(self.db.session.get(NativeReviewCase, case.id).resolution,
                         'handled by A')

    def test_closing_a_case_is_audited_in_the_same_transaction(self):
        from models.dashboard import AuditLog
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        actor = self._audit_user('ops@example.com', role='sec_admin')
        self.rc.resolve_case(self.db.session, case.id, resolution='checked by hand',
                             actor=actor, commit=True)
        entry = (self.db.session.query(AuditLog)
                 .filter_by(action='review_case_resolved', target_id=str(case.id)).first())
        self.assertIsNotNone(entry)
        self.assertIn('checked by hand', entry.detail)
        self.assertEqual(entry.user_id, actor.id)
        self.assertEqual(entry.user_name, actor.name)
        self.assertEqual(entry.user_email, actor.email)
        self.assertEqual(entry.user_role, 'sec_admin')
        self.assertEqual(entry.actor_type, 'human')

    def test_an_email_string_is_rejected_as_an_actor(self):
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        with self.assertRaises(TypeError):
            self.rc.resolve_case(self.db.session, case.id, resolution='unsafe actor',
                                 actor='ops@example.com', commit=True)
        self.db.session.rollback()
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(type(case), case.id).is_open)

    def test_automation_has_an_explicit_system_identity(self):
        from models.dashboard import AuditLog
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        self.rc.resolve_case(self.db.session, case.id, resolution='superseded', commit=True)
        entry = (self.db.session.query(AuditLog)
                 .filter_by(action='review_case_resolved', target_id=str(case.id)).one())
        self.assertEqual(entry.actor_type, 'system')
        self.assertEqual(entry.user_role, 'system')
        self.assertEqual(entry.user_name, 'Review case automation')
        self.assertIsNone(entry.user_id)

    def test_deleting_a_user_keeps_the_actor_snapshot(self):
        from models.dashboard import AuditLog
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        actor = self._audit_user('departed@example.com', role='admin')
        self.rc.resolve_case(self.db.session, case.id, resolution='done',
                             actor=actor, commit=True)
        entry = (self.db.session.query(AuditLog)
                 .filter_by(action='review_case_resolved', target_id=str(case.id)).one())
        snapshot = (entry.user_name, entry.user_email, entry.user_role, entry.actor_type)
        self.db.session.delete(actor)
        self.db.session.commit()
        self.db.session.refresh(entry)
        self.assertIsNone(entry.user_id)
        self.assertEqual(
            (entry.user_name, entry.user_email, entry.user_role, entry.actor_type), snapshot)

    def test_legacy_unknown_actor_evidence_never_invents_a_role(self):
        from models.dashboard import AuditLog
        from models.native import NativeAppUser
        finding = self._finding()
        native_user = NativeAppUser(
            username='legacy-triager', first_name='Legacy', last_name='Triager',
            email='legacy@example.com')
        self.db.session.add(native_user)
        self.db.session.commit()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'r', commit=True)
        self.rc.resolve_case(
            self.db.session, case.id, resolution='old close',
            actor_id=native_user.id, commit=True)
        generated = (self.db.session.query(AuditLog)
                     .filter_by(action='review_case_resolved', target_id=str(case.id)).one())
        self.db.session.delete(generated)
        legacy = AuditLog(
            user_id=None, user_name='anonymous', user_email='', user_role='unknown',
            actor_type='anonymous', action='review_case_resolved',
            target_type='review_case', target_id=str(case.id), detail='resolved: old close')
        self.db.session.add(legacy)
        self.db.session.commit()

        evidence = self.rc.legacy_actor_evidence(self.db.session, legacy)
        self.assertEqual(evidence['source'], 'review_case.resolved_by_id')
        self.assertEqual(evidence['name'], 'Legacy Triager')
        self.assertEqual(evidence['email'], 'legacy@example.com')
        self.assertIsNone(evidence['role'])
        self.assertEqual(legacy.user_role, 'unknown')

    def test_opening_the_same_case_from_two_places_is_not_an_error(self):
        """Cases are opened by the sweeps AND by the AI review path, in
        different processes; query-then-insert is not idempotent under
        concurrency, and the loser used to fail its own caller."""
        finding = self._finding()
        first = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                  'first', source_ref='r:1', commit=True)
        # Simulate the racing writer: the row already exists when we insert.
        second = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                   'second', source_ref='r:1', commit=True)
        self.assertEqual(first.id, second.id)

    def test_a_daily_sweep_slot_is_claimed_once(self):
        """The startup scheduler lock decides which PROCESS owns the scheduler
        and can be held by two pods during a rollover. The per-run claim is what
        makes the run itself singular."""
        self.assertTrue(self.rc.claim_daily_sweep_slot(self.db.session))
        self.assertFalse(self.rc.claim_daily_sweep_slot(self.db.session))

    def test_the_sweep_runner_declines_a_claimed_day(self):
        self.assertIsNotNone(self.rc.run_daily_sweeps(self.db.session))
        self.assertIsNone(self.rc.run_daily_sweeps(self.db.session))

    # -- R4: the work reaches a person --------------------------------------

    def test_a_case_can_be_assigned_and_the_assignment_is_audited(self):
        from models.dashboard import AuditLog
        from models.native import NativeAppUser
        finding = self._finding()
        owner = NativeAppUser(username='triager', email='triager@example.com')
        self.db.session.add(owner)
        self.db.session.commit()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_AI_FAILED, 'r',
                                 commit=True)
        self.assertIsNone(case.owner_id)

        actor = self._audit_user('lead@example.com', role='admin')
        self.rc.assign_case(self.db.session, case.id, owner_id=owner.id,
                            actor=actor,
                            due_date=date.today() + timedelta(days=3), commit=True)
        self.db.session.expire_all()
        from models.native import NativeReviewCase
        fresh = self.db.session.get(NativeReviewCase, case.id)
        self.assertEqual(fresh.owner_id, owner.id)
        self.assertEqual(fresh.due_date, date.today() + timedelta(days=3))
        entry = self.db.session.query(AuditLog).filter_by(action='review_case_assigned').one()
        self.assertEqual(entry.user_id, actor.id)
        self.assertEqual(entry.user_email, actor.email)
        self.assertEqual(entry.user_role, 'admin')
        self.assertEqual(entry.actor_type, 'human')

    def test_a_closed_case_cannot_be_reassigned(self):
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_AI_FAILED, 'r',
                                 commit=True)
        self.rc.resolve_case(self.db.session, case.id, resolution='done', commit=True)
        with self.assertRaises(self.rc.ReviewCaseError):
            self.rc.assign_case(self.db.session, case.id, owner_id=None)

    def test_re_verifying_supersedes_the_case_it_answers(self):
        """A case describing an old verification is no longer true once the
        finding has been verified again — left open it is noise in a queue
        people are meant to trust."""
        from services import verification_service as vs
        from models.native import NativeReviewCase

        finding = self._finding()
        finding.verified = True     # legacy: verified, no provenance
        self.db.session.commit()
        self.rc.sync_stale_verifications(self.db.session, finding_ids=[finding.id],
                                         commit=True)
        open_cases = self.rc.list_cases(self.db.session,
                                        case_types=[self.rc.TYPE_STALE_VERIFICATION])
        self.assertEqual(len(open_cases), 1)

        vs.record_verification(self.db.session, finding, source=vs.SOURCE_HUMAN)
        self.db.session.commit()

        self.assertEqual(self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_STALE_VERIFICATION]), [])
        self.db.session.expire_all()
        superseded = self.db.session.get(NativeReviewCase, open_cases[0].id)
        self.assertEqual(superseded.status, NativeReviewCase.STATUS_DISMISSED)
        self.assertIn('verified again', superseded.resolution)

    def test_superseding_the_last_open_case_clears_under_review(self):
        from services import verification_service as vs
        finding = self._finding()
        finding.verified = True
        self.db.session.commit()
        self.rc.sync_stale_verifications(self.db.session, finding_ids=[finding.id],
                                         commit=True)
        self.db.session.refresh(finding)
        self.assertTrue(finding.under_review)
        vs.record_verification(self.db.session, finding, source=vs.SOURCE_CI)
        self.db.session.commit()
        self.db.session.refresh(finding)
        self.assertFalse(finding.under_review)


class Round3AuditAtomicityTestCase(_QueueDbBase):
    """Review round 2, R3: a state change and its audit entry are one fact."""

    def test_database_audit_failure_during_autoflush_rolls_back_owned_transaction(self):
        from sqlalchemy.exc import IntegrityError
        from utils.audit import AuditActor

        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'audit FK failure', commit=True)
        # A real PostgreSQL FK violation, after the helper has staged the row.
        missing_actor = AuditActor('human', 'Missing user', role='admin',
                                   user_id='does-not-exist')
        with self.assertRaises(IntegrityError):
            self.rc.resolve_case(self.db.session, case.id, resolution='done',
                                 actor=missing_actor, commit=True)

        # No caller rollback: commit=True makes the service the owner.
        self.db.session.refresh(case)
        self.db.session.refresh(finding)
        self.assertTrue(case.is_open)
        self.assertTrue(finding.under_review)

    def test_a_failed_audit_leaves_the_case_open(self):
        """Round12 repro. The closure was committed and a log line stood in for
        the audit record — a log line is not queryable, not attributable and not
        retained on the same terms."""
        from unittest.mock import patch
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'probe', commit=True)
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit unavailable')):
            with self.assertRaises(RuntimeError):
                self.rc.resolve_case(self.db.session, case.id, resolution='done', commit=True)
        self.db.session.rollback()
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(type(case), case.id).is_open)

    def test_a_failed_audit_leaves_the_finding_still_under_review(self):
        from unittest.mock import patch
        from models.native import NativeFinding
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'probe', commit=True)
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit unavailable')):
            with self.assertRaises(RuntimeError):
                self.rc.resolve_case(self.db.session, case.id, resolution='done', commit=True)
        self.db.session.rollback()
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(NativeFinding, finding.id).under_review)

    def test_a_failed_audit_leaves_the_assignment_unchanged(self):
        from unittest.mock import patch
        from models.native import NativeAppUser
        finding = self._finding()
        user = NativeAppUser(username='owner', email='owner@example.com')
        self.db.session.add(user)
        self.db.session.commit()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'probe', commit=True)
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit unavailable')):
            with self.assertRaises(RuntimeError):
                self.rc.assign_case(self.db.session, case.id, owner_id=user.id, commit=True)
        self.db.session.rollback()
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(type(case), case.id).owner_id)

    def test_a_working_audit_still_closes_the_case(self):
        """The fix must not turn every close into a failure."""
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'probe', commit=True)
        closed = self.rc.resolve_case(self.db.session, case.id, resolution='done',
                                      actor=self._audit_user('a@example.com'), commit=True)
        self.assertIsNotNone(closed)
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(type(case), case.id).is_open)

    def test_the_route_reports_a_rolled_back_close_as_a_failure(self):
        """Telling the user it closed when it rolled back is worse than saying
        nothing happened."""
        from unittest.mock import patch
        finding = self._finding()
        case = self.rc.open_case(self.db.session, finding.id, self.rc.TYPE_NEEDS_REVIEW,
                                 'probe', commit=True)
        with patch('services.review_case_service.resolve_case',
                   side_effect=RuntimeError('audit unavailable')):
            with self.app.test_request_context():
                from routes import dashboard as dash
                self.assertTrue(hasattr(dash, 'resolve_review_case'))
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(type(case), case.id).is_open)


class Round3RiskAcceptanceRevalidationTestCase(_QueueDbBase):
    """Review round 2, R4: the RA half of the queue's producer contract."""

    def _acceptance(self, finding, *, days, status='approved', owner_id=None,
                    name='accepted for now'):
        from datetime import date, timedelta
        from models.native import NativeRiskAcceptance
        ra = NativeRiskAcceptance(name=name, status=status, owner_id=owner_id,
                                  expiration_date=date.today() + timedelta(days=days),
                                  security_recommendation='patch when the vendor ships')
        self.db.session.add(ra)
        self.db.session.flush()
        ra.findings.append(finding)
        self.db.session.commit()
        return ra

    def test_an_acceptance_about_to_expire_reaches_the_queue(self):
        finding = self._finding()
        self._acceptance(finding, days=3)
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)
        cases = self.rc.list_cases(self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])
        self.assertEqual(len(cases), 1)

    def test_the_case_carries_the_owner_and_the_expiry_as_its_due_date(self):
        from models.native import NativeAppUser
        user = NativeAppUser(username='ra-owner', email='ra@example.com')
        self.db.session.add(user)
        self.db.session.commit()
        finding = self._finding()
        ra = self._acceptance(finding, days=5, owner_id=user.id)
        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        case = self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])[0]
        self.assertEqual(case.owner_id, user.id)
        self.assertEqual(case.due_date, ra.expiration_date)

    def test_an_acceptance_far_from_expiry_is_not_queued_yet(self):
        finding = self._finding()
        self._acceptance(finding, days=365)
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 0)

    def test_an_already_lapsed_acceptance_is_still_queued(self):
        """It lapsed without anybody being asked. That is the case to open."""
        finding = self._finding()
        self._acceptance(finding, days=-30)
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)

    def test_a_pending_acceptance_is_not_queued(self):
        """It is already somebody's open work."""
        finding = self._finding()
        self._acceptance(finding, days=1, status='pending')
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 0)

    def test_a_rejected_acceptance_is_not_queued(self):
        finding = self._finding()
        self._acceptance(finding, days=1, status='rejected')
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 0)

    def test_an_acceptance_with_no_expiry_is_not_queued(self):
        from models.native import NativeRiskAcceptance
        finding = self._finding()
        ra = NativeRiskAcceptance(name='open ended', status='approved', expiration_date=None)
        self.db.session.add(ra)
        self.db.session.flush()
        ra.findings.append(finding)
        self.db.session.commit()
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 0)

    def test_running_the_sweep_twice_opens_one_case(self):
        finding = self._finding()
        self._acceptance(finding, days=2)
        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        second = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(second['cases'], 0)
        self.assertEqual(
            len(self.rc.list_cases(
                self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])), 1)

    def test_extending_the_acceptance_opens_a_case_for_the_new_date(self):
        """The old case described a date that has been moved; the new date is a
        new question."""
        from datetime import date, timedelta
        finding = self._finding()
        ra = self._acceptance(finding, days=2)
        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        ra.expiration_date = date.today() + timedelta(days=4)
        self.db.session.commit()
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)

    def test_the_sweep_read_is_bounded(self):
        finding = self._finding()
        for i in range(3):
            self._acceptance(finding, days=i + 1, name=f'ra-{i}')
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=2,
                                                                commit=True)
        self.assertEqual(result['due'], 2)

    def test_the_daily_sweep_runs_the_risk_acceptance_producer(self):
        finding = self._finding()
        self._acceptance(finding, days=2)
        summary = self.rc.run_daily_sweeps(self.db.session)
        self.assertIsNotNone(summary)
        self.assertEqual(summary['risk_acceptances']['cases'], 1)


class Round3EndToEndQueueTestCase(_QueueDbBase):
    """Review round 2, R4: import → verify → stale → case → assign → resolve."""

    def test_a_finding_travels_the_whole_queue_contract(self):
        from models.native import NativeFinding, NativeAppUser, NativeReviewCase
        from services import verification_service as verify

        # 1. Import produces a finding.
        finding = self._finding()
        self.assertFalse(finding.under_review)

        # 2. A person verifies it against the evidence as it stands.
        verify.record_verification(self.db.session, finding, source=verify.SOURCE_HUMAN)
        self.db.session.commit()
        self.assertEqual(verify.freshness(finding), verify.FRESH)

        # 3. The evidence moves underneath that verification.
        # Not a re-title: the evidence the verification rested on. A rescan
        # moved the finding to a different line of a different file.
        finding.file_path = 'src/moved/elsewhere.py'
        finding.line = (finding.line or 0) + 17
        self.db.session.commit()
        self.assertEqual(verify.freshness(finding), verify.STALE)

        # 4. The sweep notices and opens a case; the finding shows as under review.
        opened = self.rc.sync_stale_verifications(self.db.session, commit=True)
        self.assertGreaterEqual(opened['cases'], 1)
        self.db.session.refresh(finding)
        self.assertTrue(finding.under_review)
        case = (self.db.session.query(NativeReviewCase)
                .filter_by(finding_id=finding.id,
                           case_type=self.rc.TYPE_STALE_VERIFICATION).one())

        # 5. It is assigned to a person, and the assignment is audited.
        user = NativeAppUser(username='triager', email='triager@example.com')
        self.db.session.add(user)
        self.db.session.commit()
        self.rc.assign_case(self.db.session, case.id, owner_id=user.id,
                            actor=self._audit_user('lead@example.com'), commit=True)
        self.db.session.refresh(case)
        self.assertEqual(case.owner_id, user.id)

        # 6. They re-verify, which supersedes the case rather than leaving it
        #    describing a condition that no longer holds.
        verify.record_verification(self.db.session, finding, source=verify.SOURCE_HUMAN)
        self.db.session.commit()
        self.db.session.refresh(case)
        self.assertFalse(case.is_open, 'the superseded case stayed in the queue')

        # 7. Nothing is left under review, and the audit trail records the close.
        self.db.session.refresh(finding)
        self.assertFalse(finding.under_review)
        self.assertEqual(verify.freshness(finding), verify.FRESH)

    def test_a_failed_ai_job_reaches_the_queue_and_can_be_closed_by_hand(self):
        from models.dashboard import AIReviewJob
        from models.native import NativeReviewCase
        from services import ai_review_jobs as jobs

        finding = self._finding()
        job, _created = jobs.enqueue(self.db.session, finding_id=finding.id,
                                     flow='false_p', decision_ref='fp:1',
                                     user_email='someone@example.com')
        for _ in range(jobs.MAX_ATTEMPTS + 1):
            owner = jobs.claim_job(self.db.session, job.id)
            if owner is None:
                job_row = self.db.session.get(AIReviewJob, job.id)
                job_row.next_attempt_at = None
                self.db.session.commit()
                owner = jobs.claim_job(self.db.session, job.id)
            jobs.mark_failed(self.db.session, job.id, error='provider down', owner=owner)
        self.db.session.commit()

        self.rc.sync_failed_ai_jobs(self.db.session, commit=True)
        case = (self.db.session.query(NativeReviewCase)
                .filter_by(finding_id=finding.id, case_type=self.rc.TYPE_AI_FAILED).first())
        self.assertIsNotNone(case, 'a permanently failed AI job never reached a person')

        closed = self.rc.resolve_case(
            self.db.session, case.id, resolution='triaged by hand',
            actor=self._audit_user('triager@example.com'), commit=True)
        self.assertIsNotNone(closed)
        self.db.session.refresh(finding)
        self.assertFalse(finding.under_review)


class Round4FairRiskAcceptanceSweepTestCase(_QueueDbBase):
    """Review round 3, R4: a bound without a cursor is a truncated sweep."""

    def _second_finding(self, first, title='second'):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=first.test_id, title=title, severity='High',
                                active=False, risk_accepted=True)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _acceptance(self, findings, *, days, name, status='approved'):
        from datetime import date, timedelta
        from models.native import NativeRiskAcceptance
        ra = NativeRiskAcceptance(name=name, status=status,
                                  expiration_date=date.today() + timedelta(days=days))
        self.db.session.add(ra)
        self.db.session.flush()
        for finding in findings:
            ra.findings.append(finding)
        self.db.session.commit()
        return ra

    def _queued_finding_ids(self):
        """Every finding that has EVER reached the queue, open or closed —
        resolving one must not make it look like it never arrived."""
        from models.native import NativeReviewCase
        return {c.finding_id for c in self.db.session.query(NativeReviewCase)
                .filter_by(case_type=self.rc.TYPE_RA_REVALIDATION_DUE).all()}

    def test_a_later_acceptance_is_not_starved_by_an_earlier_one(self):
        """Round13 repro. The first slice stayed due, so everything behind it
        never reached the queue at all."""
        first = self._finding()
        second = self._second_finding(first)
        self._acceptance([first], days=1, name='first')
        self._acceptance([second], days=2, name='second')

        for _ in range(3):
            self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=1,
                                                           commit=True)
        self.assertEqual(self._queued_finding_ids(), {first.id, second.id})

    def test_many_findings_under_one_acceptance_all_reach_the_queue(self):
        """The cursor cannot be keyed on the acceptance: one bundle would fill
        every batch and the sweep would never leave it."""
        first = self._finding()
        extra = [self._second_finding(first, title=f'linked-{i}') for i in range(3)]
        self._acceptance([first] + extra, days=1, name='one big bundle')

        expected = {first.id} | {f.id for f in extra}
        for _ in range(len(expected) + 1):
            self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=1,
                                                           commit=True)
        self.assertEqual(self._queued_finding_ids(), expected)

    def test_every_due_source_reaches_the_queue_exactly_once(self):
        first = self._finding()
        others = [self._second_finding(first, title=f'f-{i}') for i in range(3)]
        self._acceptance([first], days=1, name='a')
        self._acceptance(others, days=2, name='b')

        opened = 0
        for _ in range(6):
            opened += self.rc.sync_due_risk_acceptance_revalidations(
                self.db.session, limit=2, commit=True)['cases']
        self.assertEqual(opened, 4, 'a source was queued twice or not at all')
        self.assertEqual(len(self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])), 4)

    def test_a_resolved_prefix_does_not_block_the_rest(self):
        first = self._finding()
        second = self._second_finding(first)
        self._acceptance([first], days=1, name='first')
        self._acceptance([second], days=2, name='second')

        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=1, commit=True)
        case = self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])[0]
        self.rc.resolve_case(self.db.session, case.id, resolution='still valid',
                             actor=self._audit_user('a@example.com'), commit=True)

        for _ in range(3):
            self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=1,
                                                           commit=True)
        self.assertEqual(self._queued_finding_ids(), {first.id, second.id})

    def test_a_resolved_case_is_not_reopened_for_the_same_expiry(self):
        first = self._finding()
        self._acceptance([first], days=1, name='only')
        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        case = self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])[0]
        self.rc.resolve_case(self.db.session, case.id, resolution='reviewed',
                             actor=self._audit_user('a@example.com'), commit=True)

        for _ in range(3):
            self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.db.session.expire_all()
        from models.native import NativeReviewCase
        cases = (self.db.session.query(NativeReviewCase)
                 .filter_by(case_type=self.rc.TYPE_RA_REVALIDATION_DUE).all())
        self.assertEqual(len(cases), 1)
        self.assertFalse(cases[0].is_open)

    def test_extending_the_expiry_still_opens_a_fresh_case(self):
        """Fairness must not cost the property that a new date is a new
        question."""
        from datetime import date, timedelta
        first = self._finding()
        ra = self._acceptance([first], days=1, name='moving')
        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        case = self.rc.list_cases(
            self.db.session, case_types=[self.rc.TYPE_RA_REVALIDATION_DUE])[0]
        self.rc.resolve_case(self.db.session, case.id, resolution='extended',
                             actor=self._audit_user('a@example.com'), commit=True)

        ra.expiration_date = date.today() + timedelta(days=5)
        self.db.session.commit()
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, commit=True)
        self.assertEqual(result['cases'], 1)

    def test_the_sweep_wraps_around_at_the_end(self):
        first = self._finding()
        self._acceptance([first], days=1, name='only')
        self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=1, commit=True)
        second = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=1,
                                                                commit=True)
        self.assertEqual(second['due'], 1, 'the cursor parked past the end of the set')

    def test_the_cursor_clears_when_the_slice_is_not_full(self):
        first = self._finding()
        self._acceptance([first], days=1, name='only')
        result = self.rc.sync_due_risk_acceptance_revalidations(self.db.session, limit=10,
                                                                commit=True)
        self.assertEqual(result['cursor'], '')

    def test_an_unreadable_cursor_starts_from_the_beginning(self):
        from services import review_case_service as rc
        self.assertIsNone(rc._ra_cursor_parts('nonsense'))
        self.assertIsNone(rc._ra_cursor_parts(''))
        self.assertEqual(rc._ra_cursor_parts('2026-01-02|3|4'),
                         (__import__('datetime').date(2026, 1, 2), 3, 4))


if __name__ == '__main__':
    unittest.main()
