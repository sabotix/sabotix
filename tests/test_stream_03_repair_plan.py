"""
tests/test_stream_03_repair_plan.py

Stream 03, phase A — the manifest, the backup, the journal, and the two
refusals that make a live repair reversible.

A measurement says what is there. None of it is approvable until three
artefacts exist and behave:

* the **manifest** is the thing approved. It enumerates ids rather than
  summarising counts, and it keeps `None` and `''` apart in the five stream
  fields — a label renders them identically, and the defect this whole board
  exists for started with a field that was empty when it should have carried a
  value. It is checksummed, so an approved document and an applied document can
  be shown to be the same one;

* the **backup** holds, per row, the value before and the value the repair
  intends to leave. Both halves are load-bearing: the first is what a restore
  writes, the second is what a restore checks before writing;

* the **journal** makes a half-finished run resumable, and a re-run of a
  finished pair a no-op.

The two refusals are the point of the phase:

* applying refuses when a scan landed between approval and application, because
  the approval was given for different data;

* restoring refuses to overwrite anything newer — a row someone else changed,
  or a test that has acquired findings since. A blind restore would delete the
  result of every scan that ran after the repair, which is a worse outcome than
  the defect.

Everything here runs against isolated SQLite. The restore rehearsal on a real
migrated schema is in test_stream_03_repair_postgresql.py.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class RepairPlanTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool)
        portfolio = NativeProduct(name="Portfolio S03P")
        self.db.session.add(portfolio); self.db.session.flush()
        self.product = NativeProject(name="s03p-product", prod_type_id=portfolio.id)
        self.db.session.add(self.product); self.db.session.flush()
        self.env = NativeEnvironment(name="Development", product_id=self.product.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.tool = NativeScanTool(name="Dependency Check Scan")
        self.db.session.add(self.tool); self.db.session.flush()
        self.db.session.commit()

        self.now = datetime(2026, 9, 11, 12, 0, 0)
        self.old, self.live = self._fork()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixture -----------------------------------------------------------

    def _test_row(self, *, title, created, service='platform', branch_tag='dev'):
        from models.native import NativeTest
        t = NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id, title=title,
                       service=service, branch_tag=branch_tag,
                       scan_date=created.date(), created=created)
        self.db.session.add(t); self.db.session.flush()
        return t

    def _finding(self, test, title, **kwargs):
        from models.native import NativeFinding
        kwargs.setdefault('active', True)
        kwargs.setdefault('component_version', '')
        f = NativeFinding(test_id=test.id, title=title, severity='High',
                          date=date.today(), **kwargs)
        self.db.session.add(f); self.db.session.flush()
        return f

    def _fork(self):
        # The source stream's title is NULL, not '' — the distinction the
        # manifest has to preserve.
        old = self._test_row(title=None, created=self.now - timedelta(days=60))
        live = self._test_row(title='OWASP Dependency Check',
                              created=self.now - timedelta(days=1))
        self._finding(old, 'stuck-active', hash_code='only-in-old',
                      component_name='tomcat-embed-core-11.0.24.jar', cve='CVE-1')
        self._finding(old, 'stuck-accepted', hash_code='accepted', active=False,
                      risk_accepted=True, component_name='guava-31.1-jre.jar', cve='CVE-2')
        self._finding(old, 'stuck-false-positive', hash_code='fp', active=False,
                      false_p=True, component_name='netty-4.1.0.jar', cve='CVE-3')
        self._finding(live, 'live', hash_code='live-only',
                      component_name='jackson', component_version='2.15.0', cve='CVE-4')
        self.db.session.commit()
        return old, live

    def _manifest(self, **kwargs):
        from services.scan_stream_repair_plan import build_manifest
        from services.scan_stream_repair_service import dry_run_document, repair_dry_run
        report = repair_dry_run(self.db.session, now=self.now)
        return build_manifest(dry_run_document(report), **kwargs)

    def _separate_family(self, *tests):
        from models.native import NativeEnvironment
        env = NativeEnvironment(name='independent', product_id=self.product.id)
        self.db.session.add(env)
        self.db.session.flush()
        for test in tests:
            test.environment_id = env.id

    # -- manifest ----------------------------------------------------------

    def test_the_manifest_enumerates_the_scope_and_keeps_null_apart_from_empty(self):
        manifest = self._manifest()
        self.assertEqual(len(manifest['pairs']), 1)
        pair = manifest['pairs'][0]

        self.assertEqual(pair['project_name'], 's03p-product')
        self.assertEqual(pair['environment_id'], self.env.id)
        self.assertEqual(pair['test_ids'], [self.old.id])
        self.assertEqual(len(pair['finding_ids']), 3)
        self.assertIsNone(pair['source_fields']['test_title'],
                          "an absent title is NULL, and NULL is not ''")
        self.assertEqual(pair['target_fields']['test_title'], 'OWASP Dependency Check')
        self.assertEqual(pair['source_findings']['total'], 3)
        self.assertEqual(pair['source_findings']['active'], 1)
        self.assertEqual(pair['source_findings']['risk_accepted'], 1)

    def test_a_manifest_that_was_not_narrowed_says_so(self):
        from services.scan_stream_repair_plan import manifest_summary
        summary = manifest_summary(self._manifest())
        self.assertIn('NOT narrowed', summary)
        self.assertIn('s03p-product', summary)

        narrowed = self._manifest(selected=[0])
        self.assertTrue(narrowed['narrowed_to_selection'])
        self.assertNotIn('NOT narrowed', manifest_summary(narrowed))

    def test_a_tampered_manifest_is_refused(self):
        from services.scan_stream_repair_plan import (BackupIntegrityError,
                                                      verify_manifest)
        manifest = self._manifest()
        verify_manifest(manifest)
        manifest['pairs'][0]['test_ids'].append(999999)
        with self.assertRaises(BackupIntegrityError):
            verify_manifest(manifest)

    # -- backup ------------------------------------------------------------

    def test_the_backup_holds_the_previous_values_an_audit_record_does_not(self):
        from services.scan_stream_repair_plan import capture_backup, verify_backup

        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        verify_backup(backup)

        record = backup['tests'][str(self.old.id)]
        self.assertIsNone(record['before']['title'])
        self.assertEqual(record['before']['service'], 'platform')
        self.assertEqual(record['expected_after']['title'], 'OWASP Dependency Check')
        self.assertEqual(len(record['finding_ids']), 3,
                         "the findings on the test are recorded, so a later arrival shows")

        # The component identity rows carry their own before/after.
        self.assertTrue(backup['findings'], "the identity repair's rows must be captured")
        any_record = next(iter(backup['findings'].values()))
        self.assertIn('component_name', any_record['before'])
        self.assertIn('hash_code', any_record['before'])
        self.assertNotEqual(any_record['before']['component_name'],
                            any_record['expected_after']['component_name'])

    def test_the_backup_and_manifest_persist_in_the_audit_log_and_survive_read_back(self):
        """Where "yedek konumu" concretely is: the audit log this app already
        has, with the access and retention that table already has."""
        from models.dashboard import AuditLog
        from services.scan_stream_repair_plan import (BACKUP_ACTION, MANIFEST_ACTION,
                                                      capture_backup, load_backup,
                                                      load_manifest, persist_backup,
                                                      persist_manifest)

        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        persist_manifest(self.db.session, manifest)
        persist_backup(self.db.session, backup)
        self.db.session.commit()

        rows = self.db.session.query(AuditLog).filter(
            AuditLog.action.in_([MANIFEST_ACTION, BACKUP_ACTION]),
            AuditLog.target_id == manifest['run_id']).all()
        self.assertEqual(len(rows), 2, "one row for the manifest, one for the backup")

        reloaded_manifest = load_manifest(self.db.session, manifest['run_id'])
        reloaded_backup = load_backup(self.db.session, manifest['run_id'])
        self.assertEqual(reloaded_manifest, manifest)
        self.assertEqual(reloaded_backup, backup)

    def test_a_manifest_persisted_but_never_committed_is_not_there(self):
        """`commit=False` stages into the caller's transaction — a caller that
        never commits never gets a durable approval record, which is correct:
        an approval that failed to record must not be treated as recorded."""
        from services.scan_stream_repair_plan import load_manifest, persist_manifest

        manifest = self._manifest()
        persist_manifest(self.db.session, manifest)
        self.db.session.rollback()

        with self.assertRaises(KeyError):
            load_manifest(self.db.session, manifest['run_id'])

    def test_loading_an_unknown_run_id_is_refused_not_guessed(self):
        from services.scan_stream_repair_plan import load_backup, load_manifest
        with self.assertRaises(KeyError):
            load_manifest(self.db.session, 'no-such-run')
        with self.assertRaises(KeyError):
            load_backup(self.db.session, 'no-such-run')

    def test_a_tampered_backup_is_refused(self):
        from services.scan_stream_repair_plan import (BackupIntegrityError,
                                                      capture_backup, restore_preconditions)
        backup = capture_backup(self.db.session, self._manifest())
        backup['tests'][str(self.old.id)]['before']['title'] = 'not what was there'
        with self.assertRaises(BackupIntegrityError):
            restore_preconditions(self.db.session, backup)

    # -- applying ----------------------------------------------------------

    def test_applying_moves_the_stream_and_leaves_lifecycle_decisions_alone(self):
        from models.native import NativeFinding, NativeTest
        from services.scan_stream_repair_plan import RunJournal, apply_pair

        manifest = self._manifest()
        journal = RunJournal.for_manifest(manifest)
        before = {
            f.id: (f.active, f.risk_accepted, f.false_p, f.mitigated)
            for f in self.db.session.query(NativeFinding).all()
        }

        result = apply_pair(self.db.session, manifest, journal, 0)
        self.db.session.commit()
        self.db.session.expire_all()

        self.assertEqual(result['status'], 'applied')
        self.assertEqual(result['tests_moved'], 1)
        self.assertEqual(self.db.session.get(NativeTest, self.old.id).title,
                         'OWASP Dependency Check')
        after = {
            f.id: (f.active, f.risk_accepted, f.false_p, f.mitigated)
            for f in self.db.session.query(NativeFinding).all()
        }
        self.assertEqual(before, after,
                         "adoption restores reachability; it decides nothing")

    def test_applying_stages_a_per_pair_audit_row_findable_by_run_id(self):
        from models.dashboard import AuditLog
        from services.scan_stream_repair_plan import RunJournal, apply_pair

        manifest = self._manifest()
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        rows = self.db.session.query(AuditLog).filter(
            AuditLog.action == 'adopt_scan_stream',
            AuditLog.target_id == manifest['run_id']).all()
        self.assertEqual(len(rows), 1)
        self.assertIn('pair 0', rows[0].detail)

    def test_a_second_run_of_a_finished_pair_changes_nothing(self):
        from services.scan_stream_repair_plan import RunJournal, apply_pair

        manifest = self._manifest()
        journal = RunJournal.for_manifest(manifest)
        apply_pair(self.db.session, manifest, journal, 0)
        self.db.session.commit()

        self.assertEqual(journal.pending_indices(), [])
        again = apply_pair(self.db.session, manifest, journal, 0)
        self.assertEqual(again['status'], 'already_done')

    def test_a_caller_rollback_leaves_the_pair_genuinely_pending(self):
        """R2 (rework): idempotency must be durable, not merely in-memory.

        `apply_pair` used to mark its journal 'done' before anything
        committed. A caller that rolled back was then left with a database
        that never adopted the pair, and a journal object that would
        short-circuit every future retry as `already_done` regardless —
        skipping the real work forever, silently.
        """
        from models.native import NativeTest
        from services.scan_stream_repair_plan import RunJournal, apply_pair

        manifest = self._manifest(selected=[0])
        journal = RunJournal.for_manifest(manifest)

        apply_pair(self.db.session, manifest, journal, 0)
        self.db.session.rollback()

        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeTest, self.old.id).title,
                          "the rollback must have genuinely undone the write")

        # The SAME journal object, which still (wrongly, in memory only)
        # claims this pair is done -- apply_pair must not take its word for it.
        result = apply_pair(self.db.session, manifest, journal, 0)
        self.assertEqual(result['status'], 'applied',
                         "a retry after a real rollback must redo the real work, "
                         "not be waved through as already done")
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeTest, self.old.id).title,
                         'OWASP Dependency Check')

    def test_resume_is_built_from_the_durable_record_not_the_old_process(self):
        """`RunJournal.load` reconstructs status with no Python object surviving
        from the run that committed it — the actual resume scenario."""
        from services.scan_stream_repair_plan import RunJournal, apply_pair

        other_old = self._test_row(title=None, created=self.now - timedelta(days=70),
                                   service='worker')
        other_live = self._test_row(title='OWASP Dependency Check',
                                    created=self.now - timedelta(days=2), service='worker')
        self._finding(other_old, 'other-stuck', hash_code='other')
        self._finding(other_live, 'other-live', hash_code='other-live')
        self._separate_family(other_old, other_live)
        self.db.session.commit()

        manifest = self._manifest()
        self.assertEqual(len(manifest['pairs']), 2)
        first_journal = RunJournal.for_manifest(manifest)
        apply_pair(self.db.session, manifest, first_journal, manifest['pairs'][0]['index'])
        self.db.session.commit()
        del first_journal  # nothing about the crashed process survives

        resumed = RunJournal.load(self.db.session, manifest)
        self.assertEqual(resumed.status_of(manifest['pairs'][0]['index']), 'done')
        remaining = resumed.pending_indices()
        self.assertEqual(len(remaining), 1)

        result = apply_pair(self.db.session, manifest, resumed, remaining[0])
        self.assertEqual(result['status'], 'applied')
        self.db.session.commit()
        self.assertEqual(resumed.pending_indices(), [])

    def test_an_interrupted_run_resumes_from_its_journal(self):
        from services.scan_stream_repair_plan import RunJournal, apply_pair

        # A second, independent orphaned stream so there is something to resume.
        other_old = self._test_row(title=None, created=self.now - timedelta(days=70),
                                   service='worker')
        other_live = self._test_row(title='OWASP Dependency Check',
                                    created=self.now - timedelta(days=2), service='worker')
        self._finding(other_old, 'other-stuck', hash_code='other')
        self._finding(other_live, 'other-live', hash_code='other-live')
        self._separate_family(other_old, other_live)
        self.db.session.commit()

        manifest = self._manifest()
        self.assertEqual(len(manifest['pairs']), 2)
        journal = RunJournal.for_manifest(manifest)

        apply_pair(self.db.session, manifest, journal, manifest['pairs'][0]['index'])
        self.db.session.commit()

        # The process dies here; only the journal document survives.
        resumed = RunJournal.from_document(journal.to_document())
        remaining = resumed.pending_indices()
        self.assertEqual(len(remaining), 1)

        apply_pair(self.db.session, manifest, resumed, remaining[0])
        self.db.session.commit()
        self.assertEqual(resumed.pending_indices(), [])

    def test_a_journal_from_another_manifest_is_refused(self):
        from services.scan_stream_repair_plan import (RunJournal, ScopeDeviation,
                                                      apply_pair)
        manifest = self._manifest()
        other = self._manifest(run_id='different')
        other['pairs'][0]['days_behind'] += 1  # make it genuinely a different document
        from services.scan_stream_repair_plan import _checksum
        other['checksum'] = _checksum({k: v for k, v in other.items() if k != 'checksum'})

        journal = RunJournal.for_manifest(other)
        with self.assertRaises(ScopeDeviation):
            apply_pair(self.db.session, manifest, journal, 0)

    def test_applying_refuses_when_a_scan_landed_after_approval(self):
        """The approval was given for a scope that no longer exists."""
        from models.native import NativeTest
        from services.scan_stream_repair_plan import (RunJournal, ScopeDeviation,
                                                      apply_pair)
        manifest = self._manifest()
        journal = RunJournal.for_manifest(manifest)

        # A late import arrives into the source stream.
        latecomer = self._test_row(title=None, created=self.now)
        self._finding(latecomer, 'arrived-after-approval', hash_code='late')
        self.db.session.commit()

        with self.assertRaises(ScopeDeviation) as caught:
            apply_pair(self.db.session, manifest, journal, 0)
        self.assertIn(str(latecomer.id), str(caught.exception))

        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeTest, self.old.id).title,
                          "a refused application must not have written anything")
        self.assertEqual(journal.status_of(0), 'pending')

    def test_a_new_finding_on_an_already_approved_test_is_also_scope_drift(self):
        """R1 (rework): test-set equality is not enough.

        The set of test ids in the source stream is unchanged here — the new
        finding lands on `self.old`, a test that was already part of the
        approved manifest. `check_scope`'s test-id comparison alone would miss
        this entirely and let the finding ride along with the move, never
        having been part of what was measured or approved.
        """
        from models.native import NativeTest
        from services.scan_stream_repair_plan import (RunJournal, ScopeDeviation,
                                                      apply_pair)
        manifest = self._manifest(selected=[0])
        journal = RunJournal.for_manifest(manifest)

        rider = self._finding(self.old, 'not approved', hash_code='new-identity')
        self.db.session.commit()

        with self.assertRaises(ScopeDeviation) as caught:
            apply_pair(self.db.session, manifest, journal, 0)
        self.assertIn(str(rider.id), str(caught.exception))

        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeTest, self.old.id).title,
                          "a refused application must not have written anything")
        self.assertEqual(journal.status_of(0), 'pending')

    def test_new_activity_on_target_requires_a_fresh_manifest(self):
        """Legitimate target activity changes the evidence approved by the operator."""
        from services.scan_stream_repair_plan import RunJournal, apply_pair, ScopeDeviation
        manifest = self._manifest(selected=[0])
        journal = RunJournal.for_manifest(manifest)

        self._finding(self.live, 'a completely ordinary new scan result',
                      hash_code='routine-live-activity')
        self.db.session.commit()

        with self.assertRaises(ScopeDeviation):
            apply_pair(self.db.session, manifest, journal, 0)
        manifest = self._manifest(selected=[0])
        result = apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.assertEqual(result['status'], 'applied')

    def test_changed_human_decision_requires_new_approval(self):
        from models.native import NativeFinding
        from services.scan_stream_repair_plan import RunJournal, apply_pair, ScopeDeviation
        finding = self.db.session.query(NativeFinding).filter_by(test_id=self.old.id).first()
        for field in ('risk_accepted', 'false_p', 'verified', 'active'):
            with self.subTest(field=field):
                manifest = self._manifest(selected=[0])
                setattr(finding, field, not getattr(finding, field))
                self.db.session.commit()
                with self.assertRaises(ScopeDeviation):
                    apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)

    def test_manifest_without_revision_is_rejected(self):
        from services.scan_stream_repair_plan import RunJournal, apply_pair, ScopeDeviation, _checksum
        manifest = self._manifest(selected=[0])
        manifest['pairs'][0].pop('target_revision')
        manifest['checksum'] = _checksum({k: v for k, v in manifest.items() if k != 'checksum'})
        with self.assertRaises(ScopeDeviation):
            apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)

    # -- restoring ---------------------------------------------------------

    def test_restore_puts_the_stream_back(self):
        from models.native import NativeTest
        from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                      capture_backup, restore)
        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        result = restore(self.db.session, backup, kinds=ADOPTION)
        self.db.session.commit()
        self.db.session.expire_all()

        self.assertFalse(result.refused, result.deviations)
        self.assertEqual(result.tests_restored, 1)
        self.assertIsNone(self.db.session.get(NativeTest, self.old.id).title)

    def test_restore_refuses_to_take_a_later_scans_findings_with_it(self):
        """The refusal that makes rollback safe rather than merely available."""
        from models.native import NativeFinding, NativeTest
        from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                      capture_backup, restore)
        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        # The adopted test is now part of the live stream, and the next real
        # scan reimports into it.
        newcomer = self._finding(
            self.db.session.get(NativeTest, self.old.id), 'found-by-the-next-scan',
            hash_code='brand-new')
        self.db.session.commit()

        result = restore(self.db.session, backup, kinds=ADOPTION)
        self.assertTrue(result.refused)
        self.assertEqual(result.tests_restored, 0)
        self.assertIn(str(newcomer.id), result.deviations[0].reason)

        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeTest, self.old.id).title,
                         'OWASP Dependency Check',
                         "nothing may be restored while the refusal stands")

    def test_restore_refuses_when_the_target_stream_receives_a_new_scan(self):
        """R3 (rework): the check above only catches findings on the SPECIFIC
        adopted test id. Native imports never reuse a test id — a real
        subsequent scan of the target stream is a brand NEW `NativeTest` row,
        which the old check could not see at all. This is the shape a real
        reimport actually takes.
        """
        from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                      capture_backup, restore)
        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        new_scan = self._test_row(title='OWASP Dependency Check', created=self.now)
        self._finding(new_scan, 'post-repair scan evidence', hash_code='new-scan')
        self.db.session.commit()

        result = restore(self.db.session, backup, kinds=ADOPTION)
        self.assertTrue(result.refused)
        self.assertEqual(result.tests_restored, 0)
        self.assertIn(str(new_scan.id), result.deviations[0].reason)

    def test_restore_holds_its_lock_across_the_whole_check_and_write(self):
        """R3 (rework): there was previously no lock at all between reading
        "is it still safe" and writing "put it back" — a scan landing in that
        gap was invisible to the check that exists specifically to catch it.

        Proven the same way `hold_stream_locks` reentrancy is proven: run
        `restore()` on a background thread, pause it mid-flight (inside its
        own locked section, via a patched `restore_preconditions` that
        signals and then blocks) and confirm a SEPARATE connection cannot
        acquire the same lock while `restore()` is paused there — not just
        around the final write, but for the whole call, precondition check
        included.
        """
        import threading
        from unittest.mock import patch
        from models import db
        from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                      capture_backup, restore,
                                                      restore_preconditions)
        from services.scan_stream_service import StreamKey, hold_stream_locks
        from sqlalchemy.orm import Session

        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        target_key = StreamKey(**backup['tests'][str(self.old.id)]['target_fields'])
        entered_check = threading.Event()
        release_check = threading.Event()

        def paused_preconditions(session, backup_arg, *, kinds=('test', 'finding')):
            entered_check.set()
            release_check.wait(timeout=2.0)
            return restore_preconditions(session, backup_arg, kinds=kinds)

        # Both `restore()` itself and the contending acquisition run off the
        # main thread: `restore()` because it must be mid-call, paused, while
        # the contender tries to interleave; the contender because it needs
        # to attempt a genuine blocking acquisition without freezing the test.
        outer_session = self.db.session()
        other_connection = db.session.get_bind().connect()
        other_session = Session(bind=other_connection, autoflush=False)
        # TEST-HARNESS-05: the contender's `pg_advisory_xact_lock` is held until `other_session`'s transaction ends,
        # and nothing but a close ends it. Left to the garbage collector, the lock outlived this test and the next
        # tests of the class (the same stream names after the schema reset) waited out their 30 s lock_timeout.
        # Registered first, so it runs last: the session closes, then its connection.
        self.addCleanup(other_connection.close)
        self.addCleanup(other_session.close)
        contender_entered = threading.Event()
        restore_result = {}

        def run_restore():
            with self.app.app_context():
                with patch('services.scan_stream_repair_plan.restore_preconditions',
                          side_effect=paused_preconditions):
                    restore_result['value'] = restore(outer_session, backup, kinds=ADOPTION)

        contender_error = {}

        def contender():
            entered_check.wait(timeout=2.0)
            try:
                with self.app.app_context():
                    with hold_stream_locks(other_session, target_key):
                        contender_entered.set()
            except BaseException as exc:  # a thread that dies silently hides the cause
                contender_error['value'] = exc

        restore_thread = threading.Thread(target=run_restore, daemon=True)
        contender_thread = threading.Thread(target=contender, daemon=True)
        restore_thread.start()
        contender_thread.start()

        def end_threads():
            release_check.set()
            restore_thread.join(timeout=5.0)
            contender_thread.join(timeout=5.0)
        self.addCleanup(end_threads)

        self.assertTrue(entered_check.wait(timeout=2.0), "restore() never reached its check")
        contender_thread.join(timeout=0.5)
        self.assertFalse(
            contender_entered.is_set(),
            "a different connection acquired the lock while restore() was still "
            "inside its own check -- restore() is not holding the lock across "
            "the whole call")

        release_check.set()
        restore_thread.join(timeout=3.0)
        # The locks are transaction-scoped (`pg_advisory_xact_lock`), so they are
        # released when the CALLER's transaction ends, not when `restore()`
        # returns -- that is the whole point of holding them: the adoption and
        # its audit row commit as one guarded unit. So end the transaction the
        # way a caller would before expecting the contender to get in.
        self.assertFalse(contender_entered.is_set(),
                         "the lock must outlive restore() and last until the "
                         "caller's transaction ends")
        outer_session.commit()
        contender_thread.join(timeout=3.0)
        self.assertTrue(contender_entered.is_set(),
                        "the contender must proceed once restore() releases the lock; "
                        f"contender error: {contender_error.get('value')!r}")
        self.assertFalse(restore_result['value'].refused, restore_result['value'].deviations)

    def test_restore_refuses_a_row_someone_else_has_changed(self):
        from models.native import NativeTest
        from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                      capture_backup, restore)
        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        self.db.session.get(NativeTest, self.old.id).service = 'renamed-by-an-operator'
        self.db.session.commit()

        result = restore(self.db.session, backup, kinds=ADOPTION)
        self.assertTrue(result.refused)
        self.assertIn('not the', result.deviations[0].reason)

    def test_an_operator_can_restore_the_rows_that_are_still_safe(self):
        """Refusing as a whole is the default, not a dead end."""
        from models.native import NativeScanTool, NativeTest
        from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                      capture_backup, restore)
        # A DIFFERENT scan tool, not just a different service: successor
        # ranking partitions by (environment, scan tool) only, so two streams
        # under the same tool but different service can still be ranked as
        # each other's "most recent sibling" -- this pair needs to be a
        # genuinely separate family, or it and `self.old` could both end up
        # adopted into the SAME target, defeating what this test checks.
        other_tool = NativeScanTool(name='Other Tool')
        self.db.session.add(other_tool); self.db.session.flush()
        other_old = self._test_row(title=None, created=self.now - timedelta(days=70),
                                   service='worker')
        other_old.scan_tool_id = other_tool.id
        other_live = self._test_row(title='OWASP Dependency Check',
                                    created=self.now - timedelta(days=2), service='worker')
        other_live.scan_tool_id = other_tool.id
        self._finding(other_old, 'other-stuck', hash_code='other')
        self._finding(other_live, 'other-live', hash_code='other-live')
        self.db.session.commit()

        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        journal = RunJournal.for_manifest(manifest)
        for pair in manifest['pairs']:
            apply_pair(self.db.session, manifest, journal, pair['index'])
        self.db.session.commit()

        # Only one of the two adopted tests receives new findings.
        self._finding(self.db.session.get(NativeTest, self.old.id), 'later', hash_code='l')
        self.db.session.commit()

        self.assertTrue(restore(self.db.session, backup, kinds=ADOPTION).refused)

        result = restore(self.db.session, backup, kinds=ADOPTION,
                         only={('test', str(other_old.id))})
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertEqual(result.tests_restored, 1)
        self.assertIsNone(self.db.session.get(NativeTest, other_old.id).title)
        self.assertEqual(self.db.session.get(NativeTest, self.old.id).title,
                         'OWASP Dependency Check', "the unsafe row stays where it is")

    def test_the_two_repairs_are_undone_separately(self):
        """Adoption and the identity migration are different operations.

        One backup covers both, but restoring is scoped: asking to undo the
        identity repair before a deployment has run it is refused, because the
        rows do not hold what that repair would have left. Undoing an adoption
        must not be blocked by that.
        """
        from models.native import NativeFinding, NativeTest
        from services.migration_service import \
            _migrate_093_backfill_archive_named_components
        from services.scan_stream_repair_plan import (ADOPTION, IDENTITY, RunJournal,
                                                      apply_pair, capture_backup, restore)
        manifest = self._manifest()
        backup = capture_backup(self.db.session, manifest)
        apply_pair(self.db.session, manifest, RunJournal.for_manifest(manifest), 0)
        self.db.session.commit()

        not_yet = restore(self.db.session, backup, kinds=IDENTITY)
        self.assertTrue(not_yet.refused,
                        "the identity repair has not run; there is nothing to undo")
        self.assertEqual(not_yet.deviations[0].kind, 'finding')

        adoption = restore(self.db.session, backup, kinds=ADOPTION)
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertFalse(adoption.refused, adoption.deviations)
        self.assertIsNone(self.db.session.get(NativeTest, self.old.id).title)

        # Now let the deployment run, and undo that half on its own.
        target = min(int(k) for k in backup['findings'])
        before = self.db.session.get(NativeFinding, target).component_name
        _migrate_093_backfill_archive_named_components(self.app)
        self.db.session.expire_all()
        self.assertNotEqual(self.db.session.get(NativeFinding, target).component_name,
                            before)

        identity = restore(self.db.session, backup, kinds=IDENTITY)
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertFalse(identity.refused, identity.deviations)
        self.assertEqual(identity.findings_restored, len(backup['findings']))
        self.assertEqual(self.db.session.get(NativeFinding, target).component_name, before)

    def test_identity_restore_cas_conflict_rolls_back_every_prior_row(self):
        """The row lock excludes migration 093, but the restore must also be
        safe against a writer that does not honour that protocol. Simulate a
        mutation after validation by bypassing the ordinary precondition
        result: the expected-after predicate catches it at UPDATE time, and
        the savepoint undoes rows restored earlier in the same call.
        """
        from unittest.mock import patch
        from models.native import NativeFinding
        from services.migration_service import \
            _migrate_093_backfill_archive_named_components
        from services.scan_stream_repair_plan import (IDENTITY, ScopeDeviation,
                                                      capture_backup, restore)

        backup = capture_backup(self.db.session, self._manifest())
        _migrate_093_backfill_archive_named_components(self.app)
        keys = list(backup['findings'])
        self.assertGreaterEqual(len(keys), 2, "fixture must prove a partial write rolls back")

        first_id = int(keys[0])
        conflict_id = int(keys[-1])
        self.db.session.get(NativeFinding, conflict_id).component_name = 'changed-out-of-band'
        self.db.session.commit()

        # A real race changes the row after the precondition SELECT. Returning
        # an empty result here puts restore at exactly that boundary without
        # making a timing-sensitive SQLite concurrency test.
        with patch('services.scan_stream_repair_plan.restore_preconditions', return_value=[]):
            with self.assertRaises(ScopeDeviation):
                restore(self.db.session, backup, kinds=IDENTITY)

        self.db.session.expire_all()
        first = self.db.session.get(NativeFinding, first_id)
        expected = backup['findings'][str(first_id)]['expected_after']
        self.assertEqual(first.component_name, expected['component_name'],
                         "a CAS miss must roll back an earlier restore update")
        self.assertEqual(
            self.db.session.get(NativeFinding, conflict_id).component_name,
            'changed-out-of-band',
            "the conflicting writer's value must never be overwritten")

    # -- shared-lock note (rework): reentrancy must be per-connection --------

    def test_a_different_connection_in_the_same_thread_really_acquires_the_lock(self):
        """The reentrancy fix from Tur 2 was keyed by lock name alone.

        `apply_pair` calls `hold_stream_locks` while holding another session's
        (the caller's) locks in the SAME thread — that pair must stay a no-op.
        But a SEPARATE connection wanting the SAME name — a read-only reporting
        session opened alongside the caller's main session is exactly this
        shape — must not be told "already held" and skipped: on PostgreSQL an
        advisory lock is scoped to the connection that took it, and even on
        SQLite's lockfile path, skipping the real acquisition for a genuinely
        different connection is the same bug in a different disguise: it means
        that connection never actually held anything, while believing it did.

        `_HELD_LOCKS` is `threading.local()`, so the bug can only manifest
        within ONE thread nesting a second connection's acquisition inside the
        first's — a cross-thread test would not touch it at all, since two
        threads never share that dict regardless of the fix. Reproducing the
        real shape therefore means a genuinely nested, same-thread call, which
        — once fixed — blocks for real rather than completing. That block is
        moved onto a background thread so this test can bound how long it
        waits for it, without needing it to ever finish: a still-blocked
        thread after the timeout IS the proof. A permanently-stuck daemon
        thread is the accepted cost of testing this property at all; nothing
        it holds outlives the process.
        """
        import threading
        from models import db
        from services.scan_stream_service import StreamKey, hold_stream_locks
        from sqlalchemy.orm import Session

        # A synthetic key, deliberately not one any fixture in this file's
        # `old`/`live` streams ever uses (those are `test_title=None` and
        # `test_title='OWASP Dependency Check'`): the worker below never
        # releases its lock, so its lockfile name must not collide with a key
        # any OTHER test in this process's lifetime might also try to lock —
        # that test would then hang waiting on a lock this one never frees.
        key = StreamKey(environment_id=self.env.id, scan_tool_id=self.tool.id,
                        test_title='LOCK-REENTRANCY-TEST-MARKER-DO-NOT-REUSE',
                        service='platform', branch_tag='dev')

        other_connection = db.session.get_bind().connect()
        other_session = Session(bind=other_connection, autoflush=False)
        # TEST-HARNESS-05: when `tearDown` ends the outer transaction the blocked worker gets the lock on
        # `other_session` and would hold it until the connection is collected. Wait for the worker (it ends
        # once the outer lock is gone), then close the session and its connection.
        self.addCleanup(other_connection.close)
        self.addCleanup(other_session.close)
        entered_inner = {'value': False}
        reached_inner_attempt = threading.Event()
        # Resolved once, on the main thread: the RAW SQLAlchemy Session
        # `db.session` (a Flask-SQLAlchemy scoped_session proxy) currently
        # points to -- not a NEW one, so the worker ends up locking on the
        # exact same connection this test's `self.db.session` uses.
        outer_session = self.db.session()

        def worker():
            # Flask-SQLAlchemy's Session subclass overrides `get_bind()` to
            # consult `current_app`, so even calling it on an already-resolved
            # RAW Session object still needs an app context pushed on
            # whichever thread makes the call -- a fresh one here, not
            # `self.ctx` (reusing that instance across threads corrupts its
            # shared `_cv_tokens` list and breaks tearDown's own pop).
            with self.app.app_context():
                # Both holds happen on THIS one thread -- the exact shape the
                # review flagged, and the only shape that can exercise the bug.
                with hold_stream_locks(outer_session, key):
                    with hold_stream_locks(outer_session, key):
                        pass  # same connection, reentrant: must not block
                    reached_inner_attempt.set()
                    with hold_stream_locks(other_session, key):
                        entered_inner['value'] = True

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 40.0)
        self.assertTrue(reached_inner_attempt.wait(timeout=2.0),
                        "the worker never reached the inner acquisition attempt")
        thread.join(timeout=1.0)
        self.assertTrue(
            thread.is_alive(),
            "a different connection nested in the same call must really contend for "
            "the lock -- completing instantly means it was waved through as "
            "\"already held\" instead of actually acquiring anything")
        self.assertFalse(entered_inner['value'])


if __name__ == "__main__":
    unittest.main()
