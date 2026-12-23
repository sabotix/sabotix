"""RETRO-01 part 1: the retroactive-run skeleton, driven by a fake decision kind.

- Preview and apply call the kind's one decide function; preview writes nothing to findings.
- Apply is refused when the preview is older than PREVIEW_MAX_AGE, when the settings the decision reads changed since,
  or when the typed count is not the previewed one: the admin applies what they saw.
- One run per kind may be applying or undoing (partial unique index, PostgreSQL); a run whose lease ran out is reaped
  by the page, an apply or an undo, so a pod that died mid-run does not leave its kind busy.
- Apply re-decides each item under a row lock, in batches, and skips (and counts) an item that changed since. Each
  batch's counts are in the run row once the batch commits.
- job_run records the run; audit has the run's start/finish under the admin, each action under the kind's system actor.
- Undo reverses applied items and skips one a person changed since.
- Only admin and sec_admin reach the page and its actions.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError

from tests import pg_support
from tests import sql_counter

SEVERITY_KEY = 'RETRO_FAKE_SEVERITY'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class WorkerDied(BaseException):
    """A pod killed mid-run. Not an Exception, so nothing in the run's loop handles it: the run stays as its last
    committed batch left it, 'applying' or 'undoing', with a lease nobody renews."""


class FakeCloseKind:
    """Closes (active=False) active findings of the configured severity; undo reopens them."""
    key = 'fake_close'
    settings_keys = (SEVERITY_KEY,)
    system_actor_name = 'Fake Closer'
    decide_calls = 0

    def title(self):
        return 'Fake close'

    def live_mode(self):
        return 'Forward only'

    def reason_label(self, code):
        return code

    def fingerprint_extra(self, session):
        return None

    def candidates(self, session, snapshot):
        from models.native import NativeFinding
        return [fid for (fid,) in session.query(NativeFinding.id).order_by(NativeFinding.id)]

    def decide(self, session, finding, snapshot):
        type(self).decide_calls += 1
        if not finding.active:
            return False, 'not_active'
        if finding.severity != snapshot.get(SEVERITY_KEY):
            return False, 'wrong_severity'
        return True, None

    def sample_row(self, finding):
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity}

    def apply(self, session, finding, snapshot, ctx):
        from utils.audit import log_action
        finding.active = False
        ctx.stage(log_action('fake_close', 'finding', str(finding.id),
                             f'retro run {ctx.run_id}, by {ctx.admin_email}',
                             session=session, commit=False, actor=ctx.actor))
        return f'fake:{finding.id}'

    def undo(self, session, finding, item, ctx):
        if finding is None or finding.active:
            return False
        finding.active = True
        return True


class RetroSkeletonTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            for uid, role in (('retro_admin', 'admin'), ('retro_sec', 'sec_admin'), ('retro_user', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                db.session.add(user)
            portfolio = NativeProduct(name='RetroPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='retro-service', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Trivy Scan')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id

    def setUp(self):
        from models import db
        from services import retro_service
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.service = retro_service
        with db.engine.begin() as conn:
            conn.execute(text('DELETE FROM retro_run_item'))
            conn.execute(text('DELETE FROM retro_run'))
            conn.execute(text('DELETE FROM n_finding'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'retro_%' OR action = 'fake_close'"))
        self.kind = FakeCloseKind()
        FakeCloseKind.decide_calls = 0
        retro_service.register(self.kind)
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set(SEVERITY_KEY, 'Low')
        self.low = [self._finding('Low') for _ in range(3)]
        self.high = self._finding('High')
        self.closed = self._finding('Low', active=False)
        db.session.commit()
        self.admin = db.session.get(__import__('models').User, 'retro_admin')

    def tearDown(self):
        self.service._KINDS.pop('fake_close', None)
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, severity, active=True):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_id, title=f'{severity} finding', severity=severity,
                                date=date.today(), active=active, false_p=False, duplicate=False,
                                out_of_scope=False, risk_accepted=False)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding.id

    def _active(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding_id).active

    def _run(self, run_id):
        from models.retro import RetroRun
        self.db.session.expire_all()
        return self.db.session.get(RetroRun, run_id)

    def _preview_and_apply(self):
        run = self.service.preview('fake_close', self.admin)
        self.service.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.service.execute_apply(self.app, run.id)
        return self._run(run.id)

    # -- preview ------------------------------------------------------------------------------------------------------

    def test_preview_counts_and_writes_nothing(self):
        run = self.service.preview('fake_close', self.admin)
        self.assertEqual((run.status, run.candidate_count, run.eligible_count), ('previewed', 5, 3))
        self.assertEqual(json.loads(run.reasons_json), {'wrong_severity': 1, 'not_active': 1})
        self.assertEqual(sorted(r['id'] for r in json.loads(run.sample_json)), sorted(self.low))
        self.assertEqual(json.loads(run.settings_snapshot_json), {SEVERITY_KEY: 'Low'})
        self.assertEqual(run.previewed_by_id, 'retro_admin')
        self.assertTrue(all(self._active(fid) for fid in self.low))
        self.assertEqual(sorted(i.finding_id for i in run.items), sorted(self.low))

    def test_preview_and_apply_use_the_same_decide(self):
        run = self.service.preview('fake_close', self.admin)
        self.assertEqual(FakeCloseKind.decide_calls, 5)
        self.service.start_apply(run.id, self.admin, confirm_count=3)
        with patch.object(FakeCloseKind, 'decide', return_value=(False, 'changed_mind')):
            self.service.execute_apply(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.applied_count, run.skipped_count), ('applied', 0, 3))
        self.assertTrue(all(self._active(fid) for fid in self.low))

    # -- refusals -----------------------------------------------------------------------------------------------------

    def _refused(self, run_id, code, confirm_count=3):
        with self.assertRaises(self.service.RetroRefused) as caught:
            self.service.start_apply(run_id, self.admin, confirm_count=confirm_count)
        self.assertEqual(caught.exception.code, code)

    def test_a_stale_preview_is_refused(self):
        run = self.service.preview('fake_close', self.admin)
        run.previewed_at = _now() - self.service.PREVIEW_MAX_AGE - timedelta(seconds=5)
        self.db.session.commit()
        self._refused(run.id, 'stale_preview')
        self.assertEqual(self._run(run.id).status, 'expired')
        self.assertTrue(all(self._active(fid) for fid in self.low))

    def test_changed_settings_are_refused(self):
        run = self.service.preview('fake_close', self.admin)
        self.settings.set(SEVERITY_KEY, 'High')
        self._refused(run.id, 'settings_changed')
        self.assertEqual(self._run(run.id).status, 'expired')

    def test_the_typed_count_must_match(self):
        run = self.service.preview('fake_close', self.admin)
        self._refused(run.id, 'count_mismatch', confirm_count=4)
        self.assertEqual(self._run(run.id).status, 'previewed')

    def test_a_run_is_applied_once(self):
        run = self._preview_and_apply()
        self._refused(run.id, 'not_previewed')

    # -- claim --------------------------------------------------------------------------------------------------------

    def test_one_active_run_per_kind(self):
        first = self.service.preview('fake_close', self.admin)
        second = self.service.preview('fake_close', self.admin)
        self.service.start_apply(first.id, self.admin, confirm_count=3)
        self._refused(second.id, 'busy')
        self.assertEqual(self._run(second.id).status, 'previewed')

    def test_the_database_holds_the_line(self):
        """The index, not only the service's check: two 'applying' rows of one kind cannot coexist."""
        with self.assertRaises(IntegrityError):
            with self.db.engine.begin() as conn:
                for _ in range(2):
                    conn.execute(text("INSERT INTO retro_run (kind, status, settings_fingerprint, previewed_at, "
                                      "candidate_count, eligible_count, applied_count, skipped_count, failed_count, "
                                      "undone_count, undo_skipped_count) VALUES ('fake_close', 'applying', 'x', "
                                      "NOW(), 0, 0, 0, 0, 0, 0, 0)"))

    def test_an_expired_lease_is_reaped(self):
        stuck = self.service.preview('fake_close', self.admin)
        self.service.start_apply(stuck.id, self.admin, confirm_count=3)
        stuck = self._run(stuck.id)
        stuck.lease_expires_at = _now() - timedelta(seconds=1)
        self.db.session.commit()
        fresh = self.service.preview('fake_close', self.admin)
        self.service.start_apply(fresh.id, self.admin, confirm_count=3)
        self.assertEqual(self._run(stuck.id).status, 'failed')
        self.assertEqual(self._run(fresh.id).status, 'applying')

    # -- apply --------------------------------------------------------------------------------------------------------

    def test_apply_changes_what_was_previewed_and_skips_what_changed(self):
        from models.native import NativeFinding
        run = self.service.preview('fake_close', self.admin)
        extra = self._finding('Low')          # arrived after the preview: not in the run
        self.db.session.get(NativeFinding, self.low[0]).active = False   # a person closed it meanwhile
        self.db.session.commit()
        self.service.start_apply(run.id, self.admin, confirm_count=3)
        self.service.execute_apply(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.applied_count, run.skipped_count, run.failed_count), ('applied', 2, 1, 0))
        self.assertFalse(any(self._active(fid) for fid in self.low))
        self.assertTrue(self._active(extra))
        states = {i.finding_id: (i.state, i.reason_code, i.created_ref) for i in run.items}
        self.assertEqual(states[self.low[0]], ('skipped', 'not_active', None))
        self.assertEqual(states[self.low[1]], ('applied', None, f'fake:{self.low[1]}'))
        self.assertIsNotNone(run.finished_at)
        self.assertIsNone(run.lease_expires_at)

    def test_apply_runs_in_batches(self):
        commits = []
        listener = lambda session: commits.append(1)  # noqa: E731
        event.listen(self.db.session.registry().__class__, 'after_commit', listener)
        try:
            with patch.object(self.service, 'BATCH_SIZE', 2):
                run = self.service.preview('fake_close', self.admin)
                self.service.start_apply(run.id, self.admin, confirm_count=3)
                commits.clear()
                self.service.execute_apply(self.app, run.id)
        finally:
            event.remove(self.db.session.registry().__class__, 'after_commit', listener)
        self.assertEqual(self._run(run.id).applied_count, 3)
        self.assertGreaterEqual(len(commits), 2)   # 3 items at 2 per batch

    def test_a_failing_item_is_counted_not_fatal(self):
        original = FakeCloseKind.apply

        def flaky(kind, session, finding, snapshot, ctx):
            if finding.id == self.low[1]:
                raise RuntimeError('boom')
            return original(kind, session, finding, snapshot, ctx)

        with patch.object(FakeCloseKind, 'apply', flaky):
            run = self._preview_and_apply()
        self.assertEqual((run.status, run.applied_count, run.failed_count), ('applied', 2, 1))
        self.assertTrue(self._active(self.low[1]))

    def test_a_kind_that_rolls_back_stops_the_run(self):
        """A rollback inside an item's savepoint discards the whole batch: the run fails, nothing is counted."""
        original = FakeCloseKind.apply

        def rolls_back(kind, session, finding, snapshot, ctx):
            if finding.id == self.low[1]:
                session.rollback()
                return None
            return original(kind, session, finding, snapshot, ctx)

        with patch.object(FakeCloseKind, 'apply', rolls_back):
            run = self._preview_and_apply()
        self.assertEqual((run.status, run.applied_count), ('failed', 0))
        self.assertTrue(all(self._active(fid) for fid in self.low))
        self.assertEqual({i.state for i in run.items}, {'previewed'})

    def test_job_health_and_audit(self):
        from models import AuditLog, ScheduledJobRun
        run = self._preview_and_apply()
        job = (self.db.session.query(ScheduledJobRun).filter_by(job_name='retro_fake_close')
               .order_by(ScheduledJobRun.id.desc()).first())
        self.assertEqual((job.status, job.items_processed), ('success', 3))
        rows = self.db.session.query(AuditLog).filter(
            AuditLog.action.in_(('retro_run_started', 'retro_run_finished', 'fake_close'))).all()
        by_action = {}
        for row in rows:
            by_action.setdefault(row.action, []).append(row)
        for action in ('retro_run_started', 'retro_run_finished'):
            self.assertEqual(len(by_action[action]), 1)
            self.assertEqual((by_action[action][0].actor_type, by_action[action][0].user_email),
                             ('human', 'retro_admin@test.com'))
            self.assertEqual(by_action[action][0].target_id, str(run.id))
        self.assertEqual(len(by_action['fake_close']), 3)
        for row in by_action['fake_close']:
            self.assertEqual((row.actor_type, row.user_name), ('system', 'Fake Closer'))
            self.assertIn(f'retro run {run.id}, by retro_admin@test.com', row.detail)

    # -- undo ---------------------------------------------------------------------------------------------------------

    def test_undo_reverses_and_skips_what_a_person_changed(self):
        from models import AuditLog
        from models.native import NativeFinding
        run = self._preview_and_apply()
        self.db.session.get(NativeFinding, self.low[2]).active = True    # a person reopened it
        self.db.session.commit()
        self.assertEqual(self.service.undoable_count(run.id), 3)
        self.service.start_undo(run.id, self.admin)
        self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.undone_count, run.undo_skipped_count), ('undone', 2, 1))
        self.assertTrue(all(self._active(fid) for fid in self.low))
        states = {i.finding_id: i.state for i in run.items}
        self.assertEqual(states[self.low[2]], 'undo_skipped')
        self.assertEqual(states[self.low[0]], 'undone')
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='retro_run_undone').count(), 1)
        with self.assertRaises(self.service.RetroRefused) as caught:
            self.service.start_undo(run.id, self.admin)
        self.assertEqual(caught.exception.code, 'not_undoable')

    def test_a_failed_undo_item_stays_undoable(self):
        original = FakeCloseKind.undo

        def flaky(kind, session, finding, item, ctx):
            if item.finding_id == self.low[1]:
                raise RuntimeError('boom')
            return original(kind, session, finding, item, ctx)

        run = self._preview_and_apply()
        self.service.start_undo(run.id, self.admin)
        with patch.object(FakeCloseKind, 'undo', flaky):
            self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.undone_count), ('applied', 2))
        self.assertEqual(self.service.undoable_count(run.id), 1)
        self.service.start_undo(run.id, self.admin)
        self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.undone_count), ('undone', 3))
        self.assertTrue(all(self._active(fid) for fid in self.low))

    def test_a_reaped_worker_stops(self):
        """Another worker reaped this run's lease mid-run: the next batch must not start."""
        original = FakeCloseKind.apply
        run = self.service.preview('fake_close', self.admin)

        def reaped_after_first(kind, session, finding, snapshot, ctx):
            with self.db.engine.begin() as conn:
                conn.execute(text("UPDATE retro_run SET status = 'failed', lease_expires_at = NULL WHERE id = :id"),
                             {'id': run.id})
            return original(kind, session, finding, snapshot, ctx)

        self.service.start_apply(run.id, self.admin, confirm_count=3)
        with patch.object(self.service, 'BATCH_SIZE', 1), patch.object(FakeCloseKind, 'apply', reaped_after_first):
            self.service.execute_apply(self.app, run.id)
        self.assertEqual(self._run(run.id).status, 'failed')
        self.assertEqual(sum(not self._active(fid) for fid in self.low), 0)   # its batch rolled back, no other ran

    # -- a worker that died (ultrareview, 2026-09-30) -----------------------------------------------------------------

    def _dies_on_second_call(self, method):
        """The fake kind's `method`, killing the worker on its second call: with batches of one, after the first batch
        committed."""
        original = getattr(FakeCloseKind, method)
        calls = []

        def dies(kind, *args):
            calls.append(1)
            if len(calls) == 2:
                raise WorkerDied()
            return original(kind, *args)
        return dies

    def _apply_until_the_worker_dies(self):
        run = self.service.preview('fake_close', self.admin)
        self.service.start_apply(run.id, self.admin, confirm_count=3)
        with patch.object(self.service, 'BATCH_SIZE', 1), \
                patch.object(FakeCloseKind, 'apply', self._dies_on_second_call('apply')):
            with self.assertRaises(WorkerDied):
                self.service.execute_apply(self.app, run.id)
        return run.id

    def _lease_runs_out(self, run_id):
        run = self._run(run_id)
        run.lease_expires_at = _now() - timedelta(seconds=1)
        self.db.session.commit()

    def _card(self):
        return next(card for card in self.service.page_context() if card['kind'].key == 'fake_close')

    def test_a_dead_apply_does_not_wedge_its_kind(self):
        """The page reaps it: failed, with the reaper's text, its committed batch still counted and undoable."""
        run_id = self._apply_until_the_worker_dies()
        run = self._run(run_id)
        self.assertEqual((run.status, run.applied_count), ('applying', 1))   # the committed batch is counted
        self._lease_runs_out(run_id)
        card = self._card()
        self.assertFalse(card['busy'])
        run = self._run(run_id)
        self.assertEqual((run.status, run.error), ('failed', 'The run stopped without finishing (lease expired).'))
        self.assertIsNone(run.lease_expires_at)
        self.assertIsNotNone(run.finished_at)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (1, 0, 0))
        self.assertEqual(card['undoable'], {run_id: 1})
        body = self._client('retro_admin').get('/config/retroactive-actions/').get_data(as_text=True)
        self.assertIn(f'/config/retroactive-actions/runs/{run_id}/undo', body)
        self.service.start_undo(run_id, self.admin)
        self.service.execute_undo(self.app, run_id)
        run = self._run(run_id)
        self.assertEqual((run.status, run.undone_count), ('undone', 1))
        self.assertTrue(all(self._active(fid) for fid in self.low))

    def test_start_undo_reaps_a_dead_apply_itself(self):
        """No page view in between: the undo's own reap makes the dead run undoable."""
        run_id = self._apply_until_the_worker_dies()
        self._lease_runs_out(run_id)
        self.service.start_undo(run_id, self.admin)
        self.assertEqual(self._run(run_id).status, 'undoing')
        self.service.execute_undo(self.app, run_id)
        run = self._run(run_id)
        self.assertEqual((run.status, run.undone_count), ('undone', 1))
        self.assertTrue(all(self._active(fid) for fid in self.low))

    def test_a_dead_undo_goes_back_to_applied(self):
        run = self._preview_and_apply()
        self.service.start_undo(run.id, self.admin)
        with patch.object(self.service, 'BATCH_SIZE', 1), \
                patch.object(FakeCloseKind, 'undo', self._dies_on_second_call('undo')):
            with self.assertRaises(WorkerDied):
                self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.undone_count), ('undoing', 1))     # the committed batch is counted
        self._lease_runs_out(run.id)
        card = self._card()
        self.assertFalse(card['busy'])
        run = self._run(run.id)
        self.assertEqual((run.status, run.lease_expires_at, run.undone_count), ('applied', None, 1))
        self.assertEqual(card['undoable'], {run.id: 2})
        self.service.start_undo(run.id, self.admin)
        self.service.execute_undo(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.undone_count), ('undone', 3))
        self.assertTrue(all(self._active(fid) for fid in self.low))

    def test_a_live_run_keeps_the_page_busy_and_is_left_alone(self):
        run = self.service.preview('fake_close', self.admin)
        self.service.start_apply(run.id, self.admin, confirm_count=3)
        lease = self._run(run.id).lease_expires_at
        self.assertTrue(self._card()['busy'])
        with self.assertRaises(self.service.RetroRefused) as caught:
            self.service.start_undo(run.id, self.admin)
        self.assertEqual(caught.exception.code, 'not_undoable')
        run = self._run(run.id)
        self.assertEqual((run.status, run.lease_expires_at, run.error, run.finished_at),
                         ('applying', lease, None, None))

    def test_a_run_that_stops_after_its_first_batch_keeps_its_counts(self):
        from models.native import NativeFinding
        original = FakeCloseKind.apply
        run = self.service.preview('fake_close', self.admin)
        self.db.session.get(NativeFinding, self.low[0]).active = False     # skipped, in the first batch
        self.db.session.commit()

        def rolls_back_in_the_second_batch(kind, session, finding, snapshot, ctx):
            if finding.id == self.low[2]:
                session.rollback()
                return None
            return original(kind, session, finding, snapshot, ctx)

        self.service.start_apply(run.id, self.admin, confirm_count=3)
        with patch.object(self.service, 'BATCH_SIZE', 2), \
                patch.object(FakeCloseKind, 'apply', rolls_back_in_the_second_batch):
            self.service.execute_apply(self.app, run.id)
        run = self._run(run.id)
        self.assertEqual((run.status, run.applied_count, run.skipped_count, run.failed_count), ('failed', 1, 1, 0))
        self.assertEqual({i.finding_id: i.state for i in run.items},
                         {self.low[0]: 'skipped', self.low[1]: 'applied', self.low[2]: 'previewed'})

    def test_the_page_counts_undoable_items_in_one_query_per_kind(self):
        from models.native import NativeFinding
        runs = []
        for _ in range(3):
            runs.append(self._preview_and_apply())
            for fid in self.low:                     # reopened, so the next preview takes them again
                self.db.session.get(NativeFinding, fid).active = True
            self.db.session.commit()
        with sql_counter.statements(self.db.engine) as statements:
            card = self._card()
        self.assertEqual(card['undoable'], {run.id: 3 for run in runs})
        self.assertEqual(len([s for s in statements if 'FROM retro_run_item' in s]), 1)

    # -- page and roles -----------------------------------------------------------------------------------------------

    def _client(self, user_id):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def test_admin_and_sec_admin_reach_the_page(self):
        run = self._preview_and_apply()
        for user_id in ('retro_admin', 'retro_sec'):
            response = self._client(user_id).get('/config/retroactive-actions/')
            self.assertEqual(response.status_code, 200, user_id)
            body = response.get_data(as_text=True)
            self.assertIn('Fake close', body)
            self.assertIn(f'data-retro-run="{run.id}"', body)

    def test_only_the_newest_preview_is_offered(self):
        older = self.service.preview('fake_close', self.admin)
        self._preview_and_apply()
        body = self._client('retro_admin').get('/config/retroactive-actions/').get_data(as_text=True)
        self.assertNotIn(f'/config/retroactive-actions/runs/{older.id}/apply', body)
        self.assertNotIn(f'data-retro-run="{older.id}"', body)

    def test_other_roles_are_turned_away(self):
        client = self._client('retro_user')
        self.assertEqual(client.get('/config/retroactive-actions/').status_code, 302)
        response = client.post('/config/retroactive-actions/fake_close/preview')
        self.assertEqual(response.status_code, 302)
        from models.retro import RetroRun
        self.assertEqual(self.db.session.query(RetroRun).count(), 0)

    def test_the_page_flow(self):
        client = self._client('retro_sec')
        with patch.object(self.service, '_spawn', lambda target, *args: target(*args)):
            response = client.post('/config/retroactive-actions/fake_close/preview')
            self.assertEqual(response.status_code, 302)
            run = self.db.session.query(__import__('models.retro', fromlist=['RetroRun']).RetroRun).one()
            refused = client.post(f'/config/retroactive-actions/runs/{run.id}/apply', data={'confirm_count': '2'},
                                  follow_redirects=True)
            self.assertIn('Type the number of findings shown in the preview', refused.get_data(as_text=True))
            client.post(f'/config/retroactive-actions/runs/{run.id}/apply', data={'confirm_count': '3'})
            self.assertEqual(self._run(run.id).status, 'applied')
            client.post(f'/config/retroactive-actions/runs/{run.id}/undo')
            self.assertEqual(self._run(run.id).status, 'undone')

    # -- migration ----------------------------------------------------------------------------------------------------

    def test_migration_176_is_idempotent(self):
        from services import migration_service
        migration_service._migrate_176_create_retro_run(self.app)
        with self.db.engine.connect() as conn:
            # This worker's schema only (pg_support.index_definitions): under xdist every worker has its own copy of
            # the index, and deparsing another worker's copy fails when its reset_schema() drops it.
            index = pg_support.index_definitions(conn, 'retro_run').get('uq_retro_run_active_kind')
        self.assertIn('UNIQUE', index)
        self.assertIn("'applying'", index)


if __name__ == '__main__':
    unittest.main()
