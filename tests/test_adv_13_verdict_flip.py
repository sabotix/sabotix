"""CPE-02 part 1 — an ADV-13 content closure follows the name verdict it was made on.

Plan: internal plan CPE-02, Parça 1 (K7). ADV-16 round two already withdraws a content
result whose verdict left `CHECKED_VERDICTS` and reopens the closure on it (`tests/test_adv_16_round_two.py`, with the
verdict set by hand). What this file adds:

- the whole chain with the real verdict recompute: an advisory that is withdrawn, moves to another ecosystem or names
  the finding's own package turns the verdict to `no_local_advisory` / `match`, and the nightly sweep reopens the
  closure as the system actor, with its audit row, whatever the two switches say. `no_local_advisory` is the hand-off
  to the CPE check, so a content closure must not survive it;
- check, lock, check again: a verdict committed between the blockers' read and the close is the one the close reads.
"""
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs  # noqa: E402
from tests.test_adv_13_auto_dismiss import _DbCase  # noqa: E402

FINDING_PACKAGE = 'io.netty:netty-codec-mqtt'
ADVISORY_PACKAGE = 'io.netty:netty-resolver-dns'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _FlipCase(_DbCase):

    def _advisory(self, finding, *, package=ADVISORY_PACKAGE, ecosystem='maven', advisory_id='GHSA-cpe2-flip-0001'):
        from models.native import NativeAdvisoryIntel
        row = NativeAdvisoryIntel(advisory_id=advisory_id, cve=finding.cve, ecosystem=ecosystem, package_name=package,
                                  vulnerable_version_range='< 4.1.135.Final', first_patched_version='4.1.135.Final',
                                  source='osv', updated_at=_now())
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _recompute(self, finding):
        from services.advisory_verdict_service import recompute_advisory_verdicts
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        self.db.session.expire_all()
        from models.native import NativeFindingAdvisoryVerdict
        return self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)

    def _closed_on_content(self):
        """A finding judged by the real recompute, found to carry none of the advisory's code, and closed."""
        finding = self._finding(cve='CVE-2026-91001')
        advisory = self._advisory(finding)
        verdict = self._recompute(finding)
        self.assertIn(verdict.verdict, acs.CHECKED_VERDICTS)
        verdict.content_result = acs.ABSENT
        verdict.content_checked_at = _now()
        verdict.content_evidence = [{'advisory_package': ADVISORY_PACKAGE, 'outcome': acs.DISJOINT}]
        verdict.content_advisory_fingerprint = acs.advisory_fingerprint(verdict)
        self.db.session.commit()
        self.assertEqual(acs.apply_content_dismissals(self.db.session, [finding.id])['dismissed'], 1)
        finding, verdict = self._reload(finding, verdict)
        self.assertTrue(finding.false_p)
        self.assertEqual(verdict.auto_action, acs.AUTO_DISMISSED)
        return finding, advisory

    def _sweep(self):
        """The nightly pass, with the check and the closing both switched off."""
        with mock.patch.object(acs, 'content_check_enabled', return_value=False), \
                mock.patch.object(acs, 'auto_dismiss_enabled', return_value=False), \
                mock.patch.object(acs, '_claim_content_sweep_slot', return_value=True), \
                mock.patch.dict(acs._FETCHERS, {'maven': mock.Mock(side_effect=AssertionError('fetched'))}):
            return acs.run_advisory_content_sweep()


class SweepFollowsTheVerdictTestCase(_FlipCase):

    def _assert_reopened_by_the_system(self, finding, result, verdict_name):
        from models.dashboard import AuditLog
        from models.native import NativeFindingAdvisoryVerdict, NativeFindingLifecycleEvent
        self.assertEqual(result['reopen']['reopened'], 1)
        self.assertEqual(result['dismiss'].get('dismissed'), 0)
        self.db.session.expire_all()
        from models.native import NativeFinding
        finding = self.db.session.get(NativeFinding, finding.id)
        verdict = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertTrue(finding.active)
        self.assertFalse(finding.false_p)
        self.assertEqual(verdict.verdict, verdict_name)
        self.assertEqual((verdict.auto_action, verdict.content_result), (acs.AUTO_REOPENED, acs.UNDECIDED))
        self.assertIsNone(verdict.human_action, 'a system reopen is not a human label')
        audit = self.db.session.query(AuditLog).filter_by(action='advisory_content_auto_reopened',
                                                         target_id=str(finding.id)).one()
        self.assertEqual((audit.actor_type, audit.user_name), ('system', acs.SYSTEM_ACTOR_NAME))
        event = (self.db.session.query(NativeFindingLifecycleEvent)
                 .filter_by(finding_id=finding.id, old_state='false_positive')
                 .order_by(NativeFindingLifecycleEvent.id.desc()).first())
        self.assertIsNotNone(event)
        self.assertEqual(event.actor_email, acs.SYSTEM_ACTOR_EMAIL)

    def test_a_withdrawn_advisory_reopens_the_closure(self):
        finding, advisory = self._closed_on_content()
        self.db.session.delete(advisory)
        self.db.session.commit()
        result = self._sweep()
        self._assert_reopened_by_the_system(finding, result, 'no_local_advisory')

    def test_an_advisory_that_moves_to_another_ecosystem_reopens_the_closure(self):
        # ADV-19's cross-ecosystem class: the CVE's only row is now a Go module. The verdict is no_local_advisory (b),
        # which hands the finding to the CPE check; the content closure made under mismatch must not stay.
        finding, advisory = self._closed_on_content()
        advisory.ecosystem, advisory.package_name = 'go', 'github.com/netty/resolver'
        self.db.session.commit()
        result = self._sweep()
        self._assert_reopened_by_the_system(finding, result, 'no_local_advisory')

    def test_an_advisory_that_names_the_finding_package_reopens_the_closure(self):
        finding, _advisory = self._closed_on_content()
        self._advisory(finding, package=FINDING_PACKAGE, advisory_id='GHSA-cpe2-flip-0002')
        result = self._sweep()
        self._assert_reopened_by_the_system(finding, result, 'match')

    def test_an_open_finding_whose_verdict_moved_is_not_closed_on_its_old_absent(self):
        from models.native import NativeFinding
        finding = self._finding(cve='CVE-2026-91002')
        advisory = self._advisory(finding)
        verdict = self._recompute(finding)
        verdict.content_result, verdict.content_checked_at = acs.ABSENT, _now()
        self.db.session.commit()
        self.db.session.delete(advisory)
        self.db.session.commit()
        verdict = self._recompute(finding)
        self.assertEqual(verdict.verdict, 'no_local_advisory')
        self.assertEqual(verdict.content_result, acs.ABSENT, 'the recompute leaves the content columns alone')
        stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual((stats['dismissed'], stats['blocked']), (0, {acs.BLOCK_VERDICT_NOT_CHECKED: 1}))
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, finding.id).false_p)


class CheckLockCheckTestCase(_FlipCase):

    def _absent_finding(self, cve):
        finding = self._finding(cve=cve)
        self._advisory(finding)
        verdict = self._recompute(finding)
        self.assertIn(verdict.verdict, acs.CHECKED_VERDICTS)
        verdict.content_result, verdict.content_checked_at = acs.ABSENT, _now()
        self.db.session.commit()
        return finding

    def _other_connection(self, sql, **params):
        from sqlalchemy import text
        with self.db.engine.connect() as conn:
            result = conn.execute(text(sql), params)
            conn.commit()
            return result.rowcount

    def _verdict_is_free(self, finding_id):
        """Whether another connection can lock the verdict row right now (`NOWAIT`)."""
        from sqlalchemy import exc, text
        with self.db.engine.connect() as conn:
            try:
                conn.execute(text('SELECT finding_id FROM n_finding_advisory_verdict WHERE finding_id = :f '
                                  'FOR UPDATE NOWAIT'), {'f': finding_id})
                return True
            except exc.OperationalError:
                return False
            finally:
                conn.rollback()

    def test_a_verdict_committed_after_the_first_check_is_the_one_the_close_reads(self):
        from models.native import NativeFinding
        finding = self._absent_finding('CVE-2026-91003')
        real = acs.dismissal_blocker
        calls = []

        def blocker_then_recompute_commits(session, f, v, **kw):
            answer = real(session, f, v, **kw)
            calls.append((v.verdict, answer))
            if len(calls) == 1:
                # Another worker's verdict recompute commits between the read and the close.
                self.assertEqual(self._other_connection(
                    "UPDATE n_finding_advisory_verdict SET verdict = 'no_local_advisory' WHERE finding_id = :f",
                    f=f.id), 1)
            return answer

        with mock.patch.object(acs, 'dismissal_blocker', side_effect=blocker_then_recompute_commits):
            stats = acs.apply_content_dismissals(self.db.session, [finding.id])

        self.assertEqual(calls[0][1], None, 'the first read would have closed it')
        self.assertEqual(calls[1], ('no_local_advisory', acs.BLOCK_VERDICT_NOT_CHECKED))
        self.assertEqual((stats['dismissed'], stats['blocked']), (0, {acs.BLOCK_VERDICT_NOT_CHECKED: 1}))
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, finding.id).false_p)
        self.assertTrue(self._verdict_is_free(finding.id), 'a blocked recheck releases its locks')

    def test_the_verdict_row_is_locked_while_the_finding_is_closed(self):
        from services import false_positive_service as fps
        finding = self._absent_finding('CVE-2026-91004')
        real = fps.mark_false_positive
        seen = []

        def close_and_probe(finding_id, **kw):
            seen.append(self._verdict_is_free(finding_id))
            return real(finding_id, **kw)

        with mock.patch.object(fps, 'mark_false_positive', side_effect=close_and_probe):
            stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual(stats['dismissed'], 1)
        self.assertEqual(seen, [False], 'a verdict upsert waits for the close to commit')
        self.assertTrue(self._verdict_is_free(finding.id), 'the commit releases the lock')

    def _no_lock_on(self, table, finding_id):
        """Whether another connection can take `FOR UPDATE NOWAIT` on the row right now."""
        from sqlalchemy import exc, text
        column = 'id' if table == 'n_finding' else 'finding_id'
        with self.db.engine.connect() as conn:
            try:
                conn.execute(text(f'SELECT 1 FROM {table} WHERE {column} = :f FOR UPDATE NOWAIT'), {'f': finding_id})
                return True
            except exc.OperationalError:
                return False
            finally:
                conn.rollback()

    def _wait_for_a_lock_wait(self, pid_of, timeout=15.0):
        """Whether the backend `pid_of()` names comes to wait on a lock. Only that backend: xdist workers share the
        database (one schema each), so any other worker's lock wait would end the wait early."""
        import time
        from sqlalchemy import text
        deadline = time.monotonic() + timeout
        with self.db.engine.connect() as conn:
            while time.monotonic() < deadline:
                pid = pid_of()
                if pid is not None:
                    waiting = conn.execute(text(
                        "SELECT count(*) FROM pg_stat_activity WHERE pid = :pid AND wait_event_type = 'Lock'"),
                        {'pid': pid}).scalar()
                    conn.rollback()
                    if waiting:
                        return True
                time.sleep(0.05)
        return False

    def test_lock_order_with_an_open_verdict_recompute(self):
        """The order argued in the plan's İlerleme note, on the real code: the verdict recompute (the sweep's and the
        import worker's) holds verdict rows and no finding row, so a close that holds the finding waits for it and
        then reads what it committed. No deadlock is possible: nothing holds a verdict row while it waits for that
        finding."""
        import threading
        from sqlalchemy.orm import Session
        from models.native import NativeAdvisoryIntel, NativeFinding
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding = self._absent_finding('CVE-2026-91006')
        fid = finding.id
        self.db.session.query(NativeAdvisoryIntel).filter_by(cve='CVE-2026-91006').delete()
        self.db.session.commit()

        conn = self.db.engine.connect()
        self.addCleanup(conn.close)
        outer = conn.begin()
        recompute = Session(bind=conn, join_transaction_mode='create_savepoint')
        self.addCleanup(recompute.close)
        recompute_advisory_verdicts(session=recompute, finding_ids=[fid])   # its commit releases only a savepoint
        self.assertFalse(self._no_lock_on('n_finding_advisory_verdict', fid), 'the recompute holds the verdict row')
        self.assertTrue(self._no_lock_on('n_finding', fid), 'and no lock on the finding')

        result = {}

        def close():
            with self.app.app_context():
                from models import db
                try:
                    from sqlalchemy import text
                    result['pid'] = db.session.execute(text('SELECT pg_backend_pid()')).scalar()
                    result['stats'] = acs.apply_content_dismissals(db.session, [fid])
                finally:
                    db.session.remove()

        worker = threading.Thread(target=close)
        worker.start()
        try:
            self.assertTrue(self._wait_for_a_lock_wait(lambda: result.get('pid')), 'the close waits on the verdict row')
            self.assertFalse(self._no_lock_on('n_finding', fid), 'holding its finding')
        finally:
            outer.commit()
            worker.join(30)
        self.assertFalse(worker.is_alive())
        self.assertEqual((result['stats']['dismissed'], result['stats']['blocked']),
                         (0, {acs.BLOCK_VERDICT_NOT_CHECKED: 1}))
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, fid).false_p)

    def test_a_finding_blocked_on_the_first_read_takes_no_lock(self):
        finding = self._absent_finding('CVE-2026-91005')
        with mock.patch.object(acs, '_lock_for_closing', side_effect=AssertionError('locked')), \
                mock.patch('services.threat_intel_service.kev_or_urgent_blocker', return_value='kev_listed'):
            stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual((stats['dismissed'], stats['blocked']), (0, {'kev_listed': 1}))


if __name__ == '__main__':
    unittest.main()
