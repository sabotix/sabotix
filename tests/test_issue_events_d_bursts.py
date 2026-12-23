"""ISSUE-EVENTS-01 part D: a burst drains one cap a minute, and a re-import that reactivates a finding lets the rules
look at it again.

A hint pass that `RUN_STAGE_CAP` cut short (it staged creations and deferred others as `run_cap`) writes a follow-up
hint for the next minute; a pass that stopped for the daily cap, that staged nothing, or that failed writes none, so
the chain ends. The import deletes the `skipped` decisions with reason `not_active` / `pending_risk_acceptance` of the
findings its ledger says it reactivated (owner answer Q3 a), in its own transaction and a savepoint.
"""
import json
import os
import sys
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import sql_counter
from tests.intg12_support import naive_utc_now
from tests.test_issue_events_c_hints import HINT, HintCase


def _is_delete(statement):
    return statement.lstrip().upper().startswith('DELETE FROM N_ISSUE_RULE_DECISION')


class BurstCase(HintCase):

    def moment(self):
        """A UTC moment a couple of minutes ahead, at second 5: every finding made now is older than the floor at
        `moment() + 61 s`, and the minute arithmetic of the follow-up keys does not depend on the wall clock."""
        return (naive_utc_now() + timedelta(minutes=2)).replace(second=5, microsecond=0)

    def many(self, n):
        for index in range(n):
            self.make_finding(f'f{index}', age_days=0)

    def settle_deliveries(self):
        """The delivery job carried what the last pass staged: nothing of it waits in the queue any more."""
        self.db.session.execute(self.db.text(
            "UPDATE n_lifecycle_outbox SET status = 'delivered' WHERE destination = 'issue_tracker'"))
        self.db.session.commit()

    def pending_hints(self):
        return [row for row in self.hints() if row.status == 'pending']

    def decide(self, rule_id, finding_id, outcome, reason=None):
        from models.native import NativeIssueRuleDecision
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=finding_id, outcome=outcome,
                                                    reason=reason, decided_at=naive_utc_now()))
        self.db.session.commit()

    def close_finding(self, finding_id):
        self.db.session.execute(self.db.text('UPDATE n_finding SET active = false, mitigated = :t WHERE id = :i'),
                                {'t': naive_utc_now(), 'i': finding_id})
        self.db.session.commit()


class FollowUpTest(BurstCase):

    def test_120_candidates_are_staged_50_50_20_over_three_minutes(self):
        from services import issue_rule_service as service
        self.many(120)
        rule_id = self.make_rule(min_age_days=0, daily_cap=500)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])

        now1 = t0 + timedelta(seconds=61)
        first = self.run_hints(now1)
        self.assertEqual((first['staged'], first['follow_ups'], first['failed_hints']), (service.RUN_STAGE_CAP, 1, 0))
        (follow_up,) = self.pending_hints()
        self.assertEqual(follow_up.event_key, service.hint_event_key(self.project_id, now1 + timedelta(seconds=60)))
        self.assertEqual(follow_up.next_attempt_at, now1 + timedelta(seconds=60))
        self.assertEqual(json.loads(follow_up.payload_json)['reason'], 'follow_up')
        self.assertEqual(follow_up.aggregate_id, self.project_id)
        self.settle_deliveries()

        self.assertEqual(self.run_hints(now1 + timedelta(seconds=30))['hints'], 0, 'not due before its minute')

        now2 = now1 + timedelta(seconds=61)
        second = self.run_hints(now2)
        self.assertEqual((second['staged'], second['follow_ups']), (service.RUN_STAGE_CAP, 1))
        self.settle_deliveries()

        now3 = now2 + timedelta(seconds=61)
        third = self.run_hints(now3)
        self.assertEqual((third['staged'], third['follow_ups']), (20, 0), 'the last pass ends the chain')
        self.assertEqual(self.pending_hints(), [])
        self.assertEqual(self.run_hints(now3 + timedelta(seconds=61))['hints'], 0)
        self.assertEqual(len(self.decisions(rule_id)), 120)
        self.assertEqual({outcome for _f, outcome, _r in self.decisions(rule_id)}, {'staged'})

    def test_a_daily_cap_deferral_writes_no_follow_up(self):
        self.many(70)
        self.make_rule(min_age_days=0, daily_cap=10)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['staged'], counts['follow_ups']), (10, 0))
        self.assertEqual(self.pending_hints(), [])

    def test_the_daily_cap_that_ends_a_burst_ends_the_chain(self):
        """60 a day, 120 candidates: the first pass is cut by the connection cap, the second by the day."""
        from services import issue_rule_service as service
        self.many(120)
        self.make_rule(min_age_days=0, daily_cap=60)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        now1 = t0 + timedelta(seconds=61)
        self.assertEqual(self.run_hints(now1)['follow_ups'], 1)
        self.settle_deliveries()
        second = self.run_hints(now1 + timedelta(seconds=61))
        self.assertEqual((second['staged'], second['follow_ups']), (60 - service.RUN_STAGE_CAP, 0))
        self.assertEqual(self.pending_hints(), [])

    def test_a_daily_cap_equal_to_the_connection_cap_has_nothing_to_follow_up(self):
        from services import issue_rule_service as service
        self.many(120)
        self.make_rule(min_age_days=0, daily_cap=service.RUN_STAGE_CAP)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['staged'], counts['follow_ups']), (service.RUN_STAGE_CAP, 0))

    def test_a_pass_that_staged_nothing_because_the_queue_is_full_ends_the_chain(self):
        """The connection's queue still holds the first pass's creations: the follow-up stages nothing and writes
        no further hint; the sweep covers the rest. This is the bound: every link of the chain staged something."""
        self.many(120)
        self.make_rule(min_age_days=0, daily_cap=500)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        now1 = t0 + timedelta(seconds=61)
        self.assertEqual(self.run_hints(now1)['follow_ups'], 1)
        blocked = self.run_hints(now1 + timedelta(seconds=61))          # no delivery in between
        self.assertEqual((blocked['hints'], blocked['staged'], blocked['follow_ups']), (1, 0, 0))
        self.assertEqual(self.pending_hints(), [])

    def test_a_dry_run_rule_has_no_cap_and_writes_no_follow_up(self):
        self.many(60)
        self.make_rule(min_age_days=0, daily_cap=500, mode='dry_run')
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['would_create'], counts['follow_ups']), (60, 0))

    def test_a_failed_pass_writes_no_follow_up_and_the_outbox_retries_it(self):
        from services import issue_rule_service as service
        self.many(60)
        self.make_rule(min_age_days=0, daily_cap=500)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        real = service.evaluate_rule

        def broken(session, rule, state, **kwargs):
            real(session, rule, state, **kwargs)
            raise RuntimeError('boom after the work')

        with patch('services.issue_rule_service.evaluate_rule', side_effect=broken):
            counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['failed_hints'], counts['follow_ups']), (1, 0))
        self.assertEqual([(row.status, row.attempts) for row in self.hints()], [('failed', 1)])
        self.assertEqual(self.pending_hints(), [])

    def test_a_follow_up_joins_an_import_hint_of_the_same_minute(self):
        from services import issue_rule_service as service
        self.many(120)
        self.make_rule(min_age_days=0, daily_cap=500)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        now1 = t0 + timedelta(seconds=61)
        self.queue(now1 + timedelta(seconds=55), project_ids=[self.project_id])     # an import in the follow-up's minute
        self.run_hints(now1)
        (pending,) = self.pending_hints()
        self.assertEqual(pending.event_key, service.hint_event_key(self.project_id, now1 + timedelta(seconds=60)))
        self.assertEqual(pending.next_attempt_at, now1 + timedelta(seconds=115), 'the later due moment wins')

    def test_the_follow_up_costs_one_savepoint_the_rules_check_and_one_insert(self):
        from services import issue_rule_service as service
        self.many(60)
        self.make_rule(min_age_days=0, daily_cap=500)
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        real = service.queue_hints
        seen = {}

        def counting(session, **kwargs):
            with sql_counter.statements(self.db.engine) as statements:
                result = real(session, **kwargs)
            seen['sql'] = list(statements)
            return result

        with patch('services.issue_rule_service.queue_hints', side_effect=counting):
            self.run_hints(t0 + timedelta(seconds=61))
        sql = seen['sql']
        inserts = [s for s in sql if s.lstrip().upper().startswith('INSERT INTO N_LIFECYCLE_OUTBOX')]
        self.assertEqual(len(inserts), 1, sql)
        self.assertEqual(len(sql), 5, f'{len(sql)} statements per follow-up: {[s[:60] for s in sql]}')


class ReactivationResetTest(BurstCase):
    """`_reset_issue_rule_decisions_for_import` on its own."""

    def reset(self, ids, test_import_id=0):
        from services.import_service import _reset_issue_rule_decisions_for_import
        deleted = _reset_issue_rule_decisions_for_import(self.db.session, ids, test_import_id)
        self.db.session.commit()
        return deleted

    def test_only_not_active_and_pending_risk_acceptance_skips_are_deleted_for_every_rule(self):
        finding = self.make_finding('a', age_days=0)
        other = self.make_finding('b', age_days=0)
        a, b, c, d = [self.make_rule(name=f'Rule {n}', min_age_days=0) for n in range(4)]
        self.decide(a, finding, 'skipped', 'not_active')
        self.decide(b, finding, 'skipped', 'pending_risk_acceptance')
        self.decide(c, finding, 'skipped', 'person_excluded')
        self.decide(d, finding, 'created')
        self.decide(a, other, 'skipped', 'not_active')
        self.assertEqual(self.reset([finding]), 2)
        self.assertEqual(self.decisions(), [(finding, 'skipped', 'person_excluded'), (finding, 'created', None),
                                            (other, 'skipped', 'not_active')])

    def test_the_rule_looks_at_the_finding_again_after_the_reset(self):
        finding = self.make_finding('a', age_days=0)
        rule_id = self.make_rule(min_age_days=0)
        self.decide(rule_id, finding, 'skipped', 'not_active')
        t0 = self.moment()
        self.queue(t0, project_ids=[self.project_id])
        self.assertEqual(self.run_hints(t0 + timedelta(seconds=61))['staged'], 0, 'decided once stays decided')
        self.reset([finding])
        self.queue(t0 + timedelta(minutes=5), project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(minutes=5, seconds=61))
        self.assertEqual(counts['staged'], 1)
        self.assertEqual(self.decisions(rule_id), [(finding, 'staged', None)])

    def test_a_reset_of_nothing_costs_no_statement_and_a_reset_a_savepoint_and_one_delete(self):
        finding = self.make_finding('a', age_days=0)
        rule_id = self.make_rule(min_age_days=0)
        self.decide(rule_id, finding, 'skipped', 'not_active')
        with sql_counter.statements(self.db.engine) as statements:
            self.assertEqual(self.reset([]), 0)
        self.assertEqual(list(statements), [])
        self.db.session.rollback()
        with sql_counter.statements(self.db.engine) as statements:
            from services.import_service import _reset_issue_rule_decisions_for_import
            self.assertEqual(_reset_issue_rule_decisions_for_import(self.db.session, [finding], 0), 1)
        sql = list(statements)
        self.assertEqual(len([s for s in sql if _is_delete(s)]), 1, sql)
        self.assertEqual(len(sql), 3, f'{len(sql)} statements: {[s[:60] for s in sql]}')

    def test_a_large_import_is_one_delete_per_thousand_findings(self):
        from services.import_service import _reset_issue_rule_decisions_for_import
        with sql_counter.statements(self.db.engine) as statements:
            _reset_issue_rule_decisions_for_import(self.db.session, list(range(1, 2501)), 0)
        sql = list(statements)
        self.assertEqual(len([s for s in sql if _is_delete(s)]), 3, sql)
        self.assertEqual(len(sql), 5, f'{len(sql)} statements: {[s[:60] for s in sql]}')

    def test_a_failure_is_logged_and_leaves_the_session_usable(self):
        finding = self.make_finding('a', age_days=0)
        rule_id = self.make_rule(min_age_days=0)
        self.decide(rule_id, finding, 'skipped', 'not_active')
        with patch('services.issue_rule_service.REACTIVATION_RESET_REASONS', None):
            with self.assertLogs('services.import_service', level='WARNING'):
                self.assertEqual(self.reset([finding]), 0)
        self.assertEqual(self.decisions(rule_id), [(finding, 'skipped', 'not_active')])


class ImportResetTest(BurstCase):
    """The same through a real re-import: the ledger's `reactivated` set drives the delete."""

    def setUp(self):
        super().setUp()
        self.rule_a = self.make_rule(name='A', min_age_days=0)
        self.rule_b = self.make_rule(name='B', min_age_days=0)
        self.rule_c = self.make_rule(name='C', min_age_days=0)
        self.import_bandit(42, build=1)
        from models.native import NativeFinding
        self.finding_id = self.db.session.query(NativeFinding.id).order_by(NativeFinding.id).first()[0]
        self.bystander = self.make_finding('untouched', age_days=0)

    def test_a_reactivating_re_import_deletes_the_two_decisions_and_keeps_the_rest(self):
        self.close_finding(self.finding_id)
        self.decide(self.rule_a, self.finding_id, 'skipped', 'not_active')
        self.decide(self.rule_b, self.finding_id, 'skipped', 'pending_risk_acceptance')
        self.decide(self.rule_c, self.finding_id, 'skipped', 'person_excluded')
        self.decide(self.rule_a, self.bystander, 'skipped', 'not_active')
        self.db.session.execute(self.db.text('DELETE FROM n_lifecycle_outbox WHERE destination = :d'), {'d': HINT})
        self.db.session.commit()

        self.import_bandit(42, build=2)

        from models.native import NativeFinding
        self.assertTrue(self.db.session.get(NativeFinding, self.finding_id).active, 'the import reactivated it')
        self.assertEqual(self.decisions(), [(self.finding_id, 'skipped', 'person_excluded'),
                                            (self.bystander, 'skipped', 'not_active')])
        (hint,) = self.pending_hints()
        self.assertEqual((hint.aggregate_id, json.loads(hint.payload_json)['reactivated']), (self.project_id, 1),
                         'the import hinted the Project, so the rules look again')

    def test_a_re_import_that_reactivates_nothing_keeps_every_decision(self):
        self.decide(self.rule_a, self.finding_id, 'skipped', 'not_active')
        self.import_bandit(42, build=2)         # the finding is open and seen: nothing reactivated
        self.assertEqual(self.decisions(), [(self.finding_id, 'skipped', 'not_active')])

    def test_the_syncs_and_the_reset_read_one_ledger_set(self):
        from services import import_service
        self.close_finding(self.finding_id)
        self.decide(self.rule_a, self.finding_id, 'skipped', 'not_active')
        calls = {}
        real_sync = import_service._stage_issue_syncs_for_import
        real_reset = import_service._reset_issue_rule_decisions_for_import

        def sync(session, ids, test_import_id):
            calls['sync'] = list(ids)
            return real_sync(session, ids, test_import_id)

        def reset(session, ids, test_import_id):
            calls['reset'] = list(ids)
            return real_reset(session, ids, test_import_id)

        with patch.object(import_service, '_stage_issue_syncs_for_import', side_effect=sync), \
                patch.object(import_service, '_reset_issue_rule_decisions_for_import', side_effect=reset):
            self.import_bandit(42, build=2)
        self.assertEqual(calls['reset'], [self.finding_id])
        self.assertEqual(calls['sync'], [self.finding_id], 'one ledger read: the syncs get closed + reactivated')

    def test_a_rolled_back_import_keeps_the_decision(self):
        from services.import_service import ImportService
        self.close_finding(self.finding_id)
        self.decide(self.rule_a, self.finding_id, 'skipped', 'not_active')
        with patch.object(ImportService, '_commit_import_with_audit', side_effect=RuntimeError('commit failed')):
            with self.assertRaises(Exception):
                self.import_bandit(42, build=2)
        self.db.session.rollback()
        self.assertEqual(self.decisions(), [(self.finding_id, 'skipped', 'not_active')])

    def test_a_failing_reset_never_fails_the_import(self):
        self.close_finding(self.finding_id)
        self.decide(self.rule_a, self.finding_id, 'skipped', 'not_active')
        with patch('services.issue_rule_service.REACTIVATION_RESET_REASONS', None):
            self.import_bandit(42, build=2)
        from models.native import NativeFinding
        self.assertTrue(self.db.session.get(NativeFinding, self.finding_id).active)
        self.assertEqual(self.decisions(), [(self.finding_id, 'skipped', 'not_active')])

    def test_the_reset_adds_one_delete_and_a_savepoint_to_the_import(self):
        from services import import_service
        self.close_finding(self.finding_id)
        self.decide(self.rule_a, self.finding_id, 'skipped', 'not_active')
        real = import_service._reset_issue_rule_decisions_for_import
        seen = {}

        def counting(session, ids, test_import_id):
            with sql_counter.statements(self.db.engine) as statements:
                result = real(session, ids, test_import_id)
            seen['sql'] = list(statements)
            return result

        with patch.object(import_service, '_reset_issue_rule_decisions_for_import', side_effect=counting):
            self.import_bandit(42, build=2)
        sql = seen['sql']
        self.assertEqual(len(sql), 3, f'{len(sql)} statements: {[s[:60] for s in sql]}')
        self.assertEqual(len([s for s in sql if _is_delete(s)]), 1, sql)
