"""ISSUE-EVENTS-01 part C: a scan import (and a reopen) hints the issue rules; a minute job runs them for that Project.

The import writes one hint per Project into `n_lifecycle_outbox` (destination `issue_rules`, key
`issue_rules:project:<id>:<UTC minute>`, claimable a minute on) inside its own transaction; `record_lifecycle_event`
writes the same hint for `reopened` and `ra_expired_reopened`. `run_issue_rule_hints` claims the due hints with the
outbox's batch claim and runs every enabled rule covering the Project through `evaluate_rule(only_projects=)`, with the
sweep's caps, decision uniqueness and creation keys. The tracker is never called here.
"""
import io
import json
import os
import sys
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import sql_counter
from tests.intg12_support import RuleCase, naive_utc_now

HINT = 'issue_rules'


def _bandit(line):
    """A one-finding Bandit report; the uid carries the line, so another line is another finding."""
    code = f'{line - 1} def run(cmd):\n{line}     subprocess.Popen(cmd, shell=True)\n{line + 1} \n'
    return json.dumps({
        'errors': [], 'generated_at': '2026-10-19T00:00:00Z', 'metrics': {'_totals': {'loc': 10}},
        'results': [{'test_id': 'B602', 'test_name': 'subprocess_popen_with_shell_equals_true',
                     'filename': './app/tasks.py', 'line_number': line, 'line_range': [line],
                     'issue_severity': 'HIGH', 'issue_confidence': 'HIGH',
                     'issue_cwe': {'id': 78, 'link': 'https://cwe.mitre.org/data/definitions/78.html'},
                     'issue_text': 'subprocess call with shell=True identified, security issue.',
                     'code': code, 'more_info': 'https://bandit.readthedocs.io/'}]}).encode()


class HintCase(RuleCase):

    def hints(self, **filters):
        return self.rows(destination=HINT, **filters)

    def queue(self, now, **kwargs):
        from services import issue_rule_service as service
        kwargs.setdefault('reason', 'import')
        count = service.queue_hints(self.db.session, now=now, **kwargs)
        self.db.session.commit()
        return count

    def run_hints(self, now, **kwargs):
        from services import issue_rule_service as service
        return service.run_issue_rule_hints(self.app, now=now, **kwargs)

    def import_bandit(self, line, *, build):
        from services.import_service import ImportService
        ImportService(self.db.session).import_scan(
            file_obj=io.BytesIO(_bandit(line)), filename='bandit.json', product_name='intg02c-project',
            project_name='api', environment_name='main', scan_type='Bandit Scan', service='api', branch_tag='main',
            test_title='Bandit', build_id=str(build))
        self.db.session.expire_all()


class ProducerTest(HintCase):

    def test_one_hint_row_per_project_and_minute_that_waits_a_minute(self):
        self.make_rule()
        t0 = naive_utc_now().replace(second=5, microsecond=0)
        self.assertEqual(self.queue(t0, project_ids=[self.project_id], new=3), 1)
        (row,) = self.hints()
        self.assertEqual(row.event_type, 'issue_rules_hint')
        self.assertEqual(row.event_key, f"issue_rules:project:{self.project_id}:{t0.strftime('%Y%m%d%H%M')}")
        self.assertEqual((row.status, row.aggregate_type, row.aggregate_id), ('pending', 'product', self.project_id))
        self.assertEqual(row.next_attempt_at, t0 + timedelta(seconds=60))
        self.assertEqual(json.loads(row.payload_json)['new'], 3)

    def test_two_imports_in_one_minute_are_one_row_that_waits_for_the_later_one(self):
        """A finding is a candidate a minute after it was created: the row is claimable a minute after the LATEST
        import of the minute, not the first, or the second import's findings would wait for the sweep."""
        self.make_rule()
        t0 = naive_utc_now().replace(second=5, microsecond=0)
        self.queue(t0, project_ids=[self.project_id])
        self.queue(t0 + timedelta(seconds=40), project_ids=[self.project_id])
        (row,) = self.hints()
        self.assertEqual(row.next_attempt_at, t0 + timedelta(seconds=100))
        self.queue(t0 + timedelta(seconds=10), project_ids=[self.project_id])      # an older moment never pulls it back
        self.assertEqual(self.hints()[0].next_attempt_at, t0 + timedelta(seconds=100))

    def test_another_minute_is_another_row_and_another_project_another_row(self):
        self.make_rule()
        t0 = naive_utc_now().replace(second=5, microsecond=0)
        self.queue(t0, project_ids=[self.project_id])
        self.queue(t0 + timedelta(minutes=1), project_ids=[self.project_id])
        self.assertEqual(len(self.hints()), 2)
        self.queue(t0, project_ids=[self.project_id + 1000])
        self.assertEqual(len(self.hints()), 3)

    def test_a_row_already_claimed_is_left_as_it_is(self):
        from services import outbox_service
        self.make_rule()
        t0 = naive_utc_now().replace(second=5, microsecond=0)
        self.queue(t0, project_ids=[self.project_id])
        (claimed,) = outbox_service.claim_batch(self.db.session, destination=HINT, owner='w1',
                                                now=t0 + timedelta(seconds=61))
        self.queue(t0 + timedelta(seconds=50), project_ids=[self.project_id])
        row = self.hints()[0]
        self.assertEqual((row.status, row.next_attempt_at), ('processing', t0 + timedelta(seconds=60)))

    def test_nothing_is_queued_while_the_switch_is_off_or_no_rule_is_on(self):
        t0 = naive_utc_now()
        self.assertEqual(self.queue(t0, project_ids=[self.project_id]), 0, 'no rule')
        rule_id = self.make_rule()
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.assertEqual(self.queue(t0, project_ids=[self.project_id]), 0, 'switch off')
        self.settings.set('ISSUE_RULES_ENABLED', 'true')
        self.rule(rule_id).enabled = False
        self.db.session.commit()
        self.assertEqual(self.queue(t0, project_ids=[self.project_id]), 0, 'rule disabled')
        self.assertEqual(self.hints(), [])

    def test_a_rolled_back_transaction_takes_the_hint_with_it(self):
        from services import issue_rule_service as service
        self.make_rule()
        service.queue_hints(self.db.session, project_ids=[self.project_id], reason='import')
        self.db.session.rollback()
        self.assertEqual(self.hints(), [])

    def test_a_failing_write_is_logged_and_leaves_the_callers_transaction_usable(self):
        from services import issue_rule_service as service
        from models.native import NativeFinding
        self.make_rule()
        with patch('services.outbox_service.enqueue_many', side_effect=RuntimeError('boom')):
            self.assertEqual(service.queue_hints(self.db.session, project_ids=[self.project_id], reason='import'), 0)
        self.assertEqual(self.db.session.query(NativeFinding).count(), 0)       # the session still answers
        self.db.session.commit()

    def test_a_statement_error_inside_the_savepoint_does_not_abort_the_transaction(self):
        from services import issue_rule_service as service
        self.make_rule()

        def bad_statement(session, events, **kwargs):
            session.execute(self.db.text('SELECT * FROM no_such_table_for_this_test'))

        with patch('services.outbox_service.enqueue_many', side_effect=bad_statement):
            self.assertEqual(service.queue_hints(self.db.session, project_ids=[self.project_id], reason='import'), 0)
        self.assertEqual(self.db.session.execute(self.db.text('SELECT 1')).scalar(), 1)


class ReopenHintTest(HintCase):

    def record(self, finding_id, event_type):
        from services.finding_state_service import record_lifecycle_event
        record_lifecycle_event(self.db.session, finding_id, event_type, old_state='false_positive',
                               new_state='active')
        self.db.session.commit()

    def test_reopened_and_ra_expired_reopened_hint_the_findings_project(self):
        self.make_rule()
        finding = self.make_finding('came back')
        self.record(finding, 'reopened')
        (row,) = self.hints()
        self.assertEqual(row.aggregate_id, self.project_id)
        self.assertEqual(json.loads(row.payload_json)['reason'], 'reopened')
        self.db.session.execute(self.db.text('DELETE FROM n_lifecycle_outbox WHERE destination = :d'), {'d': HINT})
        self.db.session.commit()
        self.record(finding, 'ra_expired_reopened')
        self.assertEqual([json.loads(r.payload_json)['reason'] for r in self.hints()], ['ra_expired_reopened'])

    def test_a_closing_event_hints_nothing(self):
        self.make_rule()
        finding = self.make_finding('closing')
        for event_type in ('mitigated', 'false_positive', 'risk_accepted', 'out_of_scope', 'duplicate'):
            self.record(finding, event_type)
        self.assertEqual(self.hints(), [])

    def test_the_hint_is_not_one_of_the_per_finding_lifecycle_destinations(self):
        from services.finding_state_service import LIFECYCLE_EVENT_DESTINATIONS
        self.assertNotIn(HINT, [d for targets in LIFECYCLE_EVENT_DESTINATIONS.values() for d in targets])

    def test_without_a_rule_a_reopen_queues_no_hint(self):
        finding = self.make_finding('came back')
        self.record(finding, 'reopened')
        self.assertEqual(self.hints(), [])


class ImportHintTest(HintCase):

    def setUp(self):
        super().setUp()
        self.make_rule(min_age_days=0)
        self.stamp = naive_utc_now().replace(second=5, microsecond=0)
        patcher = patch('services.issue_rule_service._now', return_value=self.stamp)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_an_import_that_creates_a_finding_queues_one_hint_for_its_project(self):
        self.import_bandit(42, build=1)
        (row,) = self.hints()
        payload = json.loads(row.payload_json)
        self.assertEqual((row.aggregate_id, payload['reason'], payload['new']), (self.project_id, 'import', 1))
        self.assertEqual(row.next_attempt_at, self.stamp + timedelta(seconds=60))
        self.assertIsNotNone(payload['test_import_id'])

    def test_a_second_import_in_the_same_minute_collapses_onto_the_row(self):
        self.import_bandit(42, build=1)
        self.import_bandit(77, build=2)
        self.assertEqual(len(self.hints()), 1)

    def test_an_import_that_creates_nothing_queues_nothing(self):
        self.import_bandit(42, build=1)
        self.db.session.execute(self.db.text('DELETE FROM n_lifecycle_outbox WHERE destination = :d'), {'d': HINT})
        self.db.session.commit()
        self.import_bandit(42, build=2)         # the same finding again: seen, not new
        self.assertEqual(self.hints(), [])

    def test_a_rolled_back_import_leaves_no_hint(self):
        from services.import_service import ImportService
        with patch.object(ImportService, '_commit_import_with_audit', side_effect=RuntimeError('commit failed')):
            with self.assertRaises(Exception):
                self.import_bandit(42, build=1)
        self.db.session.rollback()
        self.assertEqual(self.hints(), [])

    def test_the_hint_costs_a_savepoint_the_rules_check_and_one_insert(self):
        """Measured: the statements `queue_hints` sends during a real import."""
        from services import issue_rule_service as service
        real = service.queue_hints
        seen = {}

        def counting(session, **kwargs):
            with sql_counter.statements(self.db.engine) as statements:
                result = real(session, **kwargs)
            seen['sql'] = list(statements)
            return result

        with patch('services.issue_rule_service.queue_hints', side_effect=counting):
            self.import_bandit(42, build=1)
        sql = seen['sql']
        inserts = [s for s in sql if s.lstrip().upper().startswith('INSERT INTO N_LIFECYCLE_OUTBOX')]
        self.assertEqual(len(inserts), 1, sql)
        self.assertEqual(len(sql), 5, f'{len(sql)} statements per import: {[s[:60] for s in sql]}')


class PassTest(HintCase):

    def staged_creations(self):
        return self.staged_findings()

    def test_a_pass_stages_nothing_before_the_minute_is_out_and_creates_once_it_is(self):
        findings = [self.make_finding(f'f{n}', age_days=0) for n in range(2)]
        rule_id = self.make_rule(min_age_days=0)
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        early = self.run_hints(t0 + timedelta(seconds=30))
        self.assertEqual((early['hints'], early['staged']), (0, 0))
        self.assertEqual(self.staged_creations(), [])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['hints'], counts['rules'], counts['staged'], counts['failed_hints']), (1, 1, 2, 0))
        self.assertEqual(self.staged_creations(), sorted(findings))
        self.assertEqual(self.decisions(rule_id), [(f, 'staged', None) for f in sorted(findings)])
        self.assertEqual(self.hints()[0].status, 'delivered')
        self.assertIsNone(self.rule(rule_id).last_run_at, "a hint's pass leaves the sweep's report alone")
        self.assertEqual(len(self.audits('issue_rule_run')), 1)

    def test_a_finding_younger_than_the_floor_waits_for_the_next_pass(self):
        old = self.make_finding('old', age_days=0)
        young = self.make_finding('young', age_days=0)
        t0 = naive_utc_now()
        self.db.session.execute(self.db.text('UPDATE n_finding SET created = :t WHERE id = :i'),
                                {'t': t0 + timedelta(seconds=30), 'i': young})
        self.db.session.commit()
        self.make_rule(min_age_days=0)
        self.queue(t0, project_ids=[self.project_id])
        self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual(self.staged_creations(), [old], 'a finding must be 60 seconds old')

    def test_a_rule_that_is_not_live_only_writes_would_create(self):
        self.make_finding('a', age_days=0)
        rule_id = self.make_rule(min_age_days=0, mode='dry_run')
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['staged'], counts['would_create']), (0, 1))
        self.assertEqual(self.staged_creations(), [])
        self.assertEqual([d[1] for d in self.decisions(rule_id)], ['would_create'])

    def test_the_daily_cap_is_one_counter_for_the_sweep_and_the_hints(self):
        for n in range(3):
            self.make_finding(f'f{n}')
        rule_id = self.make_rule(daily_cap=2)
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        self.assertEqual(self.run_hints(t0 + timedelta(seconds=61))['staged'], 2)
        self.assertEqual(self.run_rules()['staged'], 0, 'the sweep sees the two the hint pass decided today')
        self.assertEqual(len(self.creations()), 2)
        self.assertEqual(len(self.decisions(rule_id)), 2)

    def test_the_cap_the_sweep_spent_holds_for_the_hint_pass(self):
        for n in range(3):
            self.make_finding(f'f{n}')
        self.make_rule(daily_cap=2)
        self.assertEqual(self.run_rules()['staged'], 2)
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        self.assertEqual(self.run_hints(t0 + timedelta(seconds=61))['staged'], 0)
        self.assertEqual(len(self.creations()), 2)

    def test_the_per_connection_run_cap_holds_in_a_hint_run(self):
        from services import issue_rule_service as service
        for n in range(service.RUN_STAGE_CAP + 5):
            self.make_finding(f'f{n}')
        self.make_rule(daily_cap=500)
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual(counts['staged'], service.RUN_STAGE_CAP)
        self.assertEqual(len(self.creations()), service.RUN_STAGE_CAP)

    def test_the_sweep_after_a_hint_pass_stages_nothing_twice(self):
        self.make_finding('a')
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        self.run_hints(t0 + timedelta(seconds=61))
        self.run_rules()
        self.assertEqual(len(self.creations()), 1)

    def test_a_project_without_a_destination_is_served_with_nothing_staged_and_no_audit(self):
        self.make_finding('a')
        self.make_rule()
        self.binding().enabled = False
        self.db.session.commit()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['hints'], counts['staged'], counts['failed_hints']), (1, 0, 0))
        self.assertEqual(self.hints()[0].status, 'delivered')
        self.assertEqual(self.audits('issue_rule_run'), [])
        self.assertEqual(self.creations(), [])

    def test_a_failing_pass_is_failed_with_the_outbox_backoff_and_no_exception_text(self):
        self.make_finding('a')
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        now = t0 + timedelta(seconds=61)
        with patch('services.issue_rule_service.evaluate_rule', side_effect=RuntimeError('secret detail')):
            counts = self.run_hints(now)
        self.assertEqual((counts['hints'], counts['failed_hints']), (1, 1))
        row = self.hints()[0]
        self.assertEqual((row.status, row.attempts), ('failed', 1))
        self.assertEqual(row.next_attempt_at, now + timedelta(seconds=120))
        self.assertNotIn('secret detail', row.last_error)
        self.assertEqual(self.creations(), [])
        self.assertEqual(self.run_hints(now + timedelta(seconds=60))['hints'], 0, 'the backoff holds')
        retry = self.run_hints(now + timedelta(seconds=121))
        self.assertEqual((retry['hints'], retry['staged']), (1, 1))
        self.assertEqual(self.hints()[0].status, 'delivered')

    def test_two_workers_one_hint_one_pass(self):
        self.make_finding('a')
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        now = t0 + timedelta(seconds=61)
        first = self.run_hints(now, owner='worker-1')
        second = self.run_hints(now, owner='worker-2')
        self.assertEqual((first['hints'], second['hints']), (1, 0))
        self.assertEqual(len(self.creations()), 1)

    def test_a_claimed_row_a_dead_worker_left_is_served_again_after_its_lease(self):
        from services import outbox_service
        self.make_finding('a')
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        now = t0 + timedelta(seconds=61)
        outbox_service.claim_batch(self.db.session, destination=HINT, owner='dead', now=now, lease_seconds=300)
        self.assertEqual(self.run_hints(now + timedelta(seconds=30))['hints'], 0)
        self.assertEqual(self.run_hints(now + timedelta(seconds=301))['hints'], 1)

    def test_the_budget_hands_back_a_hint_it_did_not_reach(self):
        self.make_finding('a')
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        counts = self.run_hints(t0 + timedelta(seconds=61), budget_seconds=-1)
        self.assertEqual((counts['hints'], counts['released']), (0, 1))
        row = self.hints()[0]
        self.assertEqual((row.status, row.attempts), ('pending', 0))

    def test_with_the_switch_off_a_hint_is_served_and_nothing_is_done(self):
        self.make_finding('a')
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        counts = self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual((counts['hints'], counts['staged']), (1, 0))
        self.assertEqual(self.hints()[0].status, 'delivered')

    def test_a_hint_with_no_project_is_a_dead_letter(self):
        from services import outbox_service
        outbox_service.enqueue(self.db.session, event_type='issue_rules_hint', event_key='issue_rules:broken',
                               destinations=[HINT], payload={}, aggregate_type='product', aggregate_id=None)
        self.db.session.commit()
        counts = self.run_hints(naive_utc_now() + timedelta(seconds=5))
        self.assertEqual((counts['hints'], counts['failed_hints']), (1, 1))
        self.assertEqual(self.hints()[0].status, 'dead_letter')

    def test_an_idle_minute_costs_the_claim_and_one_read(self):
        """Measured: a tick with no hint, as `scheduled_issue_rule_hints` runs it (claim, then the batch claim)."""
        from datetime import datetime, timezone
        from services.job_claim_service import claim_time_window
        first = datetime.now(timezone.utc)
        self.assertTrue(claim_time_window(self.db.session, 'issue_rule_hints', 60, now=first))   # the one-off INSERT
        with sql_counter.statements(self.db.engine) as statements:
            self.assertTrue(claim_time_window(self.db.session, 'issue_rule_hints', 60,
                                              now=first + timedelta(seconds=60)))
            counts = self.run_hints(None)
        self.assertEqual(counts['hints'], 0)
        self.assertEqual(len(statements), 2, f'{len(statements)} statements: {[s[:70] for s in statements]}')


class ScopeTest(HintCase):

    def other_project(self, portfolio_id=None):
        from models.native import NativeProject
        project = NativeProject(name='other-project', prod_type_id=portfolio_id)
        self.db.session.add(project)
        self.db.session.commit()
        return project.id

    def test_the_rules_covering_a_project_are_its_own_its_portfolios_and_the_installations(self):
        from models.native import NativeProject
        from services import issue_rule_service as service
        portfolio_id = self.db.session.get(NativeProject, self.project_id).prod_type_id
        own = self.make_rule(name='own')
        by_portfolio = self.make_rule(name='portfolio', scope_type='portfolio', scope_id=portfolio_id)
        everywhere = self.make_rule(name='installation', scope_type='installation', scope_id=None)
        self.make_rule(name='elsewhere', scope_id=self.other_project())
        self.make_rule(name='off', enabled=False)
        self.assertEqual(service._rule_ids_covering(self.db.session, self.project_id), [own, by_portfolio, everywhere])
        self.assertEqual(service._rule_ids_covering(self.db.session, 987654), [])

    def test_evaluate_rule_looks_only_at_the_projects_it_is_given(self):
        from services import issue_rule_service as service
        self.make_finding('a')
        rule_id = self.make_rule()
        rule = self.rule(rule_id)
        state = service.RunState()
        summary = service.evaluate_rule(self.db.session, rule, state, only_projects=[self.other_project()])
        self.assertEqual((summary['matched'], summary['staged']), (0, 0))
        self.db.session.rollback()
        summary = service.evaluate_rule(self.db.session, self.rule(rule_id), service.RunState(),
                                        only_projects=[self.project_id])
        self.assertEqual((summary['matched'], summary['staged']), (1, 1))
        self.db.session.rollback()


class OutboxTest(HintCase):

    def test_enqueue_not_before_keeps_a_row_unclaimable_until_then_and_none_means_now(self):
        from services import outbox_service
        later = naive_utc_now() + timedelta(minutes=5)
        (waiting,) = outbox_service.enqueue(self.db.session, event_type='x', event_key='k1', destinations=['d'],
                                            payload={}, not_before=later)
        (now_row,) = outbox_service.enqueue(self.db.session, event_type='x', event_key='k2', destinations=['d'],
                                            payload={})
        self.db.session.commit()
        self.assertEqual(waiting.next_attempt_at, later)
        self.assertLessEqual(now_row.next_attempt_at, naive_utc_now())
        claimed = outbox_service.claim_batch(self.db.session, destination='d', owner='w')
        self.assertEqual([row.event_key for row in claimed], ['k2'])

    def test_the_destination_is_known_with_a_label_on_the_panel(self):
        from services import outbox_service
        self.make_rule()
        self.queue(naive_utc_now(), project_ids=[self.project_id])
        (row,) = [r for r in outbox_service.outbox_delivery_queue_health() if r['destination'] == HINT]
        self.assertTrue(row['is_known'])
        self.assertEqual(row['consumer'], 'issue_rule_hints')
        self.assertTrue(row['label'])
        self.assertEqual((row['pending'], row['needs_attention']), (1, False))

    def test_the_prune_takes_delivered_hints_and_leaves_pending_ones(self):
        from services.issue_delivery_service import DELIVERED_RETENTION_HOURS, prune_delivered_issue_obligations
        self.make_rule()
        t0 = naive_utc_now()
        self.queue(t0, project_ids=[self.project_id])
        self.queue(t0 + timedelta(minutes=1), project_ids=[self.project_id])
        self.run_hints(t0 + timedelta(seconds=61))
        self.assertEqual(sorted(r.status for r in self.hints()), ['delivered', 'pending'])
        later = t0 + timedelta(hours=DELIVERED_RETENTION_HOURS + 1)
        self.assertEqual(prune_delivered_issue_obligations(self.db.session, now=later), 1)
        self.assertEqual([r.status for r in self.hints()], ['pending'])


class FloorTest(unittest.TestCase):

    def test_the_floor_is_one_minute_and_the_hint_waits_as_long(self):
        from services import issue_rule_service as service
        self.assertEqual(service.MIN_AGE_SECONDS, 60)
        self.assertEqual(service.HINT_DEBOUNCE_SECONDS, service.MIN_AGE_SECONDS)
        self.assertFalse(hasattr(service, 'MIN_AGE_MINUTES'))


if __name__ == '__main__':
    unittest.main()
