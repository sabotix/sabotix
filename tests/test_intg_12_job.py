"""INTG-12 part A: the `issue_rules` job as the scheduler registers and calls it (plan §3.11).

The installation switch off (the default) or no enabled rule: the job returns before its claim and records nothing.
Otherwise it claims its 20-minute window, runs the whole engine inside `job_run`, and a second scheduler in the same
window does nothing. The registration, the timetable entry and Job Health's classification are read from the code.
"""
import ast
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_ops_02_claims import _ScheduledJobCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class IssueRulesJobTest(_ScheduledJobCase):

    CLAIMS = ('issue_rules',)

    def counts(self):
        return {'rules': 1, 'staged': 2, 'would_create': 0, 'skipped_rules': 0, 'failed_rules': 0,
                'deferred_rules': 0}

    def test_the_job_is_registered_on_the_timetable_minutes(self):
        job = self.app.apscheduler.get_job('issue_rules_job')
        self.assertIsNotNone(job)
        fields = {field.name: str(field) for field in job.trigger.fields}
        self.assertEqual(fields['minute'], '14,34,54')

    def test_switch_off_or_no_rule_returns_before_the_claim_and_records_nothing(self):
        from models import ScheduledJobClaim
        with patch('services.issue_rule_service.rules_needed', return_value=False), \
                patch('services.issue_rule_service.run_issue_rules') as run:
            self.run_job('issue_rules_job')
        run.assert_not_called()
        self.assertEqual(self.runs('issue_rules'), [])
        self.assertIsNone(self.db.session.query(ScheduledJobClaim).filter_by(job_name='issue_rules').first())

    def test_the_real_switch_decides_rules_needed(self):
        from services import issue_rule_service as service
        settings = self.app.config['SETTINGS_SERVICE']
        original = settings.get('ISSUE_RULES_ENABLED', None)
        try:
            settings.set('ISSUE_RULES_ENABLED', 'false')
            self.assertFalse(service.engine_enabled())
            self.assertFalse(service.rules_needed(self.db.session))
            self.assertEqual(service.run_issue_rules(self.app)['rules'], 0, 'off, the engine does nothing')
        finally:
            settings.set('ISSUE_RULES_ENABLED', original if original is not None else 'false')

    def test_on_it_claims_runs_inside_job_run_and_one_window_has_one_run(self):
        with patch('services.issue_rule_service.rules_needed', return_value=True), \
                patch('services.issue_rule_service.run_issue_rules', return_value=self.counts()) as run:
            self.run_job('issue_rules_job')
            self.run_job('issue_rules_job')       # another scheduler, the same window
        self.assertEqual(run.call_count, 1)
        (row,) = self.runs('issue_rules')
        self.assertEqual(row.status, 'success')

    def test_a_failing_run_is_recorded_failed_not_green(self):
        def boom(app, outcome=None, **_):
            raise RuntimeError('engine broke')
        with patch('services.issue_rule_service.rules_needed', return_value=True), \
                patch('services.issue_rule_service.run_issue_rules', side_effect=boom):
            self.run_job('issue_rules_job')
        (row,) = self.runs('issue_rules')
        self.assertEqual(row.status, 'failed')

    def test_the_whole_engine_call_is_inside_the_job_run_block(self):
        """The scheduler rule: a `with job_run(...)` that holds only its imports records an instant success."""
        tree = ast.parse(open(os.path.join(ROOT, 'app.py')).read())
        found = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == 'scheduled_issue_rules':
                for sub in ast.walk(node):
                    if isinstance(sub, ast.With) and 'job_run' in ast.dump(sub.items[0].context_expr):
                        found.append(sub)
        self.assertEqual(len(found), 1)
        self.assertIn('run_issue_rules', ast.dump(found[0]))


class IssueRuleHintsJobTest(_ScheduledJobCase):
    """ISSUE-EVENTS-01 part C: the minute job that runs the rules for the Projects a scan import (or a reopen) hinted."""

    CLAIMS = ('issue_rule_hints',)

    def test_the_job_is_registered_every_minute(self):
        job = self.app.apscheduler.get_job('issue_rule_hints_job')
        self.assertIsNotNone(job)
        self.assertEqual(job.trigger.interval.total_seconds(), 60)

    def test_it_claims_its_minute_so_a_second_scheduler_does_nothing(self):
        counts = {'hints': 1, 'rules': 1, 'staged': 1, 'would_create': 0, 'skipped_rules': 0, 'failed_hints': 0,
                  'released': 0}
        with patch('services.issue_rule_service.run_issue_rule_hints', return_value=counts) as run:
            self.run_job('issue_rule_hints_job')
            self.run_job('issue_rule_hints_job')       # another scheduler, the same minute
        self.assertEqual(run.call_count, 1)

    def test_a_failure_is_logged_and_does_not_escape_the_scheduler(self):
        with patch('services.issue_rule_service.run_issue_rule_hints', side_effect=RuntimeError('boom')):
            self.run_job('issue_rule_hints_job')

    def test_the_run_is_recorded_when_it_serves_a_hint(self):
        def serve(app, outcome=None, **kwargs):
            outcome.report(processed=1, succeeded=1)
            return {}
        with patch('services.issue_rule_service.run_issue_rule_hints', side_effect=serve):
            self.run_job('issue_rule_hints_job')
        (row,) = self.runs('issue_rule_hints')
        self.assertEqual(row.status, 'success')

    def test_job_run_encloses_the_whole_run(self):
        """The scheduler rule: a `with job_run(...)` that holds only its imports records an instant success."""
        tree = ast.parse(open(os.path.join(ROOT, 'app.py')).read())
        found = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == 'scheduled_issue_rule_hints':
                for sub in ast.walk(node):
                    if isinstance(sub, ast.With) and 'job_run' in ast.dump(sub.items[0].context_expr):
                        found.append(sub)
        self.assertEqual(len(found), 1)
        self.assertIn('run_issue_rule_hints', ast.dump(found[0]))

    def test_job_health_lists_it_as_a_heartbeat_loop_with_a_cadence(self):
        from services import job_health_service as health
        self.assertIn('issue_rule_hints', health.KNOWN_DAILY_JOBS)
        self.assertIn('issue_rule_hints', health.HEARTBEAT_JOBS)
        self.assertEqual(health.HEARTBEAT_JOBS['issue_rule_hints'], 60)
        self.assertEqual(health.JOB_EXPECTED_INTERVAL_SECONDS['issue_rule_hints'], health.HEARTBEAT_SECONDS)
        self.assertNotIn('issue_rule_hints', health.CONDITIONAL_JOBS)
        self.assertNotIn('issue_rule_hints', health.BOOT_ONLY_JOBS)

    def test_the_timetable_gives_the_run_a_one_minute_tick_and_the_sweep_keeps_its_cron(self):
        from services import schedule
        self.assertEqual(schedule.TIMETABLE['issue_rule_hints_job'].runs, ('issue_rule_hints',))
        self.assertEqual(schedule.TIMETABLE['issue_rule_hints_job'].seconds, 60)
        self.assertEqual(schedule.TIMETABLE['issue_rules_job'].minute, '14,34,54')


class ClassificationTest(unittest.TestCase):

    def test_job_health_lists_it_as_a_conditional_job_with_a_reason_and_no_cadence(self):
        from services import job_health_service as health
        self.assertIn('issue_rules', health.KNOWN_DAILY_JOBS)
        self.assertIn('ISSUE_RULES_ENABLED', health.CONDITIONAL_JOBS['issue_rules'])
        self.assertNotIn('issue_rules', health.JOB_EXPECTED_INTERVAL_SECONDS)
        self.assertNotIn('issue_rules', health.BOOT_ONLY_JOBS)

    def test_the_timetable_gives_the_run_a_twenty_minute_cadence(self):
        from services import schedule
        self.assertEqual(schedule.TIMETABLE['issue_rules_job'].runs, ('issue_rules',))
        self.assertEqual(schedule.cadence('issue_rules_job'), 1200)

    def test_the_minutes_are_not_shared_with_any_other_job_through_the_day(self):
        from services import schedule
        mine = {int(m) for m in schedule.TIMETABLE['issue_rules_job'].minute.split(',')}
        for job_id, slot in schedule.TIMETABLE.items():
            if job_id == 'issue_rules_job' or not isinstance(slot, schedule.Cron) or slot.hour != '*':
                continue
            for fire in schedule.fire_times(job_id, schedule._REFERENCE_WEEK,
                                            schedule._REFERENCE_WEEK + schedule.timedelta(hours=1)):
                self.assertNotIn(fire.minute, mine, f'{job_id} fires on minute {fire.minute}')


if __name__ == '__main__':
    unittest.main()
