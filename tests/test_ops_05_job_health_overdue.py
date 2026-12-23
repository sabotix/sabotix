"""OPS-05: Job Health calls a job overdue when a slot its schedule says was due has passed, plus a grace, and no
success covers it.

It was the time since the last success against max(26 hours, 1.2 x the cadence). A 5-second loop, a 2-minute
reconcile and the hourly jobs were overdue only after a day, so a stopped scheduler did not show for a day (app.py
describes a 9-hour outage nobody saw; OPS-03 plan section 1.3.6). A weekly report whose day moved later showed Overdue
until it next ran, because the interval counted from the last run and not from the slot the schedule said was due.

The rule per kind (services/job_health_service.py, `job_overdue`):
- a cron job: its latest fire time (services/schedule.py) at least the grace ago, 90 minutes (the misfire grace and
  how long a run takes); a daily or weekly job's slot is covered by a success anywhere in the UTC date or week its
  claim takes, and a day with a second pass (the intel chain's 06:15) is judged after that pass;
- a weekly report: the same, from the slot the current Mail settings give, in the Turkey-time week its claim takes;
  a slot from before the setting's last change is not judged;
- an interval loop: three cycles without a success, the heartbeat for a heartbeat loop;
- conditional, boot-only and on-demand jobs: never;
- the intel chain's first three steps (`vuln_intel_fetch`, `advisory_intel_fetch`, `no_fix_auto_ra`): the cron rule
  while their switch is on, never while it is off (they return before their claim and record nothing).

Times are Turkey time (`at`), as the timetable gives them.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import job_health_service as health
from services import schedule

IST = ZoneInfo('Europe/Istanbul')
UTC = timezone.utc
#: What the intel chain records, less the content sweep, which is conditional.
CHAIN_STEPS = tuple(name for name in schedule.TIMETABLE['intel_chain_job'].runs if name not in health.CONDITIONAL_JOBS)


def at(*parts):
    """A moment in Turkey time."""
    return datetime(*parts, tzinfo=IST)


class Settings(dict):
    """A SettingsService stand-in: `get(key, default)` over a dict."""

    def get(self, key, default=None):
        return dict.get(self, key, default)


#: The three steps record no run while their switch is off, and the switches are off until an admin turns them on
#: (SwitchGatedStepTest). The schedule rules below are about the schedule, so they run with the switches on.
SWITCHES = {'vuln_intel_fetch': 'VULN_INTEL_AUTO_FETCH_ENABLED',
            'advisory_intel_fetch': 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED',
            'no_fix_auto_ra': 'NO_FIX_AUTO_RA_ENABLED'}


class _Rule(unittest.TestCase):

    def setUp(self):
        self.settings = Settings({key: 'true' for key in SWITCHES.values()})
        self.changes = {}

    def judge(self, name, last_success, now):
        return health.job_overdue(name, last_success, now, self.settings, self.changes)

    def assertOverdue(self, name, last_success, now, due=None):
        overdue, got = self.judge(name, last_success, now)
        self.assertTrue(overdue, f'{name}: last success {last_success}, now {now}')
        if due is not None:
            self.assertEqual(got, due)

    def assertNotOverdue(self, name, last_success, now):
        overdue, _due = self.judge(name, last_success, now)
        self.assertFalse(overdue, f'{name}: last success {last_success}, now {now}')


class DailyCronJobTest(_Rule):
    """ra_expiration_check_job, 03:05: judged at 04:35, 90 minutes after its slot."""

    JOB = 'ra_expiration_check_job'

    def test_the_grace_is_the_misfire_grace_and_the_runs_allowance(self):
        self.assertEqual(health.OVERDUE_GRACE_SECONDS, schedule.MISFIRE_GRACE_SECONDS + health.RUN_ALLOWANCE_SECONDS)
        self.assertEqual(health.OVERDUE_GRACE_SECONDS, 90 * 60)

    def test_judged_just_after_the_grace_not_before(self):
        yesterday = at(2026, 10, 6, 3, 5, 10)
        self.assertNotOverdue(self.JOB, yesterday, at(2026, 10, 7, 4, 34, 59))
        self.assertOverdue(self.JOB, yesterday, at(2026, 10, 7, 4, 35), due=at(2026, 10, 7, 3, 5))

    def test_the_days_run_covers_the_day(self):
        today = at(2026, 10, 7, 3, 5, 10)
        for now in (at(2026, 10, 7, 4, 35), at(2026, 10, 7, 23, 59), at(2026, 10, 8, 4, 34, 59)):
            with self.subTest(now=now):
                self.assertNotOverdue(self.JOB, today, now)
        self.assertOverdue(self.JOB, today, at(2026, 10, 8, 4, 35))

    def test_a_run_earlier_on_the_claims_date_covers_the_slot(self):
        """The day's claim is the UTC date (from 03:00 Turkey time): a manual run at 03:01 takes it, and the 03:05 run
        finds it taken. A run at 02:59 is the day before's."""
        self.assertNotOverdue(self.JOB, at(2026, 10, 7, 3, 1), at(2026, 10, 7, 6, 0))
        self.assertOverdue(self.JOB, at(2026, 10, 7, 2, 59), at(2026, 10, 7, 6, 0))

    def test_a_restart_that_lost_the_days_only_slot_is_overdue(self):
        """A scheduler that starts after 03:05 fires next at tomorrow's 03:05: the day's expiry did not run, and that
        is what the panel says (it is not a false alarm; the intel chain has a second pass for this, see below)."""
        self.assertOverdue(self.JOB, at(2026, 10, 6, 3, 5, 10), at(2026, 10, 7, 12, 0), due=at(2026, 10, 7, 3, 5))

    def test_never_run_is_overdue(self):
        self.assertOverdue(self.JOB, None, at(2026, 10, 7, 12, 0))


class HourlyCronJobTest(_Rule):
    """stale_scan_check_job: hourly at :04, 08:04 to 17:04 (OPS-02 S3)."""

    JOB = 'stale_scan_check'

    def test_judged_by_its_latest_slot(self):
        last = at(2026, 10, 7, 10, 4, 30)
        self.assertNotOverdue(self.JOB, last, at(2026, 10, 7, 12, 33, 59))
        self.assertOverdue(self.JOB, last, at(2026, 10, 7, 12, 34), due=at(2026, 10, 7, 11, 4))

    def test_the_night_has_no_slot(self):
        last = at(2026, 10, 7, 17, 4, 30)
        for now in (at(2026, 10, 7, 23, 0), at(2026, 10, 8, 3, 0), at(2026, 10, 8, 9, 33, 59)):
            with self.subTest(now=now):
                self.assertNotOverdue(self.JOB, last, now)
        self.assertOverdue(self.JOB, last, at(2026, 10, 8, 9, 34), due=at(2026, 10, 8, 8, 4))

    def test_a_restart_that_skipped_a_slot_is_covered_by_the_next_run(self):
        """The scheduler came back at 11:04:30: the 11:04 run was lost and the next is at 12:04. Once the 11:04 slot is
        judged (12:34), the 12:04 run has covered it."""
        after_restart = at(2026, 10, 7, 12, 4, 20)
        for now in (at(2026, 10, 7, 12, 34), at(2026, 10, 7, 13, 33, 59)):
            with self.subTest(now=now):
                self.assertNotOverdue(self.JOB, after_restart, now)

    def test_a_job_through_the_day_runs_again_within_the_grace(self):
        """Why a slot a startup run's claim window skipped (Keycloak and the issue sync run 5 and 10 seconds after the
        scheduler starts, and claim the same window as their slots) is never overdue: the next slot's run has ended
        before the skipped one is judged."""
        for job_id, slot in schedule.TIMETABLE.items():
            if isinstance(slot, schedule.Cron) and schedule.cadence(job_id) < schedule.DAY:
                with self.subTest(job_id):
                    self.assertLessEqual(schedule.cadence(job_id) + health.RUN_ALLOWANCE_SECONDS,
                                         health.OVERDUE_GRACE_SECONDS)


class IntelChainTest(_Rule):
    """The chain (05:15, a second pass at 06:15 for the steps a restart kept from starting) claims each step's day, so
    the day is judged after its last pass: 06:15 plus the grace, 07:45."""

    def test_judged_after_the_second_pass(self):
        yesterday = at(2026, 10, 6, 5, 17)
        for step in CHAIN_STEPS:
            with self.subTest(step):
                for now in (at(2026, 10, 7, 6, 44, 59), at(2026, 10, 7, 6, 50), at(2026, 10, 7, 7, 44, 59)):
                    self.assertNotOverdue(step, yesterday, now)
                self.assertOverdue(step, yesterday, at(2026, 10, 7, 7, 45))

    def test_the_second_pass_does_not_make_the_first_passs_run_late(self):
        """The 06:15 pass records nothing for a step that took its claim at 05:15."""
        for now in (at(2026, 10, 7, 7, 45), at(2026, 10, 7, 12, 0), at(2026, 10, 8, 7, 44, 59)):
            with self.subTest(now=now):
                self.assertNotOverdue('vuln_intel_fetch', at(2026, 10, 7, 5, 17), now)

    def test_a_restart_at_0515_is_covered_by_the_0615_pass(self):
        """The scheduler came back at 05:16: the 05:15 fire is lost, the 06:15 pass runs every step. Not overdue while
        the second pass runs, and not after."""
        yesterday, second_pass = at(2026, 10, 6, 5, 17), at(2026, 10, 7, 6, 36)
        self.assertNotOverdue('auto_risk_acceptance', yesterday, at(2026, 10, 7, 6, 30))
        for now in (at(2026, 10, 7, 7, 45), at(2026, 10, 7, 23, 0)):
            with self.subTest(now=now):
                self.assertNotOverdue('auto_risk_acceptance', second_pass, now)

    def test_the_due_time_is_the_chains_time_not_the_second_pass(self):
        overdue, due = self.judge('no_fix_auto_ra', at(2026, 10, 6, 5, 20), at(2026, 10, 7, 9, 0))
        self.assertTrue(overdue)
        self.assertEqual(due, at(2026, 10, 7, 5, 15))
        self.assertEqual(f'{due:%H:%M}', schedule.clock('intel_chain_job'))


class WeeklyCronJobTest(_Rule):
    """prune_job_runs, Sunday 05:00: its week is the claim's UTC week."""

    def test_judged_after_its_sundays_slot(self):
        last = at(2026, 10, 4, 5, 0, 3)
        self.assertNotOverdue('prune_job_runs', last, at(2026, 10, 11, 6, 29, 59))
        self.assertOverdue('prune_job_runs', last, at(2026, 10, 11, 6, 30), due=at(2026, 10, 11, 5, 0))
        self.assertNotOverdue('prune_job_runs', at(2026, 10, 11, 5, 0, 3), at(2026, 10, 17, 12, 0))


class LoopTest(_Rule):
    """Interval loops: three cycles without a success. Heartbeat loops: 3 x 300 s = 15 minutes."""

    def test_a_heartbeat_loop_is_overdue_three_heartbeats_after_its_last_success(self):
        self.assertEqual(health.LOOP_OVERDUE_CYCLES * health.HEARTBEAT_SECONDS, 15 * 60)
        last = at(2026, 10, 7, 10, 0)
        for name in health.HEARTBEAT_JOBS:
            with self.subTest(name):
                self.assertNotOverdue(name, last, last + timedelta(seconds=900))
                self.assertOverdue(name, last, last + timedelta(seconds=901), due=last + timedelta(seconds=900))

    def test_a_stopped_scheduler_shows_within_fifteen_minutes(self):
        """Stopped just after a heartbeat: 15 minutes. Just before the next (300 to 360 seconds later): 9 minutes."""
        last = at(2026, 10, 7, 10, 0)
        self.assertNotOverdue('ai_review_jobs', last, last + timedelta(minutes=15))
        shows = last + timedelta(minutes=15, seconds=1)
        self.assertOverdue('ai_review_jobs', last, shows)
        for stopped in (last, last + timedelta(seconds=359)):
            with self.subTest(stopped=stopped):
                self.assertTrue(timedelta(minutes=9) <= shows - stopped <= timedelta(minutes=15, seconds=1))

    def test_a_deploy_that_moves_the_scheduler_does_not_flap(self):
        """The longest gap a move leaves on a 1-minute heartbeat loop: 6 minutes left of the old scheduler's heartbeat,
        the handover (75 s when the holder died without releasing the lock), 1 minute to the new scheduler's first
        tick, and 6 minutes to its first heartbeat, which that tick only starts the clock of."""
        beat, tick = health.HEARTBEAT_SECONDS, 60
        gap = (beat + tick) + 75 + tick + (beat + tick)
        last = at(2026, 10, 7, 10, 0)
        for name in health.HEARTBEAT_JOBS:
            with self.subTest(name):
                self.assertNotOverdue(name, last, last + timedelta(seconds=gap))

    def test_the_reconcile_is_overdue_after_three_of_its_cycles(self):
        last = at(2026, 10, 7, 10, 0)
        self.assertNotOverdue('manual_scan_reconcile', last, last + timedelta(seconds=360))
        self.assertOverdue('manual_scan_reconcile', last, last + timedelta(seconds=361))

    def test_the_reconcile_interval_setting_stretches_its_cycle(self):
        """MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS decides how often the reconcile works; 600 is a 30-minute window.
        A setting shorter than the timetable's 120 s does not shorten it."""
        last = at(2026, 10, 7, 10, 0)
        self.settings['MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS'] = '600'
        self.assertNotOverdue('manual_scan_reconcile', last, last + timedelta(minutes=30))
        self.assertOverdue('manual_scan_reconcile', last, last + timedelta(minutes=30, seconds=1))
        self.settings['MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS'] = '30'
        self.assertNotOverdue('manual_scan_reconcile', last, last + timedelta(seconds=360))

    def test_a_loop_that_never_succeeded_is_overdue(self):
        self.assertEqual(self.judge('process_pending_notifications', None, at(2026, 10, 7, 10, 0)), (True, None))


class WeeklyReportTest(_Rule):
    """The reports' day and time are Mail settings. By default the manager report goes out on Monday at 05:00 and the
    developer report at 08:00; a report claims its Turkey-time week before it sends (`claim_weekly_report`)."""

    MONDAY = at(2026, 10, 5, 5, 0, 20)      # the week's manager report, on the default slot

    def test_judged_ninety_minutes_after_the_slot(self):
        self.assertNotOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 12, 6, 29, 59))
        self.assertOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 12, 6, 30), due=at(2026, 10, 12, 5, 0))
        self.assertOverdue('weekly_developer_report', at(2026, 10, 5, 8, 0, 30), at(2026, 10, 12, 9, 30),
                           due=at(2026, 10, 12, 8, 0))

    def test_a_day_moved_later_is_not_overdue_while_the_report_waits_for_it(self):
        """Monday to Sunday, changed on the Tuesday: this week's Sunday is in the week the Monday report already
        claimed, so the next report goes out on the Sunday after, 13 days later. Before OPS-05 the panel said Overdue
        from 8.4 days after the last report until then."""
        self.settings['WEEKLY_MANAGER_REPORT_DAY'] = 'sun'
        self.changes['weekly_manager_report'] = at(2026, 10, 6, 10, 0)
        for now in (at(2026, 10, 8, 12, 0), at(2026, 10, 11, 7, 0), at(2026, 10, 14, 12, 0), at(2026, 10, 18, 6, 29)):
            with self.subTest(now=now):
                self.assertNotOverdue('weekly_manager_report', self.MONDAY, now)
        self.assertOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 18, 6, 30), due=at(2026, 10, 18, 5, 0))
        self.assertNotOverdue('weekly_manager_report', at(2026, 10, 18, 5, 0, 20), at(2026, 10, 18, 6, 30))

    def test_a_slot_that_moved_into_the_future_is_not_overdue(self):
        self.settings['WEEKLY_MANAGER_REPORT_DAY'] = 'fri'
        self.changes['weekly_manager_report'] = at(2026, 10, 6, 10, 0)
        self.assertNotOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 8, 12, 0))
        self.assertNotOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 9, 6, 31))   # the week's report went

    def test_a_day_moved_to_one_already_past_this_week_waits_for_next_week(self):
        """Changed on Thursday to Wednesday, after the Monday report: yesterday's Wednesday was never this report's
        slot. Next Wednesday is."""
        self.settings['WEEKLY_MANAGER_REPORT_DAY'] = 'wed'
        self.changes['weekly_manager_report'] = at(2026, 10, 8, 10, 0)
        self.assertNotOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 8, 12, 0))
        self.assertNotOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 14, 6, 29))
        self.assertOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 14, 6, 30), due=at(2026, 10, 14, 5, 0))

    def test_a_time_moved_to_one_already_past_today_skips_this_week(self):
        """At 07:00 on Monday the developer report moves from 08:00 to 06:00: `claim_weekly_report` sends a slot at
        most an hour late, so this week is skipped by design, and the panel does not call it missing."""
        self.settings['WEEKLY_DEVELOPER_REPORT_TIME'] = '06:00'
        self.changes['weekly_developer_report'] = at(2026, 10, 12, 7, 0)
        last = at(2026, 10, 5, 8, 0, 30)
        self.assertNotOverdue('weekly_developer_report', last, at(2026, 10, 12, 9, 31))
        self.assertOverdue('weekly_developer_report', last, at(2026, 10, 19, 7, 30), due=at(2026, 10, 19, 6, 0))

    def test_an_old_change_does_not_spare_a_missed_week(self):
        self.settings['WEEKLY_MANAGER_REPORT_DAY'] = 'mon'
        self.changes['weekly_manager_report'] = at(2026, 9, 1, 10, 0)
        self.assertOverdue('weekly_manager_report', self.MONDAY, at(2026, 10, 12, 6, 30))

    def test_a_report_sent_late_in_its_hour_is_the_weeks_report(self):
        """A deploy at 05:00 on Monday: the report goes out at the first check of the new scheduler, up to an hour late
        (`due_weekly_slot`), and has ended before it is judged."""
        self.assertNotOverdue('weekly_manager_report', at(2026, 10, 12, 5, 58), at(2026, 10, 12, 6, 30))


class NeverOverdueTest(_Rule):

    def test_conditional_and_boot_only_jobs_are_never_overdue(self):
        for name in sorted(set(health.CONDITIONAL_JOBS) | health.BOOT_ONLY_JOBS):
            for last in (None, at(2026, 1, 1, 12, 0)):
                with self.subTest(job=name, last_success=last):
                    self.assertEqual(self.judge(name, last, at(2026, 10, 7, 12, 0)), (False, None))

    def test_a_name_no_timetable_job_records_is_on_demand(self):
        """A retro run (`retro_<kind>`) or any other name the panel sees only in its last 24 hours of runs."""
        self.assertIsNone(schedule.job_of('retro_auto_ra'))
        self.assertEqual(self.judge('retro_auto_ra', None, at(2026, 10, 7, 12, 0)), (False, None))


class SwitchGatedStepTest(_Rule):
    """OPS-05 follow-up: `vuln_intel_fetch`, `advisory_intel_fetch` and `no_fix_auto_ra` return before their daily claim
    while their switch is off, and record no run. The switches are off until an admin turns them on, so on a cadence
    alone an installation that never did read Overdue on all three, every day."""

    STALE = at(2026, 10, 6, 5, 17)       # yesterday's run
    LATE = at(2026, 10, 7, 7, 45)        # today's slot is judged 90 minutes after the chain's second pass

    def setUp(self):
        super().setUp()
        self.settings.clear()            # no stored value at all: the code default, off
        patcher = patch('services.intel_chain_service.has_active_no_fix_acceptance', return_value=False)
        self.tracked = patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_step_is_not_overdue_while_its_switch_is_off(self):
        for name in SWITCHES:
            for last in (None, self.STALE, at(2026, 9, 1, 5, 17)):
                with self.subTest(step=name, last_success=last):
                    self.assertEqual(self.judge(name, last, self.LATE), (False, None))

    def test_off_is_read_the_way_the_step_reads_it(self):
        """The registry default when nothing is stored, and for a value that is no on/off word (`parse_bool`)."""
        for stored in (None, 'false', '0', '', 'maybe'):
            for name, key in SWITCHES.items():
                if stored is not None:
                    self.settings[key] = stored
                with self.subTest(step=name, stored=stored):
                    self.assertNotOverdue(name, self.STALE, self.LATE)

    def test_a_step_with_its_switch_on_is_judged_by_its_slot(self):
        for name, key in SWITCHES.items():
            self.settings[key] = 'true'
            with self.subTest(step=name):
                self.assertOverdue(name, self.STALE, self.LATE, due=at(2026, 10, 7, 5, 15))
                self.assertOverdue(name, None, self.LATE)
                self.assertNotOverdue(name, at(2026, 10, 7, 5, 17), self.LATE)       # today's run covers the slot
                self.assertNotOverdue(name, self.STALE, at(2026, 10, 7, 7, 44, 59))  # not judged before the grace

    def test_each_switch_is_its_own(self):
        for on, key in SWITCHES.items():
            self.settings.clear()
            self.settings[key] = 'true'
            for name in SWITCHES:
                with self.subTest(switched_on=on, step=name):
                    self.assertEqual(self.judge(name, self.STALE, self.LATE)[0], name == on)

    def test_a_job_without_a_switch_is_judged_whatever_the_switches_say(self):
        for name in ('auto_risk_acceptance', 'take_snapshot', 'ra_expiration_check_job'):
            with self.subTest(step=name):
                self.assertOverdue(name, at(2026, 10, 5, 5, 17), at(2026, 10, 7, 12, 0))

    def test_no_fix_with_its_switch_off_is_judged_while_an_acceptance_it_made_is_tracked(self):
        """The step still runs then (it rechecks the acceptances and reopens one when a fix is published), and it
        records the run."""
        self.tracked.return_value = True
        self.assertOverdue('no_fix_auto_ra', self.STALE, self.LATE, due=at(2026, 10, 7, 5, 15))
        self.tracked.return_value = False
        self.assertNotOverdue('no_fix_auto_ra', self.STALE, self.LATE)

    def test_the_tracked_acceptances_are_asked_only_when_they_decide(self):
        self.settings['NO_FIX_AUTO_RA_ENABLED'] = 'true'
        for name in ('no_fix_auto_ra', 'vuln_intel_fetch', 'advisory_intel_fetch', 'auto_risk_acceptance'):
            self.judge(name, self.STALE, self.LATE)
        self.tracked.assert_not_called()
        self.settings['NO_FIX_AUTO_RA_ENABLED'] = 'false'
        self.judge('vuln_intel_fetch', self.STALE, self.LATE)
        self.tracked.assert_not_called()
        self.judge('no_fix_auto_ra', self.STALE, self.LATE)
        self.tracked.assert_called_once()


class EveryListedJobHasARuleTest(unittest.TestCase):

    def test_every_job_on_a_cadence_is_judged_by_its_schedule(self):
        """A job with a cadence is a weekly report, an interval loop or a cron job of the timetable; none falls
        through to "never overdue"."""
        for name in health.JOB_EXPECTED_INTERVAL_SECONDS:
            with self.subTest(name):
                job_id = schedule.job_of(name)
                self.assertIsNotNone(job_id)
                self.assertIsInstance(schedule.TIMETABLE[job_id], (schedule.Every, schedule.Cron))
        self.assertEqual(health.WEEKLY_REPORT_JOBS, {'weekly_manager_report', 'weekly_developer_report'})

    def test_a_long_setting_cycle_is_only_for_a_loop(self):
        for name in health.LOOP_CYCLE_SETTINGS:
            with self.subTest(name):
                self.assertIsInstance(schedule.TIMETABLE[schedule.job_of(name)], schedule.Every)


class PanelTest(unittest.TestCase):
    """The summary and the page: the reason on the Overdue badge, from the slot and the last success."""

    @classmethod
    def setUpClass(cls):
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True

    def setUp(self):
        from models import db, ScheduledJobRun, SystemSetting, User
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.tracking_built = False
        db.create_all()
        # The panel tests read October 2026 slots, so the installation they describe is older than that (ONBOARD-01 F1).
        started = patch('services.job_health_service._installed_at', return_value=datetime(2025, 1, 1, tzinfo=UTC))
        started.start()
        self.addCleanup(started.stop)
        db.session.query(ScheduledJobRun).delete()
        db.session.query(SystemSetting).filter(SystemSetting.key.like('WEEKLY_%_REPORT_%')).delete(
            synchronize_session=False)
        db.session.commit()
        self.admin = db.session.get(User, 'ops05-admin') or User(id='ops05-admin', name='Admin',
                                                                  email='ops05-admin@test.com')
        self.admin.role = 'admin'
        self.admin.locale = 'en'
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        from sqlalchemy import text
        from models import ScheduledJobRun, SystemSetting
        from models.native import (NativeEnvironment, NativeFinding, NativeNoFixAutoRA, NativeProduct, NativeProject,
                                   NativeRiskAcceptance, NativeScanTool, NativeTest)
        self.db.session.rollback()
        self.db.session.query(ScheduledJobRun).delete()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.like('WEEKLY_%_REPORT_%')).delete(
            synchronize_session=False)
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(list(SWITCHES.values()))).delete(
            synchronize_session=False)
        if self.tracking_built:
            # What `tracked_acceptance` built; one TRUNCATE ... CASCADE, so a dependent table cannot stop it.
            self.db.session.execute(text('TRUNCATE ' + ', '.join(model.__table__.name for model in (
                NativeNoFixAutoRA, NativeRiskAcceptance, NativeFinding, NativeTest, NativeScanTool, NativeEnvironment,
                NativeProject, NativeProduct)) + ' CASCADE'))
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    def run_at(self, name, started, status='success', seconds=10):
        from models import ScheduledJobRun
        started = started.astimezone(UTC).replace(tzinfo=None)      # the column holds naive UTC
        self.db.session.add(ScheduledJobRun(job_name=name, started_at=started, status=status,
                                            finished_at=started + timedelta(seconds=seconds)))
        self.db.session.commit()

    def item(self, name, now):
        from services.job_health_service import get_scheduled_jobs_health
        return next(item for item in get_scheduled_jobs_health(now=now) if item['job_name'] == name)

    def test_the_summary_says_when_it_was_due_and_when_it_last_succeeded(self):
        self.run_at('ra_expiration_check_job', at(2026, 10, 6, 3, 5, 0))
        item = self.item('ra_expiration_check_job', at(2026, 10, 7, 4, 35))
        self.assertTrue(item['is_overdue'])
        self.assertEqual(item['overdue_reason'], 'Due Wed, Oct 7, 03:05 +03; last success Tue, Oct 6, 03:05 +03.')
        item = self.item('ra_expiration_check_job', at(2026, 10, 7, 4, 34, 59))
        self.assertFalse(item['is_overdue'])
        self.assertIsNone(item['overdue_reason'])

    def test_a_job_that_never_succeeded_says_so(self):
        self.run_at('sla_digest', at(2026, 10, 7, 9, 0), status='failed')
        item = self.item('sla_digest', at(2026, 10, 7, 12, 0))
        self.assertTrue(item['is_overdue'])
        self.assertEqual(item['overdue_reason'], 'No successful run recorded.')

    # -- the intel chain's switch-gated steps ------------------------------------------------------------------------

    def tracked_acceptance(self, status='active', accepted=True):
        """One No-Fix tracking row on a finding of its own; `accepted`: the risk acceptance the step made for it."""
        from models.native import (NativeEnvironment, NativeFinding, NativeNoFixAutoRA, NativeProduct, NativeProject,
                                   NativeRiskAcceptance, NativeScanTool, NativeTest)
        db = self.db
        if not self.tracking_built:
            portfolio = NativeProduct(name='ops05 portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='ops05 project', prod_type_id=portfolio.id)
            tool = NativeScanTool(name='ops05 tool')
            db.session.add_all([project, tool])
            db.session.flush()
            env = NativeEnvironment(name='ops05 env', product_id=project.id)
            db.session.add(env)
            db.session.flush()
            self.scan = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date(2026, 10, 1))
            db.session.add(self.scan)
            db.session.flush()
            self.tracking_built = True
        finding = NativeFinding(test_id=self.scan.id, title='ops05 finding', severity='High', date=date(2026, 10, 1))
        acceptance = NativeRiskAcceptance(name='ops05 no-fix acceptance', status='approved') if accepted else None
        db.session.add(finding)
        if acceptance is not None:
            db.session.add(acceptance)
        db.session.flush()
        row = NativeNoFixAutoRA(finding_id=finding.id, risk_acceptance_id=acceptance.id if acceptance else None,
                                ecosystem='pypi', package_name='ops05-package', installed_version='1.0.0',
                                status=status)
        db.session.add(row)
        db.session.commit()
        return row

    def test_a_step_is_not_overdue_with_its_switch_off_and_is_once_the_switch_is_on(self):
        """The panel reads the switch the step reads, from the settings an admin saves. With nothing stored, the state
        of an installation that never turned the step on, the step is off, and its last run does not matter."""
        settings = self.app.config['SETTINGS_SERVICE']
        now = at(2026, 10, 7, 12, 0)
        for name, key in SWITCHES.items():
            with self.subTest(step=name):
                self.run_at(name, at(2026, 10, 5, 5, 17))
                item = self.item(name, now)
                self.assertFalse(item['is_overdue'])
                self.assertIsNone(item['overdue_reason'])
                settings.set(key, 'true')
                item = self.item(name, now)
                self.assertTrue(item['is_overdue'])
                self.assertEqual(item['overdue_reason'],
                                 'Due Wed, Oct 7, 05:15 +03; last success Mon, Oct 5, 05:17 +03.')
                settings.set(key, 'false')
                self.assertFalse(self.item(name, now)['is_overdue'])

    def test_no_fix_with_its_switch_off_is_overdue_only_while_it_tracks_an_acceptance(self):
        """The step's own question (`has_active_no_fix_acceptance`): a row that made a risk acceptance and is active or
        being checked. No other row keeps the step running with its switch off."""
        from services.intel_chain_service import has_active_no_fix_acceptance
        self.run_at('no_fix_auto_ra', at(2026, 10, 5, 5, 17))
        now = at(2026, 10, 7, 12, 0)
        for status, accepted in (('pending', True), ('active', False), ('fix_available', True), ('closed', True),
                                 ('reopened', True), ('check_failed', True)):
            self.tracked_acceptance(status, accepted)
        self.assertFalse(has_active_no_fix_acceptance(self.db.session))
        self.assertFalse(self.item('no_fix_auto_ra', now)['is_overdue'])
        for status in ('checking', 'active'):
            row = self.tracked_acceptance(status)
            with self.subTest(status=status):
                self.assertTrue(has_active_no_fix_acceptance(self.db.session))
                self.assertTrue(self.item('no_fix_auto_ra', now)['is_overdue'])
            self.db.session.delete(row)
            self.db.session.commit()
        self.assertFalse(self.item('no_fix_auto_ra', now)['is_overdue'])

    def test_a_switch_that_cannot_be_read_leaves_the_step_judged_by_its_schedule(self):
        """A panel that cannot tell whether a step was meant to run says it is late, and keeps showing the rest."""
        self.run_at('vuln_intel_fetch', at(2026, 10, 5, 5, 17))
        with patch('services.intel_chain_service.step_is_switched_off', side_effect=RuntimeError('database down')), \
                self.assertLogs('services.job_health_service', level='WARNING') as logs:
            item = self.item('vuln_intel_fetch', at(2026, 10, 7, 12, 0))
        self.assertTrue(item['is_overdue'])
        self.assertTrue(any('vuln_intel_fetch' in line for line in logs.output))

    def test_the_summary_keeps_its_shape(self):
        item = self.item('take_snapshot', at(2026, 10, 7, 12, 0))
        # OPS-03 added `hosts_24h`: the processes that ran the job in the last day, for a double fire from two.
        self.assertEqual(set(item), {'job_name', 'last_run', 'last_success', 'duration_sec', 'runs_count_7d',
                                     'is_overdue', 'overdue_reason', 'possible_double_fire', 'all_recent_runs',
                                     'hosts_24h'})

    def test_a_weekly_report_follows_the_stored_schedule_and_when_it_changed(self):
        """Settings rows as the Mail page writes them: the day moved to Wednesday on Thursday, after the Monday
        report. Wednesday's slot of that week is not judged; the next one is."""
        from models import SystemSetting
        self.run_at('weekly_manager_report', at(2026, 10, 5, 5, 0, 20))
        self.db.session.add(SystemSetting(key='WEEKLY_MANAGER_REPORT_DAY', value='wed',
                                          updated_at=at(2026, 10, 8, 10, 0).astimezone(UTC).replace(tzinfo=None)))
        self.db.session.commit()
        self.assertFalse(self.item('weekly_manager_report', at(2026, 10, 8, 12, 0))['is_overdue'])
        item = self.item('weekly_manager_report', at(2026, 10, 14, 6, 30))
        self.assertTrue(item['is_overdue'])
        self.assertEqual(item['overdue_reason'], 'Due Wed, Oct 14, 05:00 +03; last success Mon, Oct 5, 05:00 +03.')

    def test_the_schedule_changes_are_read_per_report(self):
        from models import SystemSetting
        from services.report_service import weekly_report_schedule_changes
        for key, day in (('WEEKLY_MANAGER_REPORT_DAY', 1), ('WEEKLY_MANAGER_REPORT_TIME', 3),
                         ('WEEKLY_DEVELOPER_REPORT_TIME', 2)):
            self.db.session.add(SystemSetting(key=key, value='x', updated_at=datetime(2026, 10, day, 9, 0)))
        self.db.session.commit()
        self.assertEqual(weekly_report_schedule_changes(self.db.session), {
            'weekly_manager_report': datetime(2026, 10, 3, 9, 0, tzinfo=UTC),
            'weekly_developer_report': datetime(2026, 10, 2, 9, 0, tzinfo=UTC)})

    def page(self, locale, now):
        from flask_babel import refresh
        self.admin.locale = locale
        self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'ops05-admin'
            sess['_fresh'] = True
        with patch('services.job_claim_service.utc_now', return_value=now.astimezone(UTC)):
            response = client.get('/config/job-health')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_badge_gives_the_reason_in_the_readers_language(self):
        self.run_at('ra_expiration_check_job', at(2026, 10, 6, 3, 5, 0))
        now = at(2026, 10, 7, 4, 35)
        english = self.page('en', now)
        self.assertIn('title="Due Wed, Oct 7, 03:05 +03; last success Tue, Oct 6, 03:05 +03."', english)
        self.assertIn('Overdue Jobs', english)
        for gone in ('26 hours', '26h'):
            self.assertNotIn(gone, english)
        turkish = self.page('tr', now)
        self.assertIn('title="Beklenen çalışma: 7 Eki Çar 03:05 +03; son başarılı çalışma: 6 Eki Sal 03:05 +03."',
                      turkish)
        self.assertIn('Süresi geçen işler', turkish)


if __name__ == '__main__':
    unittest.main()
