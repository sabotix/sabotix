"""OPS-02 part B: the timetable. User decisions S1 (the threat intel chain moves to the night, KEV first), S2 (the risk
acceptance expiry at 03:05 and the SLA outcome freeze at 03:35), S3 (stale-scan warnings hourly, 08:00-18:00 only);
organizer decisions R3 (one chain job, each step after the one before it), R4 (the fallback sweeps only on a day the
advisory download does not run), R10 (the 5-60 minute jobs on fixed wall-clock minutes) and R15 (one timetable that
the scheduler, the labels and Job Health read). Plan: internal plan OPS-02.

The jobs are read the way the scheduler registered them: `create_app()` with the lock taken and the scheduler never
started (test_ops_02_claims.scheduler_app).
"""
import os
import re
import sys
import time as time_module
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IST = ZoneInfo('Europe/Istanbul')
UTC = timezone.utc
#: A week of Turkish wall clock, Monday to Monday.
WEEK = (datetime(2026, 10, 5, tzinfo=IST), datetime(2026, 10, 12, tzinfo=IST))
#: A clock time in text: 05:15, 23:59.
CLOCK = re.compile(r'\b(?:[01]\d|2[0-3]):[0-5]\d\b')


def fires(trigger, start, end):
    """The fire times of an APScheduler trigger in [start, end)."""
    found, previous, now = [], None, start
    while True:
        nxt = trigger.get_next_fire_time(previous, now)
        if nxt is None or nxt >= end:
            return found
        found.append(nxt)
        previous, now = nxt, nxt + timedelta(microseconds=1)


class _Scheduled(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests.test_ops_02_claims import scheduler_app
        cls.app, cls.startup = scheduler_app()

    def job(self, job_id):
        job = self.app.apscheduler.get_job(job_id)
        self.assertIsNotNone(job, f'{job_id} is registered')
        return job

    def next_fire(self, job_id, after):
        return self.job(job_id).trigger.get_next_fire_time(None, after)


class TimetableTest(_Scheduled):
    """R15: the scheduler registers the timetable, and the timetable keeps the rules the plan set for it."""

    def test_the_scheduler_registers_exactly_the_timetable(self):
        from apscheduler.triggers.cron import CronTrigger
        from services import schedule
        self.assertEqual({job.id for job in self.app.apscheduler.get_jobs()}, set(schedule.TIMETABLE))
        for job_id, slot in schedule.TIMETABLE.items():
            with self.subTest(job_id):
                trigger = self.job(job_id).trigger
                if isinstance(slot, schedule.Every):
                    self.assertEqual(trigger.interval.total_seconds(), slot.seconds)
                else:
                    self.assertIsInstance(trigger, CronTrigger)
                    self.assertEqual(fires(trigger, *WEEK), schedule.fire_times(job_id, *WEEK))

    def test_the_issue_rules_have_a_one_minute_hint_loop_and_keep_their_twenty_minute_sweep(self):
        """ISSUE-EVENTS-01 part C: the hints' job ticks every minute and claims per run; the sweep is the safety net
        and keeps its minutes (owner Q2 b)."""
        from services import schedule
        hints = schedule.TIMETABLE['issue_rule_hints_job']
        self.assertIsInstance(hints, schedule.Every)
        self.assertEqual((hints.seconds, hints.runs), (60, ('issue_rule_hints',)))
        self.assertEqual(schedule.cadence('issue_rule_hints_job'), 60)
        sweep = schedule.TIMETABLE['issue_rules_job']
        self.assertIsInstance(sweep, schedule.Cron)
        self.assertEqual(sweep.minute, '14,34,54')

    def test_every_job_with_fixed_hours_runs_at_three_or_later_on_the_turkish_date(self):
        """S2 and plan section 2.6.3: from 03:00 the UTC date the claims and "today" use is the Turkish date too, and
        01:00-02:59 is when zones with daylight saving change their clocks."""
        from services import schedule
        fixed = [job_id for job_id, slot in schedule.TIMETABLE.items()
                 if isinstance(slot, schedule.Cron) and slot.hour != '*']
        self.assertGreaterEqual(len(fixed), 10)
        for job_id in fixed:
            for fire in schedule.fire_times(job_id, *WEEK):
                with self.subTest(job=job_id, fire=fire):
                    self.assertGreaterEqual(fire.hour, 3)
                    self.assertEqual(fire.astimezone(UTC).date(), fire.date())

    def test_the_threat_intel_chain_starts_at_0515_kev_first(self):
        """S1, R3: one job, EPSS and KEV first, then the advisory download and its sweeps, No-Fix, and the automatic
        risk acceptance rules. INT-03 part 5 (R16): the intel feed download, which carries KEV, EPSS and the
        advisories from one address while it is on, comes before them all."""
        from services import schedule
        from services.intel_chain_service import INTEL_CHAIN_STEPS
        # CPE-02 part 4: the NVD records of the CPE check, after the advisory sweeps (its scope is their verdicts);
        # part 7: the CPE check itself, right after the NVD records it reads and before No-Fix. CPE-EXTRAS-02: the pip
        # extras CPE rule right after the CPE check, whose results it reads. CVP-11: the NVD content sync last (nothing
        # reads what it writes, and a first-fill night can spend its whole time budget).
        # MAL-01: the malicious package check after the advisory step (whose records it reads) and the two rules that
        # read that step's sweeps. SBOM-01: Inventory Watch right after it, on the same component lists.
        self.assertEqual(INTEL_CHAIN_STEPS, ('intel_feed_fetch', 'vuln_intel_fetch', 'advisory_intel_fetch',
                                             'cross_ecosystem_auto_fp', 'kernel_header_auto_fp',
                                             'malicious_package_sweep', 'inventory_match_sweep', 'cpe_nvd_sync',
                                             'cpe_check_sweep',
                                             'pip_extras_auto_fp', 'no_fix_auto_ra', 'auto_risk_acceptance',
                                             'nvd_cve_content_sync'))
        first = self.next_fire('intel_chain_job', datetime(2026, 10, 5, 12, tzinfo=IST))
        self.assertEqual((first.date(), first.hour, first.minute), (date(2026, 10, 6), 5, 15))
        self.assertEqual(schedule.clock('intel_chain_job'), '05:15')
        for gone in ('vuln_intel_fetch_job', 'advisory_intel_fetch_job', 'advisory_verdict_sweep_job',
                     'no_fix_auto_ra_job', 'auto_risk_acceptance_job'):
            with self.subTest(gone):
                self.assertIsNone(self.app.apscheduler.get_job(gone), 'a step runs only inside the chain')

    def test_the_risk_acceptance_expiry_runs_at_0305_and_the_sla_freeze_at_0335(self):
        """S2: at those hours the UTC date is the Turkish date."""
        day = datetime(2026, 10, 1, 12, tzinfo=IST)
        for job_id, (hour, minute) in (('ra_expiration_check_job', (3, 5)), ('sla_outcome_freeze_job', (3, 35))):
            with self.subTest(job_id):
                fire = self.next_fire(job_id, day)
                self.assertEqual((fire.date(), fire.hour, fire.minute), (date(2026, 10, 2), hour, minute))
                self.assertEqual(fire.astimezone(UTC).date(), date(2026, 10, 2))

    def test_stale_scan_warnings_go_out_hourly_between_0800_and_1800_only(self):
        """S3: hourly as before, but not at night; the per-project 24-hour dedup stays (test_ops_02_claims)."""
        day = [fire for fire in fires(self.job('stale_scan_check_job').trigger, *WEEK)
               if fire.date() == date(2026, 10, 7)]
        self.assertEqual(len(day), 10)
        self.assertTrue(all(8 <= fire.hour < 18 for fire in day), day)
        self.assertEqual({(b - a).total_seconds() for a, b in zip(day, day[1:])}, {3600.0})

    #: The jobs that run through the day (R10), and the five-minute check of the weekly reports (S4).
    THROUGH_THE_DAY = ('take_snapshot_job', 'keycloak_sync_job', 'refresh_renovate_job', 'issue_sync_job',
                       'db_connection_watch_job', 'stale_scan_check_job', 'tracker_poll_job', 'login_probe_job',
                       'issue_rules_job')
    WEEKLY_CHECK = 'weekly_reports_job'

    def test_the_jobs_through_the_day_sit_on_fixed_minutes_and_never_start_together(self):
        """R10: an interval job's first run came one interval after the scheduler started, so every deploy moved it,
        and the 15-minute ones could start together. None of them shares a minute with another, with a daily job or
        with the weekly reports' check: those all start on a multiple of five."""
        from apscheduler.triggers.cron import CronTrigger
        from services import schedule
        minutes = {}
        for job_id in self.THROUGH_THE_DAY:
            with self.subTest(job_id):
                trigger = self.job(job_id).trigger
                self.assertIsInstance(trigger, CronTrigger)
                minutes[job_id] = {fire.minute for fire in fires(trigger, *WEEK)}
        for job_id, own in minutes.items():
            others = set().union(*(m for other, m in minutes.items() if other != job_id))
            with self.subTest(job_id):
                self.assertEqual(own & others, set())
                self.assertEqual({m for m in own if m % 5 == 0}, set())
        rest = {fire.minute for job_id, slot in schedule.TIMETABLE.items()
                if isinstance(slot, schedule.Cron) and job_id not in self.THROUGH_THE_DAY
                for fire in schedule.fire_times(job_id, *WEEK)}
        self.assertEqual({m % 5 for m in rest}, {0})

    def test_job_health_takes_every_cadence_from_the_timetable(self):
        from services import job_health_service as health
        from services import schedule
        for name, seconds in schedule.recorded_cadences().items():
            with self.subTest(name):
                self.assertIn(name, health.KNOWN_DAILY_JOBS)
                if name in health.CONDITIONAL_JOBS:
                    self.assertNotIn(name, health.JOB_EXPECTED_INTERVAL_SECONDS)
                elif name in health.HEARTBEAT_JOBS:
                    self.assertEqual(health.JOB_EXPECTED_INTERVAL_SECONDS[name], health.HEARTBEAT_SECONDS)
                    self.assertEqual(health.HEARTBEAT_JOBS[name], seconds)
                else:
                    self.assertEqual(health.JOB_EXPECTED_INTERVAL_SECONDS[name], seconds)
        # The values the panel had before part B: nothing about a cadence changed, only where it is written.
        self.assertEqual({name: health.JOB_EXPECTED_INTERVAL_SECONDS[name] for name in (
            'take_snapshot', 'keycloak_sync_job', 'issue_sync', 'db_connection_watch', 'stale_scan_check',
            'vuln_intel_fetch', 'no_fix_auto_ra', 'weekly_manager_report', 'prune_job_runs', 'manual_scan_reconcile')},
            {'take_snapshot': 900, 'keycloak_sync_job': 900, 'issue_sync': 1200, 'db_connection_watch': 300,
             'stale_scan_check': 3600, 'vuln_intel_fetch': 86400, 'no_fix_auto_ra': 86400,
             'weekly_manager_report': 604800, 'prune_job_runs': 604800, 'manual_scan_reconcile': 120})


class RiskAcceptanceExpiryTest(_Scheduled):
    """S2. The expiry ran at 00:00 Turkey time with the UTC date, which was still the day before: an acceptance
    ending on day D expired at 00:00 of D+2, a day late. At 03:05 the dates agree."""

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, ScheduledJobClaim
        from models.native import NativeRiskAcceptance
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='ra_expiration').delete()
        self.ra = NativeRiskAcceptance(name='ops02b-ends-on-d', status='approved', expiration_date=date(2026, 10, 1))
        db.session.add(self.ra)
        db.session.commit()

    def tearDown(self):
        from models.native import NativeRiskAcceptance
        self.db.session.query(NativeRiskAcceptance).filter_by(name='ops02b-ends-on-d').delete()
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    def run_at(self, fire):
        with patch('services.job_claim_service.utc_now', return_value=fire.astimezone(UTC)):
            self.job('ra_expiration_check_job').func()
        self.db.session.expire_all()
        return self.db.session.get(type(self.ra), self.ra.id).status

    def test_an_acceptance_ending_on_day_d_expires_in_the_0305_run_of_d_plus_1(self):
        on_its_last_day = self.next_fire('ra_expiration_check_job', datetime(2026, 10, 1, 0, 30, tzinfo=IST))
        next_night = self.next_fire('ra_expiration_check_job', datetime(2026, 10, 1, 12, tzinfo=IST))
        self.assertEqual(next_night, datetime(2026, 10, 2, 3, 5, tzinfo=IST))
        self.assertEqual(self.run_at(on_its_last_day), 'approved', 'still valid on the day it ends')
        self.assertEqual(self.run_at(next_night), 'expired')


class IntelChainTest(_Scheduled):
    """R3: one job, each step starting when the one before it ends; a failed step does not stop the next."""

    STEPS = ('run_intel_feed_fetch', 'run_vuln_intel_fetch', 'run_advisory_intel_fetch',
             'run_cross_ecosystem_auto_fp', 'run_kernel_header_auto_fp',
             'run_no_fix_auto_ra', 'run_auto_risk_acceptance')

    def _steps(self, fail=()):
        calls = []

        def step(name):
            def run(app):
                from flask import current_app
                self.assertIs(current_app._get_current_object(), self.app, 'each step runs in an app context')
                calls.append((name, 'start', time_module.monotonic()))
                time_module.sleep(0.01)
                calls.append((name, 'end', time_module.monotonic()))
                if name in fail:
                    raise RuntimeError(f'{name} failed')
            return run
        return calls, [patch(f'services.intel_chain_service.{name}', side_effect=step(name)) for name in self.STEPS]

    def run_chain(self, fail=()):
        calls, patches = self._steps(fail)
        for p in patches:
            p.start()
        try:
            self.job('intel_chain_job').func()
        finally:
            for p in patches:
                p.stop()
        return calls

    def test_the_steps_run_in_order_each_after_the_one_before_it_ends(self):
        calls = self.run_chain()
        self.assertEqual([(name, edge) for name, edge, _ in calls],
                         [(name, edge) for name in self.STEPS for edge in ('start', 'end')])
        stamps = [stamp for _, _, stamp in calls]
        self.assertEqual(stamps, sorted(stamps))

    def test_a_failed_step_does_not_stop_the_next(self):
        calls = self.run_chain(fail=('run_vuln_intel_fetch', 'run_advisory_intel_fetch'))
        self.assertEqual([name for name, edge, _ in calls if edge == 'start'], list(self.STEPS))


class AdvisoryFallbackTest(_Scheduled):
    """R4: the fallback sweeps ran at 08:30 every day, and could run in the middle of a slow download with half its
    data, taking the day's claim. In the chain nothing runs beside the download; the sweeps run alone only on a day
    the download does not."""

    KEY = 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, ScheduledJobClaim
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='advisory_intel_fetch_job').delete()
        db.session.commit()

    def tearDown(self):
        self.app.config['SETTINGS_SERVICE'].delete(self.KEY)
        self.db.session.remove()
        self.ctx.pop()

    def step(self, enabled, claim=True, fetch_error=None):
        from services.intel_chain_service import run_advisory_intel_fetch
        self.app.config['SETTINGS_SERVICE'].set(self.KEY, 'true' if enabled else 'false')
        fetch = patch('services.vuln_intel_service.fetch_and_ingest_advisories',
                      side_effect=fetch_error, return_value={'processed': 3})
        with fetch as download, \
                patch('services.vuln_intel_service._claim_vuln_intel_daily_slot', return_value=claim), \
                patch('services.advisory_verdict_service.run_advisory_verdict_sweep') as verdicts, \
                patch('services.advisory_content_service.run_advisory_content_sweep') as content:
            run_advisory_intel_fetch(self.app)
        return download.call_count, verdicts.call_count, content.call_count

    def test_with_the_download_off_the_sweeps_run_alone(self):
        self.assertEqual(self.step(enabled=False), (0, 1, 1))

    def test_with_the_download_on_the_sweeps_run_after_it_and_only_there(self):
        self.assertEqual(self.step(enabled=True), (1, 1, 1))

    def test_a_download_another_scheduler_took_today_leaves_the_sweeps_to_it(self):
        self.assertEqual(self.step(enabled=True, claim=False), (0, 0, 0))

    def test_a_failed_download_is_still_the_days_download(self):
        self.assertEqual(self.step(enabled=True, fetch_error=RuntimeError('network')), (1, 0, 0))


class TimeLabelsTest(unittest.TestCase):
    """R15: the labels that said when a job runs were written by hand, and three of them were wrong in production
    (plan section 2.6.4). Every time a text states comes from the timetable now."""

    #: Clock times in translatable text that are not when a job runs.
    NOT_JOB_TIMES = {
        '%(time)s TRT (UTC+03:00)': "an offset in the audit page's time column",
    }

    @classmethod
    def setUpClass(cls):
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True

    def test_no_translatable_text_states_a_time_of_its_own(self):
        """What's new entries are dated history: they say what the schedule was when they shipped."""
        from tests.test_i18n_catalog import extract_source
        found = {msgid: where for (_context, msgid), where in extract_source().items()
                 if CLOCK.search(msgid) and msgid not in self.NOT_JOB_TIMES
                 and not all(place.startswith('services/whats_new.py:') for place in where)}
        self.assertEqual(found, {}, 'state a job time with %(time)s and services/schedule.py clock() (or the '
                                    'schedule_clock() Jinja global)')

    def test_every_text_that_states_a_time_shows_the_timetables(self):
        from flask import render_template_string
        from flask_babel import force_locale
        from services import outbound_registry, schedule
        from services import setting_registry as registry
        from services.retro_auto_ra import AutoRiskAcceptanceKind
        chain = schedule.clock('intel_chain_job')
        paths = {path.key: path for path in outbound_registry.PATHS}
        template = (open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                      'templates/risk_acceptance/list.html'), encoding='utf-8').read())
        chip = re.search(r'title="(\{\{ _\(\'Rechecked daily[^"]*\}\})"', template)
        self.assertIsNotNone(chip, "the No-Fix chip's title on the risk acceptance list")
        for locale in ('en', 'tr'):
            with self.app.test_request_context(), force_locale(locale):
                texts = {
                    'EPSS and KEV switch': str(registry.spec_for('VULN_INTEL_AUTO_FETCH_ENABLED').label),
                    'advisory switch': str(registry.spec_for('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED').label),
                    'EPSS path': str(paths['epss'].purpose),
                    'advisory path': str(paths['osv_advisories'].purpose),
                    'No-Fix path': str(paths['no_fix_registries'].purpose),
                    'automatic risk acceptance card': str(AutoRiskAcceptanceKind().live_mode()),
                    'No-Fix chip': render_template_string(chip.group(1)),
                }
            for name, text in texts.items():
                with self.subTest(locale=locale, text=name):
                    self.assertIn(chain, text)
                    self.assertEqual(set(CLOCK.findall(text)), {chain})
                    if locale == 'tr':
                        self.assertNotIn('daily', text)

    def test_the_no_fix_chip_on_the_risk_acceptance_list_says_the_chains_time(self):
        from models import db, User
        from models.native import NativeRiskAcceptance
        from services import schedule
        with self.app.app_context():
            if db.session.get(User, 'ops02b-labels') is None:
                admin = User(id='ops02b-labels', name='Admin', email='labels@ops02b.test')
                admin.role = 'admin'
                db.session.add(admin)
            db.session.add(NativeRiskAcceptance(name='Auto: No Fix Available (left-pad)', status='approved',
                                                  origin='no_fix'))
            db.session.commit()
            client = self.app.test_client()
            with client.session_transaction() as sess:
                sess['_user_id'] = 'ops02b-labels'
                sess['_fresh'] = True
            response = client.get('/risk-acceptances/?status=approved')
            db.session.remove()
        self.assertEqual(response.status_code, 200)
        self.assertIn(f'title="Rechecked daily, after the {schedule.clock("intel_chain_job")} threat intel downloads"',
                      response.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main()
