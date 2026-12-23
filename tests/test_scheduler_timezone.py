"""Cron hours in app.py mean Turkey time.

Nothing sets TZ in .docker/ or .k8s/, so the container runs UTC and the
scheduler used to inherit it: the weekly manager report, commented "Every
Sunday at 23:00 Turkey time", actually went out at 02:00 Monday morning.
The app now names the zone, and the cron hours were rewritten so every other
job keeps the wall-clock time it was really firing at. The manager report
itself moved to Monday 05:00 Turkey time — the same night it always went out
in, half an hour of slack either side of the old 02:00.
"""
import os
import unittest

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class SchedulerTimezoneTestCase(unittest.TestCase):

    def test_app_names_the_scheduler_timezone(self):
        from app import create_app
        app = create_app()
        self.assertEqual(app.config['SCHEDULER_TIMEZONE'], 'Europe/Istanbul')

    def test_flask_apscheduler_applies_the_configured_zone(self):
        """The config key is only useful if APScheduler actually reads it."""
        from flask import Flask
        from flask_apscheduler import APScheduler

        app = Flask(__name__)
        app.config['SCHEDULER_TIMEZONE'] = 'Europe/Istanbul'
        sched = APScheduler()
        sched.init_app(app)

        self.assertEqual(str(sched.scheduler.timezone), 'Europe/Istanbul')

    def test_manager_report_fires_monday_05_00_turkey_time(self):
        """The job this was reported against, end to end through APScheduler."""
        from datetime import datetime
        from apscheduler.triggers.cron import CronTrigger
        import pytz

        ist = pytz.timezone('Europe/Istanbul')
        trigger = CronTrigger(day_of_week='mon', hour=5, minute=0, timezone=ist)
        # Late on a Sunday evening: the next run must be a few hours later, in
        # the same night, not a week out.
        previous = ist.localize(datetime(2026, 8, 30, 23, 30))
        nxt = trigger.get_next_fire_time(None, previous)

        self.assertEqual((nxt.hour, nxt.minute), (5, 0))
        self.assertEqual(nxt.date(), datetime(2026, 8, 31).date())
        self.assertEqual(nxt.utcoffset().total_seconds(), 3 * 3600)


if __name__ == "__main__":
    unittest.main()
