"""The manager report's user-activity section.

The report says who is actually using the dashboard, split by last sign-in:
anyone seen within ReportService.ACTIVE_LOGIN_DAYS is active, everyone else is
listed as quiet. Deactivated accounts are left out of both lists — they cannot
log in, so listing them as dormant would pad the follow-up list with people who
are already gone.
"""
import unittest
from datetime import datetime, timedelta, timezone

from app import create_app
from models import db, User
from services.report_service import ReportService


class ManagerReportUserActivityTestCase(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        db.create_all()
        self.svc = ReportService(app=self.app)

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _user(self, uid, role='user', days_ago=None):
        u = User(id=uid, name=uid.title(), email=f"{uid}@test.com")
        u.role = role
        u.last_login = (None if days_ago is None
                        else datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days_ago))
        db.session.add(u)
        db.session.commit()
        return u

    def _emails(self, rows):
        return [r['email'] for r in rows]

    def test_recent_login_counts_as_active(self):
        self._user("fresh", days_ago=1)
        activity = self.svc.get_user_activity()
        self.assertEqual(self._emails(activity['active']), ["fresh@test.com"])
        self.assertEqual(activity['dormant'], [])

    def test_login_inside_the_window_never_falls_to_quiet(self):
        """The boundary the report is judged on: 6 days is still active."""
        self._user("edge", days_ago=6)
        activity = self.svc.get_user_activity()
        self.assertEqual(self._emails(activity['active']), ["edge@test.com"])

    def test_login_older_than_the_window_is_quiet(self):
        self._user("stale", days_ago=30)
        activity = self.svc.get_user_activity()
        self.assertEqual(activity['active'], [])
        self.assertEqual(self._emails(activity['dormant']), ["stale@test.com"])

    def test_never_logged_in_is_quiet(self):
        self._user("newbie", days_ago=None)
        activity = self.svc.get_user_activity()
        row = activity['dormant'][0]
        self.assertEqual(row['email'], "newbie@test.com")
        self.assertIsNone(row['last_login'])
        self.assertIsNone(row['days_since'])

    def test_deactivated_accounts_are_listed_nowhere(self):
        self._user("gone", role='deactivated', days_ago=400)
        self._user("gone_recent", role='deactivated', days_ago=1)
        activity = self.svc.get_user_activity()
        self.assertEqual(activity['active'], [])
        self.assertEqual(activity['dormant'], [])
        self.assertEqual(activity['total'], 0)

    def test_active_is_ordered_most_recent_first(self):
        self._user("older", days_ago=5)
        self._user("newer", days_ago=1)
        self._user("newest", days_ago=0)
        activity = self.svc.get_user_activity()
        self.assertEqual(self._emails(activity['active']),
                         ["newest@test.com", "newer@test.com", "older@test.com"])

    def test_quiet_is_ordered_longest_silent_first(self):
        self._user("quiet30", days_ago=30)
        self._user("quiet90", days_ago=90)
        self._user("never", days_ago=None)
        activity = self.svc.get_user_activity()
        self.assertEqual(self._emails(activity['dormant']),
                         ["never@test.com", "quiet90@test.com", "quiet30@test.com"])

    def test_role_is_labelled_for_the_report(self):
        self._user("boss", role='sec_admin', days_ago=1)
        activity = self.svc.get_user_activity()
        self.assertEqual(activity['active'][0]['role'], "Security Admin")

    def test_section_renders_both_lists_into_the_report_html(self):
        from flask import render_template
        self._user("here", days_ago=1)
        self._user("away", days_ago=45)
        activity = self.svc.get_user_activity()

        html = render_template(
            'reports/manager_weekly.html',
            metrics={'total_findings': 0, 'active_findings': 0, 'mitigated_findings': 0,
                     'critical_findings': 0, 'high_findings': 0, 'new_this_week': 0,
                     'closed_this_week': 0, 'onboarded_this_week': 0, 'net_this_week': 0,
                     'sla_breaches': 0, 'mttr_global': 0},
            top_improved=[], needs_attention=[], champs=[], needs_improving=[],
            total_projects=0, projects_with_critical=0, projects_with_breaches=0,
            clean_projects=0,
            severity_dist={'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
            mttr=0, trend_chart_b64='', user_activity=activity, fonts_dir='',
            date='01 January 2026',
        )

        self.assertIn("Dashboard User Activity", html)
        self.assertIn("here@test.com", html)
        self.assertIn("away@test.com", html)

    def test_manager_weekly_renders_na_when_mttr_is_none(self):
        from flask import render_template
        html = render_template(
            'reports/manager_weekly.html',
            metrics={'total_findings': 0, 'active_findings': 0, 'mitigated_findings': 0,
                     'critical_findings': 0, 'high_findings': 0, 'new_this_week': 0,
                     'closed_this_week': 0, 'onboarded_this_week': 0, 'net_this_week': 0,
                     'sla_breaches': 0, 'mttr_global': None},
            top_improved=[], needs_attention=[], champs=[], needs_improving=[],
            total_projects=0, projects_with_critical=0, projects_with_breaches=0,
            clean_projects=0,
            severity_dist={'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
            mttr=None, trend_chart_b64='', user_activity={'active': [], 'dormant': [], 'total': 0}, fonts_dir='',
            date='01 January 2026',
        )
        self.assertIn("N/A", html)
        self.assertNotIn("c-slate\">None<", html)


if __name__ == "__main__":
    unittest.main()
