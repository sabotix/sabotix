"""MCON-05: the weekly manager report counts flow the way the Flow page does.

The report is emailed to managers. Its "new this week" came from
get_trend_data, which counted every finding row dated this week -- so a
scanner connected for the first time reported its whole existing backlog as
new. It now reads compute_flow: onboarding apart, retired-stream sweeps not
counted as fixes.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from flask import render_template

from tests import pg_support
from app import create_app
from models import db
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
    NativeFindingLifecycleEvent,
)


class WeeklyReportFlowTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        portfolio = NativeProduct(name="Report Portfolio"); db.session.add(portfolio); db.session.flush()
        self.project = NativeProject(name="alpha-api", prod_type_id=portfolio.id)
        db.session.add(self.project); db.session.flush()
        env = NativeEnvironment(name="Development", product_id=self.project.id)
        db.session.add(env); db.session.flush()
        tool = NativeScanTool(name="Trivy Scan"); db.session.add(tool); db.session.flush()

        today = date.today()
        # A scanner connected three days ago: 40 findings that were always there.
        baseline = self._test(env, tool)
        old = [self._f(baseline, today - timedelta(days=3)) for _ in range(40)]
        # Its second import found 2 genuinely new findings, one already fixed.
        later = self._test(env, tool)
        self._f(later, today)
        fixed = self._f(later, today - timedelta(days=1))
        fixed.active = False
        fixed.mitigated = datetime.combine(today, datetime.min.time())
        # A retired stream's sweep closed 5 of the baseline: not a fix.
        from services.scan_stream_service import ORPHAN_CLOSE_REASON_PREFIX
        for f in old[:5]:
            f.active = False
            f.mitigated = datetime.combine(today, datetime.min.time())
            db.session.add(NativeFindingLifecycleEvent(
                finding_id=f.id, event_type='mitigated', created_at=f.mitigated,
                reason=f'{ORPHAN_CLOSE_REASON_PREFIX}: test'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _test(self, env, tool):
        t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy", scan_date=date.today())
        db.session.add(t); db.session.flush()
        return t

    def _f(self, test, created):
        f = NativeFinding(test_id=test.id, title=f"f {created}", severity="High", date=created,
                          active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        db.session.add(f); db.session.flush()
        return f

    def _products(self):
        stats = {k: 0 for k in ('total', 'active', 'mitigated', 'critical', 'high', 'breaches', 'score')}
        return [{'name': self.project.name, 'info': {'id': self.project.id, 'name': self.project.name},
                 'stats': stats}]

    def _metrics(self):
        from services.report_service import ReportService
        return ReportService().get_weekly_metrics(self.app.config['DOJO_SERVICE'], self._products())

    def test_new_this_week_leaves_out_a_scanners_first_import(self):
        m = self._metrics()
        self.assertEqual(m['new_this_week'], 2)
        self.assertEqual(m['onboarded_this_week'], 40)

    def test_fixed_this_week_leaves_out_a_retired_streams_sweep(self):
        self.assertEqual(self._metrics()['closed_this_week'], 1)

    def test_trend_chart_is_ten_weeks_of_the_same_flow(self):
        from services.report_service import ReportService
        today = date.today()
        start = today - timedelta(days=today.weekday()) - timedelta(weeks=9)
        flow = ReportService._flow(self._products(), start, today, granularity='week')
        self.assertEqual(len(flow['labels']), 10)
        self.assertEqual(sum(flow['series']['new']), 2)
        self.assertEqual(sum(flow['series']['technical_fix']), 1)

    def test_the_pdf_leads_with_counts_not_a_posture_word(self):
        m = self._metrics()
        with self.app.test_request_context():
            html = render_template(
                'reports/manager_weekly.html', metrics=m, top_improved=[], needs_attention=[],
                champs=[], needs_improving=[], total_projects=1, projects_with_critical=0,
                projects_with_breaches=0, clean_projects=0,
                severity_dist={'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
                mttr=None, trend_chart_b64='', user_activity={'active': [], 'dormant': [], 'total': 0},
                fonts_dir='', date='25 September 2026')
        self.assertIn('Net Change This Week', html)
        self.assertIn('Past SLA Deadline', html)
        self.assertIn('Not counted as new: 40 findings', html)
        for gone in ('Risk Posture', 'Remediation Efficiency', 'SLA Compliance'):
            self.assertNotIn(gone, html)

    # -- DAST-16: the class breakdown -------------------------------------------------------------------------------

    def _add_dast(self):
        """Three open ZAP findings (Critical, High, High) and one closed one, on the report's Project."""
        zap = NativeScanTool(name="ZAP Scan", category="dast"); db.session.add(zap); db.session.flush()
        env = db.session.query(NativeEnvironment).filter_by(product_id=self.project.id).one()
        test = self._test(env, zap)
        for severity in ("Critical", "High", "High"):
            f = self._f(test, date.today()); f.severity = severity
        closed = self._f(test, date.today()); closed.false_p = True
        db.session.commit()

    def _render_pdf(self, class_breakdown):
        with self.app.test_request_context():
            return render_template(
                'reports/manager_weekly.html', metrics=self._metrics(), top_improved=[], needs_attention=[],
                champs=[], needs_improving=[], total_projects=1, projects_with_critical=0,
                projects_with_breaches=0, clean_projects=0,
                severity_dist={'critical': 0, 'high': 0, 'medium': 0, 'low': 0}, class_breakdown=class_breakdown,
                mttr=None, trend_chart_b64='', user_activity={'active': [], 'dormant': [], 'total': 0},
                fonts_dir='', date='25 September 2026')

    def test_the_class_breakdown_has_a_dast_row_that_adds_up_to_the_open_findings(self):
        from services.dast_metrics_service import scanner_class_breakdown
        from services.findings_service import FindingsService
        self._add_dast()
        rows = {r['key']: r for r in scanner_class_breakdown(db.session, [self.project.id])}
        self.assertEqual({k: (r['open'], r['critical'], r['high']) for k, r in rows.items() if k == 'dast'},
                         {'dast': (3, 1, 2)})
        self.assertEqual(rows['sca']['open'], 36)      # the 40 baseline findings less 5 swept, plus 1 new
        open_total = (db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
                      .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                      .filter(NativeEnvironment.product_id == self.project.id,
                              FindingsService._robust_active_filter()).count())
        self.assertEqual(sum(r['open'] for r in rows.values()), open_total)

    def test_a_portfolio_with_no_dast_finding_has_no_dast_row_and_says_nothing(self):
        from services.dast_metrics_service import scanner_class_breakdown
        from services.report_service import dast_email_line
        rows = scanner_class_breakdown(db.session, [self.project.id])
        self.assertEqual([r['key'] for r in rows], ['sca'])
        self.assertIsNone(dast_email_line(rows))
        html = self._render_pdf(rows)
        self.assertIn('Open Findings by Scanner Class', html)
        self.assertNotIn('DAST', html)
        self.assertEqual(scanner_class_breakdown(db.session, []), [])

    def test_the_pdf_and_the_email_gain_dast(self):
        from services.dast_metrics_service import scanner_class_breakdown
        from services.report_service import dast_email_line
        self._add_dast()
        rows = scanner_class_breakdown(db.session, [self.project.id])
        html = self._render_pdf(rows)
        self.assertIn('Open Findings by Scanner Class', html)
        self.assertIn('<strong>DAST</strong>', html)
        line = dast_email_line(rows)
        self.assertEqual(line, 'DAST: 3 open findings (1 Critical, 2 High, 0 Medium, 0 Low).')
        with self.app.test_request_context():
            mail = render_template('email/report_notification.html', intro_text='Hello,', report_name='Weekly',
                                   body_text='Attached.', dast_line=line)
            plain = render_template('email/report_notification.html', intro_text='Hello,', report_name='Weekly',
                                    body_text='Attached.', dast_line=None)
        self.assertIn('DAST: 3 open findings', mail)
        self.assertNotIn('DAST', plain)

    def test_the_report_context_carries_the_breakdown(self):
        from services.report_service import ReportService
        self._add_dast()
        context = ReportService().manager_report_context()
        self.assertEqual([r['key'] for r in context['class_breakdown']], ['sca', 'dast'])

    def _page(self, path, role):
        from models import User
        user = User(id=f"{role}-rep", name=role, email=f"{role}@rep.test"); user.role = role
        db.session.add(user); db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user.id; sess['_fresh'] = True
        res = client.get(path)
        self.assertEqual(res.status_code, 200)
        return res.data.decode()

    def test_the_brief_counts_new_this_week_the_same_way(self):
        import re
        body = self._page('/brief', 'admin')
        self.assertRegex(body, r'text-danger">2</span> new this week')
        self.assertIn('+ 40 from newly connected scanners', body)
        trend = json.loads(re.search(r'id="secadminTrendData">(.*?)</script>', body, re.S).group(1))
        self.assertEqual((sum(trend['datasets']['new']), sum(trend['datasets']['closed'])), (2, 1))


if __name__ == '__main__':
    unittest.main()
