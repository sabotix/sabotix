"""MCON-02: the Posture page.

"How much risk is open right now, and where?" — a snapshot with no date filter,
where every number narrows with every filter shown and a count links to a
findings list of the same length.
"""
import os
import re
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeProjectMember, SLAInstanceConfig,
)


def _utc_today():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).date()


class PosturePageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin-posture", name="Admin", email="admin@posture.test")
        self.admin.role = "admin"
        self.dev = User(id="dev-posture", name="Dev", email="dev@posture.test")
        self.dev.role = "developer"
        db.session.add_all([self.admin, self.dev])

        for sev in ('Critical', 'High', 'Medium', 'Low'):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
            else:
                row.enabled = True

        portfolio = NativeProduct(name="Posture Portfolio")
        db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name="alpha-api", prod_type_id=portfolio.id)
        self.beta = NativeProject(name="beta-web", prod_type_id=portfolio.id)
        db.session.add_all([self.alpha, self.beta]); db.session.flush()
        self.alpha_dev = NativeEnvironment(name="Development", product_id=self.alpha.id)
        self.alpha_rel = NativeEnvironment(name="Tag Release", product_id=self.alpha.id)
        self.beta_dev = NativeEnvironment(name="Development", product_id=self.beta.id)
        db.session.add_all([self.alpha_dev, self.alpha_rel, self.beta_dev]); db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
        self.tests = {}
        for env in (self.alpha_dev, self.alpha_rel, self.beta_dev):
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Trivy", scan_date=date.today())
            db.session.add(t); db.session.flush()
            self.tests[env.id] = t

        today = _utc_today()
        # alpha: the riskier project — a Critical past SLA, urgent.
        self._f(self.alpha_dev, "Critical", overdue=True, risk_level='urgent')
        self._f(self.alpha_dev, "High", overdue=True)
        self._f(self.alpha_rel, "High", age=100)
        self._f(self.alpha_rel, "Medium")
        # beta: low-risk.
        self._f(self.beta_dev, "Low")
        self._f(self.beta_dev, "Medium", false_p=True)       # not open
        db.session.add(NativeProjectMember(product_id=self.beta.id, user_id=self.dev.id,
                                           access_level='developer'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _f(self, env, severity, *, age=5, overdue=False, **flags):
        today = _utc_today()
        fields = dict(test_id=self.tests[env.id].id, title=f"{severity} in {env.name} {age}",
                      severity=severity, date=today - timedelta(days=age), active=True,
                      false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                      sla_expiration_date=today - timedelta(days=1) if overdue else today + timedelta(days=20))
        fields.update(flags)
        db.session.add(NativeFinding(**fields))
        db.session.flush()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _get(self, qs='', user=None):
        self._login(user or self.admin)
        res = self.client.get('/metrics/posture' + qs)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    @staticmethod
    def _kpis(body):
        return dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([\d,]+)\s*</div>', body))

    def _findings_count(self, url):
        body = self.client.get(url).data.decode()
        m = re.search(r'of <span class="fw-bold text-dark">([\d,]+)</span>', body)
        return int(m.group(1).replace(',', '')) if m else 0

    # -- the page -----------------------------------------------------------

    def test_headline_counts_the_open_backlog(self):
        kpis = self._kpis(self._get())
        self.assertEqual(kpis['Open findings'], '5')
        self.assertEqual((kpis['Critical'], kpis['High'], kpis['Medium'], kpis['Low']), ('1', '2', '1', '1'))
        self.assertEqual((kpis['Urgent'], kpis['Past SLA']), ('1', '2'))

    def test_there_is_no_date_filter_and_no_auto_submit(self):
        body = self._get()
        self.assertNotIn('name="days"', body)
        # This page's own markup: base.html's sidebar is not under test here.
        page = body[body.index('>Security Posture</h1>'):body.index('How the grade is calculated')]
        self.assertIsNone(re.search(r'\son(change|click|submit)=', page))

    def test_severity_narrows_every_number_and_hides_what_cannot_narrow(self):
        body = self._get('?severity=High')
        kpis = self._kpis(body)
        self.assertEqual((kpis['Open findings'], kpis['Critical'], kpis['Past SLA']), ('2', '0', '1'))
        self.assertNotIn('Grade', body[body.index('id="postureTable"'):])
        self.assertNotIn('12-week open', body)

    def test_environment_selection_narrows_the_headline_and_lists_environments(self):
        body = self._get(f'?product_id={self.alpha.id}&environment_id={self.alpha_rel.id}')
        self.assertEqual(self._kpis(body)['Open findings'], '2')
        table = body[body.index('id="postureTable"'):body.index('</table>', body.index('id="postureTable"'))]
        self.assertIn('Tag Release', table)
        self.assertNotIn('>Development<', table)

    def test_rows_are_ordered_by_risk_with_a_total_row(self):
        body = self._get()
        table = body[body.index('id="postureTable"'):]
        self.assertLess(table.index('alpha-api'), table.index('beta-web'))
        foot = table[table.index('<tfoot'):table.index('</tfoot>')]
        self.assertIn('Total', foot)
        self.assertIn('>5<', foot.replace(' ', ''))

    def test_counts_link_to_a_findings_list_of_the_same_length(self):
        """The acceptance criterion: a count is a promise about the list it opens."""
        self._login(self.admin)
        body = self._get(f'?product_id={self.alpha.id}')
        links = re.findall(r'data-breach-severity="(\w+)">.*?<a href="([^"]+)"[^>]*>([\d,]+)</a>', body, re.S)
        self.assertTrue(links, 'no SLA breach links rendered')
        for sev, href, shown in links:
            self.assertEqual(self._findings_count(href.replace('&amp;', '&')), int(shown), sev)
        aging = re.findall(r'data-age-bucket="([^"]+)">.*?<a href="([^"]+)"[^>]*>([\d,]+)</a>', body, re.S)
        self.assertTrue(aging)
        for bucket, href, shown in aging:
            self.assertEqual(self._findings_count(href.replace('&amp;', '&')), int(shown), bucket)

    def test_next_actions_come_from_the_snapshot(self):
        body = self._get()
        actions = re.findall(r'<a href="([^"]+)"[^>]*data-next-action>', body)
        self.assertTrue(any('risk_level=urgent' in a for a in actions))
        self.assertTrue(any('breached=true' in a and 'severity=Critical' in a for a in actions))

    def test_grade_is_explained(self):
        body = self._get()
        self.assertIn('How the grade is calculated', body)

    # -- authorization -------------------------------------------------------

    def test_a_developer_sees_only_their_projects(self):
        body = self._get(user=self.dev)
        self.assertEqual(self._kpis(body)['Open findings'], '1')
        self.assertNotIn('alpha-api', body[body.index('id="postureTable"'):])

    def test_a_project_the_viewer_cannot_see_is_not_found(self):
        self._login(self.dev)
        res = self.client.get(f'/metrics/posture?product_id={self.alpha.id}')
        self.assertEqual(res.status_code, 404)


    def test_posture_confidence_strip_and_zero_finding_unmeasured_risk(self):
        """MTQ-09: Verify scan coverage confidence strip and alert for 0-finding unverified projects."""
        portfolio = NativeProduct.query.first()
        gamma = NativeProject(name="gamma-unscanned", prod_type_id=portfolio.id)
        db.session.add(gamma)
        db.session.commit()

        body = self._get()
        # Coverage confidence strip
        self.assertIn('Verified Scan Coverage', body)
        self.assertIn('Gaps / Stale', body)
        # Project breakdown badges
        self.assertIn('coverage-badge', body)
        # Unmeasured risk warning for gamma-unscanned
        self.assertIn('Unmeasured Risk:', body)
        self.assertIn('1 project has 0 open findings but lacks verified scan coverage', body)
        self.assertIn('gamma-unscanned', body)
        self.assertIn('Absence of findings is not proof of security without active scans', body)
        # Limitations disclaimer
        self.assertIn('Scope limitation:', body)


    def test_mtq10_next_actions_display_target_dates_and_owner_context(self):
        """MTQ-10: Next actions display earliest target dates (or Overdue) and owner context."""
        body = self._get()
        # Verify next actions markup contains target date and owner context indicators
        self.assertIn('action-target-date', body)
        self.assertIn('action-owner', body)
        # Check target date content (Overdue since date, or Target: date)
        self.assertTrue('Overdue' in body or 'Target:' in body)
        # Check owner context content (Owner: ... or Unassigned owner)
        self.assertTrue('Owner:' in body or 'Unassigned owner' in body)


if __name__ == '__main__':
    unittest.main()
