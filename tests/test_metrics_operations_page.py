"""MCON-04: the Operations page.

"Is the machinery working, are the queues building up?" Admin and security
admin only, enforced in the route. Queues are "now"; the window covers scan runs
and AI reviews. A failed query reads as "unavailable", never as "all clear".
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeTestImport, NativeScanTool,
    NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeReviewCase,
)


class OperationsPageTestCase(unittest.TestCase):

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

        self.admin = User(id="admin-ops", name="Admin", email="admin@ops.test"); self.admin.role = "admin"
        self.secadmin = User(id="sec-ops", name="Sec", email="sec@ops.test"); self.secadmin.role = "sec_admin"
        self.dev = User(id="dev-ops", name="Dev", email="dev@ops.test"); self.dev.role = "developer"
        db.session.add_all([self.admin, self.secadmin, self.dev])
        portfolio = NativeProduct(name="Ops Portfolio"); db.session.add(portfolio); db.session.flush()
        self.alpha, self.beta, self.gamma = (NativeProject(name=n, prod_type_id=portfolio.id)
                                             for n in ("alpha-api", "beta-web", "gamma-core"))
        db.session.add_all([self.alpha, self.beta, self.gamma]); db.session.flush()
        envs = {}
        for p in (self.alpha, self.beta, self.gamma):
            envs[p.id] = NativeEnvironment(name="Development", product_id=p.id)
            db.session.add(envs[p.id])
        db.session.flush()
        self.trivy = NativeScanTool(name="Trivy Scan")
        self.gitleaks = NativeScanTool(name="Gitleaks Scan")
        db.session.add_all([self.trivy, self.gitleaks]); db.session.flush()

        # Coverage (SCA = Trivy, Secrets = Gitleaks):
        #   alpha  SCA verified, Secrets legacy only  -> gap (Secrets unverified)
        #   beta   SCA failed, no Secrets             -> gap (both)
        #   gamma  both verified                      -> no gap
        a_sca = self._scan(envs[self.alpha.id], self.trivy, 'ok')
        self._scan(envs[self.alpha.id], self.gitleaks, 'legacy')
        b_sca = self._scan(envs[self.beta.id], self.trivy, 'incomplete')
        self._scan(envs[self.gamma.id], self.trivy, 'ok')
        self._scan(envs[self.gamma.id], self.gitleaks, 'ok')

        today = date.today()
        # Triage: alpha 3 unverified open (+1 verified, +1 unverified FP), beta 2.
        self.a_findings = [self._f(a_sca, today - timedelta(days=d)) for d in (10, 20, 30)]
        self._f(a_sca, today, verified=True)
        self._f(a_sca, today, false_p=True)
        b_findings = [self._f(b_sca, today - timedelta(days=4)) for _ in range(2)]

        pending = NativeRiskAcceptance(name="pending one", status='pending', origin='human',
                                       created_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=5))
        approved = NativeRiskAcceptance(name="approved one", status='approved', origin='auto_rule',
                                        expiration_date=today + timedelta(days=10))
        db.session.add_all([pending, approved]); db.session.flush()
        db.session.add_all([
            NativeRiskAcceptanceFinding(risk_acceptance_id=pending.id, finding_id=self.a_findings[0].id),
            NativeRiskAcceptanceFinding(risk_acceptance_id=approved.id, finding_id=b_findings[0].id),
        ])

        cases = [
            (self.alpha, 'open', today - timedelta(days=1)),   # overdue
            (self.alpha, 'open', today + timedelta(days=3)),
            (self.alpha, 'resolved', today - timedelta(days=9)),
            (self.beta, 'open', None),
        ]
        for i, (proj, status, due) in enumerate(cases):
            db.session.add(NativeReviewCase(
                finding_id=(self.a_findings[i % 3] if proj is self.alpha else b_findings[1]).id,
                product_id=proj.id, case_type=NativeReviewCase.TYPE_NEEDS_REVIEW,
                case_key=f"test:{i}", reason="test", status=status, due_date=due))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _scan(self, env, tool, status):
        t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool.name, scan_date=date.today())
        db.session.add(t); db.session.flush()
        db.session.add(NativeTestImport(test_id=t.id, status=status))
        db.session.flush()
        return t

    def _f(self, test, created=None, verified=False, false_p=False):
        f = NativeFinding(test_id=test.id, title=f"f {created}", severity="High", date=created or date.today(),
                          active=True, verified=verified, false_p=false_p, duplicate=False,
                          out_of_scope=False, risk_accepted=False)
        db.session.add(f); db.session.flush()
        return f

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _get(self, qs='', user=None):
        self._login(user or self.admin)
        res = self.client.get('/metrics/operations' + qs)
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

    # -- access -------------------------------------------------------------

    def test_visibility_is_enforced_in_the_route(self):
        for user, expected in ((self.dev, 403), (self.secadmin, 200), (self.admin, 200)):
            self._login(user)
            self.assertEqual(self.client.get('/metrics/operations').status_code, expected, user.role)

    # -- queues -------------------------------------------------------------

    def test_queue_strip_counts_what_is_waiting_now(self):
        kpis = self._kpis(self._get())
        self.assertEqual(kpis['Awaiting triage'], '5')
        self.assertEqual(kpis['Risk acceptances awaiting approval'], '1')
        self.assertEqual(kpis['Open review cases'], '3')   # resolved is not in the queue

    def test_triage_count_opens_a_findings_list_of_the_same_length(self):
        for qs in ('', f'?product_id={self.alpha.id}'):
            body = self._get(qs)
            shown = int(self._kpis(body)['Awaiting triage'])
            href = re.search(r'<a href="([^"]+)"[^>]*data-queue-link="triage"', body).group(1)
            self.assertEqual(self._findings_count(href.replace('&amp;', '&')), shown, qs)

    def test_a_project_selection_narrows_every_queue(self):
        body = self._get(f'?product_id={self.alpha.id}')
        kpis = self._kpis(body)
        self.assertEqual((kpis['Awaiting triage'], kpis['Risk acceptances awaiting approval'],
                          kpis['Open review cases']), ('3', '1', '2'))
        self.assertIn('1 overdue', body)
        self.assertIn('Review queue (all projects)', body)
        body = self._get(f'?product_id={self.gamma.id}')
        self.assertEqual(self._kpis(body)['Awaiting triage'], '0')

    # -- scanners -----------------------------------------------------------

    def test_legacy_runs_are_unverified_not_successful(self):
        body = self._get()
        rows = dict(re.findall(r'<tr data-scanner="([^"]+)">(.*?)</tr>', body, re.S))
        cells = lambda row: re.findall(r'data-sort="([^"]*)"', row)
        # tool, runs, succeeded, unverified, failed, success %, last run
        self.assertEqual(cells(rows['Gitleaks Scan'])[1:5], ['2', '1', '1', '0'])
        self.assertEqual(cells(rows['Trivy Scan'])[1:5], ['3', '2', '0', '1'])
        table = body[body.index('id="scannerTable"'):]
        self.assertLess(table.index('Trivy Scan'), table.index('Gitleaks Scan'))   # failures first

    # -- coverage -----------------------------------------------------------

    def test_coverage_shows_the_gaps_and_can_show_everything(self):
        body = self._get()
        self.assertIn('data-gap-count="2"', body)
        shown = re.findall(r'data-coverage-row="(\d+)"', body)
        self.assertEqual(sorted(shown), sorted([str(self.alpha.id), str(self.beta.id)]))
        self.assertIn(f'data-coverage-row="{self.alpha.id}" data-gaps="Secrets"', body)
        everything = re.findall(r'data-coverage-row="(\d+)"', self._get('?coverage=all'))
        self.assertIn(str(self.gamma.id), everything)
        self.assertEqual(len(everything), 3)

    def test_a_failed_query_reads_as_unavailable_not_all_clear(self):
        with mock.patch('services.coverage_service.select', side_effect=RuntimeError('db down')):
            body = self._get()
        self.assertIn('data-unavailable="coverage data"', body)
        self.assertIn('data-unavailable="scan run data"', body)
        self.assertNotIn('data-gap-count', body)
        self.assertNotIn('No scan imports', body)

    def test_other_callers_keep_the_quiet_error_path(self):
        from services.coverage_service import get_scan_coverage_matrix, get_scanner_health_metrics
        with mock.patch('services.coverage_service.select', side_effect=RuntimeError('db down')):
            self.assertEqual(get_scan_coverage_matrix(db.session), [])
            self.assertEqual(get_scanner_health_metrics(db.session)['total_runs'], 0)
            with self.assertRaises(RuntimeError):
                get_scan_coverage_matrix(db.session, raise_errors=True)

    # -- the rest -----------------------------------------------------------

    def test_governance_shows_what_follows_approval(self):
        body = self._get()
        expiring = re.search(r'data-gov="expiring">.*?<div class="m[^>]*>\s*(\d+)', body, re.S).group(1)
        self.assertEqual(expiring, '1')
        self.assertRegex(body, r'(?s)data-origin="auto_rule">.*?1 · 1')

    def test_filters_are_product_project_and_window_only(self):
        body = self._get()
        page = body[body.index('>Operations</h1>'):body.index('id="coverageTable"')]
        self.assertIn('name="days"', page)
        self.assertNotIn('name="severity"', page)
        self.assertNotIn('name="environment_id"', page)
        self.assertIsNone(re.search(r'\son(change|click|submit)=', page))

    # -- MTQ-03: AI human validation vs inferred signal --

    def test_mtq03_flagged_fp_without_human_assessment_does_not_inflate_human_check_count(self):
        from models.dashboard import AIReview
        from services.analytics import get_ai_review_stats
        # Finding is currently marked false_p (from a_findings setup or new one)
        f = self._f(self.a_findings[0].test, false_p=True)
        db.session.commit()

        # Add AIReview flagged, but with NO explicit human assessment
        rev = AIReview(
            finding_id=f.id,
            status_type='false_p',
            user_email='test@example.com',
            verdict='flagged',
            human_assessment=None,
            created_at=datetime.now(timezone.utc) - timedelta(days=2),
        )
        db.session.add(rev)
        db.session.commit()

        stats = get_ai_review_stats(days=30, product_ids=[self.alpha.id])
        self.assertEqual(stats['total'], 1)
        self.assertEqual(stats['flagged'], 1)
        # Explicit human check count must remain 0!
        self.assertEqual(stats['assessed_count'], 0)
        self.assertIsNone(stats['precision_overall'])
        # Inferred signal must be captured separately
        self.assertEqual(stats['inferred_fp_count'], 1)

    def test_mtq03_explicit_human_assessment_precision(self):
        from models.dashboard import AIReview
        from services.analytics import get_ai_review_stats
        f1 = self._f(self.a_findings[0].test)
        f2 = self._f(self.a_findings[0].test)
        db.session.commit()

        rev1 = AIReview(
            finding_id=f1.id,
            status_type='false_p',
            user_email='test@example.com',
            verdict='confirmed',
            human_assessment='correct',
            created_at=datetime.now(timezone.utc) - timedelta(days=3),
        )
        rev2 = AIReview(
            finding_id=f2.id,
            status_type='false_p',
            user_email='test@example.com',
            verdict='confirmed',
            human_assessment='incorrect',
            created_at=datetime.now(timezone.utc) - timedelta(days=3),
        )
        db.session.add_all([rev1, rev2]); db.session.commit()

        stats = get_ai_review_stats(days=30, product_ids=[self.alpha.id])
        self.assertEqual(stats['assessed_count'], 2)
        self.assertEqual(stats['assessed_correct'], 1)
        self.assertEqual(stats['precision_overall'], 50.0)

    def test_mtq03_query_failure_returns_error_state_not_all_clear(self):
        from services.analytics import get_ai_review_stats
        with mock.patch.object(db.session, 'query', side_effect=RuntimeError('db down')):
            stats = get_ai_review_stats(days=30)
            self.assertTrue(stats.get('error'))

        # ONBOARD-01 part F: with AI review off and no review in 90 days the card says so and never asks for the
        # figures, so the failure is rendered on an installation that uses AI review.
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('AI_REVIEW_ENABLED', '1')
        settings.set('OPENROUTER_API_KEY', 'sk-or-test')
        with mock.patch('services.analytics.get_ai_review_stats', return_value={'error': True, 'total': 0}):
            body = self._get()
            self.assertIn('data-unavailable="AI review data"', body)


if __name__ == '__main__':
    unittest.main()
