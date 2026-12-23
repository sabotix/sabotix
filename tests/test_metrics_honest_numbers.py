"""Regression tests for the metrics section's number/label integrity.

Each test here pins a defect that shipped and rendered wrong on real data:

  * the Aging Summary divided a windowed numerator by an all-time denominator
    and capped every age at the window length (10 days / 11319-0-0-0 against a
    real backlog of 37 days / 11222-1761-616-2564);
  * Scan Coverage Gaps read product_id / product_name / missing_category while
    the service returns id / name / missing_categories, so 88 real gaps
    rendered as five blank rows linking to "/project/";
  * the AI card read ai_stats.agreement_rate, which get_ai_review_stats has
    never returned, so "Human Agreement" rendered as a bare "%";
  * the Critical/High cards showed a "0 vs prev" trend that was zero by
    construction, because both sides came from the date-blind product cache.
"""

from tests import pg_support
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone


def _utc_today():
    """utils.helpers.calculate_age measures against the UTC date, so fixtures
    have to be built from the same basis -- with a local clock ahead of UTC,
    date.today() silently shifts every expected age by a day."""
    return datetime.now(timezone.utc).date()

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProject, NativeEngagement, NativeEnvironment, NativeTest,
    NativeScanTool, NativeFinding,
)
from services.analytics import get_global_stats



class TestMetricsHonestNumbers(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User.query.get("admin-honest") or User.query.filter_by(email="admin@honest.test").first()
        if not self.admin:
            self.admin = User(id="admin-honest", name="Admin", email="admin@honest.test")
            self.admin.role = "admin"
            db.session.add(self.admin)
            db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def _project(self, name, tools=()):
        prod = NativeProject(name=name)
        db.session.add(prod); db.session.commit()
        eng = NativeEngagement(product_id=prod.id, name=f"{name} eng")
        db.session.add(eng); db.session.commit()
        env = NativeEnvironment(project_id=eng.id, product_id=prod.id, name="Production")
        db.session.add(env); db.session.commit()
        tests = []
        for tool_name in tools:
            tool = db.session.query(NativeScanTool).filter_by(name=tool_name).first()
            if not tool:
                tool = NativeScanTool(name=tool_name)
                db.session.add(tool); db.session.commit()
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name)
            db.session.add(t); db.session.commit()
            tests.append(t)
        return prod, tests

    def _finding(self, test, severity, age_days):
        f = NativeFinding(
            test_id=test.id, title=f"{severity} aged {age_days}", severity=severity,
            date=_utc_today() - timedelta(days=age_days), active=True,
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
            verified=True,
        )
        db.session.add(f); db.session.commit()
        return f

    # ---------- avg_age population ----------

    def _products_reporting(self, active):
        return [{'info': {'id': 1}, 'stats': {
            'total': active, 'active': active, 'critical': 0, 'high': 0,
            'mitigated': 0, 'breaches': 0, 'score': 50.0}}]

    def test_avg_age_denominator_is_the_summary_not_the_product_cache(self):
        """The product cache reports 100 active findings (all time); the summary
        carries only the 2 that are in scope, aged 10 and 30 days. Both summary
        readers must divide by their own 2, not by the cache's 100."""
        from services.findings_service import FindingsService
        _, tests = self._project("Avg Age Project", ["Trivy Scan"])
        self._finding(tests[0], "High", 10)
        self._finding(tests[0], "High", 30)
        service = FindingsService(db.session)

        for summary in (service.get_findings_summary_stats(), service.get_findings_summary_totals()):
            stats = get_global_stats(self._products_reporting(100), summary)
            # (10 + 30) / 2 == 20. The old code did (10 + 30) / 100 == 0.
            self.assertEqual(stats['avg_age'], 20)
            self.assertEqual(stats['active'], 100)           # still the product cache's own figure

    def test_avg_age_is_zero_when_the_summary_has_no_active_findings(self):
        from services.findings_service import FindingsService
        service = FindingsService(db.session)
        for summary in (service.get_findings_summary_stats(), service.get_findings_summary_totals()):
            stats = get_global_stats(self._products_reporting(5), summary)
            self.assertEqual(stats['avg_age'], 0)

    def test_get_global_stats_refuses_the_removed_row_list_form(self):
        with self.assertRaises(TypeError):
            get_global_stats(self._products_reporting(5), [])

    # ---------- Aging Summary ----------

    def test_backlog_aging_spans_the_whole_backlog_not_the_selected_window(self):
        """A 120-day-old finding must reach the 90+ bucket on a 30-day view."""
        _, tests = self._project("Aging Project", ["Trivy Scan"])
        self._finding(tests[0], "High", 10)
        self._finding(tests[0], "High", 120)

        aging = self.app.config['DOJO_SERVICE'].get_backlog_aging()

        self.assertEqual(aging['active'], 2)
        self.assertEqual(aging['age_dist']['0-30'], 1)
        self.assertEqual(aging['age_dist']['90+'], 1)
        self.assertEqual(aging['avg_age'], 65)  # (10 + 120) / 2

    def test_posture_reports_the_old_finding_in_the_90_plus_bucket(self):
        """Posture is a snapshot (MCON-02): a 200-day-old finding is 90+, whatever
        window another page is showing."""
        _, tests = self._project("Aging Project", ["Trivy Scan"])
        self._finding(tests[0], "High", 200)

        self.login()
        body = self.client.get('/metrics/posture').data.decode()
        row = body[body.index('data-age-bucket="90+"'):]
        row = row[:row.index('</div>')]
        self.assertRegex(row, r'>\s*1\s*</a>')

    # ---------- Scan coverage gaps (Operations page, MCON-04) ----------

    def test_coverage_gaps_render_the_keys_the_service_actually_returns(self):
        """The row must carry a real project name and a resolvable link.

        Asserting only that the table exists is what let the blank-row bug
        survive: the markup was present, every cell was empty.
        """
        # SCA + SAST but no Secrets scanner -> one gap.
        prod, _ = self._project("Gapped Project", ["Trivy Scan", "SARIF"])

        self.login()
        res = self.client.get('/metrics/operations')
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()

        self.assertIn("Gapped Project", body)
        self.assertIn(f'href="/project/{prod.id}"', body)
        # No import rows: the scans are legacy, so SCA is unverified and a gap too (MET-07).
        gaps = re.search(rf'data-coverage-row="{prod.id}" data-gaps="([^"]*)"', body).group(1)
        self.assertIn("Secrets", gaps.split(','))
        self.assertNotIn('href="/project/"', body)

    def test_coverage_gap_count_is_shown_not_a_stale_scans_label(self):
        self._project("Gapped One", ["Trivy Scan"])
        self._project("Gapped Two", ["Trivy Scan"])

        self.login()
        body = self.client.get('/metrics/operations').data.decode()

        self.assertIn('data-gap-count="2"', body)
        self.assertIn("2 of 2 projects with gaps", body)
        self.assertNotIn("Stale Scans", body)

    # ---------- AI review card (Operations page) ----------

    def test_ai_review_card_renders_numbers_not_bare_signs(self):
        """The card only reads the keys when it has reviews to show, so an
        undefined-key bug is invisible unless the fixture creates some."""
        from models.dashboard import AIReview

        _, tests = self._project("AI Project", ["Trivy Scan"])
        finding = self._finding(tests[0], "High", 5)
        for verdict in ('confirmed', 'confirmed', 'confirmed', 'flagged'):
            db.session.add(AIReview(
                finding_id=finding.id, status_type='false_p',
                user_email='ai@test.local', verdict=verdict,
                created_at=datetime.now(timezone.utc),
            ))
        db.session.commit()

        self.login()
        body = self.client.get('/metrics/operations').data.decode()
        card = body[body.index('id="aiHeading"'):body.index('id="govHeading"')]
        cells = dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div><div class="m[^"]*"[^>]*>([^<]*)</div>', card))
        self.assertEqual((cells['Reviews'], cells['Confirmed'], cells['Flagged']), ('4', '3', '1'))
        # Nobody has checked these reviews: no accuracy figure to print.
        self.assertRegex(card, r'data-ai="precision">—<')
        # The old label called the model's own confirmed share "agreement".
        self.assertNotIn("Human Agreement", body)

    # ---------- fabricated deltas ----------

    def test_no_fabricated_vs_prev_deltas(self):
        """Both sides came from the date-blind product cache, so every
        delta was 0. A permanent "no change" badge is worse than none."""
        self.login()
        for path in ('/metrics/posture', '/metrics/flow', '/metrics/operations'):
            body = self.client.get(path).data.decode()
            self.assertNotIn("vs prev", body, f"{path} still renders a vs-prev delta")

    # ---------- totals (user feedback, 2026-09-25) ----------

    def _totals_fixture(self):
        self.app.config['CACHE'] = None
        _, tests_a = self._project("Totals Alpha", ["Trivy Scan"])
        _, tests_b = self._project("Totals Beta", ["Trivy Scan"])
        self._finding(tests_a[0], "Critical", 3)
        self._finding(tests_a[0], "High", 4)
        self._finding(tests_b[0], "High", 5)
        self._finding(tests_b[0], "Medium", 6)
        fixed = self._finding(tests_b[0], "Low", 7)
        fixed.active = False
        fixed.mitigated = datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()

    def test_posture_prints_the_backlog_counts_not_a_posture_word(self):
        self._totals_fixture()
        self.login()
        body = self.client.get('/metrics/posture').data.decode()
        cells = dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([\d,]+)\s*</div>', body))
        self.assertEqual({k: cells[k] for k in ('Open findings', 'Critical', 'High', 'Medium', 'Low', 'Past SLA')},
                         {'Open findings': '4', 'Critical': '1', 'High': '2',
                          'Medium': '1', 'Low': '0', 'Past SLA': '0'})

    def test_project_table_has_a_totals_row_that_adds_up(self):
        self._totals_fixture()
        self.login()
        body = self.client.get('/metrics/posture').data.decode()

        table = body[body.index('id="postureTable"'):]
        foot = table[table.index('<tfoot'):table.index('</tfoot>')]
        self.assertIn('Total', foot)
        self.assertIn('>4<', foot.replace(' ', ''))


if __name__ == '__main__':
    unittest.main()
