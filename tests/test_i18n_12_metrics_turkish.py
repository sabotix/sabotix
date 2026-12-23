"""I18N-12: the Turkish Posture and Flow pages carry no English where the I18N-03 sweep missed three sources.

* the Posture "Next actions" card (`routes/dashboard._posture_next_actions`),
* the Posture coverage line ("across N scoped projects": the unit is a machine key, the page writes the word),
* the Flow prior-period warnings (`compute_period_comparison` returns the keys 'partial' / 'insufficient_prior').
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeVulnIntel, SLAInstanceConfig,
)


def _today():
    return datetime.now(timezone.utc).date()


class MetricsTurkishTestCase(unittest.TestCase):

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

        self.admin = User(id="admin-i18n12", name="Admin", email="admin@i18n12.test")
        self.admin.role = "admin"
        db.session.add(self.admin)
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                db.session.add(SLAInstanceConfig(severity=sev, days=30, enabled=True))
            else:
                row.enabled = True

        portfolio = NativeProduct(name="I18n Portfolio")
        db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name="alpha-api", prod_type_id=portfolio.id)
        db.session.add(self.alpha); db.session.flush()
        self.env = NativeEnvironment(name="Development", product_id=self.alpha.id)
        db.session.add(self.env); db.session.flush()
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
        test = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id, title="Trivy", scan_date=date.today())
        db.session.add(test); db.session.flush()
        self.test = test

        db.session.add_all([NativeVulnIntel(cve='CVE-2026-7001', kev_listed=True, epss_score=0.02),
                            NativeVulnIntel(cve='CVE-2026-7002', kev_listed=False, epss_score=0.9)])
        today = _today()
        overdue = today - timedelta(days=1)
        # An urgent, KEV-listed Critical past its SLA, a High past its SLA with a high EPSS and no KEV listing.
        self._f('Critical', cve='CVE-2026-7001', risk_level='urgent', sla_expiration_date=overdue)
        self._f('High', cve='CVE-2026-7002', sla_expiration_date=overdue)
        self._f('Medium')
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _f(self, severity, **fields):
        today = _today()
        base = dict(test_id=self.test.id, title=f"{severity} finding", severity=severity,
                    date=today - timedelta(days=5), active=True, false_p=False, duplicate=False,
                    out_of_scope=False, risk_accepted=False, sla_expiration_date=today + timedelta(days=20))
        base.update(fields)
        db.session.add(NativeFinding(**base))
        db.session.flush()

    def _get(self, path, locale):
        from flask_babel import refresh
        self.admin.locale = locale
        db.session.commit()
        refresh()          # the app context setUp keeps open caches the locale on `g`
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True
        res = client.get(path)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    # -- Posture: next actions ---------------------------------------------------------

    def test_next_actions_are_turkish(self):
        body = self._get('/metrics/posture', 'tr')
        card = body[body.index('id="nextHeading"'):]
        self.assertIn('acil bulgu (KEV listesinde ya da acil risk eşiğinin üzerinde)', card)
        self.assertIn('SLA süresi geçen Kritik bulgu', card)
        self.assertIn('SLA süresi geçen Yüksek bulgu', card)
        self.assertIn('gerçek dünyada doğrulanmış aktif istismarı olan bulgu (CISA KEV)', card)
        self.assertIn('30 günlük istismar olasılığı yüksek bulgu (EPSS ≥ %10, KEV dışı)', card)
        for english in ('findings past their SLA deadline', 'urgent findings', 'confirmed active exploits',
                        'exploit probability'):
            self.assertNotIn(english, card)

    def test_next_actions_stay_english_for_an_english_user(self):
        body = self._get('/metrics/posture', 'en')
        card = body[body.index('id="nextHeading"'):]
        self.assertIn('urgent findings (KEV-listed or above the urgent risk threshold)', card)
        self.assertIn('Critical findings past their SLA deadline', card)
        self.assertIn('High findings past their SLA deadline', card)
        self.assertIn('findings with high 30-day exploit probability (EPSS ≥ 10%, non-KEV)', card)

    def test_top_project_action_and_owner_line_are_turkish(self):
        # Without intel the card has room (it shows five at most) for the highest-risk project's own action.
        db.session.query(NativeFinding).update({'cve': None})
        db.session.commit()
        card = self._get('/metrics/posture', 'tr')
        card = card[card.index('id="nextHeading"'):]
        self.assertIn('kapsamdaki en yüksek riskli proje alpha-api içindeki açık bulgu', card)
        self.assertIn('Sahibi atanmamış', card)
        self.assertNotIn('highest-risk project', card)
        self.assertNotIn('Unassigned owner', card)
        card_en = self._get('/metrics/posture', 'en')
        card_en = card_en[card_en.index('id="nextHeading"'):]
        self.assertIn('open findings in alpha-api, the highest-risk project in scope', card_en)
        self.assertIn('Unassigned owner', card_en)

    def test_severity_scoped_next_action_is_turkish(self):
        body = self._get('/metrics/posture?severity=High', 'tr')
        card = body[body.index('id="nextHeading"'):]
        self.assertIn('SLA süresi geçen Yüksek bulgu', card)
        self.assertNotIn('findings past their SLA deadline', card)

    # -- Posture: coverage line -------------------------------------------------------

    def test_coverage_unit_is_turkish_for_projects_and_environments(self):
        body = self._get('/metrics/posture', 'tr')
        self.assertTrue(re.search(r'kapsamdaki \d+ proje genelinde', body), 'projects')
        self.assertNotIn('scoped project', body)
        scoped = self._get(f'/metrics/posture?environment_id={self.env.id}', 'tr')
        self.assertTrue(re.search(r'kapsamdaki \d+ ortam genelinde', scoped), 'environments')
        self.assertNotIn('scoped environment', scoped)

    def test_coverage_unit_stays_a_machine_key_in_the_service(self):
        from services.coverage_service import get_scan_coverage_summary
        self.assertEqual(get_scan_coverage_summary(db.session)['target_unit'], 'projects')
        self.assertEqual(get_scan_coverage_summary(db.session, environment_id=self.env.id)['target_unit'],
                         'environments')

    # -- Flow: prior-period warnings -------------------------------------------------

    def test_flow_warnings_are_turkish(self):
        body = self._get('/metrics/flow?days=7', 'tr')
        self.assertIn('data-testid="period-partial-warning"', body)
        self.assertIn('data-testid="period-sufficiency-warning"', body)
        self.assertIn('Geçerli dönem sürüyor (kısmi pencere)', body)
        self.assertIn('Önceki pencere, kaydedilen en eski yaşam döngüsü verisinden önceye uzanıyor', body)
        self.assertNotIn('Current period is ongoing', body)
        self.assertNotIn('Prior window predates', body)

    def test_flow_warnings_stay_english_for_an_english_user(self):
        body = self._get('/metrics/flow?days=7', 'en')
        self.assertIn('Current period is ongoing (partial window)', body)
        self.assertIn('Prior window predates earliest recorded lifecycle data', body)

    def test_flow_service_returns_keys_not_sentences(self):
        from services.metrics_flow_service import compute_period_comparison
        today = _today()
        comp = compute_period_comparison(db.session, today - timedelta(days=6), today, project_ids=[self.alpha.id],
                                        today=today)
        self.assertEqual(comp['period_completion']['warning'], 'partial')
        self.assertEqual(comp['data_sufficiency']['warning'], 'insufficient_prior')


if __name__ == '__main__':
    unittest.main()
