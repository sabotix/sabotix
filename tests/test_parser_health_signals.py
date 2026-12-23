"""PARSE-06: the parser health signals on synthetic production-shaped data, with `now` injected.

Thresholds are the organizer's, fixed with production numbers on 2026-09-29.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

NOW = datetime(2026, 9, 29, 12, 0)


class FakeSettings(dict):
    def get(self, key, default=None):
        value = super().get(key)
        return default if value is None else value

    def set(self, key, value, **_kw):
        self[key] = value


class ParserHealthSignalsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.db = db
        portfolio = NativeProduct(name='ph'); db.session.add(portfolio); db.session.flush()
        project = NativeProject(name='ph-api', prod_type_id=portfolio.id); db.session.add(project); db.session.flush()
        self.env = NativeEnvironment(name='Nightly', product_id=project.id)
        db.session.add(self.env); db.session.commit()
        self._tools = {}

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------

    def _tool(self, name, category, parser_key=None):
        from models.native import NativeScanTool
        tool = self.db.session.query(NativeScanTool).filter_by(name=name).first()
        if tool is None:
            tool = NativeScanTool(name=name)
            self.db.session.add(tool)
        tool.category, tool.parser_key = category, parser_key
        self.db.session.flush()
        return tool

    def _findings(self, tool, n, *, severity='High', age_days=1, open=True, tags=None, **fields):
        """`n` findings on one test created `age_days` before NOW."""
        from models.native import NativeFinding, NativeTest
        test = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id, title=tool.name, service='api',
                          scan_date=date.today(), created=NOW - timedelta(days=age_days))
        self.db.session.add(test); self.db.session.flush()
        defaults = {'component_name': 'lib', 'file_path': 'src/a.py', 'cwe': '79', 'cve': 'CVE-2024-1234'}
        defaults.update(fields)
        for i in range(n):
            self.db.session.add(NativeFinding(
                test_id=test.id, title=f'{tool.name} {i}', severity=severity, active=open,
                mitigated=None if open else NOW, tags=list(tags or []), **defaults))
        self.db.session.commit()
        return test

    def _import(self, tool, *, age_days=1, status='ok', unrecognised=None, words=None, parsed=None, stored=0):
        from models.native import NativeTest, NativeTestImport
        test = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id, title='imp', service='api',
                          scan_date=date.today(), created=NOW - timedelta(days=age_days))
        self.db.session.add(test); self.db.session.flush()
        self.db.session.add(NativeTestImport(test_id=test.id, status=status, created=NOW - timedelta(days=age_days),
                                             severity_unrecognised=unrecognised,
                                             severity_unrecognised_words=words, findings_parsed=parsed,
                                             findings_new=stored))
        self.db.session.commit()

    def _health(self):
        from services.parser_health_service import by_scanner_name, compute
        return by_scanner_name(compute(self.db.session, now=NOW))

    def _checks(self, name, signal=None):
        entry = self._health().get(name)
        return [r['text'] for r in (entry or {}).get('reasons', [])
                if r['level'] == 'check' and (signal is None or r['signal'] == signal)]

    # -- (a) one severity ------------------------------------------------------

    def test_the_semgrep_case_is_a_check(self):
        semgrep = self._tool('Semgrep', 'sast', 'Semgrep')
        self._findings(semgrep, 60, severity='Medium', age_days=90)     # open for months
        self._findings(semgrep, 40, severity='Medium', age_days=3)
        entry = self._health()['Semgrep']
        self.assertEqual(entry['status'], 'check')
        self.assertIn('All 100 open findings are Medium.', self._checks('Semgrep', 'a'))
        self.assertIn('All 40 findings of the last 30 days are Medium.', self._checks('Semgrep', 'a'))

    def test_below_the_volume_gate_is_not_judged(self):
        tool = self._tool('Bandit Scan', 'sast', 'Bandit Scan')
        self._findings(tool, 29, severity='Low')
        self.assertEqual(self._checks('Bandit Scan', 'a'), [])

    def test_a_parser_with_one_severity_by_rule_is_exempt(self):
        gitleaks = self._tool('Gitleaks Scan', 'secret', 'Gitleaks Scan')
        self._findings(gitleaks, 50, severity='Critical', tags=['secret'])
        entry = self._health()['Gitleaks Scan']
        self.assertEqual(entry['status'], 'healthy')
        self.assertEqual(entry['severity_words'], 'none')
        self.assertTrue(any('by rule' in r['text'] for r in entry['reasons']))

    def test_a_near_single_severity_is_shown_not_alarmed(self):
        tool = self._tool('Trivy Scan', 'sca', 'Trivy Scan')
        self._findings(tool, 198, severity='Medium')
        self._findings(tool, 2, severity='High')
        entry = self._health()['Trivy Scan']
        self.assertEqual(self._checks('Trivy Scan', 'a'), [])
        self.assertIn('99.0% of 200 open findings are Medium.', [r['text'] for r in entry['reasons']])

    # -- (b) missing fields ----------------------------------------------------

    def test_a_missing_primary_field_by_class(self):
        trivy = self._tool('Trivy Scan', 'sca', 'Trivy Scan')
        self._findings(trivy, 40, component_name='', age_days=90)
        self.assertIn('100.0% of 40 open dependency findings have no component.', self._checks('Trivy Scan', 'b'))

    def test_a_trivy_secret_is_judged_as_a_secret(self):
        trivy = self._tool('Trivy Scan', 'sca', 'Trivy Scan')
        self._findings(trivy, 40, component_name='', tags=['secret'], age_days=90)   # a secret has no component
        self.assertEqual(self._checks('Trivy Scan', 'b'), [])

    def test_secondary_fields_are_information_only(self):
        dc = self._tool('Dependency Check Scan', 'sca', 'Dependency Check Scan')
        self._findings(dc, 20, cwe='', age_days=90)                     # SCA has no CWE: expected
        self._findings(dc, 20, cwe='', severity='Medium', age_days=90)
        entry = self._health()['Dependency Check Scan']
        self.assertEqual(entry['status'], 'healthy')
        self.assertIn('100.0% of open dependency findings have no CWE.', [r['text'] for r in entry['reasons']])

    def test_a_worsening_drift_is_a_check_an_improvement_is_not(self):
        bandit = self._tool('Bandit Scan', 'sast', 'Bandit Scan')
        self._findings(bandit, 40, age_days=30, open=False)             # prior 60 days: paths present
        self._findings(bandit, 20, age_days=2, open=False, file_path='')
        self._findings(bandit, 20, age_days=2, open=False)              # last 7: 50 % missing
        self.assertEqual(self._checks('Bandit Scan', 'b'),
                         ['File path or URL missing on 50.0% of code findings in the last 7 days, '
                          '0.0% in the 60 days before.'])

        fortify = self._tool('Fortify Scan', 'sast', 'Fortify Scan')
        self._findings(fortify, 40, age_days=30, open=False, file_path='')   # prior: 100 % missing
        self._findings(fortify, 40, age_days=2, open=False)                  # last 7: fixed
        self.assertEqual(self._checks('Fortify Scan', 'b'), [])

    # -- (c) severity words, (d2) parsed vs stored ------------------------------

    def test_unrecognised_words_in_the_import_window(self):
        kics = self._tool('KICS Scan', 'iac', 'KICS Scan')
        self._import(kics, age_days=2, unrecognised=3, words={'weird': 2, '': 1})
        self._import(kics, age_days=1, unrecognised=0)
        self.assertEqual(self._checks('KICS Scan', 'c'),
                         ["3 findings in 1 of the last 2 imports had a severity word no mapping knows: "
                          "'weird' ×2, (empty) ×1."])
        self.assertEqual(self._health()['KICS Scan']['severity_words'], 'counted')

    def test_old_imports_leave_the_window_but_the_last_twenty_stay(self):
        kics = self._tool('KICS Scan', 'iac', 'KICS Scan')
        self._import(kics, age_days=60, unrecognised=1, words={'odd': 1})
        self.assertTrue(self._checks('KICS Scan', 'c'))                 # the last import, however old
        for _ in range(20):
            self._import(kics, age_days=50, unrecognised=0)
        self.assertEqual(self._checks('KICS Scan', 'c'), [])            # 20 newer imports, none recent

    def test_legacy_imports_are_left_out(self):
        trivy = self._tool('Trivy Scan', 'sca', 'Trivy Scan')
        self._import(trivy, status='legacy')
        entry = self._health().get('Trivy Scan')
        self.assertIsNone(entry)                                         # nothing else known about it

    def test_null_is_not_counted(self):
        fortify = self._tool('Fortify Scan', 'sast', 'Fortify Scan')
        self._import(fortify, unrecognised=None)
        entry = self._health()['Fortify Scan']
        self.assertEqual(entry['severity_words'], 'not_counted')
        self.assertEqual(self._checks('Fortify Scan'), [])

    def test_parsed_versus_stored_is_shown_only(self):
        grype = self._tool('Anchore Grype', 'sca', 'Anchore Grype')
        self._import(grype, unrecognised=0, parsed=40, stored=10)
        entry = self._health()['Anchore Grype']
        self.assertEqual(self._checks('Anchore Grype'), [])
        self.assertIn('25.0% of 40 parsed findings were stored as distinct findings in the last 1 imports.',
                      [r['text'] for r in entry['reasons']])

    # -- (d1) contract invariants ----------------------------------------------

    def test_contract_violations_in_recent_findings(self):
        grype = self._tool('Anchore Grype', 'sca', 'Anchore Grype')
        self._findings(grype, 2, cve='GHSA-abcd-efgh-ijkl', age_days=3)
        self._findings(grype, 1, cwe='CWE-79', age_days=3)
        self._findings(grype, 1, line=0, age_days=3)
        self._findings(grype, 5, cve='GHSA-old0-0000-0000', age_days=60)    # before the window: not judged
        self.assertEqual(self._checks('Anchore Grype', 'd1'), [
            '2 findings of the last 30 days have a CVE that is not a CVE id.',
            '1 findings of the last 30 days have a CWE that is not a number.',
            '1 findings of the last 30 days have a line number below 1.'])

    # -- status, snapshot and the daily job ------------------------------------

    def test_a_scanner_with_little_data_is_not_enough_data(self):
        tool = self._tool('Nuclei Scan', 'dast', 'Nuclei Scan')
        self._findings(tool, 3)
        self.assertEqual(self._health()['Nuclei Scan']['status'], 'insufficient')

    def test_daily_job_claims_once_stores_a_snapshot_and_records_job_health(self):
        from models import ScheduledJobRun
        from services.parser_health_service import SNAPSHOT_KEY, health, run_daily
        semgrep = self._tool('Semgrep', 'sast', 'Semgrep')
        self._findings(semgrep, 40, severity='Medium')
        settings = FakeSettings()
        self.assertEqual([run_daily(self.db.session, settings=settings),
                          run_daily(self.db.session, settings=settings)], [True, False])
        snapshot = json.loads(settings[SNAPSHOT_KEY])
        self.assertEqual(snapshot['scanners'][0]['name'], 'Semgrep')
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name='parser_health').one()
        self.assertEqual(run.status, 'success')
        # A fresh snapshot is served as is; the data changing does not show until the next run.
        self._findings(semgrep, 40, severity='High')
        taken = datetime.fromisoformat(snapshot['computed_at'])
        self.assertEqual(health(self.db.session, now=taken + timedelta(hours=1), settings=settings), snapshot)
        # A day-old snapshot is recomputed.
        fresh = health(self.db.session, now=taken + timedelta(hours=27), settings=settings)
        self.assertNotEqual(fresh['computed_at'], snapshot['computed_at'])


if __name__ == '__main__':
    unittest.main()
