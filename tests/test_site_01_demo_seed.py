"""SITE-01 part F, end to end: the reset command (deploy/demo/seed.py) on a real database, and what the demo then shows.

The command runs as the CronJob runs it, a process of its own: once into an unused schema and once over the data of the
first run, with an account somebody was given in between. The counts, the stories of the landing page and the dates are
then read from the live schema, and every page a visitor can open is opened once as the shared account, counting the
rows before and after.
"""
import os
import subprocess
import sys
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from deploy.demo import catalog, company, generate, guard
from tests import pg_support

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'dbtest_demo_live'
VISITOR = 'visitor@example.com'
TRIAL = ('kc-trial-1', 'Trial Person', 'trial.person@example.com')


def reset_command():
    url = pg_support.schema_url(SCHEMA)
    env = dict(os.environ, DATABASE_URL=url, NATIVE_DATABASE_URL=url, DEMO_SEED_ENABLED='true',
               DEMO_SEED_DATABASE=make_url(url).database, DEMO_SHARED_ACCOUNT=VISITOR,
               DEMO_SHARED_PASSWORD='example-password-on-the-sign-in-page')
    result = subprocess.run([sys.executable, str(ROOT / 'deploy' / 'demo' / 'seed.py')], env=env, cwd=ROOT,
                            capture_output=True, text=True, timeout=900)
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-6000:]
    line = [row for row in result.stdout.splitlines() if row.startswith('demo reset done: ')][-1]
    print(line)
    return {key: float(value) for key, value in
            (pair.split('=') for pair in line.removeprefix('demo reset done: ').split(', '))}


class DemoSeed(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema(SCHEMA)
        cls.first = reset_command()
        engine = create_engine(pg_support.schema_url(SCHEMA), poolclass=NullPool)
        with engine.begin() as connection:
            # Between two resets: an account was made for somebody, who got a trial project and uploaded into it.
            connection.execute(text(
                "INSERT INTO dashboard_user (id, name, email, role) VALUES (:id, :name, :email, 'user')"),
                dict(zip(('id', 'name', 'email'), TRIAL)))
            connection.execute(text(
                "INSERT INTO n_product_member (product_id, user_id, access_level) "
                "SELECT id, :user, 'developer' FROM n_product WHERE name = 'trial-sandbox-1'"), {'user': TRIAL[0]})
            connection.execute(text(
                "INSERT INTO n_environment (product_id, name, type, status) SELECT id, 'left-by-a-visitor', "
                "'ci_cd', 'active' FROM n_product WHERE name = 'trial-sandbox-1'"))
        engine.dispose()
        cls.second = reset_command()
        url = pg_support.schema_url(SCHEMA)
        with mock.patch.dict(os.environ, {'DATABASE_URL': url, 'NATIVE_DATABASE_URL': url,
                                          'DEMO_SHARED_ACCOUNT': VISITOR}):
            from app import create_app
            cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.plan, _files = generate.build(date.today())
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

    @classmethod
    def tearDownClass(cls):
        from models import db
        db.session.remove()
        db.engine.dispose()
        cls.ctx.pop()
        pg_support.drop_schema(SCHEMA)

    def rows(self, statement, **params):
        from models import db
        result = [tuple(row) for row in db.session.execute(text(statement), params)]
        db.session.rollback()
        return result

    def one(self, statement, **params):
        return self.rows(statement, **params)[0][0]

    #: Every finding with its Project, Environment and scanner.
    FINDINGS = ('SELECT p.name AS project, e.name AS environment, s.name AS scanner, f.* FROM n_finding f '
                'JOIN n_test t ON t.id = f.test_id JOIN n_scan_tool s ON s.id = t.scan_tool_id '
                'JOIN n_environment e ON e.id = t.environment_id JOIN n_product p ON p.id = e.product_id')

    def findings(self, where, **params):
        from models import db
        result = [row._mapping for row in db.session.execute(
            text(f'SELECT * FROM ({self.FINDINGS}) x WHERE {where}'), params)]
        db.session.rollback()
        return result

    def vulnerability(self, key, **more):
        where = ' AND '.join(['cve = :cve'] + [f'{name} = :{name}' for name in more])
        return self.findings(where, cve=catalog.VULNERABILITIES[key]['cve'], **more)

    # -- the counts ---------------------------------------------------------------------------------------------

    def test_the_portfolio_and_every_upload(self):
        self.assertEqual(self.one('SELECT count(*) FROM n_product_type'), 5)
        self.assertEqual(self.one('SELECT count(*) FROM n_product'), 14)
        self.assertEqual(self.one('SELECT count(*) FROM n_team'), 5)
        self.assertEqual(self.one('SELECT count(*) FROM n_test_import'), len(self.plan['uploads']))
        self.assertEqual(self.rows("SELECT DISTINCT status FROM n_test_import"), [('ok',)])

    def test_no_finding_of_a_report_was_dropped(self):
        expected = {}
        tools = {'trivy': 'Trivy Scan', 'trivy-image': 'Trivy Scan', 'grype': 'Anchore Grype',
                 'dependency-check': 'Dependency Check Scan', 'semgrep': 'Semgrep', 'gitleaks': 'Gitleaks Scan',
                 'zap': 'ZAP Scan', 'cyclonedx': 'CycloneDX SBOM'}
        for upload in self.plan['uploads']:
            key = (upload['project'], upload['environment'], tools[upload['scanner']])
            expected.setdefault(key, set()).update(upload['items'])
        counted = {(p, e, s): n for p, e, s, n in self.rows(
            f'SELECT project, environment, scanner, count(*) FROM ({self.FINDINGS}) x GROUP BY 1, 2, 3')}
        self.assertEqual(counted, {key: len(items) for key, items in expected.items() if items})

    def test_a_second_reset_shows_the_same(self):
        changing = {'seconds', 'swap_after_seconds', 'cache_keys_removed'}
        self.assertEqual({k: v for k, v in self.first.items() if k not in changing},
                         {k: v for k, v in self.second.items() if k not in changing})

    # -- the stories ----------------------------------------------------------------------------------------------

    def test_react2shell_is_open_and_known_to_be_exploited(self):
        rows = self.vulnerability('react2shell')
        self.assertEqual([(r['project'], r['active'], r['severity']) for r in rows], [('portal-web', True, 'Critical')])
        self.assertTrue(self.one("SELECT kev_listed FROM n_vuln_intel WHERE cve = 'CVE-2025-55182'"))

    def test_log4shell_sits_in_a_container_image_past_its_deadline(self):
        rows = self.vulnerability('log4shell', project='office-billing')
        self.assertEqual([(r['environment'], r['scanner'], r['active']) for r in rows],
                         [('release', 'Anchore Grype', True)])
        self.assertLess(rows[0]['sla_expiration_date'], date.today() - timedelta(days=14))

    def test_spring4shell_and_one_library_in_many_projects(self):
        self.assertTrue(any(r['active'] for r in self.vulnerability('spring4shell', project='warehouse-api')))
        projects = {r['project'] for r in self.vulnerability('lodash-template') if r['mitigated'] is None}
        self.assertGreaterEqual(len(projects), 4, projects)

    def test_false_alarms_are_closed_with_a_reason(self):
        rows = self.findings('false_p')
        self.assertEqual(sorted(r['project'] for r in rows), ['parcel-api', 'portal-notify'])
        self.assertTrue(all(not r['active'] for r in rows))
        self.assertEqual(self.one('SELECT count(*) FROM n_false_positive'), 2)

    def test_risk_acceptances_were_decided_by_somebody_else(self):
        rows = self.rows('SELECT status, created_by_id, expiration_date, id FROM n_risk_acceptance ORDER BY id')
        self.assertEqual(sorted(r[0] for r in rows), ['approved', 'approved', 'pending'])
        self.assertIn(date.today() + timedelta(days=5), [r[2] for r in rows if r[0] == 'approved'])
        approver = self.one("SELECT u.id FROM n_app_user u WHERE u.email = 'tansy.brambleworth@example.com'")
        self.assertTrue(all(r[1] != approver for r in rows))
        self.assertEqual(self.rows("SELECT id FROM n_risk_acceptance_revision WHERE status = 'approved' "
                                   'AND (decided_by_id IS NULL OR decided_by_id = requested_by_id)'), [])
        accepted = self.findings('risk_accepted')
        self.assertEqual(sorted(r['project'] for r in accepted), ['office-billing', 'portal-bff'])

    def test_a_finding_was_fixed_and_came_back_and_others_stayed_fixed(self):
        back = self.vulnerability('jinja-attribute', project='warehouse-sorter')
        self.assertEqual([(r['active'], r['mitigated']) for r in back], [(True, None)])
        outcomes = [o for o, in self.rows('SELECT outcome FROM n_finding_observation WHERE finding_id = :id '
                                          'ORDER BY observed_at, id', id=back[0]['id'])]
        self.assertIn('closed', outcomes)
        self.assertIn('reactivated', outcomes[outcomes.index('closed'):], outcomes)
        fixed = self.vulnerability('text4shell', project='parcel-label-service')
        self.assertFalse(fixed[0]['active'])
        self.assertLess(fixed[0]['mitigated'].date(), date.today() - timedelta(days=20))

    def test_licence_policy_and_licence_findings(self):
        self.assertEqual(self.one('SELECT count(*) FROM n_oss_licence_policy'), len(company.LICENCE_POLICY))
        rows = self.findings("license_name <> ''")
        self.assertEqual(sorted({r['license_name'] for r in rows}), ['GPL-2.0', 'GPL-2.0-or-later', 'LGPL-3.0'])

    def test_one_pipeline_stopped_uploading(self):
        from models import db
        from services import ci_upload_health_service as health
        rows = health.rows(db.session)
        names = dict(self.rows('SELECT id, name FROM n_product'))
        stale = {names[r['project_id']] for r in rows if health.status_of(r, self._now()) == health.STALE}
        db.session.rollback()
        self.assertEqual(stale, {'office-hr-portal'})

    @staticmethod
    def _now():
        from services.ci_upload_health_service import _now
        return _now()

    # -- the dates -----------------------------------------------------------------------------------------------

    def test_the_dates_are_relative_to_today(self):
        today = date.today()
        oldest, newest = self.rows('SELECT min(date), max(date) FROM n_finding')[0]
        self.assertLessEqual(oldest, today - timedelta(days=150))
        self.assertGreaterEqual(newest, today - timedelta(days=7))
        self.assertLess(newest, today)
        for column in ('created', 'mitigated'):
            self.assertEqual(self.one(f'SELECT count(*) FROM n_finding WHERE {column}::date >= :day', day=today), 0)
        self.assertEqual(self.one('SELECT count(*) FROM n_finding_lifecycle_event WHERE created_at::date >= :day',
                                  day=today), 0)
        self.assertEqual(self.one('SELECT count(*) FROM n_test_import WHERE created::date >= :day', day=today), 0)

    def test_some_deadlines_are_missed_and_most_are_not(self):
        counts = self.second
        self.assertGreater(counts['overdue'], 2)
        self.assertLess(counts['overdue'], counts['active'] * 0.25, counts)
        self.assertGreater(counts['active_critical'], 0)
        self.assertGreater(counts['fixed'], 20)

    def test_the_trend_has_half_a_year_and_goes_somewhere(self):
        rows = self.rows('SELECT active_findings FROM sync_snapshot ORDER BY timestamp')
        self.assertGreaterEqual(len(rows), 24)
        open_by_week = [r[0] for r in rows]
        self.assertGreater(open_by_week[0], 0)
        # The backlog grew while scanners were added and is going down again.
        self.assertLess(open_by_week[-1], max(open_by_week) * 0.9, open_by_week)
        self.assertGreater(len(set(open_by_week)), 12, open_by_week)
        print('open findings by week:', [r[0] for r in rows])

    def test_the_reviews_made_beforehand_are_on_open_findings(self):
        rows = self.rows("SELECT r.verdict, f.active FROM ai_review r JOIN n_finding f ON f.id = r.finding_id")
        self.assertGreaterEqual(len(rows), 25)
        self.assertEqual({r[0] for r in rows}, {'confirmed', 'needs_review'})
        self.assertTrue(all(r[1] for r in rows))

    # -- demo mode ------------------------------------------------------------------------------------------------

    def test_the_banner_the_sign_in_note_and_the_switches(self):
        values = dict(self.rows('SELECT key, value FROM system_setting'))
        self.assertIn('Demo', values['HEADER_TEXT'])
        self.assertIn('her gece sıfırlanır', values['HEADER_TEXT'])
        self.assertIn(VISITOR, values['FOOTER_TEXT'])
        for key in ('AI_REVIEW_ENABLED', 'MANUAL_SCAN_ENABLED', 'HINTS_ENABLED', 'INTEGRATION_WEBHOOKS_ENABLED'):
            self.assertEqual(values[key], 'false', key)
        self.assertIn(guard.MARKER_KEY, values)

    def test_an_account_and_its_trial_membership_survive_and_its_uploads_do_not(self):
        self.assertEqual(self.rows('SELECT name, role FROM dashboard_user WHERE id = :id', id=TRIAL[0]),
                         [(TRIAL[1], 'user')])
        self.assertEqual(self.rows('SELECT p.name, m.access_level FROM n_product_member m JOIN n_product p '
                                   'ON p.id = m.product_id WHERE m.user_id = :id', id=TRIAL[0]),
                         [('trial-sandbox-1', 'developer')])
        self.assertEqual(self.one("SELECT count(*) FROM n_environment WHERE name = 'left-by-a-visitor'"), 0)
        self.assertEqual(self.rows("SELECT nspname FROM pg_namespace WHERE nspname LIKE :like",
                                   like=f'{SCHEMA}_demo_%'), [])

    # -- what a visitor opens --------------------------------------------------------------------------------------

    def table_counts(self):
        names = [r[0] for r in self.rows('SELECT table_name FROM information_schema.tables '
                                         'WHERE table_schema = :schema', schema=SCHEMA)]
        return {name: self.one(f'SELECT count(*) FROM {SCHEMA}."{name}"') for name in names}

    def test_the_shared_account_reads_every_page_and_reading_writes_nothing(self):
        from models import db
        from models.dashboard import User
        visitor = User('kc-visitor', 'Demo Visitor', VISITOR)
        visitor.role = 'manager'
        db.session.add(visitor)
        db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = 'kc-visitor'
            session['_fresh'] = True
        ids = {'project_id': self.one("SELECT id FROM n_product WHERE name = 'portal-web'"),
               'finding_id': self.vulnerability('react2shell')[0]['id'],
               'product_id': self.one("SELECT id FROM n_product WHERE name = 'portal-web'")}
        before = self.table_counts()
        failed, opened = [], 0
        with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR}):
            for rule in self.app.url_map.iter_rules():
                if 'GET' not in rule.methods or rule.endpoint.startswith(('static', 'auth.')):
                    continue
                if any(argument not in ids for argument in rule.arguments):
                    continue
                path = rule.build({argument: ids[argument] for argument in rule.arguments})[1]
                response = client.get(path)
                opened += 1
                if response.status_code >= 500:
                    failed.append((path, response.status_code))
            for path in ('/', f"/finding/{ids['finding_id']}"):
                self.assertEqual(client.get(path).status_code, 200, path)
        after = self.table_counts()
        written = {name: (before.get(name), count) for name, count in after.items() if before.get(name) != count}
        print(f'opened {opened} GET pages; rows written by reading: {written}')
        self.assertEqual(failed, [])
        self.assertGreater(opened, 80)
        # What reading may write: the audit trail of an export, the list of scanners a settings page fills in the first
        # time, and a classification computed once. None of it is a visitor's input.
        self.assertLessEqual(set(written), {'audit_log', 'audit_log_outbox', 'n_scan_tool', 'finding_classification'},
                             written)


if __name__ == '__main__':
    unittest.main()
