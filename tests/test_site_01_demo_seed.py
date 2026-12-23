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
from tests import pg_support, sql_counter

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'dbtest_demo_live'
VISITOR = 'visitor@example.com'
TRIAL = ('kc-trial-1', 'Trial Person', 'trial.person@customer.test')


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
        cls.app.config['SESSION_COOKIE_SECURE'] = False     # the test client speaks http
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
        self.assertGreaterEqual(len(rows), 35)
        self.assertEqual({r[0] for r in rows}, {'confirmed', 'needs_review', 'flagged'})
        self.assertTrue(all(r[1] for r in rows))

    # -- threat intelligence ---------------------------------------------------------------------------------------

    def test_language_packages_are_matched_with_their_advisory(self):
        verdicts = dict(self.rows("SELECT v.verdict, count(*) FROM n_finding_advisory_verdict v "
                                  "JOIN n_finding f ON f.id = v.finding_id WHERE f.active GROUP BY 1"))
        self.assertGreater(verdicts.get('match', 0), 30, verdicts)
        self.assertEqual(verdicts.get('mismatch', 0), 2, verdicts)
        self.assertEqual(self.rows("SELECT f.component_name, f.cve FROM n_finding_advisory_verdict v JOIN n_finding f "
                                   "ON f.id = v.finding_id WHERE v.verdict = 'mismatch' ORDER BY 1"),
                         [('log4j-over-slf4j', 'CVE-2021-44228'), ('snakeyaml-engine', 'CVE-2022-1471')])

    def test_the_threat_intel_question_is_recorded_as_answered_and_nothing_is_downloaded(self):
        """INTEL-ON-01: both resets write the record, so no role is asked; the two switches stay off."""
        values = dict(self.rows('SELECT key, value FROM system_setting'))
        self.assertEqual(values['THREAT_INTEL_DOWNLOADS_DECISION'], 'off')
        for key in ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'):
            self.assertEqual(values[key], 'false', key)

    # -- demo mode ------------------------------------------------------------------------------------------------

    def test_the_banner_the_sign_in_note_and_the_switches(self):
        values = dict(self.rows('SELECT key, value FROM system_setting'))
        from services.branding_service import BrandingService
        for key, shown in (('HEADER_TEXT', ('Limited demo account:', 'Kısıtlı demo hesabı:', 'Wobblewick Freight',
                                            'her gece sıfırlanır', '<span class="small">')),
                           ('FOOTER_TEXT', ('Limited account / Kısıtlı hesap:', VISITOR))):
            markup = BrandingService._render_markdown(values[key])
            for text_shown in shown:
                self.assertIn(text_shown, markup)
            # One paragraph of three lines; both links survive the sanitizer and open a new tab.
            self.assertEqual((markup.count('<p>'), markup.count('<br')), (1, 2), markup)
            for address in ('https://sabotix.app/#demo', 'https://sabotix.app/tr/#demo'):
                link = next(part for part in markup.split('<a ')[1:] if f'href="{address}"' in part).split('>', 1)[0]
                self.assertIn('target="_blank"', link)
                self.assertIn('rel="noopener noreferrer"', link)
        # Scanning is on so its pages look alive; test_site_01_demo_operations.py has why it starts nothing.
        for key in ('AI_REVIEW_ENABLED', 'MANUAL_SCAN_PUBLIC_CLONE_ENABLED', 'HINTS_ENABLED',
                    'INTEGRATION_WEBHOOKS_ENABLED'):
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

    #: What no page may show: planted before the walk.
    PLANTED = {
        'administrator': 'real.admin@customer.test', 'her name': 'Robin Realname', 'trial address': TRIAL[2],
        'trial name': TRIAL[1], 'token prefix': 'sec_live_abc', 'pod': 'dashboard-scheduler-7f9c', 'log': 'planted-log-line',
        'mail server': 'smtp.planted.internal', 'secret': 'AIzaPlantedSecret', 'callback': 'planted.svc.cluster.local',
        'client address': '203.0.113.77',
    }

    def plant(self):
        from models import db
        from models.dashboard import ApiToken, AuditLog, ScheduledJobRun, User
        from models.native import NativeAppUser, NativeTeamMember, NativeTestImport
        from services.settings_service import SettingsService
        team = self.one('SELECT min(id) FROM n_team')       # first: `rows` ends the transaction
        admin = User('kc-admin', self.PLANTED['her name'], self.PLANTED['administrator'])
        admin.role = 'admin'
        visitor = User('kc-visitor', 'Demo Visitor', VISITOR)
        visitor.role = 'manager'
        db.session.add_all([admin, visitor])
        for address, first, last in ((self.PLANTED['administrator'], 'Robin', 'Realname'),
                                     (TRIAL[2], *TRIAL[1].split())):
            db.session.add(NativeAppUser(username=address, email=address, first_name=first, last_name=last))
        db.session.flush()
        for user_id in ('kc-admin', TRIAL[0]):
            db.session.add(NativeTeamMember(team_id=team, user_id=user_id, role='member'))
        db.session.add(ApiToken(name='planted', token_hash='0' * 64, token_prefix=self.PLANTED['token prefix'],
                                created_by_email=self.PLANTED['administrator']))
        db.session.add(AuditLog(user_name=self.PLANTED['her name'], user_email=self.PLANTED['administrator'],
                                user_role='admin', action='planted', ip_address=self.PLANTED['client address']))
        for status in ('failed', 'success'):
            db.session.add(ScheduledJobRun(job_name='vuln_intel_fetch' if status == 'failed' else 'take_snapshot',
                                           status=status, error=self.PLANTED['log'], host=self.PLANTED['pod']))
        imported = (db.session.query(NativeTestImport).filter_by(test_id=self.ids['test_id'])
                    .order_by(NativeTestImport.id.desc()).first())
        imported.initiator_type, imported.api_token_prefix = 'api_token', self.PLANTED['token prefix']
        db.session.commit()
        settings = SettingsService()
        for key, value in (('MAIL_SERVER', self.PLANTED['mail server']), ('GOOGLE_AI_STUDIO_API_KEY',
                                                                           self.PLANTED['secret']),
                           ('MANUAL_SCAN_CALLBACK_BASE_URL', f"http://{self.PLANTED['callback']}")):
            settings.set(key, value)
        self.assertEqual(self.one("SELECT count(*) FROM dashboard_user WHERE id IN ('kc-admin', 'kc-visitor')"), 2)

    def arguments_of(self, rule):
        """The values a visitor would find for the rule's arguments; None when the demo has no such row."""
        own = {
            'config.edit_prioritization_engine': {'id': 'n_prioritization_engine'},
            'config.product_access': {'id': 'n_product'}, 'config.product_type_access': {'id': 'n_product_type'},
            'teams.team_detail': {'id': 'n_team'},
        }.get(rule.endpoint, {})
        if rule.endpoint == 'profile.person_profile':
            return {'user_id': 'demo-tansy.brambleworth'}
        tables = {'env_id': 'n_environment', 'product_type_id': 'n_product_type', 'test_id': None,
                  'ra_id': 'n_risk_acceptance', 'pid': 'n_parser_definition', 'internal_id': 'n_internal_advisory',
                  'report_id': 'n_scan_report', 'job_id': 'manual_scan_job',
                  'schedule_id': 'n_scan_report_schedule', **own}
        fixed = {'cve_id': 'CVE-2025-55182', 'n': 79, 'raw': 'CWE-79', 'tab': 'secops', 'user_id': 'kc-visitor',
                 'target': 'gitlab', 'slug': 'trivy-scan', 'version': '2025', 'code': 'A01', 'identifier': 'A01', 'lang': 'en',
                 'path': 'index.html', 'note_id': 1, **self.ids}
        found = {}
        for argument in rule.arguments:
            if tables.get(argument):
                found[argument] = self.one(f'SELECT min(id) FROM {tables[argument]}')
            else:
                found[argument] = fixed.get(argument, self.ids['project_id'] if argument in (
                    'prod_id', 'engagement_id') else None)
        return None if None in found.values() else found

    def fingerprint(self):
        names = [r[0] for r in self.rows('SELECT table_name FROM information_schema.tables '
                                         'WHERE table_schema = :schema', schema=SCHEMA)]
        return {name: self.one(f"SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) "
                               f'FROM {SCHEMA}."{name}" t') for name in names}

    def test_a_visitor_opens_the_pages_changes_no_row_and_is_shown_nobody(self):
        from models import db
        from services.demo_routes import OPEN_PAGES, OPEN_SETTINGS, OPEN_WRITES
        self.ids = {'project_id': self.one("SELECT id FROM n_product WHERE name = 'portal-web'"),
                    'product_id': self.one("SELECT id FROM n_product WHERE name = 'portal-web'"),
                    'finding_id': self.vulnerability('react2shell')[0]['id']}
        self.ids['test_id'] = self.one('SELECT max(t.id) FROM n_test t JOIN n_environment e ON e.id = t.environment_id '
                                       'WHERE e.product_id = :id', id=self.ids['project_id'])
        trial = self.one("SELECT id FROM n_product WHERE name = 'trial-sandbox-1'")
        self.plant()
        pages, writes, without_a_row = [], [], []
        queries = {'scope.options': 'action=manage&kind=project', 'integration.streams': 'scanner=Trivy%20Scan'}
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint == 'static' or rule.endpoint.startswith('auth.'):
                continue
            arguments = self.arguments_of(rule)
            if rule.endpoint in OPEN_PAGES and 'GET' in rule.methods:
                if rule.endpoint == 'config.settings':
                    pages += [f'/config/settings/{category}' for category in sorted(OPEN_SETTINGS)]
                elif arguments is None:
                    without_a_row.append(rule.endpoint)
                elif rule.endpoint in queries:
                    pages.append(f'{rule.rule}?{queries[rule.endpoint]}')
                else:
                    pages.append(rule.build(arguments, append_unknown=False)[1])
            if rule.endpoint not in OPEN_WRITES:
                path = rule.build({name: (arguments or {}).get(name, 1) for name in rule.arguments},
                                  append_unknown=False)[1]
                writes += [(method, path) for method in sorted(rule.methods & {'POST', 'PUT', 'PATCH', 'DELETE'})]
        pages += [f'/project/{trial}', f'/config/products/{trial}/access', '/findings?per_page=100']
        before = self.fingerprint()
        engine = db.engine
        db.session.remove()
        self.ctx.pop()          # each request then has an application context, and with it a `g`, of its own
        broken, shown, led_on, wrote = [], [], [], []
        try:
            with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR}):
                client = self.app.test_client()
                with client.session_transaction() as session:
                    session['_user_id'], session['_fresh'] = 'kc-visitor', True
                self.assertIn('nav-section-title', client.get('/').get_data(as_text=True), 'not signed in')
                for path in pages:
                    try:
                        with sql_counter.statements(engine, kinds=('insert', 'update', 'delete')) as written:
                            response = client.get(path)
                        wrote += [(path, statement[:160]) for statement in written]
                    except Exception as error:
                        broken.append((path, repr(error)[:300]))
                        continue
                    text_sent = response.get_data(as_text=True)
                    if response.status_code >= 400 or '/auth/login' in response.headers.get('Location', ''):
                        broken.append((path, response.status_code))
                    elif response.status_code != 200:
                        led_on.append((path, response.status_code, response.headers.get('Location')))
                    for what, value in self.PLANTED.items():
                        at = text_sent.lower().find(value.lower())
                        if at >= 0:
                            shown.append((path, what, text_sent[max(0, at - 60):at + 60]))
                refused = {client.open(path, method=method, data={'x': '1'}).status_code for method, path in writes}
        finally:
            self.ctx.push()
        after = self.fingerprint()
        print(f'opened {len(pages)} pages, sent {len(writes)} writes; no row to open: {sorted(set(without_a_row))}')
        print('answered with a redirect:', led_on)
        print('shown:', shown)
        print('wrote:', wrote)
        self.assertEqual(shown, [])
        self.assertEqual(broken, [])
        self.assertLessEqual(refused, {303, 403})
        self.assertEqual(wrote, [])
        self.assertEqual([name for name in after if before.get(name) != after[name]], [])
        self.assertGreater(len(pages), 110)
        self.assertGreater(len(writes), 200)


if __name__ == '__main__':
    unittest.main()
