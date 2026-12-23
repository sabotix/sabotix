"""SITE-01: what the demo's nightly seed shows beside its findings (deploy/demo/operations.py): scans, reports, policies,
rules and the company's own advisories. Three things hold for all of it: the shared account sees content on each page, it
can start nothing, and the scheduler finds nothing to start in the seeded data, tonight or on the day after the next
reset.

The reset command runs twice as the CronJob runs it, so the two results can be compared row by row.
"""
import os
import re
import subprocess
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from sqlalchemy import text
from sqlalchemy.engine import make_url

from deploy.demo import operations
from tests import pg_support

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'dbtest_demo_ops'
VISITOR = 'visitor@example.com'

#: What must be the same after two resets on one day; the moments that are the reset's own time are left out.
SAME = {
    'scans': 'SELECT j.id, p.name, j.status, j.ref, j.commit_sha, j.queued_at, j.finished_at, j.requested_by_name, '
             'j.error, (SELECT string_agg(t.scanner || t.status, \',\' ORDER BY t.id) FROM manual_scan_task t '
             'WHERE t.job_id = j.id) FROM manual_scan_job j JOIN n_product p ON p.id = j.project_id ORDER BY j.id',
    'definitions': 'SELECT name, scanner, options::text, scope_paths::text, created_at FROM scan_definition ORDER BY id',
    'schedules': 'SELECT project_id, enabled, weekday, local_time, next_run_at, last_run_at FROM scan_schedule ORDER BY id',
    'runners': 'SELECT name, token_hash, token_prefix, paused, last_contact_at, created_at FROM scan_runner ORDER BY id',
    'reports': 'SELECT environment_id, status, options::text, counts::text FROM n_scan_report ORDER BY id',
    'report schedules': 'SELECT environment_id, cadence, weekday, day_of_month, next_run_at FROM n_scan_report_schedule '
                        'ORDER BY id',
    'deadlines': 'SELECT severity, days FROM sla_product_type_config UNION ALL SELECT severity, days FROM '
                 'sla_product_config UNION ALL SELECT risk_level, days FROM sla_risk_config ORDER BY 1, 2',
    'risk rules': 'SELECT rule_name, target_ids, is_active, created_at FROM auto_risk_acceptance_rule ORDER BY id',
    'issue rules': 'SELECT name, scope_id, mode, created_at FROM n_issue_rule ORDER BY id',
    'advisories': 'SELECT title, status, created_at, published_at, withdrawn_at FROM n_internal_advisory ORDER BY id',
    'due dates': 'SELECT id, sla_expiration_date, risk_level FROM n_finding ORDER BY id',
}


def reset_command():
    url = pg_support.schema_url(SCHEMA)
    env = dict(os.environ, DATABASE_URL=url, NATIVE_DATABASE_URL=url, DEMO_SEED_ENABLED='true',
               DEMO_SEED_DATABASE=make_url(url).database, DEMO_SHARED_ACCOUNT=VISITOR,
               DEMO_SHARED_PASSWORD='example-password-on-the-sign-in-page')
    result = subprocess.run([sys.executable, str(ROOT / 'deploy' / 'demo' / 'seed.py')], env=env, cwd=ROOT,
                            capture_output=True, text=True, timeout=900)
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-6000:]
    print([row for row in result.stdout.splitlines() if row.startswith('demo reset done: ')][-1])


class DemoOperations(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema(SCHEMA)
        url = pg_support.schema_url(SCHEMA)
        reset_command()
        with mock.patch.dict(os.environ, {'DATABASE_URL': url, 'NATIVE_DATABASE_URL': url,
                                          'DEMO_SHARED_ACCOUNT': VISITOR}):
            from app import create_app
            cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['SESSION_COOKIE_SECURE'] = False     # the test client speaks http
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        cls.first = cls.state()
        from models import db
        db.session.remove()
        db.engine.dispose()
        reset_command()
        cls.second = cls.state()
        cls.runs = cls.rows('SELECT job_name, status FROM scheduled_job_run ORDER BY 1')
        from models.dashboard import User
        visitor = User('kc-visitor', 'Demo Visitor', VISITOR)
        visitor.role = 'manager'
        db.session.add(visitor)
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        from models import db
        db.session.remove()
        db.engine.dispose()
        cls.ctx.pop()
        pg_support.drop_schema(SCHEMA)

    @classmethod
    def rows(cls, statement, **params):
        from models import db
        result = [tuple(row) for row in db.session.execute(text(statement), params)]
        db.session.rollback()
        return result

    def one(self, statement, **params):
        return self.rows(statement, **params)[0][0]

    @classmethod
    def state(cls):
        return {name: cls.rows(statement) for name, statement in SAME.items()}

    def visit(self, *requests):
        """[(status, text)] of the requests (path, or (method, path)) sent as the shared account."""
        from models import db
        db.session.remove()
        self.ctx.pop()          # each request then has an application context, and with it a `g`, of its own
        answers = []
        try:
            with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR}):
                client = self.app.test_client()
                with client.session_transaction() as session:
                    session['_user_id'], session['_fresh'] = 'kc-visitor', True
                for request in requests:
                    method, path = request if isinstance(request, tuple) else ('GET', request)
                    response = client.open(path, method=method, data={'x': '1'} if method != 'GET' else None)
                    answers.append((response.status_code, response.get_data(as_text=True)))
        finally:
            type(self).ctx = self.app.app_context()
            self.ctx.push()
        return answers

    def shows(self, path, *expected, never=()):
        status, body = self.visit(path)[0]
        self.assertEqual(status, 200, path)
        readable = ' '.join(re.sub(r'<[^>]+>', ' ', re.sub(r'(?s)<(script|style).*?</\1>', ' ', body)).split())
        for part in expected:
            self.assertIn(part, readable, f'{path}: {readable[:6000]}')
        for part in never:
            self.assertNotIn(part, readable, f'{path}: {readable[:6000]}')
        return readable

    # -- the same every time ----------------------------------------------------------------------------------------

    def test_two_resets_on_one_day_give_the_same(self):
        for name in SAME:
            self.assertTrue(self.first[name], name)
            self.assertEqual(self.first[name], self.second[name], name)

    # -- the pages --------------------------------------------------------------------------------------------------

    def test_scans(self):
        total = len(operations.MANUAL_SCANS) + 13
        self.assertEqual(self.one('SELECT count(*) FROM manual_scan_job'), total)
        endings = dict(self.rows('SELECT status, count(*) FROM manual_scan_job GROUP BY 1'))
        self.assertEqual(endings, {'succeeded': total - 3, 'partial_success': 1, 'timed_out': 1, 'dead_letter': 1})
        self.shows('/scans', 'Succeeded', 'Scheduled scan', 'Tansy Brambleworth',
                   never=('No scans yet', 'Scanning is disabled'))
        self.shows('/scans?status=timed_out', 'The scan exceeded its deadline.', 'office-billing')
        self.shows('/scans?status=dead_letter', 'The runner was shut down before the scan finished.')
        self.shows('/scans?status=partial_success', 'missing: Semgrep')
        for ending, words in (('succeeded', 'upload: done'), ('timed_out', 'stopped before it finished'),
                              ('partial_success', 'ended without a report')):
            job = self.one('SELECT max(id) FROM manual_scan_job WHERE status = :ending', ending=ending)
            self.shows(f'/scans/{job}/live.json', 'Sample log of the demo', words, never=('has not started',))

    def test_run_scan_does_not_look_switched_off(self):
        self.shows('/scans/run', never=('Scanning is disabled', 'No scan runner exists', 'No scan runner is online'))

    def test_scan_schedules_and_definitions(self):
        self.shows('/scans/schedules', 'code-rules', 'packages-high-and-up', 'leaked-secrets',
                   never=('No schedules yet',))
        project = self.one("SELECT id FROM n_product WHERE name = 'parcel-api'")
        product = self.one("SELECT id FROM n_product_type WHERE name = 'Parcel Platform'")
        self.shows(f'/project/{project}/scan-definitions', 'code-rules', 'secrets-check')
        self.shows(f'/product/{product}/scan-templates', 'secrets-check')

    def test_the_pages_behind_the_new_rows_open(self):
        """What a visitor reaches from the lists: the walk of test_site_01_demo_seed.py has no row for these."""
        row = {'definition_id': self.rows('SELECT id, project_id FROM scan_definition WHERE project_id IS NOT NULL '
                                          'ORDER BY id')[0],
               'template_id': self.rows('SELECT id, product_type_id FROM scan_definition WHERE product_type_id '
                                        'IS NOT NULL')[0],
               'route': self.rows('SELECT id, product_id FROM n_dast_route')[0]}
        arguments = {
            'dast_routing.edit_rule': {'rule_id': row['route'][0], 'product_type_id': row['route'][1]},
            'dast_routing.index': {'product_type_id': row['route'][1]},
            'issue_rules.rule_detail': {'rule_id': self.one('SELECT min(id) FROM n_issue_rule')},
            'issue_rules.edit_rule': {'rule_id': self.one('SELECT min(id) FROM n_issue_rule')},
        }
        for name in ('definition_history', 'edit_definition', 'edit_template', 'template_history'):
            template = 'template' in name
            row_id, owner = row['template_id' if template else 'definition_id']
            arguments[f'scan_definitions.{name}'] = {
                'definition_id': row_id, 'template_id': row_id, 'project_id': owner, 'product_type_id': owner}
        paths = {}
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint in arguments and 'GET' in rule.methods:
                values = {name: arguments[rule.endpoint][name] for name in rule.arguments}
                paths[rule.build(values, append_unknown=False)[1]] = rule.endpoint
        self.assertEqual(set(paths.values()), set(arguments))
        before = self.state()
        answers = self.visit(*paths)
        self.assertEqual([(path, a[0]) for path, a in zip(paths, answers) if a[0] != 200], [])
        self.assertEqual(self.state(), before)

    def test_reports(self):
        self.assertEqual(self.rows("SELECT status, format, encode(substring(pdf_data from 1 for 4), 'escape') "
                                   'FROM n_scan_report'),
                         [('ready', 'pdf', '%PDF')] * len(operations.REPORTS))
        self.shows('/reports/scan/', 'portal-web', 'office-billing', never=('No scan reports yet',))
        self.shows('/reports/scan/schedules', 'parcel-api', 'office-billing', never=('No report schedules yet',))
        for report, in self.rows('SELECT id FROM n_scan_report ORDER BY id'):
            self.shows(f'/reports/scan/{report}/')

    def test_no_report_mail_was_tried_or_is_owed(self):
        self.assertEqual(self.rows('SELECT DISTINCT notified_at, notify_error, notify_claimed_at FROM n_scan_report'),
                         [(None, None, None)])

    def test_rules_deadlines_and_advisories(self):
        self.shows('/config/rules', 'Kernel headers in build images', 'webpack-dev-server', 'minimist')
        self.shows('/config/sla', 'Warehouse Operations', 'Back Office', 'parcel-api')
        self.shows('/issue-rules/', 'Known to be exploited, anywhere', 'One issue per vulnerable library')
        self.shows('/advisories/internal/', *[entry[0] for entry in operations.ADVISORIES])
        self.assertEqual(sorted(r[0] for r in self.rows('SELECT status FROM n_internal_advisory')),
                         ['draft', 'published', 'withdrawn'])

    def test_the_deadline_policy_is_in_the_findings_due_dates(self):
        """The policy is written before the uploads: a High finding of an ordinary risk in parcel-api has 21 days."""
        days = {r[0] for r in self.rows(
            "SELECT f.sla_expiration_date::date - f.date FROM n_finding f JOIN n_test t ON t.id = "
            "f.test_id JOIN n_environment e ON e.id = t.environment_id JOIN n_product p ON p.id = e.product_id "
            "WHERE p.name = 'parcel-api' AND f.severity = 'High' AND f.active AND f.sla_expiration_date IS NOT NULL")}
        self.assertTrue(days, 'no open High finding in parcel-api')
        self.assertLessEqual(max(days), 21)

    def test_threat_intelligence_has_a_date_and_no_download(self):
        self.shows('/config/vuln-intel', never=('Never updated',))
        self.shows('/config/settings/advisory', never=('Never updated',))
        self.assertEqual(self.rows('SELECT DISTINCT mode FROM n_vuln_intel_ingest_log'), [('manual',)])
        self.assertEqual({r[0] for r in self.rows('SELECT source FROM n_vuln_intel_ingest_log')},
                         {'epss', 'kev', 'advisory'})
        values = dict(self.rows('SELECT key, value FROM system_setting'))
        for key in ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED',
                    'ISSUE_RULES_ENABLED', 'NO_FIX_AUTO_RA_ENABLED', 'MANUAL_SCAN_PUBLIC_CLONE_ENABLED'):
            self.assertEqual(values[key], 'false', key)

    def test_job_health_shows_only_runs_that_happened(self):
        self.assertEqual(self.runs, [('parser_health', 'success'), ('settings_meaning_check', 'success'),
                                     ('sla_outcome_freeze', 'success')])

    # -- nothing starts ---------------------------------------------------------------------------------------------

    def test_the_visitor_can_start_nothing(self):
        job = self.one('SELECT max(id) FROM manual_scan_job')
        project = self.one("SELECT id FROM n_product WHERE name = 'parcel-api'")
        portfolio = self.one("SELECT id FROM n_product_type WHERE name = 'Parcel Platform'")
        schedule = self.one('SELECT min(id) FROM n_scan_report_schedule')
        scan_schedule = self.one('SELECT min(id) FROM scan_schedule')
        definition = self.one('SELECT min(id) FROM scan_definition')
        rule = self.one('SELECT min(id) FROM n_issue_rule')
        advisory = self.one("SELECT id FROM n_internal_advisory WHERE status = 'draft'")
        posts = [
            '/scans/run', '/manual-scans/run', '/scans/preview', '/scans/dast/run', '/scans/dast/preview',
            f'/scans/{job}/retry', f'/manual-scans/{job}/retry', f'/scans/{job}/cancel', '/scans/schedules',
            f'/scans/schedules/{scan_schedule}/delete', f'/project/{project}/scan-definitions/new',
            f'/project/{project}/scan-definitions/{definition}/disable',
            f'/product/{portfolio}/scan-templates/new', f'/reports/scan/project/{project}/new',
            f'/reports/scan/project/{project}/summary/new', f'/reports/scan/portfolio/{portfolio}/new',
            f'/reports/scan/project/{project}/schedules/new', f'/reports/scan/schedules/{schedule}/run-now',
            f'/reports/scan/schedules/{schedule}/enable', '/issue-rules/new', f'/issue-rules/{rule}/mode',
            f'/advisories/internal/{advisory}/publish', '/config/rules', '/config/no-fix-auto-ra', '/config/sla',
        ]
        before = self.state()
        answers = self.visit(*[('POST', path) for path in posts])
        self.assertEqual([(p, a[0]) for p, a in zip(posts, answers) if a[0] not in (303, 403)], [])
        # Every other way in that changes something about scans or runners, found by its name.
        starts = [rule for rule in self.app.url_map.iter_rules()
                  if rule.endpoint.split('.')[0] in ('manual_scans', 'scan_runners', 'scan_definitions')
                  and 'POST' in rule.methods]
        self.assertGreater(len(starts), 10)
        paths = [rule.build({name: 1 for name in rule.arguments}, append_unknown=False)[1] for rule in starts]
        self.assertLessEqual({a[0] for a in self.visit(*[('POST', path) for path in paths])}, {303, 403})
        self.assertEqual(self.state(), before)

    def test_no_runner_can_connect(self):
        hashes = [r[0] for r in self.rows('SELECT token_hash FROM scan_runner')]
        self.assertEqual(len(hashes), 2)
        for value in hashes:
            self.assertIsNone(re.fullmatch(r'[0-9a-f]{64}', value), 'a runner has a hash a token could match')
        self.assertNotIn('srt_', ' '.join(str(r) for r in self.rows('SELECT * FROM scan_runner')))
        self.assertNotIn('srt_', ' '.join(r[0] or '' for r in self.rows('SELECT detail FROM audit_log')))

    def test_even_an_administrator_is_refused_before_anything_is_asked_outside(self):
        from models import db
        from models.dashboard import User
        from models.native import NativeEnvironment, NativeProject
        from services import manual_scan_scm_service, manual_scan_service
        environment = (db.session.query(NativeEnvironment).join(NativeProject, NativeProject.id ==
                       NativeEnvironment.product_id).filter(NativeProject.name == 'parcel-api',
                                                            NativeEnvironment.name == 'main').one())
        admin = db.session.get(User, 'demo-tansy.brambleworth')
        for address in (None, 'https://git.wobblewick.example.com/parcels/parcel-api',
                        'https://github.com/example/parcel-api'):
            if address:
                environment.source_code_management_uri = address
            with mock.patch('socket.getaddrinfo', side_effect=AssertionError('asked outside')):
                with self.assertRaises(manual_scan_service.ManualScanError) as refused:
                    manual_scan_scm_service.prepare_and_enqueue(db.session, environment, ref='main',
                                                                scanners=['Trivy'], requested_by=admin)
            print('refused:', address, refused.exception)
            db.session.rollback()
        self.assertEqual(self.one("SELECT count(*) FROM manual_scan_job WHERE finished_at IS NULL"), 0)

    def test_a_scheduler_pass_starts_nothing(self):
        """The jobs that could start something, now and at noon after the next reset (04:00 Turkey time)."""
        from models import db
        from services import (issue_rule_service, manual_scan_service, risk_approval_service, scan_report_jobs,
                              scan_report_schedule_service, scan_runner_service, scan_schedule_service)
        now = datetime.now(timezone.utc)
        after_the_reset = datetime.combine(date.today() + timedelta(days=2), datetime.min.time(), timezone.utc)
        settings = manual_scan_service.get_settings(self.app)
        self.assertTrue(settings.enabled)
        self.assertEqual(settings.dispatch_mode, manual_scan_service.DISPATCH_MODE_RUNNER)
        before = self.state()
        with mock.patch('socket.getaddrinfo', side_effect=AssertionError('asked outside')):
            for moment in (now, after_the_reset):
                self.assertEqual(scan_schedule_service.run_due_schedules(self.app, session=db.session, now=moment),
                                 {'due': 0, 'claimed': 0, 'queued': 0, 'skipped': 0, 'failed': 0})
                self.assertEqual(scan_runner_service.dispatch_pending_jobs(db.session, settings=settings), [])
                self.assertFalse(any(scan_report_schedule_service.run_due(db.session, now=moment).values()))
                self.assertFalse(scan_report_jobs.has_work(db.session, now=moment.replace(tzinfo=None)))
            scan_runner_service.run_reconcile_sweep(self.app, session=db.session, settings=settings, force=True)
            self.assertFalse(issue_rule_service.rules_needed(db.session))
            result = risk_approval_service.run_auto_risk_acceptance_rules(db.session, dry_run=False)
        print('auto risk acceptance:', result)
        self.assertEqual(self.one('SELECT count(*) FROM n_risk_acceptance'), 3)
        self.assertEqual(self.one('SELECT count(*) FROM manual_scan_active_slot'), 0)
        self.assertEqual(self.state(), before)


if __name__ == '__main__':
    unittest.main()
