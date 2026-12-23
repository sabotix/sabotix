"""SITE-01: what the people of the public demo did (deploy/demo/work.py), on the pages a visitor opens.

The reset runs twice, as in tests/test_site_01_demo_seed.py: the shared account signs in after the first one, which is
how the second one learns which Keycloak account it is. The pages are then opened as that account.
"""
import json
import os
import re
import subprocess
import sys
import unittest
from datetime import date, datetime, time, timedelta
from pathlib import Path
from unittest import mock

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from deploy.demo import company, work
from tests import pg_support, sql_counter

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'dbtest_demo_work'
VISITOR = 'visitor@example.com'

#: What must be the same after two resets on one day.
CONTENT = {
    'notes': 'SELECT finding_id, date, entry FROM n_note ORDER BY 1, 2, 3',
    'issues': 'SELECT finding_id, issue_url, status, created_at, closed_at, tracker_state FROM issue_link ORDER BY 1',
    'cases': 'SELECT case_key, status, owner_id, due_date, resolution FROM n_review_case ORDER BY 1',
    'people': 'SELECT user_id, action, target_id, timestamp FROM audit_log WHERE user_id IS NOT NULL '
              'ORDER BY 1, 4, 2, 3',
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


class DemoWork(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema(SCHEMA)
        reset_command()
        engine = create_engine(pg_support.schema_url(SCHEMA), poolclass=NullPool)
        with engine.begin() as connection:
            cls.first = {name: [tuple(row) for row in connection.execute(text(statement))]
                         for name, statement in CONTENT.items()}
            cls.visitors_at_first = connection.execute(
                text('SELECT count(*) FROM dashboard_user WHERE email = :email'), {'email': VISITOR}).scalar()
            # The first sign-in, as routes/auth.py writes it.
            connection.execute(text("INSERT INTO dashboard_user (id, name, email, role, locale) "
                                    "VALUES ('kc-visitor', 'Demo Visitor', :email, 'manager', 'tr')"),
                               {'email': VISITOR})
        engine.dispose()
        reset_command()
        url = pg_support.schema_url(SCHEMA)
        with mock.patch.dict(os.environ, {'DATABASE_URL': url, 'NATIVE_DATABASE_URL': url,
                                          'DEMO_SHARED_ACCOUNT': VISITOR}):
            from app import create_app
            cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['SESSION_COOKIE_SECURE'] = False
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

    def visit(self, path, method='GET'):
        """The page as a visitor sees it, and what opening it wrote."""
        from models import db
        engine = db.engine
        db.session.remove()
        self.ctx.pop()
        try:
            with mock.patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': VISITOR}):
                client = self.app.test_client()
                with client.session_transaction() as session:
                    session['_user_id'], session['_fresh'] = 'kc-visitor', True
                with sql_counter.statements(engine, kinds=('insert', 'update', 'delete')) as written:
                    response = client.open(path, method=method)
                self.assertEqual([statement[:160] for statement in written], [], path)
                return response.status_code, response.get_data(as_text=True)
        finally:
            self.ctx.push()

    def page(self, path):
        status, html = self.visit(path)
        self.assertEqual(status, 200, path)
        return html

    # -- the pages ------------------------------------------------------------------------------------------------

    def test_my_queue_has_the_findings_of_two_products(self):
        html = self.page('/my-queue')
        self.assertNotIn('Your queue is empty', html)
        self.assertIn('react-server-dom-webpack', html)
        self.assertIn('tracker-chip', html)
        open_ones = self.one(
            'SELECT count(*) FROM n_finding f JOIN n_test t ON t.id = f.test_id JOIN n_environment e '
            'ON e.id = t.environment_id JOIN n_product p ON p.id = e.product_id JOIN n_product_type y '
            'ON y.id = p.prod_type_id WHERE y.name = ANY(:names) AND f.active AND NOT f.risk_accepted '
            'AND NOT f.out_of_scope', names=list(work.SHARED_PRODUCTS))
        print('open findings in the queue:', open_ones)
        self.assertGreater(open_ones, 20)

    def test_the_shared_account_is_still_read_only(self):
        self.assertEqual(self.visitors_at_first, 0)     # nobody had signed in: no made-up account
        self.assertEqual(self.rows('SELECT id, role, locale FROM dashboard_user WHERE email = :email', email=VISITOR),
                         [('kc-visitor', 'manager', None)])
        from models import User, db
        from services.access_service import get_user_project_access_map
        self.assertEqual(get_user_project_access_map(db.session.get(User, 'kc-visitor')), {})   # the stored role
        db.session.rollback()
        finding = self.one('SELECT min(id) FROM n_finding WHERE active')
        for path in (f'/finding/{finding}/note', '/review-queue/1/resolve'):
            self.assertIn(self.visit(path, method='POST')[0], (303, 403), path)

    def test_the_review_queue_has_work_and_a_history(self):
        html = self.page('/review-queue')
        self.assertNotIn('Nothing waiting on you', html)
        self.assertIn('Auto-triage could not decide', html)
        self.assertIn('express open redirect until the gateway upgrade', html)
        by_type = dict(self.rows("SELECT case_type, count(*) FROM n_review_case WHERE status = 'open' GROUP BY 1"))
        self.assertEqual(by_type, {'ai_needs_review': 3, 'ra_revalidation_due': 1, 'fp_review_due': 1})
        self.assertEqual(self.one("SELECT count(*) FROM n_review_case WHERE status = 'open' AND due_date < :day",
                                  day=date.today()), 1)
        self.assertEqual(self.one("SELECT count(*) FROM n_review_case WHERE owner_id IS NULL"), 0)
        self.assertIn('fixed list of the belt controller', self.page('/review-queue?status=resolved') + str(self.rows(
            "SELECT resolution FROM n_review_case WHERE status = 'resolved'")))
        self.assertEqual(self.one('SELECT count(*) FROM n_finding f WHERE f.under_review <> EXISTS (SELECT 1 FROM '
                                  "n_review_case c WHERE c.finding_id = f.id AND c.status = 'open')"), 0)

    def test_the_brief_shows_what_a_person_said_about_the_reviews(self):
        brief = self.page('/brief')
        self.assertIn('8/9', brief)
        self.assertNotIn('No flagged reviews found', brief)       # the one nobody has judged yet
        # The reviews themselves are what the model wrote.
        written = {(e['project'], e['title'], e['file_path']): (e['verdict'], e['reasoning']) for e in json.loads(
            (ROOT / 'deploy' / 'demo' / 'ai_reviews.json').read_text(encoding='utf-8'))}
        stored = {(p, title, path): (verdict, reasoning) for p, title, path, verdict, reasoning in self.rows(
            'SELECT p.name, f.title, f.file_path, r.verdict, r.reasoning FROM ai_review r JOIN n_finding f '
            'ON f.id = r.finding_id JOIN n_test t ON t.id = f.test_id JOIN n_environment e ON e.id = t.environment_id '
            'JOIN n_product p ON p.id = e.product_id')}
        self.assertEqual({key: written.get(key) for key in stored}, stored)

    def test_the_issues_page_and_the_chip(self):
        html = self.page('/reports/issues')
        self.assertIn('https://git.example.com/', html)
        self.assertEqual(self.rows('SELECT status, count(*) FROM issue_link GROUP BY 1 ORDER BY 1'),
                         [('closed', 10), ('opened', 16)])
        self.assertGreaterEqual(self.one('SELECT count(DISTINCT e.product_id) FROM issue_link l JOIN n_finding f '
                                         'ON f.id = l.finding_id JOIN n_test t ON t.id = f.test_id '
                                         'JOIN n_environment e ON e.id = t.environment_id'), 10)
        finding, number, address = self.rows(
            "SELECT f.id, l.issue_number, l.issue_url FROM issue_link l JOIN n_finding f ON f.id = l.finding_id "
            "WHERE f.cve = 'CVE-2025-55182'")[0]
        page = self.page(f'/finding/{finding}')
        self.assertIn(address, page)
        self.assertIn(f'#{number}', page)
        self.assertIn('data-tracker-band="agree"', page)
        self.assertIn('19.0.1 is on a branch', page)
        self.assertIn(f'#{number}', self.page('/findings?issue=linked&per_page=100'))
        self.assertIn('by hand', self.page('/reports/issues?tracker=drift'))

    def test_the_profile_and_the_lists_of_people(self):
        profile = self.page('/profile/')
        for project in ('parcel-api', 'portal-web'):
            self.assertIn(project, profile)
        developers = self.page('/developers')
        for _key, name, _role, _team in company.PEOPLE:
            self.assertIn(name, developers)
        self.assertIn('Juniper Noodleman', self.page('/performance'))
        self.page('/home')

    def test_an_invented_persons_profile_opens_and_a_real_ones_does_not(self):
        audited = self.one("SELECT count(*) FROM audit_log WHERE action = 'profile_viewed'")
        page = self.page('/profile/demo-tansy.brambleworth')
        self.assertIn('Tansy Brambleworth', page)
        self.assertNotIn('No actions yet', page)
        self.assertEqual(self.visit('/profile/a-real-account')[0], 403)
        self.assertEqual(self.one("SELECT count(*) FROM audit_log WHERE action = 'profile_viewed'"), audited)

    def test_everybody_of_the_company_did_something_lately(self):
        from models import User, db
        from services import profile_metrics_service as metrics
        for key, _name, _role, _team in company.PEOPLE:
            user = db.session.get(User, f'demo-{key}')
            calendar = metrics.activity_calendar(user)
            actions = metrics.recent_actions(user)
            print(key, 'actions', calendar['total'], 'days', calendar['active_days'],
                  {k: v['d90'] for k, v in metrics.contribution_counters(user)['counters'].items() if v['d90']})
            self.assertGreaterEqual(calendar['total'], 4, key)
            self.assertGreaterEqual(calendar['active_days'], 3, key)
            self.assertNotIn('deleted', [row['target']['state'] for row in actions], key)
        db.session.rollback()

    # -- the rows agree with each other ---------------------------------------------------------------------------

    def test_two_resets_on_one_day_give_the_same(self):
        second = {name: self.rows(statement) for name, statement in CONTENT.items()}
        for name in CONTENT:
            self.assertGreater(len(second[name]), 5, name)
            self.assertEqual(self.first[name], second[name], name)

    def test_nothing_happens_before_its_finding_or_tonight(self):
        midnight = datetime.combine(date.today(), time())
        for what, statement in {
            'a note before its finding': 'SELECT count(*) FROM n_note n JOIN n_finding f ON f.id = n.finding_id '
                                         'WHERE n.date < f.created OR n.date >= :midnight',
            'an action before its finding': "SELECT count(*) FROM audit_log a JOIN n_finding f ON a.target_type = "
                                            "'finding' AND a.target_id = f.id::text WHERE a.user_id IS NOT NULL "
                                            'AND (a.timestamp < f.created OR a.timestamp >= :midnight)',
            'a person acting tonight': 'SELECT count(*) FROM audit_log WHERE user_id IS NOT NULL '
                                       'AND timestamp >= :midnight',
            'an issue before its finding': 'SELECT count(*) FROM issue_link l JOIN n_finding f ON f.id = l.finding_id '
                                           'WHERE l.created_at < f.created OR l.closed_at <= l.created_at '
                                           'OR l.closed_at < f.mitigated OR l.created_at >= :midnight',
            'a review case before its finding': 'SELECT count(*) FROM n_review_case c JOIN n_finding f ON f.id = '
                                                'c.finding_id WHERE c.created_at < f.created '
                                                'OR c.resolved_at <= c.created_at OR c.resolved_at >= :midnight',
            'an assessment before its review': 'SELECT count(*) FROM ai_review WHERE assessed_at <= created_at '
                                               'OR assessed_at >= :midnight',
        }.items():
            parameters = {'midnight': midnight} if ':midnight' in statement else {}
            self.assertEqual(self.one(statement, **parameters), 0, what)

    def test_an_issue_is_open_when_its_finding_is(self):
        self.assertEqual(self.rows(
            "SELECT l.id FROM issue_link l JOIN n_finding f ON f.id = l.finding_id WHERE (l.status = 'opened') <> "
            '(f.active AND f.mitigated IS NULL AND NOT f.false_p AND NOT f.duplicate AND NOT f.out_of_scope '
            'AND NOT f.risk_accepted)'), [])

    def test_nobody_acts_on_a_project_without_access(self):
        from models import User, db
        from services.access_service import _rank, get_user_project_access_map
        acted = self.rows(
            'SELECT DISTINCT a.user_id, e.product_id, p.name FROM audit_log a JOIN n_finding f '
            "ON a.target_type = 'finding' AND a.target_id = f.id::text JOIN n_test t ON t.id = f.test_id "
            'JOIN n_environment e ON e.id = t.environment_id JOIN n_product p ON p.id = e.product_id '
            'WHERE a.user_id IS NOT NULL')
        self.assertGreater(len(acted), 20)
        for user_id, project_id, name in acted:
            access = get_user_project_access_map(db.session.get(User, user_id))
            self.assertGreaterEqual(_rank(access.get(project_id)), _rank('developer'), (user_id, name))
        db.session.rollback()

    def test_a_verified_finding_was_not_scanned_again(self):
        from models import db
        from models.native import NativeFinding
        from services.verification_service import FRESH, freshness
        verified = db.session.query(NativeFinding).filter(NativeFinding.verified.is_(True),
                                                          NativeFinding.verified_source == 'human').all()
        self.assertEqual(len(verified), 6)
        self.assertEqual({freshness(finding) for finding in verified}, {FRESH})
        db.session.rollback()

    # -- nothing starts by itself -----------------------------------------------------------------------------------

    def test_the_scheduled_jobs_find_nothing_to_do(self):
        from models import db
        from services import review_case_service, tracker_poll_service
        from services.issue_drift_service import drifted_groups, drifted_links
        self.assertEqual(drifted_links(db.session), [])
        self.assertEqual(list(drifted_groups(db.session)), [])
        self.assertEqual(tracker_poll_service.pollable_connections(), [])
        self.assertEqual(tracker_poll_service.legacy_owners(), {})
        db.session.rollback()
        self.assertEqual(self.rows("SELECT id, destination, event_type FROM n_lifecycle_outbox WHERE status NOT IN "
                                   "('delivered', 'dead_letter') AND destination IN ('issue', 'issue_tracker')"), [])
        for sweep in (review_case_service.sync_due_risk_acceptance_revalidations,
                      review_case_service.sync_due_false_positive_reviews,
                      review_case_service.sync_stale_verifications, review_case_service.sync_failed_ai_jobs):
            result = sweep(db.session)
            db.session.rollback()
            self.assertFalse(result['cases'], sweep.__name__)

    def test_every_address_is_an_example(self):
        texts = [row[0] for row in self.rows(
            'SELECT entry FROM n_note UNION ALL SELECT issue_url FROM issue_link UNION ALL '
            'SELECT coalesce(resolution, reason) FROM n_review_case UNION ALL '
            'SELECT detail FROM audit_log WHERE user_id IS NOT NULL')]
        hosts = {host for value in texts for host in re.findall(r'https?://([^/\s]+)', value or '')}
        self.assertEqual(hosts, {'git.example.com'})
        self.assertGreaterEqual(self.one('SELECT max(date) FROM n_note'),
                                datetime.combine(date.today() - timedelta(days=2), time()))


if __name__ == '__main__':
    unittest.main()
