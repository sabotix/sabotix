"""Four small speed-ups and one 500 from the 2026-10-17 latency report (fixes 10-13).

- 13: `GET /api/v1/products/<id>/findings` is 200 when a finding carries an active no-fix auto risk acceptance.
- 12: `/changelog` renders CHANGELOG.md once per file modification.
- 10: `/performance` reads the grantees in a bounded number of statements and scores the same.
- 11: Job Health takes the latest run and the latest success per job from one statement each.
"""
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from tests import pg_support, sql_counter

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

API_KEY = 'perf-small-api-key-0123456789'


class PerfSmallBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'].clear()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.app.config['CACHE'].clear()
        self.db.session.remove()
        self.ctx.pop()

    def _admin_client(self):
        from models import User
        admin = User(id='perf-admin', name='Perf Admin', email='perf-admin@test.local')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True
        return client


class V1ProductFindingsNoFixTests(PerfSmallBase):

    def test_product_findings_is_200_with_a_no_fix_row(self):
        from models.native import (NativeEngagement, NativeEnvironment, NativeFinding, NativeNoFixAutoRA,
                                   NativeProduct, NativeProject, NativeTest)
        db = self.db
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='contoso-engine', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        engagement = NativeEngagement(name='eng', product_id=project.id)
        db.session.add(engagement)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id, project_id=engagement.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title='scan')
        db.session.add(test)
        db.session.flush()
        with_row = NativeFinding(test_id=test.id, title='has no-fix row', severity='High', active=True,
                                 false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        without_row = NativeFinding(test_id=test.id, title='plain', severity='Low', active=True,
                                    false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        db.session.add_all([with_row, without_row])
        db.session.flush()
        db.session.add(NativeNoFixAutoRA(finding_id=with_row.id, ecosystem='npm', package_name='lib',
                                         installed_version='1.0', status='active'))
        db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set('API_KEY', API_KEY)

        response = self.app.test_client().get(f'/api/v1/products/{project.id}/findings',
                                              headers={'X-API-Key': API_KEY})

        self.assertEqual(response.status_code, 200, response.get_data())
        body = response.get_json()
        self.assertEqual(body['count'], 2)
        by_title = {f['title']: f for f in body['findings']}
        row = by_title['has no-fix row']['no_fix_auto_ra']
        self.assertEqual({k: row[k] for k in ('status', 'ecosystem', 'package_name', 'installed_version')},
                         {'status': 'active', 'ecosystem': 'npm', 'package_name': 'lib', 'installed_version': '1.0'})
        self.assertEqual(set(row), {'id', 'status', 'outcome', 'ecosystem', 'package_name', 'installed_version',
                                    'risk_acceptance_id', 'last_checked_at'})
        self.assertIsNone(by_title['plain']['no_fix_auto_ra'])


class ChangelogRenderOnceTests(PerfSmallBase):

    def _write(self, path, text):
        with open(path, 'w') as f:
            f.write(text)

    def test_renders_once_per_modification(self):
        from routes import dashboard
        import markdown
        real = markdown.markdown
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'CHANGELOG.md')
            self._write(path, '# One\n')
            dashboard._CHANGELOG_HTML_CACHE.pop(path, None)
            with mock.patch('markdown.markdown', side_effect=real) as render:
                first = dashboard._rendered_changelog(path)
                second = dashboard._rendered_changelog(path)
                self.assertEqual(render.call_count, 1)
                self.assertEqual(first, second)
                self.assertIn('One', first)

                self._write(path, '# Two, longer\n')
                third = dashboard._rendered_changelog(path)
                self.assertEqual(render.call_count, 2)
                self.assertIn('Two', third)
                dashboard._rendered_changelog(path)
                self.assertEqual(render.call_count, 2)

    def test_a_failed_read_is_not_cached(self):
        from routes import dashboard
        path = os.path.join(tempfile.gettempdir(), 'perf-small-missing-CHANGELOG.md')
        with self.assertRaises(OSError):
            dashboard._rendered_changelog(path)
        self.assertNotIn(path, dashboard._CHANGELOG_HTML_CACHE)

    def test_the_page_and_the_partial_share_one_render(self):
        from routes import dashboard
        import markdown
        real = markdown.markdown
        client = self._admin_client()
        dashboard._CHANGELOG_HTML_CACHE.clear()
        with mock.patch('markdown.markdown', side_effect=real) as render:
            page = client.get('/changelog')
            partial = client.get('/changelog?partial=true')
            again = client.get('/changelog?partial=true')
        self.assertEqual((page.status_code, partial.status_code, again.status_code), (200, 200, 200))
        self.assertEqual(render.call_count, 1)
        self.assertEqual(partial.get_data(), again.get_data())
        self.assertIn(partial.get_data(as_text=True), page.get_data(as_text=True))


class PerformanceStatementsTests(PerfSmallBase):

    PROJECTS = 12

    def test_grantees_are_read_in_a_bounded_number_of_statements_with_the_same_scores(self):
        from models import User
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        from routes.performance import calculate_performance
        db = self.db
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        for uid, name in (('u-dev', 'Dev One'), ('u-own', 'Owner One'), ('u-view', 'Viewer One'),
                          ('u-gone', 'Gone One')):
            user = User(id=uid, name=name, email=f'{uid}@test.local')
            user.role = 'deactivated' if uid == 'u-gone' else 'user'
            db.session.add(user)
        projects = []
        for i in range(self.PROJECTS):
            project = NativeProject(name=f'contoso-p{i}', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            projects.append(project)
            db.session.add_all([
                NativeProjectMember(product_id=project.id, user_id='u-dev', access_level='developer'),
                NativeProjectMember(product_id=project.id, user_id='u-own', access_level='owner'),
                NativeProjectMember(product_id=project.id, user_id='u-view', access_level='viewer'),
                NativeProjectMember(product_id=project.id, user_id='u-gone', access_level='developer'),
            ])
        db.session.commit()

        def product(project, contacts=None):
            return {'info': {'id': project.id, 'name': project.name,
                             'contacts': contacts or {'manager': 'Unassigned', 'manager_id': None,
                                                      'technical': 'Unassigned', 'technical_id': None}},
                    'stats': {'rate': 50, 'breaches': 1, 'active': 3, 'mitigated': 1, 'oldest_finding_date': None}}

        project_names = [p.name for p in projects]
        products = [product(p) for p in projects]
        # A project without a grant falls back to its contacts (here a manager user and no technical contact).
        orphan = NativeProject(name='contoso-orphan', prod_type_id=None)
        db.session.add(orphan)
        db.session.commit()
        products.append(product(orphan, {'manager': 'Owner One', 'manager_id': 'u-own',
                                         'technical': 'Unassigned', 'technical_id': None}))
        db.session.remove()

        with sql_counter.statements(db.engine, kinds=('select',)) as seen:
            board = calculate_performance(products)
        self.assertLessEqual(len(seen), 12, seen)

        by_name = {row['name']: row for row in board}
        self.assertEqual(set(by_name), {'Dev One', 'Owner One'})        # viewer and deactivated users do not score
        dev, owner = by_name['Dev One'], by_name['Owner One']
        self.assertEqual(len(dev['developed']), self.PROJECTS)
        self.assertEqual(dev['managed'], [])
        self.assertEqual(sorted(owner['managed']), sorted(project_names + ['contoso-orphan']))
        self.assertEqual(owner['developed'], [])
        self.assertEqual(dev['breaches'], self.PROJECTS)
        self.assertEqual(dev['avg_efficiency'], 25.0)                   # 12 mitigated of 48 findings

    def test_the_page_renders(self):
        client = self._admin_client()
        response = client.get('/performance')
        self.assertEqual(response.status_code, 200)


class JobHealthLatestRunsTests(PerfSmallBase):

    def test_latest_runs_come_from_one_statement_each_with_the_same_rows(self):
        from models import ScheduledJobRun
        from services.job_health_service import KNOWN_DAILY_JOBS, get_scheduled_jobs_health
        db = self.db
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        old = KNOWN_DAILY_JOBS[0]            # no run in 24 h: an old failure after an older success
        recent = KNOWN_DAILY_JOBS[1]         # a success in the last 24 h
        failing = KNOWN_DAILY_JOBS[2]        # only old failures
        seeded = {}

        def add(job, started, status):
            run = ScheduledJobRun(job_name=job, started_at=started, finished_at=started + timedelta(seconds=5),
                                  status=status)
            db.session.add(run)
            db.session.flush()
            return run

        seeded['old_success'] = add(old, now - timedelta(days=5), 'success')
        seeded['old_failure'] = add(old, now - timedelta(days=3), 'failed')
        seeded['old_older_failure'] = add(old, now - timedelta(days=4), 'failed')
        seeded['recent'] = add(recent, now - timedelta(hours=1), 'success')
        seeded['failing_old'] = add(failing, now - timedelta(days=2), 'failed')
        seeded['failing_older'] = add(failing, now - timedelta(days=6), 'failed')
        db.session.commit()
        ids = {k: v.id for k, v in seeded.items()}
        db.session.remove()

        with sql_counter.statements(db.engine, kinds=('select', 'with')) as seen:
            summary = get_scheduled_jobs_health()
        by_job = {row['job_name']: row for row in summary}

        self.assertEqual(by_job[old]['last_run'].id, ids['old_failure'])
        self.assertEqual(by_job[old]['last_success'].id, ids['old_success'])
        self.assertEqual(by_job[recent]['last_run'].id, ids['recent'])
        self.assertEqual(by_job[recent]['last_success'].id, ids['recent'])
        self.assertEqual(by_job[failing]['last_run'].id, ids['failing_old'])
        self.assertIsNone(by_job[failing]['last_success'])
        never = KNOWN_DAILY_JOBS[3]
        self.assertIsNone(by_job[never]['last_run'])

        on_runs = [s for s in seen if 'scheduled_job_run' in s]
        distinct = [s for s in on_runs if 'DISTINCT ON' in s.upper()]
        self.assertEqual(len(distinct), 2, on_runs)                    # latest run, latest success
        self.assertLessEqual(len(on_runs), 5, on_runs)                 # not one `.first()` per known job
        self.assertGreater(len(KNOWN_DAILY_JOBS), 20)


if __name__ == '__main__':
    unittest.main()
