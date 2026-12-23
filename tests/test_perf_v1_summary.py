"""PERF (latency report 2026-10-17, fix 6): /api/v1/metrics/summary counts its findings in SQL.

The endpoint used to load every finding row through `get_findings_summary()` for `get_global_stats` to count
false positives, risk-accepted rows and the age of the active ones. `get_findings_summary_totals()` returns the same
numbers from one aggregate statement. The old row path is kept below as the oracle, so the equality is checked
against what production returned before the change, field by field. (The row query and the list branch of
`get_global_stats` that reduced it have since been removed from the service; the oracle carries its own copy of both.)
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeFinding,
                           NativeScanTool)
from services.analytics import get_global_stats
from utils.helpers import calculate_age
from services.findings_service import FindingsService
from services.sla_service import SLAService


def old_findings_summary(service, start_date=None, end_date=None, product_ids=None,
                         exclude_out_of_development=True, environment_id=None):
    """Verbatim copy of FindingsService.get_findings_summary() before the change (the oracle)."""
    query = service.session.query(
        NativeFinding.severity, service._robust_active_filter().label('effective_active'), NativeFinding.date,
        NativeFinding.mitigated, NativeFinding.sla_expiration_date,
        NativeFinding.false_p, NativeFinding.risk_accepted, NativeScanTool.name,
        NativeFinding.active.label('raw_active'),
        SLAService.enabled_filter(NativeEnvironment.product_id, NativeFinding.severity).label('sla_enabled')
    ).outerjoin(NativeTest, NativeFinding.test_id == NativeTest.id)\
     .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)\
     .outerjoin(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)

    if environment_id is not None:
        query = query.filter(NativeEnvironment.id == environment_id)
    elif product_ids is not None:
        if not product_ids:
            return []
        query = query.filter(NativeEnvironment.product_id.in_(product_ids))
    elif exclude_out_of_development:
        query = service._exclude_out_of_development(query)

    if start_date:
        query = query.filter(NativeFinding.date >= start_date)
    if end_date:
        query = query.filter(NativeFinding.date <= end_date)
    results = query.all()
    return [{'severity': r[0], 'active': bool(r[1]), 'date': r[2], 'mitigated': r[3],
             'sla_expiration_date': r[4] if r[9] else None,
             'false_p': r[5], 'risk_accepted': r[6],
             'tool_name': r[7] if r[7] else 'Generic', 'raw_active': r[8],
             'stored_sla_expiration_date': r[4], 'sla_enabled': bool(r[9])}
            for r in results]


def old_row_reducer(rows):
    """Verbatim copy of the list branch `get_global_stats` had before the cleanup, returned as the dict form."""
    false_positive = risk_accepted = 0
    age_dist = {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0}
    total_age = 0
    active_in_summary = 0
    for f in rows:
        if f.get('false_p'): false_positive += 1
        if f.get('risk_accepted'): risk_accepted += 1

        if f['active']:
            active_in_summary += 1
            age = calculate_age(f['date'])
            total_age += age
            if age <= 30: age_dist["0-30"] += 1
            elif age <= 60: age_dist["30-60"] += 1
            elif age <= 90: age_dist["60-90"] += 1
            else: age_dist["90+"] += 1

    return {'false_positive': false_positive, 'risk_accepted': risk_accepted,
            'avg_age': int(total_age / active_in_summary) if active_in_summary > 0 else 0,
            'age_dist': age_dist}


def _product(pid, active=0):
    return {'info': {'id': pid, 'name': f'p{pid}'},
            'stats': {'total': 10, 'active': active, 'mitigated': 3, 'critical': 1, 'high': 2, 'medium': 3,
                      'low': 4, 'breaches': 1 if active else 0, 'score': 7}}


class V1SummaryTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        admin = User(id="admin-v1sum", name="Admin", email="admin@v1sum.test")
        admin.role = "admin"
        db.session.add(admin)
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True
        self.service = FindingsService(db.session)
        self.today = datetime.now(timezone.utc).date()
        self._seed()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- fixture -----------------------------------------------------------

    def _project(self, name, out_of_development=False):
        portfolio = db.session.query(NativeProduct).first()
        if portfolio is None:
            portfolio = NativeProduct(name='Portfolio')
            db.session.add(portfolio)
            db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id, out_of_development=out_of_development)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name=f'{name}-env', product_id=project.id)
        db.session.add(env)
        db.session.flush()
        tests = []
        for tool_name in ('Semgrep', 'Trivy'):
            tool = db.session.query(NativeScanTool).filter_by(name=tool_name).first()
            if tool is None:
                tool = NativeScanTool(name=tool_name)
                db.session.add(tool)
                db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id)
            db.session.add(test)
            db.session.flush()
            tests.append(test)
        return project, env, tests

    def _add(self, test_id, severity='High', age=10, **flags):
        values = dict(active=True, mitigated=None, false_p=False, duplicate=False, out_of_scope=False,
                      risk_accepted=False)
        values.update(flags)
        when = None if age is None else self.today - timedelta(days=age)
        f = NativeFinding(test_id=test_id, title=f'{severity}-{age}', severity=severity, date=when, **values)
        db.session.add(f)
        return f

    def _seed(self):
        self.live, self.live_env, live_tests = self._project('live')
        self.other, self.other_env, other_tests = self._project('other')
        self.parked, self.parked_env, parked_tests = self._project('parked', out_of_development=True)
        self.live_tests, self.other_tests = live_tests, other_tests
        sast, sca = live_tests
        mitigated_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=3)
        # every age bucket edge, every severity
        for t, sev, age in ((sast, 'Critical', 0), (sast, 'High', 30), (sast, 'Medium', 31), (sca, 'Low', 60),
                            (sca, 'Critical', 61), (sast, 'High', 90), (sca, 'Medium', 91), (sca, 'High', 400)):
            self._add(t.id, sev, age)
        # an active finding with no date (aged 0 by calculate_age), and one dated in the future (aged 0)
        self._add(sast.id, 'High', None)
        self._add(sca.id, 'Low', -5)
        # states that are not "robust active"
        self._add(sast.id, 'High', 20, active=False, mitigated=mitigated_at)
        self._add(sast.id, 'High', 25, mitigated=mitigated_at)
        self._add(sca.id, 'Critical', 40, false_p=True)
        self._add(sca.id, 'Critical', 41, false_p=True, active=False)
        self._add(sast.id, 'Medium', 50, risk_accepted=True)
        self._add(sast.id, 'Medium', 52, risk_accepted=True, false_p=True)
        self._add(sca.id, 'Low', 70, duplicate=True)
        self._add(sca.id, 'Low', 75, out_of_scope=True)
        self._add(sca.id, 'Low', 5, active=False)
        # the other project, and the parked one (left out of the default scope)
        for t, sev, age in ((other_tests[0], 'Critical', 12), (other_tests[1], 'High', 200),
                            (other_tests[0], 'Low', 33)):
            self._add(t.id, sev, age)
        self._add(other_tests[1].id, 'High', 9, risk_accepted=True)
        for t, sev, age in ((parked_tests[0], 'Critical', 500), (parked_tests[1], 'High', 1)):
            self._add(t.id, sev, age)
        self._add(parked_tests[0].id, 'High', 2, false_p=True)
        db.session.commit()

    # -- equality with the row path ---------------------------------------

    def _assert_same(self, **scope):
        old = get_global_stats([_product(1, active=5)], old_row_reducer(old_findings_summary(self.service, **scope)))
        new = get_global_stats([_product(1, active=5)], self.service.get_findings_summary_totals(**scope))
        for key in ('false_positive', 'risk_accepted', 'avg_age'):
            self.assertEqual(new[key], old[key], key)
        self.assertEqual(new['age_dist'], old['age_dist'])
        self.assertEqual(new, old)
        return old

    def test_default_scope(self):
        old = self._assert_same()
        # the fixture really exercises the rules (not an all-zero comparison)
        self.assertEqual(old['false_positive'], 3)           # the parked project's one is out of scope
        self.assertEqual(old['risk_accepted'], 3)
        self.assertEqual(sum(old['age_dist'][k] for k in ('0-30', '30-60', '60-90', '90+')), 13)
        self.assertGreater(old['avg_age'], 0)
        self.assertEqual(old['age_dist']['0-30'], old['age_dist']['0_30'])

    def test_including_out_of_development(self):
        self._assert_same(exclude_out_of_development=False)

    def test_product_ids(self):
        self._assert_same(product_ids=[self.live.id])
        self._assert_same(product_ids=sorted([self.live.id, self.other.id]))
        # an explicit drill-down into a parked project gets that project
        self._assert_same(product_ids=[self.parked.id])

    def test_empty_product_ids_is_nothing(self):
        stats = self._assert_same(product_ids=[])
        self.assertEqual((stats['false_positive'], stats['risk_accepted'], stats['avg_age']), (0, 0, 0))

    def test_unknown_product(self):
        self._assert_same(product_ids=[999999])

    def test_environment(self):
        self._assert_same(environment_id=self.live_env.id)
        self._assert_same(environment_id=self.other_env.id)

    def test_date_window(self):
        self._assert_same(start_date=self.today - timedelta(days=60), end_date=self.today)
        self._assert_same(start_date=self.today - timedelta(days=100))
        self._assert_same(end_date=self.today - timedelta(days=45))
        self._assert_same(start_date=self.today - timedelta(days=30), end_date=self.today - timedelta(days=30))

    def test_no_findings_at_all(self):
        db.session.query(NativeFinding).delete()
        db.session.commit()
        stats = self._assert_same()
        self.assertEqual((stats['avg_age'], stats['false_positive']), (0, 0))

    def test_returns_what_get_global_stats_reads(self):
        totals = self.service.get_findings_summary_totals()
        self.assertEqual(set(totals), {'active', 'avg_age', 'false_positive', 'risk_accepted', 'age_dist'})
        self.assertIsInstance(totals['avg_age'], int)

    # -- the endpoint --------------------------------------------------------

    def _statements(self):
        with sql_counter.statements(db.engine) as seen:
            res = self.client.get('/api/v1/metrics/summary')
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.get_json(), list(seen)

    def test_endpoint_matches_the_row_path(self):
        body, _ = self._statements()
        expected = get_global_stats(
            [p for p in self.client.get('/api/v1/products').get_json()['products']],
            old_row_reducer(old_findings_summary(self.service)))
        for key in ('false_positive', 'risk_accepted', 'avg_age', 'age_dist'):
            self.assertEqual(body[key], expected[key], key)

    def test_endpoint_never_loads_the_finding_rows(self):
        # the row path no longer exists on the service, and the endpoint reads the aggregate
        self.assertFalse(hasattr(FindingsService, 'get_findings_summary'))
        with mock.patch.object(FindingsService, 'get_findings_summary_totals', autospec=True,
                               side_effect=FindingsService.get_findings_summary_totals) as totals:
            body, _ = self._statements()
        self.assertEqual(totals.call_count, 1)
        self.assertIn('avg_age', body)

    # -- the UTC date -------------------------------------------------------

    def _set_session_time_zone_off_utc(self):
        """Put the database session on a TimeZone whose date is not the UTC date right now.

        Pacific/Kiritimati (UTC+14) is a day ahead of UTC from 10:00 UTC; Pacific/Pago_Pago (UTC-11) is a day behind
        before 11:00 UTC. One of the two always differs, so the test measures at any hour.
        """
        from sqlalchemy import text
        zone = 'Pacific/Kiritimati' if datetime.now(timezone.utc).hour >= 10 else 'Pacific/Pago_Pago'
        db.session.execute(text(f"SET LOCAL TIME ZONE '{zone}'"))
        local = db.session.execute(text('SELECT current_date')).scalar()
        utc = db.session.execute(text("SELECT CAST(timezone('UTC', now()) AS DATE)")).scalar()
        self.assertNotEqual(local, utc, zone)                # the session's own date really is another day
        return zone

    def _summaries(self, **scope):
        return (self.service.get_findings_summary_stats(**scope), self.service.get_findings_summary_totals(**scope))

    def test_ages_use_the_utc_date_not_the_session_time_zone(self):
        """The timezone rule measures ages against UTC; a session TimeZone far from UTC must not move any bucket edge.

        The fixture puts findings on the edges (ages 30/31, 60/61, 90/91): a session whose `current_date` is a day
        away from the UTC date would move them into the neighbouring bucket and shift the average.
        """
        from sqlalchemy import text
        scopes = ({}, {'exclude_out_of_development': False}, {'product_ids': [self.live.id]},
                  {'environment_id': self.live_env.id})
        db.session.execute(text("SET LOCAL TIME ZONE 'UTC'"))
        expected = [self._summaries(**scope) for scope in scopes]
        db.session.rollback()
        self.assertGreater(expected[0][0]['age_dist']['30-60'], 0)      # the edges are really populated
        self.assertGreater(expected[0][0]['avg_age'], 0)

        self._set_session_time_zone_off_utc()
        got = [self._summaries(**scope) for scope in scopes]
        db.session.rollback()
        self.assertEqual(got, expected)

    def test_backlog_aging_uses_the_utc_date_not_the_session_time_zone(self):
        """`get_backlog_aging` (the Aging Summary card) is on the UTC date too, at every bucket edge."""
        from sqlalchemy import text
        scopes = ({}, {'exclude_out_of_development': False}, {'product_ids': [self.live.id]},
                  {'environment_id': self.live_env.id}, {'severity': 'High'})
        db.session.execute(text("SET LOCAL TIME ZONE 'UTC'"))
        expected = [self.service.get_backlog_aging(**scope) for scope in scopes]
        db.session.rollback()
        self.assertGreater(expected[0]['age_dist']['30-60'], 0)      # the edges are really populated
        self.assertGreater(expected[0]['avg_age'], 0)

        self._set_session_time_zone_off_utc()
        got = [self.service.get_backlog_aging(**scope) for scope in scopes]
        db.session.rollback()
        self.assertEqual(got, expected)

    def _add_many(self, count):
        sast = self.live_tests[0]
        for i in range(count):
            self._add(sast.id, ('Critical', 'High', 'Medium', 'Low')[i % 4], i, false_p=(i % 7 == 0))
        db.session.commit()

    def test_endpoint_statement_count_does_not_grow_with_findings(self):
        self._add_many(1)                                        # a commit before each measurement, so both
        self._statements()                                       # see the same expired-session reloads
        self._add_many(1)
        _, few = self._statements()
        self._add_many(150)
        _, many = self._statements()
        self.assertEqual(len(many), len(few), (len(few), len(many)))
        self.assertLessEqual(len(many), 20, many)

if __name__ == '__main__':
    unittest.main()
