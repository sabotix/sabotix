"""PERF (api-latency report, `/brief`): the brief's three flow numbers come from one statement and change nothing.

`/brief` asked `compute_flow` three times (the last seven days, the seven before, and `weekly_new_vs_fixed`'s twelve ISO
weeks); each answer was one pass over `n_finding` (about 55, 55 and 127 ms on the production-size seed, the three of them
239 of the page's 413 ms of SQL). `metrics_flow_service.brief_flow` groups one `_counts` statement by day and builds the
three answers from it.

The oracle is the retired code path: `compute_flow` for each week and `weekly_new_vs_fixed` for the chart, which are
unchanged. Pinned here:
* `brief_flow` equals the three old calls, series for series, for every scope shape (no restriction, nothing visible,
  all projects, a subset) and across a year turn (ISO week 53 and week 1);
* the rendered page (nonce, CSRF token, the one-shot What's new and hint blocks stripped) is identical with the old calls
  and with `brief_flow`, for an admin and for a manager, with one project left out of the scope (out of development);
* a render issues one flow statement, and no more statements than the bound below.

Who may read the page: `/brief` is for the roles that read everything (admin, sec_admin, manager); a developer or a
plain user gets 403 and has no scope to compare, so the scopes here are the ones those roles have (the projects that
count towards org-wide numbers, `scope_service.metric_scope`).
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, time, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.dashboard import AIReview
from models.native import (
    NativeEnvironment, NativeFinding, NativeFindingLifecycleEvent, NativeProduct, NativeProject, NativeScanTool,
    NativeTest,
)
from services.metrics_flow_service import (
    SERIES, brief_flow, compute_flow, weekly_new_vs_fixed,
)

#: The statements one warm /brief render may issue (the bench's p50 request). The bench counted 17 before this change;
#: the flow statements went from three to one, the rest of the page is unchanged.
BRIEF_STATEMENT_BOUND = 16


def _old_brief_flow(session, today, weeks, *, project_ids):
    """What the route computed before: three `compute_flow` calls."""
    return {
        'this_week': compute_flow(session, today - timedelta(days=6), today, project_ids=project_ids)['totals'],
        'prev_week': compute_flow(session, today - timedelta(days=13), today - timedelta(days=7),
                                  project_ids=project_ids)['totals'],
        'trend': weekly_new_vs_fixed(session, weeks, project_ids=project_ids, today=today),
    }


class BriefPerfTest(unittest.TestCase):
    maxDiff = None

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
        self.app.config['CACHE'].clear()

        self.admin = User(id="brief-admin", name="Brief Admin", email="admin@brief.test"); self.admin.role = "admin"
        self.manager = User(id="brief-mgr", name="Brief Manager", email="mgr@brief.test"); self.manager.role = "manager"
        self.dev = User(id="brief-dev", name="Brief Dev", email="dev@brief.test"); self.dev.role = "developer"
        db.session.add_all([self.admin, self.manager, self.dev])
        portfolio = NativeProduct(name="Brief Portfolio"); db.session.add(portfolio); db.session.flush()
        self.tool = NativeScanTool(name="Trivy Scan"); db.session.add(self.tool); db.session.flush()
        self.projects, self.envs = [], []
        for name in ("alpha-api", "beta-web", "gamma-job", "delta-parked"):
            project = NativeProject(name=name, prod_type_id=portfolio.id)
            db.session.add(project); db.session.flush()
            env = NativeEnvironment(name="Development", product_id=project.id)
            db.session.add(env); db.session.flush()
            self.projects.append(project); self.envs.append(env)
        # One project is out of development: the org-wide scope leaves it out, so the page's project list is a subset.
        self.projects[3].out_of_development = True

        today = date.today()
        self._seed_findings(today - timedelta(days=100), today)
        # A year-turn window for the helper-level comparison: ISO week 53 of 2026 and week 1 of 2027.
        self._seed_findings(date(2026, 10, 20), date(2027, 1, 8), offset=1)
        # Reviews for the flagged list and the AI stats on the page.
        for i in range(3):
            db.session.add(AIReview(finding_id=900000 + i, status_type='AUTO_TRIAGE', user_email='ai@example.com',
                                    verdict='flagged'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- data --------------------------------------------------------------------------------------------------

    def _test(self, env, scan_date):
        t = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title="Trivy", scan_date=scan_date)
        db.session.add(t); db.session.flush()
        return t

    def _seed_findings(self, start, end, offset=0):
        """Findings dated every other day in [start, end] over the projects, with every kind the flow counts: a stream's
        first import (onboarding), later imports (new), duplicates, licence findings, out of scope, fixes (with and
        without a lifecycle event, one orphan closure), reopens and human decisions."""
        events = []
        first_tests = {env.id: self._test(env, start) for env in self.envs}
        later_tests = {env.id: self._test(env, start + timedelta(days=3)) for env in self.envs}
        day, n = start, offset
        while day <= end:
            env = self.envs[n % len(self.envs)]
            test = first_tests[env.id] if (n % 5 == 0) else later_tests[env.id]
            finding = NativeFinding(
                test_id=test.id, title=f"f{n} {day}", severity=("Critical", "High", "Medium", "Low")[n % 4], date=day,
                active=True, false_p=False, duplicate=(n % 11 == 0), out_of_scope=(n % 13 == 0),
                risk_accepted=False, tags=['license'] if n % 17 == 0 else None)
            db.session.add(finding); db.session.flush()
            when = datetime.combine(day, time(10, 0))
            if n % 3 == 0:                                    # fixed one to five days later
                closed = when + timedelta(days=1 + n % 5)
                finding.active = False
                finding.mitigated = closed
                if n % 6 == 0:                                # with the lifecycle event (the legacy path has none)
                    events.append((finding.id, 'mitigated', closed,
                                   'Scan stream retired: sweep' if n % 12 == 0 else None))
                    if n % 24 == 0:                           # reopened afterwards
                        events.append((finding.id, 'reopened', closed + timedelta(hours=5), None))
            elif n % 7 == 0:
                finding.false_p = True
                events.append((finding.id, 'false_positive', when + timedelta(hours=2), None))
            elif n % 9 == 0:
                finding.risk_accepted = True
                events.append((finding.id, 'risk_accepted', when + timedelta(hours=3), None))
            day += timedelta(days=2)
            n += 1
        for finding_id, event_type, created, reason in events:
            db.session.add(NativeFindingLifecycleEvent(finding_id=finding_id, event_type=event_type,
                                                       created_at=created, reason=reason))
        db.session.flush()

    # -- the numbers -------------------------------------------------------------------------------------------

    def test_brief_flow_equals_the_three_old_calls_for_every_scope_and_across_a_year_turn(self):
        ids = [p.id for p in self.projects]
        scopes = [None, [], ids, ids[:3], ids[1:2], [ids[0], ids[2]]]
        for today in (date.today(), date(2027, 1, 6), date(2027, 1, 3), date(2026, 12, 28)):
            for scope in scopes:
                new = brief_flow(db.session, today, 12, project_ids=scope)
                old = _old_brief_flow(db.session, today, 12, project_ids=scope)
                self.assertEqual(new, old, f'{today} {scope}')
        # The comparison is not between two empty answers.
        full = brief_flow(db.session, date.today(), 12, project_ids=ids)
        self.assertGreater(sum(full['trend']['datasets']['new']), 0)
        self.assertGreater(sum(full['trend']['datasets']['closed']), 0)
        self.assertGreater(full['trend']['onboarding'], 0)
        self.assertTrue(any(full['this_week'][name] for name in SERIES))
        self.assertEqual(set(full['this_week']), set(SERIES) | {'net'})
        turn = brief_flow(db.session, date(2027, 1, 6), 12, project_ids=ids)
        self.assertTrue(any(label.startswith('W53') for label in turn['trend']['labels']), turn['trend']['labels'])
        self.assertGreater(sum(turn['trend']['datasets']['new']), 0)

    def test_a_mitigated_date_and_event_in_different_weeks_is_counted_once(self):
        """The one place `brief_flow` differs from the three old calls (see its docstring): the legacy-fix branch is
        window-relative. `mitigated` this week and the `mitigated` event the week before: the old page counts it in
        both weeks' totals, `brief_flow` once, by the event. The application writes both at one instant, so this
        only happens in a hand-made row like this one."""
        today = date.today()
        ids = [self.projects[1].id]

        def fixes(flow):
            return (flow['this_week']['technical_fix'], flow['prev_week']['technical_fix'],
                    sum(flow['trend']['datasets']['closed']))

        self.app.config['CACHE'].clear()
        new_before = fixes(brief_flow(db.session, today, 12, project_ids=ids))
        old_before = fixes(_old_brief_flow(db.session, today, 12, project_ids=ids))
        self.assertEqual(new_before, old_before)

        finding = NativeFinding(
            test_id=self._test(self.envs[1], today - timedelta(days=40)).id, title='divergent', severity='High',
            date=today - timedelta(days=40), active=False, false_p=False, duplicate=False, out_of_scope=False,
            risk_accepted=False, mitigated=datetime.combine(today - timedelta(days=2), time(10, 0)))
        db.session.add(finding); db.session.flush()
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=finding.id, event_type='mitigated', created_at=datetime.combine(today - timedelta(days=10), time(10, 0))))
        db.session.flush()
        self.app.config['CACHE'].clear()

        new_after = fixes(brief_flow(db.session, today, 12, project_ids=ids))
        old_after = fixes(_old_brief_flow(db.session, today, 12, project_ids=ids))
        delta = lambda after, before: tuple(a - b for a, b in zip(after, before))
        # This week, the week before, the chart. Once, by its event, in the week before.
        self.assertEqual(delta(new_after, new_before), (0, 1, 1))
        # The old three calls: the legacy branch counts it this week, the event branch the week before.
        self.assertEqual(delta(old_after, old_before), (1, 1, 1))

    def test_brief_flow_needs_two_weeks(self):
        with self.assertRaises(ValueError):
            brief_flow(db.session, date.today(), 1, project_ids=[])

    # -- the page ----------------------------------------------------------------------------------------------

    @staticmethod
    def _normal(html):
        text = html.decode('utf-8', 'replace')
        text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
        text = re.sub(r'<div hidden data-whats-new-src="[^"]*"[^>]*></div>', '', text)      # shown once per session
        text = re.sub(r'<div hidden data-locale-prompt-src="[^"]*"[^>]*></div>', '', text)   # I18N-11: first page of a session
        text = re.sub(r'<aside class="hint-card".*?</aside>', '', text, flags=re.S)         # shown once per session
        return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', text)

    def _render(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True
        self.app.config['CACHE'].clear()
        response = self.client.get('/brief')
        self.assertEqual(response.status_code, 200, response.data[:300])
        return self._normal(response.data)

    def test_page_equals_the_three_call_form_for_admin_and_manager(self):
        import services.metrics_flow_service as flow_module
        for user in (self.admin, self.manager):
            with mock.patch.object(flow_module, 'brief_flow', _old_brief_flow):
                old_html = self._render(user)
            new_html = self._render(user)
            self.assertEqual(new_html, old_html, user.id)
        # The page carries the numbers the comparison is about, and the parked project is out of the scope.
        self.assertIn('secadminTrendData', new_html)
        self.assertIn('new this week', new_html)
        today = date.today()
        scoped = [p.id for p in self.projects if not p.out_of_development]
        expected = _old_brief_flow(db.session, today, 12, project_ids=scoped)
        self.assertIn(f'"closed": {expected["trend"]["datasets"]["closed"]}'.replace(' ', ''),
                      new_html.replace(' ', ''))

    def test_a_developer_has_no_brief(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.dev.id
            sess['_fresh'] = True
        self.assertEqual(self.client.get('/brief').status_code, 403)

    def test_one_flow_statement_and_a_statement_bound_for_one_render(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        self.app.config['CACHE'].clear()
        self.assertEqual(self.client.get('/brief').status_code, 200)        # warm: the caches the bench's p50 runs on
        # A user who never chose a language gets the locale prompt on the first page of a session and the What's new
        # window only on the next one (I18N-11), so a second warm render leaves both session flags set.
        self.assertEqual(self.client.get('/brief').status_code, 200)
        # PERF-02-F4: the brief switches the shared flow cache on, so the render above is served from it. The window
        # is counted once per week-set only when the flow entries are not there: drop the cache for the first count.
        self.app.config['CACHE'].clear()
        self.assertEqual(self.client.get('/brief').status_code, 200)
        self.app.config['CACHE'].clear()
        with sql_counter.statements(db.engine) as cold:
            self.assertEqual(self.client.get('/brief').status_code, 200)
        flow = [s for s in cold if 'n_finding.date >=' in s and 'to_char' in s]
        self.assertEqual(len(flow), 1, 'the brief counts the findings of the window once, not once per week')
        with sql_counter.statements(db.engine) as seen:
            response = self.client.get('/brief')
        self.assertEqual(response.status_code, 200)
        self.assertEqual([s for s in seen if 'n_finding.date >=' in s and 'to_char' in s], [],
                         'a warm render counts nothing: the flow rows come from the shared cache')
        self.assertLessEqual(len(seen), BRIEF_STATEMENT_BOUND, 'statement count of one warm /brief render')


if __name__ == '__main__':
    unittest.main()
