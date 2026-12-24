"""PROFILE-02 part 1: `services/profile_metrics_service` (calendar, counters, first sign-in, last actions).

PostgreSQL (`pg_support`), the real app, audit rows written by `build_audit_entry` with the three kinds of actor
(human, system, API token) so that "only this person's human rows count" is checked on the rows the application
really writes. What is pinned:

* each counter counts exactly the actions the plan maps to it, and nothing else (the look-alike actions the route
  layer writes next to them are in the data);
* a system row, a token row and another person's row never count, in any of the four readers;
* sign-ins, sign-outs and the person's own preference changes are in neither the calendar nor the feed, and the
  first sign-in is read from `login` rows alone;
* the days are cut in the instance zone (Europe/Istanbul, UTC+3), and the 30-day, 90-day and calendar windows start
  at local midnight: the edge second is in, the second before it is out;
* the feed returns structured rows, never `detail`, with a link only to what the viewer may open;
* the number of statements is fixed: the same for a person with two actions and for one with forty.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter  # noqa: E402

UTC = timezone.utc
ISTANBUL = timezone(timedelta(hours=3))     # fixed offset on purpose: independent of the service's zone database
#: Sunday 2026-10-25 12:00 UTC = 15:00 in Istanbul; the local date is 2026-10-25.
NOW = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)


def local(year, month, day, hour=0, minute=0, second=0):
    """An Istanbul wall-clock time as the naive UTC value the database keeps."""
    return datetime(year, month, day, hour, minute, second, tzinfo=ISTANBUL).astimezone(UTC).replace(tzinfo=None)


class ProfileMetricsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        db.create_all()
        self.users = {}
        for uid, role in (('pm-me', 'user'), ('pm-other', 'user'), ('pm-admin', 'admin')):
            user = User(uid, f'Person {uid}', f'{uid}@example.invalid')
            user.role = role
            db.session.add(user)
            self.users[uid] = user
        db.session.commit()
        self.me = self.users['pm-me']
        self.environment_ids = {}

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------------------------------------------

    def _log(self, action, when, actor='human', who=None, target_type=None, target_id=None, detail='free text'):
        """One audit row, written the way the application writes it, at `when` (naive UTC)."""
        from utils.audit import api_token_actor, build_audit_entry, human_actor, system_actor
        if actor == 'human':
            principal = human_actor(who or self.me)
        elif actor == 'system':
            principal = system_actor('A scheduled job')
        else:
            principal = api_token_actor(SimpleNamespace(id=7, name='ci', token_prefix='sec_live_ab'))
        entry = build_audit_entry(action, target_type=target_type, target_id=target_id, detail=detail, actor=principal)
        entry.timestamp = when
        self.db.session.add(entry)
        self.db.session.commit()
        return entry

    def _recent(self):
        return NOW.astimezone(UTC).replace(tzinfo=None) - timedelta(days=1)

    # -- counters ----------------------------------------------------------------------------------------------

    #: What each counter must read, written out again here rather than imported: a change to the mapping has to
    #: be a change to this test too.
    EXPECTED = {
        'triage': 1,
        'false_positive': 2,
        'ra_requested': 2,
        'ra_approved': 1,
        'ra_rejected': 1,
        'notes': 1,
        'issues': 1,
        'scans': 1,
    }
    MAPPED = ('status_change', 'mark_false_positive', 'ai_false_positive_applied', 'risk_acceptance_requested',
              'risk_acceptance_revision_proposed', 'risk_acceptance_approved', 'risk_acceptance_rejected',
              'note_add', 'issue_create', 'manual_scan_enqueued')
    #: Real actions written next to the mapped ones (or by the same flows) that are not the person's decision.
    LOOK_ALIKES = ('classify_finding', 'edit_finding', 'edit_native_finding', 'note_edit', 'note_delete',
                   'bulk_risk_acceptance', 'create_ra_bundle', 'issue_create_bulk_queued', 'issue_link_recovered',
                   'issue_link_replaced', 'scheduled_scan_enqueued', 'api_manual_scan_triggered',
                   'ai_false_positive_auto_applied', 'login', 'logout', 'user_locale_change')

    def _seed_counted(self, when):
        for action in self.MAPPED + self.LOOK_ALIKES:
            self._log(action, when)

    def test_each_counter_counts_exactly_its_mapped_actions(self):
        from services.profile_metrics_service import CONTRIBUTION_COUNTERS, contribution_counters
        self._seed_counted(self._recent())
        result = contribution_counters(self.me, now=NOW)
        self.assertEqual({k: v['d30'] for k, v in result['counters'].items()}, self.EXPECTED)
        self.assertEqual({k: v['d90'] for k, v in result['counters'].items()}, self.EXPECTED)
        self.assertEqual(set(result['counters']), set(CONTRIBUTION_COUNTERS))

    def test_a_person_with_nothing_has_zeros_for_every_counter(self):
        from services.profile_metrics_service import contribution_counters
        result = contribution_counters(self.users['pm-other'], now=NOW)
        self.assertEqual(set(result['counters']), set(self.EXPECTED))
        self.assertTrue(all(v == {'d30': 0, 'd90': 0} for v in result['counters'].values()))

    def test_system_token_and_other_peoples_rows_never_count(self):
        from services.profile_metrics_service import (activity_calendar, contribution_counters, first_sign_in,
                                                      recent_actions)
        when = self._recent()
        self._seed_counted(when)
        before = (contribution_counters(self.me, now=NOW), activity_calendar(self.me, now=NOW)['total'],
                  len(recent_actions(self.me)), first_sign_in(self.me))
        for action in self.MAPPED + ('login',):
            self._log(action, when, actor='system')
            self._log(action, when, actor='token')
            self._log(action, when, who=self.users['pm-other'])
            self._log(action, when, who=self.users['pm-admin'])
        after = (contribution_counters(self.me, now=NOW), activity_calendar(self.me, now=NOW)['total'],
                 len(recent_actions(self.me)), first_sign_in(self.me))
        self.assertEqual(before, after)
        # And the rows really are there, only without a person on them.
        from models.dashboard import AuditLog
        self.assertEqual(self.db.session.query(AuditLog).filter(AuditLog.user_id.is_(None)).count(),
                         2 * (len(self.MAPPED) + 1))

    def test_windows_start_at_local_midnight_and_include_today(self):
        from services.profile_metrics_service import contribution_counters
        # Today is 2026-10-25 (Istanbul). 30 days = today and the 29 before it: from 2026-09-26 00:00 (+03:00).
        # 90 days: from 2026-07-28 00:00 (+03:00).
        edge_30, edge_90 = local(2026, 9, 26), local(2026, 7, 28)
        second = timedelta(seconds=1)
        for when in (edge_30, edge_30 - second, edge_90, edge_90 - second, local(2026, 10, 25, 14, 59)):
            self._log('note_add', when)
        notes = contribution_counters(self.me, now=NOW)['counters']['notes']
        # d30: the edge second and today's note; the second before the edge is only in the 90-day window.
        self.assertEqual(notes['d30'], 2)
        # d90: the 30-day edge, its previous second, the 90-day edge and today; the second before that is out.
        self.assertEqual(notes['d90'], 4)
        windows = contribution_counters(self.me, now=NOW)['windows']
        self.assertEqual((windows['d30'].isoformat(), windows['d90'].isoformat()), ('2026-09-26', '2026-07-28'))

    def test_the_window_follows_the_local_date_not_the_utc_date(self):
        from services.profile_metrics_service import contribution_counters
        # 22:30 UTC on the 25th is already the 26th in Istanbul: with now at that instant, "today" is the 26th,
        # so the 30-day window starts on 2026-09-27, and a note at 2026-09-26 12:00 is out of it.
        late = datetime(2026, 10, 25, 22, 30, tzinfo=UTC)
        self._log('note_add', local(2026, 9, 26, 12))
        self._log('note_add', local(2026, 9, 27, 0, 0, 1))
        notes = contribution_counters(self.me, now=late)['counters']['notes']
        self.assertEqual((notes['d30'], notes['d90']), (1, 2))

    # -- calendar ----------------------------------------------------------------------------------------------

    def test_days_are_cut_in_the_instance_zone(self):
        from services.profile_metrics_service import activity_calendar
        from datetime import date
        # 20:59:59 UTC is 23:59:59 on the 24th in Istanbul; one second later it is the 25th.
        self._log('note_add', datetime(2026, 10, 24, 20, 59, 59))
        self._log('note_add', datetime(2026, 10, 24, 21, 0, 0))
        self._log('note_add', datetime(2026, 10, 24, 21, 30, 0))
        calendar = activity_calendar(self.me, now=NOW)
        self.assertEqual(calendar['days'], {date(2026, 10, 24): 1, date(2026, 10, 25): 2})
        self.assertEqual((calendar['total'], calendar['active_days']), (3, 2))
        self.assertEqual(calendar['busiest'], {'date': date(2026, 10, 25), 'count': 2})
        self.assertEqual(calendar['tz'], 'Europe/Istanbul')

    def test_grid_is_53_monday_first_weeks_ending_with_this_week(self):
        from services.profile_metrics_service import activity_calendar
        from datetime import date
        calendar = activity_calendar(self.me, now=NOW)
        weeks = calendar['weeks']
        self.assertEqual(len(weeks), 53)
        self.assertTrue(all(len(week) == 7 for week in weeks))
        self.assertEqual(weeks[0][0]['date'].weekday(), 0)
        self.assertEqual(weeks[0][0]['date'], date(2025, 10, 20))     # 52 weeks before Monday 2026-10-19
        self.assertEqual(calendar['since'], date(2025, 10, 20))
        self.assertEqual(calendar['until'], date(2026, 10, 25))
        self.assertEqual(weeks[-1][0]['date'], date(2026, 10, 19))
        self.assertEqual(weeks[-1][6]['date'], date(2026, 10, 25))     # today is the Sunday
        self.assertFalse(any(cell['future'] for week in weeks for cell in week))
        # An earlier "now" in the same week has a future tail.
        wednesday = activity_calendar(self.me, now=datetime(2026, 10, 21, 9, 0, tzinfo=UTC))
        self.assertEqual([c['future'] for c in wednesday['weeks'][-1]], [False, False, False, True, True, True, True])
        # Empty: every cell level 0, no busiest day.
        self.assertIsNone(calendar['busiest'])
        self.assertEqual({cell['level'] for week in weeks for cell in week}, {0})

    def test_calendar_starts_at_local_midnight_of_the_first_monday(self):
        from services.profile_metrics_service import activity_calendar
        from datetime import date
        edge = local(2025, 10, 20)
        self._log('note_add', edge - timedelta(seconds=1))
        self._log('note_add', edge)
        self.assertEqual(activity_calendar(self.me, now=NOW)['days'], {date(2025, 10, 20): 1})

    def test_levels_follow_the_quartiles_of_the_busy_days(self):
        from services.profile_metrics_service import activity_calendar
        from datetime import date
        counts = {1: 1, 2: 2, 3: 3, 4: 4, 5: 8, 6: 9, 7: 20, 8: 40}
        for day, n in counts.items():
            for _ in range(n):
                self._log('note_add', local(2026, 10, day, 10))
        calendar = activity_calendar(self.me, now=NOW)
        self.assertEqual(calendar['thresholds'], (2, 4, 9))
        by_date = {cell['date']: cell for week in calendar['weeks'] for cell in week}
        self.assertEqual([by_date[date(2026, 10, d)]['level'] for d in range(1, 9)], [1, 1, 2, 2, 3, 3, 4, 4])
        self.assertEqual(by_date[date(2026, 10, 9)]['level'], 0)
        self.assertEqual(calendar['busiest'], {'date': date(2026, 10, 8), 'count': 40})

    def test_noise_actions_are_not_in_the_calendar_or_the_feed(self):
        from services.profile_metrics_service import NOISE_ACTIONS, activity_calendar, recent_actions
        self.assertEqual(set(NOISE_ACTIONS), {'login', 'logout', 'login_blocked', 'user_locale_change',
                                              'user_hint_preferences_change', 'notification_pref_changed',
                                              'profile_viewed'})
        when = self._recent()
        for action in NOISE_ACTIONS:
            self._log(action, when)
        self.assertEqual(activity_calendar(self.me, now=NOW)['total'], 0)
        self.assertEqual(recent_actions(self.me), [])
        self._log('note_add', when)
        self.assertEqual(activity_calendar(self.me, now=NOW)['total'], 1)
        self.assertEqual([row['action'] for row in recent_actions(self.me)], ['note_add'])

    # -- first sign-in -----------------------------------------------------------------------------------------

    def test_first_sign_in_is_the_earliest_login_of_this_person(self):
        from services.profile_metrics_service import first_sign_in
        self.assertIsNone(first_sign_in(self.me))
        self._log('note_add', datetime(2025, 1, 1))                                    # not a sign-in
        self._log('login', datetime(2026, 3, 2, 8, 0), who=self.users['pm-other'])      # someone else's
        self._log('login', datetime(2026, 3, 2, 8, 0), actor='system')
        self._log('login', datetime(2026, 5, 9, 7, 30))
        self._log('login', datetime(2026, 4, 1, 6, 15))
        first = first_sign_in(self.me)
        self.assertEqual(first, datetime(2026, 4, 1, 6, 15, tzinfo=UTC))
        self.assertIsNotNone(first.tzinfo)

    # -- the last actions --------------------------------------------------------------------------------------

    def _tree(self, name):
        """A Product, a Project, an Environment, a Test and one finding; returns (project, finding)."""
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
        s = self.db.session
        portfolio = NativeProduct(name=f'{name}-portfolio')
        s.add(portfolio)
        s.flush()
        project = NativeProject(name=f'{name}-project', prod_type_id=portfolio.id)
        s.add(project)
        s.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        s.add(env)
        s.flush()
        test = NativeTest(environment_id=env.id, title='t', scan_date=NOW.date())
        s.add(test)
        s.flush()
        finding = NativeFinding(test_id=test.id, title=f'{name} finding', severity='High', active=True,
                                false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                                date=NOW.date())
        s.add(finding)
        s.commit()
        self.environment_ids[project.id] = env.id
        return project, finding

    def test_feed_is_newest_first_capped_and_never_carries_detail(self):
        from services.profile_metrics_service import RECENT_LIMIT, recent_actions
        base = datetime(2026, 10, 1, 8, 0)
        for i in range(RECENT_LIMIT + 5):
            self._log('note_add', base + timedelta(hours=i), detail=f'a private reason {i}')
        rows = recent_actions(self.me)
        self.assertEqual(len(rows), RECENT_LIMIT)
        self.assertEqual(rows[0]['at'], (base + timedelta(hours=RECENT_LIMIT + 4)).replace(tzinfo=UTC))
        self.assertEqual([r['at'] for r in rows], sorted((r['at'] for r in rows), reverse=True))
        self.assertTrue(all('detail' not in row for row in rows))
        self.assertNotIn('private reason', repr(rows))
        self.assertEqual({row['family'] for row in rows}, {'note'})

    def test_feed_links_only_what_the_viewer_may_open(self):
        from models.native import (NativeProjectMember, NativeRiskAcceptance, NativeRiskAcceptanceFinding)
        from models.manual_scan import ManualScanJob
        from services.profile_metrics_service import recent_actions
        mine, my_finding = self._tree('mine')
        secret, secret_finding = self._tree('secret')
        s = self.db.session
        s.add(NativeProjectMember(product_id=mine.id, user_id='pm-me', access_level='developer'))
        ra_mine = NativeRiskAcceptance(name='RA of mine', status='pending')
        ra_secret = NativeRiskAcceptance(name='RA of theirs', status='pending')
        s.add_all([ra_mine, ra_secret])
        s.flush()
        s.add_all([NativeRiskAcceptanceFinding(risk_acceptance_id=ra_mine.id, finding_id=my_finding.id),
                   NativeRiskAcceptanceFinding(risk_acceptance_id=ra_secret.id, finding_id=secret_finding.id)])
        job_mine = ManualScanJob(environment_id=self.environment_ids[mine.id], project_id=mine.id, status='queued')
        job_secret = ManualScanJob(environment_id=self.environment_ids[secret.id], project_id=secret.id,
                                   status='queued')
        s.add_all([job_mine, job_secret])
        s.commit()
        rows = [
            ('note_add', 'finding', my_finding.id),
            ('note_add', 'finding', secret_finding.id),
            ('note_add', 'finding', 987654),
            ('risk_acceptance_requested', 'risk_acceptance', ra_mine.id),
            ('risk_acceptance_requested', 'risk_acceptance', ra_secret.id),
            ('manual_scan_enqueued', 'manual_scan_job', job_mine.id),
            ('manual_scan_enqueued', 'manual_scan_job', job_secret.id),
            ('bulk_action', 'product', mine.id),
            ('bulk_action', 'product', secret.id),
            ('edit_native_finding', None, None),
            ('note_add', 'finding', 'not-a-number'),
        ]
        for i, (action, target_type, target_id) in enumerate(rows):
            self._log(action, datetime(2026, 10, 1, 8, i), target_type=target_type, target_id=target_id)
        feed = {(r['target_type'], r['target_id']): r['target'] for r in recent_actions(self.me)}

        def state(target_type, target_id):
            return feed[(target_type, str(target_id))]['state']

        # The person themself: a developer on `mine` only.
        self.assertEqual(state('finding', my_finding.id), 'ok')
        self.assertEqual(feed[('finding', str(my_finding.id))]['label'], 'mine finding')
        self.assertEqual(feed[('finding', str(my_finding.id))]['project_id'], mine.id)
        self.assertEqual(state('finding', secret_finding.id), 'no_access')
        target = feed[('finding', str(secret_finding.id))]
        self.assertEqual((target['label'], target['id'], target['kind']), (None, None, None))
        self.assertEqual(state('finding', 987654), 'deleted')
        self.assertEqual(state('risk_acceptance', ra_mine.id), 'ok')
        self.assertEqual(state('risk_acceptance', ra_secret.id), 'no_access')
        self.assertEqual(state('manual_scan_job', job_mine.id), 'ok')
        self.assertIsNone(feed[('manual_scan_job', str(job_mine.id))]['label'])
        self.assertEqual(state('manual_scan_job', job_secret.id), 'no_access')
        self.assertEqual(state('product', mine.id), 'ok')
        self.assertEqual(feed[('product', str(mine.id))]['label'], 'mine-project')
        self.assertEqual(state('product', secret.id), 'no_access')
        self.assertEqual(feed[(None, None)]['state'], 'none')
        self.assertEqual(state('finding', 'not-a-number'), 'none')
        # An administrator looking at the same person's feed sees what the administrator may open: everything.
        admin_feed = {(r['target_type'], r['target_id']): r['target']
                      for r in recent_actions(self.me, viewer=self.users['pm-admin'])}
        self.assertEqual(admin_feed[('finding', str(secret_finding.id))]['state'], 'ok')
        self.assertEqual(admin_feed[('risk_acceptance', str(ra_secret.id))]['label'], 'RA of theirs')
        # A person with no grant at all, looking at the feed, is told nothing about either Project.
        stranger_feed = {(r['target_type'], r['target_id']): r['target']
                         for r in recent_actions(self.me, viewer=self.users['pm-other'])}
        self.assertEqual({t['state'] for key, t in stranger_feed.items() if key[0] in ('finding', 'product',
                                                                                      'risk_acceptance',
                                                                                      'manual_scan_job')
                          and t['state'] not in ('deleted', 'none')}, {'no_access'})

    # -- cost --------------------------------------------------------------------------------------------------

    def test_the_number_of_statements_does_not_grow_with_the_data(self):
        from models.native import NativeProjectMember
        from services.profile_metrics_service import (activity_calendar, contribution_counters, first_sign_in,
                                                      recent_actions)
        project, finding = self._tree('cost')
        self.db.session.add(NativeProjectMember(product_id=project.id, user_id='pm-me', access_level='developer'))
        self.db.session.commit()

        def run():
            self.db.session.expire_all()
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                activity_calendar(self.me, now=NOW)
                contribution_counters(self.me, now=NOW)
                first_sign_in(self.me)
                recent_actions(self.me)
            return len(seen)

        for i, (action, target_type, target_id) in enumerate((('note_add', 'finding', finding.id),
                                                              ('bulk_action', 'product', project.id))):
            self._log(action, datetime(2026, 10, 20, 8, i), target_type=target_type, target_id=target_id)
        small = run()
        for i in range(40):
            self._log(('note_add', 'status_change', 'issue_create', 'mark_false_positive')[i % 4],
                      datetime(2026, 9, 1, 8) + timedelta(hours=i), target_type='finding', target_id=finding.id)
            self._log('login', datetime(2026, 9, 1, 7) + timedelta(hours=i))
        large = run()
        self.assertEqual(small, large)
        # calendar 1, counters 1, first sign-in 1, feed 1 + one per kind of target (2 here) + the access map 1.
        self.assertLessEqual(large, 1 + 1 + 1 + (1 + 4 + 1))


if __name__ == '__main__':
    unittest.main()
