"""PROFILE-02 part 2: the statement budget of the Profile page.

The page opens the identity card and every tab in one request, so its cost is what a person pays each time they
open `/profile/`. The numbers are SELECTs counted inside a real request (`sql_counter`, this thread only):

* `OVERVIEW_SELECT_CEILING` (22): what the Overview and the identity card read (`routes.profile._overview_context`):
  the access lists 7 (PROFILE-01's own), the person's access map 1 (kept for the request, so the feed's link check and
  open work share it), the calendar 1, the counters 1, the first sign-in 1, the feed 1 + one per kind of target (at
  most 4), open work (settings read, findings, review cases, pending approvals 3). The test data has three kinds of
  target (finding, risk acceptance, Project) and measures 21; a scan target is the fourth kind, one more: 22. Part 1 measured up to 16 outside a
  request, where the access map was read twice and the language chosen inside the window; inside a request, with
  the map kept and the language already chosen, it is 21, 22 at worst (organizer decision, 2026-10-25; the plan had said 14, for the
  Overview's own blocks without the access lists).
* `PAGE_SELECT_CEILING`: the whole `GET /profile/`, the overview and everything the layout and the Preferences,
  API tokens and Security panels already read, and (since the 0.9.4 Scorecard tab) the Scorecard's own reads:
  the Project stats and their owners, the snapshot sparklines and the 12-week series, which `get_developer_products`
  and `get_developer_historical_metrics` did for the old `/developer/<id>` page too. The Scorecard shares the
  person's access map with the Overview (`request_project_access_map`), so it is not read twice. The Scorecard's
  statements do not grow with the Projects either (`test_the_scorecard_does_not_grow_with_the_number_of_projects`).

Both ceilings are set to the value measured on 2026-10-25 and are the numbers to change, on purpose and in the open,
when a block starts reading more. The count must not grow with the data: a person with ten times the rows, of the
same kinds, costs the same.
"""
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter  # noqa: E402
from tests.test_profile_02_page import log_row, now_naive, seed_world  # noqa: E402

#: SELECTs the Overview adds, measured inside a request on 2026-10-25: 21 with three kinds of feed target, 22 with four.
OVERVIEW_SELECT_CEILING = 22
#: SELECTs of the whole page, measured inside a request: the ceiling was 35 before the Scorecard tab; 54 on 2026-10-25
#: with it (PROFILE-02 follow-up, 0.9.4: the Scorecard's own reads, see the module docstring; the Overview ceiling
#: above did not move). The Scorecard's part is fixed: it does not grow with the Projects or with the activity rows.
PAGE_SELECT_CEILING = 54


class ProfileBudgetTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('DEFAULT_LOCALE', 'en')
        self.settings.set('SELF_SERVICE_TOKENS_ENABLED', 'true')
        self.world = seed_world(db)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _activity(self, rows):
        """`rows` actions of every kind the feed links to (finding, risk acceptance, project) and of the counters."""
        w = self.world
        dev = w.users['pg-dev']
        targets = (('finding', w.findings['Visible p1 finding'].id), ('risk_acceptance', w.ras['Visible RA'].id),
                   ('product', w.projects['p1'].id), ('finding', w.findings['SECRET-P2-FINDING'].id))
        actions = ('status_change', 'mark_false_positive', 'note_add', 'risk_acceptance_requested', 'issue_create')
        for i in range(rows):
            target_type, target_id = targets[i % len(targets)]
            log_row(self.db, dev, actions[i % len(actions)], when=now_naive() - timedelta(hours=i),
                    target_type=target_type, target_id=str(target_id))

    def _overview_statements(self, uid):
        """SELECTs of the Overview alone, in a fresh request context of its own (its own request-scoped caches)."""
        from flask_babel import get_locale
        from models import User
        from routes.profile import _overview_context
        with self.app.app_context():
            with self.app.test_request_context('/profile/'):
                get_locale()    # a real request has chosen its language before the view runs (one settings read)
                user = self.db.session.get(User, uid)
                user.id, user.email, user.role, user.name, user.last_login     # loaded before the window opens
                with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                    _overview_context(user, user)
            self.db.session.remove()
        self.last_seen = [' '.join(statement.split())[:140] for statement in seen]
        return len(seen)

    def _page_statements(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        client.get('/profile/')      # the first request of a process reads settings the next ones keep
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = client.get('/profile/')
        self.assertEqual(response.status_code, 200)
        self.last_seen = [' '.join(statement.split())[:140] for statement in seen]
        return len(seen)

    def test_the_overview_is_inside_its_ceiling_and_does_not_grow_with_the_data(self):
        self._activity(8)
        self._overview_statements('pg-dev')                  # warm: the settings the Findings query builder reads
        small = self._overview_statements('pg-dev')
        small_seen = self.last_seen
        self._activity(60)
        large = self._overview_statements('pg-dev')
        self.assertEqual(small, large, (small_seen, self.last_seen))
        self.assertLessEqual(large, OVERVIEW_SELECT_CEILING, self.last_seen)
        for uid in ('pg-new', 'pg-admin', 'pg-other'):
            with self.subTest(uid=uid):
                self.assertLessEqual(self._overview_statements(uid), OVERVIEW_SELECT_CEILING, self.last_seen)

    def test_the_whole_page_is_inside_its_ceiling_and_does_not_grow_with_the_data(self):
        self._activity(8)
        small = self._page_statements('pg-dev')
        small_seen = self.last_seen
        self._activity(60)
        large = self._page_statements('pg-dev')
        self.assertEqual(small, large, (small_seen, self.last_seen))
        self.assertLessEqual(large, PAGE_SELECT_CEILING, (large, self.last_seen))
        self.assertLessEqual(self._page_statements('pg-new'), PAGE_SELECT_CEILING, self.last_seen)

    def test_the_scorecard_does_not_grow_with_the_number_of_projects(self):
        """The Scorecard tab reads the person's Projects in grouped statements: three more Projects, same count."""
        from models.native import NativeProject, NativeProjectMember
        small = self._page_statements('pg-dev')
        small_seen = self.last_seen
        for n in range(3):
            project = NativeProject(name='pg-extra-%d' % n, prod_type_id=self.world.projects['p1'].prod_type_id)
            self.db.session.add(project)
            self.db.session.flush()
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id='pg-dev', access_level='developer'))
        self.db.session.commit()
        large = self._page_statements('pg-dev')
        self.assertEqual(small, large, (small_seen, self.last_seen))


if __name__ == '__main__':
    unittest.main()
