"""SELECTOR-STD-01 P0: `services/scope_options_service.py`.

One answer to "which Products, Projects and Environments may this person pick for this action" (view, scan, manage,
grant, token), each class reading the decision that already governs the write. The world is
`tests/scope_options_world.py`.

- Per action class and role: exactly the ids the delegated decision allows; `[]` is none (never "no restriction") and
  `unrestricted` is True only for the roles the decision itself frees.
- `accepts` takes an int or a posted string and nothing else; `require_offered` answers 403 for a real id outside the
  set and 404 for an unknown or malformed one, and reads the database only on a refusal.
- The scan class and the route's `_runnable_environments` return the same Environments for every role (P5 will make
  the route call the service; until then this keeps the two from drifting).
- The statements per call are bounded, and do not grow with the number of Projects.
"""
import os
import unittest

from tests import pg_support, sql_counter
from tests.scope_options_world import build

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

# Ceilings on the statements one call sends (any kind), per (action, kind, role group), set to the most measured on the
# VM (2026-10-25). `staff` is admin or sec_admin; `member` is everyone else, a manager and a person with no grant included.
CEILINGS = {
    ('view', 'project', 'staff'): 1,
    ('view', 'project', 'member'): 2,
    ('manage', 'project', 'staff'): 1,
    ('manage', 'project', 'member'): 2,
    ('manage', 'product', 'staff'): 2,
    ('manage', 'product', 'member'): 5,
    ('grant', 'project', 'staff'): 2,
    ('grant', 'project', 'member'): 5,
    ('token', 'project', 'staff'): 2,
    ('token', 'project', 'member'): 6,
    ('scan', 'environment', 'staff'): 4,
    ('scan', 'environment', 'member'): 5,
}


class ScopeOptionsBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._close)
        from models import db
        self.db = db
        self.w = build(db)

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    def user(self, uid):
        from models import User
        return self.db.session.get(User, uid)

    def options(self, uid, action, **kwargs):
        from services.scope_options_service import options_for
        return options_for(self.user(uid), action, **kwargs)

    def p(self, *keys):
        return {self.w.ids.projects[key] for key in keys}

    def prod(self, *keys):
        return {self.w.ids.products[key] for key in keys}

    def env(self, *keys):
        return {self.w.ids.environments[key] for key in keys}

    def assert_ids(self, options, *, products=None, projects=None, environments=None):
        if products is not None:
            self.assertEqual(set(options.ids('product')), products, 'products')
        if projects is not None:
            self.assertEqual(set(options.ids('project')), projects, 'projects')
        if environments is not None:
            self.assertEqual(set(options.ids('environment')), environments, 'environments')


class ActionClassTests(ScopeOptionsBase):

    def test_view_follows_the_grant_family_and_frees_the_readers(self):
        every = self.p('a1', 'a2', 'b1', 'b2')
        for uid in ('admin', 'sec_admin', 'manager'):
            options = self.options(uid, 'view')
            self.assert_ids(options, projects=every, products=self.prod('alpha', 'beta'))
            self.assertTrue(options.unrestricted, uid)
        for uid, projects, products in (('po', self.p('a1', 'b1', 'b2'), self.prod('alpha', 'beta')),
                                        ('dev', self.p('a2'), self.prod('alpha')),
                                        ('viewer', self.p('a1'), self.prod('alpha'))):
            options = self.options(uid, 'view')
            self.assert_ids(options, projects=projects, products=products)
            self.assertFalse(options.unrestricted, uid)
        for uid in ('nobody', 'gone'):
            options = self.options(uid, 'view')
            self.assert_ids(options, projects=set(), products=set())
            self.assertTrue(options.empty)
            self.assertFalse(options.unrestricted, 'an empty list is none, not no restriction')

    def test_view_is_ordered_by_product_then_project_and_carries_the_product(self):
        options = self.options('admin', 'view')
        self.assertEqual([(row.name, row.product_name) for row in options.projects],
                         [('alpha-api', 'alpha'), ('alpha-web', 'alpha'), ('beta-core', 'beta'), ('beta-edge', 'beta')])
        self.assertEqual([row.name for row in options.products], ['alpha', 'beta'])

    def test_manage_is_maintainer_and_above_by_default(self):
        for uid in ('admin', 'sec_admin'):
            options = self.options(uid, 'manage')
            self.assert_ids(options, projects=self.p('a1', 'a2', 'b1', 'b2'))
            self.assertTrue(options.unrestricted)
        self.assert_ids(self.options('po', 'manage'), projects=self.p('a1', 'b1', 'b2'))
        self.assert_ids(self.options('maint', 'manage'), projects=self.p('a1'))
        for uid in ('dev', 'viewer', 'nobody', 'manager', 'gone'):
            options = self.options(uid, 'manage')
            self.assertTrue(options.empty, uid)
            self.assertFalse(options.unrestricted, uid)

    def test_manage_takes_a_level(self):
        self.assert_ids(self.options('dev', 'manage', level='developer'), projects=self.p('a2'))
        self.assert_ids(self.options('maint', 'manage', level='owner'), projects=set())
        self.assert_ids(self.options('po', 'manage', level='owner'), projects=self.p('a1', 'b1', 'b2'))
        self.assert_ids(self.options('viewer', 'manage', level='viewer'), projects=self.p('a1'))

    def test_manage_product_is_the_product_grant_at_the_level(self):
        options = self.options('admin', 'manage', kind='product')
        self.assert_ids(options, products=self.prod('alpha', 'beta', 'gamma'))
        self.assertEqual(options.total, 3)
        self.assert_ids(self.options('po', 'manage', kind='product'), products=self.prod('beta'))
        # A Project grant is not a Product grant: the maintainer of alpha-api manages no Product as a whole.
        self.assertTrue(self.options('maint', 'manage', kind='product').empty)
        self.assertTrue(self.options('manager', 'manage', kind='product').empty)

    def test_grant_is_owner_level_targets_and_independent_for_products(self):
        options = self.options('admin', 'grant')
        self.assert_ids(options, projects=self.p('a1', 'a2', 'b1', 'b2'), products=self.prod('alpha', 'beta', 'gamma'))
        self.assertTrue(options.unrestricted)
        options = self.options('po', 'grant')
        # owner of alpha-api (Project) and of beta (Product, so its Projects): a Product is a target only where granted.
        self.assert_ids(options, projects=self.p('a1', 'b1', 'b2'), products=self.prod('beta'))
        self.assertFalse(options.unrestricted)
        for uid in ('maint', 'dev', 'viewer', 'nobody', 'manager', 'gone'):
            options = self.options(uid, 'grant')
            self.assert_ids(options, projects=set(), products=set())
            self.assertFalse(options.unrestricted, uid)

    def test_grant_agrees_with_may_grant_team_access_on_every_id(self):
        from services.access_service import may_grant_team_access
        for uid in self.w.users:
            user, options = self.user(uid), self.options(uid, 'grant')
            for key, pid in self.w.ids.projects.items():
                self.assertEqual(options.accepts('project', pid),
                                 may_grant_team_access(user, 'viewer', project_id=pid), (uid, key))
            for key, pid in self.w.ids.products.items():
                self.assertEqual(options.accepts('product', pid),
                                 may_grant_team_access(user, 'viewer', product_id=pid), (uid, key))

    def test_token_is_staff_everything_else_what_check_target_accepts(self):
        for uid in ('admin', 'sec_admin'):
            options = self.options(uid, 'token')
            self.assert_ids(options, projects=self.p('a1', 'a2', 'b1', 'b2'),
                            products=self.prod('alpha', 'beta', 'gamma'))
            self.assertTrue(options.unrestricted)
        options = self.options('po', 'token')
        self.assert_ids(options, projects=self.p('a1', 'b1', 'b2'), products=self.prod('beta'))
        self.assertFalse(options.unrestricted)
        self.assert_ids(self.options('dev', 'token'), projects=self.p('a2'), products=set())
        self.assert_ids(self.options('maint', 'token'), projects=self.p('a1'), products=set())
        for uid in ('viewer', 'nobody', 'manager', 'gone'):
            self.assertTrue(self.options(uid, 'token').empty, uid)

    def test_token_agrees_with_check_target_on_every_id(self):
        from services.self_service_token_service import SelfServiceRefusal, check_target
        for uid in ('po', 'maint', 'dev', 'viewer', 'nobody', 'manager', 'gone'):
            user, options = self.user(uid), self.options(uid, 'token')
            for key, pid in self.w.ids.projects.items():
                try:
                    check_target(user, project_id=pid)
                    allowed = True
                except SelfServiceRefusal:
                    allowed = False
                self.assertEqual(options.accepts('project', pid), allowed, (uid, key))
            for key, pid in self.w.ids.products.items():
                try:
                    check_target(user, portfolio_id=pid)
                    allowed = True
                except SelfServiceRefusal:
                    allowed = False
                self.assertEqual(options.accepts('product', pid), allowed, (uid, key))

    def test_scan_offers_runnable_environments_at_the_start_levels(self):
        options = self.options('admin', 'scan', kind='environment')
        # the archived Environment and the one without a repository address are never offered
        self.assert_ids(options, environments=self.env('ea1', 'ea2', 'eb1', 'eb2'),
                        projects=self.p('a1', 'a2', 'b1', 'b2'), products=self.prod('alpha', 'beta'))
        self.assertTrue(options.unrestricted)
        self.assertTrue(self.options('sec_admin', 'scan', kind='environment').unrestricted)
        self.assert_ids(self.options('po', 'scan', kind='environment'),
                        environments=self.env('ea1', 'eb1', 'eb2'), projects=self.p('a1', 'b1', 'b2'))
        self.assert_ids(self.options('maint', 'scan', kind='environment'), environments=self.env('ea1'))
        # MS-RUN-DEV-01: a developer starts a scan
        self.assert_ids(self.options('dev', 'scan', kind='environment'), environments=self.env('ea2'))
        for uid in ('viewer', 'nobody', 'manager', 'gone'):
            options = self.options(uid, 'scan', kind='environment')
            self.assertTrue(options.empty, uid)
            self.assertFalse(options.unrestricted, uid)

    def test_scan_for_a_schedule_asks_maintainer(self):
        self.assert_ids(self.options('dev', 'scan', kind='environment', level='maintainer'), environments=set())
        self.assert_ids(self.options('maint', 'scan', kind='environment', level='maintainer'),
                        environments=self.env('ea1'))
        with self.assertRaises(ValueError):
            self.options('admin', 'scan', level='viewer')      # a scan never goes below the start level

    def test_scan_leaves_out_an_excluded_project(self):
        from services.settings_service import SettingsService
        SettingsService().set('EXCLUDED_TYPES', 'beta')
        self.assert_ids(self.options('admin', 'scan', kind='environment'),
                        environments=self.env('ea1', 'ea2'), projects=self.p('a1', 'a2'), products=self.prod('alpha'))
        self.assert_ids(self.options('po', 'scan', kind='environment'), environments=self.env('ea1'))
        SettingsService().set('INCLUDED_PROJECTS', 'beta-core')
        self.assert_ids(self.options('admin', 'scan', kind='environment'),
                        environments=self.env('ea1', 'ea2', 'eb1'))

    def test_scan_is_the_same_list_the_route_builds(self):
        from flask_login import login_user
        from routes.manual_scans import MAINTAINER_LEVELS, _runnable_environments
        from services.settings_service import SettingsService
        for excluded in ('', 'beta'):
            SettingsService().set('EXCLUDED_TYPES', excluded)
            for uid in self.w.users:
                for level, levels in ((None, None), ('maintainer', MAINTAINER_LEVELS)):
                    with self.app.test_request_context('/'):
                        login_user(self.user(uid))
                        rows = _runnable_environments() if levels is None else _runnable_environments(levels=levels)
                    route_ids = {row['id'] for row in rows}
                    route_projects = {row['project_id'] for row in rows}
                    options = self.options(uid, 'scan', kind='environment', level=level)
                    self.assertEqual(set(options.ids('environment')), route_ids, (uid, level, excluded))
                    self.assertEqual(set(options.ids('project')), route_projects, (uid, level, excluded))

    def test_unauthenticated_gets_nothing_for_every_class(self):
        from flask_login import AnonymousUserMixin
        from services.scope_options_service import ACTIONS, options_for
        for action in ACTIONS:
            options = options_for(AnonymousUserMixin(), action)
            self.assertTrue(options.empty, action)
            self.assertFalse(options.unrestricted, action)
            self.assertTrue(options_for(None, action).empty, action)


class NarrowingAndArgumentsTests(ScopeOptionsBase):

    def test_a_product_narrows_the_projects(self):
        options = self.options('admin', 'view', product_id=self.w.ids.products['beta'])
        self.assert_ids(options, projects=self.p('b1', 'b2'), products=self.prod('beta'))
        options = self.options('po', 'token', product_id=self.w.ids.products['alpha'])
        self.assert_ids(options, projects=self.p('a1'), products=set())
        self.assert_ids(self.options('admin', 'grant', product_id=self.w.ids.products['gamma']),
                        projects=set(), products=self.prod('gamma'))

    def test_an_environment_picker_lists_one_projects_environments_when_it_is_offered(self):
        a1 = self.w.ids.projects['a1']
        options = self.options('admin', 'view', kind='environment', project_id=a1)
        self.assert_ids(options, environments=self.env('ea1', 'eold', 'enouri'))
        self.assertEqual(options.total, 3)
        self.assertEqual({row.project_id for row in options.environments}, {a1})
        # a Project the person is not offered yields no Environment, however it is asked
        self.assertTrue(self.options('dev', 'view', kind='environment', project_id=a1).empty)
        self.assertTrue(self.options('maint', 'manage', kind='environment', project_id=self.w.ids.projects['a2']).empty)
        self.assert_ids(self.options('maint', 'manage', kind='environment', project_id=a1),
                        environments=self.env('ea1', 'eold', 'enouri'))

    def test_total_counts_the_pickers_own_kind(self):
        self.assertEqual(self.options('admin', 'view', kind='project').total, 4)
        self.assertEqual(self.options('admin', 'view', kind='product').total, 2)
        self.assertEqual(self.options('admin', 'grant', kind='product').total, 3)

    def test_bad_arguments_are_refused(self):
        from services.scope_options_service import options_for
        user = self.user('admin')
        for kwargs in ({'action': 'delete'}, {'action': 'view', 'kind': 'team'},
                       {'action': 'view', 'level': 'owner'}, {'action': 'grant', 'level': 'owner'},
                       {'action': 'manage', 'level': 'boss'}, {'action': 'view', 'kind': 'environment'}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                options_for(user, **kwargs)
        self.assertTrue(self.options('admin', 'scan', kind='environment').total > 0)   # scan needs no project_id


class AcceptsAndRequireOfferedTests(ScopeOptionsBase):

    def test_accepts_takes_ints_and_digit_strings_only(self):
        options = self.options('po', 'view')
        a1, a2 = self.w.ids.projects['a1'], self.w.ids.projects['a2']
        self.assertTrue(options.accepts('project', a1))
        self.assertTrue(options.accepts('project', str(a1)))
        self.assertTrue(options.accepts('project', f' {a1} '))
        self.assertFalse(options.accepts('project', a2))
        for bad in (None, '', 'abc', '1.0', '-1', '+1', True, 0, -1, 2 ** 40, 1.0, [a1], str(a1) + 'x'):
            self.assertFalse(options.accepts('project', bad), repr(bad))
        # a Product id is not a Project id
        self.assertFalse(options.accepts('environment', a1))
        with self.assertRaises(ValueError):
            options.accepts('team', a1)

    def test_an_empty_set_accepts_nothing(self):
        options = self.options('nobody', 'view')
        for kind in ('product', 'project', 'environment'):
            for pid in range(0, 30):
                self.assertFalse(options.accepts(kind, pid))

    def test_require_offered_returns_the_id_or_aborts(self):
        from werkzeug.exceptions import Forbidden, NotFound
        from services.scope_options_service import require_offered
        options = self.options('po', 'manage')
        a1, a2 = self.w.ids.projects['a1'], self.w.ids.projects['a2']
        self.assertEqual(require_offered(options, 'project', str(a1)), a1)
        with self.assertRaises(Forbidden):
            require_offered(options, 'project', a2)                        # exists, outside the set
        with self.assertRaises(Forbidden):
            require_offered(options, 'product', self.w.ids.products['gamma'])
        for unknown in (999999, '999999', 'x', '', None, 2 ** 40, 0, -3):
            with self.assertRaises(NotFound, msg=repr(unknown)):
                require_offered(options, 'project', unknown)
        with self.assertRaises(NotFound):
            require_offered(self.options('nobody', 'manage'), 'environment', 424242)
        with self.assertRaises(Forbidden):
            require_offered(self.options('nobody', 'manage'), 'environment', self.w.ids.environments['ea1'])

    def test_require_offered_reads_the_database_only_on_a_refusal(self):
        from werkzeug.exceptions import Forbidden
        from services.scope_options_service import require_offered
        options = self.options('po', 'manage')
        self.db.session.expunge_all()
        with sql_counter.statements(self.db.engine) as seen:
            require_offered(options, 'project', self.w.ids.projects['a1'])
        self.assertEqual(len(seen), 0, seen)
        with sql_counter.statements(self.db.engine) as seen:
            with self.assertRaises(Forbidden):
                require_offered(options, 'project', self.w.ids.projects['a2'])
        self.assertEqual(len(seen), 1, seen)

    def test_options_are_immutable(self):
        options = self.options('admin', 'view')
        with self.assertRaises(Exception):
            options.total = 5
        self.assertIsInstance(options.projects, tuple)


class StatementBudgetTests(ScopeOptionsBase):

    def _count(self, uid, action, **kwargs):
        user = self.user(uid)
        # the session keeps the user row; what is measured is the call, not the first load of the account
        self.db.session.expire_all()
        _ = user.role, user.id
        from services.scope_options_service import options_for
        with sql_counter.statements(self.db.engine) as seen:
            options_for(user, action, **kwargs)
        return len(seen)

    def _cases(self):
        yield ('view', 'project', 'staff'), ['admin', 'sec_admin'], 'view', {}
        yield ('view', 'project', 'member'), ['po', 'dev', 'nobody', 'manager'], 'view', {}
        yield ('manage', 'project', 'staff'), ['admin', 'sec_admin'], 'manage', {}
        yield ('manage', 'project', 'member'), ['po', 'maint', 'nobody', 'manager'], 'manage', {}
        yield ('manage', 'product', 'staff'), ['admin'], 'manage', {'kind': 'product'}
        yield ('manage', 'product', 'member'), ['po', 'maint', 'nobody', 'manager'], 'manage', {'kind': 'product'}
        yield ('grant', 'project', 'staff'), ['admin', 'sec_admin'], 'grant', {}
        yield ('grant', 'project', 'member'), ['po', 'maint', 'nobody', 'manager'], 'grant', {}
        yield ('token', 'project', 'staff'), ['admin', 'sec_admin'], 'token', {}
        yield ('token', 'project', 'member'), ['po', 'dev', 'nobody', 'manager'], 'token', {}
        yield ('scan', 'environment', 'staff'), ['admin', 'sec_admin'], 'scan', {'kind': 'environment'}
        yield ('scan', 'environment', 'member'), ['po', 'dev', 'nobody', 'manager'], 'scan', {'kind': 'environment'}

    def test_every_class_stays_under_its_ceiling(self):
        measured = {}
        for key, users, action, kwargs in self._cases():
            for uid in users:
                measured[(key, uid)] = self._count(uid, action, **kwargs)
        over = {k: v for k, v in measured.items() if v > CEILINGS[k[0]]}
        self.assertEqual(over, {}, f'over their ceilings; all measured: {measured}')

    def test_the_count_does_not_grow_with_the_number_of_projects(self):
        from models.native import NativeEnvironment, NativeProject
        before = {(uid, action): self._count(uid, action, **({'kind': 'environment'} if action == 'scan' else {}))
                  for uid in ('admin', 'po', 'dev') for action in ('view', 'manage', 'grant', 'token', 'scan')}
        beta = self.w.ids.products['beta']
        for number in range(12):
            project = NativeProject(name=f'beta-extra-{number}', prod_type_id=beta)
            self.db.session.add(project)
            self.db.session.flush()
            self.db.session.add(NativeEnvironment(name='prod', product_id=project.id, type='ci_cd', status='active',
                                                  source_code_management_uri=f'https://git.example.test/x{number}.git'))
        self.db.session.commit()
        after = {(uid, action): self._count(uid, action, **({'kind': 'environment'} if action == 'scan' else {}))
                 for uid in ('admin', 'po', 'dev') for action in ('view', 'manage', 'grant', 'token', 'scan')}
        self.assertEqual(after, before)
        self.assertEqual(len(self.options('po', 'scan', kind='environment').ids('environment')), 3 + 12)


if __name__ == '__main__':
    unittest.main()
