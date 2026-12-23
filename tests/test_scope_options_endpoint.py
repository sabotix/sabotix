"""SELECTOR-STD-01 P1: `GET /scope/options`, the server search behind `ui.scope_select` above the embed limit.

The endpoint answers with the signed-in person's own `options_for(user, action, ...)` set, filtered by `q` and cut to
`SCOPE_SEARCH_LIMIT` rows. Held here: it returns only ids `options_for` offers for that person and action (all roles,
every action class); the cap and the matched count; an unknown action or kind is a 404 and a malformed id or argument a
400; an anonymous request is refused; `q` is a text filter, never SQL; the answer is not cacheable. The world is
`tests/scope_options_world.py`.
"""
import os
import unittest

from tests import pg_support
from tests.scope_options_world import build

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROLES = ('admin', 'sec_admin', 'manager', 'po', 'maint', 'dev', 'viewer', 'nobody')
ACTIONS = ('view', 'scan', 'manage', 'grant', 'token')


class ScopeOptionsEndpointTests(unittest.TestCase):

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

    def client(self, uid):
        client = self.app.test_client()
        if uid:
            with client.session_transaction() as sess:
                sess['_user_id'] = uid
                sess['_fresh'] = True
        return client

    def get(self, uid, **params):
        return self.client(uid).get('/scope/options', query_string=params)

    def expected(self, uid, action, kind, **kwargs):
        from models import User
        from services.scope_options_service import options_for
        return options_for(self.db.session.get(User, uid), action, kind=kind, **kwargs)

    def ids(self, response):
        return [row['id'] for row in response.get_json()['rows']]

    # -- the set is options_for, per person and action --------------------------------------------------------------

    def test_every_role_gets_exactly_its_options_for_set(self):
        for uid in ROLES:
            for action in ACTIONS:
                for kind in ('product', 'project'):
                    with self.subTest(uid=uid, action=action, kind=kind):
                        response = self.get(uid, action=action, kind=kind)
                        self.assertEqual(response.status_code, 200)
                        offered = self.expected(uid, action, kind)
                        self.assertEqual(sorted(self.ids(response)), sorted(offered.ids(kind)))
                        body = response.get_json()
                        self.assertEqual(body['total'], offered.total)
                        self.assertEqual(body['matched'], len(offered.ids(kind)))

    def test_an_environment_search_is_one_projects_environments_when_offered(self):
        a1 = self.w.ids.projects['a1']
        for uid in ROLES:
            with self.subTest(uid=uid):
                response = self.get(uid, action='view', kind='environment', project_id=a1)
                offered = self.expected(uid, 'view', 'environment', project_id=a1)
                self.assertEqual(sorted(self.ids(response)), sorted(offered.ids('environment')))
        scan = self.get('dev', action='scan', kind='environment')
        self.assertEqual(sorted(self.ids(scan)), sorted(self.expected('dev', 'scan', 'environment').ids('environment')))

    def test_a_person_with_nothing_to_do_gets_none_never_everything(self):
        for action in ('scan', 'manage', 'grant', 'token'):
            with self.subTest(action=action):
                body = self.get('nobody', action=action, kind='project').get_json()
                self.assertEqual((body['rows'], body['matched'], body['total']), ([], 0, 0))
        manager = self.get('manager', action='manage', kind='project').get_json()
        self.assertEqual(manager['rows'], [])

    def test_a_product_narrows_the_projects(self):
        beta = self.w.ids.products['beta']
        response = self.get('admin', action='view', kind='project', product_id=beta)
        self.assertEqual(sorted(self.ids(response)), sorted(self.expected('admin', 'view', 'project',
                                                                           product_id=beta).ids('project')))
        for row in response.get_json()['rows']:
            self.assertEqual(row['product_id'], beta)

    def test_a_row_carries_only_what_the_picker_needs(self):
        body = self.get('admin', action='view', kind='project').get_json()
        self.assertEqual(set(body['rows'][0]), {'id', 'name', 'product_id', 'product_name'})
        body = self.get('admin', action='view', kind='product').get_json()
        self.assertEqual(set(body['rows'][0]), {'id', 'name'})
        body = self.get('admin', action='scan', kind='environment').get_json()
        self.assertEqual(set(body['rows'][0]), {'id', 'name', 'project_id'})

    # -- the cap and q ------------------------------------------------------------------------------------------------

    def _add_projects(self, count):
        from models.native import NativeProject
        for i in range(count):
            self.db.session.add(NativeProject(name=f'bulk-{i:03d}', prod_type_id=self.w.ids.products['gamma']))
        self.db.session.commit()

    def test_at_most_fifty_rows_and_the_matched_count_says_how_many(self):
        from services.scope_options_service import SCOPE_SEARCH_LIMIT
        self.assertEqual(SCOPE_SEARCH_LIMIT, 50)
        self._add_projects(60)
        body = self.get('admin', action='view', kind='project').get_json()
        self.assertEqual(len(body['rows']), 50)
        self.assertEqual(body['matched'], 64)
        self.assertEqual(body['total'], 64)
        narrowed = self.get('admin', action='view', kind='project', q='bulk-05').get_json()
        self.assertEqual(sorted(row['name'] for row in narrowed['rows']),
                         [f'bulk-05{d}' for d in range(10)])
        self.assertEqual(narrowed['matched'], 10)

    def test_q_is_a_case_insensitive_text_filter_on_the_name_and_a_projects_product(self):
        by_name = self.get('admin', action='view', kind='project', q='ALPHA-API').get_json()
        self.assertEqual([row['name'] for row in by_name['rows']], ['alpha-api'])
        by_product = self.get('admin', action='view', kind='project', q='beta').get_json()
        self.assertEqual(sorted(row['name'] for row in by_product['rows']), ['beta-core', 'beta-edge'])

    def test_q_is_never_sql_and_never_widens(self):
        for text in ("' OR 1=1 --", '%', '_', 'a" OR "1"="1', '\x00'):
            with self.subTest(text=text):
                body = self.get('nobody', action='view', kind='project', q=text).get_json()
                self.assertEqual(body['rows'], [])
        body = self.get('admin', action='view', kind='project', q="' OR 1=1 --").get_json()
        self.assertEqual(body['rows'], [])

    def test_a_long_q_is_cut_not_refused(self):
        response = self.get('admin', action='view', kind='project', q='a' * 5000)
        self.assertEqual(response.status_code, 200)

    # -- refusals ---------------------------------------------------------------------------------------------------

    def test_anonymous_is_refused(self):
        response = self.get(None, action='view', kind='project')
        self.assertEqual(response.status_code, 401)
        self.assertNotIn(b'alpha-api', response.data)

    def test_unknown_action_or_kind_is_404(self):
        for params in ({'action': 'delete', 'kind': 'project'}, {'action': '', 'kind': 'project'},
                       {'kind': 'project'}, {'action': 'view', 'kind': 'user'}, {'action': 'view'},
                       {'action': 'VIEW', 'kind': 'project'}):
            with self.subTest(params=params):
                self.assertEqual(self.get('admin', **params).status_code, 404)

    def test_malformed_arguments_are_400(self):
        for params in ({'action': 'view', 'kind': 'project', 'product_id': 'x'},
                       {'action': 'view', 'kind': 'project', 'product_id': '-1'},
                       {'action': 'view', 'kind': 'project', 'product_id': '0'},
                       {'action': 'view', 'kind': 'project', 'product_id': '99999999999999'},
                       {'action': 'view', 'kind': 'environment'},                       # needs its Project
                       {'action': 'token', 'kind': 'project', 'level': 'owner'},         # level: scan and manage only
                       {'action': 'scan', 'kind': 'environment', 'level': 'emperor'}):
            with self.subTest(params=params):
                self.assertEqual(self.get('admin', **params).status_code, 400)

    def test_an_unknown_id_is_an_empty_answer_not_an_error_or_a_disclosure(self):
        body = self.get('po', action='manage', kind='project', product_id=999999).get_json()
        self.assertEqual(body['rows'], [])

    def test_a_valid_level_narrows_the_scan_set(self):
        everyone = self.get('maint', action='scan', kind='environment').get_json()
        maintainers = self.get('maint', action='scan', kind='environment', level='maintainer').get_json()
        self.assertEqual(sorted(row['id'] for row in maintainers['rows']),
                         sorted(self.expected('maint', 'scan', 'environment', level='maintainer').ids('environment')))
        self.assertLessEqual(len(maintainers['rows']), len(everyone['rows']))

    def test_the_answer_is_not_cacheable_json(self):
        response = self.get('admin', action='view', kind='project')
        self.assertEqual(response.mimetype, 'application/json')
        self.assertEqual(response.headers['Cache-Control'], 'no-store')

    def test_the_route_reads_only_get(self):
        response = self.client('admin').post('/scope/options', data={'action': 'view', 'kind': 'project'})
        self.assertEqual(response.status_code, 405)


if __name__ == '__main__':
    unittest.main()
