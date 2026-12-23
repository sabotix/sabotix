"""INTG-03 part C1-4, characterization: the Renovate merge request refresh, as it is today.

Pinned before part C2 makes the refresh walk each GitLab connection's own projects through
`ScmProvider.list_dependency_updates`; with one connection the same tests must pass unchanged after the move.
Requests are recorded at `requests.sessions.Session.send` (`tests/integrations/recorder.py`).

What is pinned:
- `gitlab_project_paths`: only http(s) addresses on the GitLab host count (`www.` is another host, a port is ignored),
  the path without its slashes; no host, no paths.
- `get_renovate_mrs`: one `GET .../merge_requests` per project (`state=opened`, `per_page=100`,
  `order_by=created_at`, `sort=asc`); only `chore(deps):` and `fix(deps):` titles; a 404, another refusal or no
  answer skips the project; each MR as the dict the page reads, `age_days` from `created_at`; oldest first.
- `refresh_renovate_cache`: off is no request at all (and None); on, one request per project on the GitLab host;
  the cache entry's keys (`mrs`, `projects`, `last_update`); no token is False with no request.
- `/renovate` with tracking on and nothing to show: an empty page, no request.

INTG-04 part D (internal plan INTG-04 §3.6, D16; accepted by the organizer, §4.3-4) changes two
things here on purpose: each MR dict gains `provider`, `connection_name`, `host` and `bot` (the dict assertion below
lists them), and a project with more than 100 open MRs is read on up to three pages. With fewer than 100 the request
is the same single one, with the same parameters, so the "one request per project" assertions stay as they were; the
pages and the conditional requests (`If-None-Match`, 304) are pinned in `tests/test_intg_04_dependency_prs.py`.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

GITLAB_URL = 'https://code.example.com'          # no "gitlab" in the name, as INTG-01 H1's test
HOST = 'code.example.com'
TOKEN = 'glpat-renovate-token'
MRS = '/api/v4/projects/{}/merge_requests'
PARAMS = {'state': 'opened', 'per_page': '100', 'order_by': 'created_at', 'sort': 'asc'}


def _mr(iid, title, days_old, *, author='Renovate Bot', labels=('dependencies',)):
    created = (datetime.now(timezone.utc) - timedelta(days=days_old, hours=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    return {'iid': iid, 'title': title, 'created_at': created, 'web_url': f'{GITLAB_URL}/mr/{iid}',
            'author': {'name': author}, 'labels': list(labels)}


class ProjectPathsTest(unittest.TestCase):

    def test_only_addresses_on_the_gitlab_host(self):
        from routes.renovate import gitlab_project_paths
        products = [{'info': {'scm_url': f'{GITLAB_URL}/grp/alpha/'}},
                    {'info': {'scm_url': f'{GITLAB_URL}:8443/grp/beta'}},
                    {'info': {'scm_url': 'http://code.example.com/grp/gamma'}},
                    {'info': {'scm_url': 'https://www.code.example.com/grp/delta'}},
                    {'info': {'scm_url': 'https://github.com/acme/epsilon'}},
                    {'info': {'scm_url': 'ssh://git@code.example.com/grp/zeta'}},
                    {'info': {'scm_url': f'{GITLAB_URL}/'}},
                    {'info': {'scm_url': None}}, {'info': None}, {}]
        self.assertEqual(gitlab_project_paths(products, GITLAB_URL), {'grp/alpha', 'grp/beta', 'grp/gamma'})
        self.assertEqual(gitlab_project_paths(products, ''), set())
        self.assertEqual(gitlab_project_paths(products, None), set())


class _Case(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('GITLAB_URL', GITLAB_URL)
        self.settings.set('GITLAB_API_TOKEN', TOKEN)
        from routes.renovate import RENOVATE_CACHE_KEY
        self.cache = self.app.config['CACHE']
        self.cache.delete(RENOVATE_CACHE_KEY)
        self.rec = Recorder().install(self)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def project(self, name, scm_uri=None):
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=scm_uri)
        self.db.session.add(env)
        self.db.session.flush()
        tool = NativeScanTool(name=f'{name} tool')
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=test.id, title=f'{name} finding', severity='High',
                                          date=date.today(), active=True, verified=False))
        self.db.session.commit()
        return project


class RenovateMergeRequestsTest(_Case):

    def test_the_request_the_title_filter_and_the_dicts(self):
        path = MRS.format('grp%2Falpha')
        self.rec.on('GET', path, Answer(200, [
            _mr(1, 'chore(deps): update dependency flask to v3.1.1', 3),
            _mr(2, 'Add a feature', 50),
            _mr(3, 'fix(deps): update module x to v2', 40, labels=()),
            _mr(4, 'Chore(deps): not quite the prefix', 60)]))
        mrs = self.app.config['GITLAB_SERVICE'].get_renovate_mrs(TOKEN, ['grp/alpha'])
        (call,) = self.rec.calls
        self.assertEqual((call.method, call.host, call.path, call.params, call.json), ('GET', HOST, path, PARAMS, None))
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', TOKEN))
        self.assertEqual([mr['id'] for mr in mrs], [3, 1])               # oldest first
        # INTG-04 part D (plan §3.6, D16): the last four keys are new; the legacy settings' virtual connection is
        # named after its provider, and an author without a user name naming Renovate is an `unknown` bot.
        self.assertEqual(mrs[0], {'id': 3, 'title': 'fix(deps): update module x to v2', 'project_path': 'grp/alpha',
                                  'project_name': 'alpha', 'web_url': f'{GITLAB_URL}/mr/3',
                                  'created_at': mrs[0]['created_at'], 'age_days': 40, 'author': 'Renovate Bot',
                                  'labels': [],
                                  'provider': 'gitlab', 'connection_name': 'GitLab', 'host': HOST, 'bot': 'unknown'})
        self.assertEqual(mrs[1]['age_days'], 3)

    def test_a_project_that_refuses_or_does_not_answer_is_skipped(self):
        self.rec.on('GET', MRS.format('grp%2Fgone'), Answer(404, {'message': '404 Project Not Found'}))
        self.rec.on('GET', MRS.format('grp%2Fbroken'), Answer(500, {'message': 'x'}))
        self.rec.on('GET', MRS.format('grp%2Fslow'), requests.Timeout('slow'))
        self.rec.on('GET', MRS.format('grp%2Fok'), Answer(200, [_mr(9, 'chore(deps): pin', 1)]))
        with self.assertLogs(level='WARNING'):
            mrs = self.app.config['GITLAB_SERVICE'].get_renovate_mrs(
                TOKEN, ['grp/gone', 'grp/broken', 'grp/slow', 'grp/ok'])
        self.assertEqual([(mr['project_path'], mr['id']) for mr in mrs], [('grp/ok', 9)])
        self.assertEqual(len(self.rec.calls), 4)

    def test_no_token_no_request(self):
        self.assertEqual(self.app.config['GITLAB_SERVICE'].get_renovate_mrs('', ['grp/alpha']), [])
        self.assertEqual(self.rec.calls, [])


class RefreshTest(_Case):

    def refresh(self):
        from routes.renovate import refresh_renovate_cache
        return refresh_renovate_cache(self.app)

    def test_off_means_no_request_at_all(self):
        self.project('alpha', f'{GITLAB_URL}/grp/alpha')
        self.settings.set('RENOVATE_REFRESH_ENABLED', '0')
        self.assertIsNone(self.refresh())
        self.assertEqual(self.rec.calls, [])

    def test_on_one_request_per_project_on_the_gitlab_host_and_the_cache_entry(self):
        from routes.renovate import RENOVATE_CACHE_KEY
        self.project('alpha', f'{GITLAB_URL}/grp/alpha')
        self.project('beta', 'https://github.com/acme/beta')
        self.project('gamma', f'{GITLAB_URL}/grp/gamma.git')
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')
        self.rec.on('GET', MRS.format('grp%2Falpha'), Answer(200, [_mr(1, 'chore(deps): a', 20)]))
        self.rec.on('GET', MRS.format('grp%2Fgamma.git'), Answer(200, []))
        self.assertTrue(self.refresh())
        self.assertEqual(sorted(self.rec.paths()), [('GET', MRS.format('grp%2Falpha')),
                                                    ('GET', MRS.format('grp%2Fgamma.git'))])
        entry = self.cache.get(RENOVATE_CACHE_KEY)
        self.assertEqual(sorted(entry), ['last_update', 'mrs', 'projects'])
        self.assertEqual((entry['projects'], [mr['id'] for mr in entry['mrs']]), (['grp/alpha'], [1]))

    def test_no_token_is_a_failed_refresh_with_no_request(self):
        self.project('alpha', f'{GITLAB_URL}/grp/alpha')
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')
        self.settings.set('GITLAB_API_TOKEN', '')
        with self.assertLogs('routes.renovate', level='WARNING'):
            self.assertFalse(self.refresh())
        self.assertEqual(self.rec.calls, [])


class DashboardTest(_Case):

    def test_tracking_on_with_nothing_to_show_is_an_empty_page_and_no_request(self):
        from models import User
        admin = User(id='intg03-renovate-admin', name='Admin', email='intg03-renovate-admin@example.com')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True
        response = client.get('/renovate')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.rec.calls, [])
        stats = self.app.config['GITLAB_SERVICE'].get_renovate_stats([])
        self.assertEqual({k: stats[k] for k in ('total', 'fresh', 'pending', 'stale', 'critical')},
                         {'total': 0, 'fresh': 0, 'pending': 0, 'stale': 0, 'critical': 0})


if __name__ == '__main__':
    unittest.main()
