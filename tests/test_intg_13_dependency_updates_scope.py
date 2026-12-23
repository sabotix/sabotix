"""INTG-13: the Dependency updates page (`/renovate`) shows a reader only the pull and merge requests of the Projects
they may see, from the one global cache the refresh fills.

The rule is the findings workbench's (`routes/dashboard.reader_product_scope`): admin and sec_admin see everything
(the triage tab's bypass, `None`); everyone else sees their granted Projects (the my-queue tab's scope); a reader with
no Project gets `[]`, which is "sees nothing", never "no restriction". Each cached entry maps back to a Project by
host plus repository path, read from the Projects' SCM addresses with the refresh's own parsing, so two hosts with
the same path never mix; an entry cached before INTG-04 D (no `provider`, no `host`) belongs to the legacy GitLab
host; an entry that maps to no Project is for admin and sec_admin only. Stats, the stale-projects panel, the project
picker, the provider and bot chips and the project count all follow the filtered list. Rendering asks no SCM. Once
scoped, the sidebar links the page for every role and the What's new entry is for everyone.
"""
import os
import re
import sys
import unittest
from contextlib import contextmanager
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

LEGACY_GITLAB = 'https://code.example.com'


def entry(number, path, age, *, provider='gitlab', host='code.example.com', bot='renovate', legacy=False):
    """One cached dict as `GitLabScmProvider`/`GitHubScmProvider.list_dependency_updates` write it; `legacy=True` is
    the shape cached before INTG-04 part D (no provider, host or bot)."""
    web = (f'https://{host}/{path}/pull/{number}' if provider == 'github'
           else f'https://{host}/{path}/-/merge_requests/{number}')
    item = {'id': number, 'title': f'chore(deps): update dependency thing{number} to v{number}', 'project_path': path,
            'project_name': path.split('/')[-1], 'web_url': web, 'created_at': '2026-09-01T00:00:00Z',
            'age_days': age, 'author': 'renovate[bot]', 'labels': ['dependencies']}
    if not legacy:
        item.update(provider=provider, connection_name='conn', host=host, bot=bot)
    return item


# Five entries: alpha on the legacy GitLab, beta on github.com, the SAME path on a second GitHub host (gamma), a
# legacy-shaped GitLab entry (delta) and one whose repository no Project has.
MRS = [
    entry(1, 'grp/alpha', 40),
    entry(2, 'octo/beta', 10, provider='github', host='github.com', bot='dependabot'),
    entry(3, 'octo/beta', 20, provider='github', host='ghe.example.com', bot='renovate'),
    entry(4, 'grp/delta', 3, legacy=True),
    entry(5, 'grp/nowhere', 90),
]


class ScopeCase(unittest.TestCase):

    def setUp(self):
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN'):
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        from models import User, db
        from models.native import NativeProjectMember
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('GITLAB_URL', LEGACY_GITLAB)
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')
        self.cache = self.app.config['CACHE']
        if self.cache is None:
            self.skipTest('no cache configured')
        from routes.renovate import RENOVATE_CACHE_KEY
        self.cache_key = RENOVATE_CACHE_KEY
        self.projects = {
            'alpha': self._project('alpha', f'{LEGACY_GITLAB}/grp/alpha'),
            'beta': self._project('beta', 'https://github.com/octo/beta.git'),
            'gamma': self._project('gamma', 'https://ghe.example.com/octo/beta'),
            'delta': self._project('delta', f'{LEGACY_GITLAB}/grp/delta'),
        }
        self.users = {}
        for uid, role in (('admin', 'admin'), ('sec_admin', 'sec_admin'), ('dev', 'user'), ('beta_only', 'user'),
                          ('delta_only', 'user'), ('nobody', 'user')):
            user = User(id=f'intg13-{uid}', name=uid, email=f'intg13-{uid}@test.example')
            user.role = role
            db.session.add(user)
            self.users[uid] = user
        db.session.flush()
        grants = {'dev': ('alpha', 'gamma'), 'beta_only': ('beta',), 'delta_only': ('delta',)}
        for uid, names in grants.items():
            for name in names:
                db.session.add(NativeProjectMember(product_id=self.projects[name], user_id=self.users[uid].id,
                                                   access_level='developer'))
        db.session.commit()
        self.cache.set(self.cache_key, {'mrs': [dict(m) for m in MRS],
                                        'projects': sorted({m['project_path'] for m in MRS}),
                                        'last_update': '2026-10-04T00:00:00+00:00'}, timeout=600)

    def tearDown(self):
        self.cache.delete(self.cache_key)
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _project(self, name, scm_uri):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=scm_uri))
        self.db.session.flush()
        return project.id

    @contextmanager
    def _rendered(self):
        from flask import template_rendered
        seen = []

        def record(sender, template, context, **extra):
            seen.append((template.name, context))
        template_rendered.connect(record, self.app)
        try:
            yield seen
        finally:
            template_rendered.disconnect(record, self.app)

    def page(self, uid):
        """(body, template context) of /renovate for `uid`."""
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.users[uid].id
            sess['_fresh'] = True
        with self._rendered() as seen:
            response = client.get('/renovate')
        self.assertEqual(response.status_code, 200)
        context = next(ctx for name, ctx in seen if name == 'renovate.html')
        return response.get_data(as_text=True), context

    @staticmethod
    def row_ids(context):
        return sorted(m['id'] for m in context['mrs'])


class ReaderScopeTest(ScopeCase):
    """The rule itself: the workbench's, not a second one."""

    def test_admin_and_sec_admin_have_no_restriction(self):
        from routes.dashboard import reader_product_scope
        self.assertIsNone(reader_product_scope(self.users['admin']))
        self.assertIsNone(reader_product_scope(self.users['sec_admin']))

    def test_a_member_gets_their_projects_and_nobody_gets_an_empty_list(self):
        from routes.dashboard import _workbench_scope_product_ids, reader_product_scope
        dev = self.users['dev']
        self.assertEqual(sorted(reader_product_scope(dev)), sorted([self.projects['alpha'], self.projects['gamma']]))
        self.assertEqual(sorted(reader_product_scope(dev)), sorted(_workbench_scope_product_ids('my_queue', dev)))
        scope = reader_product_scope(self.users['nobody'])
        self.assertEqual(scope, [])
        self.assertIsNotNone(scope)


class FilteredListTest(ScopeCase):

    def test_admin_and_sec_admin_see_every_entry_including_the_unmapped_one(self):
        for uid in ('admin', 'sec_admin'):
            body, context = self.page(uid)
            self.assertEqual(self.row_ids(context), [1, 2, 3, 4, 5], uid)
            self.assertEqual(context['project_count'], 4, uid)
            self.assertEqual(context['stats']['total'], 5, uid)
            self.assertIn('grp/nowhere', body, uid)

    def test_a_member_sees_only_their_projects_and_hosts_do_not_mix(self):
        body, context = self.page('dev')
        # alpha (legacy GitLab host) and gamma (octo/beta on ghe.example.com); not octo/beta on github.com.
        self.assertEqual(self.row_ids(context), [1, 3])
        self.assertIn('ghe.example.com/octo/beta', body)
        self.assertNotIn('github.com/octo/beta', body)
        self.assertNotIn('grp/nowhere', body)
        self.assertNotIn('grp/delta', body)

    def test_the_same_path_on_the_other_host_goes_to_the_other_project(self):
        body, context = self.page('beta_only')
        self.assertEqual(self.row_ids(context), [2])
        self.assertIn('github.com/octo/beta', body)
        self.assertNotIn('ghe.example.com/octo/beta', body)

    def test_a_legacy_entry_without_provider_or_host_belongs_to_the_legacy_gitlab_host(self):
        body, context = self.page('delta_only')
        self.assertEqual(self.row_ids(context), [4])
        self.assertEqual(context['mrs'][0]['provider'], 'gitlab')
        self.assertIn('grp/delta', body)

    def test_an_unmapped_entry_is_for_admin_and_sec_admin_only(self):
        for uid in ('dev', 'beta_only', 'delta_only'):
            _, context = self.page(uid)
            self.assertNotIn(5, self.row_ids(context), uid)

    def test_an_empty_scope_sees_nothing_and_is_told_so(self):
        body, context = self.page('nobody')
        self.assertEqual(context['mrs'], [])
        self.assertEqual(context['project_count'], 0)
        self.assertTrue(context.get('no_projects'))
        self.assertFalse(context.get('tracking_off'))
        self.assertNotIn('Renovate tracking is off', body)
        self.assertNotIn('No open dependency updates', body)
        self.assertIn('No Projects to show', body)
        self.assertNotIn('class="mr-row"', body)
        self.assertNotIn('grp/alpha', body)

    def test_the_empty_scope_is_not_the_unrestricted_one(self):
        from routes.renovate import scope_dependency_updates
        repository_map = {('code.example.com', 'grp/alpha'): {self.projects['alpha']}}
        self.assertEqual(scope_dependency_updates(MRS, None, repository_map, 'code.example.com'), list(MRS))
        self.assertEqual(scope_dependency_updates(MRS, [], repository_map, 'code.example.com'), [])


class DerivedValuesTest(ScopeCase):
    """Everything on the page is computed on the filtered list."""

    def test_stats_panel_picker_chips_and_count_follow_the_filtered_list(self):
        body, context = self.page('dev')
        stats = context['stats']
        self.assertEqual((stats['total'], stats['fresh'], stats['pending'], stats['stale'], stats['critical']),
                         (2, 0, 0, 1, 1))
        self.assertEqual(sorted(context['all_stats']['by_project']), ['grp-alpha', 'octo-beta'])
        self.assertEqual(sorted(p['slug'] for p in context['project_stats']), ['grp-alpha', 'octo-beta'])
        self.assertEqual(context['projects'], [('grp-alpha', 'grp/alpha'), ('octo-beta', 'octo/beta')])
        self.assertEqual(context['project_count'], 2)
        self.assertEqual([(name, count) for name, _label, count in context['provider_counts']],
                         [('gitlab', 1), ('github', 1)])
        self.assertEqual(context['bot_counts'], [('renovate', 2)])
        self.assertIn('data-provider-count="gitlab"', body)
        self.assertNotIn('data-bot-count="dependabot"', body)
        options = re.findall(r'<option value="([^"]+)"', body)
        self.assertEqual(options, ['all', 'grp-alpha', 'octo-beta'])
        self.assertIn('across 2 projects', body)

    def test_the_admin_values_are_as_before(self):
        _, context = self.page('admin')
        self.assertEqual(context['stats']['total'], 5)
        self.assertEqual(sorted(context['all_stats']['by_project']), ['grp-alpha', 'grp-delta', 'grp-nowhere', 'octo-beta'])
        self.assertEqual([(name, count) for name, _label, count in context['provider_counts']],
                         [('gitlab', 3), ('github', 2)])
        self.assertEqual(context['bot_counts'], [('renovate', 3), ('dependabot', 1), ('unknown', 1)])


class RepositoryMapTest(ScopeCase):

    def test_the_map_is_keyed_by_host_and_path_with_the_refresh_parsing(self):
        from routes.renovate import project_repository_map
        products = self.app.config['FINDINGS_SERVICE'].get_all_products(gitlab_url=LEGACY_GITLAB)
        repository_map = project_repository_map(products)
        self.assertEqual(repository_map[('code.example.com', 'grp/alpha')], {self.projects['alpha']})
        # `.git` comes off as `repository_paths` reads it; the GitLab reading keeps the path as written.
        self.assertEqual(repository_map[('github.com', 'octo/beta')], {self.projects['beta']})
        self.assertEqual(repository_map[('github.com', 'octo/beta.git')], {self.projects['beta']})
        self.assertEqual(repository_map[('ghe.example.com', 'octo/beta')], {self.projects['gamma']})
        self.assertNotIn(('code.example.com', 'grp/nowhere'), repository_map)

    def test_an_entry_key_defaults_the_host_to_the_legacy_gitlab(self):
        from routes.renovate import entry_key
        self.assertEqual(entry_key({'project_path': 'grp/delta'}, 'code.example.com'), ('code.example.com', 'grp/delta'))
        self.assertEqual(entry_key({'project_path': 'octo/beta', 'host': 'GHE.example.com.'}, 'code.example.com'),
                         ('ghe.example.com', 'octo/beta'))


class NoRequestAtRenderTest(ScopeCase):

    def test_rendering_asks_no_scm_for_any_reader(self):
        import requests

        def refuse(*args, **kwargs):
            raise AssertionError('an SCM request was made while rendering /renovate')
        with patch.object(requests.sessions.Session, 'send', new=refuse), \
                patch('routes.renovate.refresh_renovate_cache', side_effect=AssertionError('refresh at render')), \
                patch('services.gitlab_service.GitLabService.get_renovate_mrs',
                      side_effect=AssertionError('GitLab asked at render')):
            for uid in ('admin', 'dev', 'nobody'):
                self.page(uid)


class SidebarAndWhatsNewTest(ScopeCase):

    def test_the_sidebar_links_the_page_for_every_role(self):
        for uid in ('admin', 'sec_admin', 'dev', 'nobody'):
            body, _ = self.page(uid)
            links = re.findall(r'<a href="/renovate[^"]*"\s+class="nav-item[^"]*"[^>]*>(.*?)</a>', body, re.S)
            self.assertEqual(len(links), 1, (uid, len(links)))
            self.assertIn('Dependency updates', links[0])
            self.assertIn('#git-merge', links[0])
            self.assertIn('active', re.search(r'<a href="/renovate[^"]*"\s+class="(nav-item[^"]*)"', body).group(1))

    def test_the_whats_new_entry_is_for_everyone(self):
        from services import whats_new
        found = [e for e in whats_new.ENTRIES if str(e.title) == 'Dependency updates: Dependabot too']
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].roles, ())
        self.assertEqual(found[0].link_endpoint, 'renovate.renovate_dashboard')


if __name__ == '__main__':
    unittest.main()
