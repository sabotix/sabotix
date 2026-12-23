"""INTG-03 part C1-5, characterization: which GitLab path a project resolves to, and which issue targets it is bound to.

Pinned before part C2 puts `resolve_repository` under `resolve_gitlab_path` and builds `bound_targets` from the
connections; the same tests must pass unchanged after the move. No request is made by either function; the recorder
is installed anyway, so a lookup that starts asking GitLab fails here.

What is pinned:
- `resolve_gitlab_path`: the Environment addresses (in id order) win, then the legacy engagement addresses, then the
  admin's `ProjectMapping` (read from `mapping_cache` when one is given, from the database otherwise), then the name
  guess (`a-b-c` -> `a/b-c`). An address on another host is passed over with one WARNING per project and host; a
  project whose addresses are all elsewhere gets no guess (None), though its mapping still counts. `.git` stays on the
  path. The GitLab host is the `GITLAB_URL` setting, and `app.config['GITLAB_URL']` when the setting is empty.
- `bound_targets`: the mapping of the tracker type (its `project_ref`, or `gitlab_path` for GitLab), then the
  repository addresses on the GitLab host (`.git` cut here) or, for GitHub, `owner/repo` cut from github.com and
  www.github.com; Jira gets the mapping only; duplicates go, case-insensitively, the first kept.
- `check_target`: a bound target is allowed to anyone; an unbound one is refused to everyone, admin, sec_admin and
  project owners included (INTG-05 part A, K16 a: changed on purpose; they bind a target instead); no project is its
  own refusal.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.integrations.recorder import Recorder

GITLAB_URL = 'https://gitlab.example.com'


class _Case(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('GITLAB_URL', GITLAB_URL)
        self.rec = Recorder().install(self)
        self._names = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def project(self, name, env_uris=(), engagement_uris=()):
        """A project with one environment per address (created in that order) and one legacy engagement per
        engagement address."""
        from models.native import NativeEngagement, NativeEnvironment, NativeProduct, NativeProject
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        for n, uri in enumerate(env_uris):
            self.db.session.add(NativeEnvironment(name=f'env {n}', product_id=project.id,
                                                  source_code_management_uri=uri))
            self.db.session.flush()
        for n, uri in enumerate(engagement_uris):
            self.db.session.add(NativeEngagement(name=f'engagement {n}', product_id=project.id,
                                                 source_code_management_uri=uri))
            self.db.session.flush()
        self.db.session.commit()
        return project

    def mapping(self, product_name, gitlab_path, tracker_type='gitlab', project_ref=None):
        from models import ProjectMapping
        self.db.session.add(ProjectMapping(product_name=product_name, gitlab_path=gitlab_path,
                                           tracker_type=tracker_type, project_ref=project_ref))
        self.db.session.commit()


class ResolveGitlabPathTest(_Case):

    def resolve(self, name, mapping_cache=None):
        return self.app.config['FINDINGS_SERVICE'].resolve_gitlab_path(name, mapping_cache=mapping_cache)

    def test_the_first_environment_address_on_the_gitlab_host_wins(self):
        self.project('alpha-one', env_uris=[None, f'{GITLAB_URL}/grp/first', f'{GITLAB_URL}/grp/second'],
                     engagement_uris=[f'{GITLAB_URL}/grp/engagement'])
        self.mapping('alpha-one', 'mapped/alpha')
        self.assertEqual(self.resolve('alpha-one'), 'grp/first')

    def test_then_the_legacy_engagement_address(self):
        self.project('beta-one', env_uris=[None], engagement_uris=[f'{GITLAB_URL}/grp/engagement/'])
        self.mapping('beta-one', 'mapped/beta')
        self.assertEqual(self.resolve('beta-one'), 'grp/engagement')

    def test_then_the_mapping_from_the_cache_or_the_database(self):
        self.project('gamma-one')
        self.mapping('gamma-one', 'mapped/gamma')
        self.assertEqual(self.resolve('gamma-one'), 'mapped/gamma')
        self.assertEqual(self.resolve('gamma-one', mapping_cache={'gamma-one': 'cached/gamma'}), 'cached/gamma')
        # A cache is the whole answer: a project it does not name gets the guess, not the database's mapping.
        self.assertEqual(self.resolve('gamma-one', mapping_cache={}), 'gamma/one')

    def test_then_the_name_guess(self):
        self.project('delta-api-gateway')
        self.project('epsilon')
        self.assertEqual(self.resolve('delta-api-gateway'), 'delta/api-gateway')
        self.assertEqual(self.resolve('epsilon'), 'epsilon')
        self.assertEqual(self.resolve('not-a-project'), 'not/a-project')

    def test_dot_git_stays_on_the_path(self):
        self.project('zeta-one', env_uris=[f'{GITLAB_URL}/grp/zeta.git'])
        self.assertEqual(self.resolve('zeta-one'), 'grp/zeta.git')

    def test_an_address_elsewhere_is_passed_over_and_logged_once_per_project_and_host(self):
        self.project('eta-one', env_uris=['https://github.com/acme/eta', 'https://github.com/acme/eta-2',
                                          f'{GITLAB_URL}/grp/eta'])
        with self.assertLogs('services.findings_service', level='WARNING') as logs:
            self.assertEqual(self.resolve('eta-one'), 'grp/eta')
            self.assertEqual(self.resolve('eta-one'), 'grp/eta')
        self.assertEqual(len([line for line in logs.output if "'eta-one'" in line and "'github.com'" in line]), 1)

    def test_a_project_whose_addresses_are_all_elsewhere_gets_no_guess_but_keeps_its_mapping(self):
        self.project('theta-one', env_uris=['https://github.com/acme/theta'])
        self.project('iota-one', env_uris=['https://bitbucket.example.org/acme/iota'])
        self.mapping('iota-one', 'mapped/iota')
        with self.assertLogs('services.findings_service', level='WARNING'):
            self.assertIsNone(self.resolve('theta-one'))
            self.assertEqual(self.resolve('iota-one'), 'mapped/iota')

    def test_the_host_is_the_setting_then_the_application_default(self):
        self.project('kappa-one', env_uris=['https://scm.example.org/team/kappa'])
        self.settings.set('GITLAB_URL', 'https://scm.example.org')
        self.assertEqual(self.resolve('kappa-one'), 'team/kappa')
        self.settings.set('GITLAB_URL', '')
        self.app.config['GITLAB_URL'] = 'https://scm.example.org'
        self.assertEqual(self.resolve('kappa-one'), 'team/kappa')

    def test_nothing_is_asked_of_gitlab(self):
        self.project('lambda-one', env_uris=[f'{GITLAB_URL}/grp/lambda'])
        self.resolve('lambda-one')
        self.resolve('no-such-project')
        self.assertEqual(self.rec.calls, [])


class BoundTargetsTest(_Case):

    def bound(self, project, tracker_type):
        from services.issue_target_service import bound_targets
        return bound_targets(project.id, tracker_type)

    def test_gitlab_the_mapping_then_the_addresses_on_the_gitlab_host(self):
        project = self.project('mu-one', env_uris=[f'{GITLAB_URL}/grp/mu.git', 'https://github.com/acme/mu',
                                                   f'{GITLAB_URL}/GRP/Mapped/'],
                               engagement_uris=[f'{GITLAB_URL}/grp/legacy'])
        self.mapping('mu-one', 'grp/mapped/')
        self.assertEqual(self.bound(project, 'gitlab'), ['grp/mapped', 'grp/mu', 'grp/legacy'])

    def test_a_mapping_of_another_tracker_type_does_not_bind_gitlab(self):
        project = self.project('nu-one', env_uris=[f'{GITLAB_URL}/grp/nu'])
        self.mapping('nu-one', 'unused', tracker_type='jira', project_ref='SEC')
        self.assertEqual(self.bound(project, 'gitlab'), ['grp/nu'])
        self.assertEqual(self.bound(project, 'jira'), ['SEC'])

    def test_github_owner_and_repository_from_github_com(self):
        project = self.project('xi-one', env_uris=['https://github.com/acme/xi/tree/main', f'{GITLAB_URL}/grp/xi',
                                                   'https://www.github.com/acme/xi-2.git', 'https://github.com/solo'])
        self.assertEqual(self.bound(project, 'github'), ['acme/xi', 'acme/xi-2'])

    def test_jira_and_azure_devops_get_the_mapping_only(self):
        project = self.project('omicron-one', env_uris=[f'{GITLAB_URL}/grp/omicron'])
        self.assertEqual(self.bound(project, 'jira'), [])
        self.assertEqual(self.bound(project, 'azure_devops'), [])

    def test_no_project_no_targets(self):
        from services.issue_target_service import bound_targets
        self.assertEqual(bound_targets(None, 'gitlab'), [])


class CheckTargetTest(_Case):

    def user(self, uid, role='user'):
        from models import User
        user = User(id=uid, name=uid, email=f'{uid}@example.com')
        user.role = role
        self.db.session.add(user)
        self.db.session.commit()
        return user

    def grant(self, user, project, level):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=project.id, user_id=user.id, access_level=level))
        self.db.session.commit()

    def test_the_decisions(self):
        from services.issue_target_service import check_target
        project = self.project('pi-one', env_uris=[f'{GITLAB_URL}/grp/pi'])
        developer = self.user('intg03-dev')
        self.grant(developer, project, 'developer')
        owner = self.user('intg03-owner')
        self.grant(owner, project, 'owner')
        admin = self.user('intg03-admin', 'admin')
        sec_admin = self.user('intg03-sec', 'sec_admin')

        def decided(user, ref, project_id=project.id):
            decision = check_target(user, project_id, 'gitlab', ref)
            return decision.allowed, decision.reason

        self.assertEqual(decided(developer, 'GRP/pi/'), (True, 'bound'))
        self.assertEqual(decided(developer, 'grp/other'), (False, 'unbound'))
        # INTG-05 part A (K16 a): these three were (True, 'free'); nobody types a target any more.
        self.assertEqual(decided(owner, 'grp/other'), (False, 'unbound'))
        self.assertEqual(decided(admin, 'grp/other'), (False, 'unbound'))
        self.assertEqual(decided(sec_admin, 'grp/other'), (False, 'unbound'))
        self.assertEqual(decided(developer, 'grp/pi', project_id=None), (False, 'no_project'))
        # INTG-05 part A: was (True, 'free').
        self.assertEqual(decided(admin, 'grp/pi', project_id=None), (False, 'no_project'))
        self.assertEqual(self.rec.calls, [])


if __name__ == '__main__':
    unittest.main()
