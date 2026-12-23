"""INTG-04 part D: the finding page's code link (plan §3.5, D15).

- `urls.blob_url`: GitLab `<repo>/-/blob/<ref>/<path>#L<n>` and GitHub `<repo>/blob/<ref>/<path>#L<n>` (github.com,
  GHE.com and Enterprise Server share it); a line only when it is a positive whole number; GitLab subgroups; a branch
  with `/` kept, other characters that would end the path encoded; a path that cannot be pointed at (empty, `..`, an
  address) and Azure DevOps / Bitbucket give None.
- `code_link_service.code_link`: the repository from the finding's Environment (then the Project's others, then an
  admin's GitLab mapping) on an enabled connection's host, built from the connection's web address; the scanned
  commit first (D15), else the branch (marked as one that may have moved), the default branch last; an earlier scan's
  commit as a second link; no repository, a disabled connection, a web or OS finding: no link.
- The finding page shows "Open in GitHub" / "Open in GitLab" with the line, through `safe_href`, and renders without
  a single request (the recorder sees none).
"""
import os
import unittest
from datetime import date
from unittest.mock import patch

from tests import pg_support
from tests.integrations.recorder import Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

SHA = '9f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
GITLAB_URL = 'https://code.example.com'


class BlobUrlTest(unittest.TestCase):

    def blob(self, *args, **kwargs):
        from services.integrations.urls import blob_url
        return blob_url(*args, **kwargs)

    def test_gitlab_and_github_shapes(self):
        self.assertEqual(self.blob('gitlab', 'https://code.example.com/grp/sub/app', SHA, 'src/a.py', 12),
                         f'https://code.example.com/grp/sub/app/-/blob/{SHA}/src/a.py#L12')
        self.assertEqual(self.blob('github', 'https://github.com/octo-corp/payments-api', SHA,
                                   'src/payments/db/query_builder.py', 142),
                         f'https://github.com/octo-corp/payments-api/blob/{SHA}/src/payments/db/query_builder.py#L142')

    def test_ghe_com_and_enterprise_server_use_their_own_web_address(self):
        self.assertEqual(self.blob('github', 'https://octocorp.ghe.com/team/app', 'main', 'a.go'),
                         'https://octocorp.ghe.com/team/app/blob/main/a.go')
        self.assertEqual(self.blob('github', 'https://git.corp.example/team/app/', 'main', 'a.go', '7'),
                         'https://git.corp.example/team/app/blob/main/a.go#L7')

    def test_a_line_is_added_only_when_it_is_a_positive_whole_number(self):
        for line in (None, 0, -3, 'x', '', True, 1.5):
            with self.subTest(line=line):
                self.assertEqual(self.blob('github', 'https://github.com/o/r', 'main', 'a.py', line),
                                 'https://github.com/o/r/blob/main/a.py')

    def test_refs_and_paths_are_encoded_where_they_would_break_the_address(self):
        self.assertEqual(self.blob('gitlab', 'https://code.example.com/g/r', 'release/1.2', 'a b/c#d.py', 3),
                         'https://code.example.com/g/r/-/blob/release/1.2/a%20b/c%23d.py#L3')
        self.assertEqual(self.blob('github', 'https://github.com/o/r', 'fix#1', 'src\\win\\x.cs'),
                         'https://github.com/o/r/blob/fix%231/src/win/x.cs')
        self.assertEqual(self.blob('github', 'https://github.com/o/r', 'main', './src/@scope/x+y.js'),
                         'https://github.com/o/r/blob/main/src/@scope/x+y.js')

    def test_no_link_for_what_cannot_be_pointed_at(self):
        for args in (('azure_devops', 'https://dev.azure.com/o/p/_git/r', 'main', 'a.py'),
                     ('bitbucket', 'https://bitbucket.org/o/r', 'main', 'a.py'),
                     ('github', '', 'main', 'a.py'), ('github', 'https://github.com/o/r', '', 'a.py'),
                     ('github', 'https://github.com/o/r', 'main', ''),
                     ('github', 'https://github.com/o/r', 'main', '../etc/passwd'),
                     ('github', 'https://github.com/o/r', '../../settings', 'a.py'),
                     ('gitlab', 'https://gitlab.example/g/r', 'main/./x', 'a.py'),
                     ('github', 'https://github.com/o/r', 'main', 'https://evil.example/x')):
            with self.subTest(args=args):
                self.assertIsNone(self.blob(*args))


class _Db(unittest.TestCase):

    def setUp(self):
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        from models import db
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('GITLAB_URL', GITLAB_URL)
        self.rec = Recorder().install(self)

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def github_connection(self, **overrides):
        from models.native import NativeIntegrationConnection
        fields = dict(provider='github', edition='cloud', name='GitHub (octo-corp)', web_url='https://github.com',
                      host='github.com', auth_kind='pat', scm_enabled=True, issues_enabled=False, enabled=True)
        fields.update(overrides)
        row = NativeIntegrationConnection(**fields)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def finding(self, uri, *, file_path='src/payments/db/query_builder.py', line=142, commit=SHA, branch='main',
                classification='sast', project_name='payments-api', other_uris=()):
        from models.dashboard import FindingClassification
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name=f'{project_name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=project_name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        for index, other in enumerate(other_uris):
            self.db.session.add(NativeEnvironment(name=f'other {index}', product_id=project.id,
                                                  source_code_management_uri=other))
        self.db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id, source_code_management_uri=uri)
        self.db.session.add(env)
        tool = NativeScanTool(name=f'{project_name} Semgrep')
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(), title='Semgrep',
                          commit_hash=commit, branch_tag=branch)
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='SQL injection', severity='High', date=date.today(),
                                active=True, verified=False, file_path=file_path, line=line)
        self.db.session.add(finding)
        self.db.session.flush()
        self.db.session.add(FindingClassification(finding_id=finding.id, source_type=classification))
        self.db.session.commit()
        return finding

    def link(self, finding, classification='sast'):
        from services.code_link_service import code_link
        return code_link(finding, classification)


class CodeLinkTest(_Db):

    def test_github_at_the_scanned_commit_with_the_line(self):
        self.github_connection()
        link = self.link(self.finding('https://github.com/octo-corp/payments-api.git'))
        self.assertEqual(link['url'],
                         f'https://github.com/octo-corp/payments-api/blob/{SHA}/src/payments/db/query_builder.py#L142')
        self.assertEqual((link['provider'], link['label'], link['kind'], link['immutable'], link['short_ref']),
                         ('github', 'GitHub', 'commit', True, SHA[:7]))
        self.assertIsNone(link['historical_url'])
        self.assertEqual(self.rec.calls, [])

    def test_www_github_com_belongs_to_the_github_connection(self):
        self.github_connection()
        link = self.link(self.finding('https://www.github.com/octo-corp/payments-api'))
        self.assertTrue(link['url'].startswith('https://github.com/octo-corp/payments-api/blob/'))

    def test_the_legacy_gitlab_with_a_subgroup_and_the_checkout_prefix(self):
        link = self.link(self.finding(f'{GITLAB_URL}/grp/sub/app', file_path='/workspace/src/app/main.py', line=9))
        self.assertEqual(link['url'], f'{GITLAB_URL}/grp/sub/app/-/blob/{SHA}/app/main.py#L9')
        self.assertEqual(link['label'], 'GitLab')

    def test_without_a_commit_the_branch_and_it_says_so(self):
        self.github_connection()
        link = self.link(self.finding('https://github.com/o/r', commit=None, branch='release/2.0', line=None))
        self.assertEqual(link['url'], 'https://github.com/o/r/blob/release/2.0/src/payments/db/query_builder.py')
        self.assertEqual((link['kind'], link['immutable'], link['short_ref']), ('branch', False, 'release/2.0'))

    def test_without_either_the_default_branch(self):
        self.github_connection()
        link = self.link(self.finding('https://github.com/o/r', commit=None, branch=None))
        self.assertEqual((link['kind'], link['immutable'], link['ref']), ('default', False, 'HEAD'))
        self.assertIn('/blob/HEAD/', link['url'])

    def test_an_earlier_scans_commit_is_a_second_link(self):
        from services.source_provenance import KIND_BRANCH, SourceRef
        self.github_connection()
        finding = self.finding('https://github.com/o/r', commit=None)
        older = 'a' * 40
        source = SourceRef(ref='main', kind=KIND_BRANCH, immutable=False, detail='x', historical=older)
        with patch('services.source_provenance.resolve_source_ref', return_value=source):
            link = self.link(finding)
        self.assertEqual(link['url'], 'https://github.com/o/r/blob/main/src/payments/db/query_builder.py#L142')
        self.assertEqual(link['historical_url'],
                         f'https://github.com/o/r/blob/{older}/src/payments/db/query_builder.py#L142')
        self.assertEqual(link['historical_short'], 'aaaaaaa')

    def test_another_environment_of_the_project_and_then_the_gitlab_mapping(self):
        from models import ProjectMapping
        self.github_connection()
        link = self.link(self.finding('https://elsewhere.example/x/y', other_uris=('https://github.com/o/second',)))
        self.assertTrue(link['url'].startswith('https://github.com/o/second/blob/'))
        self.db.session.add(ProjectMapping(product_name='mapped-app', gitlab_path='grp/mapped', tracker_type='gitlab'))
        self.db.session.commit()
        link = self.link(self.finding(None, project_name='mapped-app'))
        self.assertTrue(link['url'].startswith(f'{GITLAB_URL}/grp/mapped/-/blob/{SHA}/'))

    def test_no_link_without_a_known_enabled_connection_or_for_web_and_os_findings(self):
        self.assertIsNone(self.link(self.finding('https://github.com/o/r')))           # no GitHub connection
        self.github_connection(enabled=False)
        self.assertIsNone(self.link(self.finding('https://github.com/o/r2', project_name='p2')))
        self.assertIsNone(self.link(self.finding(None, project_name='p3')))           # no address, no mapping
        self.assertIsNone(self.link(self.finding(f'{GITLAB_URL}/g/r', project_name='p4'), 'dast'))
        self.assertIsNone(self.link(self.finding(f'{GITLAB_URL}/g/r', project_name='p5'), 'os'))
        self.assertIsNone(self.link(self.finding(f'{GITLAB_URL}/g/r', project_name='p6', file_path=None)))
        self.assertEqual(self.rec.calls, [])


class FindingPageTest(_Db):

    def setUp(self):
        super().setUp()
        from models import User
        admin = User(id='intg04d-admin', name='Admin', email='intg04d-admin@test.example')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def page(self, finding):
        response = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_open_in_github_with_the_revision_and_no_request(self):
        self.github_connection()
        body = self.page(self.finding('https://github.com/octo-corp/payments-api'))
        href = f'https://github.com/octo-corp/payments-api/blob/{SHA}/src/payments/db/query_builder.py#L142'
        self.assertIn(f'href="{href}"', body)
        self.assertIn('Open in GitHub', body)
        self.assertIn('data-code-link="github"', body)
        self.assertIn('rel="noopener noreferrer"', body)
        self.assertIn('scanned revision', body)
        self.assertEqual(self.rec.calls, [])

    def test_open_in_gitlab_for_a_secret_finding_on_a_branch(self):
        body = self.page(self.finding(f'{GITLAB_URL}/grp/app', classification='secret', commit=None,
                                      file_path='config/settings.py', line=3))
        self.assertIn(f'href="{GITLAB_URL}/grp/app/-/blob/main/config/settings.py#L3"', body)
        self.assertIn('Open in GitLab', body)
        self.assertIn('branch, may have moved', body)
        self.assertEqual(self.rec.calls, [])

    def test_no_repository_no_link(self):
        body = self.page(self.finding('https://elsewhere.example/x/y'))
        self.assertNotIn('data-code-link', body)
        self.assertEqual(self.rec.calls, [])

    def test_the_address_goes_through_safe_href(self):
        finding = self.finding(f'{GITLAB_URL}/grp/app')
        bad = {'url': 'javascript:alert(1)', 'provider': 'gitlab', 'label': 'GitLab', 'kind': 'commit',
               'immutable': True, 'ref': SHA, 'short_ref': SHA[:7], 'historical_url': 'javascript:alert(2)',
               'historical_short': 'aaaaaaa'}
        with patch('services.code_link_service.code_link', return_value=bad):
            body = self.page(finding)
        self.assertIn('data-code-link="gitlab"', body)
        self.assertNotIn('javascript:alert', body)

    def test_in_turkish(self):
        import flask_babel
        self.github_connection()
        finding = self.finding('https://github.com/octo-corp/payments-api')
        from models import User
        user = self.db.session.get(User, 'intg04d-admin')
        user.locale = 'tr'
        self.db.session.commit()
        flask_babel.refresh()
        body = self.page(finding)
        self.assertIn("GitHub üzerinde aç", body)          # newstyle gettext: the translation is Markup
        self.assertIn('taranan revizyon', body)


if __name__ == '__main__':
    unittest.main()
