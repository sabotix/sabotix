"""INTG-03 part A: reading a repository address (`services/integrations/urls.py`).

`repository_ref(uri)` is what part B's `connections.for_uri` will key on: the scheme, the host (lower case, without
a trailing dot), the port and the repository path (slashes and `.git` off, subgroups kept, case kept). An address
that carries a credential, a query or a fragment, has no path or is not http(s) is refused rather than half-read;
`try_repository_ref` answers None for those. Today's callers (`resolve_gitlab_path`, `resolve_scm_target`,
`bound_targets`) keep their own parsing until part C2; nothing calls this module yet.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


class RepositoryRefTest(unittest.TestCase):

    def ref(self, uri):
        from services.integrations.urls import repository_ref
        return repository_ref(uri)

    def test_the_parts(self):
        cases = {
            'https://gitlab.example.com/grp/proj': ('https', 'gitlab.example.com', None, 'grp/proj'),
            'https://GitLab.Example.COM./grp/proj.git': ('https', 'gitlab.example.com', None, 'grp/proj'),
            'http://gitlab.example.com:8080/grp/sub/deeper/proj/': ('http', 'gitlab.example.com', 8080,
                                                                    'grp/sub/deeper/proj'),
            'https://gitlab.example.com/Grp/Proj.GIT': ('https', 'gitlab.example.com', None, 'Grp/Proj.GIT'),
            '  https://github.com/owner/repo.git  ': ('https', 'github.com', None, 'owner/repo'),
            'https://10.0.0.5:8443/single': ('https', '10.0.0.5', 8443, 'single'),
            'https://[fd00::5]/grp/proj': ('https', 'fd00::5', None, 'grp/proj'),
            'https://gitlab.example.com/grp/proj.git.git': ('https', 'gitlab.example.com', None, 'grp/proj.git'),
        }
        for uri, (scheme, host, port, path) in cases.items():
            with self.subTest(uri=uri):
                ref = self.ref(uri)
                self.assertEqual((ref.scheme, ref.host, ref.port, ref.path), (scheme, host, port, path))

    def test_refused(self):
        from services.integrations.urls import RepositoryAddressError
        for uri in ['', '   ', None, 'gitlab.example.com/grp/proj', 'ssh://git@gitlab.example.com/grp/proj.git',
                    'git@gitlab.example.com:grp/proj.git', 'https://user:token@gitlab.example.com/grp/proj',
                    'https://oauth2@gitlab.example.com/grp/proj', 'https://gitlab.example.com/grp/proj?ref=main',
                    'https://gitlab.example.com/grp/proj#readme', 'https://gitlab.example.com', 'https://gitlab.example.com/',
                    'https://gitlab.example.com/.git', 'https:///grp/proj', 'https://gitlab.example.com:99999/g/p',
                    'https://gitlab.example.com/grp/../proj', 'https://gitlab.example.com/grp//proj',
                    'https://gitlab.example.com/grp/pr\x01oj', 'https://gitlab.example.com/grp/pro j']:
            with self.subTest(uri=uri):
                with self.assertRaises(RepositoryAddressError):
                    self.ref(uri)

    def test_try_answers_none_instead(self):
        from services.integrations.urls import try_repository_ref
        self.assertIsNone(try_repository_ref('ssh://git@gitlab.example.com/grp/proj.git'))
        self.assertEqual(try_repository_ref('https://gitlab.example.com/grp/proj').path, 'grp/proj')

    def test_the_error_does_not_repeat_a_credential(self):
        from services.integrations.urls import RepositoryAddressError
        with self.assertRaises(RepositoryAddressError) as caught:
            self.ref('https://user:INTG03-URL-SECRET@gitlab.example.com/grp/proj')
        self.assertNotIn('INTG03-URL-SECRET', str(caught.exception))
        self.assertNotIn('INTG03-URL-SECRET', repr(caught.exception))

    def test_host_normalisation(self):
        from services.integrations.urls import normalise_host
        self.assertEqual(normalise_host('GitLab.Example.COM.'), 'gitlab.example.com')
        self.assertEqual(normalise_host('[FD00::5]'), 'fd00::5')
        self.assertEqual(normalise_host(''), '')
        self.assertEqual(normalise_host(None), '')


class ProviderTableTest(unittest.TestCase):
    """`services/integrations/providers.py`: GitLab opened in INTG-03 (D2), GitHub in INTG-04 part A, Jira in INTG-05
    part C, Azure DevOps in INTG-07 part A and Bitbucket in INTG-08 part A: every row is open."""

    def test_the_open_providers_and_the_order_is_k1(self):
        from services.integrations.providers import PROVIDERS, enabled_providers
        self.assertEqual(list(PROVIDERS), ['gitlab', 'github', 'jira', 'azure_devops', 'bitbucket'])
        # INTG-05 part C opened Jira (Cloud, issues only); INTG-07 part A1 opened Azure DevOps (the form follows in A2);
        # INTG-08 part A opened Bitbucket (Cloud and Data Center, SCM only).
        self.assertEqual([spec.name for spec in enabled_providers()],
                         ['gitlab', 'github', 'jira', 'azure_devops', 'bitbucket'])

    def test_gitlabs_row(self):
        from services.integrations.providers import provider
        gitlab = provider('gitlab')
        self.assertEqual((gitlab.label, gitlab.editions, gitlab.auth_kinds, gitlab.cloud_web_url,
                          gitlab.clone_username, gitlab.capabilities),
                         ('GitLab', ('cloud', 'self_hosted'), ('private_token', 'bearer'), 'https://gitlab.com',
                          'oauth2', frozenset({'scm', 'issues'})))

    def test_the_api_address(self):
        from services.integrations.providers import api_url
        self.assertEqual(api_url('gitlab', 'cloud', 'https://gitlab.com'), 'https://gitlab.com/api/v4')
        self.assertEqual(api_url('gitlab', 'self_hosted', 'https://git.example.com/gitlab/'),
                         'https://git.example.com/gitlab/api/v4')
        # INTG-05 part C: Jira Cloud's is `<site>/rest/api/3` (C-2); INTG-06 part B: Data Center's (`self_hosted`) is
        # `<address>/rest/api/2`, the context path kept.
        self.assertEqual(api_url('jira', 'cloud', 'https://acme.atlassian.net'), 'https://acme.atlassian.net/rest/api/3')
        self.assertEqual(api_url('jira', 'self_hosted', 'https://jira.corp.example/jira'),
                         'https://jira.corp.example/jira/rest/api/2')
        for name, edition in (('gitlab', 'server'), ('jira', 'server'), ('github', 'server'), ('nope', 'cloud')):
            with self.subTest(name=name, edition=edition), self.assertRaises(ValueError):
                api_url(name, edition, 'https://example.com')

    def test_the_tracker_class_path_is_real_and_reading_the_table_imports_nothing(self):
        import importlib
        import subprocess
        from services.integrations.providers import provider
        module, _, name = provider('gitlab').tracker_class.rpartition('.')
        self.assertTrue(hasattr(importlib.import_module(module), name))
        probe = ('import sys; import services.integrations.providers; '
                 'print(sorted(m for m in sys.modules if m.startswith(("services.issue_tracker", "requests"))))')
        out = subprocess.run([sys.executable, '-c', probe], capture_output=True, text=True, check=True,
                             cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(out.stdout.strip(), '[]')

    def test_the_label_of_an_unknown_provider_is_its_name(self):
        from services.integrations.providers import label_of
        self.assertEqual((label_of('gitlab'), label_of('gitea')), ('GitLab', 'gitea'))


if __name__ == '__main__':
    unittest.main()
