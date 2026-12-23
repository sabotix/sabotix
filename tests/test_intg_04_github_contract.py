"""INTG-04 part C: the provider contract on GitHub (plan §3.4, §3.12; mirrors `tests/test_intg_03_gitlab_contract.py`).

The `ScmContract` scenarios of INTG-03 part B, run against the GitHub-shaped server on 127.0.0.1
(`tests/integrations/fake_github.py`) with GitHub's own shapes. Two scenarios read differently on GitHub, and the
difference is the contract's, not a gap:

- a repository is `owner/repo` (GitHub has no subgroups), so the scenarios use `octo-corp/payments-api` and a
  GitLab-shaped `grp/sub/proj` is a refusal without a request;
- the tree is one request (`git/trees/{sha}?recursive=1`), not pages: "stops at its cap and says so" is GitHub's own
  `truncated` and our `TREE_MAX_ENTRIES` cut, and "a tree that ends is whole" is `truncated: false`.

What every provider must do (INTG-03 B): a ref resolves to its lower-case SHA, an unknown ref to None (a refusal, never
"the ref as is"); a cut walk says it was cut; only blobs are listed; a missing file is None; a missing repository is
None; the connection test is OK on a working credential, `auth` on a rejected one (with a reference, without the
provider's text) and `rate_limited` with `retry_after` on a 429; a clone address and a user name; and, since part C,
a clone credential.
"""
import os
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.fake_github import FakeGitHubServer

PAT = 'github_pat_11INTG04CONTRACT00000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
SECRET_TEXT = 'INTG04C-CONTRACT-PROVIDER-TEXT'
SHA = 'A' * 40
REPO = 'octo-corp/payments-api'


def _quiet_proxies(test_case):
    """No proxy from the developer's shell: the server is on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class GitHubScmContractTest(unittest.TestCase):

    def setUp(self):
        from services.integrations import github_app
        from services.integrations.scm import github
        for reset in (github_app.forget_tokens, github.reset_pacing):
            reset()
            self.addCleanup(reset)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        _quiet_proxies(self)
        self.server = FakeGitHubServer(pats=(PAT,)).__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def scm(self):
        from services.integrations.scm.github import GitHubScmProvider
        connection = SimpleNamespace(provider='github', id=12, key='12', name='GitHub', host='github.com',
                                     edition='cloud', web_url='https://github.com', api_url=self.server.api_url,
                                     effective_api_url=self.server.api_url, auth_kind='pat', app_id=None,
                                     installation_id=None, ca_bundle_pem=None, legacy=False,
                                     updated_at=datetime(2026, 10, 4, 9, 0))
        return GitHubScmProvider(connection, secret=PAT)

    def assert_credential_sent(self):
        seen = self.server.seen[-1]
        self.assertEqual(seen.headers.get('authorization'), f'Bearer {PAT}')
        self.assertNotIn('private-token', seen.headers)

    # -- the hooks, in GitHub's shapes ----------------------------------------------------------------------------

    def script_ref(self, repo, ref, sha):
        if sha:
            self.server.on('GET', f'/repos/{repo}/commits/{ref}', 200, sha,
                           headers={'Content-Type': 'application/vnd.github.sha'})
        else:
            self.server.on('GET', f'/repos/{repo}/commits/{ref}', 422,
                           {'message': f'No commit found for SHA: {ref}'})

    def script_ref_status(self, repo, status):
        self.server.on('GET', f'/repos/{repo}/commits/main', status, {'message': 'Not Found'})

    def script_tree(self, repo, sha, blobs, truncated):
        tree = [{'type': 'blob', 'path': f'src/{n}.py'} for n in range(blobs)] + [{'type': 'tree', 'path': 'src'}]
        self.server.on('GET', f'/repos/{repo}/git/trees/{sha}', 200, {'sha': sha, 'tree': tree,
                                                                       'truncated': truncated})

    def script_file(self, repo, path, content):
        url = f'/repos/{repo}/contents/{path}'
        if content is None:
            self.server.on('GET', url, 404, {'message': 'Not Found'})
        else:
            self.server.on('GET', url, 200, content, headers={'Content-Type': 'application/vnd.github.raw'})

    def script_repository(self, repo, document):
        self.server.on('GET', f'/repos/{repo}', 404 if document is None else 200, document or {'message': 'Not Found'})

    def script_connection_test(self, status, retry_after=None):
        headers = {'Retry-After': str(retry_after)} if retry_after is not None else {}
        if status == 200:
            return      # the server answers `GET /user` and `GET /user/repos` for a token it was given
        self.server.on('GET', '/user', status, {'message': f'{status} {SECRET_TEXT}'}, headers=headers)

    # -- the scenarios (INTG-03 B's, in GitHub's shapes) ---------------------------------------------------------------

    def test_a_ref_resolves_to_its_lower_case_sha(self):
        self.script_ref(REPO, 'main', SHA)
        self.assertEqual(self.scm().resolve_ref(REPO, 'main'), SHA.lower())
        self.assert_credential_sent()

    def test_an_unknown_ref_or_repository_is_a_refusal(self):
        self.script_ref(REPO, 'nope', None)
        self.assertIsNone(self.scm().resolve_ref(REPO, 'nope'))
        self.script_ref_status(REPO, 404)
        self.assertIsNone(self.scm().resolve_ref(REPO, 'main'))

    def test_a_cut_tree_says_so_and_lists_only_blobs(self):
        self.script_tree(REPO, SHA.lower(), blobs=200, truncated=True)
        paths, truncated = self.scm().list_tree(REPO, SHA.lower())
        self.assertTrue(truncated)
        self.assertEqual(len(paths), 200)
        self.assertTrue(all(path.startswith('src/') for path in paths), 'only blobs are listed')

    def test_a_tree_that_ends_is_whole(self):
        self.script_tree(REPO, SHA.lower(), blobs=103, truncated=False)
        paths, truncated = self.scm().list_tree(REPO, SHA.lower())
        self.assertFalse(truncated)
        self.assertEqual(len(paths), 103)
        self.assertEqual(len(self.server.seen), 1, 'one request, not pages')

    def test_a_file_is_read_and_a_missing_one_is_none(self):
        self.script_file(REPO, 'app/main.py', 'print(1)\n')
        self.assertEqual(self.scm().get_file(REPO, 'app/main.py', 'v1'), 'print(1)\n')
        self.script_file(REPO, 'app/gone.py', None)
        self.assertIsNone(self.scm().get_file(REPO, 'app/gone.py', 'v1'))

    def test_a_missing_repository_is_none(self):
        self.script_repository(REPO, None)
        self.assertIsNone(self.scm().get_repository(REPO))

    def test_the_connection_test_passes_on_a_working_credential(self):
        self.script_connection_test(200)
        result = self.scm().test_connection()
        self.assertTrue(result.ok, result.message)
        self.assertEqual(result.status, 200)

    def test_a_rejected_credential_is_auth_with_a_reference_and_without_the_providers_text(self):
        self.script_connection_test(401)
        result = self.scm().test_connection()
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'auth', 401))
        self.assertRegex(result.message, r'\(reference [0-9a-f]{12}\)\.$')
        self.assertNotIn(SECRET_TEXT, result.message)
        self.assertNotIn(PAT, repr(result))

    def test_a_rate_limit_is_rate_limited_with_its_retry_after(self):
        self.script_connection_test(429, retry_after=30)
        # A 429 is retried once its Retry-After has passed; the retry budget is 10 seconds, so 30 is not waited.
        result = self.scm().test_connection()
        self.assertEqual((result.ok, result.error_class), (False, 'rate_limited'))
        self.assertEqual(result.info.get('retry_after'), 30)

    def test_the_clone_address_user_name_and_credential(self):
        scm = self.scm()
        self.assertEqual(scm.clone_url(REPO), f'https://github.com/{REPO}.git')
        self.assertEqual(scm.clone_username(), 'x-access-token')
        self.assertEqual(scm.clone_credential(REPO), PAT)

    def test_a_gitlab_shaped_path_is_a_refusal_without_a_request(self):
        scm = self.scm()
        self.assertIsNone(scm.resolve_ref('grp/sub/proj', 'main'))
        self.assertEqual(scm.list_tree('grp/sub/proj', SHA.lower()), ([], True))
        self.assertIsNone(scm.get_file('grp/sub/proj', 'a.py', 'main'))
        self.assertEqual(self.server.seen, [])

    def test_the_requests_are_githubs(self):
        self.script_ref(REPO, 'main', SHA)
        self.scm().resolve_ref(REPO, 'main')
        (seen,) = self.server.requests_to(f'/repos/{REPO}/commits/main')
        self.assertEqual((seen.query, seen.headers['accept']), ({}, 'application/vnd.github.sha'))
        self.assertFalse(seen.headers['user-agent'].startswith('SecOps'), "requests' own User-Agent")


if __name__ == '__main__':
    unittest.main()
