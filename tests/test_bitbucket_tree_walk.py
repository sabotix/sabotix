"""MS-SCOPE-01 follow-up: Bitbucket Cloud's tree walk reads a ~10,000-entry repository whole, lists a scope directory on
its own, and ends on a page cap, a time budget or `X-RateLimit-NearLimit`, always `truncated`.

A fake HTTP client (`tests/integrations/recorder.py`, patched at `Session.send`); nothing leaves the process and no
database is used.

- No scope: `src/{sha}/?max_depth=16&pagelen=100` and its own `next`, `CLOUD_TREE_MAX_PAGES` pages at most.
- With `scope_paths`: one listing per directory, `src/{sha}/{path}/`; pages, budget and hold are shared; a 404, a redirect
  or a file's bytes at a scope is empty, not a failure; `max_depth` counts from the scope.
- Data Center keeps `files?at=<sha>`, gets the time budget, and ignores a scope (the caller filters).
- `ProviderScmClient` hands the scope only to a provider that lists a scope directory itself.
"""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.recorder import Answer, Recorder
from tests.test_intg_08_bitbucket_scm import (API_TOKEN, CLOUD_BASE, CLOUD_REPO, DC_BASE, DC_REPO, DC_TOKEN, SHA,
                                              _no_pacing_and_a_public_address, cloud_connection, dc_connection)

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

MODULE = 'services.integrations.scm.bitbucket'
SRC = f'{CLOUD_BASE}/src/{SHA.lower()}/'


def entries(*paths, directories=(), next_url=None):
    values = [{'type': 'commit_file', 'path': p, 'size': 10, 'commit': {'hash': SHA.lower()}} for p in paths]
    values += [{'type': 'commit_directory', 'path': p, 'commit': {'hash': SHA.lower()}} for p in directories]
    body = {'pagelen': 100, 'page': 1, 'values': values}
    if next_url:
        body['next'] = next_url
    return body


def next_of(directory, page):
    """The `next` Cloud writes for `directory` ('' is the root)."""
    return (f'https://api.bitbucket.org{SRC}{directory}?max_depth=16&pagelen=100&page={page}')


class _Case(unittest.TestCase):

    def setUp(self):
        _no_pacing_and_a_public_address(self)
        self.recorder = Recorder().install(self)
        self.now = [0.0]

    def cloud(self, **kwargs):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        return BitbucketScmProvider(cloud_connection(), None, secret=API_TOKEN, clock=lambda: self.now[0], **kwargs)

    def dc(self):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        return BitbucketScmProvider(dc_connection(), None, secret=DC_TOKEN, clock=lambda: self.now[0])

    def slow(self, seconds, answer):
        """An answer that takes `seconds` of the (fake) clock."""
        def respond(_call):
            self.now[0] += seconds
            return answer
        return respond

    def requested(self):
        return [call.path for call in self.recorder.calls]


class CloudWholeRepositoryTest(_Case):

    def test_a_ten_thousand_entry_repository_is_read_whole(self):
        pages = []
        for n in range(100):
            more = next_of('', n + 2) if n < 99 else None
            pages.append(Answer(200, entries(*[f'd{n}/f{m}.txt' for m in range(100)], next_url=more)))
        self.recorder.on('GET', SRC, *pages)
        paths, truncated = self.cloud().list_tree(CLOUD_REPO, SHA)
        self.assertEqual((len(paths), truncated), (10_000, False))
        self.assertEqual(len(self.recorder.calls), 100)

    def test_the_page_cap_is_above_what_a_ten_thousand_entry_repository_needs(self):
        from services.integrations.scm import bitbucket
        self.assertGreaterEqual(bitbucket.CLOUD_TREE_MAX_PAGES * bitbucket.CLOUD_PAGELEN, 10_000)
        # Cloud's 1,000 repository requests an hour: one walk takes a small part of them.
        self.assertLessEqual(bitbucket.CLOUD_TREE_MAX_PAGES, 150)

    def test_the_page_cap_ends_the_walk_truncated(self):
        self.recorder.on('GET', SRC, *[Answer(200, entries(f'f{n}.txt', next_url=next_of('', n + 2)))
                                       for n in range(5)])
        with patch(f'{MODULE}.CLOUD_TREE_MAX_PAGES', 3):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['f0.txt', 'f1.txt', 'f2.txt'], True))
        self.assertEqual(len(self.recorder.calls), 3)

    def test_the_last_page_at_the_cap_is_a_whole_list(self):
        self.recorder.on('GET', SRC, Answer(200, entries('a', next_url=next_of('', 2))), Answer(200, entries('b')))
        with patch(f'{MODULE}.CLOUD_TREE_MAX_PAGES', 2):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a', 'b'], False))

    def test_the_time_budget_ends_the_walk_truncated(self):
        self.recorder.on('GET', SRC, *[self.slow(16, Answer(200, entries(f'f{n}', next_url=next_of('', n + 2))))
                                       for n in range(5)])
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['f0', 'f1'], True))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_walk_inside_the_budget_is_whole(self):
        self.recorder.on('GET', SRC, self.slow(10, Answer(200, entries('a', next_url=next_of('', 2)))),
                         self.slow(10, Answer(200, entries('b'))))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a', 'b'], False))

    def test_the_budget_is_thirty_seconds(self):
        from services.integrations.scm import bitbucket
        self.assertEqual(bitbucket.TREE_MAX_SECONDS, 30)

    def test_near_the_hourly_limit_the_walk_stops(self):
        self.recorder.on('GET', SRC, Answer(200, entries('a', next_url=next_of('', 2)),
                                            {'X-RateLimit-NearLimit': 'true'}))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a'], True))
        self.assertEqual(len(self.recorder.calls), 1)


class CloudScopeTest(_Case):

    def test_each_scope_directory_is_listed_on_its_own(self):
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/app.py', 'src/lib/requirements.txt')))
        self.recorder.on('GET', f'{SRC}web/app/', Answer(200, entries('web/app/package-lock.json')))
        paths, truncated = self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['src', 'web/app'])
        self.assertEqual((paths, truncated), (['src/app.py', 'src/lib/requirements.txt', 'web/app/package-lock.json'],
                                              False))
        self.assertEqual(self.requested(), [f'{SRC}src/', f'{SRC}web/app/'])
        self.assertEqual(self.recorder.calls[0].params, {'max_depth': '16', 'pagelen': '100'})

    def test_overlapping_scopes_list_a_file_once(self):
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/lib/a.txt', 'src/b.txt')))
        self.recorder.on('GET', f'{SRC}src/lib/', Answer(200, entries('src/lib/a.txt')))
        paths, truncated = self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['src', 'src/lib', 'src/'])
        self.assertEqual((paths, truncated), (['src/lib/a.txt', 'src/b.txt'], False))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_path_segment_is_encoded(self):
        self.recorder.on('GET', f'{SRC}my%20dir/x%23y/', Answer(200, entries('my dir/x#y/Gemfile.lock')))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['my dir/x#y']),
                         (['my dir/x#y/Gemfile.lock'], False))

    def test_a_scope_with_nothing_is_empty_not_a_failure(self):
        self.recorder.on('GET', f'{SRC}gone/', Answer(404, {'type': 'error'}))
        self.recorder.on('GET', f'{SRC}lfs/', Answer(301, '', {'Location': 'https://media.example/x'}))
        self.recorder.on('GET', f'{SRC}poetry.lock/', Answer(200, '[[package]]\nname = "x"\n',
                                                              {'Content-Type': 'text/plain'}))
        self.recorder.on('GET', f'{SRC}package.json/', Answer(200, {'values': [1], 'name': 'a-json-file'}))
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/a.py')))
        paths, truncated = self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['gone', 'lfs', 'poetry.lock',
                                                                                'package.json', 'src'])
        self.assertEqual((paths, truncated), (['src/a.py'], False))
        self.assertEqual(len(self.recorder.calls), 5)

    def test_a_refused_scope_keeps_what_was_read_and_is_truncated(self):
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/a.py')))
        self.recorder.on('GET', f'{SRC}web/', Answer(403, {'type': 'error'}))
        with self.assertLogs(MODULE, level='WARNING'):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['src', 'web', 'api']),
                             (['src/a.py'], True))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_scope_listing_follows_its_own_next_only(self):
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/a', next_url=next_of('src/', 2))))
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/b')))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['src']), (['src/a', 'src/b'], False))
        self.assertEqual(self.recorder.calls[1].params, {'max_depth': '16', 'pagelen': '100', 'page': '2'})
        # The root listing is not this scope's listing.
        self.recorder.calls.clear()
        self.recorder.on('GET', f'{SRC}src/', Answer(200, entries('src/a', next_url=next_of('', 2))))
        with self.assertLogs(MODULE, level='WARNING'):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['src']), (['src/a'], True))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_pages_are_shared_by_all_scopes(self):
        self.recorder.on('GET', f'{SRC}a/', Answer(200, entries('a/1')))
        self.recorder.on('GET', f'{SRC}b/', Answer(200, entries('b/1')))
        with patch(f'{MODULE}.CLOUD_TREE_MAX_PAGES', 2):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['a', 'b', 'c']),
                             (['a/1', 'b/1'], True))
        self.assertEqual(self.requested(), [f'{SRC}a/', f'{SRC}b/'])

    def test_the_time_budget_is_shared_by_all_scopes(self):
        self.recorder.on('GET', f'{SRC}a/', self.slow(31, Answer(200, entries('a/1'))))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['a', 'b']), (['a/1'], True))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_the_near_limit_hold_ends_the_walk_before_the_next_scope(self):
        self.recorder.on('GET', f'{SRC}a/', Answer(200, entries('a/1'), {'X-RateLimit-NearLimit': 'true'}))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['a', 'b']), (['a/1'], True))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_the_depth_limit_counts_from_the_scope(self):
        # A scope two levels down: 17 segments is 15 below it (listed), 18 is 16 below it (cut).
        listed = '/'.join(['a', 'b'] + [f'd{n}' for n in range(15)])
        self.recorder.on('GET', f'{SRC}a/b/', Answer(200, entries('a/b/x', directories=(listed,))))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['a/b']), (['a/b/x'], False))
        self.recorder.on('GET', f'{SRC}a/b/', Answer(200, entries('a/b/x', directories=(listed + '/more',))))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['a/b']), (['a/b/x'], True))

    def test_a_scope_that_is_no_path_is_not_asked(self):
        self.recorder.on('GET', SRC, Answer(200, entries('Gemfile.lock')))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=['../x', 'a/./b']),
                         (['Gemfile.lock'], False))
        self.assertEqual(self.requested(), [SRC])

    def test_no_scope_reads_the_whole_repository(self):
        self.recorder.on('GET', SRC, Answer(200, entries('a')), Answer(200, entries('b')))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=[]), (['a'], False))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA, scope_paths=None), (['b'], False))


class DataCenterTest(_Case):

    def page(self, *paths, next_start=None):
        body = {'size': len(paths), 'limit': 1000, 'start': 0, 'isLastPage': next_start is None, 'values': list(paths)}
        if next_start is not None:
            body['nextPageStart'] = next_start
        return body

    def test_a_scope_is_ignored_the_caller_filters(self):
        self.recorder.on('GET', f'{DC_BASE}/files', Answer(200, self.page('pom.xml', 'src/a.py')))
        self.assertEqual(self.dc().list_tree(DC_REPO, SHA, scope_paths=['src']), (['pom.xml', 'src/a.py'], False))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_the_time_budget_ends_the_walk_truncated(self):
        self.recorder.on('GET', f'{DC_BASE}/files', self.slow(31, Answer(200, self.page('a', next_start=1))),
                         Answer(200, self.page('b')))
        self.assertEqual(self.dc().list_tree(DC_REPO, SHA), (['a'], True))
        self.assertEqual(len(self.recorder.calls), 1)


class ProviderClientScopeTest(unittest.TestCase):
    """`ProviderScmClient` passes `scope_paths` only to a provider that says it lists a scope directory itself."""

    def client(self, provider):
        from services.manual_scan_scm_service import ProviderScmClient
        client = ProviderScmClient(SimpleNamespace(provider='x'))
        patcher = patch.object(ProviderScmClient, '_provider', return_value=provider)
        patcher.start()
        self.addCleanup(patcher.stop)
        return client

    def test_a_provider_that_lists_scopes_gets_them(self):
        calls = []

        class Scoped:
            lists_scope_directories = True

            def list_tree(self, repo, sha, scope_paths=None):
                calls.append(scope_paths)
                return ['a'], False

        client = self.client(Scoped())
        self.assertEqual(client.list_repository_tree('r', 'ref', scope_paths=['src']), (['a'], False))
        self.assertEqual(client.list_repository_tree('r', 'ref', scope_paths=[]), (['a'], False))
        self.assertEqual(calls, [['src'], None])

    def test_another_provider_is_called_as_before(self):
        class Plain:
            def list_tree(self, repo, sha):
                return ['a'], False

        self.assertEqual(self.client(Plain()).list_repository_tree('r', 'ref', scope_paths=['src']), (['a'], False))

    def test_bitbucket_says_so_and_github_and_azure_do_not(self):
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        from services.integrations.scm.github import GitHubScmProvider
        self.assertTrue(BitbucketScmProvider.lists_scope_directories)
        self.assertFalse(getattr(GitHubScmProvider, 'lists_scope_directories', False))
        self.assertFalse(getattr(AzureDevOpsScmProvider, 'lists_scope_directories', False))


if __name__ == '__main__':
    unittest.main()
