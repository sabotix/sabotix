"""MS-SCOPE-01: a cut-off listing is not a complete one, and the manifest refusal is about manifest scanners.

Plan: internal plan MS-SCOPE-TRUNCATED-01.

- D1: Semgrep and Gitleaks read source files, never a manifest: a Dockerfile-only scope does not refuse them; Trivy
  with Semgrep on it is refused, and the sentence names Trivy and says Semgrep can run without it.
- D2: a truncated listing never refuses, and its warning is the truncated one, with how far the listing got.
- D3: GitLab's tree walk follows pages past ten, lists a scope directory with `path`, takes a missing scope directory
  as empty, and stops at its page cap and its time budget with `truncated`.

Pure: no database and no application context (a fake HTTP client stands in for the connection).
"""
import pytest

import services.manual_scan_scm_service as scm
import services.manual_scan_service as ms
from services.integrations.scm import gitlab as gl

SHA = 'a' * 40
REPO = 'grp/proj'
DOCKERFILE_ONLY = ['.docker/Dockerfile', 'app/main.py', 'README.md']


# -- D1: the refusal is about scanners that read manifests ----------------------------------------------------------

@pytest.mark.parametrize('scanners', [['Semgrep'], ['Gitleaks'], ['Semgrep', 'Gitleaks']])
def test_a_source_scanner_is_not_refused_on_a_dockerfile_only_scope(scanners):
    snapshot = scm.detect_manifests(DOCKERFILE_ONLY)
    assert snapshot['warning']                       # the scope still says what it cannot give a dependency scanner
    assert scm.assert_dispatchable_scope(snapshot, scanners) is True


@pytest.mark.parametrize('paths', [['go.work'], ['pom.xml'], ['App/App.csproj'], ['bom.cdx.json']])
def test_a_source_scanner_is_not_refused_on_any_manifest_only_scope(paths):
    snapshot = scm.detect_manifests(paths)
    assert scm.assert_dispatchable_scope(snapshot, ['Semgrep'], build_sca_enabled=False) is True


@pytest.mark.parametrize('scanner', list(scm.MANIFEST_SCANNERS))
def test_a_manifest_scanner_is_still_refused_on_a_dockerfile_only_scope(scanner):
    snapshot = scm.detect_manifests(DOCKERFILE_ONLY)
    with pytest.raises(ms.ScopeError) as caught:
        scm.assert_dispatchable_scope(snapshot, [scanner])
    assert 'container build definitions (.docker/Dockerfile)' in str(caught.value)


def test_no_scanners_said_keeps_the_old_rule():
    with pytest.raises(ms.ScopeError):
        scm.assert_dispatchable_scope(scm.detect_manifests(DOCKERFILE_ONLY))


def test_the_manifest_scanners_are_the_dependency_scanners_only():
    assert set(scm.MANIFEST_SCANNERS) == {'Trivy', 'OSV-Scanner', 'Dependency-Check', 'Syft', 'Grype'}


def test_a_mixed_selection_is_refused_and_the_sentence_names_the_scanner_and_the_others():
    snapshot = scm.detect_manifests(DOCKERFILE_ONLY)
    with pytest.raises(ms.ScopeError) as caught:
        scm.assert_dispatchable_scope(snapshot, ['Trivy', 'Semgrep'])
    text = str(caught.value)
    assert 'Trivy' in text and 'Semgrep' in text and '.docker/Dockerfile' in text
    assert 'Deselect Trivy to queue Semgrep' in text
    # carried untranslated (I18N-09): a msgid and its values, never the formatted sentence
    assert '%(scanners)s' in caught.value.msgid
    assert caught.value.params == {'names': '.docker/Dockerfile', 'scanners': 'Trivy', 'others': 'Semgrep'}


@pytest.mark.parametrize('paths, fragment', [
    (['pom.xml'], 'build-required manifests (pom.xml)'),
    (['App/App.csproj'], '.NET project files (App/App.csproj)'),
    (['bom.cdx.json'], 'SBOM files (bom.cdx.json)'),
])
def test_every_kind_of_mixed_refusal_names_what_is_refused(paths, fragment):
    with pytest.raises(ms.ScopeError) as caught:
        scm.assert_dispatchable_scope(scm.detect_manifests(paths), ['OSV-Scanner', 'Syft', 'Gitleaks'])
    text = str(caught.value)
    assert fragment in text
    assert 'Deselect OSV-Scanner, Syft to queue Gitleaks' in text


def test_a_supported_manifest_is_never_refused():
    snapshot = scm.detect_manifests(['poetry.lock', '.docker/Dockerfile'])
    assert scm.assert_dispatchable_scope(snapshot, ['Trivy', 'Semgrep']) is True


# -- D2: a truncated listing says so first and never refuses ---------------------------------------------------------

def test_a_truncated_dockerfile_only_listing_warns_with_the_truncation_and_is_not_refused():
    snapshot = scm.detect_manifests(DOCKERFILE_ONLY, truncated=True)
    assert snapshot['warning'] == ('The repository listing stopped after 3 files, so the manifest detection did not '
                                   'see the whole scope.')
    assert 'container build definitions' not in snapshot['warning']
    for scanners in (['Trivy'], ['Trivy', 'Semgrep'], ['Semgrep'], None):
        assert scm.assert_dispatchable_scope(snapshot, scanners) is True


@pytest.mark.parametrize('paths', [['pom.xml'], ['App/App.csproj'], ['bom.cdx.json'], ['go.work']])
def test_a_truncated_listing_with_only_unsupported_manifests_is_not_refused(paths):
    snapshot = scm.detect_manifests(paths, truncated=True)
    assert snapshot['warning'].startswith('The repository listing stopped after 1 files')
    assert scm.assert_dispatchable_scope(snapshot, ['Trivy']) is True


def test_a_truncated_listing_without_a_count_keeps_the_old_sentence():
    snapshot = scm.detect_manifests([], truncated=True)
    assert snapshot['warning'] == ('The repository listing was truncated, so the manifest detection did not see the '
                                   'whole scope.')
    # a snapshot stored before `listed_files` existed has the same sentence
    snapshot.pop('listed_files')
    assert scm.scope_warning(snapshot) == snapshot['warning']


def test_a_truncated_listing_that_saw_a_supported_manifest_is_unchanged():
    snapshot = scm.detect_manifests(['poetry.lock'], truncated=True)
    assert snapshot['warning'] is None
    assert scm.assert_dispatchable_scope(snapshot, ['Trivy']) is True


def test_a_complete_dockerfile_only_listing_still_warns_for_dependency_scanners():
    snapshot = scm.detect_manifests(DOCKERFILE_ONLY, truncated=False)
    assert 'only contains container build definitions' in snapshot['warning']


# -- D3: GitLab's tree walk ---------------------------------------------------------------------------------------------

class _Response:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body

    def json(self):
        return self._body


class _FakeHttp:
    """Answers `repository/tree` from a function of the request's params; remembers every call."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def get(self, path, params=None, **kwargs):
        self.calls.append((path, dict(params or {})))
        return self.answer(dict(params or {}))


def _blobs(prefix, page, count=100):
    return [{'type': 'blob', 'path': f'{prefix}/p{page}-{n}.py'} for n in range(count)]


def _provider(http, clock=None):
    return gl.GitLabScmProvider(None, http, clock=clock)


def test_the_walk_follows_pages_past_ten_and_reads_a_7000_entry_repository_whole():
    last = 70

    def answer(params):
        page = params['page']
        return _Response(200, _blobs('src', page) if page < last else _blobs('src', page, 7))

    http = _FakeHttp(answer)
    paths, truncated = _provider(http).list_tree(REPO, SHA)
    assert truncated is False
    assert len(paths) == 69 * 100 + 7
    assert len(http.calls) == 70
    assert all('path' not in params for _, params in http.calls)       # no scope: the whole repository


def test_the_walk_stops_at_the_new_cap_with_truncated():
    assert gl.TREE_MAX_PAGES == 100
    http = _FakeHttp(lambda params: _Response(200, _blobs('src', params['page'])))
    paths, truncated = _provider(http).list_tree(REPO, SHA)
    assert truncated is True
    assert len(http.calls) == gl.TREE_MAX_PAGES
    assert len(paths) == gl.TREE_MAX_PAGES * 100


def test_a_scope_is_listed_by_directory_with_path_and_shares_the_page_budget():
    def answer(params):
        return _Response(200, _blobs(params['path'], params['page'], 3))

    http = _FakeHttp(answer)
    paths, truncated = _provider(http).list_tree(REPO, SHA, scope_paths=['api', 'web/ui'])
    assert truncated is False
    assert [params['path'] for _, params in http.calls] == ['api', 'web/ui']
    assert len(paths) == 6 and paths[0].startswith('api/') and paths[-1].startswith('web/ui/')
    # the cap is shared by all the directories, not given to each
    http = _FakeHttp(lambda params: _Response(200, _blobs(params['path'], params['page'])))
    paths, truncated = _provider(http).list_tree(REPO, SHA, scope_paths=['a', 'b'], max_pages=3)
    assert (truncated, len(http.calls)) == (True, 3)


def test_a_scope_directory_that_is_not_in_the_commit_is_empty_not_a_failure():
    def answer(params):
        if params['path'] == 'gone':
            return _Response(404, {'message': '404 Tree Not Found'})
        return _Response(200, _blobs(params['path'], 1, 2))

    paths, truncated = _provider(_FakeHttp(answer)).list_tree(REPO, SHA, scope_paths=['gone', 'api'])
    assert truncated is False and len(paths) == 2


def test_a_404_without_a_scope_is_a_failure():
    paths, truncated = _provider(_FakeHttp(lambda params: _Response(404, {}))).list_tree(REPO, SHA)
    assert (paths, truncated) == ([], True)


def test_overlapping_scope_directories_list_a_file_once():
    http = _FakeHttp(lambda params: _Response(200, [{'type': 'blob', 'path': 'a/b/x.py'}]))
    paths, _ = _provider(http).list_tree(REPO, SHA, scope_paths=['a', 'a/b'])
    assert paths == ['a/b/x.py']


def test_a_slow_gitlab_ends_the_walk_on_its_time_budget_truncated():
    now = {'t': 0.0}

    def answer(params):
        now['t'] += 10.0                                  # every page takes ten seconds
        return _Response(200, _blobs('src', params['page']))

    http = _FakeHttp(answer)
    paths, truncated = _provider(http, clock=lambda: now['t']).list_tree(REPO, SHA)
    assert truncated is True
    assert len(http.calls) == 4                           # checked at 0, 10, 20, 30 s (within budget); 40 s is not
    assert len(paths) == 400
