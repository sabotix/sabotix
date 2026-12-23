"""OSS-01 R-09: the installation part of the public user guide.

The installation pages hold commands the rest of the guide must not (`operator_pages.txt`), and name the release with a
token the build fills. No build, no database: the tools are called as functions on small files. The build of the real
guide with the pages opened is not a test; it is the publication-day check.
"""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / 'userdocs' / 'tools'
CONTENT = ROOT / 'userdocs' / 'content'
sys.path.insert(0, str(TOOLS))

import check_public  # noqa: E402
import docs_lint  # noqa: E402

PAGES, ALLOWED = docs_lint.load_operator_pages(TOOLS)
COMMANDS = 'docker compose up\nkubectl get pods\nhttp://localhost:8080\n127.0.0.1\n'


def _patterns():
    return (docs_lint.load_patterns(TOOLS / 'forbidden.txt')
            + docs_lint.load_patterns(TOOLS / 'forbidden-public.txt'))


def _scan(site):
    problems = []
    check_public.scan_text_files(site, _patterns(), problems, operator_pages=PAGES, operator_allowed=ALLOWED)
    return problems


def _write(site, rel, text):
    path = site / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


def test_every_listed_page_exists_in_both_languages():
    assert PAGES
    for page in PAGES:
        for lang in ('en', 'tr'):
            assert (CONTENT / lang / f'{page}.md').is_file(), f'{lang}/{page}'


def test_every_page_of_the_installation_section_is_listed():
    for path in (CONTENT / 'en' / 'install').glob('*.md'):
        assert f'install/{path.stem}' in PAGES, path.name


def test_the_installation_pages_may_hold_commands_and_no_other_page_may(tmp_path):
    _write(tmp_path, 'en/install/installation-guide/index.html', COMMANDS)
    _write(tmp_path, 'tr/install/index.html', COMMANDS)
    assert _scan(tmp_path) == []
    _write(tmp_path, 'en/scans/manual-scans/index.html', COMMANDS)
    found = _scan(tmp_path)
    assert len(found) >= 4 and all(line.startswith('en/scans/manual-scans/index.html:') for line in found), found


def test_the_allowance_opens_nothing_else(tmp_path):
    _write(tmp_path, 'en/install/installation-guide/index.html', 'http://192.168.10.5/\n')
    assert any('192.168.10.5' in line for line in _scan(tmp_path))


def test_the_product_name_docker_compose_is_not_a_command(tmp_path):
    _write(tmp_path, 'en/start/first-setup/index.html', '<a href="x">Try with Docker Compose</a>\n')
    assert _scan(tmp_path) == []


def test_the_search_index_is_checked_entry_by_entry(tmp_path):
    def index(location):
        return json.dumps({'config': {}, 'docs': [{'location': location, 'title': 'T', 'text': 'docker run x'}]})

    _write(tmp_path, 'en/search/search_index.json', index('install/try-with-docker-compose/#start'))
    assert _scan(tmp_path) == []
    _write(tmp_path, 'en/search/search_index.json', index('scans/manual-scans/#start'))
    assert any('docker' in line for line in _scan(tmp_path))
    _write(tmp_path, 'en/search/search_index.json', 'docker run x')  # not an index: searched whole
    assert any('docker' in line for line in _scan(tmp_path))


def test_a_mistyped_allow_line_is_refused(tmp_path):
    (tmp_path / 'forbidden.txt').write_text('\\bkubectl\\b  # cluster commands\n', encoding='utf-8')
    (tmp_path / 'operator_pages.txt').write_text('page install/x\nallow kubectl\n', encoding='utf-8')
    with pytest.raises(docs_lint.SetupError):
        docs_lint.load_operator_pages(tmp_path)
    (tmp_path / 'operator_pages.txt').write_text('page install/x\nallow \\bkubectl\\b\n', encoding='utf-8')
    assert docs_lint.load_operator_pages(tmp_path) == (frozenset({'install/x'}), frozenset({'\\bkubectl\\b'}))


def test_no_file_means_no_allowance(tmp_path):
    assert docs_lint.load_operator_pages(tmp_path) == (frozenset(), frozenset())


def test_a_command_names_the_release_with_the_token_and_the_hook_fills_it():
    import hooks  # needs the docs group, as the other guide tests do: hooks.py imports MkDocs
    assert hooks.place_version('v@APP_VERSION@') == f'v{hooks.running_version()}'
    for lang in ('en', 'tr'):
        for page in PAGES:
            text = (CONTENT / lang / f'{page}.md').read_text(encoding='utf-8')
            # No release is typed into an image tag or an archive address: it would go stale at the next release.
            assert not re.search(r'(/dashboard|/scan-runner):\d', text), f'{lang}/{page}'
            assert not re.search(r'tags/v\d', text), f'{lang}/{page}'


def test_a_kubernetes_api_group_is_not_the_deployment_directory(tmp_path):
    _write(tmp_path, 'en/install/installation-guide/index.html', 'apiVersion: networking.k8s.io/v1\n')
    assert _scan(tmp_path) == []
    _write(tmp_path, 'en/install/installation-guide/index.html', 'see .k8s for the values\n')
    assert any('.k8s' in line for line in _scan(tmp_path))


def test_the_note_that_the_images_open_soon_goes_under_the_first_heading():
    import hooks_public  # needs the docs group, like hooks above
    for lang in ('en', 'tr'):
        for page in PAGES:
            text = (CONTENT / lang / f'{page}.md').read_text(encoding='utf-8')
            marked = hooks_public.images_soon_note(text, lang, f'{page}.md')
            note = f'!!! warning "{hooks_public.IMAGES_SOON[lang][0]}"'
            assert marked.count(note) == 1, f'{lang}/{page}'
            assert marked.index('\n# ') < marked.index(note) < marked.index('\n## '), f'{lang}/{page}'


def test_the_installation_pages_are_public():
    for lang in ('en', 'tr'):
        for page in PAGES:
            assert 'public: false' not in (CONTENT / lang / f'{page}.md').read_text(encoding='utf-8'), f'{lang}/{page}'


def test_the_repository_link_goes_at_the_end_of_the_header(monkeypatch, tmp_path):
    import hooks_public
    (tmp_path / 'services').mkdir()
    (tmp_path / 'services' / 'product_identity.py').write_text("SOURCE_REPOSITORY_URL = 'https://git.example/a/b'\n", encoding='utf-8')
    monkeypatch.setattr(hooks_public.common, 'REPO_ROOT', tmp_path)
    output = hooks_public.add_repository_link('<header><nav>x</nav>\n</header><nav></nav>', 'en', 'index.md')
    assert output.index('x') < output.index('href="https://git.example/a/b"') < output.index('</header>')
    assert output.count('git.example') == 1
