"""scripts/i18n_msgstr_check.py (I18N-13): keys unchanged, placeholders and tags equal, locks reported.

The checker runs as the plan runs it (`python -I`, its own process) on two small catalogues in tmp_path.
"""
import subprocess
import sys
from pathlib import Path

import pytest

CHECKER = Path(__file__).resolve().parent.parent / 'scripts' / 'i18n_msgstr_check.py'

BASE = '''msgid ""
msgstr ""
"Project-Id-Version: secops-center\\n"
"Content-Type: text/plain; charset=utf-8\\n"
"Plural-Forms: nplurals=1; plural=0;\\n"

#: templates/base.html:10
msgid "Widget uploaded successfully."
msgstr "Parçacık başarıyla yüklendi."

#: templates/base.html:20
#, python-format
msgid "Widget %(name)s added."
msgstr "'%(name)s' parçacığı eklendi."

#: templates/config/x.html:5
msgid "Read <strong>this</strong>:"
msgstr "<strong>Bunu</strong> okuyun:"

#: templates/config/x.html:9
#, python-format
msgid "%(n)d finding"
msgid_plural "%(n)d findings"
msgstr[0] "%(n)d bulgu"
'''


def run(tmp_path, work_text, *extra):
    (tmp_path / 'base.po').write_text(BASE, encoding='utf-8')
    (tmp_path / 'work.po').write_text(work_text, encoding='utf-8')
    for name in ('tests', 'userdocs/content/tr', 'userdocs/tools'):
        (tmp_path / name).mkdir(parents=True, exist_ok=True)
    args = list(extra) or ['--base-po', 'base.po']
    return subprocess.run([sys.executable, '-I', str(CHECKER), '--po', 'work.po', *args], cwd=tmp_path,
                          capture_output=True, text=True)


def test_an_unchanged_catalogue_passes(tmp_path):
    result = run(tmp_path, BASE)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'changed: 0  errors: 0  locks: 0' in result.stdout


def test_a_good_rewrite_passes_and_its_style_is_flagged_only(tmp_path):
    work = BASE.replace('"\'%(name)s\' parçacığı eklendi."', '"%(name)s parçacığı eklendi."')
    work = work.replace('"Parçacık başarıyla yüklendi."', '"Parçacık yüklendi, başarıyla."')
    result = run(tmp_path, work)
    assert result.returncode == 0, result.stdout
    assert 'changed: 2  errors: 0' in result.stdout
    assert "style flag ['başarıyla']" in result.stdout


@pytest.mark.parametrize('old, new, error', [
    ('"\'%(name)s\' parçacığı eklendi."', '"Parçacık eklendi."', 'placeholders differ'),
    ('"<strong>Bunu</strong> okuyun:"', '"Bunu okuyun:"', 'tags differ'),
    ('"<strong>Bunu</strong> okuyun:"', '"<strong>Bunu</strong> okuyun."', 'trailing punctuation class differs'),
    ('msgstr[0] "%(n)d bulgu"', 'msgstr[0] "bulgu"', 'placeholders differ'),
])
def test_a_broken_invariant_fails(tmp_path, old, new, error):
    result = run(tmp_path, BASE.replace(old, new))
    assert result.returncode == 1
    assert f'ERROR {error}' in result.stdout


def test_a_changed_key_set_fails(tmp_path):
    work = BASE.replace('msgid "Widget uploaded successfully."', 'msgid "Widget uploaded."')
    result = run(tmp_path, work)
    assert result.returncode == 1
    assert 'key set differs' in result.stdout


def test_a_changed_plural_header_fails(tmp_path):
    result = run(tmp_path, BASE.replace('nplurals=1; plural=0;', 'nplurals=2; plural=(n != 1);'))
    assert result.returncode == 1
    assert 'plural_forms header changed' in result.stdout


def test_an_old_msgstr_quoted_by_a_test_is_a_lock_not_an_error(tmp_path):
    (tmp_path / 'tests').mkdir(exist_ok=True)
    (tmp_path / 'tests' / 'test_widget.py').write_text("assert 'Parçacık başarıyla yüklendi.' in html\n", encoding='utf-8')
    result = run(tmp_path, BASE.replace('"Parçacık başarıyla yüklendi."', '"Parçacık yüklendi."'))
    assert result.returncode == 0
    assert 'locks: 1' in result.stdout
    assert 'LOCK' in result.stdout and 'tests/test_widget.py' in result.stdout


def test_list_prints_the_entries_of_a_file_and_a_line_range(tmp_path):
    result = run(tmp_path, BASE, '--list', 'templates/config/', '--lines', '1-6')
    assert result.returncode == 0
    assert 'EN: Read <strong>this</strong>:' in result.stdout
    assert '%(n)d finding' not in result.stdout
    assert '-- 1 entries' in result.stderr
