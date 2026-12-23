"""TEST-TIERS step 3: every test that guards the whole tree is named in tests/guard_set.txt.

A guard is a test that fails on a change anywhere: it walks the source tree (`rglob`, `glob`, `os.walk`, `iterdir`
over the repository's own directories, or `ast.parse` of every file in such a walk), or it asserts a ceiling on the
number of SQL statements a page issues. A targeted run of the files a change touched never includes one, so the
failure shows up in the next full suite, an hour later. `tests/guard_set.txt` lists them in two sections that a run
appends to its own files (`[lite]` always, `[full]` as well for the organizer's run); an `[exempt]` section names a
test that matches the patterns but only scans its own fixtures, with the reason.

This check reads the text of the test files (no import, no network, no subprocess, same as test_skip_inventory.py)
and fails when

* a test file matches one of the patterns and is in none of the three sections, or
* a name in the list is not a file under tests/, appears twice, or has no comment saying why.

Fix it by adding the file to `[lite]` (cheap: a few seconds) or `[full]` (a page budget or an inventory that takes
longer), or to `[exempt]` with the reason it does not read the tree. Do not edit this test. A guard that only the
private tree has (the export manifest leaves it out of the public tree) keeps its line, with a comment that starts with
`PRIVATE-TREE:`; the existence check skips such a line.
"""
import ast
import re
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
LIST = TESTS / 'guard_set.txt'
SECTIONS = ('lite', 'full', 'exempt')

#: A list entry whose comment starts with this is a guard that exists in the private tree only.
PRIVATE_TREE = 'PRIVATE-TREE:'

#: Calls that list or walk a directory.
WALK_CALLS = {'rglob', 'glob', 'iglob', 'walk', 'iterdir', 'scandir', 'listdir'}

#: A directory is the repository's own when the path expression names the repository root or one of its source
#: folders. The expression is followed through the assignments of the same file (`SOURCE = ROOT / 'services'`).
ROOT_NAME = re.compile(r'\b(ROOT|REPO_ROOT|REPO|PROJECT_ROOT|BASE_DIR|REPO_DIR|APP_ROOT)\b')
SOURCE_DIR = re.compile(
    r'''['"](routes|services|templates|static|models|scripts|translations|userdocs|scan-runner|utils|docs|plans|'''
    r'''tests|ci_generator|keycloak-theme|\.k8s|\.docker)['"/]''')
#: A path under these is a scratch or fixture tree, not the source tree.
SCRATCH = re.compile(r'tmp_path|tempfile|mkdtemp|TemporaryDirectory|\bfixtures\b|FIXTURES|\.cwd\(\)')

#: A statement ceiling: the module counts statements and compares a count with a number.
COUNTER = re.compile(r'sql_counter\.statements\(|\bcount_selects\(')
CEILING = re.compile(
    r'(?i)(assertLessEqual|assertLess)\(\s*(len\(\s*)?\w*(seen|select|statement|quer|stmts?|sql|loads|reads|worst)\w*'
    r'|assert\s+len\(\s*\w*(seen|select|statement|quer|sql)\w*\s*\)\s*<'
    r'|^\s*\w*(CEILING|BUDGET|MAX_STATEMENTS|_STATEMENTS|_SELECTS|_BOUND)\w*\s*=', re.MULTILINE)

_NAME = re.compile(r'[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*')


def _bindings(tree):
    """{name: [source text of every value bound to it]} for assignments, loops, comprehensions and `with ... as`."""
    bound = {}

    def add(target, value):
        if isinstance(target, (ast.Name, ast.Attribute)):
            bound.setdefault(ast.unparse(target), []).append(ast.unparse(value))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                add(element, value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                add(target, node.value)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            add(node.target, node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            add(node.target, node.iter)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            add(node.optional_vars, node.context_expr)
    return bound


def _expanded(text, bound, depth=4):
    """`text` plus the values of every name it mentions, followed `depth` times."""
    seen, out, frontier = set(), [text], [text]
    for _ in range(depth):
        following = []
        for chunk in frontier:
            for name in _NAME.findall(chunk):
                if name in seen or name not in bound:
                    continue
                seen.add(name)
                following.extend(bound[name])
        out.extend(following)
        frontier = following
    return '\n'.join(out)


def _is_source_path(text):
    return bool(ROOT_NAME.search(text) or SOURCE_DIR.search(text)) and not SCRATCH.search(text)


def _walks_the_tree(tree):
    """Lines of calls that list or walk a directory of the repository."""
    bound = _bindings(tree)
    lines = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', None)
        if name not in WALK_CALLS or (isinstance(func, ast.Attribute) and ast.unparse(func.value) == 'ast'):
            continue  # `ast.walk(tree)` visits a syntax tree, not a directory
        # receiver and arguments: `ROOT / 'services'`.rglob(...), os.walk(directory), glob.glob(pattern)
        parts = [ast.unparse(a) for a in node.args]
        if isinstance(func, ast.Attribute):
            parts.append(ast.unparse(func.value))
        if _is_source_path(_expanded(' '.join(parts), bound)):
            lines.append(node.lineno)
    return lines


def _asserts_a_statement_ceiling(text):
    return bool(COUNTER.search(text) and CEILING.search(text))


def reasons(text):
    """Why a test module is a guard: a list of short reasons, empty when it is not one."""
    found = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return found
    if _walks_the_tree(tree):
        found.append('walks the source tree')
    if _asserts_a_statement_ceiling(text):
        found.append('asserts a statement ceiling')
    return found


def read_list(path=None):
    """{section: {file name: comment}}, plus the problems found while reading (a name twice, no comment)."""
    sections = {name: {} for name in SECTIONS}
    problems, current, seen = [], None, {}
    for number, raw in enumerate((path or LIST).read_text(encoding='utf-8').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        heading = re.fullmatch(r'\[(\w+)\]', line)
        if heading:
            current = heading.group(1)
            if current not in sections:
                problems.append(f'line {number}: unknown section [{current}]')
                current = None
            continue
        name, _, comment = line.partition('#')
        name, comment = name.strip(), comment.strip()
        if current is None:
            problems.append(f'line {number}: {name} is outside a section')
            continue
        if not comment:
            problems.append(f'line {number}: {name} has no comment saying why it is a guard')
        if name in seen:
            problems.append(f'line {number}: {name} is already listed in [{seen[name]}]')
        seen[name] = current
        sections[current][name] = comment
    return sections, problems


def unlisted_guards(tests_dir, sections):
    """Test modules directly under `tests_dir` that are guards and appear in no section: {name: reasons}."""
    listed = {name for names in sections.values() for name in names}
    missing = {}
    for path in sorted(tests_dir.glob('test_*.py')):
        if path.name in listed:
            continue
        why = reasons(path.read_text(encoding='utf-8'))
        if why:
            missing[path.name] = why
    return missing


def missing_files(tests_dir, sections):
    """Listed files that are not under `tests_dir`. An entry whose comment starts with `PRIVATE-TREE:` names a test that
    only the private tree has (the public export leaves it out): it is not reported."""
    return sorted(name for names in sections.values() for name, comment in names.items()
                  if not comment.startswith(PRIVATE_TREE) and not (tests_dir / name).is_file())


def test_the_list_is_well_formed():
    sections, problems = read_list()
    assert not problems, problems
    assert len(sections['lite']) >= 40 and len(sections['full']) >= 20, {k: len(v) for k, v in sections.items()}


def test_this_guard_is_in_the_lite_set():
    sections, _ = read_list()
    assert Path(__file__).name in sections['lite']


def test_every_listed_file_exists():
    sections, _ = read_list()
    assert not missing_files(TESTS, sections), (
        f'tests/guard_set.txt names files that do not exist: {missing_files(TESTS, sections)}')


def test_every_test_that_walks_the_tree_or_asserts_a_statement_ceiling_is_listed():
    sections, _ = read_list()
    missing = unlisted_guards(TESTS, sections)
    assert not missing, (
        f'{missing} read the source tree or assert a statement ceiling but are not in tests/guard_set.txt: add each to '
        f'[lite] (a few seconds) or [full] (longer), or to [exempt] with the reason it only scans its own fixtures')


def test_the_check_catches_each_way_a_test_reads_the_tree(tmp_path):
    """Plants one unlisted test per pattern in a temporary tree, and a few that must not count."""
    planted = {
        'test_planted_rglob.py': "from pathlib import Path\nROOT = Path(__file__).parent.parent\n"
                                 "def test_x():\n    assert list(ROOT.rglob('*.py'))\n",
        'test_planted_walk.py': "import os\ndef test_x():\n    for d, n, f in os.walk(os.path.join('services', 'x')):\n"
                                "        pass\n",
        'test_planted_followed.py': "from pathlib import Path\nROOT = Path('.')\nSERVICES = ROOT / 'services'\n"
                                    "def test_x():\n    for path in SERVICES.glob('*.py'):\n        pass\n",
        'test_planted_loop_var.py': "import os\nfrom pathlib import Path\nROOT = Path('.')\n"
                                    "def test_x():\n    for folder in ('routes', 'templates'):\n"
                                    "        for d, n, f in os.walk(os.path.join(ROOT, folder)):\n            pass\n",
        'test_planted_ceiling.py': "from tests import " + "sql_counter\n"
                                   "def test_x(self):\n    with sql_counter." + "statements(engine) as seen:\n"
                                   "        pass\n    self.assertLessEqual(len(seen), 4)\n",
        'test_planted_ceiling_constant.py': "from tests import " + "sql_counter\nPAGE_CEILING = 7\n"
                                            "def test_x():\n    with sql_counter." + "statements(e):\n        pass\n",
    }
    harmless = {
        'test_harmless_tmp.py': "def test_x(tmp_path):\n    assert list(tmp_path.rglob('*'))\n",
        'test_harmless_fixtures.py': "from pathlib import Path\nROOT = Path('.')\nGOLDEN = ROOT / 'tests' / 'fixtures'\n"
                                     "def test_x():\n    assert list(GOLDEN.glob('*.txt'))\n",
        'test_harmless_counter.py': "from tests import " + "sql_counter\ndef test_x():\n"
                                    "    with sql_counter." + "statements(e) as seen:\n        pass\n"
                                    "    assert seen == []\n",
        'test_harmless_one_file.py': "import ast\nfrom pathlib import Path\nROOT = Path('.')\n"
                                     "def test_x():\n    ast.parse((ROOT / 'services' / 'a.py').read_text())\n",
    }
    for name, text in {**planted, **harmless}.items():
        (tmp_path / name).write_text(text, encoding='utf-8')
    sections = {'lite': {}, 'full': {}, 'exempt': {}}

    caught = unlisted_guards(tmp_path, sections)
    assert sorted(caught) == sorted(planted), caught

    sections['lite'] = {name: 'planted' for name in planted}
    assert unlisted_guards(tmp_path, sections) == {}, 'a listed file is still reported'

    sections['exempt'] = {'test_not_there.py': 'planted'}
    assert missing_files(tmp_path, sections) == ['test_not_there.py']
    sections['exempt'] = {'test_not_there.py': 'planted', 'test_private_only.py': 'PRIVATE-TREE: not in a public tree'}
    assert missing_files(tmp_path, sections) == ['test_not_there.py']


def test_the_list_reader_reports_a_missing_comment_a_repeat_and_a_stray_line(tmp_path):
    path = tmp_path / 'guard_set.txt'
    path.write_text('test_a.py  # because\n[lite]\ntest_b.py\ntest_c.py  # ok\n[full]\ntest_c.py  # again\n[bogus]\n',
                    encoding='utf-8')
    _, problems = read_list(path)
    text = ' '.join(problems)
    assert 'test_a.py is outside a section' in text
    assert 'test_b.py has no comment' in text
    assert 'test_c.py is already listed in [lite]' in text
    assert 'unknown section [bogus]' in text


if __name__ == '__main__':  # pragma: no cover - `python tests/test_guard_set.py` prints what is unlisted
    listed, issues = read_list()
    for name, why in unlisted_guards(TESTS, listed).items():
        print(f'{name}: {", ".join(why)}')
    print('\n'.join(issues), file=sys.stderr)
