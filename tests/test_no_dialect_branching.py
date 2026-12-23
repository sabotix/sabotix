"""Source guard: no SQL-dialect branching (the "No Dialect Branching -- write PostgreSQL directly" rule).

PostgreSQL is the only backend, so a branch on the dialect has an arm that can never run. This test parses the code
(not comments or strings) under services/, routes/, utils/ and app.py and fails on:

- a comparison whose operand is `dialect` (a name, or an attribute called `dialect`) with ``==`` or ``!=``;
- an attribute chain `.dialect.name`;
- `get_bind(...).name`;
- a call to `json_extract(...)` (SQLite's JSON function; PostgreSQL has `json_extract_path_text` or `->>`).

`self.dialect is ...` and the Jira Cloud / Data Center "dialect" objects are not SQL dialects and are not flagged
(they never compare with ``==`` or read `.name`).
"""
import ast
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNED = ('services', 'routes', 'utils')
SCANNED_FILES = ('app.py',)

# relative path -> reason. Empty: nothing legitimately needs a dialect branch.
ALLOW_LIST = {}


def _python_files():
    for name in SCANNED_FILES:
        yield name
    for folder in SCANNED:
        for base, _dirs, files in os.walk(os.path.join(ROOT, folder)):
            for file_name in sorted(files):
                if file_name.endswith('.py'):
                    yield os.path.relpath(os.path.join(base, file_name), ROOT)


def _is_dialect_operand(node):
    return ((isinstance(node, ast.Name) and node.id == 'dialect')
            or (isinstance(node, ast.Attribute) and node.attr == 'dialect'))


def violations_in(source, filename='<source>'):
    found = []
    for node in ast.walk(ast.parse(source, filename)):
        if isinstance(node, ast.Compare):
            operands = [node.left] + list(node.comparators)
            if (any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops)
                    and any(_is_dialect_operand(o) for o in operands)):
                found.append((node.lineno, 'dialect comparison'))
        elif isinstance(node, ast.Attribute) and node.attr == 'name':
            value = node.value
            if isinstance(value, ast.Attribute) and value.attr == 'dialect':
                found.append((node.lineno, '.dialect.name'))
            elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                  and value.func.attr == 'get_bind'):
                found.append((node.lineno, 'get_bind().name'))
        elif isinstance(node, ast.Call):
            func = node.func
            called = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
            if called == 'json_extract':
                found.append((node.lineno, 'json_extract()'))
    return found


class NoDialectBranchingTest(unittest.TestCase):

    def test_the_tree_has_no_dialect_branch(self):
        problems = []
        for relative in _python_files():
            if relative in ALLOW_LIST:
                continue
            with open(os.path.join(ROOT, relative), encoding='utf-8') as handle:
                source = handle.read()
            for line, what in violations_in(source, relative):
                problems.append(f'{relative}:{line}: {what}')
        self.assertEqual(problems, [], 'PostgreSQL is the only backend: write the PostgreSQL form directly. '
                                       'Allow-list entries need a reason.')

    def test_every_allow_list_entry_has_a_reason_and_a_file(self):
        for relative, reason in ALLOW_LIST.items():
            self.assertTrue(reason.strip(), relative)
            self.assertTrue(os.path.exists(os.path.join(ROOT, relative)), relative)

    def test_the_guard_sees_each_form(self):
        samples = {
            "if dialect == 'postgresql':\n    pass": 'dialect comparison',
            "x = a != self.dialect": 'dialect comparison',
            "n = session.bind.dialect.name": '.dialect.name',
            "n = self.session.get_bind(Model).name": 'get_bind().name',
            "r = func.json_extract(col, '$.a')": 'json_extract()',
            "r = json_extract(col, '$.a')": 'json_extract()',
        }
        for source, expected in samples.items():
            self.assertIn(expected, [what for _line, what in violations_in(source)], source)

    def test_the_guard_ignores_comments_strings_and_non_sql_dialects(self):
        clean = (
            "# if dialect == 'sqlite': get_bind().name json_extract(x)\n"
            "doc = \"dialect == 'sqlite' and func.json_extract(a)\"\n"
            "dialect = self.dialect\n"
            "if self.dialect is DATA_CENTER:\n    pass\n"
            "reason = func.json_extract_path_text(col, 'reason')\n"
            "bind = session.get_bind()\n"
        )
        self.assertEqual(violations_in(clean), [])


if __name__ == '__main__':
    unittest.main()
