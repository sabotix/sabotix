"""OSS-01 part 4f: no migration makes a fixed person an administrator.

Migration 001 (`001_initial_rbac`) used to end with an UPDATE that gave the `admin` role to one fixed user name and
one fixed e-mail address. Once the source is public, anyone who gets an account with that name or address on a fresh
installation (an identity provider that lets people pick a user name, or does not verify e-mail) would be an
administrator when the migrations run. A role now comes only from the person's Keycloak groups
(`utils/role_mapping.role_from_groups`, at sign-in and in the sync).

The old identity is not written in this file. When the maintainers' file of forbidden patterns exists (the private tree; the
export leaves it out), the old user name and address are derived from its [person] and [company] patterns, so the
check runs against exactly the identity the migration used to name. In the public tree the file is absent and the
behaviour test runs with a stand-in identity only; the source guard below is what keeps every tree honest.
"""
import ast
import os
import re
import sys
import unittest
from pathlib import Path

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = ROOT / 'tools' / 'public_export' / 'forbidden.txt'
MIGRATION_SOURCES = [ROOT / 'services' / 'migration_service.py', *sorted((ROOT / 'migrations_archive').glob('*.py'))]

#: A stand-in for "some fixed identity": used in every tree, the derived one is added when forbidden.txt exists.
STAND_IN = ('first.admin', 'first.admin@example.com')
ELEVATED_ROLES = ('admin', 'sec_admin', 'manager', 'po')


def _forbidden_sections():
    """{category: [pattern, ...]} from forbidden.txt (format: "[category]" or "[category report]", then one pattern
    per line followed by two spaces and a "#" comment)."""
    sections, current = {}, None
    for line in FORBIDDEN.read_text(encoding='utf-8').splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        header = re.fullmatch(r'\[([a-z_]+)(?: report)?\]', stripped)
        if header:
            current = sections.setdefault(header.group(1), [])
            continue
        if current is not None:
            current.append(re.split(r'\s{2,}#', stripped, maxsplit=1)[0].strip())
    return sections


def _sample(pattern):
    """A plain word the pattern matches, for the simple shapes forbidden.txt uses (`word`, `\\bwo[rx]d\\b`,
    `\\bfirst[ ._-]?last\\b`); None for anything else."""
    word = pattern.replace(r'\b', '').replace('[ ._-]?', '.')
    word = re.sub(r'\[([^\]\\])[^\]]*\]', r'\1', word)
    return word if re.fullmatch(r'[a-z]+(?:\.[a-z]+)?', word) else None


def _old_fixed_identity():
    """The (user name, e-mail address) migration 001 used to promote, rebuilt from forbidden.txt, or None when the
    file is absent (the public tree). Raises when the file is present but its shape no longer gives the pair, so the
    private tree never silently tests only the stand-in."""
    if not FORBIDDEN.exists():
        return None
    sections = _forbidden_sections()
    people = [s for s in map(_sample, sections.get('person', [])) if s and '.' not in s]
    companies = [s for s in map(_sample, sections.get('company', [])) if s]
    if len(people) < 2 or not companies:
        raise AssertionError('forbidden.txt no longer gives a given name, a family name and a company domain; '
                             'update _old_fixed_identity()')
    name = f'{people[0]}.{people[1]}'
    return name, f'{name}@{companies[0]}.com'


def _identities():
    old = _old_fixed_identity()
    return [STAND_IN] + ([old] if old else [])


class MigrationOneGrantsNoRoleTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services import migration_service as ms

        self.ms = ms
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)

    def _insert_people(self, with_role=True):
        """Per identity, a row that carries only its user name and one that carries only its address (the old UPDATE
        matched either; e-mail is unique, so one row holds the address). Ids are synthetic."""
        rows = []
        for index, (name, email) in enumerate(_identities()):
            rows += [(f'oss01-{index}-name', name, f'other-{index}@example.com'),
                     (f'oss01-{index}-mail', f'someone-else-{index}', email)]
        with self.db.engine.begin() as conn:
            for user_id, name, email in rows:
                if with_role:
                    conn.execute(text("INSERT INTO dashboard_user (id, name, email, role) "
                                      "VALUES (:id, :name, :email, 'user')"),
                                 {'id': user_id, 'name': name, 'email': email})
                else:
                    conn.execute(text("INSERT INTO dashboard_user (id, name, email) VALUES (:id, :name, :email)"),
                                 {'id': user_id, 'name': name, 'email': email})
        return [user_id for user_id, _, _ in rows]

    def _roles(self, ids):
        with self.db.engine.connect() as conn:
            return dict(conn.execute(text('SELECT id, role FROM dashboard_user WHERE id = ANY(:ids)'),
                                     {'ids': list(ids)}).all())

    def test_migration_001_leaves_existing_roles_alone(self):
        self.ms.run_migrations(self.app)
        ids = self._insert_people()
        self.db.session.remove()

        self.ms._migrate_001_initial_rbac(self.app)

        self.assertEqual(self._roles(ids), {user_id: 'user' for user_id in ids})

    def test_rows_present_before_migration_001_get_the_plain_default(self):
        """The order the old grant relied on: the rows exist and the column (and 001 itself) does not yet."""
        self.ms.run_migrations(self.app)
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE dashboard_user DROP COLUMN role'))
            conn.execute(text("DELETE FROM migration_history WHERE name = '001_initial_rbac'"))
        ids = self._insert_people(with_role=False)

        self.ms.run_migrations(self.app)

        self.assertEqual(self._roles(ids), {user_id: 'user' for user_id in ids})
        with self.db.engine.connect() as conn:
            self.assertEqual(conn.execute(text(
                "SELECT count(*) FROM migration_history WHERE name = '001_initial_rbac'")).scalar(), 1)

    def test_migration_001_twice_changes_nothing(self):
        self.ms.run_migrations(self.app)
        ids = self._insert_people()
        self.db.session.remove()
        for _ in range(2):
            self.ms._migrate_001_initial_rbac(self.app)
            self.assertEqual(self._roles(ids), {user_id: 'user' for user_id in ids})


#: A SQL text that sets a role to a literal and selects the row by a literal identity.
_SQL_ROLE_LITERAL = re.compile(r"\brole\s*=\s*'[A-Za-z_]+'", re.I)
_SQL_IDENTITY_LITERAL = re.compile(r"\b(?:name|email|username|id|keycloak_subject)\s*(?:=|<>|!=|in\s*\(|i?like)\s*'",
                                   re.I)
_SQL_INSERT_USER = re.compile(r'\binsert\s+into\s+dashboard_user\b', re.I)


def _string_constants(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.lineno, node.value


class NoMigrationGrantsARoleByIdentityTestCase(unittest.TestCase):

    def test_no_sql_text_grants_a_role_to_a_literal_identity(self):
        offenders = []
        for path in MIGRATION_SOURCES:
            tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
            for lineno, value in _string_constants(tree):
                grants = _SQL_ROLE_LITERAL.search(value) and _SQL_IDENTITY_LITERAL.search(value)
                seeds = _SQL_INSERT_USER.search(value)
                if grants or seeds:
                    offenders.append(f'{path.relative_to(ROOT)}:{lineno}')
        self.assertEqual(offenders, [], 'a migration grants a role to a fixed identity, or seeds dashboard_user; '
                                        'roles come from Keycloak groups only')

    def test_no_migration_assigns_an_elevated_role_in_python(self):
        offenders = []
        for path in MIGRATION_SOURCES:
            tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
            for node in ast.walk(tree):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target] \
                    if isinstance(node, ast.AnnAssign) else []
                value = getattr(node, 'value', None)
                if not (isinstance(value, ast.Constant) and value.value in ELEVATED_ROLES):
                    continue
                if any(isinstance(t, ast.Attribute) and t.attr == 'role' for t in targets):
                    offenders.append(f'{path.relative_to(ROOT)}:{node.lineno}')
        self.assertEqual(offenders, [])

    def test_no_migration_names_a_person_or_the_company(self):
        """Private tree only (the file is not exported): no [person] or [company] pattern of forbidden.txt in a
        migration source. In the public tree the export's own forbidden gate already ran on these files."""
        if not FORBIDDEN.exists():
            return
        sections = _forbidden_sections()
        patterns = [re.compile(p, re.I) for key in ('person', 'company') for p in sections.get(key, [])]
        self.assertTrue(patterns)
        offenders = []
        for path in MIGRATION_SOURCES:
            for lineno, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                if any(p.search(line) for p in patterns):
                    offenders.append(f'{path.relative_to(ROOT)}:{lineno}')
        self.assertEqual(offenders, [])

    def test_the_old_identity_is_derived_in_the_private_tree(self):
        old = _old_fixed_identity()
        if old is None:
            return
        name, email = old
        self.assertRegex(name, r'^[a-z]+\.[a-z]+$')
        self.assertTrue(email.startswith(name + '@') and email.endswith('.com'))
        self.assertNotIn(name, Path(__file__).read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
