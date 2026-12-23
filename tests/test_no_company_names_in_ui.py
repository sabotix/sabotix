"""UI-NO-COMPANY-NAMES: no screen, no catalogue entry and no v3 API reference names the company or one of its projects.

The user guide already refuses these strings (`userdocs/tools/forbidden.txt`: private network addresses, and
`forbidden-private.txt`: company and domain names, the production host and namespace, internal project
names). The private file exists only in the owner's own checkout; without it this test checks the public patterns only
and `test_the_company_patterns_are_present` skips with that reason. The application used them as example text: a placeholder "sec-ops@<company domain>", a Product example that was a real
portfolio. Examples use example.com, northwind and contoso instead.

The scope is tight on purpose: text a person reads.
- `templates/` and `static/js/` (own files, not vendored ones);
- every msgid and msgstr of the Turkish catalogue, obsolete entries too (they come back as active entries when a
  string is reverted);
- the string literals of `services/api_v3_contract.py` (field descriptions and examples of the OpenAPI document);
- the hand-written API reference `docs/import-api-v3.md` and its Turkish twin, which `/help/api/v3` serves.

Not scanned, and legitimate (grepped over the whole repository, 2026-10-17): the feed producer's host guard
`BLOCKED_DOMAINS` (not part of this repository; the point is to refuse those hosts), the base image line of `.docker/Dockerfile`, migration
`services/migration_service.py`, `pyproject.toml`'s author, `.gitlab-ci.yml` comments, comments and docstrings in
services, and test fixtures. Those paths are not under any scanned root, so they need no entry; `ALLOWED` below is for a
scanned file that must keep a match, and every entry names its reason.
"""
import ast
import sys
import unittest
from pathlib import Path

from babel.messages.pofile import read_po

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'userdocs' / 'tools'))

import docs_lint  # noqa: E402

FORBIDDEN = ROOT / 'userdocs' / 'tools' / 'forbidden.txt'
PRIVATE_FORBIDDEN = ROOT / 'userdocs' / 'tools' / 'forbidden-private.txt'
SECTION_MARKER = 'Organizer-provided patterns'

#: Scanned file (relative to the root, POSIX) -> why it may keep a match. Empty: nothing in scope needs one.
ALLOWED = {}

TEXT_SUFFIXES = {'.html', '.js', '.txt', '.md'}


def company_patterns():
    """The patterns below the "Organizer-provided patterns" heading of forbidden.txt (the public ones: private network
    addresses) plus every pattern of forbidden-private.txt when that file exists, parsed by the guide's own loader.

    The built-in rules above the heading (an old name, `kubectl`, `/api/v2`) are about the guide's wording and would
    flag legitimate application text, so they are not used here."""
    lines = FORBIDDEN.read_text(encoding='utf-8').splitlines()
    start = next(i for i, line in enumerate(lines) if SECTION_MARKER in line)
    block = '\n'.join(lines[start:]) + '\n'
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'public-section.txt'
        path.write_text(block, encoding='utf-8')
        patterns = docs_lint.load_patterns(path)
    if PRIVATE_FORBIDDEN.is_file():
        patterns += docs_lint.load_patterns(PRIVATE_FORBIDDEN)
    return patterns


def hits(text, patterns):
    return sorted({reason for pattern, reason in patterns if pattern.search(text)})


def files_under(directory, suffixes=TEXT_SUFFIXES):
    for path in sorted((ROOT / directory).rglob('*')):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        parts = set(path.relative_to(ROOT).parts)
        if 'vendor' in parts or path.name.endswith('.min.js'):
            continue
        yield path


def contract_literals():
    tree = ast.parse((ROOT / 'services' / 'api_v3_contract.py').read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.lineno, node.value


class NoCompanyNamesInUiTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.patterns = company_patterns()

    def problems(self, texts):
        """`texts`: (where, relative path, text). A match in an ALLOWED path is skipped."""
        found = []
        for where, rel, text in texts:
            if rel in ALLOWED:
                continue
            for reason in hits(text, self.patterns):
                found.append(f'{where}: {reason}: {text.strip()[:100]!r}')
        return found

    def assert_clean(self, texts):
        found = self.problems(texts)
        self.assertEqual([], found, 'use example.com, northwind or contoso (userdocs/tools/forbidden.txt)')

    def test_the_public_patterns_are_loaded(self):
        self.assertTrue(hits('http://192.168.1.10/x', self.patterns))
        self.assertTrue(hits('172.16.0.5', self.patterns))
        self.assertFalse(hits('user@example.com northwind-billing-api 192.0.2.7', self.patterns))

    def test_the_company_patterns_are_present(self):
        """The company part needs `forbidden-private.txt`; a tree without it (a public checkout) checks the public
        patterns only, and this skip says so instead of letting the scans below pass as if names were checked."""
        if not PRIVATE_FORBIDDEN.is_file():
            self.skipTest('forbidden-private.txt is absent (public checkout): the company, host and '
                          'project patterns are NOT checked here, only the public network-address patterns')
        private = docs_lint.load_patterns(PRIVATE_FORBIDDEN)
        self.assertGreaterEqual(len(private), 5)
        self.assertIn('company', ' '.join(reason for _, reason in private))
        self.assertTrue(set(private) <= set(self.patterns))
        self.assertFalse(hits('user@example.com northwind-billing-api', self.patterns))

    def test_templates(self):
        texts = []
        for path in files_under('templates'):
            rel = path.relative_to(ROOT).as_posix()
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                texts.append((f'{rel}:{number}', rel, line))
        self.assertGreater(len(texts), 1000)
        self.assert_clean(texts)

    def test_own_javascript(self):
        texts = []
        for path in files_under('static/js', {'.js'}):
            rel = path.relative_to(ROOT).as_posix()
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                texts.append((f'{rel}:{number}', rel, line))
        self.assertTrue(texts)
        self.assert_clean(texts)

    def test_catalogue(self):
        rel = 'translations/tr/LC_MESSAGES/messages.po'
        with open(ROOT / rel, 'rb') as handle:
            catalog = read_po(handle)
        texts = []
        entries = list(catalog) + list(catalog.obsolete.values())
        self.assertGreater(len(entries), 5000)
        for message in entries:
            if not message.id:
                continue
            for part in (message.id, message.string):
                for text in (part if isinstance(part, (list, tuple)) else [part]):
                    if text:
                        texts.append((f'{rel}: {str(message.id)[:50]!r}', rel, text))
        self.assert_clean(texts)

    def test_api_v3_contract_strings(self):
        rel = 'services/api_v3_contract.py'
        literals = list(contract_literals())
        self.assertGreater(len(literals), 100)
        self.assert_clean([(f'{rel}:{line}', rel, text) for line, text in literals])

    def test_api_v3_reference_documents(self):
        texts = []
        for name in ('import-api-v3.md', 'import-api-v3.tr.md'):
            rel = f'docs/{name}'
            for number, line in enumerate((ROOT / rel).read_text(encoding='utf-8').splitlines(), 1):
                texts.append((f'{rel}:{number}', rel, line))
        self.assert_clean(texts)

    def test_every_allowed_path_exists_and_still_needs_its_entry(self):
        if ALLOWED and not PRIVATE_FORBIDDEN.is_file():
            self.skipTest('forbidden-private.txt is absent: an ALLOWED entry cannot be checked against the company '
                          'patterns')
        for rel, reason in ALLOWED.items():
            self.assertTrue((ROOT / rel).is_file(), rel)
            self.assertTrue(reason.strip(), rel)
            text = (ROOT / rel).read_text(encoding='utf-8')
            self.assertTrue(hits(text, self.patterns), f'{rel} no longer matches; delete its ALLOWED entry')

    def test_report_sender_has_no_hardcoded_company_address(self):
        """`sender = user` after `if not server or not user: return`: no fallback address to invent."""
        source = (ROOT / 'services' / 'report_service.py').read_text(encoding='utf-8')
        self.assertNotRegex(source, r'sender\s*=\s*user\s+or\b')
        self.assertEqual([], hits(source, self.patterns))


if __name__ == '__main__':
    unittest.main()
