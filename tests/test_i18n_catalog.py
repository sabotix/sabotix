"""I18N-08: the Turkish catalog keeps up with the source.

Adding user-facing text means adding its Turkish in the same change: `scripts/i18n.sh extract && scripts/i18n.sh
update`, translate the new entries in translations/tr/LC_MESSAGES/messages.po, then `scripts/i18n.sh compile`.

These tests need neither the app nor a database. The source is extracted in memory with the same directories,
keywords and babel.cfg the script uses; the directories and keywords are read from scripts/i18n.sh itself, so the
test and the script cannot drift apart.
"""
import contextlib
import difflib
import io
import os
import re
from collections import Counter
import shlex
import sys
import tempfile
import unittest
from pathlib import Path

from babel.messages.extract import DEFAULT_KEYWORDS, extract_from_dir, extract_from_file
from babel.messages.frontend import parse_keywords, parse_mapping_cfg
from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po, write_po
from babel.util import pathmatch

ROOT = Path(__file__).resolve().parent.parent
FIX = 'Run `scripts/i18n.sh extract && scripts/i18n.sh update`, translate, then `scripts/i18n.sh compile`.'
SHOWN = 40          # entries listed in a failure message; the count is always given


def _script():
    return (ROOT / 'scripts' / 'i18n.sh').read_text(encoding='utf-8')


def _sources():
    """The SOURCES=(…) array of scripts/i18n.sh."""
    match = re.search(r'^SOURCES=\((.*?)\)', _script(), re.M)
    return shlex.split(match.group(1))


def _keywords():
    """Babel's default keywords plus every `-k` the script's extract passes."""
    extra = re.findall(r'-k\s+(\S+)', _script())
    keywords = dict(DEFAULT_KEYWORDS)
    keywords.update(parse_keywords(extra))
    return keywords


def _mapping():
    with open(ROOT / 'babel.cfg', encoding='utf-8') as cfg:
        return parse_mapping_cfg(cfg)


def extract_source():
    """{(context, msgid): ['file:line', …]} for everything extraction finds, as `scripts/i18n.sh extract` does."""
    method_map, options_map = _mapping()
    keywords = _keywords()
    found = {}

    def add(path, line, message, context):
        msgid = message[0] if isinstance(message, (tuple, list)) else message
        if msgid:
            found.setdefault((context, msgid), []).append(f'{path}:{line}')

    for source in _sources():
        path = ROOT / source
        if path.is_dir():
            for filename, line, message, _comments, context in extract_from_dir(
                    str(path), method_map, options_map, keywords=keywords):
                add(f'{source}/{filename}', line, message, context)
            continue
        for pattern, method in method_map:
            if pathmatch(pattern, source):
                for line, message, _comments, context in extract_from_file(
                        method, str(path), keywords=keywords, options=options_map.get(pattern, {})):
                    add(source, line, message, context)
                break
    return found


def load_catalog():
    with open(ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po', 'rb') as po:
        return read_po(po)


def _translated(message):
    if message is None or message.fuzzy:
        return False
    if isinstance(message.string, tuple):
        return all(message.string)
    return bool(message.string)


def _listing(lines):
    shown = '\n  '.join(lines[:SHOWN])
    more = f'\n  … and {len(lines) - SHOWN} more' if len(lines) > SHOWN else ''
    return f'\n  {shown}{more}'


PLACEHOLDER = re.compile(r'%\((\w+)\)')
TAG = re.compile(r'<[^>]*>')


class CatalogCompleteTest(unittest.TestCase):

    def test_every_marked_text_has_a_turkish_translation(self):
        catalog = load_catalog()
        missing = []
        for (context, msgid), where in sorted(extract_source().items(), key=lambda item: item[1][0]):
            if not _translated(catalog.get(msgid, context=context)):
                label = f'[{context}] {msgid}' if context else msgid
                missing.append(f'{where[0]}  {label[:100]!r}')
        self.assertEqual(missing, [], f'{len(missing)} marked text(s) have no Turkish in messages.po. {FIX}'
                                      f'{_listing(missing)}')

    def test_no_fuzzy_entries(self):
        fuzzy = [repr(m.id)[:100] for m in load_catalog() if m.id and m.fuzzy]
        self.assertEqual(fuzzy, [], f'Fuzzy entries are guesses gettext ignores; translate them and drop the flag.'
                                    f'{_listing(fuzzy)}')

    def test_the_extractor_reads_templates_as_flask_babel_renders_them(self):
        """Flask-Babel installs newstyle gettext, which looks a `{% trans %}` block up with every % doubled.

        Without `newstyle_gettext` the extractor writes a single %, and a block with a % and no variables never
        matches its translation (I18N-08, part 2)."""
        _method_map, options_map = _mapping()
        html = [options for pattern, options in options_map.items() if pattern.endswith('.html')]
        self.assertTrue(html and all(str(o.get('newstyle_gettext', '')).lower() in {'1', 'true', 'yes', 'on'}
                                     for o in html),
                        'babel.cfg: the jinja2 section needs `newstyle_gettext = true`')


class ObsoleteDuplicatesTest(unittest.TestCase):
    """`pybabel update` never removes an obsolete block whose text has come back as an active entry, and GNU
    `msgfmt --check` rejects the pair as a "duplicate message definition". `scripts/i18n.sh update` prunes them."""

    def test_no_obsolete_entry_duplicates_an_active_one(self):
        catalog = load_catalog()
        active = {(m.context, m.id[0] if isinstance(m.id, (tuple, list)) else m.id) for m in catalog if m.id}
        dups = [f'{m.context!r} {(m.id[0] if isinstance(m.id, (tuple, list)) else m.id)[:70]!r}'
                for m in catalog.obsolete.values()
                if (m.context, m.id[0] if isinstance(m.id, (tuple, list)) else m.id) in active]
        self.assertEqual(dups, [], 'messages.po has obsolete (#~) entries that an active entry duplicates; msgfmt '
                                   f'rejects them. Run `scripts/i18n.sh update` (it prunes them).{_listing(dups)}')

    def test_update_prunes_them_and_keeps_the_other_obsolete_entries(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        try:
            import i18n_prune_obsolete as prune
        finally:
            sys.path.remove(str(ROOT / 'scripts'))
        po = io.BytesIO(
            b'msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n\n'
            b'msgid "Back"\nmsgstr "Geri"\n\n'
            b'msgctxt "menu"\nmsgid "Open"\nmsgstr "A\xc3\xa7"\n\n'
            b'#~ msgid "Back"\n#~ msgstr "Eski"\n\n'
            b'#~ msgid "Open"\n#~ msgstr "A\xc3\xa7"\n\n'
            b'#~ msgid "Gone"\n#~ msgstr "Gitti"\n')
        catalog = read_po(po, locale='tr')
        self.assertEqual(set(prune.duplicate_obsolete(catalog).values()), {(None, 'Back')})
        self.assertIn('Gone', catalog.obsolete)

    def test_the_update_step_runs_the_pruning(self):
        update = re.search(r'^\s*update\)(.*?);;', _script(), re.M | re.S).group(1)
        self.assertIn('scripts/i18n_prune_obsolete.py', update)
        self.assertLess(update.index('pybabel update'), update.index('i18n_prune_obsolete'))


def _prune_module():
    sys.path.insert(0, str(ROOT / 'scripts'))
    try:
        import i18n_prune_obsolete as prune
    finally:
        sys.path.remove(str(ROOT / 'scripts'))
    return prune


# What `pybabel update` writes: Babel 2.18 `write_po(width=76)` output, header included (it fills in the header
# fields it knows). A plural entry, a msgctxt entry, a fuzzy entry, a wrapped msgid and a `#~` entry that duplicates
# nothing. It is the fixed point of the writer, so a rewrite may change nothing but the entries it drops.
CLEAN_PO = r'''# Turkish test catalogue.
msgid ""
msgstr ""
"Project-Id-Version:  secops-center\n"
"Report-Msgid-Bugs-To: EMAIL@ADDRESS\n"
"POT-Creation-Date: 2026-10-17 03:52+0300\n"
"PO-Revision-Date: 2026-09-28 00:42+0300\n"
"Last-Translator: FULL NAME <EMAIL@ADDRESS>\n"
"Language: tr\n"
"Language-Team: tr <LL@li.org>\n"
"Plural-Forms: nplurals=1; plural=0;\n"
"MIME-Version: 1.0\n"
"Content-Type: text/plain; charset=utf-8\n"
"Content-Transfer-Encoding: 8bit\n"
"Generated-By: Babel 2.18.0\n"

#: routes/a.py:1
msgid "Back"
msgstr "Geri"

#: routes/a.py:2
msgctxt "menu"
msgid "Open"
msgstr "Aç"

#: routes/a.py:3
#, python-format
msgid "Saved %(num)s change."
msgid_plural "Saved %(num)s changes."
msgstr[0] "%(num)s değişiklik kaydedildi."

#: routes/a.py:4
#, fuzzy
msgid "Close"
msgstr "Kapat?"

#: routes/a.py:5
msgid ""
"A long sentence that has to be wrapped by the writer because it is longer"
" than seventy-six columns."
msgstr ""
"Yazarın sarması gereken uzun bir cümle, çünkü yetmiş altı sütundan daha "
"uzun."

#~ msgid "Gone"
#~ msgstr "Gitti"

#~ msgid "Dropped %(num)s item."
#~ msgid_plural "Dropped %(num)s items."
#~ msgstr[0] "%(num)s öğe düşürüldü."

'''

# One obsolete entry that an active one duplicates (same context, same msgid).
DUPLICATE_BLOCK = '#~ msgid "Back"\n#~ msgstr "Eski"\n\n'
# The same for the two shapes `_identity` has to read: a context, and a plural (identified by its singular).
CONTEXT_DUPLICATE_BLOCK = '#~ msgctxt "menu"\n#~ msgid "Open"\n#~ msgstr "Eski"\n\n'
PLURAL_DUPLICATE_BLOCK = (
    '#~ msgid "Saved %(num)s change."\n#~ msgid_plural "Saved %(num)s changes."\n#~ msgstr[0] "Eski"\n\n')
KEPT_OBSOLETE = '#~ msgid "Gone"\n#~ msgstr "Gitti"\n\n'


def _with_blocks(*blocks):
    """CLEAN_PO with `blocks` placed in front of the obsolete entry that is kept."""
    assert KEPT_OBSOLETE in CLEAN_PO
    return CLEAN_PO.replace(KEPT_OBSOLETE, ''.join(blocks) + KEPT_OBSOLETE)


class PruneMainTest(unittest.TestCase):
    """`main()` of scripts/i18n_prune_obsolete.py, which `scripts/i18n.sh update` (and so the release cut) runs on the
    real catalogue: the file it writes, `--check` and its exit code, and a catalogue with nothing to drop."""

    def setUp(self):
        self.prune = _prune_module()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'messages.po'

    def _write(self, text):
        self.path.write_bytes(text.encode('utf-8'))

    def _run(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.prune.main([*args, str(self.path)])
        return code, out.getvalue(), err.getvalue()

    def test_the_fixture_is_what_babel_writes(self):
        """If this fails the fixture, not the script, is stale: the other tests diff against it."""
        self._write(CLEAN_PO)
        catalog = read_po(io.BytesIO(CLEAN_PO.encode('utf-8')), locale='tr')
        out = io.BytesIO()
        write_po(out, catalog, width=76)
        self.assertEqual(out.getvalue().decode('utf-8'), CLEAN_PO)

    def test_a_rewrite_changes_only_the_dropped_block(self):
        self._write(_with_blocks(DUPLICATE_BLOCK))
        code, out, err = self._run()
        after = self.path.read_text(encoding='utf-8')
        self.assertEqual(code, 0)
        self.assertEqual(out, '')
        self.assertEqual(err, 'dropped 1 obsolete entries that an active entry duplicates\n')
        diff = [line for line in difflib.unified_diff(
            _with_blocks(DUPLICATE_BLOCK).splitlines(), after.splitlines(), lineterm='', n=0)
            if not line.startswith(('---', '+++', '@@'))]
        self.assertEqual(diff, ['-#~ msgid "Back"', '-#~ msgstr "Eski"', '-'])
        self.assertEqual(after, CLEAN_PO)

    def test_a_rewrite_keeps_plural_context_fuzzy_and_the_other_obsolete_entries(self):
        self._write(_with_blocks(DUPLICATE_BLOCK, CONTEXT_DUPLICATE_BLOCK, PLURAL_DUPLICATE_BLOCK))
        code, _out, err = self._run()
        self.assertEqual(code, 0)
        self.assertIn('dropped 3 obsolete entries', err)
        self.assertEqual(self.path.read_text(encoding='utf-8'), CLEAN_PO)
        catalog = read_po(io.BytesIO(self.path.read_bytes()), locale='tr')
        self.assertEqual(self.prune.duplicate_obsolete(catalog), {})
        self.assertEqual(list(catalog.obsolete), ['Gone', 'Dropped %(num)s item.'])
        self.assertTrue(catalog.get('Close').fuzzy)
        self.assertEqual(catalog.get(('Saved %(num)s change.', 'Saved %(num)s changes.')).string[0],
                         '%(num)s değişiklik kaydedildi.')
        self.assertEqual(catalog.get('Open', context='menu').string, 'Aç')

    def test_check_reports_a_duplicate_and_exits_1_without_touching_the_file(self):
        text = _with_blocks(DUPLICATE_BLOCK, CONTEXT_DUPLICATE_BLOCK, PLURAL_DUPLICATE_BLOCK)
        self._write(text)
        before = self.path.stat().st_mtime_ns
        code, out, err = self._run('--check')
        self.assertEqual(code, 1)
        self.assertEqual(sorted(out.splitlines()), sorted([
            "obsolete duplicate of an active entry: None 'Back'",
            "obsolete duplicate of an active entry: 'menu' 'Open'",
            "obsolete duplicate of an active entry: None 'Saved %(num)s change.'"]))
        self.assertEqual(err, '')
        self.assertEqual(self.path.read_text(encoding='utf-8'), text)
        self.assertEqual(self.path.stat().st_mtime_ns, before)

    def test_check_is_silent_and_exits_0_when_nothing_duplicates(self):
        self._write(CLEAN_PO)
        self.assertEqual(self._run('--check'), (0, '', ''))

    def test_a_catalogue_without_duplicates_is_left_untouched(self):
        self._write(CLEAN_PO)
        os.utime(self.path, ns=(1_000_000_000, 1_000_000_000))
        before = self.path.read_bytes()
        self.assertEqual(self._run(), (0, '', ''))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.path.stat().st_mtime_ns, 1_000_000_000)

    def test_a_rewritten_catalogue_is_then_clean_for_check(self):
        self._write(_with_blocks(DUPLICATE_BLOCK))
        self._run()
        self.assertEqual(self._run('--check'), (0, '', ''))


class CatalogConsistentTest(unittest.TestCase):

    def test_babel_check_is_clean(self):
        problems = [f'{m.id!r}'[:80] + f': {error}' for m, errors in load_catalog().check() for error in errors]
        self.assertEqual(problems, [], f'messages.po fails babel\'s checks.{_listing(problems)}')

    def test_translations_add_no_markup(self):
        """A translation reaches the page as markup when it comes through a lazy_gettext value, which Jinja does not
        escape (I18N-08 F11). So a msgstr keeps its msgid's tags, as a multiset, and adds no `&`. Dropping an `&` is
        fine: "Authentication & SSO" reads "Kimlik doğrulama ve SSO"."""
        wrong = []
        for message in load_catalog():
            if not message.id or not _translated(message):
                continue
            sources = message.id if isinstance(message.id, tuple) else (message.id,)
            strings = message.string if isinstance(message.string, tuple) else (message.string,)
            allowed_tags = [Counter(TAG.findall(source)) for source in sources]
            allowed_amps = max(source.count('&') for source in sources)
            for string in strings:
                if Counter(TAG.findall(string)) not in allowed_tags:
                    wrong.append(f'{sources[0]!r}'[:70] + f': tags {sorted(TAG.findall(string))}')
                if string.count('&') > allowed_amps:
                    wrong.append(f'{sources[0]!r}'[:70] + f': adds an & ({string[:60]!r})')
        self.assertEqual(wrong, [], f'A translation adds markup its msgid does not have.{_listing(wrong)}')

    def test_translations_keep_the_named_placeholders(self):
        """A missing %(name)s drops a value silently; a renamed one raises KeyError at render time."""
        wrong = []
        for message in load_catalog():
            if not message.id or not _translated(message):
                continue
            if isinstance(message.id, tuple):
                expected = set(PLACEHOLDER.findall(message.id[1])) | set(PLACEHOLDER.findall(message.id[0]))
                pairs = [(expected, s) for s in message.string]
            else:
                pairs = [(set(PLACEHOLDER.findall(message.id)), message.string)]
            for names, string in pairs:
                got = set(PLACEHOLDER.findall(string))
                # Turkish has one plural form: it may leave out a name the singular does not use.
                if got != names and not (isinstance(message.id, tuple) and got <= names):
                    wrong.append(f'{message.id!r}'[:80] + f': {sorted(names)} != {sorted(got)}')
        self.assertEqual(wrong, [], f'Placeholders differ between msgid and msgstr.{_listing(wrong)}')

    def test_the_committed_mo_is_compiled_from_the_committed_po(self):
        compiled = io.BytesIO()
        write_mo(compiled, load_catalog())
        committed = (ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.mo').read_bytes()
        self.assertTrue(compiled.getvalue() == committed,
                        'messages.mo is out of date with messages.po: run `scripts/i18n.sh compile` and commit both.')


class SourceHygieneTest(unittest.TestCase):

    def test_every_template_text_is_marked(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        try:
            import i18n_lint
        finally:
            sys.path.pop(0)
        results = i18n_lint.lint_files(sorted((ROOT / 'templates').rglob('*.html')))
        lines = [f'{Path(path).relative_to(ROOT)}:{line}: {text}' for path, line, text in results]
        self.assertEqual(lines, [], f'{len(lines)} unmarked template text(s); mark them with _() or {{% trans %}}, '
                                    f'or add a term that stays English to scripts/i18n_lint_allow.txt.'
                                    f'{_listing(lines)}')

    def test_python_never_aliases_gettext_as_underscore(self):
        """docs/i18n.md: `_` is a throwaway name in ~40 places; one `_ = …` in a function makes `_` local there."""
        alias = re.compile(r'^[ \t]*from\s+flask_babel\s+import\s+.*\bas\s+_\b', re.M)
        found = []
        for source in ('routes', 'services', 'utils', 'app.py'):
            path = ROOT / source
            files = [path] if path.is_file() else sorted(path.rglob('*.py'))
            for file in files:
                text = file.read_text(encoding='utf-8')
                for match in alias.finditer(text):
                    line = text.count('\n', 0, match.start()) + 1
                    found.append(f'{file.relative_to(ROOT)}:{line}: {match.group(0).strip()}')
        self.assertEqual(found, [], 'Import gettext under its own name (`from flask_babel import gettext`).'
                                    f'{_listing(found)}')


if __name__ == '__main__':
    unittest.main()
