"""PARSE-10, part 1 — the parsers' identity lock.

Every fixture report is parsed again and compared with `tests/fixtures/parser_identity_lock.json`: each finding's
`unique_id_from_tool`, `hash_code`, the inputs the hash is built from, and every other field a reimport stores or
matches on. What is locked, how, and why it is permanent: `tests/parser_identity_lock.py`.

This file also holds the lock to account: every parser key is in it (or excused with a reason), the lock really
turns red for a change in ANY parser, the file is what regeneration writes, and identities do not depend on the
interpreter's hash seed.

Only the lock test itself is about production data. When it fails, read its message before anything else.

Pure: no database, no app.
"""
import contextlib
import copy
import dataclasses
import importlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.dedup_service import DedupService
from services.parsers.base import ParsedFinding
from services.parsers.sarif import SARIFParser
from tests import parser_fixtures as fx
from tests import parser_identity_lock as lock

ROOT = lock.ROOT
COMMITTED = os.path.join(lock.FIXTURES_DIR, 'parser_identity_lock.json')

_CACHE = {}


def golden():
    if 'golden' not in _CACHE:
        _CACHE['golden'] = lock.load_golden()
    return _CACHE['golden']


def current():
    """(lock-shaped result, dump) of the fixtures as they parse now, computed once per run."""
    if 'current' not in _CACHE:
        _CACHE['current'] = lock.collect()
    return _CACHE['current']


def moved_fixtures(fixtures):
    """{fixture: problems} for the entries of `fixtures` that differ from the lock."""
    found = {}
    for name, entry in fixtures.items():
        problems = lock.compare_entry(name, golden()['fixtures'][name], entry)
        if problems:
            found[name] = problems
    return found


def fixtures_with_findings(names):
    return {name for name in names if golden()['fixtures'][name]['findings'] > 0}


class IdentityLockTest(unittest.TestCase):

    def test_every_fixture_gives_the_identities_locked(self):
        actual, dump = current()
        problems = lock.compare(golden(), actual)
        if problems:
            self.fail('\n' + lock.failure_message(problems, lock.write_failure_dump(dump)))

    def test_the_lock_covers_what_is_on_disk(self):
        on_disk = {lock.fixture_name(folder, name) for folder in lock.fixture_folders()
                   for name in fx.fixture_files(folder)}
        on_disk |= {lock.fixture_name(f'{lock.UNIVERSAL_PREFIX}/{case}', report)
                    for case, _directory, reports in lock.universal_cases() for report in reports}
        locked = set(golden()['fixtures'])
        self.assertEqual(sorted(on_disk - locked), [], 'fixtures that are not in the lock')
        self.assertEqual(sorted(locked - on_disk), [], 'lock entries whose fixture is gone')

    def test_the_lock_is_not_empty(self):
        """A lock of nothing passes every comparison; generous floors, so removing a fixture stays possible."""
        fixtures = golden()['fixtures']
        self.assertGreater(len(fixtures), 100)
        self.assertGreater(sum(e['findings'] for e in fixtures.values()), 1000)
        self.assertGreaterEqual(len(golden()['parsers']), len(lock.registry_keys()))


class GoldenFileTest(unittest.TestCase):
    """The file is sorted, stable, bounded, and exactly what `--write` writes."""

    def test_the_file_is_in_canonical_form(self):
        text = lock.golden_text()
        self.assertEqual(lock.render(json.loads(text)), text,
                         'tests/fixtures/parser_identity_lock.json is not in the form `--write` produces: '
                         'it was edited by hand. Regenerate it (see the lock test failure message).')

    def test_regenerating_twice_gives_the_same_bytes(self):
        first, _ = lock.collect()
        second, _ = lock.collect()
        self.assertEqual(lock.render(first), lock.render(second))

    def test_fixtures_parsers_and_rows_are_sorted(self):
        data = golden()
        self.assertEqual(list(data['fixtures']), sorted(data['fixtures']))
        self.assertEqual(list(data['parsers']), sorted(data['parsers']))
        for name, entry in data['fixtures'].items():
            with self.subTest(fixture=name):
                keys = [(r['uid'], r['hash_code'], r['row']) for r in entry['rows']]
                self.assertEqual(keys, sorted(keys))

    def test_a_fixture_lists_at_most_the_sample_limit_and_says_when_it_is_a_sample(self):
        for name, entry in golden()['fixtures'].items():
            with self.subTest(fixture=name):
                self.assertEqual(len(entry['rows']), min(entry['findings'], lock.SAMPLE_LIMIT))
                self.assertIs(entry['sampled'], entry['findings'] > lock.SAMPLE_LIMIT)
        self.assertEqual(golden()['sample_limit'], lock.SAMPLE_LIMIT)

    def test_the_file_holds_nothing_that_depends_on_time_or_the_machine(self):
        """Two people regenerating the lock on two days on two machines get the same bytes."""
        self.assertEqual(set(golden()), {'about', 'format', 'hash_algorithm_version', 'sample_limit', 'no_fixture',
                                         'parsers', 'fixtures'})
        # The checkout's own directories, not ROOT alone: on the test VM the checkout is /app, which report content
        # holds legitimately (Checkov's "/app/Dockerfile").
        for own in ('tests', 'services'):
            self.assertNotIn(os.path.join(ROOT, own) + os.sep, lock.golden_text(),
                             'the lock holds an absolute path of this checkout')
        entry_keys = {key for entry in golden()['fixtures'].values() for key in entry}
        self.assertEqual(entry_keys, {'findings', 'format_valid', 'input_sha256', 'rows', 'rows_sha256', 'sampled', 'scan_complete'})
        parser_keys = {key for entry in golden()['parsers'].values() for key in entry}
        self.assertEqual(parser_keys, {'class', 'fixtures', 'hash_fields', 'legacy_hash_fields'})

    def test_the_sample_does_not_shuffle_when_a_finding_comes_or_goes(self):
        rows = [{'uid': f'finding-{i}', 'hash_code': f'{i:064x}', 'row': f'{i:016x}'} for i in range(3 * lock.SAMPLE_LIMIT)]
        sample = lock._sample(rows)
        self.assertEqual(len(sample), lock.SAMPLE_LIMIT)
        self.assertEqual(sample, lock._sample(list(reversed(rows))), 'the sample depends on row order')
        outside = next(r for r in rows if r not in sample)
        self.assertEqual(lock._sample([r for r in rows if r is not outside]), sample)
        inside = sample[0]
        after = lock._sample([r for r in rows if r is not inside])
        self.assertEqual([r for r in sample if r is not inside], [r for r in after if r in sample])
        self.assertEqual(len(after), lock.SAMPLE_LIMIT)

    def test_a_row_holds_the_plans_fields(self):
        finding = ParsedFinding(
            title='T', severity='High', description='d', component_name='lodash', component_version='4.17.15',
            file_path='a/b.js', line=3, cve='CVE-2021-23337', advisory_id='GHSA-xxxx-yyyy-zzzz', cwe='022',
            unique_id_from_tool='uid-1', tags=['b', 'a'], ecosystem='npm', purl_namespace='@scope',
            endpoint_method='GET', endpoint_param='q', sast_identity='abc')
        dedup = DedupService(None)
        fields = dedup.get_hash_fields('SARIF')
        row = lock.full_row(finding, 'SARIF', dedup, fields)
        self.assertEqual(set(row), {'uid', 'hash_code', 'legacy_hash_code', 'sast_identity', 'hash_inputs', 'tags',
                                    *lock.ROW_FIELDS})
        self.assertEqual(row['tags'], ['b', 'a'])       # as the parser emitted them, not sorted
        self.assertEqual(row['hash_code'], dedup.compute_hash(finding, 'SARIF'))
        self.assertEqual(row['legacy_hash_code'], dedup.compute_legacy_hash(finding, 'SARIF'))
        self.assertEqual(row['hash_inputs'], {'title': 't', 'cwe': '022', 'file_path': 'a/b.js'})
        self.assertEqual((row['cwe'], row['line'], row['sast_identity']), ('022', 3, 'abc'))

    def test_every_parsed_finding_field_is_locked_or_excused_with_a_reason(self):
        every = set(ParsedFinding.__dataclass_fields__)
        locked = set(lock.ROW_FIELDS) | set(lock.ROW_FIELDS_OTHER)
        excused = set(lock.NOT_LOCKED_FIELDS)
        self.assertEqual(sorted(every - locked - excused), [],
                         'a ParsedFinding field the lock neither holds nor excuses: lock it (ROW_FIELDS) or list '
                         'it in NOT_LOCKED_FIELDS with the reason')
        self.assertEqual(sorted((locked | excused) - every), [], 'the lock names a field ParsedFinding lacks')
        self.assertEqual(sorted(locked & excused), [])
        for name, reason in lock.NOT_LOCKED_FIELDS.items():
            with self.subTest(field=name):
                self.assertTrue(reason.strip())


class CoverageTest(unittest.TestCase):
    """Every parser that produces identities is in the lock, or says why not."""

    def test_every_parser_key_is_locked_or_excused(self):
        self.assertEqual(lock.coverage_problems(golden()), [])

    def test_the_parsers_section_lists_every_registry_key_with_its_hash_fields(self):
        parsers = golden()['parsers']
        for key in lock.registry_keys():
            with self.subTest(key=key):
                self.assertIn(key, parsers)
                self.assertEqual(parsers[key]['hash_fields'], DedupService.HASH_FIELDS_PER_SCAN_TYPE[key])
                self.assertEqual(parsers[key]['fixtures'], lock.folder_of(key))

    def test_a_parser_added_without_a_fixture_fails(self):
        doctored = dict(lock.registry(), **{'Example Scan': object()})
        problems = lock.coverage_problems(golden(), parsers=doctored)
        self.assertTrue([p for p in problems if "'Example Scan'" in p and 'no fixture' in p], problems)
        # Excused with a reason it passes; without one, or when it does have fixtures, it does not.
        self.assertEqual(lock.coverage_problems(golden(), parsers=doctored,
                                                no_fixture={'Example Scan': 'needs a licence to run'}), [])
        self.assertTrue(lock.coverage_problems(golden(), parsers=doctored, no_fixture={'Example Scan': ' '}))
        first_key = lock.registry_keys()[0]
        self.assertTrue(lock.coverage_problems(golden(), no_fixture={first_key: 'but it has fixtures'}))
        self.assertTrue(lock.coverage_problems(golden(), no_fixture={'No Such Scan': 'not a parser'}))

    def test_a_fixture_folder_no_parser_reads_fails(self):
        with mock.patch.object(lock, 'fixture_folders', return_value=lock.fixture_folders() + ['Orphan Scan']):
            problems = lock.coverage_problems(golden())
        self.assertTrue([p for p in problems if 'Orphan Scan' in p], problems)

    def test_every_alias_hashes_a_fixture_like_the_key_it_is_an_alias_of(self):
        self.assertEqual(lock.alias_problems(golden()), [])
        aliases = [key for folder, keys in lock.keys_by_folder().items() for key in keys if key != folder]
        self.assertGreaterEqual(len(aliases), 7)       # Semgrep x2, Fortify x2, OSV, SonarQube, OpenVAS

    def test_sarif_driver_registrations_route_through_locked_parser_keys(self):
        from services import scanner_catalog_service as catalog
        for key in sorted(catalog.SARIF_PARSER_KEYS):
            with self.subTest(key=key):
                self.assertIn(key, lock.registry())
                folder = lock.folder_of(key)
                self.assertTrue(any(name.startswith(folder + '/') and entry['findings']
                                    for name, entry in golden()['fixtures'].items()), folder)
        registered = [(name, parser_key, drivers) for name, parser_key, _c, _a, drivers in catalog.DEFAULT_SCANNERS
                      if drivers]
        self.assertTrue(registered)     # 'semgrep' is registered as a driver of the Semgrep scanner
        for name, parser_key, drivers in registered:
            with self.subTest(scanner=name):
                self.assertIn(parser_key, catalog.SARIF_PARSER_KEYS)
                # SARIFParser itself, or a SARIF dialect built on it (PARSE-13: Snyk Code)
                module, _, cls = golden()['parsers'][parser_key]['class'].rpartition('.')
                self.assertTrue(issubclass(getattr(importlib.import_module(module), cls), SARIFParser), parser_key)

    def test_the_custom_parser_is_locked_in_every_format_under_the_production_hash_path(self):
        parsers = golden()['parsers']
        formats = {}
        for case, directory, reports in lock.universal_cases():
            with open(os.path.join(directory, lock.DEFINITION_FILE), encoding='utf-8') as fh:
                definition = json.load(fh)
            formats[definition['file_format']] = case
            key = f'{lock.UNIVERSAL_PREFIX}/{case}'
            self.assertIn(key, parsers)
            for report in reports:
                entry = golden()['fixtures'][lock.fixture_name(key, report)]
                self.assertGreater(entry['findings'], 0)
            # The hash fields are the ones `DedupService.get_hash_fields` gives a custom parser: the definition's
            # own list, or the default one when it has none.
            expected = definition.get('dedup_fields') or DedupService.DEFAULT_HASH_FIELDS
            self.assertEqual(parsers[key]['hash_fields'], expected)
        self.assertEqual(sorted(formats), sorted(lock.UNIVERSAL_FORMATS))
        self.assertEqual(parsers[f'{lock.UNIVERSAL_PREFIX}/{formats["csv"]}']['hash_fields'],
                         DedupService.DEFAULT_HASH_FIELDS)


def _tamper(original, change):
    def parse_report(self, file_obj, filename):
        result = original(self, file_obj, filename)
        if result.findings:
            change(result.findings[0])
        return result
    return parse_report


def _tamper_all(original, change):
    def parse_report(self, file_obj, filename):
        result = original(self, file_obj, filename)
        for finding in result.findings:
            change(finding)
        return result
    return parse_report


def _add_to_uid(finding):
    finding.unique_id_from_tool += '!'


def _add_a_tag(finding):
    finding.tags = list(finding.tags) + ['a-tag-nobody-asked-for']


def _drop_the_zeros(finding):
    if finding.cwe:
        finding.cwe = str(int(finding.cwe))


class LockBitesTest(unittest.TestCase):
    """The lock turns red. A lock nobody has seen fail might lock nothing."""

    def test_a_changed_normalisation_turns_the_lock_red_for_every_parser(self):
        original = DedupService.normalize_field

        def with_a_space(self, field, value):
            return original(self, field, value) + ' '

        with mock.patch.object(DedupService, 'normalize_field', with_a_space):
            actual, _dump = lock.collect()
        flagged = moved_fixtures(actual['fixtures'])
        self.assertEqual(set(flagged), fixtures_with_findings(actual['fixtures']))
        groups = {name.rsplit('/', 1)[0] for name in flagged}
        for group in lock.fixture_folders() + [f'{lock.UNIVERSAL_PREFIX}/{c}' for c, _d, _r in lock.universal_cases()]:
            self.assertIn(group, groups)

    def test_a_change_in_any_one_parser_turns_the_lock_red(self):
        classes = {}
        for key, parser in lock.registry().items():
            classes.setdefault(type(parser), set()).add(lock.folder_of(key))
        self.assertGreaterEqual(len(classes), 20)
        for cls, folders in sorted(classes.items(), key=lambda item: item[0].__name__):
            for label, change in (('unique id', _add_to_uid), ('tags', _add_a_tag)):
                with self.subTest(parser=cls.__name__, changed=label):
                    with mock.patch.object(cls, 'parse_report', _tamper(cls.parse_report, change)):
                        actual, _dump = lock.collect(folders=folders)
                    flagged = moved_fixtures(actual['fixtures'])
                    self.assertTrue(actual['fixtures'])
                    self.assertEqual(set(flagged), fixtures_with_findings(actual['fixtures']),
                                     f'a {label} change in {cls.__name__} went unnoticed in some fixture')

    def test_a_change_in_the_custom_parser_turns_the_lock_red(self):
        from services.parsers.universal import UniversalParser
        with mock.patch.object(UniversalParser, 'parse_report', _tamper(UniversalParser.parse_report, _add_to_uid)):
            actual, _dump = lock.collect()
        flagged = {name for name in moved_fixtures(actual['fixtures']) if name.startswith(lock.UNIVERSAL_PREFIX + '/')}
        self.assertEqual(flagged, {name for name in actual['fixtures'] if name.startswith(lock.UNIVERSAL_PREFIX + '/')})
        self.assertEqual(len(flagged), 3)

    def test_normalising_sarif_cwe_turns_the_lock_red(self):
        """The trap in PARSE-10 (K4): "everyone uses `cwe_number`" turns CodeQL's "022" into "22", and `cwe` is one of
        SARIF's hash fields."""
        from services.parsers.sarif import SARIFParser
        with mock.patch.object(SARIFParser, 'parse_report', _tamper_all(SARIFParser.parse_report, _drop_the_zeros)):
            actual, _dump = lock.collect(folders=['SARIF'])
        flagged = moved_fixtures(actual['fixtures'])
        self.assertIn('SARIF/real-defectdojo-codeql-output.sarif', flagged)
        self.assertNotIn('SARIF/real-defectdojo-bash-report.sarif', flagged)    # no CWE there: nothing moves

    def test_a_changed_hash_field_list_turns_the_lock_red_and_says_which_key(self):
        table = {**DedupService.HASH_FIELDS_PER_SCAN_TYPE, 'SARIF': ['unique_id_from_tool']}
        with mock.patch.object(DedupService, 'HASH_FIELDS_PER_SCAN_TYPE', table):
            actual, _dump = lock.collect(folders=['SARIF'])
        problems = lock.compare(golden(), actual)
        self.assertIn(('parser', 'SARIF'), {(p.kind, p.name) for p in problems})
        self.assertTrue([p for p in problems if p.kind == 'moved' and p.name.startswith('SARIF/')])

    def test_a_changed_alias_hash_field_list_is_caught_by_the_alias_check(self):
        table = {**DedupService.HASH_FIELDS_PER_SCAN_TYPE, 'Semgrep Scan': ['title']}
        with mock.patch.object(DedupService, 'HASH_FIELDS_PER_SCAN_TYPE', table):
            self.assertTrue([p for p in lock.alias_problems(golden()) if 'Semgrep Scan' in p])
            problems = lock._parser_problems(golden()['parsers'], lock.parser_table())
        registry_problems = {(p.kind, p.name) for p in problems if not p.name.startswith(lock.UNIVERSAL_PREFIX + '/')}
        self.assertEqual(registry_problems, {('parser', 'Semgrep Scan')})

    def test_a_raising_parser_names_its_fixture_instead_of_crashing_the_lock(self):
        from services.parsers.trivy import TrivyParser

        def raises(self, file_obj, filename):
            raise RuntimeError('boom')
        with mock.patch.object(TrivyParser, 'parse_report', raises):
            actual, _dump = lock.collect(folders=['Trivy Scan'])
        flagged = moved_fixtures(actual['fixtures'])
        self.assertEqual(set(flagged), set(actual['fixtures']))
        self.assertIn('RuntimeError: boom', flagged['Trivy Scan/findings.json'][0].detail)
        self.assertEqual(lock.errors_in(actual), {name: 'RuntimeError: boom' for name in actual['fixtures']})


class ComparisonTest(unittest.TestCase):

    def test_what_changed_is_named_with_its_hash_and_its_inputs(self):
        actual = copy.deepcopy(golden())
        name = 'SARIF/findings.sarif'
        row = actual['fixtures'][name]['rows'][0]
        row['hash_code'] = '0' * 64
        row['hash_inputs']['title'] = 'another title'
        row['row'] = '1' * 16
        actual['fixtures'][name]['rows_sha256'] = '2' * 64
        problems = lock.compare(golden(), actual)
        self.assertEqual([(p.kind, p.name) for p in problems], [('moved', name)])
        self.assertIn(row['uid'], problems[0].detail)
        self.assertIn('hash_code', problems[0].detail)
        self.assertIn('hash input title', problems[0].detail)

    def test_a_change_outside_the_listed_sample_is_still_a_move_and_says_where_to_look(self):
        actual = copy.deepcopy(golden())
        name = 'Semgrep/real-defectdojo-semgrepowasp-benchmark-sample.sarif'
        self.assertTrue(actual['fixtures'][name]['sampled'])
        actual['fixtures'][name]['rows_sha256'] = '2' * 64
        problems = lock.compare(golden(), actual)
        self.assertEqual([(p.kind, p.name) for p in problems], [('moved', name)])
        self.assertIn('none of the listed rows shows it', problems[0].detail)
        self.assertIn('--dump', lock.failure_message(problems))

    def test_an_added_removed_or_edited_fixture_is_bookkeeping_not_an_identity_move(self):
        actual = copy.deepcopy(golden())
        gone = 'Bandit Scan/findings.json'
        edited = 'Gosec Scanner/findings.json'
        added = actual['fixtures'].pop(gone)
        actual['fixtures']['Bandit Scan/brand-new.json'] = added
        actual['fixtures'][edited]['input_sha256'] = 'f' * 64
        problems = lock.compare(golden(), actual)
        self.assertEqual({(p.kind, p.name) for p in problems},
                         {('gone', gone), ('new', 'Bandit Scan/brand-new.json'), ('edited', edited)})
        self.assertEqual(lock.moved(problems), [])
        message = lock.failure_message(problems)
        self.assertNotIn('PRODUCTION DATA EVENT', message)
        self.assertIn('--write', message)

    def test_a_changed_header_or_parser_entry_is_an_identity_move(self):
        actual = copy.deepcopy(golden())
        actual['hash_algorithm_version'] = 3
        actual['parsers']['Trivy Scan']['hash_fields'] = ['title']
        problems = lock.compare(golden(), actual)
        self.assertEqual({(p.kind, p.name) for p in problems},
                         {('algorithm', 'hash_algorithm_version'), ('parser', 'Trivy Scan')})
        self.assertEqual(len(lock.moved(problems)), 2)

    def test_a_change_of_the_locks_own_layout_is_bookkeeping(self):
        actual = copy.deepcopy(golden())
        actual['sample_limit'] += 1
        actual['format'] += 1
        problems = lock.compare(golden(), actual)
        self.assertEqual({(p.kind, p.name) for p in problems}, {('format', 'sample_limit'), ('format', 'format')})
        self.assertEqual(lock.moved(problems), [])

    def test_the_failure_message_says_what_it_must(self):
        """That it is a production data event, that it needs the organizer, and how to regenerate."""
        actual = copy.deepcopy(golden())
        name = 'SARIF/findings.sarif'
        actual['fixtures'][name]['findings'] += 1
        problems = lock.compare(golden(), actual)
        message = lock.failure_message(problems, '/tmp/parser-identity-lock-x.jsonl')
        self.assertIn(name, message)
        self.assertIn('PRODUCTION DATA EVENT', message)
        self.assertIn('duplicate', message)
        self.assertIn('close_old_findings', message)
        self.assertIn("ORGANIZER'S APPROVAL", message)
        self.assertIn('python -m tests.parser_identity_lock --write', message)
        self.assertIn('python -m tests.parser_identity_lock --dump', message)
        self.assertIn('/tmp/parser-identity-lock-x.jsonl', message)

    def test_a_long_list_is_cut_but_the_count_is_kept(self):
        actual = copy.deepcopy(golden())
        for entry in actual['fixtures'].values():
            entry['input_sha256'] = 'f' * 64
        problems = lock.compare(golden(), actual)
        self.assertGreater(len(problems), 100)
        text = lock.describe(problems, limit=5)
        self.assertEqual(len(text.splitlines()), 6)
        self.assertIn(f'and {len(problems) - 5} more', text)


class CommandLineTest(unittest.TestCase):
    """`python -m tests.parser_identity_lock`: compare, --write, --dump; against a copy, never the real lock."""

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lock.main(list(argv))
        return code, out.getvalue()

    def test_write_then_check_then_dump(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'lock.json')
            with mock.patch.object(lock, 'GOLDEN_PATH', path):
                code, _ = self.run_main('--check')
                self.assertEqual(code, 1)                         # no lock file yet
                code, text = self.run_main('--write')
                self.assertEqual(code, 0, text)
                code, text = self.run_main()
                self.assertEqual(code, 0, text)
                self.assertIn('The lock holds', text)
            dump = os.path.join(directory, 'rows.jsonl')
            code, text = self.run_main('--dump', dump)
            self.assertEqual(code, 0, text)
            with open(dump, encoding='utf-8') as fh:
                rows = [json.loads(line) for line in fh.read().splitlines()]
            self.assertEqual(len(rows), sum(e['findings'] for e in golden()['fixtures'].values()))
            keys = [(r['fixture'], r['row']['uid']) for r in rows]
            self.assertEqual(keys, sorted(keys))

    def test_dump_with_examples_adds_the_real_reports_by_name_and_keeps_them_out_of_the_lock(self):
        """`.examples/` (Trivy, Dependency-Check, FPR) is how a refactor shows it left real reports alone. Stand-ins
        here: a fixture copied under the names the real files have."""
        import shutil
        with tempfile.TemporaryDirectory() as directory:
            examples = os.path.join(directory, 'examples')
            os.mkdir(examples)
            shutil.copy(os.path.join(fx.FIXTURE_ROOT, 'Trivy Scan', 'findings.json'),
                        os.path.join(examples, 'trivy-report.json'))
            shutil.copy(os.path.join(fx.FIXTURE_ROOT, 'Fortify Scan', 'real-defectdojo-hello-world.fpr'),
                        os.path.join(examples, 'some-project.fpr'))
            with open(os.path.join(examples, 'notes.txt'), 'w', encoding='utf-8') as fh:
                fh.write('not a report')
            dump, skipped = lock.collect_examples(examples)
            self.assertEqual(sorted(dump), ['examples/some-project.fpr', 'examples/trivy-report.json'])
            self.assertEqual(skipped, ['notes.txt'])
            _golden, fixtures_dump = current()
            self.assertEqual(dump['examples/trivy-report.json'], fixtures_dump['Trivy Scan/findings.json'])
            self.assertEqual(dump['examples/some-project.fpr'],
                             fixtures_dump['Fortify Scan/real-defectdojo-hello-world.fpr'])
            path = os.path.join(directory, 'rows.jsonl')
            code, text = self.run_main('--dump', path, '--examples', examples)
            self.assertEqual(code, 0, text)
            self.assertIn('sha256 ', text)
            self.assertIn('notes.txt', text)
            with open(path, encoding='utf-8') as fh:
                names = {json.loads(line)['fixture'] for line in fh}
            self.assertIn('examples/trivy-report.json', names)
            self.assertTrue(fixtures_with_findings(golden()['fixtures']) <= names)   # a clean run has no rows
        self.assertFalse([n for n in golden()['fixtures'] if n.startswith('examples/')])
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                lock.main(['--examples', '.examples'])

    def test_a_dump_is_the_same_bytes_every_time(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = (os.path.join(directory, name) for name in ('a.jsonl', 'b.jsonl'))
            self.run_main('--dump', first)
            self.run_main('--dump', second)
            self.assertEqual(lock.golden_text(first), lock.golden_text(second))

    def test_the_written_file_is_the_committed_one(self):
        """`--write` on unchanged code reproduces the committed lock byte for byte."""
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'lock.json')
            with mock.patch.object(lock, 'GOLDEN_PATH', path):
                code, _ = self.run_main('--write')
            self.assertEqual(code, 0)
            self.assertEqual(lock.golden_text(path), lock.golden_text(COMMITTED))

    def test_check_says_what_moved_and_exits_one(self):
        with mock.patch.object(DedupService, 'normalize_field', lambda self, field, value: 'x'):
            code, text = self.run_main('--check')
        self.assertEqual(code, 1)
        self.assertIn('PRODUCTION DATA EVENT', text)

    def test_write_refuses_to_lock_a_fixture_the_parser_fails_on(self):
        from services.parsers.trivy import TrivyParser

        def raises(self, file_obj, filename):
            raise RuntimeError('boom')
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'lock.json')
            with mock.patch.object(lock, 'GOLDEN_PATH', path), mock.patch.object(TrivyParser, 'parse_report', raises):
                code, text = self.run_main('--write')
            self.assertEqual(code, 2)
            self.assertIn('Refusing to lock', text)
            self.assertFalse(os.path.exists(path))


class DeterminismTest(unittest.TestCase):

    def test_identities_do_not_depend_on_the_interpreters_hash_seed(self):
        """A set or dict whose order leaks into a uid, a tag or a hash would make the lock fail on another machine
        or another run. The same comparison, in fresh interpreters with fixed hash seeds."""
        for seed in ('1', '2'):
            with self.subTest(PYTHONHASHSEED=seed):
                env = dict(os.environ, PYTHONHASHSEED=seed)
                done = subprocess.run([sys.executable, '-m', 'tests.parser_identity_lock'], cwd=ROOT, env=env,
                                      capture_output=True, text=True, timeout=180)
                self.assertEqual(done.returncode, 0, done.stdout[-3000:] + done.stderr[-1000:])


class SarifLeadingZeroCweTest(unittest.TestCase):
    """PARSE-10 plan, Q1 and K4: SARIF keeps a CWE's leading zeros, and its hash holds them."""

    SAMPLE = 'real-defectdojo-codeql-output.sarif'
    ZERO_PADDED = {
        'py/path-injection|bad/libapi.py|22': '022',
        'py/reflective-xss|bad/mod_user.py|33': '079',
        'py/reflective-xss|good/mod_user.py|34': '079',
        'py/sql-injection|bad/libuser.py|12': '089',
        'py/sql-injection|bad/libuser.py|25': '089',
    }

    def test_the_five_codeql_findings_keep_their_zeros(self):
        findings = fx.parse_fixture('SARIF', self.SAMPLE).findings
        padded = {f.unique_id_from_tool: f.cwe for f in findings if f.cwe.startswith('0')}
        self.assertEqual(padded, self.ZERO_PADDED,
                         'SARIF stores CWE-022 as "022" (PARSE-10, K4). Normalising it to "22" moves the hash of '
                         'these findings: a production data event, not a clean-up.')

    def test_their_hash_is_built_from_the_padded_number(self):
        dedup = DedupService(None)
        self.assertIn('cwe', dedup.get_hash_fields('SARIF'))
        for finding in fx.parse_fixture('SARIF', self.SAMPLE).findings:
            if finding.unique_id_from_tool in self.ZERO_PADDED:
                plain = dataclasses.replace(finding, cwe=str(int(finding.cwe)))
                with self.subTest(uid=finding.unique_id_from_tool):
                    self.assertNotEqual(dedup.compute_hash(finding, 'SARIF'), dedup.compute_hash(plain, 'SARIF'))

    def test_no_other_fixture_carries_a_cwe_with_a_leading_zero(self):
        found = {}
        for folder in lock.fixture_folders():
            for name in fx.fixture_files(folder):
                if (folder, name) == ('SARIF', self.SAMPLE):
                    continue
                zero = [f.unique_id_from_tool for f in fx.parse_fixture(folder, name).findings
                        if str(f.cwe or '').startswith('0')]
                if zero:
                    found[f'{folder}/{name}'] = zero
        self.assertEqual(found, {})


if __name__ == '__main__':
    unittest.main()
