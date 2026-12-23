"""PARSE-09 part 1: the smoke tier of the legacy parser fuzzer, run with every suite (decision K2).

Plan: internal plan PARSE-09. The harness is `tests/parser_fuzz.py`; the deep tier is
`tests/test_parse_09_fuzz_deep.py` (PARSER_FUZZ_DEEP=1). Pure Python: no database.

The smoke tier samples at most 40 paths of every fixture of the eight parsers (8 of a fixture over 64 KB), with a
fixed seed (PARSER_FUZZ_SEED overrides it), and holds each case to the oracles: nothing but ParseError escapes,
no parse is slow, and no type, byte or XML mutation of a report with findings reads as complete with fewer of them.
Since part 2 a UTF-8 BOM in front of a text report has to read as the report does (oracle `bom`).

KNOWN_FUZZ_FAILURES works like the contract test's KNOWN_VIOLATIONS: it can only shrink. A listed class must
still fail; the day it passes, the test fails and asks for the entry to be removed. A new entry needs the
organizer's approval (plan, "Riskler"). It is empty: part 1 fixed every class the harness found. On the parsers
before the fixes (dd7ef6b), seed 20260930, this tier found 872 failures in 49 classes (plan, "İlerleme").
"""
import io
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers.base import BaseScanParser, ParsedFinding  # noqa: E402
from tests import parser_fuzz as pf  # noqa: E402

#: (parser key, oracle, class detail) -> why it is still allowed to fail. Classes are `Failure.klass`.
KNOWN_FUZZ_FAILURES = {}

ORACLES = ('crash', 'slow', 'memory', 'silent', 'bom')


def check_against_known(case, report, known):
    """Fail `case` for every class `report` found that `known` does not list, and for every listed class that
    no longer fails. Shared with the deep tier."""
    classes = report.classes()
    unexpected = {klass: failures for klass, failures in classes.items() if klass not in known}
    fixed = sorted(klass for klass in known if klass not in classes)
    lines = []
    for klass, failures in unexpected.items():
        lines.append(f'{klass}: {len(failures)} case(s), e.g.')
        lines.extend(f'    {failure.line()}' for failure in failures[:3])
    for klass in fixed:
        lines.append(f'{klass} no longer fails: remove it from KNOWN_FUZZ_FAILURES')
    if lines:
        case.fail(f'{report.tier} tier, seed {report.seed}:\n' + '\n'.join(lines))


class SmokeTierTest(unittest.TestCase):

    def test_the_legacy_parsers_survive_the_smoke_tier(self):
        import logging
        logging.disable(logging.CRITICAL)   # thousands of mutated reports; their warnings are not the point
        try:
            report = pf.run(pf.LEGACY_KEYS, pf.SMOKE)
        finally:
            logging.disable(logging.NOTSET)
        self.assertGreater(report.cases, 5000, report.summary())
        self.assertEqual(set(report.per_key), set(pf.LEGACY_KEYS))
        check_against_known(self, report, KNOWN_FUZZ_FAILURES)


class KnownFuzzFailuresBookkeeping(unittest.TestCase):

    def test_every_entry_names_a_legacy_parser_and_an_oracle(self):
        for key, oracle, detail in KNOWN_FUZZ_FAILURES:
            with self.subTest(key=key, oracle=oracle):
                self.assertIn(key, pf.LEGACY_KEYS)
                self.assertIn(oracle, ORACLES)
                self.assertTrue(str(detail).strip())

    def _report(self, *klasses):
        report = pf.Report('smoke', 1)
        case = pf.Case('Example Scan', 'f.json', 'type', 'x', '5', 1, b'')
        report.failures = [pf.Failure(case, klass[1], 'detail', klass) for klass in klasses]
        return report

    def test_a_listed_class_that_no_longer_fails_fails_the_test(self):
        with self.assertRaises(AssertionError) as ctx:
            check_against_known(self, self._report(), {('Example Scan', 'crash', 'TypeError in x.y'): 'why'})
        self.assertIn('remove it from KNOWN_FUZZ_FAILURES', str(ctx.exception))

    def test_a_listed_class_that_still_fails_is_excused(self):
        klass = ('Example Scan', 'crash', 'TypeError in x.y')
        check_against_known(self, self._report(klass), {klass: 'why'})

    def test_an_unlisted_class_fails_with_its_reproduction_line(self):
        with self.assertRaises(AssertionError) as ctx:
            check_against_known(self, self._report(('Example Scan', 'silent', 'type')), {})
        self.assertIn('Example Scan / f.json / type / x / 5 / seed=1', str(ctx.exception))


# ---------------------------------------------------------------------------
# The harness catches what it is for (plan, part 1: "a deliberate AttributeError and a silent close")
# ---------------------------------------------------------------------------

REPORT = json.dumps({'tool': 'example', 'items': [{'name': 'first'}, {'name': 'second'}]}).encode()


class _ReadsNamesAsText(BaseScanParser):
    """Calls `.strip()` on every name: a name of another type is an AttributeError, a 500 for the import."""

    def describe_report(self, file_obj, filename):
        try:
            json.loads(file_obj.read())
        except ValueError:
            return False, None, ['not JSON'], {}
        return True, True, [], {}

    def parse(self, file_obj, filename):
        data = json.loads(file_obj.read())
        return [ParsedFinding(title=item['name'].strip(), severity='High', description='',
                              unique_id_from_tool=str(item['name'])) for item in data['items']]


class _SkipsWhatItCannotRead(_ReadsNamesAsText):
    """Skips an item that is not an object and still calls the report complete: the silent close."""

    def parse(self, file_obj, filename):
        data = json.loads(file_obj.read())
        return [ParsedFinding(title=str(item.get('name')), severity='High', description='',
                              unique_id_from_tool=str(item.get('name')))
                for item in data['items'] if isinstance(item, dict)]


class _SlowOnText(_SkipsWhatItCannotRead):
    """Takes 0.2 s whenever a value was replaced by the text `text`."""

    def parse(self, file_obj, filename):
        raw = file_obj.read()
        if b'"text"' in raw:
            time.sleep(0.2)
        return super().parse(io.BytesIO(raw), filename)


def _run_with(parser_class, **kwargs):
    return pf.run(('Example Scan',), pf.SMOKE, seed=1, parsers={'Example Scan': parser_class},
                  fixtures=[('Example Scan', 'findings.json', REPORT)], hang_seconds=0, **kwargs)


class HarnessCatchesWhatItIsForTest(unittest.TestCase):

    def test_a_deliberate_attribute_error_is_a_crash(self):
        report = _run_with(_ReadsNamesAsText)
        crashes = [f for f in report.failures if f.oracle == 'crash']
        # A class names the innermost frame in services/parsers; for this parser, which lives in tests/, that
        # is base.parse_report.
        self.assertIn(('Example Scan', 'crash', 'AttributeError in base.parse_report'), {f.klass for f in crashes})
        example = next(f for f in crashes if f.case.value == '5' and f.case.where == 'items[0].name')
        self.assertIn("'int' object has no attribute 'strip'", example.detail)
        self.assertEqual(example.case.label(), 'Example Scan / findings.json / type / items[0].name / 5 / seed=1')

    def test_a_silent_close_is_caught(self):
        report = _run_with(_SkipsWhatItCannotRead)
        silent = [f for f in report.failures if f.oracle == 'silent']
        self.assertTrue(silent, report.summary())
        self.assertIn('items[0]', {f.case.where for f in silent})
        self.assertIn('complete with 1 of 2 findings', {f.detail for f in silent})

    def test_a_slow_parse_is_caught(self):
        report = _run_with(_SlowOnText, min_seconds=0.05)
        self.assertIn(('Example Scan', 'slow', 'type'), {f.klass for f in report.failures})

    def test_a_parser_that_reads_everything_passes(self):
        from services.parsers import ParseError

        class Careful(_ReadsNamesAsText):
            def parse(self, file_obj, filename):
                try:
                    data = json.loads(file_obj.read())
                    items = data['items']
                    names = [item['name'] for item in items]
                except (ValueError, KeyError, TypeError) as exc:
                    raise ParseError(str(exc)) from exc
                if not all(isinstance(name, str) for name in names):
                    raise ParseError('a name is not text')
                return [ParsedFinding(title=name, severity='High', description='', unique_id_from_tool=name)
                        for name in names]

        report = _run_with(Careful)
        self.assertEqual(report.failures, [], report.summary())


class _RefusesAByteOrderMark(_ReadsNamesAsText):
    """Decodes the report itself, so a UTF-8 BOM reaches `json.loads` as text and is refused (what Trivy did)."""

    def describe_report(self, file_obj, filename):
        try:
            json.loads(file_obj.read().decode('utf-8'))
        except ValueError:
            return False, None, ['not JSON'], {}
        return True, True, [], {}

    def parse(self, file_obj, filename):
        return super().parse(io.BytesIO(file_obj.read().replace(b'\xef\xbb\xbf', b'')), filename)


class _ReadsABomAwayButNotAllOfIt(_SkipsWhatItCannotRead):
    """Ignores the BOM and then reads the first item as if it were not there (what Trufflehog did)."""

    def parse(self, file_obj, filename):
        raw = file_obj.read()
        if raw.startswith(b'\xef\xbb\xbf'):
            data = json.loads(raw[3:])
            data['items'] = data['items'][1:]
            raw = json.dumps(data).encode()
        return super().parse(io.BytesIO(raw), filename)


class ByteOrderMarkOracleTest(unittest.TestCase):
    """PARSE-09 part 2: a BOM in front of a text fixture has to read as the fixture does."""

    def test_a_parser_that_refuses_a_bom_is_caught(self):
        report = _run_with(_RefusesAByteOrderMark)
        bom = [f for f in report.failures if f.oracle == 'bom']
        self.assertEqual([f.klass for f in bom], [('Example Scan', 'bom', 'read differently')])
        self.assertEqual(bom[0].case.mutator, 'bom')
        self.assertIn('reads as 0 findings, may_close_old=False; the report without it reads as 2 findings', bom[0].detail)

    def test_a_parser_that_ignores_a_bom_but_loses_a_finding_is_caught(self):
        report = _run_with(_ReadsABomAwayButNotAllOfIt)
        bom = [f for f in report.failures if f.oracle == 'bom']
        self.assertEqual([f.klass for f in bom], [('Example Scan', 'bom', 'read differently')])
        self.assertIn('reads as 1 findings', bom[0].detail)

    def test_a_parser_that_reads_a_bom_as_the_report_passes(self):
        class Careful(_ReadsNamesAsText):
            def parse(self, file_obj, filename):
                data = json.loads(file_obj.read())
                return [ParsedFinding(title=item['name'], severity='High', description='',
                                      unique_id_from_tool=item['name']) for item in data['items']]

        report = _run_with(Careful)
        self.assertEqual([f for f in report.failures if f.oracle == 'bom'], [])

    def test_only_text_fixtures_are_held_to_it(self):
        """A ZIP is not a text report; what a BOM in front of one means is for the crash and silent oracles."""
        from tests import parser_fixtures as fx
        for key, name, expected in (('Fortify Scan', 'real-defectdojo-hello-world.fpr', False),
                                    ('Fortify Scan', 'findings.fvdl', True),
                                    ('Trufflehog Scan', 'findings.jsonl', True),
                                    ('Trivy Scan', 'findings.json', True)):
            raw = fx.read_fixture(key, name)
            bom = [c for c in pf.cases_for(key, name, raw, pf.SMOKE, 1) if c.mutator == 'bom']
            self.assertEqual([c.reads_as_clean for c in bom], [expected], (key, name))


class HarnessMechanicsTest(unittest.TestCase):

    def test_the_same_seed_makes_the_same_cases(self):
        from tests import parser_fixtures as fx
        raw = fx.read_fixture('Trivy Scan', 'real-defectdojo-all-statuses.json')
        first = [(c.label(), c.payload) for c in pf.cases_for('Trivy Scan', 'x.json', raw, pf.SMOKE, 7)]
        again = [(c.label(), c.payload) for c in pf.cases_for('Trivy Scan', 'x.json', raw, pf.SMOKE, 7)]
        other = [(c.label(), c.payload) for c in pf.cases_for('Trivy Scan', 'x.json', raw, pf.SMOKE, 8)]
        self.assertEqual(first, again)
        self.assertNotEqual([label for label, _ in first], [label for label, _ in other])

    def test_the_seed_comes_from_the_environment(self):
        with mock.patch.dict(os.environ, {pf.SEED_ENV: '123'}):
            self.assertEqual(pf.seed_from_env(), 123)
        with mock.patch.dict(os.environ, {pf.SEED_ENV: ''}):
            self.assertEqual(pf.seed_from_env(), pf.DEFAULT_SEED)

    def test_an_empty_value_of_the_same_type_is_not_a_type_mutation(self):
        """`[]` for an array is another valid report (a clean run), held to the crash and time oracles only."""
        raw = json.dumps({'items': [{'name': 'a'}], 'note': 'x', 'meta': {'k': 1}}).encode()
        mutators = {(c.where, c.value): c.mutator
                    for c in pf.cases_for('Example Scan', 'r.json', raw, pf.DEEP, 1) if c.mutator in ('type', 'empty')}
        self.assertEqual(mutators[('items', '[]')], 'empty')
        self.assertEqual(mutators[('note', "''")], 'empty')
        self.assertEqual(mutators[('meta', '{}')], 'empty')
        self.assertEqual(mutators[('items', "''")], 'type')
        self.assertEqual(mutators[('note', '[]')], 'type')

    def test_trivy_null_results_is_its_documented_clean_form(self):
        allowed = pf.DOCUMENTED_CLEAN_FORMS['Trivy Scan']
        case = pf.Case('Trivy Scan', 'f.json', 'type', 'Results', 'None', 1, b'', ('Results',))
        self.assertTrue(allowed(case))
        self.assertTrue(allowed(pf.Case('Trivy Scan', 'f.json', 'type', 'Results[0].Vulnerabilities', 'None', 1,
                                        b'', ('Results', 0, 'Vulnerabilities'))))
        self.assertFalse(allowed(pf.Case('Trivy Scan', 'f.json', 'type', 'Results[0].Vulnerabilities', '5', 1,
                                         b'', ('Results', 0, 'Vulnerabilities'))))
        self.assertFalse(allowed(pf.Case('Trivy Scan', 'f.json', 'type', 'Results[0].Target', 'None', 1,
                                         b'', ('Results', 0, 'Target'))))

    def test_a_larger_input_may_take_proportionally_longer(self):
        base = pf.Baseline(seconds=0.2, findings=1, may_close_old=True, size=1000)
        case = pf.Case('Example Scan', 'f.json', 'duplicate', 'items[0]', 'x200', 1, b'x' * 200_000)

        class Slow(_ReadsNamesAsText):
            def describe_report(self, file_obj, filename):
                time.sleep(0.05)
                return False, None, ['not this format'], {}

        self.assertEqual(pf.judge(case, Slow, base, min_seconds=0.01), [])
        small = pf.Case('Example Scan', 'f.json', 'duplicate', 'items[0]', 'x1', 1, b'x' * 10)
        tight = pf.Baseline(seconds=0.0001, findings=1, may_close_old=True, size=1000)
        self.assertEqual([f.oracle for f in pf.judge(small, Slow, tight, min_seconds=0.01)], ['slow'])

    def test_a_stall_that_does_not_repeat_is_not_slow(self):
        # train2-full-1: one Fortify case took 2.33 s under the full suite and 0.003 s alone.
        calls = []

        class StallsOnce(_ReadsNamesAsText):
            def describe_report(self, file_obj, filename):
                calls.append(1)
                if len(calls) == 1:
                    time.sleep(0.05)
                return False, None, ['not this format'], {}

        case = pf.Case('Example Scan', 'f.json', 'duplicate', 'items[0]', 'x1', 1, b'x' * 10)
        tight = pf.Baseline(seconds=0.0001, findings=1, may_close_old=True, size=1000)
        self.assertEqual(pf.judge(case, StallsOnce, tight, min_seconds=0.01), [])
        self.assertEqual(len(calls), 2)

    def test_every_fpr_fixture_gets_the_zip_mutators(self):
        from tests import parser_fixtures as fx
        raw = fx.read_fixture('Fortify Scan', 'real-defectdojo-hello-world.fpr')
        mutators = {c.mutator for c in pf.cases_for('Fortify Scan', 'h.fpr', raw, pf.SMOKE, 1)}
        self.assertLessEqual({'zip-truncated', 'zip-renamed', 'zip-bomb'}, mutators)


if __name__ == '__main__':
    unittest.main()
