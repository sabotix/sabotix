"""services/parsers/severity_words.py — the shared severity vocabulary (PARSE-01/02/03).

Every built-in parser maps its scanner's own severity words through an explicit
table. A word the table does not know reads as Info and is counted, and the
counts are logged once per import (the Dependency-Check BUG-06 (d) pattern), so
a new scanner word shows up in the log instead of silently becoming Info.
"""
import logging
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.parsers.severity_words import SEVERITIES, SeverityWords, severity_from_cvss


WORDS = SeverityWords('ExampleParser', {
    'critical': 'Critical',
    'high': 'High',
    'moderate': 'Medium',
    'low': 'Low',
    'info': 'Info',
    'negligible': 'Info',
})


class SeverityTableTests(unittest.TestCase):
    def test_the_five_severities_in_rank_order(self):
        self.assertEqual(SEVERITIES, ('Critical', 'High', 'Medium', 'Low', 'Info'))

    def test_words_are_matched_without_case_or_surrounding_space(self):
        tally = WORDS.tally()
        self.assertEqual(tally.read('HIGH'), 'High')
        self.assertEqual(tally.read('  Moderate '), 'Medium')
        self.assertEqual(tally.read('negligible'), 'Info')
        self.assertEqual(tally.unrecognised, {})

    def test_table_keys_are_normalised_when_the_table_is_built(self):
        words = SeverityWords('X', {' HIGH ': 'High'})
        self.assertEqual(words.lookup('high'), 'High')

    def test_a_table_value_outside_the_five_severities_is_refused(self):
        with self.assertRaises(ValueError):
            SeverityWords('X', {'high': 'Severe'})
        with self.assertRaises(ValueError):
            SeverityWords('X', {'high': 'high'})

    def test_numeric_words_work_as_keys(self):
        # Nessus writes its severity as 0..4.
        words = SeverityWords('X', {'0': 'Info', '4': 'Critical'})
        self.assertEqual(words.tally().read(4), 'Critical')
        self.assertEqual(words.tally().read('0'), 'Info')

    def test_lookup_answers_without_counting(self):
        self.assertEqual(WORDS.lookup('high'), 'High')
        self.assertIsNone(WORDS.lookup('urgent'))
        self.assertIsNone(WORDS.lookup(None))


class SeverityTallyTests(unittest.TestCase):
    def test_an_unrecognised_word_reads_as_info_and_is_counted(self):
        tally = WORDS.tally()
        self.assertEqual(tally.read('urgent'), 'Info')
        self.assertEqual(tally.read('Urgent'), 'Info')
        self.assertEqual(tally.read('bogus'), 'Info')
        self.assertEqual(tally.unrecognised, {'urgent': 2, 'bogus': 1})

    def test_a_missing_word_is_counted_as_empty(self):
        tally = WORDS.tally()
        self.assertEqual(tally.read(None), 'Info')
        self.assertEqual(tally.read('  '), 'Info')
        self.assertEqual(tally.unrecognised, {'': 2})

    def test_flush_logs_one_warning_with_the_counts_and_the_file(self):
        tally = WORDS.tally()
        tally.read('urgent')
        tally.read('urgent')
        tally.read(None)
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            total = tally.flush('report.json')
        self.assertEqual(total, 3)
        self.assertEqual(len(logs.records), 1)
        message = logs.records[0].getMessage()
        self.assertIn('ExampleParser', message)
        self.assertIn('report.json', message)
        self.assertIn("'urgent': 2", message)
        self.assertIn('(empty): 1', message)
        self.assertEqual(logs.records[0].levelno, logging.WARNING)

    def test_the_file_name_cannot_forge_a_log_line(self):
        # The upload name is user input; a newline in it must stay escaped.
        tally = WORDS.tally()
        tally.read('urgent')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            tally.flush('a.json\nERROR forged entry')
        message = logs.records[0].getMessage()
        self.assertNotIn('\n', message)
        self.assertIn(r"'a.json\nERROR forged entry'", message)

    def test_flush_resets_so_nothing_is_logged_twice(self):
        tally = WORDS.tally()
        tally.read('urgent')
        with self.assertLogs('services.parsers.severity_words', level='WARNING'):
            tally.flush('a.json')
        self.assertEqual(tally.unrecognised, {})
        with self.assertNoLogs('services.parsers.severity_words', level='WARNING'):
            self.assertEqual(tally.flush('a.json'), 0)

    def test_a_clean_import_logs_nothing(self):
        tally = WORDS.tally()
        tally.read('high')
        with self.assertNoLogs('services.parsers.severity_words', level='WARNING'):
            self.assertEqual(tally.flush('clean.json'), 0)

    def test_each_import_gets_its_own_counter(self):
        first, second = WORDS.tally(), WORDS.tally()
        first.read('urgent')
        self.assertEqual(second.unrecognised, {})


class SeverityTallyMissTests(unittest.TestCase):
    """PARSE-05: a parser with a stated default for a missing word counts an
    unrecognised one without letting the tally decide its severity."""

    def test_miss_counts_without_returning_a_severity(self):
        tally = WORDS.tally()
        self.assertIsNone(tally.miss('Urgent'))
        tally.miss('urgent')
        tally.miss(None)
        self.assertEqual(tally.unrecognised, {'urgent': 2, '': 1})

    def test_flush_says_the_parser_default_was_used(self):
        tally = WORDS.tally()
        tally.miss('urgent')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            self.assertEqual(tally.flush('report.sarif'), 1)
        message = logs.records[0].getMessage()
        self.assertIn('that no mapping recognises', message)
        self.assertIn('stated default', message)
        self.assertIn("'urgent': 1", message)

    def test_after_a_flush_read_alone_says_info_again(self):
        tally = WORDS.tally()
        tally.miss('urgent')
        with self.assertLogs('services.parsers.severity_words', level='WARNING'):
            tally.flush('a.json')
        tally.read('bogus')
        with self.assertLogs('services.parsers.severity_words', level='WARNING') as logs:
            tally.flush('b.json')
        self.assertIn('read as Info', logs.records[0].getMessage())


class SeverityFromCvssTests(unittest.TestCase):
    """CVSS v3.x/v4 qualitative rating scale (FIRST): None 0.0, Low 0.1-3.9,
    Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0."""

    def test_boundaries(self):
        cases = [
            (0, 'Info'), (0.0, 'Info'),
            (0.1, 'Low'), (3.9, 'Low'),
            (4.0, 'Medium'), (6.9, 'Medium'),
            (7.0, 'High'), (8.9, 'High'),
            (9.0, 'Critical'), (10, 'Critical'),
        ]
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(severity_from_cvss(score), expected)

    def test_a_numeric_string_is_read(self):
        self.assertEqual(severity_from_cvss('7.5'), 'High')
        self.assertEqual(severity_from_cvss(' 9.8 '), 'Critical')

    def test_no_score_is_none_not_info(self):
        # "No score" and "score 0.0" are different facts; the caller decides
        # what a missing score means, the table never guesses one.
        for value in (None, '', 'abc', -1, -0.1, 10.1, math.nan, math.inf):
            with self.subTest(value=value):
                self.assertIsNone(severity_from_cvss(value))


if __name__ == '__main__':
    unittest.main()
