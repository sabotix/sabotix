"""Three fixes from the independent review of the release train (2026-10-22).

1. `fill_fixed_version_placeholder` is linear: the old sentence regex backtracked in O(L^2) on long text with no `.` or
   newline (an upload could hang a request). The behaviour is the old regex's, pinned here against it.
2. The rules preview reads threat intel for a page of candidates in one query (not one lookup per candidate) and has a
   wall-clock deadline, which answers 'too_slow'. (The modal's 800 ms debounce is pinned in test_rules_preview.)
3. An add form's connection test leaves no pacing entry behind, and a provider's 429 in one unsaved test delays the
   next unsaved test of that provider, without touching a saved or legacy connection's state.
"""
import os
import random
import re
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter  # noqa: E402
from tests import test_rules_preview as preview_base  # noqa: E402

PLACEHOLDER = '[FIXED_VERSION]'
_OLD_SENTENCE = re.compile(r'[^.\n]*\[FIXED_VERSION\][^.\n]*\.?[ \t]*')


def _old_drop(text):
    """The function as it was before the fix, for a finding with no known fix version."""
    dropped = _OLD_SENTENCE.sub('', text)
    dropped = re.sub(r'[ \t]+\n', '\n', dropped)
    return re.sub(r'\n{3,}', '\n\n', dropped).strip()


class PlaceholderIsLinearTests(unittest.TestCase):

    def fill(self, text, mitigation=None):
        from utils.helpers import fill_fixed_version_placeholder
        return fill_fixed_version_placeholder(text, mitigation)

    def test_the_new_drop_equals_the_old_regex_on_random_texts(self):
        rng = random.Random(822)
        tokens = [PLACEHOLDER, PLACEHOLDER, '.', '.', '\n', '\n', ' ', '\t', 'abc', 'x', ', ', '[', ']']
        for _ in range(3000):
            text = ''.join(rng.choice(tokens) for _ in range(rng.randint(1, 25)))
            if PLACEHOLDER not in text:
                continue            # returned as it came, before any filling
            self.assertEqual(self.fill(text), _old_drop(text), repr(text))

    def test_known_cases_behave_as_before(self):
        text = ('Apache flaw. Users are recommended to upgrade to version [FIXED_VERSION], which fixes the issue. '
                'Other text.')
        self.assertEqual(self.fill(text), _old_drop(text))
        self.assertEqual(self.fill(text), 'Apache flaw.Other text.')     # the sentence takes its trailing blanks too
        self.assertEqual(self.fill(text, '11.0.22'),
                         'Apache flaw. Users are recommended to upgrade to version 11.0.22, which fixes the issue. '
                         'Other text.')
        self.assertEqual(self.fill('Upgrade to [FIXED_VERSION]\nNext line.'), 'Next line.')
        self.assertEqual(self.fill('a\n\n\nUpgrade [FIXED_VERSION].\n\n\nb'), 'a\n\nb')

    def test_a_long_text_with_no_period_is_fast(self):
        for text in ('a' * 150_000 + PLACEHOLDER + 'b' * 150_000,
                     ('word ' * 60_000) + PLACEHOLDER + (' word' * 60_000),
                     ' ' * 300_000 + PLACEHOLDER,
                     'x' + ' ' * 300_000,
                     (PLACEHOLDER + '\n') * 15_000):
            started = time.monotonic()
            self.fill(text)
            self.assertLess(time.monotonic() - started, 0.5, text[:20])

    def test_text_without_the_placeholder_comes_back_at_once(self):
        text = 'a' * 1_000_000
        started = time.monotonic()
        self.assertIs(self.fill(text), text)
        self.assertLess(time.monotonic() - started, 0.1)


# The preview's world (fixture, helpers, login) is the rules preview test's; its own tests are not repeated here.
_PreviewWorld = type('_PreviewWorld', (), {
    k: v for k, v in vars(preview_base.RulesPreviewTestCase).items()
    if not k.startswith('test_') and k not in ('__dict__', '__weakref__', '__doc__')})


class PreviewBoundTests(_PreviewWorld, unittest.TestCase):

    def _rule(self):
        return SimpleNamespace(rule_name='preview', target_type='global', target_ids='', target_id=None, cve='',
                               component_name='lodash', max_severity='Low', max_risk_level=None)

    def _statements(self, **kwargs):
        from services.risk_approval_service import preview_rule_matches
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            result = preview_rule_matches(self.db.session, self._rule(), **kwargs)
        self.db.session.rollback()
        return result, seen

    def test_the_statements_do_not_grow_with_the_candidates(self):
        for number in range(3):
            self._finding(cve=f'CVE-2024-60{number:02d}')
        small, small_seen = self._statements()
        for number in range(3, 60):
            self._finding(cve=f'CVE-2024-60{number:02d}')
        big, big_seen = self._statements()
        self.assertEqual((small['count'], big['count']), (3, 60))
        self.assertEqual(len(big_seen), len(small_seen), big_seen)
        self.assertLessEqual(sum('n_vuln_intel' in s for s in big_seen), 1, big_seen)

    def test_each_page_asks_for_intel_once(self):
        for number in range(30):
            self._finding(cve=f'CVE-2024-61{number:02d}')
        result, seen = self._statements(page=10)
        self.assertEqual(result['count'], 30)
        self.assertLessEqual(sum('n_vuln_intel' in s for s in seen), 4, seen)     # three full pages and the last read

    def test_a_live_intel_row_is_read_through_the_bulk_map(self):
        from models.native import NativeVulnIntel
        self._finding(cve='CVE-2024-6200')
        self.assertEqual(self._statements()[0]['count'], 1)
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-6200', kev_listed=True, epss_score=0.9))
        self.db.session.commit()
        self.assertEqual(self._statements()[0]['count'], 0, 'a KEV listing in n_vuln_intel blocks the finding')

    def test_a_failed_bulk_lookup_blocks_the_page_like_a_failed_single_lookup(self):
        self._finding(cve='CVE-2024-6300')
        with patch('utils.bulk_sql.chunked', side_effect=RuntimeError('boom')):
            result, _seen = self._statements()
        self.assertEqual((result['count'], result['refused']), (0, None))
        self.assertEqual(self._statements()[0]['count'], 1, 'and the session is still usable afterwards')

    def test_a_spent_deadline_answers_too_slow_while_pages_remain(self):
        for number in range(5):
            self._finding(cve=f'CVE-2024-64{number:02d}')
        result, _seen = self._statements(page=2, deadline=0)
        self.assertEqual((result['refused'], result['count'], result['sample']), ('too_slow', 0, []))

    def test_a_preview_that_finishes_in_its_first_page_is_answered_whatever_the_deadline(self):
        for number in range(3):
            self._finding(cve=f'CVE-2024-65{number:02d}')
        result, _seen = self._statements(deadline=0)
        self.assertEqual((result['refused'], result['count']), (None, 3))

    def test_the_route_answers_the_too_slow_sentence_at_the_deadline(self):
        from services import risk_approval_service as ras
        for number in range(5):
            self._finding(cve=f'CVE-2024-66{number:02d}')
        with patch.object(ras, 'PREVIEW_PAGE', 2), patch.object(ras, 'PREVIEW_DEADLINE_SECONDS', 0):
            answer = self._json(self._form())
        self.assertEqual((answer['refused_code'], answer['count']), ('too_slow', 0))
        self.assertIn('too long', answer['refused'])

    def test_the_engine_and_the_preview_still_agree_with_intel_rows(self):
        from models.native import NativeVulnIntel
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        self._mixed_fixture()
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-0002', kev_listed=True, epss_score=0.9))
        self.db.session.commit()
        answer = self._json(self._form())
        self._saved_rule()
        stats = run_auto_risk_acceptance_rules(self.db.session, dry_run=True)
        self.assertEqual(stats['findings_accepted'], answer['count'])


class UnsavedPacingTests(unittest.TestCase):

    def setUp(self):
        from services.integrations.scm import _common
        _common.reset_pacing()

    tearDown = setUp

    def _pacer(self, key, now):
        from services.integrations.scm import _common
        return _common.Pacer(key, clock=lambda: now[0], wall_clock=lambda: now[0])

    def test_forgetting_an_unsaved_test_removes_its_pacing_entry(self):
        from services.integrations import connections
        from services.integrations.scm import _common
        now = [100.0]
        transient = SimpleNamespace(unsaved_key='unsaved:github:abc123', id=None)
        self._pacer(transient.unsaved_key, now).wait_turn()
        self.assertIn('unsaved:github:abc123', _common._PACE)
        connections.forget_unsaved(transient)
        self.assertNotIn('unsaved:github:abc123', _common._PACE)

    def test_a_loop_of_unsaved_tests_leaves_no_entries_of_their_own(self):
        from services.integrations import connections
        from services.integrations.scm import _common
        now = [100.0]
        for number in range(25):
            transient = SimpleNamespace(unsaved_key=f'unsaved:bitbucket:{number:032x}', id=None)
            pacer = self._pacer(transient.unsaved_key, now)
            pacer.wait_turn()
            pacer.cooldown_left()
            connections.forget_unsaved(transient)
        self.assertLessEqual(set(_common._PACE), {'unsaved:bitbucket'})

    def test_a_429_in_one_unsaved_test_delays_the_next_for_that_provider_only(self):
        from services.integrations import connections
        now = [100.0]
        first = SimpleNamespace(unsaved_key='unsaved:github:one', id=None)
        self._pacer(first.unsaved_key, now).start_cooldown(30)
        connections.forget_unsaved(first)
        self.assertEqual(self._pacer('unsaved:github:two', now).cooldown_left(), 30)
        self.assertEqual(self._pacer('unsaved:bitbucket:two', now).cooldown_left(), 0)
        now[0] += 31
        self.assertEqual(self._pacer('unsaved:github:three', now).cooldown_left(), 0)

    def test_saved_and_legacy_connections_are_untouched_by_an_unsaved_cooldown(self):
        now = [100.0]
        self._pacer('unsaved:github:one', now).start_cooldown(30)
        for key in ('7', 'legacy:github'):
            self.assertEqual(self._pacer(key, now).cooldown_left(), 0, key)

    def test_a_saved_connections_cooldown_stays_its_own(self):
        from services.integrations import connections
        from services.integrations.scm import _common
        now = [100.0]
        self._pacer('7', now).start_cooldown(30)
        self.assertEqual(self._pacer('7', now).cooldown_left(), 30)
        self.assertEqual(self._pacer('8', now).cooldown_left(), 0)
        self.assertEqual(self._pacer('unsaved:github:x', now).cooldown_left(), 0)
        connections.forget_unsaved(SimpleNamespace(unsaved_key='unsaved:github:x', id=None))
        self.assertIn('7', _common._PACE)

    def test_an_edit_forms_test_forgets_nothing(self):
        from services.integrations import connections
        from services.integrations.scm import _common
        now = [100.0]
        self._pacer('7', now).wait_turn()
        connections.forget_unsaved(SimpleNamespace(unsaved_key=None, id=7))
        self.assertIn('7', _common._PACE)


if __name__ == '__main__':
    unittest.main()
