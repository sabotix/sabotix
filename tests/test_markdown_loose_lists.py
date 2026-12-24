"""A list split by blank lines is one list (services/issue_tracker/render.py `_blocks`, 0.8.4), and the SAST-06
What's new entry is for every role.

- A numbered (or bulleted) list whose items are separated by blank lines stays one list in every writer built on the
  in-house reader (ADF, Jira wiki, Azure Boards HTML): the numbering continues instead of restarting at 1.
- A blank line followed by anything but an item of the same kind still ends the list: a paragraph, a list of the
  other kind, a heading, a rule, a fence.
- The blank run is skipped in one pass: 100k lines alternating an item and a blank render in under a second.
- The SAST-06 entry is for every role: the fortify-filter.txt route and its button need an explicit project grant,
  which any role can hold.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

#: Linear work on 100k lines; a quadratic reader takes minutes there. 10 s leaves room for a loaded test VM (the
#: full suite measured 3.9 s at -n 6), and still fails the old per-line rescan by a wide margin.
FAST = 10.0 * float(os.environ.get('TEST_TIME_FACTOR') or 1)


def _types(blocks):
    return [block['type'] for block in blocks]


def _items(block):
    from services.issue_tracker.render import adf_text
    return [adf_text(item).strip() for item in block['content']]


class LooseListTest(unittest.TestCase):
    def blocks(self, text):
        from services.issue_tracker.render import _blocks
        return _blocks(text, None)

    def test_a_loose_ordered_list_is_one_list(self):
        blocks = self.blocks('1. one\n\n2. two\n\n\n3. three')
        self.assertEqual(_types(blocks), ['orderedList'])
        self.assertEqual(_items(blocks[0]), ['one', 'two', 'three'])

    def test_a_loose_bullet_list_is_one_list(self):
        blocks = self.blocks('- one\n\n- two\n\n* three')
        self.assertEqual(_types(blocks), ['bulletList'])
        self.assertEqual(_items(blocks[0]), ['one', 'two', 'three'])

    def test_blank_lines_with_spaces_and_tabs_count_as_blank(self):
        blocks = self.blocks('1. one\n   \n\t\n2. two')
        self.assertEqual(_types(blocks), ['orderedList'])
        self.assertEqual(len(blocks[0]['content']), 2)

    def test_a_blank_line_then_a_paragraph_ends_the_list(self):
        blocks = self.blocks('1. one\n\n2. two\n\nafter the list\n\n3. next')
        self.assertEqual(_types(blocks), ['orderedList', 'paragraph', 'orderedList'])
        self.assertEqual(len(blocks[0]['content']), 2)
        self.assertEqual(len(blocks[2]['content']), 1)

    def test_an_unordered_list_then_an_ordered_list_stay_two_lists(self):
        for separator in ('\n', '\n\n', '\n\n\n'):
            blocks = self.blocks(f'- a{separator}1. b')
            self.assertEqual(_types(blocks), ['bulletList', 'orderedList'], separator)
        blocks = self.blocks('1. a\n\n- b')
        self.assertEqual(_types(blocks), ['orderedList', 'bulletList'])

    def test_a_blank_line_then_a_heading_rule_or_fence_ends_the_list(self):
        for after, kind in (('# H', 'heading'), ('---', 'rule'), ('- - -', 'rule'), ('```\nx\n```', 'codeBlock')):
            blocks = self.blocks(f'1. one\n\n{after}')
            self.assertEqual(_types(blocks), ['orderedList', kind], after)

    def test_a_blank_line_at_the_end_of_the_text_ends_the_list(self):
        self.assertEqual(_types(self.blocks('1. one\n\n\n')), ['orderedList'])

    def test_a_line_right_under_an_item_still_continues_it(self):
        blocks = self.blocks('1. one\ncontinued\n\n2. two')
        self.assertEqual(_items(blocks[0]), ['one continued', 'two'])

    def test_adf(self):
        from services.issue_tracker.render import markdown_to_adf
        content = markdown_to_adf('Steps:\n\n1. a\n\n2. b\n\n3. c')['content']
        self.assertEqual(_types(content), ['paragraph', 'orderedList'])
        self.assertEqual(len(content[1]['content']), 3)

    def test_wiki(self):
        from services.issue_tracker.render import markdown_to_wiki
        wiki = markdown_to_wiki('Steps:\n\n1. a\n\n2. b\n\n3. c')
        self.assertEqual(wiki, 'Steps\\:\n\n# a\n# b\n# c')

    def test_adf_bullets_and_a_paragraph_after_the_list(self):
        from services.issue_tracker.render import markdown_to_adf
        content = markdown_to_adf('- a\n\n- b\n\ntext\n\n- c')['content']
        self.assertEqual(_types(content), ['bulletList', 'paragraph', 'bulletList'])
        self.assertEqual([len(content[0]['content']), len(content[2]['content'])], [2, 1])
        content = markdown_to_adf('1. a\n\n2. b\n\ntext\n\n3. c')['content']
        self.assertEqual(_types(content), ['orderedList', 'paragraph', 'orderedList'])
        self.assertEqual([len(content[0]['content']), len(content[2]['content'])], [2, 1])

    def test_wiki_bullets_and_a_paragraph_after_the_list(self):
        from services.issue_tracker.render import markdown_to_wiki
        self.assertEqual(markdown_to_wiki('- a\n\n- b\n\n- c'), '* a\n* b\n* c')
        self.assertEqual(markdown_to_wiki('1. a\n\n2. b\n\ntext\n\n3. c'), '# a\n# b\n\ntext\n\n# c')
        self.assertEqual(markdown_to_wiki('- a\n\n- b\n\ntext'), '* a\n* b\n\ntext')

    def test_html(self):
        from services.issue_tracker.render import markdown_to_html
        page = markdown_to_html('1. a\n\n2. b\n\n3. c')
        self.assertEqual(page.count('<ol>'), 1, page)
        self.assertIn('<li>a</li>\n<li>b</li>\n<li>c</li>', page)

    def test_html_ends_a_list_at_a_paragraph(self):
        from services.issue_tracker.render import markdown_to_html
        page = markdown_to_html('1. a\n\n2. b\n\ntext\n\n3. c')
        self.assertEqual(page.count('<ol>'), 2, page)
        self.assertIn('<p>text</p>', page)


class LooseListTimingTest(unittest.TestCase):
    def test_100k_alternating_items_and_blanks_render_fast(self):
        from services.issue_tracker.render import _blocks
        text = '1. a\n\n' * 50_000
        self.assertEqual(text.count('\n'), 100_000)
        started = time.perf_counter()
        blocks = _blocks(text, None)
        elapsed = time.perf_counter() - started
        self.assertEqual(_types(blocks), ['orderedList'])
        self.assertEqual(len(blocks[0]['content']), 50_000)
        self.assertLess(elapsed, FAST)

    def test_100k_alternating_items_and_blanks_in_every_writer(self):
        from services.issue_tracker.render import markdown_to_html, markdown_to_wiki
        text = '1. a\n\n' * 50_000
        for convert in (markdown_to_html, markdown_to_wiki):
            started = time.perf_counter()
            convert(text)
            self.assertLess(time.perf_counter() - started, FAST, convert.__name__)

    def test_a_long_blank_run_after_an_item_is_one_pass(self):
        from services.issue_tracker.render import _blocks
        text = '1. a' + '\n' * 200_000 + 'tail'
        started = time.perf_counter()
        blocks = _blocks(text, None)
        self.assertLess(time.perf_counter() - started, FAST)
        self.assertEqual(_types(blocks), ['orderedList', 'paragraph'])


class FortifyFilterEntryTest(unittest.TestCase):
    def entry(self):
        from services.whats_new import ENTRIES
        found = [e for e in ENTRIES if 'fortify-filter.txt' in str(e.body)]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_it_is_for_every_role(self):
        self.assertEqual(self.entry().roles, ())

    def test_the_title(self):
        self.assertEqual(str(self.entry().title), 'Fortify: a filter file from your false positives')

    def test_the_body_says_who_can_download(self):
        body = str(self.entry().body)
        self.assertIn('grant', body)
        self.assertNotIn('instance ID', str(self.entry().title))


if __name__ == '__main__':
    unittest.main()
