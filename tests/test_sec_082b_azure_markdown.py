"""SEC-082b M5: Azure Boards HTML comes from the in-house linear Markdown reader, not the Python-Markdown library.

The edited single-form body, a sync comment (`markdown_to_html` / `_person_html`) and the scanner text in a generated
body (`IssueBody.to_html` / `scanner_text_html`) are read by `_blocks` -- the same blocks and inline rules Jira's ADF and
wiki writers use -- and written to HTML by `adf_to_html`. Python-Markdown took over 20 s on `a` and 3999 backticks,
9.6 s on 8000 `[`, 3.6 s on 4000 `[a](` lines and raised `RecursionError` on nested list shapes.

- Timing: every hostile shape, alone and as a 300 KB body, renders in under `FAST` (1 s; the fixed code takes
  milliseconds). A call still running after `GUARD` seconds is stopped, so the old code fails instead of hanging.
- No `RecursionError` on any nested list shape.
- Characterization: the exact HTML for the sample bodies of the INTG-05 tests and a richer sample (the differences
  from the Python-Markdown output are listed in the plan's İlerleme note).
- Safety: text escaped, no `<img>`, the dashboard the only link (`_allowed_link`), scanner text never a link.
"""
import os
import re
import signal
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = 'https://dash.example.com'
MARKER = 'secops-finding:41'
#: The bound for every timing here: far above what the fixed code needs, far below what the old code took.
FAST = 1.0 * float(os.environ.get('TEST_TIME_FACTOR') or 1)
#: A call still running after this many seconds is stopped with `TimeoutError` (the old code took minutes).
GUARD = 10

HOSTILE = ('Use **bold** _em_ `code` # not a heading\n[click](https://evil.example/x) <script>alert(1)</script>\n'
           '<img src=x onerror=alert(1)> https://gitlab.internal.example/grp/app')

#: The shapes the finding measured, and the list shapes that raised `RecursionError`.
SHAPES = {
    'backtick run': 'a' + '`' * 3999,
    'bracket run': '[' * 8000,
    'open links': '[a](\n' * 4000,
    'indented list': ''.join('  ' * depth + '- x\n' for depth in range(600)),
    'indented list by 4': ''.join('    ' * depth + '- x\n' for depth in range(600)),
    'dash run': '- ' * 5000 + 'x',
    'star run': '* ' * 5000 + 'x',
    'ordered run': '1. ' * 5000 + 'x',
    'mixed run': '- 1. ' * 3000 + 'x',
    'quote run': '> ' * 5000 + 'x',
}


#: A timing is the fastest of this many runs (stopping at the first one under `FAST`), so one stall of a busy test
#: machine is not read as slow code; a real regression is slow every time (the parser fuzz harness rule).
ATTEMPTS = 3


def _timed(call, *args, **kwargs):
    """(result, seconds): the fastest of up to `ATTEMPTS` runs, stopping at the first one under `FAST`."""
    best = None
    for _attempt in range(ATTEMPTS):
        result, took = _timed_once(call, *args, **kwargs)
        best = took if best is None else min(best, took)
        if best < FAST:
            break
    return result, best


def _timed_once(call, *args, **kwargs):
    """(result, seconds). In the main thread a call still running after `GUARD` seconds raises `TimeoutError`."""
    guarded = threading.current_thread() is threading.main_thread() and hasattr(signal, 'setitimer')
    previous = None
    if guarded:
        def stop(signum, frame):
            raise TimeoutError(f'still running after {GUARD} s')
        previous = signal.signal(signal.SIGALRM, stop)
        signal.setitimer(signal.ITIMER_REAL, GUARD)
    try:
        started = time.perf_counter()
        result = call(*args, **kwargs)
        return result, time.perf_counter() - started
    finally:
        if guarded:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)


def _hostile_body(size=300_000):
    text = '\n'.join(SHAPES.values()) + '\n' + HOSTILE + '\n'
    return (text * (size // len(text) + 1))[:size]


def _finding(**overrides):
    finding = {'title': 'SQLi in login', 'severity': 'High', 'component_name': 'flask', 'component_version': '2.0.1',
               'description': 'A description.\n\nSecond paragraph.', 'mitigation': 'Upgrade.',
               'refs': 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001'}
    finding.update(overrides)
    return finding


def _body(**overrides):
    from services.issue_tracker.render import IssueBody
    return IssueBody.from_finding(_finding(**overrides), 41, DASHBOARD, marker=MARKER)


def _anchors(page):
    return re.findall(r'<a\b[^>]*href="([^"]+)"', page)


class TimingTest(unittest.TestCase):

    def test_each_hostile_shape_renders_fast(self):
        from services.issue_tracker import render
        for name, text in SHAPES.items():
            with self.subTest(name):
                _, took = _timed(render._person_html, text, DASHBOARD)
                self.assertLess(took, FAST, name)
                _, took = _timed(render.markdown_to_html, text, link_prefix=DASHBOARD, marker=MARKER)
                self.assertLess(took, FAST, name)
                _, took = _timed(render.scanner_text_html, text)
                self.assertLess(took, FAST, name)

    def test_a_300_kb_hostile_body_renders_fast_and_keeps_its_shape(self):
        from services.issue_tracker import render
        text = _hostile_body()
        page, took = _timed(render.markdown_to_html, text, link_prefix=DASHBOARD, marker=MARKER)
        self.assertLess(took, FAST)
        self.assertLessEqual(len(page.encode('utf-8')), render.HTML_LIMIT)
        self.assertIn(render.SHORTENED, page)
        self.assertTrue(page.endswith(f'<p><code>{MARKER}</code></p>'), page[-80:])

    def test_a_generated_body_with_300_kb_hostile_scanner_text_renders_fast(self):
        from services.issue_tracker import render
        text = _hostile_body()
        page, took = _timed(_body(description=text, mitigation=text, refs=text).to_html)
        self.assertLess(took, FAST)
        self.assertLessEqual(len(page.encode('utf-8')), render.HTML_LIMIT)
        self.assertIn(render.SHORTENED, page)
        self.assertEqual(_anchors(page), [f'{DASHBOARD}/finding/41'])
        self.assertTrue(page.endswith(f'<p><code>{MARKER}</code></p>'), page[-80:])

    def test_nested_lists_raise_no_recursion_error(self):
        from services.issue_tracker import render
        for name in ('indented list', 'indented list by 4', 'dash run', 'star run', 'ordered run', 'mixed run'):
            with self.subTest(name):
                page = render.markdown_to_html(SHAPES[name], link_prefix=DASHBOARD)
                self.assertIn('<li>', page)

    def test_the_library_is_not_used_for_issue_bodies(self):
        source = (ROOT / 'services' / 'issue_tracker' / 'render.py').read_text(encoding='utf-8')
        self.assertIsNone(re.search(r'^\s*(import markdown|from markdown\b)', source, re.MULTILINE))


class CharacterizationTest(unittest.TestCase):
    """The Azure Boards HTML for the INTG-05 sample bodies, exactly."""

    HEAD = ('<h1>SQLi in login</h1>\n<p><strong>Severity:</strong> High</p>\n'
            '<p><strong>Source:</strong> flask 2.0.1</p>\n')
    TAIL = ('<hr>\n<p><strong>Dashboard:</strong> <a href="https://dash.example.com/finding/41">'
            'https://dash.example.com/finding/41</a></p>\n<p><code>secops-finding:41</code></p>')
    PLAIN_SECTIONS = ('<h2>Mitigation</h2>\n<p>Upgrade.</p>\n'
                      '<h2>References</h2>\n<p>https://nvd.nist.gov/vuln/detail/CVE-2026-0001</p>\n')
    HOSTILE_HTML = ('<p>Use <strong>bold</strong> <em>em</em> <code>code</code> # not a heading<br>\n'
                    'click (https://evil.example/x) &lt;script&gt;alert(1)&lt;/script&gt;<br>\n'
                    '&lt;img src=x onerror=alert(1)&gt; https://gitlab.internal.example/grp/app</p>')
    RICH = ('#### Deep heading\n\nSetext\n======\n\n1. one\n2. two\n\n3. three\n4. four\n\n- a\n    - nested\n\n'
            '```python\nprint("<x>")\n```\n\n    indented code\n\n![img](https://evil.example/i.png) [ref][1]\n\n'
            '[1]: https://evil.example/r\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n> quote\n\n'
            '***strong em*** and line  \nbreak\npara\n- list right after\n\n***\n\n&amp; &copy; 2 < 3')
    # `1. one 2. two`, a blank line, `3. three 4. four` is one list since 0.8.4 (a blank line no longer ends a list
    # when the next line is an item of the same kind); it was two, the second restarting at 1.
    RICH_HTML = ('<h4>Deep heading</h4>\n<p>Setext<br>\n======</p>\n'
                 '<ol>\n<li>one</li>\n<li>two</li>\n<li>three</li>\n<li>four</li>\n</ol>\n'
                 '<ul>\n<li>a</li>\n<li>nested</li>\n</ul>\n'
                 '<pre><code class="language-python">print("&lt;x&gt;")\n</code></pre>\n'
                 '<p>indented code</p>\n<p>!img (https://evil.example/i.png) [ref][1]</p>\n'
                 '<p>[1]: https://evil.example/r</p>\n<p>| a | b |<br>\n|---|---|<br>\n| 1 | 2 |</p>\n'
                 '<p>&gt; quote</p>\n<p><strong>*strong em</strong>* and line<br>\nbreak<br>\npara</p>\n'
                 '<ul>\n<li>list right after</li>\n</ul>\n<hr>\n<p>&amp;amp; &amp;copy; 2 &lt; 3</p>')

    def convert(self, text, **kwargs):
        from services.issue_tracker.render import markdown_to_html
        kwargs.setdefault('link_prefix', DASHBOARD)
        return markdown_to_html(text, **kwargs)

    def test_the_default_generated_body(self):
        self.assertEqual(_body().to_html(), self.HEAD + '<h2>Description</h2>\n<p>A description.</p>\n'
                         '<p>Second paragraph.</p>\n' + self.PLAIN_SECTIONS + self.TAIL)

    def test_a_hostile_generated_body(self):
        page = _body(description=HOSTILE + '\n\n- item one\n- item two', refs=HOSTILE).to_html()
        self.assertEqual(page, self.HEAD + '<h2>Description</h2>\n' + self.HOSTILE_HTML +
                         '\n<ul>\n<li>item one</li>\n<li>item two</li>\n</ul>\n<h2>Mitigation</h2>\n<p>Upgrade.</p>\n'
                         '<h2>References</h2>\n' + self.HOSTILE_HTML + '\n' + self.TAIL)

    def test_the_azure_boards_sample_body(self):
        page = _body(description='Bad <b>input</b> [x](https://evil.example/x)').to_html()
        self.assertEqual(page, self.HEAD + '<h2>Description</h2>\n'
                         '<p>Bad &lt;b&gt;input&lt;/b&gt; x (https://evil.example/x)</p>\n'
                         + self.PLAIN_SECTIONS + self.TAIL)

    def test_the_edited_default_form(self):
        from services.issue_tracker.render import IssueBody
        text = IssueBody.from_finding(_finding(), 41, DASHBOARD).to_markdown()
        self.assertEqual(self.convert(text, marker=MARKER),
                         '<h1>SQLi in login</h1>\n<p><strong>Severity:</strong> High<br>\n'
                         '<strong>Source:</strong> flask 2.0.1</p>\n<h2>Description</h2>\n<p>A description.</p>\n'
                         '<p>Second paragraph.</p>\n' + self.PLAIN_SECTIONS + self.TAIL)

    def test_the_edited_rendering_sample(self):
        page = self.convert('# Title\n\n' + HOSTILE + f'\n\n- a\n- b\n\n[the finding]({DASHBOARD}/finding/41) and '
                            f'{DASHBOARD}/finding/41?tab=notes&x=1 <!-- hidden comment -->', marker=MARKER)
        self.assertEqual(page, '<h1>Title</h1>\n' + self.HOSTILE_HTML +
                         '\n<ul>\n<li>a</li>\n<li>b</li>\n</ul>\n'
                         '<p><a href="https://dash.example.com/finding/41">the finding</a> and '
                         '<a href="https://dash.example.com/finding/41?tab=notes&amp;x=1">'
                         'https://dash.example.com/finding/41?tab=notes&amp;x=1</a></p>\n'
                         '<p><code>secops-finding:41</code></p>')

    def test_the_azure_boards_edit_and_comment_samples(self):
        self.assertEqual(
            self.convert(f'# Edited\n\n<script>x</script> [evil](https://evil.example/a) and {DASHBOARD}/finding/41',
                         marker=MARKER),
            '<h1>Edited</h1>\n<p>&lt;script&gt;x&lt;/script&gt; evil (https://evil.example/a) and '
            '<a href="https://dash.example.com/finding/41">https://dash.example.com/finding/41</a></p>\n'
            '<p><code>secops-finding:41</code></p>')
        self.assertEqual(
            self.convert(f'**Auto-closed** <img src=x onerror=alert(1)> see {DASHBOARD}/finding/41 and '
                         'https://evil.example/x'),
            '<p><strong>Auto-closed</strong> &lt;img src=x onerror=alert(1)&gt; see '
            '<a href="https://dash.example.com/finding/41">https://dash.example.com/finding/41</a> and '
            'https://evil.example/x</p>')

    def test_a_richer_sample(self):
        self.assertEqual(self.convert(self.RICH, marker=MARKER),
                         self.RICH_HTML + '\n<p><code>secops-finding:41</code></p>')

    def test_the_same_sample_as_scanner_text_has_no_link(self):
        page = _body(description=self.RICH + f'\n\n[x]({DASHBOARD}/finding/2) {DASHBOARD}/finding/3').to_html()
        self.assertIn(self.RICH_HTML, page)
        self.assertIn(f'x ({DASHBOARD}/finding/2) {DASHBOARD}/finding/3', page)
        self.assertEqual(_anchors(page), [f'{DASHBOARD}/finding/41'])


class SafetyTest(unittest.TestCase):

    def convert(self, text, **kwargs):
        from services.issue_tracker.render import markdown_to_html
        kwargs.setdefault('link_prefix', DASHBOARD)
        return markdown_to_html(text, **kwargs)

    def test_only_a_dashboard_address_is_a_link(self):
        page = self.convert('[a](javascript:alert(1)) [b](https://dash.example.com@evil.net/x) '
                            '[c](https://dash.example.com.evil.net/x) [d](//evil.net) [e](https://dash.example.com/f/1) '
                            '[f](https://dash.example.com/f/2"onmouseover="x)')
        # A quote in a dashboard address stays inside the escaped `href`: it adds no attribute.
        self.assertEqual(_anchors(page), [f'{DASHBOARD}/f/1', f'{DASHBOARD}/f/2&quot;onmouseover=&quot;x'])
        self.assertNotIn('onmouseover="', page)

    def test_no_image_and_no_tag_of_the_text(self):
        page = self.convert(f'![a]({DASHBOARD}/x.png) <b onclick=x>b</b> <!-- c --> `<i>` ```\n<script>\n```')
        self.assertNotIn('<img', page)
        self.assertNotIn('<b', page.replace('<br', ''))
        self.assertNotIn('<script', page)
        self.assertNotIn('<i>', page)
        self.assertIn('&lt;script&gt;', page)

    def test_a_scanner_comment_stays_visible(self):
        from services.issue_tracker.render import scanner_text_html
        self.assertEqual(scanner_text_html('a <!-- b --> c'), '<p>a &lt;!-- b --&gt; c</p>')

    def test_an_odd_code_language_is_dropped(self):
        page = self.convert('```"><script>\nx\n```\n\n```c++\ny\n```')
        self.assertNotIn('<script', page)
        self.assertIn('<pre><code class="language-c++">y\n</code></pre>', page)



class FitTest(unittest.TestCase):
    """The sanitizer runs once, on the version that fits; should it lengthen that version, the search runs again."""

    def test_finish_runs_once_when_the_result_fits(self):
        from services.issue_tracker.render import _fit
        calls = []

        def finish(text):
            calls.append(text)
            return text
        result = _fit(lambda budget: 'x' * (500 if budget is None else budget), ['x' * 500], 100, len, finish=finish)
        self.assertEqual((result, len(calls)), ('x' * 100, 1))

    def test_a_finish_that_lengthens_the_result_still_fits(self):
        from services.issue_tracker.render import _fit
        result = _fit(lambda budget: 'x' * (500 if budget is None else budget), ['x' * 500], 100, len,
                      finish=lambda text: text + 'yy')
        self.assertEqual(result, 'x' * 98 + 'yy')

if __name__ == '__main__':
    unittest.main()
