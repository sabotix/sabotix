"""RPT-05: what the Fortify parser keeps of a rule's description, and the warning count of a clean scan.

Fortify's description is templated markup shared by every instance of a rule. Its code examples are `<pre>` blocks
inside the prose; the parser used to flatten them (`_clean_rich_text`: every line stripped, spaces collapsed) so only
its own "Vulnerable Code" snippet was a code block. `_render_template(rich=True)` keeps paragraphs, inline `<b>` and
`<code>` and each `<pre>` as `<pre><code>` with the indentation. The finding's identity must not move: a description
is rewritten on every reimport and is not a dedup input.
"""
import html
import io
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.parsers.fortify import FortifyParser  # noqa: E402
from tests import synthetic_reports  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, 'tests', 'fixtures', 'parsers', 'Fortify Scan')
AUDIT = os.path.join(FIXTURES, 'real-defectdojo-audit.fvdl')
HELLO = os.path.join(FIXTURES, 'real-defectdojo-hello-world.fpr')

_PRE = re.compile(r'<pre[^>]*><code[^>]*>(.*?)</code></pre>', re.S)


def parse(path):
    with open(path, 'rb') as handle:
        return FortifyParser().parse(io.BytesIO(handle.read()), os.path.basename(path))


def text_of(markup):
    """The words of a description, tags dropped, entities decoded, all whitespace gone (compare content only)."""
    return ''.join(html.unescape(re.sub(r'<[^>]*>', '', markup or '')).split())


class RichTemplateTestCase(unittest.TestCase):
    """`_render_template(rich=True)` on templates written the way the rules write them."""

    parser = FortifyParser()

    def render(self, template, values=None, rich=True):
        return self.parser._render_template(template, values or {}, rich=rich)

    def test_a_pre_block_is_a_code_block_with_its_lines_and_indentation(self):
        template = ('<Content>The following code is wrong:\n\n<pre>\n  public Cipher get() {\n    try {\n'
                    '\t\treturn null;\n    }\n  }\n</pre>\nAnd then more prose.</Content>')
        out = self.render(template)
        self.assertEqual(out, '<p>The following code is wrong:</p>\n\n'
                              '<pre><code>  public Cipher get() {\n    try {\n\t\treturn null;\n    }\n  }</code></pre>\n\n'
                              '<p>And then more prose.</p>')

    def test_blank_lines_inside_code_stay_and_the_edges_are_trimmed(self):
        out = self.render('<Content><pre>\n\n  a\n\n    b   \n\n</pre></Content>')
        self.assertEqual(out, '<pre><code>  a\n\n    b</code></pre>')

    def test_paragraphs_inline_tags_and_line_breaks(self):
        out = self.render('<Content>First <b>bold</b> and <code>x()</code>.\nSecond line.\n\nSecond paragraph.</Content>')
        self.assertEqual(out, '<p>First <b>bold</b> and <code>x()</code>.<br>\nSecond line.</p>\n\n<p>Second paragraph.</p>')

    def test_other_markup_is_dropped_and_unbalanced_inline_tags_are_not_written(self):
        out = self.render('<Content><ConditionalText>Keep this</ConditionalText> <b>open only</Content>')
        self.assertEqual(out, '<p>Keep this open only</p>')

    def test_nothing_the_scanner_wrote_is_markup(self):
        template = '<Content>Use <code>&lt;script&gt;alert(1)&lt;/script&gt;</code> <Replace key="X"/><pre>a &amp;&amp; b &lt; c</pre></Content>'
        out = self.render(template, {'X': 'List<String> & "quoted"'})
        self.assertNotIn('<script', out)
        self.assertIn('<code>&lt;script&gt;alert(1)&lt;/script&gt;</code>', out)
        self.assertIn('List&lt;String&gt; &amp; &quot;quoted&quot;', out)
        self.assertIn('<pre><code>a &amp;&amp; b &lt; c</code></pre>', out)

    def test_an_empty_template_and_a_template_of_nothing_are_empty(self):
        self.assertEqual(self.render(''), '')
        self.assertEqual(self.render('<Content>  \n\n </Content>'), '')
        self.assertEqual(self.render('<Content><pre>\n \n</pre></Content>'), '')

    def test_the_plain_rendering_is_still_the_default(self):
        template = '<Content>Text.\n\n<pre>\n   indented\n</pre></Content>'
        self.assertEqual(self.render(template, rich=False), 'Text.\n\nindented')
        self.assertEqual(self.parser._render_template(template, {}), 'Text.\n\nindented')


class FixtureTestCase(unittest.TestCase):
    """The committed real report (DefectDojo's Fortify sample)."""

    @classmethod
    def setUpClass(cls):
        cls.findings = parse(AUDIT)

    def test_the_rule_examples_are_code_blocks_in_the_description_and_the_recommendation(self):
        in_description = sum(len(_PRE.findall(f.description)) for f in self.findings)
        in_mitigation = sum(len(_PRE.findall(f.mitigation)) for f in self.findings)
        self.assertGreater(in_description, len(self.findings))        # more than the one "Vulnerable Code" each
        self.assertGreater(in_mitigation, 0)
        checked = 0
        for f in self.findings:
            prose = ' '.join(html.unescape(_PRE.sub('', f.description + f.mitigation)).split())
            for block in _PRE.findall(f.description + f.mitigation):
                lines = [line.strip() for line in html.unescape(block).split('\n') if line.strip()]
                flat = ' '.join(lines)
                if len(lines) >= 2 and len(flat) > 20:
                    checked += 1
                    self.assertNotIn(flat, prose)      # a code example is a block, not a run of the prose
        self.assertGreater(checked, 10)

    def test_indentation_in_an_example_survives(self):
        indented = [block for f in self.findings for block in _PRE.findall(f.description + f.mitigation)
                    if re.search(r'\n {2,}\S', html.unescape(block))]
        self.assertTrue(indented, 'no example with indented lines in the sample')

    def test_the_words_are_the_words_the_plain_rendering_gave(self):
        original = FortifyParser._render_template

        def plain(self, raw, values, rich=False):
            return html.escape(original(self, raw, values))
        with mock.patch.object(FortifyParser, '_render_template', plain):
            before = parse(AUDIT)
        self.assertEqual(len(before), len(self.findings))
        for old, new in zip(before, self.findings):
            self.assertEqual(text_of(new.description), text_of(old.description))
            self.assertEqual(text_of(new.mitigation), text_of(old.mitigation))

    def test_the_findings_identity_does_not_move(self):
        """A description is not a dedup input: every field that is (id, hash inputs, title, location, severity,
        tags, CWE) is what the plain rendering gave. The identity lock (test_parser_identity_lock.py) is the
        full check; this one names the reason."""
        original = FortifyParser._render_template

        def plain(self, raw, values, rich=False):
            return html.escape(original(self, raw, values))
        with mock.patch.object(FortifyParser, '_render_template', plain):
            before = parse(AUDIT)
        fields = ('unique_id_from_tool', 'sast_identity', 'title', 'severity', 'file_path', 'line', 'cwe', 'tags')
        for old, new in zip(before, self.findings):
            self.assertEqual([getattr(old, f) for f in fields], [getattr(new, f) for f in fields])
        from services.dedup_service import DedupService
        dedup = DedupService(db_session=None)
        for old, new in zip(before, self.findings):
            self.assertNotEqual(old.description, new.description)
            for scan_type in ('Fortify Scan', 'Fortify', 'Fortify (FPR)'):
                self.assertEqual(dedup.compute_hash(old, scan_type), dedup.compute_hash(new, scan_type))

    def test_every_description_is_html_that_holds_no_raw_markup(self):
        for f in self.findings:
            for field in (f.description, f.mitigation):
                stripped = re.sub(r'</?(p|b|code|pre|h4|br)(\s[^>]*)?>', '', field)
                self.assertNotIn('<', stripped)


class SyntheticSampleTestCase(unittest.TestCase):
    """A hand-written FPR (`tests/fixtures/synthetic_reports/fortify-rule-examples.fvdl` plus a source archive, built by
    `synthetic_reports.fortify_example_fpr`): the public twin of the private real-report tests in
    `test_rpt_05_fortify_description_real_reports.py`."""

    @classmethod
    def setUpClass(cls):
        cls.findings = FortifyParser().parse(io.BytesIO(synthetic_reports.fortify_example_fpr()), 'demo-app.fpr')

    def test_the_example_of_a_rule_is_a_code_block_with_indentation(self):
        findings = self.findings
        self.assertEqual(len(findings), 4)
        cipher = next(f for f in findings if 'Insecure Mode of Operation' in f.title)
        blocks = _PRE.findall(cipher.mitigation)
        self.assertEqual(len(blocks), 2)                               # Example 2 (GCM) and Example 3 (RSA)
        self.assertIn('Cipher.getInstance(&quot;AES/GCM/NoPadding&quot;, &quot;BC&quot;);', blocks[0])
        self.assertIn('\n  try {\n    rsa = Cipher.getInstance(', blocks[1])
        self.assertIn('<p><b>Example 2:</b> The following code uses the AES cipher with GCM mode:</p>', cipher.mitigation)
        # Example 1 sits in the description, before the finding's own source snippet.
        self.assertEqual(len(_PRE.findall(cipher.description)), 2)
        self.assertIn('AES/ECB/PKCS5Padding', _PRE.findall(cipher.description)[0])

    def test_the_vulnerable_code_block_is_still_the_last_one_with_its_caption(self):
        checked = 0
        for f in self.findings:
            self.assertIn('<h4>Vulnerable Code', f.description)
            head, _sep, tail = f.description.rpartition('<h4>Vulnerable Code')
            self.assertEqual(len(_PRE.findall(tail)), 1)
            self.assertTrue(tail.rstrip().endswith('</code></pre>'))
            self.assertTrue(head.rstrip().endswith('</p>') or head.rstrip().endswith('</code></pre>') or not head.strip())
            checked += 1
        self.assertEqual(checked, 4)


_FVDL = ('<?xml version="1.0"?><FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.12"><UUID>u</UUID>'
         '<Build><NumberFiles>3</NumberFiles></Build><EngineData><EngineVersion>26.1</EngineVersion>%s</EngineData></FVDL>')


class WarningsTestCase(unittest.TestCase):
    """A scan that reported no warnings is a count of 0, not a missing count."""

    def meta(self, errors):
        verdict = FortifyParser().describe_report(io.BytesIO((_FVDL % errors).encode()), 'a.fvdl')
        self.assertEqual(verdict[:2], (True, True))
        return verdict[3]['scan_meta']

    def test_an_empty_errors_element_is_zero_warnings(self):
        meta = self.meta('<Errors/>')
        self.assertEqual(meta['warnings_count'], 0)
        self.assertNotIn('warnings', meta)

    def test_no_errors_element_is_no_count(self):
        self.assertNotIn('warnings_count', self.meta(''))

    def test_errors_are_counted_and_listed(self):
        meta = self.meta('<Errors><Error code="245">Could not resolve</Error><Error code="9">Other</Error></Errors>')
        self.assertEqual(meta['warnings_count'], 2)
        self.assertEqual(meta['warnings'], ['245: Could not resolve', '9: Other'])

    def test_the_real_clean_fixture_says_zero(self):
        with open(AUDIT, 'rb') as handle:
            verdict = FortifyParser().describe_report(io.BytesIO(handle.read()), 'audit.fvdl')
        self.assertEqual(verdict[3]['scan_meta']['warnings_count'], 0)


if __name__ == '__main__':
    unittest.main()


class SnippetForAiReviewTestCase(unittest.TestCase):
    """RPT-05: the rule's examples come before the finding's own code; the AI review must get the finding's code."""

    def test_the_marked_vulnerable_code_wins_over_the_first_example(self):
        from services.ai_review_service import _extract_snippet_from_description
        description = ('<p>Example 1:</p>\n<pre><code>String s = example();</code></pre>\n\n'
                       '<h4>Vulnerable Code (<code>src/A.java:12</code>)</h4>\n'
                       '<pre class="scanner-snippet"><code class="language-java">cipher = Cipher.getInstance(&quot;DES&quot;);'
                       '</code></pre>')
        self.assertEqual(_extract_snippet_from_description(description), 'cipher = Cipher.getInstance("DES");')

    def test_an_unmarked_description_still_gives_its_first_block(self):
        from services.ai_review_service import _extract_snippet_from_description
        self.assertEqual(_extract_snippet_from_description('<pre><code>a &lt; b</code></pre>'), 'a < b')

