"""INTG-05 part C: one issue body, three forms (services/issue_tracker/render.py, plan §3.7, D14).

- Markdown: `IssueBody.to_markdown()` is byte for byte what `issue_creation_service.default_description` writes (part E
  moves GitLab onto it; this pins the identity now).
- ADF (Jira): headings, paragraphs, lists, code blocks, rules; scanner text only ever a `text` node; the one `link`
  mark is the finding's page; the marker is the last paragraph; no empty text node; a long body is cut to its limit
  with the "shortened" paragraph and the marker still last. `markdown_to_adf` reads the edited single-form Markdown.
- HTML (Azure Boards, part D): scanner text escaped and never a tag, Markdown read for its structure, every link but
  the dashboard's taken out, the sanitizer applied, the marker the last `<code>`, a long body cut.
- Wiki markup (Jira Data Center, INTG-06 part B, K23 a): short fields escaped (a backslash before every notation
  character, the backslash itself `&#92;`), the description, mitigation and references inside `{noformat}` blocks that
  scanner text cannot close, the dashboard page the one link, the marker the last line, a long body cut to
  `WIKI_BODY_LIMIT`. `markdown_to_wiki` reads the edited single-form Markdown the way `markdown_to_adf` does.
- No URL but the dashboard's is clickable in any form, and a reference URL on an internal host stays text.
"""
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DASHBOARD = 'https://dash.example.com'
MARKER = 'secops-finding:41'
HOSTILE = ('Use **bold** _em_ `code` # not a heading\n[click](https://evil.example/x) <script>alert(1)</script>\n'
           '<img src=x onerror=alert(1)> https://gitlab.internal.example/grp/app')


def _finding(**overrides):
    finding = {'title': 'SQLi in login', 'severity': 'High', 'component_name': 'flask', 'component_version': '2.0.1',
               'description': 'A description.\n\nSecond paragraph.', 'mitigation': 'Upgrade.',
               'refs': 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001'}
    finding.update(overrides)
    return finding


def _walk(node):
    if isinstance(node, list):
        for item in node:
            yield from _walk(item)
    elif isinstance(node, dict):
        yield node
        yield from _walk(node.get('content') or [])


class MarkdownTest(unittest.TestCase):

    def test_byte_for_byte_today_s_default_description(self):
        from services.issue_creation_service import default_description
        from services.issue_tracker.render import IssueBody
        cases = [
            (_finding(), 41, DASHBOARD),
            (_finding(description=None, mitigation='', refs=None, component_name=None, component_version=None), 7, ''),
            (_finding(title='Ünïcødé — ğüşıöç', description=HOSTILE), 1234, 'http://localhost:5001'),
        ]
        for finding, finding_id, dashboard in cases:
            with self.subTest(finding_id=finding_id):
                body = IssueBody.from_finding(finding, finding_id, dashboard, marker=f'secops-finding:{finding_id}')
                self.assertEqual(body.to_markdown().encode('utf-8'),
                                 default_description(finding, finding_id, dashboard).encode('utf-8'))

    def test_part_e_keeps_the_body_gitlab_got_before_it(self):
        """Part E builds `default_description` from `IssueBody`; the GitLab body stays byte for byte what the function
        wrote before (a frozen copy of it, next-train-082 9e79879c), for every input it took, odd ones included. One
        change since (INTG-12 R12C-10, organizer decision 2026-10-10): an `@` in the scanner's text is written `(at)`,
        so a body mentions nobody and links no e-mail address (`at` below)."""
        from services.issue_creation_service import default_description

        def at(text):
            return None if text is None else str(text).replace('@', '(at)')

        def before(finding, finding_id, dashboard_url=''):
            lines = [
                f"# {at(finding['title'])}",
                "",
                f"**Severity:** {finding['severity']}",
                "**Source:** " + at(f"{finding.get('component_name') or 'Unknown'} "
                                    f"{finding.get('component_version') or ''}"),
                "",
                "## Description",
                at(finding.get('description')) or 'No description provided.',
                "",
                "## Mitigation",
                at(finding.get('mitigation')) or 'No mitigation provided.',
                "",
                "## References",
                at(finding.get('refs')) or 'None',
                "",
                "---",
                f"**Dashboard:** {dashboard_url or ''}/finding/{finding_id}",
            ]
            return "\n".join(lines)

        cases = [
            (_finding(), 41, DASHBOARD),
            (_finding(description=None, mitigation='', refs=None, component_name=None, component_version=None), 7, ''),
            (_finding(title='Ünïcødé — ğüşıöç', description=HOSTILE), 1234, 'http://localhost:5001'),
            (_finding(title=None, severity=None), 8, None),
            (_finding(title='', severity='', component_version=0, refs='a\r\nb\x00c'), '9', DASHBOARD + '/'),
            ({'title': 'Bare', 'severity': 'Low'}, 10, DASHBOARD),
            (_finding(title='@all look', component_name='@babel/core', description='Ping @security-team or a@b.example',
                      mitigation='@maintainers', refs='git@github.com:o/r.git'), 11, DASHBOARD),
        ]
        for finding, finding_id, dashboard in cases:
            with self.subTest(finding_id=finding_id):
                self.assertEqual(default_description(finding, finding_id, dashboard).encode('utf-8'),
                                 before(finding, finding_id, dashboard).encode('utf-8'))
        for missing in ('title', 'severity'):
            finding = _finding()
            del finding[missing]
            with self.subTest(missing=missing), self.assertRaises(KeyError):
                default_description(finding, 1, DASHBOARD)

    def test_no_form_of_a_findings_body_carries_a_mention_from_scanner_text(self):
        """INTG-12 R12C-10: an `@` in the scanner's fields is `(at)` in every form; the dashboard's link stays whole."""
        from services.issue_tracker.render import IssueBody, adf_text
        body = IssueBody.from_finding(_finding(title='@all', description='cc @team', mitigation='mail a@b.example',
                                               refs='@ref', component_name='@scope/pkg'), 41, DASHBOARD, marker=MARKER)
        for form, text in (('markdown', body.to_markdown()), ('adf', adf_text(body.to_adf())),
                           ('html', body.to_html()), ('wiki', body.to_wiki())):
            with self.subTest(form):
                self.assertNotIn('@', text)
                self.assertIn('(at)team', text)
        self.assertIn(f'{DASHBOARD}/finding/41', body.to_markdown())

    def test_default_description_is_issue_body_rendered(self):
        """Part E: the default body is `IssueBody` + `to_markdown`, not a second writer."""
        from services.issue_tracker.render import IssueBody
        with patch.object(IssueBody, 'to_markdown', autospec=True, return_value='rendered') as rendered:
            from services.issue_creation_service import default_description
            self.assertEqual(default_description(_finding(), 41, DASHBOARD), 'rendered')
        rendered.assert_called_once()

    def test_source_line_for_sca_sast_and_unknown_in_every_renderer(self):
        """ARG-1: package findings use `<name> <version>`, code findings without a component use `<file_path>:<line>`
        or `<file_path>`, and findings with neither keep `Unknown`, with `fold_mentions` applied in every renderer."""
        from services.issue_tracker.render import IssueBody, adf_text
        sca = IssueBody.from_finding(
            _finding(component_name='requests', component_version='2.19.0', file_path='requirements.txt', line=10),
            41, DASHBOARD, marker=MARKER,
        )
        self.assertEqual(sca.source, 'requests 2.19.0')
        self.assertIn('**Source:** requests 2.19.0', sca.to_markdown())
        self.assertIn('Source: requests 2.19.0', adf_text(sca.to_adf()))
        self.assertIn('*Source:* requests 2.19.0', sca.to_wiki())
        self.assertIn('<p><strong>Source:</strong> requests 2.19.0</p>', sca.to_html())

        sast = IssueBody.from_finding(
            _finding(component_name=None, component_version=None, file_path='app/db.py', line=42),
            41, DASHBOARD, marker=MARKER,
        )
        self.assertEqual(sast.source, 'app/db.py:42')
        self.assertIn('**Source:** app/db.py:42', sast.to_markdown())
        self.assertIn('Source: app/db.py:42', adf_text(sast.to_adf()))
        self.assertIn(r'*Source:* app/db.py\:42', sast.to_wiki())
        self.assertIn('<p><strong>Source:</strong> app/db.py:42</p>', sast.to_html())

        sast_no_line = IssueBody.from_finding(
            _finding(component_name='', component_version=None, file_path='app/@scope/db.py', line=None),
            41, DASHBOARD, marker=MARKER,
        )
        self.assertEqual(sast_no_line.source, 'app/(at)scope/db.py')
        for rendered in (sast_no_line.to_markdown(), adf_text(sast_no_line.to_adf()), sast_no_line.to_html()):
            self.assertIn('app/(at)scope/db.py', rendered)
            self.assertNotIn('@scope', rendered)
        self.assertIn(r'*Source:* app/\(at)scope/db.py', sast_no_line.to_wiki())
        self.assertNotIn('@scope', sast_no_line.to_wiki())

        neither = IssueBody.from_finding(
            _finding(component_name=None, component_version=None, file_path=None, line=42),
            41, DASHBOARD, marker=MARKER,
        )
        self.assertEqual(neither.source.strip(), 'Unknown')
        self.assertIn('**Source:** Unknown', neither.to_markdown())
        self.assertIn('Source: Unknown', adf_text(neither.to_adf()))
        self.assertIn('*Source:* Unknown', neither.to_wiki())
        self.assertIn('<p><strong>Source:</strong> Unknown', neither.to_html())


class AdfTest(unittest.TestCase):

    def body(self, **overrides):
        from services.issue_tracker.render import IssueBody
        return IssueBody.from_finding(_finding(**overrides), 41, DASHBOARD, marker=MARKER)

    def test_the_structure(self):
        from services.issue_tracker.render import adf_links, adf_text
        document = self.body().to_adf()
        self.assertEqual((document['type'], document['version']), ('doc', 1))
        kinds = [block['type'] for block in document['content']]
        self.assertEqual(kinds[0], 'heading')
        self.assertEqual(document['content'][0]['attrs'], {'level': 1})
        self.assertEqual([b['content'][0]['text'] for b in document['content'] if b['type'] == 'heading'],
                         ['SQLi in login', 'Description', 'Mitigation', 'References'])
        self.assertIn('rule', kinds)
        self.assertEqual(document['content'][1]['content'][0], {'type': 'text', 'text': 'Severity: ',
                                                                 'marks': [{'type': 'strong'}]})
        self.assertEqual(adf_links(document), [f'{DASHBOARD}/finding/41'])
        self.assertEqual(adf_text(document['content'][-1]).strip(), MARKER, 'the marker is the last paragraph')
        self.assertIn('Second paragraph.', adf_text(document))

    def test_scanner_text_is_only_text(self):
        from services.issue_tracker.render import adf_links, adf_text
        document = self.body(description=HOSTILE, mitigation=HOSTILE, refs=HOSTILE).to_adf()
        text = adf_text(document)
        for fragment in ('**bold**', '_em_', '`code`', '# not a heading', '[click](https://evil.example/x)',
                         '<script>alert(1)</script>', '<img src=x onerror=alert(1)>',
                         'https://gitlab.internal.example/grp/app'):
            self.assertIn(fragment, text)
        self.assertEqual(adf_links(document), [f'{DASHBOARD}/finding/41'], 'only the dashboard is a link')
        description = document['content'][document['content'].index(
            next(b for b in document['content'] if b['type'] == 'heading' and b['content'][0]['text'] == 'Description'))
            + 1]
        for node in _walk(description):
            if node.get('type') == 'text':
                self.assertNotIn('marks', node, 'scanner text carries no mark')
        self.assertEqual([b['attrs']['level'] for b in document['content'] if b['type'] == 'heading'], [1, 2, 2, 2])

    def test_no_empty_text_node_and_no_link_without_a_dashboard_address(self):
        from services.issue_tracker.render import IssueBody, adf_links
        document = IssueBody.from_finding(_finding(title='', description='\n\n', mitigation=None), 9, '').to_adf()
        for node in _walk(document):
            if node.get('type') == 'text':
                self.assertTrue(node['text'])
        self.assertEqual(adf_links(document), [], 'a relative /finding/9 is not a link')

    def test_a_long_body_is_cut_and_keeps_its_marker_last(self):
        from services.issue_tracker.render import ADF_LIMIT, SHORTENED, adf_links, adf_text
        document = self.body(description='x' * 200_000, mitigation='y' * 50_000).to_adf()
        self.assertLessEqual(len(json.dumps(document, ensure_ascii=False).encode('utf-8')), ADF_LIMIT)
        self.assertIn(SHORTENED, adf_text(document))
        self.assertEqual(adf_text(document['content'][-1]).strip(), MARKER)
        self.assertEqual(adf_links(document), [f'{DASHBOARD}/finding/41'])
        self.assertEqual(ADF_LIMIT, 32 * 1024)


class MarkdownToAdfTest(unittest.TestCase):

    def convert(self, text, **kwargs):
        from services.issue_tracker.render import markdown_to_adf
        kwargs.setdefault('link_prefix', DASHBOARD)
        return markdown_to_adf(text, **kwargs)

    def test_headings_lists_code_rules_and_marks(self):
        from services.issue_tracker.render import adf_links
        document = self.convert('# Title\n\n#### Deep\n\nLine one\nline **two** with *em* and `code`.\n\n'
                                '- a\n- b\n\n1. one\n2. two\n\n```python\nprint(1)\n```\n\n---\n\n'
                                f'**Dashboard:** {DASHBOARD}/finding/41', marker=MARKER)
        kinds = [block['type'] for block in document['content']]
        self.assertEqual(kinds, ['heading', 'heading', 'paragraph', 'bulletList', 'orderedList', 'codeBlock', 'rule',
                                 'paragraph', 'paragraph'])
        self.assertEqual([document['content'][i]['attrs']['level'] for i in (0, 1)], [1, 3])
        paragraph = document['content'][2]['content']
        self.assertEqual(paragraph[1], {'type': 'hardBreak'})
        marks = {node['text']: [m['type'] for m in node.get('marks', [])] for node in paragraph if 'text' in node}
        self.assertEqual((marks['two'], marks['em'], marks['code']), (['strong'], ['em'], ['code']))
        self.assertEqual(document['content'][5]['attrs'], {'language': 'python'})
        self.assertEqual(document['content'][5]['content'][0]['text'], 'print(1)')
        self.assertEqual(len(document['content'][3]['content']), 2)
        self.assertEqual(adf_links(document), [f'{DASHBOARD}/finding/41'])
        self.assertEqual(document['content'][-1]['content'][0]['text'], MARKER)

    def test_only_the_dashboard_is_a_link(self):
        from services.issue_tracker.render import adf_links, adf_text
        document = self.convert('[evil](https://evil.example/a) and https://gitlab.internal.example/x and '
                                f'[the finding]({DASHBOARD}/finding/41) <!-- hidden comment -->')
        self.assertEqual(adf_links(document), [f'{DASHBOARD}/finding/41'])
        text = adf_text(document)
        self.assertIn('evil (https://evil.example/a)', text)
        self.assertIn('https://gitlab.internal.example/x', text)
        self.assertNotIn('hidden comment', text)
        self.assertEqual(adf_links(self.convert(f'{DASHBOARD}/finding/41', link_prefix='')), [])

    def test_a_long_text_is_cut_with_the_marker_last(self):
        from services.issue_tracker.render import ADF_LIMIT, SHORTENED, adf_text
        document = self.convert('word ' * 20_000, marker=MARKER)
        self.assertLessEqual(len(json.dumps(document, ensure_ascii=False).encode('utf-8')), ADF_LIMIT)
        self.assertIn(SHORTENED, adf_text(document))
        self.assertEqual(adf_text(document['content'][-1]).strip(), MARKER)

    def test_the_jira_marker_line_is_split_off(self):
        from services.issue_tracker.jira import JiraTrackerService
        from services.issue_tracker.render import split_marker
        embedded = JiraTrackerService.embed_marker('Body text', MARKER)
        self.assertEqual(split_marker(embedded), ('Body text', MARKER))
        self.assertEqual(split_marker('no marker here'), ('no marker here', None))


class HtmlTest(unittest.TestCase):

    def body(self, **overrides):
        from services.issue_tracker.render import IssueBody
        return IssueBody.from_finding(_finding(**overrides), 41, DASHBOARD, marker=MARKER)

    def test_escaped_sanitized_and_one_link(self):
        import re
        html = self.body(description=HOSTILE + '\n\n- item one\n- item two', refs=HOSTILE).to_html()
        self.assertNotIn('<script', html)
        self.assertNotIn('<img', html)
        self.assertNotIn('onerror=alert', html.replace('onerror=alert(1)&gt;', ''))
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)
        self.assertIn('<li>item one</li>', html, 'Markdown structure is kept')
        self.assertEqual(re.findall(r'<a\b[^>]*href="([^"]+)"', html), [f'{DASHBOARD}/finding/41'])
        self.assertNotIn('evil.example/x"', html)
        self.assertIn('https://gitlab.internal.example/grp/app', html)
        self.assertTrue(html.rstrip().endswith(f'<p><code>{MARKER}</code></p>'), html[-80:])
        self.assertIn('<h1>SQLi in login</h1>', html)

    def test_a_long_body_is_cut(self):
        from services.issue_tracker.render import HTML_LIMIT, SHORTENED
        html = self.body(description='z' * 300_000).to_html()
        self.assertLessEqual(len(html.encode('utf-8')), HTML_LIMIT)
        self.assertIn(SHORTENED, html)
        self.assertTrue(html.rstrip().endswith(f'<p><code>{MARKER}</code></p>'))

    def test_the_marker_is_escaped_in_its_code(self):
        from services.issue_tracker.render import IssueBody
        html = IssueBody.from_finding(_finding(), 41, DASHBOARD, marker='<b>x</b>').to_html()
        self.assertTrue(html.rstrip().endswith('<p><code>&lt;b&gt;x&lt;/b&gt;</code></p>'), html[-80:])


class MarkdownToHtmlTest(unittest.TestCase):
    """INTG-05 part D: the edited single-form Markdown and the sync's comments on Azure Boards."""

    def convert(self, text, **kwargs):
        from services.issue_tracker.render import markdown_to_html
        kwargs.setdefault('link_prefix', DASHBOARD)
        return markdown_to_html(text, **kwargs)

    def test_escaped_sanitized_and_only_the_dashboard_is_a_link(self):
        import re
        html = self.convert('# Title\n\n' + HOSTILE + f'\n\n- a\n- b\n\n[the finding]({DASHBOARD}/finding/41) and '
                            f'{DASHBOARD}/finding/41?tab=notes&x=1 <!-- hidden comment -->', marker=MARKER)
        self.assertIn('<h1>Title</h1>', html)
        self.assertIn('<li>a</li>', html)
        self.assertIn('<strong>bold</strong>', html)
        self.assertNotIn('<script', html)
        self.assertNotIn('<img', html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)
        self.assertNotIn('hidden comment', html)
        self.assertEqual(re.findall(r'<a\b[^>]*href="([^"]+)"', html),
                         [f'{DASHBOARD}/finding/41', f'{DASHBOARD}/finding/41?tab=notes&amp;x=1'])
        self.assertIn('click (https://evil.example/x)', html)
        self.assertIn('https://gitlab.internal.example/grp/app', html)
        self.assertTrue(html.rstrip().endswith(f'<p><code>{MARKER}</code></p>'), html[-80:])

    def test_without_a_dashboard_address_nothing_is_a_link(self):
        html = self.convert(f'[x]({DASHBOARD}/finding/41) {DASHBOARD}/finding/41', link_prefix='')
        self.assertNotIn('<a ', html)
        self.assertNotIn('href', html)

    def test_a_long_text_is_cut_with_the_marker_last(self):
        from services.issue_tracker.render import HTML_LIMIT, SHORTENED
        html = self.convert('word ' * 40_000, marker=MARKER)
        self.assertLessEqual(len(html.encode('utf-8')), HTML_LIMIT)
        self.assertIn(SHORTENED, html)
        self.assertTrue(html.rstrip().endswith(f'<p><code>{MARKER}</code></p>'))

    def test_the_azure_devops_marker_line_is_split_off(self):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        from services.issue_tracker.render import split_marker
        self.assertEqual(split_marker(AzureDevOpsTrackerService.embed_marker('Body text', MARKER)),
                         ('Body text', MARKER))


#: Wiki notation a scanner could put in front of Jira (plan §3.6's corpus): a heading, a mention, an external image, a
#: macro, a table, an emoticon, a forced line break, a rule, a link, a quote and a closing `{noformat}`.
WIKI_CORPUS = ('h1. x', '[~admin]', '!http://evil.example/x.png!', '{code}x{code}', '||a||b||', '(y) (!) :) ;)',
               '\\\\ break', '----', '[click|https://evil.example]', 'bq. quoted', '{noformat}', '{NOFORMAT}',
               '{{mono}} *b* _e_ ??c?? -d- +u+ ^s^ ~t~ #n')


class WikiTest(unittest.TestCase):

    def body(self, **overrides):
        from services.issue_tracker.render import IssueBody
        return IssueBody.from_finding(_finding(**overrides), 41, DASHBOARD, marker=MARKER)

    def test_the_escaping_table(self):
        from services.issue_tracker.render import wiki_escape
        for text, expected in (('*bold*', '\\*bold\\*'), ('[~admin]', '\\[\\~admin\\]'),
                               ('!http://e/x.png!', '\\!http\\://e/x.png\\!'), ('{code}', '\\{code\\}'),
                               ('||a||', '\\|\\|a\\|\\|'), ('(y)', '\\(y)'), (':)', '\\:)'),
                               ('a\\b', 'a&#92;b'), ('----', '\\-\\-\\-\\-'), ('#1', '\\#1'),
                               ('a?b+c^d', 'a\\?b\\+c\\^d'), ('&#92;', '&\\#92\\;'),
                               ('two\nlines\t here', 'two lines here'), ('flask 2.0.1', 'flask 2.0.1')):
            with self.subTest(text=text):
                self.assertEqual(wiki_escape(text), expected)

    def test_the_structure(self):
        wiki = self.body().to_wiki()
        lines = wiki.split('\n')
        self.assertEqual(lines[0], 'h1. SQLi in login')
        self.assertIn('*Severity:* High', lines)
        self.assertIn('*Source:* flask 2.0.1', lines)
        for heading in ('Description', 'Mitigation', 'References'):
            index = lines.index(f'h2. {heading}')
            self.assertEqual(lines[index + 1], '{noformat}')
        self.assertIn('----', lines)
        self.assertEqual(lines[-3:], [f'[Dashboard|{DASHBOARD}/finding/41]', '', '{{secops-finding:41}}'])
        self.assertIn('{noformat}\nA description.\n\nSecond paragraph.\n{noformat}', wiki)

    def test_scanner_text_produces_no_markup(self):
        import re
        hostile = '\n'.join(WIKI_CORPUS)
        wiki = self.body(title=' '.join(WIKI_CORPUS), component_name=' '.join(WIKI_CORPUS), description=hostile,
                         mitigation=hostile, refs=hostile + '\nhttps://gitlab.internal.example/grp/app').to_wiki()
        outside = re.sub(r'\{noformat\}\n.*?\n\{noformat\}', '', wiki, flags=re.DOTALL)
        # Outside the blocks every notation character the scanner wrote is escaped: what is left unescaped is ours.
        unescaped = re.sub(r'\\.', '', outside)
        self.assertEqual(re.findall(r'(?<!\\)\[', outside), ['['], 'one link: the dashboard')
        self.assertNotIn('[~', unescaped)
        self.assertNotIn('!http', unescaped)
        self.assertNotIn('{code}', unescaped)
        self.assertNotIn('||', unescaped)
        self.assertNotIn('(y)', unescaped)
        self.assertNotIn('\\\\', outside, 'no forced line break survives outside the blocks')
        self.assertIn('&#92;&#92;', outside)
        self.assertEqual(wiki.count('{noformat}'), 6, 'three blocks; the closing attempts are broken')
        self.assertEqual(wiki.lower().count('{noformat}'), 6)
        self.assertIn('&#123;noformat}', wiki)
        self.assertIn('&#123;NOFORMAT}', wiki)
        self.assertNotIn('gitlab.internal.example', outside, 'a reference address stays inside its block')
        self.assertTrue(wiki.endswith('{{secops-finding:41}}'))

    def test_no_link_without_an_absolute_dashboard_address(self):
        from services.issue_tracker.render import IssueBody
        wiki = IssueBody.from_finding(_finding(), 7, '', marker='secops-finding:7').to_wiki()
        self.assertIn('*Dashboard:* /finding/7', wiki)
        self.assertNotIn('[Dashboard|', wiki)
        broken = IssueBody.from_finding(_finding(), 7, 'https://dash.example.com/a|b', marker=None).to_wiki()
        self.assertNotIn('[Dashboard|', broken)
        self.assertIn('\\|', broken)

    def test_a_long_body_is_cut_and_keeps_its_marker_last(self):
        from services.issue_tracker.render import SHORTENED, WIKI_BODY_LIMIT, wiki_escape
        self.assertEqual(WIKI_BODY_LIMIT, 30000)
        wiki = self.body(description='z' * 100_000, refs='r' * 50_000).to_wiki()
        self.assertLessEqual(len(wiki), WIKI_BODY_LIMIT)
        self.assertIn(f'_{wiki_escape(SHORTENED)}_', wiki)
        self.assertTrue(wiki.endswith('{{secops-finding:41}}'))
        self.assertEqual(wiki.count('{noformat}'), 6)

    def test_markdown_to_wiki_keeps_the_structure_and_the_link_rule(self):
        from services.issue_tracker.render import markdown_to_wiki
        text = ('# Title\n\nA **bold** and _em_ line with `code`\nh1. not a heading\n\n- one\n- two [x](https://evil.example)'
                f'\n\n1. first\n\n```\nraw {{noformat}} *x*\n```\n\n---\n\nSee [the finding]({DASHBOARD}/finding/9) and '
                f'{DASHBOARD}/finding/9')
        wiki = markdown_to_wiki(text, link_prefix=DASHBOARD, marker=MARKER)
        self.assertTrue(wiki.startswith('h1. Title\n\n'), wiki)
        self.assertIn('A *bold* and _em_ line with {{code}}\nh1&#46; not a heading', wiki)
        self.assertIn('* one\n* two x \\(https\\://evil.example)', wiki)
        self.assertIn('# first', wiki)
        self.assertIn('{noformat}\nraw &#123;noformat} *x*\n{noformat}', wiki)
        self.assertIn('\n----\n', wiki)
        self.assertIn(f'[the finding|{DASHBOARD}/finding/9]', wiki)
        self.assertIn(f'[{DASHBOARD.replace(":", "\\:")}/finding/9|{DASHBOARD}/finding/9]', wiki)
        self.assertNotIn('evil.example]', wiki)
        self.assertTrue(wiki.endswith('{{secops-finding:41}}'))
        cut = markdown_to_wiki('y' * 40_000, marker=MARKER)
        self.assertLessEqual(len(cut), 30000)
        self.assertTrue(cut.endswith('{{secops-finding:41}}'))


if __name__ == '__main__':
    unittest.main()
