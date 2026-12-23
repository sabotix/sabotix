"""DAST-09: DAST evidence in the issue body (services/issue_tracker/render.py).

A finding with `dast_evidence` gets a "DAST evidence" section after the description in every form: a fenced code block
(Markdown, GitLab and GitHub), one ADF `codeBlock` text node (Jira Cloud), `<pre><code>` escaped (Azure Boards) and a
`{noformat}` block (Jira Data Center). It lists method, URL without query, parameter, attack and evidence (bounded),
confidence and, for a DAST-19 site-wide finding, the affected URL count with the first few URLs. Scanner text is never
markup and no URL in it is a link; request and response headers are not rendered; a finding without `dast_evidence`
has a body that is byte for byte what it was.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.issue_tracker import render  # noqa: E402
from services.issue_tracker.render import IssueBody, adf_text  # noqa: E402

DASHBOARD = 'https://dash.example.com'
MARKER = 'secops-finding:41'
HOST = 'https://shop.example.com'


def _per_url(**evidence):
    """A per-URL ZAP finding as the findings service hands it over (no component, the URI in `file_path`)."""
    data = {'uri': f'{HOST}/search?id=1&_=1729850000&sid=SECRET', 'method': 'GET', 'param': 'q',
            'attack': '"><script>alert(1)</script>', 'evidence': '<script>alert(1)</script>',
            'confidence': 'Medium', 'otherinfo': 'OTHERINFO-MUST-NOT-APPEAR'}
    data.update(evidence)
    return {'title': 'Cross Site Scripting (Reflected)', 'severity': 'High', 'component_name': None,
            'component_version': None, 'file_path': data['uri'], 'line': None,
            'description': 'ZAP found reflected input.', 'mitigation': 'Encode output.',
            'refs': 'https://owasp.org/xss', 'dast_evidence': data}


def _site_wide(count=12, kept=12):
    urls = [f'{HOST}/page{i}?x=1' for i in range(kept)]
    return {'title': 'Content Security Policy (CSP) Header Not Set', 'severity': 'Medium', 'component_name': None,
            'file_path': f'{HOST}/', 'description': 'No CSP.', 'mitigation': 'Set it.', 'refs': 'None',
            'dast_evidence': {'uri': f'{HOST}/', 'confidence': 'High', 'urls': urls, 'url_count': count}}


def _non_dast():
    return {'title': 'SQLi in login', 'severity': 'High', 'component_name': 'flask', 'component_version': '2.0.1',
            'description': 'A description.', 'mitigation': 'Upgrade.', 'refs': 'https://nvd.nist.gov/CVE-1'}


def _body(finding):
    return IssueBody.from_finding(finding, 41, DASHBOARD, marker=MARKER)


def _walk(node):
    if isinstance(node, list):
        for item in node:
            yield from _walk(item)
    elif isinstance(node, dict):
        yield node
        yield from _walk(node.get('content') or [])


def _adf_section(body):
    """The ADF nodes between the DAST heading and the next heading."""
    content = body.to_adf()['content']
    start = next(i for i, node in enumerate(content)
                 if node['type'] == 'heading' and adf_text(node).strip() == 'DAST evidence')
    return content[start + 1]


class PerUrlFindingTest(unittest.TestCase):

    def setUp(self):
        self.body = _body(_per_url())

    def test_the_block_names_method_url_parameter_attack_evidence_confidence(self):
        self.assertEqual(self.body.dast.split('\n'), [
            'Method: GET',
            f'URL: {HOST}/search',
            'Parameter: q',
            'Attack: "><script>alert(1)</script>',
            'Evidence: <script>alert(1)</script>',
            'Confidence: Medium',
        ])

    def test_no_query_and_no_other_info_in_any_form(self):
        forms = {'markdown': self.body.to_markdown(), 'adf': json.dumps(self.body.to_adf()),
                 'html': self.body.to_html(), 'wiki': self.body.to_wiki()}
        for form, text in forms.items():
            with self.subTest(form):
                self.assertNotIn('SECRET', text)
                self.assertNotIn('_=1729850000', text)
                self.assertNotIn('OTHERINFO', text)

    def test_the_source_line_of_a_dast_finding_has_no_query_either(self):
        self.assertEqual(self.body.source, f'{HOST}/search')

    def test_markdown_section_is_a_fenced_block_after_the_description(self):
        lines = self.body.to_markdown().split('\n')
        heading = lines.index('## DAST evidence')
        self.assertLess(lines.index('## Description'), heading)
        self.assertLess(heading, lines.index('## Mitigation'))
        self.assertEqual(lines[heading + 1], '```')
        self.assertEqual(lines[heading + 2], 'Method: GET')
        self.assertEqual(lines[heading + 8], '```')

    def test_adf_section_is_one_code_block_with_one_text_node_and_no_marks(self):
        block = _adf_section(self.body)
        self.assertEqual(block['type'], 'codeBlock')
        self.assertEqual(len(block['content']), 1)
        node = block['content'][0]
        self.assertEqual(node['type'], 'text')
        self.assertNotIn('marks', node)
        self.assertEqual(node['text'], self.body.dast)
        self.assertEqual(adf_text(self.body.to_adf()).count(MARKER), 1)

    def test_wiki_section_is_a_noformat_block(self):
        wiki = self.body.to_wiki()
        self.assertIn('h2. DAST evidence\n{noformat}\nMethod: GET\n', wiki)
        self.assertTrue(wiki.rstrip().endswith('{{' + MARKER + '}}'))

    def test_html_section_is_an_escaped_pre_block(self):
        text = self.body.to_html()
        self.assertIn('<h2>DAST evidence</h2>', text)
        self.assertIn('<pre><code>Method: GET\n', text)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', text)
        self.assertNotIn('<script', text)
        self.assertTrue(text.rstrip().endswith(f'<p><code>{MARKER}</code></p>'))


class SiteWideFindingTest(unittest.TestCase):

    def test_count_and_the_first_few_urls_without_a_method(self):
        body = _body(_site_wide())
        lines = body.dast.split('\n')
        self.assertEqual(lines[:3], [f'URL: {HOST}/', 'Confidence: High', 'Affected URLs: 12'])
        self.assertEqual(lines[3:8], [f'- {HOST}/page{i}' for i in range(render.DAST_URLS_SHOWN)])
        self.assertEqual(lines[8], 'and 7 more')
        self.assertFalse(any(line.startswith('Method') for line in lines))
        self.assertNotIn('x=1', body.dast)

    def test_count_comes_from_url_count_when_the_list_was_cut_at_parse(self):
        body = _body(_site_wide(count=60, kept=50))
        self.assertIn('Affected URLs: 60', body.dast)
        self.assertTrue(body.dast.endswith('and 55 more'))

    def test_a_short_list_has_no_more_line(self):
        body = _body(_site_wide(count=2, kept=2))
        self.assertEqual(body.dast.split('\n')[2:], ['Affected URLs: 2', f'- {HOST}/page0', f'- {HOST}/page1'])

    def test_every_form_carries_the_section(self):
        body = _body(_site_wide())
        self.assertIn('Affected URLs: 12', body.to_markdown())
        self.assertIn('Affected URLs: 12', adf_text(body.to_adf()))
        self.assertIn('Affected URLs: 12', body.to_html())
        self.assertIn('Affected URLs: 12', body.to_wiki())

    def test_a_dishonest_url_count_is_not_trusted(self):
        finding = _site_wide(kept=3)
        finding['dast_evidence']['url_count'] = 1
        self.assertIn('Affected URLs: 3', _body(finding).dast)
        finding['dast_evidence']['url_count'] = True
        self.assertIn('Affected URLs: 3', _body(finding).dast)


class NonDastBodyTest(unittest.TestCase):

    def test_no_dast_evidence_no_section_and_the_old_bytes(self):
        for evidence in (None, {}, 'text', ['x']):
            finding = _non_dast()
            if evidence is not None:
                finding['dast_evidence'] = evidence
            with self.subTest(evidence=evidence):
                body = _body(finding)
                self.assertEqual(body.dast, '')
                self.assertNotIn('DAST evidence', body.to_markdown())
                self.assertNotIn('DAST evidence', adf_text(body.to_adf()))
                self.assertNotIn('DAST evidence', body.to_html())
                self.assertNotIn('DAST evidence', body.to_wiki())
        expected = '\n'.join([
            '# SQLi in login', '', '**Severity:** High', '**Source:** flask 2.0.1', '', '## Description',
            'A description.', '', '## Mitigation', 'Upgrade.', '', '## References',
            'https://nvd.nist.gov/CVE-1', '', '---', f'**Dashboard:** {DASHBOARD}/finding/41'])
        self.assertEqual(_body(_non_dast()).to_markdown().encode('utf-8'), expected.encode('utf-8'))

    def test_a_dast_finding_with_an_empty_evidence_dict_keeps_its_old_source_line(self):
        finding = _per_url()
        finding['dast_evidence'] = {}
        self.assertEqual(_body(finding).source, finding['file_path'])


class HostileScannerTextTest(unittest.TestCase):
    """The evidence is a scanner's word and an attacker may have written it."""

    HOSTILE = {
        'attack': '<script>alert(1)</script> | a | b | {noformat} {code} [~admin] [x|http://evil.example] *b* _i_ '
                  '{{m}} !img.png! h1. head ```` ``` ~~~',
        'evidence': '[click](https://evil.example/x) <img src=x onerror=alert(1)>\n{noformat}\n```\n## Mitigation\n'
                    'Severity: Critical',
        'param': 'a|b{noformat}',
    }

    def setUp(self):
        self.body = _body(_per_url(**self.HOSTILE))

    def test_each_value_is_one_line_so_it_cannot_forge_a_label_line(self):
        labels = [line.split(':', 1)[0] for line in self.body.dast.split('\n')]
        self.assertEqual(labels, ['Method', 'URL', 'Parameter', 'Attack', 'Evidence', 'Confidence'])

    def test_markdown_fence_cannot_be_closed_by_the_text(self):
        lines = self.body.to_markdown().split('\n')
        start = lines.index('## DAST evidence') + 1
        fence = lines[start]
        self.assertGreaterEqual(len(fence), 5)  # longer than the 4-backtick run in the attack
        end = lines.index(fence, start + 1)
        inside = lines[start + 1:end]
        self.assertTrue(all(fence not in line for line in inside))
        self.assertEqual(inside, self.body.dast.split('\n'))
        self.assertEqual(lines[end + 1], '')
        self.assertEqual(lines[end + 2], '## Mitigation')

    def test_adf_has_the_text_in_one_unmarked_text_node_and_no_link_but_the_dashboard(self):
        document = self.body.to_adf()
        text_nodes = [n for n in _walk(document['content']) if n.get('type') == 'text']
        carrying = [n for n in text_nodes if '[~admin]' in n['text']]
        self.assertEqual(len(carrying), 1)
        self.assertNotIn('marks', carrying[0])
        links = [m['attrs']['href'] for n in text_nodes for m in n.get('marks', ()) if m['type'] == 'link']
        self.assertEqual(links, [f'{DASHBOARD}/finding/41'])
        self.assertEqual([n['type'] for n in _walk(document['content'])].count('codeBlock'), 1)

    def test_wiki_block_cannot_be_closed_and_stays_inside_one_noformat(self):
        wiki = self.body.to_wiki()
        start = wiki.index('h2. DAST evidence\n{noformat}\n') + len('h2. DAST evidence\n')
        end = wiki.index('\n{noformat}', start + len('{noformat}'))
        block = wiki[start:end]
        self.assertNotIn('{noformat', block[len('{noformat}'):])
        self.assertIn('&#123;noformat}', block)
        # the next thing after the block is the Mitigation heading, not text from the scanner
        self.assertTrue(wiki[end:].startswith('\n{noformat}\n\nh2. Mitigation'))

    def test_html_has_no_tag_from_scanner_text_and_no_link_but_the_dashboard(self):
        text = self.body.to_html()
        section = text[text.index('<h2>DAST evidence</h2>'):text.index('<h2>Mitigation</h2>')]
        self.assertNotIn('<script', section)
        self.assertNotIn('<img', section)
        self.assertNotIn('<a ', section)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', section)
        self.assertEqual(text.count('<a '), 1)

    def test_a_mention_is_folded_in_every_form(self):
        body = _body(_per_url(attack='@all and a@b.example', evidence='cc @team'))
        for form, text in (('markdown', body.to_markdown()), ('adf', adf_text(body.to_adf())),
                           ('html', body.to_html()), ('wiki', body.to_wiki())):
            with self.subTest(form):
                self.assertNotIn('@', text)
                self.assertIn('(at)all', text)

    def test_a_row_stored_before_masking_shows_no_secret(self):
        body = _body(_per_url(attack='Authorization: Bearer abcDEF123456789xyz',
                              evidence='Set-Cookie: session=s3cr3tValue123; Path=/'))
        self.assertIn('Attack: Authorization: Bearer [masked]', body.dast)
        self.assertIn('Evidence: Set-Cookie: session=[masked]; Path=/', body.dast)
        for text in (body.to_markdown(), adf_text(body.to_adf()), body.to_html(), body.to_wiki()):
            self.assertNotIn('abcDEF123456789xyz', text)
            self.assertNotIn('s3cr3tValue123', text)

    def test_control_characters_are_dropped(self):
        body = _body(_per_url(attack='a\x00b\x1bc\r\nd'))
        self.assertIn('Attack: abc d', body.dast)


class BoundsTest(unittest.TestCase):

    def test_attack_and_evidence_are_cut_to_the_bound(self):
        body = _body(_per_url(attack='A' * 2000, evidence='E' * 4000))
        attack = next(line for line in body.dast.split('\n') if line.startswith('Attack: '))
        evidence = next(line for line in body.dast.split('\n') if line.startswith('Evidence: '))
        self.assertEqual(attack, 'Attack: ' + 'A' * render.DAST_TEXT_MAX + ' …')
        self.assertEqual(evidence, 'Evidence: ' + 'E' * render.DAST_TEXT_MAX + ' …')

    def test_a_long_url_is_cut(self):
        body = _body(_per_url(uri=HOST + '/' + 'p' * 2000))
        url = next(line for line in body.dast.split('\n') if line.startswith('URL: '))
        self.assertLessEqual(len(url), len('URL: ') + render.DAST_URL_MAX + 2)

    def test_the_whole_body_still_fits_every_limit_with_the_marker_last(self):
        finding = _per_url(attack='A' * 2000, evidence='E' * 4000)
        finding['description'] = 'D' * 200000
        body = _body(finding)
        self.assertLessEqual(len(json.dumps(body.to_adf(), ensure_ascii=False).encode('utf-8')), render.ADF_LIMIT)
        self.assertLessEqual(len(body.to_wiki()), render.WIKI_BODY_LIMIT)
        self.assertLessEqual(len(body.to_html().encode('utf-8')), render.HTML_LIMIT)
        self.assertIn('DAST evidence', body.to_wiki())
        self.assertTrue(body.to_wiki().rstrip().endswith('{{' + MARKER + '}}'))

    def test_the_url_falls_back_to_an_absolute_file_path_and_drops_user_info(self):
        finding = _per_url()
        finding['dast_evidence'] = {'method': 'POST', 'confidence': 'Low'}
        finding['file_path'] = 'https://user:pw@shop.example.com/login?next=/x#frag'
        body = _body(finding)
        self.assertEqual(body.dast.split('\n')[:2], ['Method: POST', 'URL: https://shop.example.com/login'])
        self.assertNotIn('pw', body.dast)

    def test_no_url_line_when_there_is_no_address(self):
        finding = _per_url()
        finding['dast_evidence'] = {'method': 'GET', 'uri': 'not a url'}
        finding['file_path'] = 'src/app.py'
        self.assertEqual(_body(finding).dast, 'Method: GET')


if __name__ == '__main__':
    unittest.main()
