"""SEC-082b: the parsing and rendering findings of the 0.8.2 security review, as pure functions (no request).

- M1: `escapeHtml` in `static/js/secops.js` escapes quotes, and the picker chips are built with the DOM, not markup.
  The behaviour itself is shown in WebKit (`internal review evidence SEC-082B`).
- M2: `_TEMPLATED_SEGMENT` is linear and an OpenAPI path key over `PATH_KEY_MAX` (2048) characters is refused.
- M3: a YAML alias is refused outright (`_NoAliasLoader`); an anchor alone is fine; the textual alias limit stays.
- M4: the inline Markdown parser is linear on the code-span and link shapes, a line is parsed only up to
  `INLINE_PARSE_MAX` (the rest stays text), and `markdown_to_adf`/`_wiki`/`_html` cut the source at their limit
  before parsing. The whole-body timings are bounded at 1 s: generous, the fixed code takes milliseconds.
- L1: `_allowed_link` compares scheme, host and port exactly, refuses userinfo, and takes a path only equal to the
  dashboard's or under it plus `/`.
- L4: GitLab file reads are streamed and capped; a file over `FILE_READ_MAX_BYTES` is refused (None).
"""
import os
import re
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = 'https://dash.example.com'
#: The bound for every timing here: far above what the fixed code needs, far below what the old code took.
FAST = 1.0 * float(os.environ.get('TEST_TIME_FACTOR') or 1)


def _timed(call, *args, **kwargs):
    started = time.perf_counter()
    result = call(*args, **kwargs)
    return result, time.perf_counter() - started


class EscapeHtmlAndChipsTest(unittest.TestCase):
    """M1, on the source: the browser check runs the same code in WebKit."""

    def setUp(self):
        self.js = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')

    def _function(self, name):
        start = self.js.index(f'function {name}(')
        return self.js[start:self.js.index('\n    }\n', start)]

    def test_escape_html_escapes_both_quotes(self):
        body = self._function('escapeHtml')
        escapes = self.js[self.js.index('const HTML_ESCAPES'):self.js.index('function escapeHtml(')]
        self.assertIn("'\"': '&quot;'", escapes)
        self.assertIn('"\'": \'&#39;\'', escapes)
        self.assertNotIn('innerHTML', body)

    def test_the_picker_chips_are_not_built_as_markup(self):
        picker = self._function('initMultiUserPicker')
        update = picker[picker.index('function updateSelection'):picker.index('if (chipContainer) {\n            chipContainer.addEventListener')]
        self.assertNotIn('innerHTML', update)
        self.assertIn('dataset.removeUserId = item.id', update)
        self.assertIn('textContent = item.name', update)


class TemplatedSegmentTest(unittest.TestCase):
    """M2."""

    def test_the_templated_segment_pattern_is_linear(self):
        from services import dast_route_sources as sources
        _, took = _timed(sources._TEMPLATED_SEGMENT.search, '{a' * 60000)
        self.assertLess(took, FAST)

    def test_the_pattern_still_finds_what_it_found(self):
        from services import dast_route_sources as sources
        found = {text: bool(sources._TEMPLATED_SEGMENT.search(text))
                 for text in ('{id}', 'a{b}c', '{a{b}', '{{x}}', '}{', '{', '}', 'plain', '{a}{b}')}
        self.assertEqual(found, {'{id}': True, 'a{b}c': True, '{a{b}': True, '{{x}}': True, '}{': False, '{': False,
                                 '}': False, 'plain': False, '{a}{b}': True})

    def _openapi(self, *paths):
        import json
        return json.dumps({'openapi': '3.0.0', 'info': {'title': 'X'}, 'servers': [{'url': 'https://a.example.com'}],
                           'paths': {path: {} for path in paths}}).encode()

    def test_a_path_key_over_the_cap_is_refused(self):
        from services import dast_route_sources as sources
        self.assertEqual(sources.PATH_KEY_MAX, 2048)
        with self.assertRaises(sources.DastRouteSourceError) as caught:
            sources.parse_source(self._openapi('/ok', '/' + 'a' * sources.PATH_KEY_MAX), 'o.json')
        self.assertIn('2048', caught.exception.user_message())

    def test_a_path_key_at_the_cap_is_read(self):
        from services import dast_route_sources as sources
        long_key = '/api/' + 'a' * (sources.PATH_KEY_MAX - 5)
        self.assertEqual(len(long_key), sources.PATH_KEY_MAX)
        parsed = sources.parse_source(self._openapi('/api/x', long_key), 'o.json')
        self.assertEqual([(e['host'], e['path']) for e in parsed.entries], [('a.example.com', '/api')])

    def test_a_hostile_templated_key_under_the_cap_is_fast(self):
        from services import dast_route_sources as sources
        key = '/' + ('{a' * 1000) + '/x'
        _, took = _timed(sources.parse_source, self._openapi(key, key + 'y'), 'o.json')
        self.assertLess(took, FAST)


INGRESS_WITH_ALIAS = b"""apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
spec:
  rules:
  - host: &h app.example.com
    http:
      paths:
      - path: /api
        pathType: Prefix
        backend: {service: {name: api, port: {number: 80}}}
  - host: *h
    http:
      paths:
      - path: /web
        pathType: Prefix
        backend: {service: {name: web, port: {number: 80}}}
"""


class YamlAliasTest(unittest.TestCase):
    """M3."""

    def _refused(self, data):
        from services.dast_route_sources import DastRouteSourceError, parse_source
        with self.assertRaises(DastRouteSourceError) as caught:
            parse_source(data, 'x.yaml')
        return caught.exception.user_message()

    def test_one_alias_is_refused(self):
        message = self._refused(INGRESS_WITH_ALIAS)
        self.assertIn('alias', message)
        self.assertNotIn('app.example.com', message)

    def test_a_merge_key_is_an_alias_too(self):
        data = (b'base: &b {kind: Ingress}\n'
                b'doc:\n  <<: *b\n  apiVersion: networking.k8s.io/v1\n')
        self.assertIn('alias', self._refused(data))

    def test_an_anchor_without_an_alias_is_read(self):
        from services.dast_route_sources import parse_source
        parsed = parse_source(INGRESS_WITH_ALIAS.replace(b'*h', b'app.example.com'), 'x.yaml')
        self.assertEqual([(e['host'], e['path']) for e in parsed.entries],
                         [('app.example.com', '/api'), ('app.example.com', '/web')])

    def test_the_textual_alias_limit_is_kept(self):
        from services import dast_route_sources as sources
        self.assertEqual(sources.MAX_ALIASES, 20)
        many = 'a: &a [x]\n' + ''.join(f'k{i}: *a\n' for i in range(sources.MAX_ALIASES + 1))
        self.assertIn(str(sources.MAX_ALIASES), self._refused(many.encode()))

    def test_an_alias_fan_out_under_the_textual_limit_is_refused_fast(self):
        """Six levels of three aliases (18, under MAX_ALIASES) over a list of 4000 items: 729 x 4000 nodes to walk
        before; refused while composing now."""
        base = 'l0: &l0 [' + ', '.join('x' for _ in range(4000)) + ']\n'
        levels = ''.join(f'l{n}: &l{n} [*l{n - 1}, *l{n - 1}, *l{n - 1}]\n' for n in range(1, 7))
        message, took = _timed(self._refused, (base + levels).encode())
        self.assertIn('alias', message)
        self.assertLess(took, FAST)


class InlineMarkdownTest(unittest.TestCase):
    """M4."""

    def _texts(self, nodes):
        return ''.join(node.get('text', '') for node in nodes)

    def test_the_inline_pattern_is_linear_on_a_backtick_run(self):
        from services.issue_tracker import render
        _, took = _timed(list, render._INLINE.finditer('a' + '`' * 6000))
        self.assertLess(took, FAST)

    def test_the_inline_pattern_is_linear_on_open_brackets(self):
        from services.issue_tracker import render
        for text in ('[' * 30000, '[a](' * 10000):
            _, took = _timed(list, render._INLINE.finditer(text))
            self.assertLess(took, FAST, text[:8])

    def test_the_block_patterns_are_linear(self):
        """Found while fixing M4: the heading pattern was cubic on `# a` and a run of blanks (1000 blanks: about 1 s on
        the train's code), the fence pattern and the comment search quadratic."""
        from services.issue_tracker import render
        for call, text in ((render._ATX.match, '# a' + ' ' * 20000 + 'x'),
                           (render._FENCE.match, '```' + ' ' * 20000 + 'x y'),
                           (render._without_comments, '<!--' * 20000)):
            _, took = _timed(call, text)
            self.assertLess(took, FAST, text[:4])

    def test_headings_fences_and_comments_read_as_before(self):
        from services.issue_tracker import render
        headings = [render._blocks(line, None)[0]['content'][0]['text']
                    for line in ('# Title ##', '# C#', '## a # b', '###   spaced   ', '# x #  ')]
        self.assertEqual(headings, ['Title', 'C', 'a # b', 'spaced', 'x'])
        self.assertEqual(render._blocks('#notaheading', None)[0]['type'], 'paragraph')
        self.assertEqual(render._blocks('####### seven', None)[0]['type'], 'paragraph')
        block = render._blocks('```python  \nprint(1)\n```', None)[0]
        self.assertEqual((block['type'], block['attrs']), ('codeBlock', {'language': 'python'}))
        self.assertEqual(render._blocks('``` x y\nz', None)[0]['type'], 'paragraph')
        self.assertEqual(render._without_comments('a<!-- x -->b<!---->c<!-- open'), 'abc<!-- open')

    def test_code_spans_and_links_still_render(self):
        from services.issue_tracker import render
        nodes = render._inline('run `make test` and ``x y`` then [see](https://dash.example.com/f/1) or '
                               '[off](https://evil.example/x)', [], DASHBOARD)
        codes = [n['text'] for n in nodes if any(m.get('type') == 'code' for m in n.get('marks') or ())]
        self.assertEqual(codes, ['make test', 'x y'])
        links = [(n['text'], m['attrs']['href']) for n in nodes for m in n.get('marks') or ()
                 if m.get('type') == 'link']
        self.assertEqual(links, [('see', 'https://dash.example.com/f/1')])
        self.assertIn('off (https://evil.example/x)', self._texts(nodes))

    def test_a_long_line_is_parsed_up_to_the_cap_and_the_rest_stays_text(self):
        from services.issue_tracker import render
        line = '**bold** ' + 'x' * render.INLINE_PARSE_MAX + ' **not parsed**'
        nodes = render._inline(line, [], None)
        self.assertEqual(self._texts(nodes), 'bold ' + 'x' * render.INLINE_PARSE_MAX + ' **not parsed**')
        self.assertEqual(nodes[0]['marks'], [{'type': 'strong'}])

    def _hostile(self, size):
        lines = ['a' + '`' * 6000, '[' * 20000, '[a](' * 5000, '**' + 'x' * 3000, '_a' * 5000]
        text = '\n'.join(lines)
        return (text * (size // len(text) + 1))[:size]

    def test_whole_body_renderers_finish_fast_on_a_hostile_description(self):
        """The three renderers (Jira's ADF and wiki, Azure Boards' HTML), on the inline and block shapes that were
        super-linear. Azure Boards' `markdown_to_html` reads through the same `_blocks` since M5 (it used the
        Python-Markdown library; its own shapes are in `test_sec_082b_azure_markdown.py`)."""
        from services.issue_tracker import render
        blocks = '# a' + ' ' * 6000 + 'x\n```' + ' ' * 6000 + 'x y\n' + '<!--' * 2000 + '\n'
        text = blocks + self._hostile(300_000)
        for convert in (render.markdown_to_adf, render.markdown_to_wiki, render.markdown_to_html):
            _, took = _timed(convert, text, link_prefix=DASHBOARD, marker='secops-finding:1')
            self.assertLess(took, FAST, convert.__name__)

    def test_whole_body_a_source_over_the_limit_is_cut_before_parsing_and_keeps_the_marker(self):
        from services.issue_tracker import render
        text = 'word ' * 40000
        document = render.markdown_to_adf(text, marker='secops-finding:7')
        self.assertLessEqual(render._adf_size(document), render.ADF_LIMIT)
        self.assertEqual(document['content'][-1]['content'][0]['text'], 'secops-finding:7')
        self.assertIn(render.SHORTENED, self._texts(document['content'][-2]['content']))
        wiki = render.markdown_to_wiki(text, marker='secops-finding:7')
        self.assertLessEqual(len(wiki), render.WIKI_BODY_LIMIT)
        self.assertTrue(wiki.endswith('{{secops-finding:7}}'))
        self.assertIn(render.wiki_escape(render.SHORTENED), wiki)
        page = render.markdown_to_html(text, marker='secops-finding:7')
        self.assertLessEqual(len(page.encode()), render.HTML_LIMIT)
        self.assertTrue(page.endswith('<code>secops-finding:7</code></p>'))


class AllowedLinkTest(unittest.TestCase):
    """L1."""

    def test_the_dashboard_and_its_pages_are_allowed(self):
        from services.issue_tracker.render import _allowed_link
        for url in (DASHBOARD, DASHBOARD + '/', DASHBOARD + '/finding/9', 'https://DASH.example.com/finding/9',
                    DASHBOARD + '/finding/9?tab=x#y'):
            self.assertTrue(_allowed_link(url, DASHBOARD), url)
        self.assertTrue(_allowed_link(DASHBOARD + '/finding/9', DASHBOARD + '/'))

    def test_look_alike_addresses_are_refused(self):
        from services.issue_tracker.render import _allowed_link
        for url in ('https://dash.example.com@evil.net/x', 'https://dash.example.com.evil.net/',
                    'https://dash.example.com:@evil.net/', 'https://user@dash.example.com/x',
                    'https://user:pw@dash.example.com/x', 'http://dash.example.com/x',
                    'https://dash.example.com:8443/x', 'https://dash.example.com\\@evil.net/',
                    'https://dash.example.comevil.net/', 'javascript:alert(1)//dash.example.com', '', None):
            self.assertFalse(_allowed_link(url, DASHBOARD), url)
        self.assertFalse(_allowed_link(DASHBOARD + '/x', None))
        self.assertFalse(_allowed_link(DASHBOARD + '/x', 'not a url'))

    def test_a_dashboard_under_a_path_allows_only_that_subtree(self):
        from services.issue_tracker.render import _allowed_link
        prefix = 'https://dash.example.com/secops'
        self.assertTrue(_allowed_link(prefix, prefix))
        self.assertTrue(_allowed_link(prefix + '/finding/1', prefix + '/'))
        self.assertFalse(_allowed_link('https://dash.example.com/secopsevil/x', prefix))
        self.assertFalse(_allowed_link('https://dash.example.com/other', prefix))

    def test_a_dashboard_on_another_port_matches_only_that_port(self):
        from services.issue_tracker.render import _allowed_link
        prefix = 'https://dash.example.com:8443'
        self.assertTrue(_allowed_link(prefix + '/f/1', prefix))
        self.assertFalse(_allowed_link('https://dash.example.com/f/1', prefix))


class _Streamed:
    def __init__(self, body, status=200):
        self.status_code = status
        self._body = body
        self.closed = False
        self.read = 0

    def iter_content(self, chunk_size=1):
        for start in range(0, len(self._body), chunk_size):
            self.read += min(chunk_size, len(self._body) - start)
            yield self._body[start:start + chunk_size]

    @property
    def text(self):
        return self._body.decode()

    def close(self):
        self.closed = True


class GitLabFileCapTest(unittest.TestCase):
    """L4."""

    def _provider(self, response):
        from services.integrations.scm.gitlab import GitLabScmProvider
        http = mock.Mock()
        http.get.return_value = response
        return GitLabScmProvider(mock.Mock(), http), http

    def test_a_file_is_read_streamed(self):
        response = _Streamed(b'openapi: 3.0.0\n')
        provider, http = self._provider(response)
        self.assertEqual(provider.get_file('g/p', 'openapi.yaml', 'main'), 'openapi: 3.0.0\n')
        self.assertTrue(http.get.call_args.kwargs.get('stream'))
        self.assertTrue(response.closed)

    def test_a_file_over_the_cap_is_refused_and_not_read_whole(self):
        from services.integrations.scm import gitlab
        self.assertEqual(gitlab.FILE_READ_MAX_BYTES, 2 * 1024 * 1024)
        response = _Streamed(b'a' * (gitlab.FILE_READ_MAX_BYTES * 3))
        provider, _ = self._provider(response)
        self.assertIsNone(provider.get_file('g/p', 'openapi.json', 'main'))
        self.assertLessEqual(response.read, gitlab.FILE_READ_MAX_BYTES + 64 * 1024)
        self.assertTrue(response.closed)

    def test_a_file_at_the_cap_is_read(self):
        from services.integrations.scm import gitlab
        response = _Streamed(b'a' * gitlab.FILE_READ_MAX_BYTES)
        provider, _ = self._provider(response)
        self.assertEqual(len(provider.get_file('g/p', 'openapi.json', 'main')), gitlab.FILE_READ_MAX_BYTES)


if __name__ == '__main__':
    unittest.main()
