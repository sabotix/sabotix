"""DAST-10: the request and the response of a web-scan finding (`dast_evidence.request` / `.response`).

Plan: internal plan DAST-REVIEW-1 (DAST-10). No database: every test parses a report, masks a string or builds an
issue body.

- Burp decodes its base64 `<request>` / `<response>`; Nuclei keeps `request` / `response`; GitLab DAST writes
  `evidence.request` / `.response` as HTTP text when it has headers or a body; ZAP has none;
- every stored text is masked (cookies, bearer tokens, API keys, a form body's password, `Set-Cookie`) and only then
  cut to 8 000 characters, headers first, so a cut never leaves half a secret;
- a binary or non-UTF-8 body stays text: replacement characters, no control characters;
- request and response are evidence: no uid, hash input, title, description or path moves;
- the issue body carries neither text, only `Request: <METHOD> <path>` (no query);
- the finding page block is closed, escaped and has no link.
"""
import base64
import io
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.issue_tracker import render  # noqa: E402
from services.issue_tracker.render import IssueBody  # noqa: E402
from services.parsers import _predefined_parsers  # noqa: E402
from services.parsers import dast_exchange as dx  # noqa: E402
from services.parsers.dast_evidence_mask import MASK, mask_dast_findings, mask_exchange  # noqa: E402
from tests import parser_fixtures as fx  # noqa: E402

CANARY = 'canary-secret-9f3a'
KEY = 'AKIAABCDEFGHIJKLMNOP'
JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk'

REQUEST = (f'POST /login?next=/home&token={CANARY} HTTP/1.1\r\nHost: shop.test\r\n'
           f'Cookie: sid={CANARY}; theme=dark\r\nAuthorization: Bearer {CANARY}\r\nX-Api-Key: {CANARY}\r\n'
           'Content-Type: application/x-www-form-urlencoded\r\n\r\n'
           f'password={CANARY}&user=alice')
RESPONSE = (f'HTTP/1.1 200 OK\r\nSet-Cookie: sid={CANARY}; Path=/; HttpOnly\r\nContent-Type: text/html\r\n\r\n'
            f'<html><input type="hidden" name="csrf_token" value="{CANARY}"> {JWT} </html>')


def _parse(key, payload, name='report'):
    return _predefined_parsers()[key].parse_report(io.BytesIO(payload), name)


def _b64(text):
    return base64.b64encode(text if isinstance(text, bytes) else text.encode('utf-8')).decode()


def _burp(*pairs, body='Details.'):
    """A Burp export of one issue with the given (request, response) pairs, each pair a (text, text) of raw bytes."""
    items = ''.join(
        '<requestresponse>'
        f'<request base64="true" method="POST"><![CDATA[{_b64(req)}]]></request>'
        f'<response base64="true"><![CDATA[{_b64(resp)}]]></response>'
        '<responseRedirected>false</responseRedirected></requestresponse>' for req, resp in pairs)
    return ('<?xml version="1.0"?><issues burpVersion="2024.8.4" exportTime="x"><issue><serialNumber>1</serialNumber>'
            '<type>1049088</type><name>SQL injection</name><host ip="203.0.113.10">https://shop.test</host>'
            '<path><![CDATA[/login]]></path><location><![CDATA[/login [q URL parameter]]]></location>'
            f'<severity>High</severity><confidence>Firm</confidence><issueDetail>{body}</issueDetail>{items}'
            '</issue></issues>').encode()


def _nuclei(**extra):
    item = {'template-id': 'cookie-leak', 'info': {'name': 'Cookie leak', 'severity': 'medium'},
            'matched-at': 'https://shop.test/login'}
    item.update(extra)
    return json.dumps([item]).encode()


def _gitlab(evidence):
    return json.dumps({'version': '15.0.7', 'vulnerabilities': [{
        'id': '1', 'name': 'Session in URL', 'description': 'd', 'severity': 'Medium',
        'identifiers': [{'type': 'ZAProxy_PluginId', 'name': 'x', 'value': '3', 'url': 'https://x.test/3'}],
        'evidence': evidence,
        'location': {'hostname': 'https://shop.test', 'method': 'GET', 'path': '/a', 'param': 'q'}}]}).encode()


def _assert_masked(test, text):
    test.assertIsInstance(text, str)
    test.assertNotIn(CANARY, text)
    test.assertNotIn(JWT[:30], text)
    test.assertNotIn(KEY, text)


class BurpTests(unittest.TestCase):
    def test_a_base64_request_and_response_are_decoded_masked_and_kept_headers_first(self):
        finding = _parse('Burp Scan', _burp((REQUEST, RESPONSE))).findings[0]
        request, response = finding.dast_evidence['request'], finding.dast_evidence['response']
        self.assertTrue(request.startswith(f'POST /login?next=/home&token={MASK} HTTP/1.1\nHost: shop.test\n'))
        self.assertIn(f'Cookie: sid={MASK}; theme={MASK}', request)
        self.assertIn(f'Authorization: Bearer {MASK}', request)
        self.assertIn(f'X-Api-Key: {MASK}', request)
        self.assertTrue(request.endswith(f'\n\npassword={MASK}&user=alice'), request)
        self.assertTrue(response.startswith('HTTP/1.1 200 OK\n'))
        self.assertIn(f'Set-Cookie: sid={MASK}; Path=/; HttpOnly', response)
        self.assertIn(f'name="csrf_token" value="{MASK}"', response)
        for text in (request, response):
            _assert_masked(self, text)
            self.assertNotIn('\r', text)

    def test_the_first_request_response_pair_is_the_one_kept(self):
        finding = _parse('Burp Scan', _burp(('GET /first HTTP/1.1', 'HTTP/1.1 200 OK'),
                                            ('GET /second HTTP/1.1', 'HTTP/1.1 500 X'))).findings[0]
        self.assertEqual(finding.dast_evidence['request'], 'GET /first HTTP/1.1')
        self.assertEqual(finding.dast_evidence['response'], 'HTTP/1.1 200 OK')

    def test_an_element_without_the_base64_flag_is_plain_text_and_a_bad_base64_value_is_absent(self):
        plain = _burp(('x', 'y')).replace(_b64('x').encode(), b'GET /plain HTTP/1.1').replace(
            b'base64="true" method', b'method')
        evidence = _parse('Burp Scan', plain).findings[0].dast_evidence
        self.assertEqual(evidence['request'], 'GET /plain HTTP/1.1')
        broken = _burp(('x', 'y')).replace(_b64('x').encode(), b'!!! not base64 !!!')
        evidence = _parse('Burp Scan', broken).findings[0].dast_evidence
        self.assertNotIn('request', evidence)
        self.assertEqual(evidence['response'], 'y')

    def test_a_binary_body_stays_text(self):
        binary = b'HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\x01\x02\xff\xfe\x1b[31mred\x7f'
        response = _parse('Burp Scan', _burp(('GET / HTTP/1.1', binary))).findings[0].dast_evidence['response']
        self.assertTrue(response.startswith('HTTP/1.1 200 OK\nContent-Type: image/png\n\n'))
        self.assertIn('�', response)
        self.assertEqual([c for c in response if ord(c) < 32 and c not in '\n\t'], [])
        self.assertNotIn('\x7f', response)

    def test_no_request_response_element_means_no_key(self):
        payload = _burp(('x', 'y'))
        start, end = payload.index(b'<requestresponse>'), payload.index(b'</requestresponse>') + 18
        evidence = _parse('Burp Scan', payload[:start] + payload[end:]).findings[0].dast_evidence
        self.assertNotIn('request', evidence)
        self.assertNotIn('response', evidence)

    def test_the_real_report_keeps_a_request_and_a_response_for_every_finding(self):
        key, name = 'Burp Scan', 'real-defectdojo-seven-findings.xml'
        findings = _predefined_parsers()[key].parse_report(fx.open_fixture(key, name), name).findings
        self.assertTrue(findings)
        for finding in findings:
            self.assertRegex(finding.dast_evidence['request'], r'^[A-Z]+ /')
            self.assertTrue(finding.dast_evidence['response'].startswith('HTTP/'))
            self.assertLessEqual(len(finding.dast_evidence['response']), dx.EXCHANGE_LIMIT)


class BoundTests(unittest.TestCase):
    def test_a_long_response_is_cut_to_the_limit_after_masking_headers_first(self):
        response = 'HTTP/1.1 200 OK\r\nServer: test\r\n\r\n' + ('<p>row</p>\n' * 5000)
        stored = _parse('Burp Scan', _burp(('GET / HTTP/1.1', response))).findings[0].dast_evidence['response']
        self.assertEqual(len(stored), dx.EXCHANGE_LIMIT)
        self.assertTrue(stored.startswith('HTTP/1.1 200 OK\nServer: test\n\n<p>row</p>'))
        self.assertTrue(stored.endswith(dx.TRUNCATED))

    def test_a_secret_on_the_cut_is_masked_before_the_cut_never_half_of_it(self):
        """The unmasked value would straddle character 8 000 for some offset in this range."""
        for offset in range(dx.EXCHANGE_LIMIT - 60, dx.EXCHANGE_LIMIT + 5):
            body = 'a' * offset + f'&token={CANARY}-tail {JWT} Cookie: sid={CANARY}'
            raw = 'HTTP/1.1 200 OK\n\n' + body
            stored = _parse('Burp Scan', _burp(('GET / HTTP/1.1', raw))).findings[0].dast_evidence['response']
            with self.subTest(offset=offset):
                self.assertLessEqual(len(stored), dx.EXCHANGE_LIMIT)
                self.assertNotIn('canary', stored)
                self.assertNotIn('eyJ', stored)

    def test_the_cut_text_is_idempotent_under_the_mask(self):
        stored = mask_exchange('HTTP/1.1 200 OK\n\n' + 'x' * 30000)
        self.assertEqual(mask_exchange(stored), stored)
        self.assertLessEqual(len(stored), dx.EXCHANGE_LIMIT)

    def test_a_text_at_the_limit_is_not_marked_truncated(self):
        text = 'a' * dx.EXCHANGE_LIMIT
        self.assertEqual(dx.bound_exchange(text), text)
        self.assertEqual(len(dx.bound_exchange(text + 'b')), dx.EXCHANGE_LIMIT)

    def test_a_huge_raw_text_is_cut_before_masking_on_a_boundary(self):
        text = dx.exchange_text('HTTP/1.1 200 OK\n\n' + 'word ' * 100000)
        self.assertLessEqual(len(text), dx.RAW_LIMIT)
        self.assertTrue(text.endswith('word'))
        self.assertEqual(dx.exchange_text(None), '')
        self.assertEqual(dx.exchange_text({'a': 1}), '')
        self.assertEqual(dx.base64_text('%%%%'), '')

    def test_mask_dast_findings_masks_and_bounds_a_finding_built_by_hand(self):
        finding = types.SimpleNamespace(
            description='', mitigation='', steps_to_reproduce='', refs='', file_path='',
            dast_evidence={'request': f'GET / HTTP/1.1\nCookie: sid={CANARY}\n\n' + 'x' * 20000,
                           'response': f'HTTP/1.1 200 OK\nSet-Cookie: sid={CANARY}', 'uri': 'https://shop.test/'})
        mask_dast_findings([finding])
        self.assertNotIn(CANARY, json.dumps(finding.dast_evidence))
        self.assertLessEqual(len(finding.dast_evidence['request']), dx.EXCHANGE_LIMIT)
        self.assertEqual(finding.dast_evidence['response'], f'HTTP/1.1 200 OK\nSet-Cookie: sid={MASK}')


class NucleiTests(unittest.TestCase):
    def test_request_and_response_are_kept_and_masked(self):
        finding = _parse('Nuclei Scan', _nuclei(request=REQUEST, response=RESPONSE), 'n.json').findings[0]
        evidence = finding.dast_evidence
        self.assertIn(f'Cookie: sid={MASK}; theme={MASK}', evidence['request'])
        self.assertTrue(evidence['request'].endswith(f'password={MASK}&user=alice'))
        self.assertIn(f'Set-Cookie: sid={MASK}; Path=/; HttpOnly', evidence['response'])
        for text in (evidence['request'], evidence['response']):
            _assert_masked(self, text)

    def test_a_report_without_them_has_no_key_and_a_non_text_value_is_ignored(self):
        evidence = _parse('Nuclei Scan', _nuclei(), 'n.json').findings[0].dast_evidence
        self.assertNotIn('request', evidence)
        self.assertNotIn('response', evidence)
        evidence = _parse('Nuclei Scan', _nuclei(request={'a': 1}, response=['x']), 'n.json').findings[0].dast_evidence
        self.assertNotIn('request', evidence)
        self.assertNotIn('response', evidence)

    def test_the_real_reports_still_parse_and_every_stored_text_is_bounded(self):
        for name in ('real-defectdojo-many-findings.json', 'real-defectdojo-multiple-v3.json'):
            findings = _predefined_parsers()['Nuclei Scan'].parse_report(fx.open_fixture('Nuclei Scan', name),
                                                                        name).findings
            for finding in findings:
                for key in dx.EXCHANGE_KEYS:
                    self.assertLessEqual(len(finding.dast_evidence.get(key, '')), dx.EXCHANGE_LIMIT)


class GitLabAndZapTests(unittest.TestCase):
    def test_gitlab_writes_the_request_and_response_objects_as_http_text_masked(self):
        evidence = {'summary': 's',
                    'request': {'method': 'GET', 'url': f'https://shop.test/a?token={CANARY}',
                                'headers': [{'name': 'Authorization', 'value': f'Bearer {CANARY}'},
                                            {'name': 'Cookie', 'value': f'sid={CANARY}'},
                                            {'name': 'Accept', 'value': '*/*'}]},
                    'response': {'status_code': 200, 'reason_phrase': 'OK',
                                 'headers': [{'name': 'Set-Cookie', 'value': f'sid={CANARY}; Path=/'}]}}
        stored = _parse('GitLab DAST Report', _gitlab(evidence), 'g.json').findings[0].dast_evidence
        self.assertEqual(stored['request'], f'GET https://shop.test/a?token={MASK}\nAuthorization: Bearer {MASK}\n'
                                            f'Cookie: sid={MASK}\nAccept: */*')
        self.assertEqual(stored['response'], f'HTTP 200 OK\nSet-Cookie: sid={MASK}; Path=/')

    def test_an_object_with_no_header_and_no_body_adds_nothing(self):
        evidence = {'request': {'method': 'GET', 'url': 'https://shop.test/a', 'headers': []},
                    'response': {'status_code': 200, 'reason_phrase': 'OK', 'headers': []}}
        stored = _parse('GitLab DAST Report', _gitlab(evidence), 'g.json').findings[0].dast_evidence
        self.assertNotIn('request', stored)
        self.assertNotIn('response', stored)

    def test_a_body_is_kept_after_a_blank_line_and_a_string_is_kept_as_text(self):
        evidence = {'request': {'method': 'POST', 'url': 'https://shop.test/a', 'headers': [],
                                'body': f'password={CANARY}&x=1'},
                    'response': f'HTTP/1.1 403 Forbidden\r\nSet-Cookie: a={CANARY}'}
        stored = _parse('GitLab DAST Report', _gitlab(evidence), 'g.json').findings[0].dast_evidence
        self.assertEqual(stored['request'], f'POST https://shop.test/a\n\npassword={MASK}&x=1')
        self.assertEqual(stored['response'], f'HTTP/1.1 403 Forbidden\nSet-Cookie: a={MASK}')

    def test_the_real_report_keeps_headers_and_masks_nothing_it_should_not(self):
        key, name = 'GitLab DAST Report', 'real-defectdojo-gitlab-dast-many-vul-v15.json'
        findings = _predefined_parsers()[key].parse_report(fx.open_fixture(key, name), name).findings
        withs = [f for f in findings if 'request' in f.dast_evidence]
        self.assertTrue(withs)
        self.assertTrue(withs[0].dast_evidence['request'].startswith('GET http://api-server/v1/trees\nAccept: */*\n'))
        self.assertTrue(withs[0].dast_evidence['response'].startswith('HTTP 200 OK\n'))

    def test_zap_stores_neither_key(self):
        for name in ('findings.xml',):
            findings = _predefined_parsers()['ZAP Scan'].parse_report(fx.open_fixture('ZAP Scan', name), name).findings
            self.assertTrue(findings)
            for finding in findings:
                self.assertFalse(set(dx.EXCHANGE_KEYS) & set(finding.dast_evidence or {}))


class IdentityTests(unittest.TestCase):
    def test_request_and_response_move_no_identity_text_or_address(self):
        with_pair = _parse('Burp Scan', _burp((REQUEST, RESPONSE))).findings[0]
        payload = _burp(('x', 'y'))
        start, end = payload.index(b'<requestresponse>'), payload.index(b'</requestresponse>') + 18
        without = _parse('Burp Scan', payload[:start] + payload[end:]).findings[0]
        for field in ('unique_id_from_tool', 'title', 'severity', 'description', 'mitigation', 'refs', 'file_path',
                      'endpoint_param', 'cwe', 'tags'):
            self.assertEqual(getattr(with_pair, field), getattr(without, field), field)
        # `method` is the one other key that moves in this fixture: Burp reads it from the request element, which the
        # report without a pair does not have. It is evidence too (not in the uid), and the lock pins it separately.
        self.assertEqual({k: v for k, v in with_pair.dast_evidence.items() if k not in (*dx.EXCHANGE_KEYS, 'method')},
                         without.dast_evidence)

    def test_the_hash_of_every_scan_type_that_stores_them_is_its_uid_alone(self):
        from services.dedup_service import DedupService
        for key in ('Burp Scan', 'Nuclei Scan', 'GitLab DAST Report'):
            self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE[key], ['unique_id_from_tool'], key)


def _evidence_finding(**evidence):
    return {'title': 'SQL injection', 'severity': 'High', 'component_name': None, 'component_version': None,
            'file_path': 'https://shop.test/login?token=SECRET', 'line': None, 'description': 'Found.',
            'mitigation': 'Fix.', 'refs': '', 'dast_evidence': dict({'uri': 'https://shop.test/login?token=SECRET',
                                                                     'method': 'POST'}, **evidence)}


def _forms(finding):
    body = IssueBody.from_finding(finding, 41, 'https://dash.example.com', marker='secops-finding:41')
    return body, {'markdown': body.to_markdown(), 'adf': json.dumps(body.to_adf()), 'html': body.to_html(),
                  'wiki': body.to_wiki()}


class IssueBodyTests(unittest.TestCase):
    def test_the_body_gets_one_request_line_and_none_of_the_text(self):
        stored = mask_exchange(REQUEST)
        body, forms = _forms(_evidence_finding(request=stored, response=mask_exchange(RESPONSE)))
        lines = body.dast.split('\n')
        self.assertEqual(lines[:3], ['Method: POST', 'URL: https://shop.test/login', 'Request: POST /login'])
        self.assertEqual(len([line for line in lines if line.startswith('Request')]), 1)
        for form, text in forms.items():
            with self.subTest(form=form):
                self.assertIn('Request: POST /login', text)
                for leak in ('Cookie', 'Host: shop.test', 'theme', 'HttpOnly', 'Set-Cookie', 'password', 'csrf',
                             'next=/home', 'text/html'):
                    self.assertNotIn(leak, text)

    def test_a_finding_without_a_stored_request_is_unchanged(self):
        body, _ = _forms(_evidence_finding(response='HTTP/1.1 200 OK'))
        self.assertEqual(body.dast, 'Method: POST\nURL: https://shop.test/login')

    def test_the_request_line_forms(self):
        for request, expected in (('GET /a/b?x=1#f HTTP/1.1\nHost: x', ('GET', '/a/b')),
                                  ('GET https://user:pw@shop.test/a?x=1', ('GET', '/a')),
                                  ('GET http://shop.test', ('GET', '/')),
                                  ('DELETE /x', ('DELETE', '/x')),
                                  ('OPTIONS * HTTP/1.1', ('', '')), ('get /lower', ('', '')),
                                  ('HTTP/1.1 200 OK', ('', '')), ('GET', ('', '')), ('', ('', '')), (None, ('', '')),
                                  ('GET /a;jsessionid=abc', ('GET', '/a;jsessionid=abc'))):
            with self.subTest(request=request):
                self.assertEqual(dx.request_line(request), expected)

    def test_a_secret_in_the_path_of_a_row_stored_before_the_mask_is_masked_again(self):
        body, _ = _forms(_evidence_finding(request=f'GET /a;jsessionid={CANARY} HTTP/1.1'))
        self.assertIn(f'Request: GET /a;jsessionid={MASK}', body.dast)
        self.assertNotIn(CANARY, body.dast)

    def test_the_render_module_reads_the_request_key_once_for_its_first_line(self):
        source = open(render.__file__, encoding='utf-8').read()
        self.assertEqual(source.count("evidence.get('request')"), 1)


class FindingPageTemplateTests(unittest.TestCase):
    """The block is in `templates/finding.html`; rendering that page needs a database, so the source is checked."""

    @classmethod
    def setUpClass(cls):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'templates', 'finding.html')
        with open(path, encoding='utf-8') as handle:
            source = handle.read()
        start = source.index('data-dast-exchange')
        cls.block = source[source.rindex('<details', 0, start):source.index('</details>', start) + 10]

    def test_the_block_is_closed_by_default_labelled_and_translated(self):
        self.assertTrue(self.block.startswith('<details data-dast-exchange>'))
        self.assertNotIn(' open', self.block.split('>', 1)[0])
        self.assertIn("{{ _('Request / Response') }}", self.block)
        self.assertIn("{{ _('Request') }}", self.block)
        self.assertIn("{{ _('Response') }}", self.block)

    def test_the_text_is_escaped_preformatted_with_no_link_no_hex_no_inline_js(self):
        self.assertIn("{{ de.get('request') }}</pre>", self.block)
        self.assertIn("{{ de.get('response') }}</pre>", self.block)
        for banned in ('|safe', '|sanitize', '<a ', 'href', '#', 'onclick', '<script', 'markdown'):
            self.assertNotIn(banned, self.block.replace('{#', '').replace('#}', ''), banned)

    def test_the_block_is_shown_for_a_finding_that_has_only_a_request_or_response(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'templates', 'finding.html')
        with open(path, encoding='utf-8') as handle:
            source = handle.read()
        self.assertIn("de.get('otherinfo') or de.get('request') or de.get('response')) %}", source)


if __name__ == '__main__':
    unittest.main()
