"""DAST-11: secrets in DAST evidence are masked when the report is parsed.

Plan: internal plan DAST-REVIEW-1 (DAST-11, owner answer Q5 a: mask at parse, keep the evidence for the finding's
life). No database: every test here parses a report or masks a string.

- the helper (`services/parsers/dast_evidence_mask.py`): each header kind, each parameter kind, bearer and basic
  tokens, JWTs, published token prefixes, URL logins, JSON members and form fields; idempotent; text with none of them
  is left alone;
- every DAST parser (ZAP, Burp, Nuclei, GitLab DAST, Nessus, OpenVAS) masks what it stores, and none of them moves a
  finding's identity: over every DAST fixture, masked and unmasked parses differ only in the masked text fields;
- a guard: every built-in parser module that writes `dast_evidence` calls `mask_dast_findings`.
"""
import copy
import dataclasses
import inspect
import io
import json
import os
import re
import sys
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

import defusedxml.ElementTree as DET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import _predefined_parsers, parser_module  # noqa: E402
from services.parsers import dast_evidence_mask as dm  # noqa: E402
from services.parsers.dast_evidence_mask import (MASK, MASKED_FIELDS, SECRET_HEADERS, SECRET_PARAM_NAMES,  # noqa: E402
                                                 is_secret_name, mask_dast_findings, mask_text, mask_value)
from tests import parser_fixtures as fx  # noqa: E402

CANARY = 'canary-secret-9f3a'
JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk'

#: Registry key -> the module that parses it, for the six parsers that write `dast_evidence`.
DAST_KEYS = ('ZAP Scan', 'Burp Scan', 'Nuclei Scan', 'GitLab DAST Report', 'Tenable Scan', 'OpenVAS Parser')


def _masking_off():
    """Patch every DAST parser module's reference to the mask, so a report parses as it did before DAST-11."""
    import importlib
    patches = []
    for key in DAST_KEYS:
        module = importlib.import_module(parser_module(key))
        patches.append(mock.patch.object(module, 'mask_dast_findings', lambda findings: findings))
    return patches


class _Off:
    def __enter__(self):
        self.patches = _masking_off()
        for patch in self.patches:
            patch.start()

    def __exit__(self, *exc):
        for patch in self.patches:
            patch.stop()


def _strings(finding):
    """Every stored text of a finding that the mask reads."""
    out = [getattr(finding, field) for field in MASKED_FIELDS]
    out += list(_walk(finding.dast_evidence))
    return [text for text in out if text]


def _walk(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)


class MaskTextTests(unittest.TestCase):
    def test_every_secret_header_is_masked_case_insensitively_and_keeps_its_name(self):
        for name in SECRET_HEADERS:
            for spelled in (name, name.upper(), name.title()):
                with self.subTest(header=spelled):
                    if name in ('cookie', 'set-cookie'):
                        self.assertEqual(mask_text(f'{spelled}: sid={CANARY}'), f'{spelled}: sid={MASK}')
                    else:
                        self.assertEqual(mask_text(f'{spelled}: {CANARY}'), f'{spelled}: {MASK}')

    def test_a_header_inside_a_longer_text_is_masked_to_the_end_of_its_line_only(self):
        text = f'GET /a HTTP/1.1\r\nHost: shop.test\r\nX-Api-Key: {CANARY}\r\nAccept: */*\r\n'
        self.assertEqual(mask_text(text),
                         f'GET /a HTTP/1.1\r\nHost: shop.test\r\nX-Api-Key: {MASK}\r\nAccept: */*\r\n')

    def test_a_header_line_named_like_a_secret_is_masked_though_it_is_not_in_the_list(self):
        self.assertEqual(mask_text(f'accept: */*\n    sessionId: "{CANARY}"\nX-Refresh-Token: {CANARY}\nx-api-version: 2'),
                         f'accept: */*\n    sessionId: "{MASK}"\nX-Refresh-Token: {MASK}\nx-api-version: 2')
        # Only at the start of a line, and never `Code:`: elsewhere it is prose.
        for text in ('Code: 404', 'the session: expired', 'Request-Context: appId=cid-v1:abc'):
            self.assertEqual(mask_text(text), text)

    def test_a_json_header_member_is_masked(self):
        text = json.dumps({'Authorization': f'Bearer {CANARY}-xyz', 'Accept': 'text/html', 'X-Auth-Token': CANARY})
        masked = json.loads(mask_text(text))
        self.assertEqual(masked, {'Authorization': f'Bearer {MASK}', 'Accept': 'text/html', 'X-Auth-Token': MASK})

    def test_authorization_keeps_its_scheme(self):
        self.assertEqual(mask_text(f'Authorization: Bearer {CANARY}'), f'Authorization: Bearer {MASK}')
        self.assertEqual(mask_text('Authorization: Basic dXNlcjpwYXNzd29yZA=='), f'Authorization: Basic {MASK}')
        self.assertEqual(mask_text(f'Proxy-Authorization: Digest username="a", response="{CANARY}"'),
                         f'Proxy-Authorization: Digest {MASK}')
        self.assertEqual(mask_text(f'Authorization: {CANARY}'), f'Authorization: {MASK}')
        self.assertEqual(mask_text('Authorization: Bearer'), 'Authorization: Bearer')

    def test_a_single_word_header_value_stops_at_its_word(self):
        # Prose after a header name, and the closing quote of a curl command, are not part of the value.
        self.assertEqual(mask_text(f'sent Authorization: Bearer {CANARY} and was refused'),
                         f'sent Authorization: Bearer {MASK} and was refused')
        self.assertEqual(mask_text(f"curl -H 'X-Api-Key: {CANARY}' 'https://shop.test/'"),
                         f"curl -H 'X-Api-Key: {MASK}' 'https://shop.test/'")
        self.assertEqual(mask_text(f"curl -H 'Cookie: a={CANARY}; b=2' 'https://shop.test/'"),
                         f"curl -H 'Cookie: a={MASK}; b={MASK}' 'https://shop.test/'")

    def test_cookie_headers_keep_cookie_names_and_attributes(self):
        self.assertEqual(mask_text(f'Cookie: sid={CANARY}; theme=dark'), f'Cookie: sid={MASK}; theme={MASK}')
        self.assertEqual(mask_text(f'Set-Cookie: sid={CANARY}; Path=/; HttpOnly; SameSite=None; Secure'),
                         f'Set-Cookie: sid={MASK}; Path=/; HttpOnly; SameSite=None; Secure')
        self.assertEqual(mask_text(f'set-cookie: ARRAffinity={CANARY};Path=/;HttpOnly;Domain=x.test'),
                         f'set-cookie: ARRAffinity={MASK};Path=/;HttpOnly;Domain=x.test')

    def test_a_cookie_header_with_no_value_is_left_as_it_is(self):
        # ZAP's evidence for "Cookie No HttpOnly Flag" is `Set-Cookie: JSESSIONID`: a name, no value.
        for text in ('Set-Cookie: JSESSIONID', 'Cookie:', 'Cookie: '):
            with self.subTest(text=text):
                self.assertEqual(mask_text(text), text)

    def test_bearer_and_basic_tokens_anywhere(self):
        self.assertEqual(mask_text(f'the client sent Bearer {CANARY} and was refused'),
                         f'the client sent Bearer {MASK} and was refused')
        self.assertEqual(mask_text('sent basic YWRtaW46cGFzc3dvcmQ= here'), f'sent basic {MASK} here')

    def test_prose_after_bearer_or_basic_is_not_a_token(self):
        for text in ('Basic authentication is weak', 'Bearer tokens are sent in a header', 'HTTP Basic Auth over HTTP'):
            with self.subTest(text=text):
                self.assertEqual(mask_text(text), text)

    def test_every_secret_parameter_name_is_masked_in_a_query_and_a_form(self):
        names = sorted(SECRET_PARAM_NAMES) + ['access_token', 'refresh_token', 'api_key', 'API-KEY', 'user_password',
                                              'otuToken', 'clientSecret', 'session_id', 'user[password]']
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(is_secret_name(name))
                self.assertEqual(mask_text(f'https://shop.test/a?x=1&{name}={CANARY}&y=2'),
                                 f'https://shop.test/a?x=1&{name}={MASK}&y=2')
                self.assertEqual(mask_text(f'{name}={CANARY}&y=2'), f'{name}={MASK}&y=2')

    def test_the_first_query_parameter_a_fragment_and_a_path_parameter(self):
        self.assertEqual(mask_text(f'/cb?code={CANARY}#access_token={CANARY}'),
                         f'/cb?code={MASK}#access_token={MASK}')
        self.assertEqual(mask_text(f'https://shop.test/app;jsessionid={CANARY}?a=1'),
                         f'https://shop.test/app;jsessionid={MASK}?a=1')

    def test_a_name_that_only_contains_a_secret_word_is_not_a_secret_name(self):
        for name in ('encode', 'country_code_x', 'inside', 'sidebar', 'passwordless_code', 'user', 'q', 'id', 'page',
                     'addToSession'):
            with self.subTest(name=name):
                self.assertFalse(is_secret_name(name), name)
                self.assertEqual(mask_text(f'https://shop.test/?{name}=abc'), f'https://shop.test/?{name}=abc')

    def test_bare_name_value_lines_in_prose_are_not_parameters(self):
        text = 'userParam=user_identifier\n userValue=string\n passwordParam=passwordless_code'
        self.assertEqual(mask_text(text), text)

    def test_a_jwt_anywhere_including_one_without_a_signature_or_cut_short(self):
        self.assertEqual(mask_text(f'<p>token: {JWT}</p>'), f'<p>token: {MASK}</p>')
        self.assertEqual(mask_text(f'{{"a": "{JWT}"}}'), f'{{"a": "{MASK}"}}')
        header_and_payload = JWT.rsplit('.', 1)[0] + '.'
        self.assertEqual(mask_text(f'x {header_and_payload} y'), f'x {MASK} y')
        self.assertEqual(mask_text(f'x {JWT[:40]} y'), f'x {MASK} y')

    def test_published_token_prefixes(self):
        for token in ('glpat-abcdefghij0123456789', 'ghp_abcdefghij0123456789', 'AKIAABCDEFGHIJKLMNOP',
                      'github_pat_11ABCDEFG0123456789_abcdefghij', 'sec_live_abcdefghijklmnop',
                      'npm_' + 'a1' * 20, 'xoxb-1234567890-abcdefghij', 'sk_live_abcdefghij0123'):
            with self.subTest(token=token):
                self.assertEqual(mask_text(f'found {token} in the page'), f'found {MASK} in the page')

    def test_a_login_in_a_url(self):
        self.assertEqual(mask_text('https://admin:hunter2@shop.test/a?q=1'), f'https://{MASK}@shop.test/a?q=1')
        self.assertEqual(mask_text('https://shop.test/a/@user?q=a@b.test'), 'https://shop.test/a/@user?q=a@b.test')

    def test_a_json_member_and_a_hidden_form_field_with_a_secret_name(self):
        self.assertEqual(mask_text(f'{{"password": "{CANARY}", "user": "bob"}}'),
                         f'{{"password": "{MASK}", "user": "bob"}}')
        self.assertEqual(mask_text(f'<input type="hidden" name="csrf_token" value="{CANARY}">'),
                         f'<input type="hidden" name="csrf_token" value="{MASK}">')
        plain = '<input type="text" name="q" value="shoes">'
        self.assertEqual(mask_text(plain), plain)

    def test_text_with_no_secret_shape_is_returned_unchanged(self):
        for text in ('', 'GET /a HTTP/1.1', '<p>Missing Anti-clickjacking Header</p>', 'Server: nginx/1.25',
                     'https://shop.test/a?x=1&y=2#top', "' OR 1=1 --", 'Content-Security-Policy: default-src none',
                     'X-Frame-Options: DENY', 'Set-Cookie: JSESSIONID', 'password', 'Authorization'):
            with self.subTest(text=text):
                self.assertEqual(mask_text(text), text)

    def test_masking_is_idempotent(self):
        text = (f'Authorization: Bearer {CANARY}\nCookie: a={CANARY}; b=2\nSet-Cookie: s={CANARY}; Path=/\n'
                f'GET /x?token={CANARY}&q=1#code={CANARY} {JWT} https://u:p@h/ {{"secret": "{CANARY}"}} '
                f'<input name="password" value="{CANARY}"> glpat-abcdefghij0123456789 Bearer {CANARY}')
        once = mask_text(text)
        self.assertNotIn(CANARY, once)
        self.assertEqual(mask_text(once), once)

    def test_a_value_that_is_not_text_is_returned_as_it_is(self):
        for value in (None, 5, 1.5, True, b'x'):
            self.assertEqual(mask_text(value), value)
        self.assertEqual(mask_value({'a': [f'token={CANARY}', 3], 'b': {'c': f'Cookie: x={CANARY}'}, 'n': None}),
                         {'a': [f'token={MASK}', 3], 'b': {'c': f'Cookie: x={MASK}'}, 'n': None})

    def test_long_hostile_text_is_masked_in_bounded_time(self):
        import time
        started = time.monotonic()
        for text in ('?' * 50000, '&a' * 25000, ';=' * 25000, 'Cookie: ' + 'a=' * 25000, '<input ' * 5000,
                     'eyJ' + 'a' * 50000, 'Bearer ' + 'a' * 50000, '"a": ' * 10000):
            mask_text(text)
        self.assertLess(time.monotonic() - started, 5)


def _zap_report(instance_xml, site='https://shop.test', otherinfo=''):
    return (f'<?xml version="1.0"?><OWASPZAPReport version="2.16.1"><site name="{site}"><alerts><alertitem>'
            '<pluginid>10054</pluginid><alertRef>10054</alertRef><alert>Cookie without SameSite Attribute</alert>'
            '<riskcode>1</riskcode><confidence>2</confidence><riskdesc>Low (Medium)</riskdesc><desc>Observed.</desc>'
            f'<solution>Fix it.</solution><reference></reference><cweid>1275</cweid><otherinfo>{otherinfo}</otherinfo>'
            f'<instances>{instance_xml}</instances></alertitem></alerts></site></OWASPZAPReport>').encode()


def _parse(key, payload, name='report'):
    return _predefined_parsers()[key].parse_report(io.BytesIO(payload), name)


class ZapMaskingTests(unittest.TestCase):
    def test_evidence_attack_otherinfo_uri_and_context_are_masked(self):
        instance = (f'<instance><uri>https://shop.test/cb?code={CANARY}&amp;lang=en</uri><method>POST</method>'
                    f'<param>code</param><attack>password={CANARY}&amp;user=bob</attack>'
                    f'<evidence>Set-Cookie: sid={CANARY}; Path=/; HttpOnly</evidence></instance>')
        otherinfo = f'Authorization: Bearer {CANARY}\nbody: {JWT}\nsee /x?api_key={CANARY}'
        result = _parse('ZAP Scan', _zap_report(instance, otherinfo=otherinfo))
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        evidence = finding.dast_evidence
        self.assertEqual(evidence['uri'], f'https://shop.test/cb?code={MASK}&lang=en')
        self.assertEqual(finding.file_path, f'https://shop.test/cb?code={MASK}&lang=en')
        self.assertEqual(evidence['attack'], f'password={MASK}&user=bob')
        self.assertEqual(evidence['evidence'], f'Set-Cookie: sid={MASK}; Path=/; HttpOnly')
        self.assertEqual(evidence['otherinfo'],
                         f'Authorization: Bearer {MASK}\nbody: {MASK}\nsee /x?api_key={MASK}')
        self.assertIn(f'URI: https://shop.test/cb?code={MASK}&lang=en', finding.description)
        # What names the parameter stays: the name is identity and a reader's only clue.
        self.assertEqual(evidence['param'], 'code')
        self.assertEqual(finding.endpoint_param, 'code')
        for text in _strings(finding):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(JWT[:30], text)

    def test_a_collapsed_finding_lists_masked_evidence_values(self):
        one = (f'<instance><uri>https://shop.test/a</uri><method>GET</method><param>h</param><attack></attack>'
               f'<evidence>Set-Cookie: sid={CANARY}-one; Path=/</evidence></instance>')
        two = one.replace('-one', '-two')
        finding = _parse('ZAP Scan', _zap_report(one + two)).findings[0]
        self.assertIn('2 instances', finding.description)
        self.assertNotIn(CANARY, finding.description)
        self.assertIn(f'Set-Cookie: sid={MASK}; Path=/', finding.description)

    def test_the_2_16_1_report_with_request_and_response_headers_keeps_none_of_their_values(self):
        """The fixture carries <requestheader>/<responseheader>. Move each instance's headers into the fields the
        parser stores (attack, evidence) and put a canary where the fixture's redaction stands: no stored text may
        carry it, and the header names stay."""
        raw = fx.read_fixture('ZAP Scan', 'real-defectdojo-zap-2.16.1-with-req-resp.xml').decode()
        # The fixture's own redaction stands where each header's value was; a canary replaces it on the lines of the
        # credential headers only, so the others (`x-api-version`, `X-Correlation-Id`) are not secrets to find.
        lines = []
        for line in raw.splitlines():
            if re.match(r'(?i)\s*(authorization|set-cookie|cookie|sessionid)\s*:', line):
                line = line.replace('[REDACTED]', CANARY)
            lines.append(line)
        root = DET.fromstring('\n'.join(lines))
        moved = 0
        for instance in root.iter('instance'):
            request, response = instance.find('requestheader'), instance.find('responseheader')
            if request is None or response is None:
                continue
            for tag, source in (('attack', request), ('evidence', response)):
                target = instance.find(tag)
                if target is None:
                    target = ET.SubElement(instance, tag)
                target.text = (source.text or '').strip()
            moved += 1
        self.assertGreater(moved, 0)
        payload = ET.tostring(root)
        self.assertIn(CANARY.encode(), payload)
        findings = _parse('ZAP Scan', payload).findings
        self.assertGreater(len(findings), 0)
        joined = '\n'.join('\n'.join(_strings(f)) for f in findings)
        self.assertNotIn(CANARY, joined)
        self.assertRegex(joined, r'(?i)authorization: Bearer \[masked\]')
        self.assertRegex(joined, r'Set-Cookie: TiPMix=\[masked\]; path=/; HttpOnly')
        self.assertIn('Set-Cookie: x-ms-routing-name=[masked]; path=/', joined)
        self.assertIn('ARRAffinity=[masked];Path=/;HttpOnly;Secure', joined)
        self.assertIn('sessionId: "[masked]"', joined)

    def test_the_real_report_query_values_are_masked_and_the_path_kept(self):
        findings = _parse('ZAP Scan', fx.read_fixture('ZAP Scan', 'real-defectdojo-zap-2.16.1-with-req-resp.xml'),
                          'r.xml').findings
        paths = {f.file_path for f in findings if 'getPrefillOtuTokenData' in f.file_path}
        self.assertEqual(paths, {f'https://example-domain.com/cpapi/api/redirect/getPrefillOtuTokenData'
                                 f'?otuToken={MASK}&clearCache=true'})
        for finding in findings:
            self.assertNotIn('otuToken=otuToken', '\n'.join(_strings(finding)))


class OtherParsersMaskingTests(unittest.TestCase):
    def test_burp_masks_the_issue_detail(self):
        detail = (f'The request carried Authorization: Bearer {CANARY} and {JWT}. See '
                  f'https://shop.test/search?access_token={CANARY}&amp;q=1.')
        payload = ('<?xml version="1.0"?><issues burpVersion="2024.8.4" exportTime="x"><issue>'
                   '<serialNumber>1</serialNumber><type>1049088</type><name>SQL injection</name>'
                   '<host ip="203.0.113.10">https://shop.test</host><path><![CDATA[/search?token=' + CANARY + ']]></path>'
                   '<location><![CDATA[/search [q URL parameter]]]></location><severity>High</severity>'
                   '<confidence>Firm</confidence>'
                   f'<issueDetail><![CDATA[{detail}]]></issueDetail></issue></issues>').encode()
        finding = _parse('Burp Scan', payload).findings[0]
        self.assertIn(f'Authorization: Bearer {MASK} and {MASK}. See', finding.description)
        self.assertIn(f'access_token={MASK}&amp;q=1.', finding.description)
        self.assertEqual(finding.endpoint_param, 'q URL parameter')
        for text in _strings(finding):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(JWT[:30], text)

    def test_nuclei_masks_the_matched_url_extracted_results_and_the_curl_command(self):
        item = {
            'template-id': 'token-leak', 'info': {'name': 'Token leak', 'severity': 'high'},
            'matched-at': f'https://shop.test/api/me?token={CANARY}&page=2',
            'extracted-results': [JWT, f'Bearer {CANARY}-xyz'],
            'curl-command': f"curl -H 'Authorization: Bearer {CANARY}' 'https://shop.test/api/me?api_key={CANARY}'",
            'request': f'GET /api/me?token={CANARY} HTTP/1.1\r\nCookie: sid={CANARY}\r\n\r\n',
        }
        finding = _parse('Nuclei Scan', json.dumps([item]).encode(), 'n.json').findings[0]
        self.assertEqual(finding.dast_evidence['uri'], f'https://shop.test/api/me?token={MASK}&page=2')
        self.assertEqual(finding.dast_evidence['evidence'], f'{MASK}\nBearer {MASK}')
        self.assertIn(f"curl -H 'Authorization: Bearer {MASK}' 'https://shop.test/api/me?api_key={MASK}'",
                      finding.steps_to_reproduce)
        self.assertIn(f"**Extracted:** {MASK}, Bearer {MASK}", finding.description)
        self.assertEqual(finding.file_path, 'https://shop.test/api/me')
        for text in _strings(finding):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(JWT[:30], text)

    def test_gitlab_dast_masks_the_url_and_the_evidence_summary(self):
        report = {'version': '15.0.7', 'vulnerabilities': [{
            'id': '1', 'name': 'Session in URL', 'description': 'd', 'severity': 'Medium',
            'identifiers': [{'type': 'ZAProxy_PluginId', 'name': 'x', 'value': '3', 'url': 'https://x.test/3'}],
            'evidence': {'summary': f'Set-Cookie: sid={CANARY}; Path=/',
                         'response': {'status_code': 200, 'reason_phrase': 'OK'}},
            'location': {'hostname': 'https://shop.test', 'method': 'GET', 'path': f'/a;jsessionid={CANARY}',
                         'param': 'jsessionid'}}]}
        finding = _parse('GitLab DAST Report', json.dumps(report).encode(), 'g.json').findings[0]
        self.assertEqual(finding.file_path, f'https://shop.test/a;jsessionid={MASK}')
        self.assertEqual(finding.dast_evidence['evidence'], f'Set-Cookie: sid={MASK}; Path=/')
        self.assertIn(f'jsessionid={MASK}', finding.description)
        for text in _strings(finding):
            self.assertNotIn(CANARY, text)

    def test_nessus_masks_plugin_output(self):
        raw = fx.read_fixture('Tenable Scan', 'findings.nessus').decode()
        self.assertIn('Nessus version : 10.8.3', raw)
        raw = raw.replace('Nessus version : 10.8.3',
                          f'Nessus version : 10.8.3\nSet-Cookie: sid={CANARY}; Path=/\nAuthorization: Bearer {CANARY}')
        findings = _parse('Tenable Scan', raw.encode(), 't.nessus').findings
        hit = [f for f in findings if 'Set-Cookie' in '\n'.join(_strings(f))]
        self.assertEqual(len(hit), 1)
        self.assertIn(f'Set-Cookie: sid={MASK}; Path=/', hit[0].dast_evidence['evidence'])
        self.assertIn(f'Authorization: Bearer {MASK}', hit[0].description)
        for text in _strings(hit[0]):
            self.assertNotIn(CANARY, text)

    def test_openvas_masks_the_result_text(self):
        raw = fx.read_fixture('OpenVAS Parser', 'findings.xml').decode()
        anchor = '<description>Installed version: 8.9p1'
        self.assertIn(anchor, raw)
        raw = raw.replace(anchor, f'<description>Cookie: sid={CANARY}\nInstalled version: 8.9p1', 1)
        findings = _parse('OpenVAS Parser', raw.encode(), 'o.xml').findings
        hit = [f for f in findings if 'Cookie:' in '\n'.join(_strings(f))]
        self.assertEqual(len(hit), 1)
        self.assertIn(f'Cookie: sid={MASK}', hit[0].dast_evidence['evidence'])
        for text in _strings(hit[0]):
            self.assertNotIn(CANARY, text)


def _dast_fixtures():
    for key in DAST_KEYS:
        for name in _listing(key):
            yield key, name


def _listing(key):
    for name in sorted(os.listdir(fx.fixture_dir(key))):
        path = os.path.join(fx.fixture_dir(key), name)
        if os.path.isfile(path) and not name.endswith(('.md', fx.EXPECTED_SUFFIX)):
            yield name


def _parse_fixture(key, name):
    return _predefined_parsers()[key].parse_report(fx.open_fixture(key, name), name)


class IdentityUnchangedTests(unittest.TestCase):
    def test_masking_changes_only_masked_text_fields_in_every_dast_fixture(self):
        """Over every DAST fixture: the same findings in the same order, the same identity and hash inputs, and only
        the text DAST-11 reads (`MASKED_FIELDS` and `dast_evidence`) may differ."""
        changed_any = 0
        checked = 0
        text_fields = set(MASKED_FIELDS) | {'dast_evidence'}
        for key, name in _dast_fixtures():
            with self.subTest(key=key, fixture=name):
                try:
                    with_mask = _parse_fixture(key, name)
                    with _Off():
                        without = _parse_fixture(key, name)
                except Exception as exc:  # a fixture that is a refusal case (invalid) is refused either way
                    with _Off():
                        with self.assertRaises(type(exc)):
                            _parse_fixture(key, name)
                    continue
                self.assertEqual(with_mask.format_valid, without.format_valid)
                self.assertEqual(with_mask.scan_complete, without.scan_complete)
                self.assertEqual(with_mask.diagnostics, without.diagnostics)
                self.assertEqual(len(with_mask.findings), len(without.findings))
                for masked, plain in zip(with_mask.findings, without.findings):
                    checked += 1
                    for field in dataclasses.fields(masked):
                        before, after = getattr(plain, field.name), getattr(masked, field.name)
                        if field.name not in text_fields:
                            self.assertEqual(after, before, field.name)
                        elif after != before:
                            changed_any += 1
                            # DAST-10: `dast_evidence.request`/`.response` are masked as an exchange and then cut.
                            self.assertEqual(mask_text(before) if isinstance(before, str)
                                             else dm.mask_evidence(before), after)
                    self.assertEqual(masked.unique_id_from_tool, plain.unique_id_from_tool)
        self.assertGreater(checked, 100)
        self.assertGreater(changed_any, 0, 'no DAST fixture carries a secret shape: the test would prove nothing')

    def test_the_hash_of_every_dast_scan_type_is_its_uid_alone(self):
        """So an unchanged uid is an unchanged hash: the mask cannot move a hash it is not an input of."""
        from services.dedup_service import DedupService
        for key in DAST_KEYS:
            self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE[key], ['unique_id_from_tool'], key)

    def test_masking_the_parser_output_again_changes_nothing(self):
        for key, name in _dast_fixtures():
            try:
                findings = _parse_fixture(key, name).findings
            except Exception:
                continue
            again = mask_dast_findings(copy.deepcopy(findings))
            with self.subTest(key=key, fixture=name):
                self.assertEqual(again, findings)


class EveryDastParserMasksTests(unittest.TestCase):
    def test_every_builtin_parser_that_writes_dast_evidence_calls_the_mask(self):
        """A new DAST parser has to call `mask_dast_findings` (the security rule "DAST evidence")."""
        modules = {}
        for key in _predefined_parsers():
            name = parser_module(key)
            modules.setdefault(name, key)
        writers = []
        for name, key in sorted(modules.items()):
            source = inspect.getsource(sys.modules.get(name) or __import__(name, fromlist=['x']))
            if 'dast_evidence' in source:
                writers.append(name)
                self.assertIn('mask_dast_findings(', source, f'{name} stores dast_evidence but never masks it')
        # Not vacuous: the six parsers this change covers, and the shared module that holds `_dast_evidence`.
        self.assertEqual(set(writers) - {'services.parsers.zap'}, {
            'services.parsers.burp', 'services.parsers.nuclei', 'services.parsers.gitlab',
            'services.parsers.nessus', 'services.parsers.openvas'})
        self.assertIn('services.parsers.zap', writers)

    def test_every_dast_tagged_fixture_parser_is_in_the_covered_list(self):
        for key, parser in _predefined_parsers().items():
            fixtures = list(_listing(key)) if os.path.isdir(fx.fixture_dir(key)) else []
            for name in fixtures:
                try:
                    findings = parser.parse_report(fx.open_fixture(key, name), name).findings
                except Exception:
                    continue
                if any('dast' in (f.tags or []) or f.dast_evidence for f in findings):
                    self.assertIn(parser_module(key), {parser_module(k) for k in DAST_KEYS},
                                  f'{key} writes DAST findings and is not covered by DAST-11')
                    break

    def test_the_constants_are_lists_of_lower_case_names(self):
        self.assertEqual(len(set(SECRET_HEADERS)), len(SECRET_HEADERS))
        self.assertEqual([h for h in SECRET_HEADERS if h != h.lower()], [])
        self.assertTrue({'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-api-key', 'api-key',
                         'x-auth-token'} <= set(SECRET_HEADERS))
        self.assertTrue({'token', 'access_token'.replace('_', ''), 'refreshtoken', 'apikey', 'password', 'passwd',
                         'secret', 'session', 'sid', 'jwt', 'code'} <= set(SECRET_PARAM_NAMES))
        self.assertEqual(dm.MASK, '[masked]')


if __name__ == '__main__':
    unittest.main()
