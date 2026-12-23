"""PARSE-14 part 3: the skeleton the AI step sends, and its redaction rules (plan §2, review 086), one by one.

Synthetic reports only (never `.examples/`). Every test asserts on what leaves the server: the raw value is absent
from the skeleton text, and the placeholder that replaced it is there. Rule 7 (the 24 KB cap) is pinned step by
step: fewer examples, then less depth, then no skeleton at all.
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import parser_builder_service as builder  # noqa: E402
from services import parser_builder_prompt as prompts  # noqa: E402


def sk_of(items, fmt='json', domain='acme-inc.example'):
    content = json.dumps({'findings': items}).encode() if fmt == 'json' else items
    return builder.skeleton(content, fmt, f'sample.{fmt}', internal_domain=domain)


class RuleOneSecretKeys(unittest.TestCase):

    def test_a_secret_key_shows_no_value_at_all(self):
        sk = sk_of([{'title': 'Weak', 'password': 'hunter2-very-secret', 'apiKey': 'k-12345',
                     'private_key': 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', 'authToken': 'zzz', 'sessionId': 'abc',
                     'Cookie': 'sid=1', 'credentials': 'u:p', 'pass': 'p4ss', 'db_pwd': 'p5ss'}])
        for raw in ('hunter2-very-secret', 'k-12345', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC', 'zzz', 'abc', 'sid=1', 'u:p',
                    'p4ss', 'p5ss'):
            self.assertNotIn(raw, sk.text)
        self.assertEqual(sk.text.count('<redacted>'), 9)
        self.assertEqual(sk.counts['secret_keys'], 9)
        self.assertIn('"title": string e.g. <string len=4>', sk.text)


class RuleTwoTextKeys(unittest.TestCase):

    def test_code_and_free_text_keys_show_their_length_only(self):
        snippet = 'cursor.execute("SELECT * FROM users WHERE id=" + uid)'
        sk = sk_of([{'title': 'SQLi', 'snippet': snippet, 'request': 'GET /admin HTTP/1.1', 'stackTrace': 'at x.y(z)',
                     'responseBody': '<html>secret page</html>'}])
        self.assertNotIn('SELECT', sk.text)
        self.assertNotIn('/admin', sk.text)
        self.assertNotIn('secret page', sk.text)
        self.assertIn(f'<text len={len(snippet)}>', sk.text)
        self.assertEqual(sk.counts['text_values'], 4)


class RuleThreeTypesNotValues(unittest.TestCase):
    """Review 086 P1-P5: safe by construction. A value is shown only under an example key and in a code's shape."""

    def test_codes_of_example_keys_are_kept(self):
        sk = sk_of([{'title': 'x', 'severity': 'CRITICAL', 'issue_confidence': 'HIGH', 'RuleID': 'B105',
                     'check_id': 'CKV_AWS_20', 'cwe': 'CWE-79', 'VulnerabilityID': 'CVE-2021-44228', 'cvss': 9.8,
                     'level': 3, 'type': 'sast', 'Status': 'open'}])
        for kept in ('"CRITICAL"', '"HIGH"', '"B105"', '"CKV_AWS_20"', '"CWE-79"', '"CVE-2021-44228"', 'e.g. 9.8',
                     'e.g. 3', '"sast"', '"open"'):
            self.assertIn(kept, sk.text)
        self.assertEqual(sk.counts['kept'], 10)

    def test_every_other_value_is_its_type(self):
        sk = sk_of([{'title': 'The quick brown fox', 'count': 3, 'ratio': 0.5, 'ok': True, 'none': None, 'empty': '',
                     'when': '2026-10-09T10:00:00Z', 'ref': '123e4567-e89b-12d3-a456-426614174000'}])
        self.assertNotIn('quick', sk.text)
        self.assertIn('"title": string e.g. <string len=19>', sk.text)
        self.assertIn('"count": number e.g. <int>', sk.text)
        self.assertIn('"ratio": number e.g. <float>', sk.text)
        self.assertIn('"ok": boolean e.g. true', sk.text)
        self.assertIn('e.g. ""', sk.text)
        self.assertIn('<date>', sk.text)
        self.assertIn('<uuid>', sk.text)

    def test_an_example_key_with_a_value_not_shaped_like_a_code_is_its_type(self):
        sk = sk_of([{'severity': 'Hunter2Hunter2Hunter2', 'type': 'api.customer.example', 'category': '/srv/app/x.py',
                     'rule_id': 'jane@customer.example', 'status': 'a' * 40, 'kind': 'Ab3dEf6hIj9kLm'}])
        for raw in ('Hunter2', 'customer', '/srv', 'jane', 'aaaa', 'Ab3dEf6hIj9kLm'):
            self.assertNotIn(raw, sk.text)
        self.assertNotIn('kept', sk.counts)

    def test_secret_shapes_never_leave_whatever_their_key(self):
        # P1: unquoted assignments, AWS keys, JWTs, PEM blocks and provider tokens; no list of shapes is involved.
        values = ['aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
                  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig', 'password=Hunter2Hunter2',
                  '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA', 'client_secret: abcd1234efgh',
                  'npm_abcdefghijklmnopqrstuvwxyz0123456789', 'sk_live_51Habcdefghijkl', 'glsa_abcdefghij_0123',
                  'found sk-or-v1-abcdefghijklmnopqrstuvwx1234 in config']
        sk = sk_of([{'Match': v, 'Secret': v, 'line': v, 'message': v} for v in values])
        for raw in ('wJalrXUtnFEMI', 'eyJhbGciOiJIUzI1NiJ9', 'Hunter2Hunter2', 'MIIEowIBAAKCAQEA', 'abcd1234efgh',
                    'npm_abcdef', 'sk_live_', 'glsa_', 'sk-or-v1'):
            self.assertNotIn(raw, sk.text)

    def test_a_secret_under_a_secret_parent_or_in_a_name_value_pair(self):
        # P2: the pair's value is not under an example key, so it is its type.
        content = json.dumps({'credentials': {'user': 'admin', 'pass': 'Sup3rS3cret!'},
                              'env': [{'name': 'DB_PASSWORD', 'value': 'Sup3rS3cretEnv!'}]}).encode()
        sk = builder.skeleton(content, 'json', 'k.json')
        for raw in ('Sup3rS3cret!', 'Sup3rS3cretEnv!', 'admin', 'DB_PASSWORD'):
            self.assertNotIn(raw, sk.text)
        xml = b'<config><property name="password" value="Pr0p-S3cret"/></config>'
        self.assertNotIn('Pr0p-S3cret', builder.skeleton(xml, 'xml', 'c.xml').text)


class RuleFourAddresses(unittest.TestCase):

    def test_urls_are_their_type(self):
        sk = sk_of([{'title': 'a', 'url': 'https://portal.customer.example:8443/admin/users?id=5'},
                    {'title': 'c', 'url': 'http://other.example/'}])
        self.assertNotIn('portal.customer.example', sk.text)
        self.assertNotIn('admin', sk.text)
        self.assertIn('"url": string e.g. <url>', sk.text)
        self.assertEqual(sk.counts['urls'], 2)

    def test_user_info_in_a_url_never_survives(self):
        # P5: a `/` in the password does not split the authority any more.
        sk = sk_of([{'title': 'a', 'url': 'https://deploy:Sup3rS3cret@git.customer.example/repo.git'},
                    {'title': 'b', 'url': 'https://deploy:p4ss/w0rd!@git.acme.example/org/repo'}])
        for raw in ('Sup3rS3cret', 'deploy', 'w0rd', 'p4ss', 'acme', 'customer'):
            self.assertNotIn(raw, sk.text)

    def test_ip_addresses_emails_and_hosts_under_any_key(self):
        # P4: a host is a host under any key, not only under host-named keys or the installation's domain.
        sk = sk_of([{'title': 'a', 'where': '10.20.30.40', 'contact': 'jane.doe@customer.example',
                     'node': 'db01.prod.corp', 'peer': 'fe80::1ff:fe23:4567:890a', 't2': 'api.acme.com',
                     'build': 'ci-7.acme-inc.example', 'version': '1.2.3'}])
        for raw in ('10.20.30.40', 'jane.doe', 'customer.example', 'db01', 'fe80::1ff', 'api.acme.com', 'ci-7',
                    '1.2.3'):
            self.assertNotIn(raw, sk.text)
        self.assertEqual(sk.counts['ip_addresses'], 2)
        self.assertEqual(sk.counts['emails'], 1)
        self.assertEqual(sk.counts['hosts'], 3)
        self.assertEqual(sk.hosts, 3)


class RuleFiveFilePaths(unittest.TestCase):

    def test_a_path_is_its_type_and_says_whether_it_has_a_line(self):
        sk = sk_of([{'title': 'a', 'file': '/home/ci/builds/customer-secret-project/src/main/App.java:42'},
                    {'title': 'b', 'file': 'C:\\Users\\jdoe\\work\\app\\Main.cs'},
                    {'title': 'c', 'file': '/Users/John Doe/work/x.py'}])
        for raw in ('customer-secret-project', 'jdoe', 'App.java', 'John Doe'):
            self.assertNotIn(raw, sk.text)
        self.assertIn('<path:line>', sk.text)
        self.assertIn('<path>', sk.text)
        self.assertEqual(sk.counts['paths'], 3)


class RuleSixExamples(unittest.TestCase):

    def test_at_most_three_distinct_examples_per_key(self):
        sk = sk_of([{'rule_id': f'R{i}', 'severity': 'HIGH'} for i in range(10)])
        self.assertIn('"R0", "R1", "R2"', sk.text)
        self.assertNotIn('"R3"', sk.text)
        self.assertIn('[object ×10]', sk.text)


class RuleEightKeys(unittest.TestCase):
    """Review 086 P3: keys, XML attribute names and CSV headers that are data are never sent."""

    def test_data_keys_are_merged_into_one_counted_line(self):
        content = json.dumps({'metrics': {'/home/jdoe/acme-secret-proj/app.py': {'loc': 1},
                                          '/home/jdoe/acme-secret-proj/b.py': {'loc': 2}, '_totals': {'loc': 3}},
                              'by': {'jane.doe@acme.com': 1}, 'hosts': {'srv01.acme.com': {'open': 2}},
                              'x' * 80: 1}).encode()
        sk = builder.skeleton(content, 'json', 'm.json')
        for raw in ('jdoe', 'acme', 'jane.doe', 'srv01', 'x' * 80):
            self.assertNotIn(raw, sk.text)
        self.assertIn('<path> ×2: {', sk.text)
        self.assertIn('"_totals": {', sk.text)
        self.assertIn('<email> ×1: number e.g. <int>', sk.text)
        self.assertIn('<host> ×1: {', sk.text)
        self.assertIn('<key len=80> ×1', sk.text)
        self.assertEqual(sk.counts['keys'], 5)

    def test_xml_attribute_names_and_csv_headers(self):
        xml = b'<r><item jane.doe-at-acme.com="1" host.acme.com="y" risk="High"/></r>'
        sk = builder.skeleton(xml, 'xml', 'r.xml')
        self.assertNotIn('acme', sk.text)
        self.assertIn('@risk e.g. "High"', sk.text)
        csv = b'Id,Risk,/srv/a/b.php,jane@acme.com\n1,High,s3,x\n'
        sk = builder.skeleton(csv, 'csv', 'r.csv')
        self.assertNotIn('/srv', sk.text)
        self.assertNotIn('jane', sk.text)
        self.assertIn('column <path>', sk.text)
        self.assertIn('column <email>', sk.text)
        self.assertIn('column "Risk" e.g. "High"', sk.text)


class RuleSevenSize(unittest.TestCase):
    """The cap is patched to sit between the sizes of the steps: placeholders are short, so a real 24 KB sample would
    have to be enormous, and the rule under test is the order of the steps, not the constant."""

    def _sizes(self, content):
        from services.parsers.universal_v2 import load_payload
        payload = load_payload('json', content, 'x.json')
        return {(n, d): len(builder._render_skeleton(payload, 'json', n, d, builder.Redactor()).encode('utf-8'))
                for n, d in ((3, 6), (1, 6), (1, 4))}

    def _deep(self):
        node = {f'k{i:03d}': {'leaf': 'v' * (i + 1)} for i in range(60)}
        for name in ('d', 'c', 'b', 'a'):
            node = {name: node}
        return json.dumps(node).encode()

    def test_too_big_with_three_examples_falls_back_to_one(self):
        content = json.dumps({'findings': [{f'field{i:03d}': 'z' * (j + 1) for i in range(40)}
                                           for j in range(3)]}).encode()
        sizes = self._sizes(content)
        self.assertGreater(sizes[(3, 6)], sizes[(1, 6)])
        with mock.patch.object(builder, 'SKELETON_MAX_BYTES', (sizes[(3, 6)] + sizes[(1, 6)]) // 2):
            sk = builder.skeleton(content, 'json', 'big.json')
        self.assertFalse(sk.too_large)
        self.assertEqual(sk.samples, builder.SKELETON_FALLBACK_SAMPLES)
        self.assertEqual(sk.depth, builder.SKELETON_DEPTH)
        self.assertEqual(len(sk.steps), 1)

    def test_then_the_depth_drops_to_four(self):
        content = self._deep()
        sizes = self._sizes(content)
        self.assertGreater(sizes[(1, 6)], sizes[(1, 4)])
        with mock.patch.object(builder, 'SKELETON_MAX_BYTES', (sizes[(1, 6)] + sizes[(1, 4)]) // 2):
            sk = builder.skeleton(content, 'json', 'deep.json')
        self.assertFalse(sk.too_large)
        self.assertEqual((sk.samples, sk.depth), (builder.SKELETON_FALLBACK_SAMPLES, builder.SKELETON_FALLBACK_DEPTH))
        self.assertIn('{…}', sk.text)
        self.assertEqual(len(sk.steps), 2)

    def test_still_too_big_means_no_skeleton_and_no_ai_step(self):
        content = self._deep()
        sizes = self._sizes(content)
        with mock.patch.object(builder, 'SKELETON_MAX_BYTES', sizes[(1, 4)] - 1):
            sk = builder.skeleton(content, 'json', 'flat.json')
            self.assertTrue(sk.too_large)
            self.assertEqual(sk.text, '')
            calls = []
            proposal = builder.propose(content, 'json', 'flat.json',
                                       complete=lambda *a, **k: calls.append(a) or (None, None), sk=sk)
        self.assertEqual(proposal.outcome, 'too_large')
        self.assertEqual(calls, [])                                   # nothing was sent

    def test_the_real_cap_is_24_kb(self):
        self.assertEqual(builder.SKELETON_MAX_BYTES, 24 * 1024)


class OtherFormats(unittest.TestCase):

    def test_xml_attributes_and_text_follow_the_same_rules(self):
        xml = (b'<report><host name="10.1.2.3"><issue id="1" risk="High" password="pw-secret">'
               b'<url>https://intranet.acme-inc.example/a/b</url><snippet>eval(input())</snippet></issue></host></report>')
        sk = builder.skeleton(xml, 'xml', 'r.xml', internal_domain='acme-inc.example')
        for raw in ('10.1.2.3', 'pw-secret', 'intranet', 'eval(input())'):
            self.assertNotIn(raw, sk.text)
        self.assertIn('@password e.g. <redacted>', sk.text)
        self.assertIn('<issue ×1>', sk.text)
        self.assertIn('@risk e.g. "High"', sk.text)

    def test_csv_header_and_three_rows(self):
        csv = (b'Id,Risk,Session,Location\n1,High,s3cr3t-session,/srv/www/app/index.php:10\n'
               b'2,Low,x,/srv/www/app/a.php\n3,Low,y,/srv/www/app/b.php\n4,Medium,z,/srv/www/app/c.php\n')
        sk = builder.skeleton(csv, 'csv', 'r.csv', internal_domain='')
        self.assertIn('rows: 4', sk.text)
        self.assertNotIn('s3cr3t-session', sk.text)
        self.assertNotIn('/srv/www', sk.text)
        self.assertIn('column "Location" e.g. <path:line>, <path>', sk.text)
        self.assertNotIn('Medium', sk.text)                           # the fourth row is not sampled


class WhatLeavesTheServer(unittest.TestCase):

    def test_the_prompt_carries_the_skeleton_and_nothing_raw(self):
        items = [{'title': 'Exposed admin', 'severity': 'HIGH', 'url': 'https://admin.customer.example/x',
                  'token': 'tok-123456', 'owner': 'ops@customer.example', 'file': '/opt/customer/app/src/a.py:3'}]
        content = json.dumps({'findings': items}).encode()
        sk = builder.skeleton(content, 'json', 'r.json', internal_domain='')
        prompt = prompts.build_prompt(sk)
        self.assertIn(sk.text, prompt)
        self.assertIn('<<<DATA format=json', prompt)
        for raw in ('admin.customer.example', 'tok-123456', 'ops@customer.example', '/opt/customer'):
            self.assertNotIn(raw, prompt)
        repair = prompts.build_repair_prompt(sk, {'schema_version': 2}, ['sections: required'])
        self.assertIn(sk.text, repair)                                # the same skeleton, no new data
        for raw in ('admin.customer.example', 'tok-123456'):
            self.assertNotIn(raw, repair)


if __name__ == '__main__':
    unittest.main()
