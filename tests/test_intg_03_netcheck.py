"""INTG-03 part A: the address check an administrator's connection address passes before it is saved (D7, SSRF).

`services/integrations/netcheck.py` follows the package-registry precedent (`validate_registry_url` and
`_resolved_addresses_are_safe`) with two differences the plan asks for: only https (U1 a), and the resolved addresses
are checked as strictly as a written one. The internal networks an on-premises GitLab lives on (RFC 1918, IPv6 ULA,
carrier-grade NAT) are allowed on purpose; loopback, link-local (which holds the cloud metadata address), the cloud
metadata names and addresses, unspecified, multicast and reserved addresses are refused, written or resolved.

No name is resolved for real: every test hands the check a resolver.
"""
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _resolver(*addresses, error=None):
    """A `getaddrinfo` stand-in answering `addresses` (or raising `error`), recording what it was asked."""
    asked = []

    def resolve(host, port, *args, **kwargs):
        asked.append((host, port))
        if error is not None:
            raise error
        family = {4: socket.AF_INET, 6: socket.AF_INET6}
        return [(family[6 if ':' in a else 4], socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    resolve.asked = asked
    return resolve


class WrittenAddressTest(unittest.TestCase):

    def check(self, url, **kwargs):
        from services.integrations.netcheck import check_admin_address
        kwargs.setdefault('resolver', _resolver(error=AssertionError('a literal address is not resolved')))
        return check_admin_address(url, **kwargs)

    def assert_refused(self, url, reason, **kwargs):
        ok, why = self.check(url, **kwargs)
        self.assertEqual((ok, why), (False, reason), url)

    def test_internal_addresses_an_on_premises_gitlab_uses_are_allowed(self):
        for url in ['https://10.1.2.3', 'https://172.16.0.10/gitlab', 'https://172.31.255.254:8443',
                    'https://192.168.10.20/', 'https://100.64.0.7', 'https://[fd12:3456:789a::1]',
                    'https://[fd12:3456:789a::1]:8443/gitlab', 'https://8.8.8.8']:
            with self.subTest(url=url):
                self.assertEqual(self.check(url), (True, ''))

    def test_loopback_is_refused(self):
        for url in ['https://127.0.0.1', 'https://127.10.0.1:8443', 'https://[::1]', 'https://[::ffff:127.0.0.1]',
                    'https://[64:ff9b::7f00:1]', 'https://[2002:7f00:1::]']:
            with self.subTest(url=url):
                self.assert_refused(url, 'blocked_address')

    def test_link_local_and_the_metadata_addresses_are_refused(self):
        for url in ['https://169.254.169.254', 'https://169.254.170.2', 'https://169.254.1.1',
                    'https://[fe80::1]', 'https://[fe80::1%25eth0]', 'https://[fd00:ec2::254]',
                    'https://100.100.100.200', 'https://[::ffff:169.254.169.254]', 'https://[::ffff:a9fe:a9fe]']:
            with self.subTest(url=url):
                self.assert_refused(url, 'blocked_address')

    def test_unspecified_multicast_reserved_and_this_network_are_refused(self):
        for url in ['https://0.0.0.0', 'https://0.1.2.3', 'https://[::]', 'https://224.0.0.1',
                    'https://[ff02::1]', 'https://240.0.0.1', 'https://255.255.255.255']:
            with self.subTest(url=url):
                self.assert_refused(url, 'blocked_address')

    def test_loopback_and_metadata_names_are_refused_without_asking_dns(self):
        for url in ['https://localhost', 'https://LOCALHOST.', 'https://gitlab.localhost', 'https://metadata',
                    'https://metadata.google.internal', 'https://metadata.goog', 'https://instance-data',
                    'https://instance-data.ec2.internal']:
            with self.subTest(url=url):
                self.assert_refused(url, 'blocked_name')

    def test_an_ip_address_written_another_way_is_refused(self):
        for url in ['https://2130706433', 'https://0x7f000001', 'https://127.1', 'https://0177.0.0.1',
                    'https://10.1']:
            with self.subTest(url=url):
                self.assert_refused(url, 'non_canonical_ip')

    def test_only_https(self):
        for url in ['http://gitlab.example.com', 'http://10.0.0.5', 'ftp://gitlab.example.com', 'gitlab.example.com',
                    '//gitlab.example.com', 'file:///etc/passwd', 'javascript:alert(1)']:
            with self.subTest(url=url):
                self.assert_refused(url, 'scheme')

    def test_no_credentials_query_or_fragment(self):
        self.assert_refused('https://user:secret@gitlab.example.com', 'credentials')
        self.assert_refused('https://oauth2@gitlab.example.com', 'credentials')
        self.assert_refused('https://gitlab.example.com/?private_token=x', 'query')
        self.assert_refused('https://gitlab.example.com/#x', 'query')

    def test_malformed_addresses(self):
        for url in ['', '   ', None, 'https://', 'https:///gitlab', 'https://gitlab.example.com:99999',
                    'https://gitlab.example.com:port', 'https://[::1', 'https://gitlab example.com',
                    'https://gitlab.example.com\n.evil', 42]:
            with self.subTest(url=url):
                ok, why = self.check(url)
                self.assertFalse(ok)
                self.assertIn(why, ('invalid', 'no_host'))

    def test_a_port_and_a_path_are_free(self):
        self.assertEqual(self.check('https://gitlab.example.com:8443/gitlab/', resolver=_resolver('10.0.0.5')),
                         (True, ''))

    def test_each_reason_has_a_sentence(self):
        from services.integrations.netcheck import REASONS, reason_text
        for code in ('invalid', 'no_host', 'scheme', 'credentials', 'query', 'blocked_name', 'blocked_address',
                     'non_canonical_ip', 'resolves_to_blocked'):
            with self.subTest(code=code):
                self.assertIn(code, REASONS)
                self.assertTrue(str(reason_text(code)))
        self.assertEqual(str(reason_text('')), '')


class ResolvedAddressTest(unittest.TestCase):

    def check(self, url, resolver, **kwargs):
        from services.integrations.netcheck import check_admin_address
        return check_admin_address(url, resolver=resolver, **kwargs)

    def test_every_resolved_address_is_held_to_the_same_rule(self):
        cases = {
            ('10.0.0.5',): (True, ''),
            ('10.0.0.5', 'fd00::5'): (True, ''),
            ('10.0.0.5', '127.0.0.1'): (False, 'resolves_to_blocked'),
            ('169.254.169.254',): (False, 'resolves_to_blocked'),
            ('::1',): (False, 'resolves_to_blocked'),
            ('fe80::1',): (False, 'resolves_to_blocked'),
            ('fd00:ec2::254',): (False, 'resolves_to_blocked'),
            ('::ffff:127.0.0.1',): (False, 'resolves_to_blocked'),
            ('0.0.0.0',): (False, 'resolves_to_blocked'),
            ('fe80::1%en0',): (False, 'resolves_to_blocked'),
        }
        for addresses, expected in cases.items():
            with self.subTest(addresses=addresses):
                self.assertEqual(self.check('https://gitlab.example.com', _resolver(*addresses)), expected)

    def test_the_resolver_is_asked_for_the_host_and_port(self):
        resolver = _resolver('10.0.0.5')
        self.check('https://GitLab.Example.com.:8443/x', resolver)
        self.assertEqual(resolver.asked, [('gitlab.example.com', 8443)])
        resolver = _resolver('10.0.0.5')
        self.check('https://gitlab.example.com', resolver)
        self.assertEqual(resolver.asked, [('gitlab.example.com', 443)])

    def test_a_name_that_does_not_resolve_now_passes(self):
        """The test button reports the real DNS error; an unresolvable name is not an SSRF bypass by itself."""
        self.assertEqual(self.check('https://gitlab.internal', _resolver(error=socket.gaierror(8, 'nodename'))),
                         (True, ''))

    def test_resolve_false_checks_the_written_address_only(self):
        resolver = _resolver('127.0.0.1')
        self.assertEqual(self.check('https://gitlab.example.com', resolver, resolve=False), (True, ''))
        self.assertEqual(resolver.asked, [])
        self.assertEqual(self.check('https://127.0.0.1', resolver, resolve=False), (False, 'blocked_address'))

    def test_the_default_resolver_is_getaddrinfo(self):
        from unittest.mock import patch
        with patch('socket.getaddrinfo', side_effect=_resolver('127.0.0.1')) as resolve:
            from services.integrations.netcheck import check_admin_address
            self.assertEqual(check_admin_address('https://gitlab.example.com'), (False, 'resolves_to_blocked'))
        resolve.assert_called_once()


class AddressClassTest(unittest.TestCase):
    """`blocked_ip` is the one rule the written and the resolved address share."""

    def test_the_table(self):
        import ipaddress
        from services.integrations.netcheck import blocked_ip
        blocked = ['127.0.0.1', '::1', '169.254.169.254', 'fe80::abcd', 'fd00:ec2::254', '100.100.100.200',
                   '0.0.0.0', '0.255.255.255', '::', '224.0.0.251', 'ff02::fb', '240.0.0.1', '255.255.255.255',
                   '::ffff:127.0.0.2', '64:ff9b::a9fe:a9fe',
                   '2002:a9fe:a9fe::1']
        allowed = ['10.0.0.1', '172.16.5.4', '192.168.1.1', '100.64.1.1', 'fd12::1', 'fc00::1', '8.8.8.8',
                   '::ffff:10.0.0.1', '64:ff9b::a00:1']
        for value in blocked:
            with self.subTest(blocked=value):
                self.assertTrue(blocked_ip(ipaddress.ip_address(value)))
        for value in allowed:
            with self.subTest(allowed=value):
                self.assertFalse(blocked_ip(ipaddress.ip_address(value)))


if __name__ == '__main__':
    unittest.main()
