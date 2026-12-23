"""RUNNER-01 part 3.1 (design 9.6): the runner's own guard of the addresses a DAST scan reaches (`runner_agent.netguard`).

Run with `vm_pytest.sh --guard-lite <wt> runner01-p31 tests/test_runner_01_netguard.py -q -n 2`.

What this file pins:

* every refused range (loopback, RFC 1918, shared address space, link-local with the metadata address, unspecified,
  multicast, reserved, IPv6 unique local and link-local) and that a public address passes;
* an IPv4 address written inside IPv6 (mapped, NAT64) is judged as that IPv4 address;
* the runner's own networks (from route files in /proc's format) are refused, the default route is not a network;
* `allowed_target_cidrs` opens exactly its networks, `allow_private_targets` opens everything;
* a host is resolved through the injected resolver (no network here); an address literal is never looked up; a host
  that does not resolve passes; the first refused host raises with the host only;
* what is not an http(s) URL with a host is skipped; `parse_cidrs` takes a list or the Compose variable's string.

No database, no network, no process.
"""
import importlib
import ipaddress

import pytest

from tests.runner_01_agent_support import AGENT  # noqa: F401  (imports runner_agent from scan-runner/)

netguard = importlib.import_module('runner_agent.netguard')


def _resolver(table, calls=None):
    def resolve(host, port):
        if calls is not None:
            calls.append((host, port))
        if host not in table:
            raise OSError('no such host')
        return list(table[host])
    return resolve


def _guard(table=None, calls=None, **options):
    options.setdefault('local_networks', ())
    return netguard.Guard(resolver=_resolver(table or {}, calls), **options)


@pytest.mark.parametrize('address', [
    '0.0.0.0', '10.0.0.1', '10.255.255.254', '100.64.0.1', '100.127.255.254', '127.0.0.1', '127.8.9.10',
    '169.254.169.254', '172.16.0.1', '172.31.255.254', '192.0.0.8', '192.168.1.10', '198.18.0.1', '198.19.255.254',
    '224.0.0.251', '239.255.255.250', '240.0.0.1', '255.255.255.255',
    '::', '::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1',
    '::ffff:10.0.0.1', '::ffff:127.0.0.1', '::ffff:169.254.169.254', '64:ff9b::a00:1', '64:ff9b::7f00:1',
])
def test_a_private_local_or_reserved_address_is_refused(address):
    guard = _guard()
    assert guard.refused(ipaddress.ip_address(address)) is True
    with pytest.raises(netguard.DestinationRefused) as refused:
        guard.check_urls([f'http://[{address}]/' if ':' in address else f'http://{address}/'])
    assert refused.value.host == address.lower()


@pytest.mark.parametrize('address', [
    '93.184.215.14', '8.8.8.8', '1.1.1.1', '100.63.255.255', '100.128.0.1', '172.15.255.255', '172.32.0.1',
    '192.169.0.1', '198.17.255.255', '198.20.0.1', '2606:4700:4700::1111', '2001:4860:4860::8888',
    '::ffff:8.8.8.8', '64:ff9b::808:808',
])
def test_a_public_address_passes(address):
    guard = _guard()
    assert guard.refused(ipaddress.ip_address(address)) is False
    guard.check_urls([f'https://[{address}]:8443/x' if ':' in address else f'https://{address}:8443/x'])


def test_a_host_is_resolved_and_refused_when_any_of_its_addresses_is_private():
    calls = []
    guard = _guard({'app.example.com': ['93.184.215.14'], 'mixed.example.com': ['93.184.215.14', '10.1.2.3']},
                   calls)
    guard.check_urls(['https://app.example.com/shop'])
    with pytest.raises(netguard.DestinationRefused) as refused:
        guard.check_urls(['https://app.example.com/shop', 'http://mixed.example.com:8080/api'])
    assert refused.value.host == 'mixed.example.com'
    assert calls == [('app.example.com', 443), ('app.example.com', 443), ('mixed.example.com', 8080)]
    # The message names no host and no address: it is what the runner may say anywhere.
    assert 'mixed' not in str(refused.value) and '10.1' not in str(refused.value)


def test_an_address_literal_is_never_looked_up():
    calls = []
    guard = _guard({}, calls)
    guard.check_urls(['https://93.184.215.14/', 'https://[2606:4700:4700::1111]/'])
    with pytest.raises(netguard.DestinationRefused):
        guard.check_urls(['http://192.168.0.5/'])
    assert calls == []


def test_a_host_that_does_not_resolve_passes():
    guard = _guard({})
    guard.check_urls(['https://nowhere.example/'])                 # the step says it cannot reach it, not this guard

    def broken(host, port):
        raise UnicodeError('label too long')

    netguard.Guard(resolver=broken, local_networks=()).check_urls(['https://' + 'a' * 70 + '.example/'])


def test_only_http_and_https_urls_with_a_host_are_checked():
    calls = []
    guard = _guard({'app.example.com': ['10.0.0.1']}, calls)
    guard.check_urls(['/var/run/secops-dast-spec/openapi.yaml', 'ftp://app.example.com/', 'https://', 'app.example.com',
                      None, 42, 'https://app.example.com:99999/'])
    assert calls == []


def test_the_answer_of_a_strange_resolver_is_bounded():
    many = ['93.184.215.%d' % n for n in range(1, 100)] + ['10.0.0.1']
    _guard({'big.example': many}).check_urls(['https://big.example/'])     # the private one is past MAX_ADDRESSES
    assert netguard.MAX_ADDRESSES == 64


def test_allowed_cidrs_open_exactly_their_networks():
    guard = _guard({'staging.internal': ['10.20.3.4'], 'other.internal': ['10.21.0.1']},
                   allowed=netguard.parse_cidrs('10.20.0.0/16, fd00:1::/32'))
    guard.check_urls(['https://staging.internal/'])
    guard.check_urls(['https://[fd00:1::5]/'])
    guard.check_urls(['https://[::ffff:10.20.0.9]/'])                    # the mapped form of an allowed address
    with pytest.raises(netguard.DestinationRefused):
        guard.check_urls(['https://other.internal/'])
    with pytest.raises(netguard.DestinationRefused):
        guard.check_urls(['https://127.0.0.1/'])


def test_allow_private_targets_opens_everything_and_resolves_nothing():
    calls = []
    guard = _guard({'db.internal': ['127.0.0.1']}, calls, allow_private=True)
    guard.check_urls(['https://db.internal/', 'http://169.254.169.254/latest/meta-data/'])
    assert calls == []
    assert guard.refused(ipaddress.ip_address('10.0.0.1')) is False


def test_the_runners_own_networks_are_refused():
    local = (ipaddress.ip_network('203.0.113.0/24'), ipaddress.ip_network('2001:db8:5::/64'))
    guard = _guard({'neighbour.example': ['203.0.113.7']}, local_networks=local)
    with pytest.raises(netguard.DestinationRefused):
        guard.check_urls(['https://neighbour.example/'])
    with pytest.raises(netguard.DestinationRefused):
        guard.check_urls(['https://[2001:db8:5::9]/'])
    guard.check_urls(['https://203.0.114.1/'])
    opened = _guard({}, local_networks=local, allowed=netguard.parse_cidrs(['203.0.113.0/24']))
    opened.check_urls(['https://203.0.113.7/'])


IPV4_ROUTES = (
    'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n'
    'eth0\t00000000\t0100710A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n'        # default route via 10.113.0.1
    'eth0\t0000710A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n'        # 10.113.0.0/16
    'eth1\t007100CB\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n'        # 203.0.113.0/24
    'broken line\n'
    'eth2\tZZZZZZZZ\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n'
)
IPV6_ROUTES = (
    '20010db8000500000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 '
    '00000100 00000001 00000000 00000001 eth0\n'                       # 2001:db8:5::/64
    '00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 '
    '00000400 00000001 00000000 00000003 eth0\n'                       # the default route
    '20010db8000500000000000000000009 80 00000000000000000000000000000000 00 00000000000000000000000000000000 '
    '00000000 00000002 00000000 80200001 eth0\n'                       # one address alone (/128)
    'ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 '
    '00000100 00000001 00000000 00000001 eth0\n'                       # multicast
)


def test_the_local_networks_are_read_from_the_route_files(tmp_path):
    ipv4, ipv6 = tmp_path / 'route', tmp_path / 'ipv6_route'
    ipv4.write_text(IPV4_ROUTES)
    ipv6.write_text(IPV6_ROUTES)
    found = netguard.read_local_networks((str(ipv4), str(ipv6)))
    assert found == (ipaddress.ip_network('10.113.0.0/16'), ipaddress.ip_network('203.0.113.0/24'),
                     ipaddress.ip_network('2001:db8:5::/64'))


def test_missing_route_files_give_no_network(tmp_path):
    assert netguard.read_local_networks((str(tmp_path / 'none'), str(tmp_path / 'none6'))) == ()


def test_the_guard_reads_the_routes_once_per_check_and_only_when_a_url_is_checked(monkeypatch):
    reads = []
    monkeypatch.setattr(netguard, 'read_local_networks',
                        lambda route_files=netguard.ROUTE_FILES: reads.append(1) or ())
    guard = netguard.Guard(resolver=_resolver({'a.example': ['93.184.215.14'], 'b.example': ['93.184.215.15']}))
    guard.check_urls([])
    guard.check_urls(['not a url'])
    assert reads == []
    guard.check_urls(['https://a.example/', 'https://b.example/'])
    assert reads == [1]


@pytest.mark.parametrize('value, expected', [
    (None, ()),
    ('', ()),
    ('10.20.0.0/16', ('10.20.0.0/16',)),
    ('10.20.0.0/16,192.168.5.0/24', ('10.20.0.0/16', '192.168.5.0/24')),
    (' 10.20.0.0/16 ,  fd00::/8 ', ('10.20.0.0/16', 'fd00::/8')),
    (['10.20.0.1/16', '192.168.5.7'], ('10.20.0.0/16', '192.168.5.7/32')),
])
def test_parse_cidrs_takes_a_list_or_the_compose_string(value, expected):
    assert netguard.parse_cidrs(value) == tuple(ipaddress.ip_network(net) for net in expected)


@pytest.mark.parametrize('value', ['10.20.0.0/33', 'not-a-network', ['10.0.0.0/8', 7], 7, {'a': 1}])
def test_parse_cidrs_refuses_anything_else_with_a_fixed_sentence(value):
    with pytest.raises(netguard.GuardConfigError) as refused:
        netguard.parse_cidrs(value)
    assert 'allowed_target_cidrs' in str(refused.value)
    assert 'not-a-network' not in str(refused.value)


@pytest.mark.parametrize('url, expected', [
    ('https://app.example.com/shop', ('app.example.com', 443)),
    ('http://app.example.com/', ('app.example.com', 80)),
    ('HTTPS://App.Example.com:8443', ('app.example.com', 8443)),
    ('https://[::1]:9/', ('::1', 9)),
    ('https://user:pw@app.example.com/', ('app.example.com', 443)),
    ('file:///etc/passwd', (None, None)),
    ('https://app.example.com:bad/', (None, None)),
    ('', (None, None)),
])
def test_host_and_port(url, expected):
    assert netguard.host_and_port(url) == expected
