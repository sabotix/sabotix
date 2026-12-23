"""services/integrations/netcheck.py -- the check an administrator's connection address passes before it is saved.

D7 (INTG-03 plan §3.5): https only; RFC 1918, IPv6 unique-local and carrier-grade NAT addresses allowed, since that is
where an on-premises GitLab lives; loopback, link-local (169.254.0.0/16 holds the cloud metadata address, fe80::/10),
the cloud metadata names and addresses, unspecified, multicast, reserved and "this network" addresses refused, both
written in the address and among the addresses its name resolves to. The package registry check
(`package_registry_service.validate_registry_url` and `_resolved_addresses_are_safe`) is the precedent; this one is
stricter in three ways: only https (U1 a, the user's answer of 2026-10-04), an IPv4 address written in another form
(`2130706433`, `0x7f.1`, `127.1`) is refused instead of being resolved by the platform's lenient parser, and an IPv6
address that carries an IPv4 one (mapped, NAT64, 6to4) is judged by the IPv4 address it carries.

The check runs when a connection is saved and when it is tested, not on every request (the package registry does the
same). The risk left is an administrator pointing their own DNS name at an internal address afterwards; the
administrator can already type such an address, so it is outside the threat model. A name that does not resolve now
passes: the test button reports the real DNS error, and an unresolvable name is not a way past the check.

`check_host` is its host half, which a caller with a URL it did not get from an administrator can use alone.

`check_admin_address` returns `(ok, reason)`: `reason` is '' when the address passes, otherwise a code from `REASONS`,
whose sentence `reason_text(code)` gives for the page. Nothing here sends a request; its callers are part B's
Integrations page (save and test).
"""
import ipaddress
import re
import socket
from typing import NamedTuple
from urllib.parse import urlsplit

from flask_babel import lazy_gettext

INVALID = 'invalid'
NO_HOST = 'no_host'
SCHEME = 'scheme'
CREDENTIALS = 'credentials'
QUERY = 'query'
BLOCKED_NAME = 'blocked_name'
BLOCKED_ADDRESS = 'blocked_address'
NON_CANONICAL_IP = 'non_canonical_ip'
RESOLVES_TO_BLOCKED = 'resolves_to_blocked'

REASONS = {
    INVALID: lazy_gettext('The address could not be read.'),
    NO_HOST: lazy_gettext('The address has no host name.'),
    SCHEME: lazy_gettext('The address must start with https://.'),
    CREDENTIALS: lazy_gettext('Put the credential in its own field, not in the address.'),
    QUERY: lazy_gettext('The address may not carry a query string or a fragment.'),
    BLOCKED_NAME: lazy_gettext('Local and cloud metadata host names are not allowed.'),
    BLOCKED_ADDRESS: lazy_gettext('Loopback, link-local, cloud metadata and reserved addresses are not allowed.'),
    NON_CANONICAL_IP: lazy_gettext('Write an IP address in its usual dotted form.'),
    RESOLVES_TO_BLOCKED: lazy_gettext('The host name resolves to a loopback, link-local, cloud metadata or reserved '
                                      'address.'),
}

#: Host names refused without asking DNS (lower case, without a trailing dot). Every `*.localhost` name is refused too.
BLOCKED_NAMES = frozenset({
    'localhost', 'metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data',
    'instance-data.ec2.internal',
})

#: Cloud metadata addresses outside the link-local ranges: AWS's IPv6 instance metadata (a unique-local address,
#: which is otherwise allowed) and Alibaba Cloud's (in the carrier-grade NAT range, otherwise allowed).
METADATA_ADDRESSES = frozenset({ipaddress.ip_address('fd00:ec2::254'), ipaddress.ip_address('100.100.100.200')})

#: 0.0.0.0/8, "this network": 0.0.0.0 is the only one `is_unspecified` names, and Linux connects the rest locally.
THIS_NETWORK = ipaddress.ip_network('0.0.0.0/8')
#: NAT64's well-known prefix: the last 32 bits are an IPv4 address.
NAT64 = ipaddress.ip_network('64:ff9b::/96')

_HOST_NAME = re.compile(r'^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$')


class AddressCheck(NamedTuple):
    ok: bool
    reason: str = ''

    @property
    def message(self):
        return reason_text(self.reason)


def reason_text(code):
    """The sentence for a reason code, for the page; '' for no reason."""
    if not code:
        return ''
    return REASONS.get(code, REASONS[INVALID])


def _embedded_ipv4(address):
    """The IPv4 address an IPv6 address carries (mapped, NAT64, 6to4), or None."""
    if address.version != 6:
        return None
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address in NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address.sixtofour is not None:
        return address.sixtofour
    return None


def blocked_ip(address):
    """Whether `address` (an `ipaddress` address) is one a connection may not point at. The one rule the written
    and the resolved addresses share."""
    if address.version == 6 and address.scope_id:
        address = ipaddress.IPv6Address(str(address).split('%', 1)[0])
    embedded = _embedded_ipv4(address)
    if embedded is not None:
        # Judged by the IPv4 address it reaches: these IPv6 forms sit in ranges `ipaddress` calls reserved, which
        # would refuse `::ffff:10.0.0.1` for no reason and say nothing useful about `::ffff:127.0.0.1`.
        return blocked_ip(embedded)
    if address in METADATA_ADDRESSES:
        return True
    if address.version == 4 and address in THIS_NETWORK:
        return True
    return bool(address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast
                or address.is_reserved)


def _ip_literal(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _non_canonical_ipv4(host):
    """Whether the platform would read `host` as an IPv4 address that is not written the usual way."""
    if not re.fullmatch(r'[0-9a-fx.]+', host):
        return False
    try:
        socket.inet_aton(host)
    except OSError:
        return False
    return True


def check_admin_address(url, *, resolve=True, resolver=None, allow_http=False):
    """Check a connection address an administrator typed: `AddressCheck(ok, reason)`; see the module docstring.

    `resolve` checks every address the host name resolves to as well (the default; turned off only where no DNS
    answer is wanted). `resolver` replaces `socket.getaddrinfo` (tests). `allow_http` accepts `http` as well as
    `https`, with every other rule unchanged: RPT-03's time stamp server only (an RFC 3161 token carries the server's
    own signature, and common servers answer on http alone); nothing else passes it.
    """
    if not isinstance(url, str):
        return AddressCheck(False, INVALID)
    url = url.strip()
    if not url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return AddressCheck(False, INVALID)
    try:
        parts = urlsplit(url)
        port = parts.port
        hostname = parts.hostname
    except ValueError:
        return AddressCheck(False, INVALID)
    scheme = parts.scheme.lower()
    if scheme != 'https' and not (allow_http and scheme == 'http'):
        return AddressCheck(False, SCHEME)
    if parts.username is not None or parts.password is not None or '@' in parts.netloc:
        return AddressCheck(False, CREDENTIALS)
    if parts.query or parts.fragment or url.endswith(('?', '#')):
        return AddressCheck(False, QUERY)
    if not hostname:
        return AddressCheck(False, NO_HOST)
    # The port a resolution is checked on: the address's own, else its scheme's default (http only for RPT-03's TSA).
    return check_host(hostname, port or (80 if scheme == 'http' else 443), resolve=resolve, resolver=resolver)


def check_host(hostname, port=None, *, resolve=True, resolver=None):
    """The host half of `check_admin_address`: `AddressCheck(ok, reason)` for a host name or IP literal and its port.

    Also the check a URL taken from a remote answer passes before a request (`advisory_content_service`): it asks nothing
    of the scheme, so an intranet registry on plain http is judged by where it points, not by how it is spoken to.
    """
    host = hostname.rstrip('.').lower()
    if not host:
        return AddressCheck(False, NO_HOST)
    literal = _ip_literal(host)
    if literal is not None:
        return AddressCheck(False, BLOCKED_ADDRESS) if blocked_ip(literal) else AddressCheck(True)
    if not _HOST_NAME.match(host):
        return AddressCheck(False, INVALID)
    if _non_canonical_ipv4(host):
        return AddressCheck(False, NON_CANONICAL_IP)
    if host in BLOCKED_NAMES or host.endswith('.localhost'):
        return AddressCheck(False, BLOCKED_NAME)

    if resolve:
        resolve_with = resolver or socket.getaddrinfo
        try:
            answers = resolve_with(host, port or 443, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError):
            return AddressCheck(True)
        for answer in answers:
            value = str(answer[4][0]).split('%', 1)[0]
            address = _ip_literal(value)
            if address is None or blocked_ip(address):
                return AddressCheck(False, RESOLVES_TO_BLOCKED)
    return AddressCheck(True)
