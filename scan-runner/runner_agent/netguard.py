"""The runner's own guard of the addresses a DAST scan reaches (design 9.6, part 3.1).

On the Kubernetes path a network policy keeps a scan pod off private addresses. A runner of a Docker Compose installation
has no such policy: the ZAP step runs in the runner's own container, on the runner's networks. Before a ZAP step (and once
more when the job is admitted) the `in-process` executor therefore resolves every host the step is told to reach (the
target, the API document's address, the login check address and the login's token endpoint) and refuses the job with the
failure word `destination_refused` when one of them resolves to an address of these kinds:

- loopback, private (RFC 1918, IPv6 unique local), shared address space (100.64.0.0/10), link-local (169.254.0.0/16, with
  the cloud metadata address, and fe80::/10), unspecified, multicast and reserved addresses;
- the networks the runner's container is attached to (read from `/proc/net/route` and `/proc/net/ipv6_route`), which in
  Compose are the installation's own networks.

An IPv4 address written inside IPv6 (`::ffff:a.b.c.d`, the NAT64 prefix `64:ff9b::/96`) is judged as that IPv4 address.

The operator opens it in the runner's own configuration, which is the truth of the installation, never in a dashboard
setting: `allow_private_targets = true` lets every address through, `allowed_target_cidrs = ["10.20.0.0/16", ...]` lets
the addresses inside those networks through. A host that does not resolve is let through: the step's own reachability
check fails on it with its own sentence (a refusal here would say "private" about an address nobody knows).

The honest limit (design 9.6): the address ZAP connects to is resolved again by ZAP, so a name whose answer changes
between the two lookups (DNS rebinding) passes. The real boundary is the network; this guard keeps an honest
installation from scanning its own internals by mistake.

Standard library only (this module runs on the ZAP image's Python, 3.11 in the 2.16 images).
"""
import ipaddress
import socket
from urllib.parse import urlsplit

#: Every address of these networks is refused unless the operator opened it.
REFUSED_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    '0.0.0.0/8',           # "this" network, unspecified
    '10.0.0.0/8',          # RFC 1918
    '100.64.0.0/10',       # shared address space (carrier-grade NAT)
    '127.0.0.0/8',         # loopback
    '169.254.0.0/16',      # link-local, the cloud metadata address among them
    '172.16.0.0/12',       # RFC 1918
    '192.0.0.0/24',        # IETF protocol assignments
    '192.168.0.0/16',      # RFC 1918
    '198.18.0.0/15',       # benchmarking
    '224.0.0.0/4',         # multicast
    '240.0.0.0/4',         # reserved, the broadcast address among them
    '::/128',              # unspecified
    '::1/128',             # loopback
    'fc00::/7',            # unique local
    'fe80::/10',           # link-local
    'ff00::/8',            # multicast
))
#: IPv6 prefixes that carry an IPv4 address in their last 32 bits; such an address is judged as that IPv4 address.
_EMBEDDED_IPV4 = (ipaddress.ip_network('::ffff:0:0/96'), ipaddress.ip_network('64:ff9b::/96'))
#: Where Linux lists the routes of the runner's network namespace (its directly attached networks among them).
ROUTE_FILES = ('/proc/net/route', '/proc/net/ipv6_route')
#: At most this many addresses of one host are looked at (a resolver answer is small; this only bounds a strange one).
MAX_ADDRESSES = 64


class GuardConfigError(ValueError):
    """An `allowed_target_cidrs` entry that is not a network. The message is fixed and names the setting only."""


class DestinationRefused(Exception):
    """A host of the step resolves to an address this runner may not reach. `host` is for the runner's own log."""

    def __init__(self, host):
        super().__init__('A scan host resolves to an address this runner may not reach.')
        self.host = host


def parse_cidrs(values):
    """`allowed_target_cidrs` as networks. Accepts a list of strings, or one string of entries separated by commas or
    spaces (the Compose shortcut's variable); raises GuardConfigError for anything else."""
    if values is None:
        return ()
    if isinstance(values, str):
        values = [part for part in values.replace(',', ' ').split() if part]
    if not isinstance(values, (list, tuple)):
        raise GuardConfigError('allowed_target_cidrs must be a list of networks such as "10.20.0.0/16".')
    networks = []
    for value in values:
        if not isinstance(value, str):
            raise GuardConfigError('allowed_target_cidrs must be a list of networks such as "10.20.0.0/16".')
        try:
            networks.append(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError:
            raise GuardConfigError('allowed_target_cidrs holds an entry that is not a network such as '
                                   '"10.20.0.0/16".') from None
    return tuple(networks)


def _hex_ipv4(text):
    """An address or mask of /proc/net/route: eight hex digits in the host's (little-endian) byte order."""
    return ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(text), 'little'))


def read_local_networks(route_files=ROUTE_FILES):
    """The networks of the runner's own routes, other than the default route: the networks its interfaces are attached
    to (and any other route an operator added). Missing files (not Linux) give none."""
    found = []
    ipv4, ipv6 = (tuple(route_files) + (None, None))[:2]
    if ipv4:
        try:
            with open(ipv4, encoding='ascii', errors='replace') as handle:
                lines = handle.read().splitlines()[1:]
        except OSError:
            lines = []
        for line in lines:
            fields = line.split()
            if len(fields) < 8:
                continue
            try:
                destination, mask = _hex_ipv4(fields[1]), _hex_ipv4(fields[7])
                network = ipaddress.IPv4Network(f'{destination}/{mask}', strict=False)
            except ValueError:
                continue
            if network.prefixlen:
                found.append(network)
    if ipv6:
        try:
            with open(ipv6, encoding='ascii', errors='replace') as handle:
                lines = handle.read().splitlines()
        except OSError:
            lines = []
        for line in lines:
            fields = line.split()
            if len(fields) < 10:
                continue
            try:
                prefix = int(fields[1], 16)
                destination = ipaddress.IPv6Address(bytes.fromhex(fields[0]))
                network = ipaddress.IPv6Network(f'{destination}/{prefix}', strict=False)
            except ValueError:
                continue
            # Not the default route, not one address alone (the host's own and its neighbours' entries), not multicast.
            if 0 < network.prefixlen < 128 and not network.is_multicast:
                found.append(network)
    return tuple(found)


def _plain(address):
    """The address to judge: the IPv4 address inside a mapped or NAT64 IPv6 address, else the address itself."""
    if address.version == 6:
        for prefix in _EMBEDDED_IPV4:
            if address in prefix:
                return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
    return address


def _within(address, networks):
    return any(address.version == network.version and address in network for network in networks)


class Guard:
    """`check_urls` refuses (DestinationRefused) a URL whose host resolves to an address of REFUSED_NETWORKS or of the
    runner's own networks, unless `allow_private` or one of `allowed` holds it. `resolver(host, port)` returns the
    host's addresses as strings (the default asks the system resolver); `local_networks` replaces the routes read from
    /proc (tests)."""

    def __init__(self, *, allow_private=False, allowed=(), resolver=None, local_networks=None):
        self.allow_private = bool(allow_private)
        self.allowed = tuple(allowed)
        self._resolver = resolver or system_resolver
        self._local_networks = local_networks

    def local_networks(self):
        return tuple(self._local_networks) if self._local_networks is not None else read_local_networks()

    def refused(self, address, local=()):
        """Whether one address (an `ipaddress` object) is refused."""
        if self.allow_private:
            return False
        plain = _plain(address)
        if _within(plain, self.allowed) or _within(address, self.allowed):
            return False
        return _within(plain, REFUSED_NETWORKS) or _within(plain, local) or _within(address, local)

    def check_urls(self, urls):
        """Every URL of `urls` (strings; anything that is not an http or https URL with a host is skipped: the step
        refuses it itself). Raises DestinationRefused for the first host with a refused address."""
        if self.allow_private:
            return
        local = None
        for url in urls:
            host, port = host_and_port(url)
            if host is None:
                continue
            if local is None:
                local = self.local_networks()
            for text in self._addresses(host, port):
                try:
                    address = ipaddress.ip_address(text.split('%', 1)[0])
                except ValueError:
                    continue
                if self.refused(address, local):
                    raise DestinationRefused(host)

    def _addresses(self, host, port):
        try:
            return [ipaddress.ip_address(host).compressed]       # an address literal: no lookup
        except ValueError:
            pass
        try:
            found = self._resolver(host, port)
        except (OSError, UnicodeError, ValueError):
            return []                                            # does not resolve: the step says it cannot reach it
        return list(found)[:MAX_ADDRESSES]


def host_and_port(url):
    """`(host, port)` of an http or https URL, or `(None, None)`."""
    if not isinstance(url, str):
        return None, None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None, None
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return None, None
    return parts.hostname, port or (443 if parts.scheme == 'https' else 80)


def system_resolver(host, port):
    """The host's addresses, as the system resolver gives them (the container's, so a Compose service name resolves to
    its private address and is refused)."""
    return sorted({info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
