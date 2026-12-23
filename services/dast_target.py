"""DAST-20-A: the address of a DAST scan target, parsed and normalised without the network.

One parser for the two places that need it: the definition's `target_url` option (`scan_definition_service`, kind
`url`) and the host allow-list (`dast_scan_host_service`). The application never resolves a name here or anywhere
else (internal plan DAST-20, 1.2: DNS inside the runner namespace can differ from the app's, and a
resolution at save time proves nothing at scan time); the control is the allow-list and the runner's egress policy.
What this module refuses is the shape of an address that can never be a scan target of ours:

- anything but `http` and `https`; a user name or password in the address; a query string or a fragment;
- an IP literal in any spelling a resolver or a browser would take (`127.0.0.1`, `2130706433`, `0x7f.1`, `0177.0.0.1`,
  `[::1]`, a full-width `１２７.０.０.１`), `localhost` and `*.localhost`;
- a host that is not a DNS name (an empty label, a label over 63 characters, a character outside letters, digits and
  hyphen after IDNA), a port outside 1..65535, a path with a character outside RFC 3986's.

The host is lower-cased and IDNA-encoded, one trailing dot is dropped, and a port equal to its scheme's default is
dropped, so two spellings of one address compare equal. A name that merely resolves to a private address (a public
DNS name pointing at 127.0.0.1) cannot be seen here; the egress policy of the runner namespace is what stops it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from utils.errors import N_

URL_MAX_LENGTH = 2048
HOST_MAX_LENGTH = 253
SCHEMES = ('http', 'https')
DEFAULT_PORTS = {'http': 80, 'https': 443}

_LABEL = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
#: A name whose last label is all digits or `0x` plus hex digits is an address in one of the numeric spellings (no
#: top-level domain is numeric), so it is an IP literal whatever the number of its parts.
_NUMERIC_LAST_LABEL = re.compile(r'^(0x[0-9a-f]*|[0-9]+)$')
_PORT = re.compile(r'^[0-9]{1,5}$')
_PATH = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")

#: code -> the sentence a person reads (marked here, translated where it is shown).
REFUSALS = {
    'empty': N_('Enter the web address to scan.'),
    'too_long': N_('The web address is longer than %(max)s characters.'),
    'characters': N_('The web address holds a space, a line break or another character it may not hold.'),
    'scheme': N_('The web address must start with http:// or https://.'),
    'userinfo': N_('The web address may not hold a user name or a password.'),
    'query': N_('The web address may not hold a query string or a fragment.'),
    'ip_literal': N_('The web address must name the host by its DNS name, not by an IP address.'),
    'localhost': N_('localhost and the names below it cannot be scanned.'),
    'host': N_('The host in the web address is not a valid DNS name.'),
    'port': N_('The port in the web address is not a number from 1 to 65535.'),
    'path': N_('The path of the web address holds a character it may not hold.'),
}


class TargetRefused(ValueError):
    """An address that cannot be a scan target. `code` is a key of `REFUSALS`; `params` fill its sentence."""

    def __init__(self, code, **params):
        self.code = code
        self.params = params
        super().__init__(REFUSALS[code] % params if params else REFUSALS[code])


@dataclass(frozen=True)
class Target:
    """A parsed address: `host` lower-case ASCII (IDNA), `port` None for the scheme's default, `path` starting with
    `/`, `url` the normalised text (what a definition stores and a job freezes)."""
    scheme: str
    host: str
    port: int | None
    path: str
    url: str

    @property
    def effective_port(self) -> int:
        return self.port if self.port is not None else DEFAULT_PORTS[self.scheme]


def normalize_hostname(host) -> str:
    """The DNS name `host` stands for: lower case, IDNA, no trailing dot. Raises `TargetRefused` for an IP literal in
    any spelling, `localhost` and `*.localhost`, and a name that is not a DNS name."""
    if not isinstance(host, str) or not host.strip():
        raise TargetRefused('host')
    host = host.strip().lower()
    if host.startswith('[') or ':' in host:
        raise TargetRefused('ip_literal')
    if host.endswith('.'):
        host = host[:-1]
    if not host:
        raise TargetRefused('host')
    try:
        ascii_host = host.encode('idna').decode('ascii')
    except UnicodeError:
        raise TargetRefused('host') from None
    ascii_host = ascii_host.lower()
    labels = ascii_host.split('.')
    if _NUMERIC_LAST_LABEL.match(labels[-1]):
        raise TargetRefused('ip_literal')
    if ascii_host == 'localhost' or labels[-1] == 'localhost':
        raise TargetRefused('localhost')
    if len(ascii_host) > HOST_MAX_LENGTH or not all(_LABEL.match(label) for label in labels):
        raise TargetRefused('host')
    return ascii_host


def parse_target(url) -> Target:
    """Parse and normalise a scan target address; raise `TargetRefused` (never a bare ValueError) when it cannot be
    one. Pure: no DNS, no network."""
    if not isinstance(url, str) or not url.strip():
        raise TargetRefused('empty')
    url = url.strip()
    if len(url) > URL_MAX_LENGTH:
        raise TargetRefused('too_long', max=URL_MAX_LENGTH)
    if any(char == '\\' or unicodedata.category(char)[0] in 'CZ' for char in url):
        raise TargetRefused('characters')
    scheme, separator, rest = url.partition('://')
    scheme = scheme.lower()
    if not separator or scheme not in SCHEMES:
        raise TargetRefused('scheme')
    if '?' in rest or '#' in rest:
        raise TargetRefused('query')
    authority, slash, tail = rest.partition('/')
    path = slash + tail
    if '@' in authority:
        raise TargetRefused('userinfo')
    if authority.startswith('[') or authority.count(':') > 1:
        raise TargetRefused('ip_literal')
    hostname, colon, port_text = authority.partition(':')
    port = None
    if colon:
        if not _PORT.match(port_text) or not 1 <= int(port_text) <= 65535:
            raise TargetRefused('port')
        port = int(port_text)
        if port == DEFAULT_PORTS[scheme]:
            port = None
    host = normalize_hostname(hostname)
    if not _PATH.match(path):
        raise TargetRefused('path')
    path = path or '/'
    netloc = host if port is None else f'{host}:{port}'
    return Target(scheme=scheme, host=host, port=port, path=path, url=f'{scheme}://{netloc}{path}')
