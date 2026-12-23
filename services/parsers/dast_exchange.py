"""DAST-10: the request and the response a web scanner recorded, kept as bounded text in `dast_evidence`.

Burp (base64 `<request>` / `<response>`), Nuclei (`request`, `response`) and GitLab DAST (`evidence.request`,
`evidence.response`) hand over the HTTP exchange that proved the finding. ZAP's XML has none. It is evidence, never
identity: nothing here reaches `unique_id_from_tool`, a hash input or a title.

The order is fixed, and a parser does not choose it:

1. a parser stores `exchange_text(...)`: decoded as text (UTF-8, a bad byte becomes U+FFFD), line ends normalised,
   control characters dropped, and cut at `RAW_LIMIT` so masking never reads a whole 5 MB body;
2. `mask_dast_findings` masks it (`dast_evidence_mask.mask_exchange`), headers and body apart;
3. only then `bound_exchange` cuts it to `EXCHANGE_LIMIT`, so a cut never leaves half a secret behind.

The text is rendered escaped inside `<pre>` on the finding page; nothing in it becomes a link.
"""
import base64
import binascii
import unicodedata

#: What a stored request or response may hold, including the `TRUNCATED` marker. Headers come first, so the body is
#: what a cut removes.
EXCHANGE_LIMIT = 8000

#: What a parser keeps before masking: four times the stored size, so the mask reads a bounded amount per finding.
RAW_LIMIT = 4 * EXCHANGE_LIMIT

TRUNCATED = '\n[truncated]'

#: The `dast_evidence` keys this module owns.
EXCHANGE_KEYS = ('request', 'response')

#: Unicode bidirectional controls: invisible, and able to make a line read in another order than it was written.
_BIDI = frozenset('‎‏‪‫‬‭‮⁦⁧⁨⁩')

# How far back from a raw cut a whitespace is looked for: a secret holds none, so cutting there never leaves a
# token's front half in the text.
_CUT_LOOKBACK = 4096


def _printable(text: str) -> str:
    return ''.join(ch for ch in text
                   if ch in '\n\t' or (ch not in _BIDI and unicodedata.category(ch) not in ('Cc', 'Cs')))


def exchange_text(value, limit: int = RAW_LIMIT) -> str:
    """`value` (text or bytes) as clean exchange text, or '' for anything else.

    A bad byte is replaced, not an error; `\\r\\n` and `\\r` become `\\n`; control characters other than newline and
    tab are dropped. Cut at `limit` on a whitespace when there is one in the last stretch."""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value[:limit * 4]).decode('utf-8', errors='replace')
    elif isinstance(value, str):
        text = value[:limit * 2].encode('utf-8', errors='replace').decode('utf-8', errors='replace')
    else:
        return ''
    text = _printable(text.replace('\r\n', '\n').replace('\r', '\n')).strip()
    if len(text) <= limit:
        return text
    cut = text[:limit]
    boundary = max(cut.rfind('\n'), cut.rfind(' '))
    return (cut[:boundary] if boundary >= limit - _CUT_LOOKBACK else cut).rstrip()


def base64_text(value, limit: int = RAW_LIMIT) -> str:
    """The text a base64 value decodes to (`exchange_text`), or '' when it is not base64.

    Only a prefix is decoded: a body is rarely wanted past the limit, and a 5 MB one is not."""
    if not isinstance(value, str):
        return ''
    packed = ''.join(value[:limit * 2].split())[:(limit * 4 // 3) + 8]
    packed = packed[:len(packed) - len(packed) % 4]
    try:
        raw = base64.b64decode(packed, validate=True)
    except (binascii.Error, ValueError):
        return ''
    return exchange_text(raw, limit)


def bound_exchange(text, limit: int = EXCHANGE_LIMIT) -> str:
    """`text` cut to `limit` characters, the marker included. Call it on masked text only."""
    if not isinstance(text, str) or len(text) <= limit:
        return text
    return text[:limit - len(TRUNCATED)].rstrip() + TRUNCATED


def request_line(request) -> tuple:
    """`(METHOD, path)` from a stored request's first line, the path without query or fragment; `('', '')` when the
    line is not `METHOD target [version]` with a path. The target may be a path or an absolute URL
    (`GET /a?b=1 HTTP/1.1`, `GET https://host/a?b=1`)."""
    if not isinstance(request, str):
        return '', ''
    parts = request.lstrip().split('\n', 1)[0].split()
    if len(parts) < 2 or not (3 <= len(parts[0]) <= 10 and parts[0].isascii() and parts[0].isalpha()
                              and parts[0].isupper()):
        return '', ''
    target = parts[1]
    if '://' in target:
        target = target.split('://', 1)[1]
        target = '/' + target.split('/', 1)[1] if '/' in target else '/'
    path = target.split('#', 1)[0].split('?', 1)[0]
    return (parts[0], path) if path.startswith('/') else ('', '')
