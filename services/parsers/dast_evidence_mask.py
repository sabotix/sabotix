"""DAST-11: secrets in DAST evidence are masked when the report is parsed, so they never reach the database.

A web scanner's evidence is the part of a request or response that proved the alert: a `Set-Cookie` value, a token
in a URL's query, a bearer token in a header, a JWT in a page. The finding page shows it to everyone who can open the
finding, and it is kept for the finding's life (owner decision, 2026-10-25: mask at parse, no purge). So every DAST
parser runs its findings through `mask_dast_findings` once its identities are final.

What is masked (the value only; the name stays, so a reader still sees which header or parameter it was):

- the value of a header in `SECRET_HEADERS` (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, ...), as a
  `Name: value` line or as a JSON `"Name": "value"`. A cookie header keeps its cookie names and attributes
  (`Set-Cookie: sid=[masked]; Path=/; HttpOnly`); an `Authorization` header keeps its scheme (`Bearer [masked]`);
- the credential after `Bearer` or `Basic` anywhere in the text;
- the value of a query, form, fragment or path parameter whose name looks like a secret (`is_secret_name`), and of a
  JSON member or a hidden form field with such a name;
- a JWT-shaped string anywhere (`eyJ...`), a token with a published prefix (`SECRET_PREFIXES`) and the login in
  `scheme://user:password@host`.

What is never touched: the finding's identity (`unique_id_from_tool`, `endpoint_param`, which holds a name, and the
hash inputs; a parser masks after it has built them), titles, and any text with none of the shapes above. The marker
is the constant `MASK`; masking text that is already masked changes nothing.

Not a secret detector for free text: there is no shared one in the repository (`redact_secret` shortens a value it is
handed, and the runner log table in `services/scan_log_service.py` is mirrored in the runner image and cannot be
imported here), so the published token prefixes below are a copy of the ones that table masks, plus Slack and Stripe.
"""
import re

from .dast_exchange import EXCHANGE_KEYS, bound_exchange

MASK = '[masked]'

#: Header names whose value is a credential (compared case-insensitively). One list; add a name here and nowhere else.
SECRET_HEADERS = (
    'authorization', 'proxy-authorization', 'x-forwarded-authorization',
    'cookie', 'set-cookie',
    'x-api-key', 'api-key', 'apikey', 'x-apikey', 'x-goog-api-key', 'ocp-apim-subscription-key',
    'x-auth-token', 'x-access-token', 'x-session-token', 'x-session-id', 'x-amz-security-token',
    'x-csrf-token', 'x-xsrf-token', 'csrf-token', 'private-token', 'x-gitlab-token',
)

#: Parameter names (lower case, with `-`, `_`, `.` and brackets taken out) whose value is a credential.
SECRET_PARAM_NAMES = frozenset({
    'token', 'accesstoken', 'refreshtoken', 'idtoken', 'authtoken', 'csrftoken', 'xsrftoken', 'apitoken',
    'apikey', 'password', 'passwd', 'pwd', 'passphrase', 'secret', 'clientsecret',
    'session', 'sessionid', 'sessid', 'sid', 'jsessionid', 'phpsessid', 'aspsessionid',
    'jwt', 'code', 'auth', 'authorization', 'cookie', 'signature', 'sig', 'xamzsignature', 'xamzsecuritytoken',
})

#: A word of a longer name (`otuToken`, `user_password`, `client-secret`) that makes it a secret's name.
SECRET_PARAM_WORDS = frozenset({'token', 'password', 'passwd', 'secret', 'jwt', 'apikey', 'passphrase', 'credential',
                                'credentials'})

#: Published token prefixes (GitLab, GitHub, Docker Hub, npm, Semgrep, AWS access keys, Google OAuth, Slack, Stripe and
#: this application's own API tokens), with the length the format has after it.
SECRET_PREFIXES = (
    r'(?:glpat-|gldt-|glcbt-|glrt-|glptt-|glft-|gloas-|gh[pousr]_|github_pat_|dckr_pat_|sec_live_|xox[abprs]-'
    r'|(?:sk|rk)_live_)[A-Za-z0-9_-]{8,}',
    r'npm_[A-Za-z0-9]{30,}',
    r'sgp_[A-Za-z0-9]{10,}',
    r'(?:AKIA|ASIA)[0-9A-Z]{16}\b',
    r'ya29\.[\w-]{20,}',
)

_AUTH_SCHEMES = ('bearer', 'basic', 'digest', 'negotiate', 'ntlm', 'token', 'hawk', 'oauth', 'aws4-hmac-sha256')

_WORDS = re.compile(r'[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+')


def is_secret_name(name) -> bool:
    """Whether a parameter name looks like it holds a credential: `password`, `access_token`, `otuToken`, `jsessionid`."""
    name = str(name or '').strip()
    if not name:
        return False
    if re.sub(r'[-_.\[\]\s]', '', name).lower() in SECRET_PARAM_NAMES:
        return True
    return any(word.lower() in SECRET_PARAM_WORDS for word in _WORDS.findall(name))


# --- patterns --------------------------------------------------------------------------------------------------------
# Every one runs in linear time: a name is bounded, no quantifier is nested, and none starts at every character.

_USERINFO = re.compile(r'(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/@?#]+@')

_HEADER = re.compile(
    r'(?<![\w-])(?P<name>' + '|'.join(re.escape(h) for h in sorted(SECRET_HEADERS, key=len, reverse=True)) + r')'
    r'''(?P<sep>["']?[ \t]*:[ \t]*)(?:(?P<q>["'])(?P<qv>[^"'\r\n]*)(?P=q)|(?P<v>[^\r\n']*))''', re.IGNORECASE)

#: A header line whose name is not in `SECRET_HEADERS` but reads like a secret's (`sessionId: ...`, `X-Refresh-Token: ...`).
#: Only at the start of a line: elsewhere a `name: value` is prose.
_NAMED_HEADER = re.compile(r"""(?m)^(?P<indent>[ \t]*)(?P<name>[A-Za-z][\w-]{0,63})(?P<sep>[ \t]*:[ \t]*)(?P<v>[^\r\n']*)$""")

#: Names that are a secret as a parameter (`?code=`) but a plain word at the start of a line.
_NOT_A_HEADER = frozenset({'code'})

_SCHEME_TOKEN = re.compile(r'(?i)\b(?P<scheme>bearer|basic)(?P<gap>\s+)(?P<tok>[A-Za-z0-9\-._~+/]{8,}={0,2})')

_JWT = re.compile(r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*){0,2}')
_PREFIXED = re.compile(r'(?<![A-Za-z0-9_-])(?:' + '|'.join(SECRET_PREFIXES) + r')')

_PARAM = re.compile(r'''(?P<pre>[?&;#])(?P<name>[^=&;?#\s"'<>\[\]]{1,64}(?:\[[^\]\s]{0,32}\])?)=(?P<val>[^&;?\s#"'<>]+)''')

_JSON_MEMBER = re.compile(r'''(?P<key>["'](?P<name>[\w.\-]{1,64})["']\s*:\s*)(?P<q>["'])(?P<val>[^"'\r\n]*)(?P=q)''')

_INPUT = re.compile(r'''(?is)(?P<head><input\b[^>]{0,400}?\bname\s*=\s*["'](?P<name>[^"']{1,64})["'][^>]{0,400}?'''
                    r'''\bvalue\s*=\s*["'])(?P<val>[^"']+)(?P<tail>["'])''')


def _credential_like(token: str) -> bool:
    """A token after `Bearer` or `Basic` rather than the next word of a sentence ("Basic authentication")."""
    return (any(c.isdigit() for c in token) or any(c.isupper() for c in token[1:])
            or any(c in '.+/=_' for c in token))


def _mask_pairs(value: str, first_only: bool) -> str:
    """`a=1; b=2` as `a=[masked]; b=[masked]`. A `Set-Cookie` value keeps the attributes after its first pair."""
    parts = value.split(';')
    for index, part in enumerate(parts):
        if first_only and index:
            break
        name, equals, rest = part.partition('=')
        if equals and rest.strip() and rest.strip() != MASK:
            lead = rest[:len(rest) - len(rest.lstrip())]
            parts[index] = f'{name}={lead}{MASK}'
    return ';'.join(parts)


_TOKEN = re.compile(r"""(\s*["']?)([^\s'"]+)""")


def _mask_first_token(value: str) -> str:
    """The first word of `value` as `MASK`, the rest as it was: a header's value is one word, and the text after it
    (`... and then ...` in an issue's prose, a closing quote in a curl command) is not part of it."""
    match = _TOKEN.match(value)
    if not match or match.group(2) == MASK:
        return value
    return f'{match.group(1)}{MASK}{value[match.end():]}'


def _mask_header_value(name: str, value: str) -> str:
    stripped = value.strip()
    if not stripped or stripped == MASK:
        return value
    if name == 'cookie':
        return _mask_pairs(value, first_only=False)
    if name == 'set-cookie':
        return _mask_pairs(value, first_only=True)
    if name in ('authorization', 'proxy-authorization', 'x-forwarded-authorization'):
        scheme, gap, rest = stripped.partition(' ')
        if scheme.lower() in _AUTH_SCHEMES:
            if not rest.strip():
                return value
            if scheme.lower() == 'digest':
                return f'{scheme} {MASK}' if rest.strip() != MASK else value
            return f'{scheme} {_mask_first_token(rest)}'
    return _mask_first_token(value)


def _header(match):
    quoted = match.group('q')
    value = match.group('qv') if quoted else match.group('v')
    masked = _mask_header_value(match.group('name').lower(), value)
    body = f'{quoted}{masked}{quoted}' if quoted else masked
    return f"{match.group('name')}{match.group('sep')}{body}"


def _named_header(match):
    name = match.group('name')
    if (name.lower() in SECRET_HEADERS or not is_secret_name(name)
            or re.sub(r'[-_.]', '', name).lower() in _NOT_A_HEADER):
        return match.group(0)
    return f"{match.group('indent')}{name}{match.group('sep')}{_mask_first_token(match.group('v'))}"


def _scheme_token(match):
    if not _credential_like(match.group('tok')):
        return match.group(0)
    return f"{match.group('scheme')}{match.group('gap')}{MASK}"


def _param(match):
    if not is_secret_name(match.group('name')):
        return match.group(0)
    return f"{match.group('pre')}{match.group('name')}={MASK}"


def _json_member(match):
    if not is_secret_name(match.group('name')) or not match.group('val') or MASK in match.group('val'):
        return match.group(0)
    return f"{match.group('key')}{match.group('q')}{MASK}{match.group('q')}"


def _input(match):
    if not is_secret_name(match.group('name')) or match.group('val') == MASK:
        return match.group(0)
    return f"{match.group('head')}{MASK}{match.group('tail')}"


def mask_text(text):
    """`text` with every secret value in it replaced by `MASK`; anything that is not a string is returned as it is."""
    if not isinstance(text, str) or not text:
        return text
    text = _USERINFO.sub(rf'\1{MASK}@', text)
    text = _HEADER.sub(_header, text)
    if ':' in text:
        text = _NAMED_HEADER.sub(_named_header, text)
    text = _SCHEME_TOKEN.sub(_scheme_token, text)
    text = _JWT.sub(MASK, text)
    text = _PREFIXED.sub(MASK, text)
    if '=' in text:
        if '://' not in text and not any(c.isspace() for c in text) and text[0] not in '?&;#':
            # A form body on its own (`a=1&password=x`, an `attack` or `evidence` field): its first pair has no `&`.
            text = _PARAM.sub(_param, '&' + text)[1:]
        else:
            text = _PARAM.sub(_param, text)
    if ':' in text:
        text = _JSON_MEMBER.sub(_json_member, text)
    if '<input' in text.lower():
        text = _INPUT.sub(_input, text)
    return text


def mask_value(value):
    """`mask_text` over a string, or over every string inside a dict or list (keys stay)."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {key: mask_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_value(item) for item in value]
    return value


def mask_exchange(text):
    """A stored request or response (DAST-10) with its secrets masked, then cut to `EXCHANGE_LIMIT`.

    The head (request or status line and the headers) and the body are masked apart, because a body is not a line of
    a header block: a form body `password=x` has no `&` or `?` in front of its first pair, and a whole message has
    whitespace, so `mask_text` would read it as prose. Each body line with no whitespace is also masked on its own,
    for a form body that follows other lines. The cut comes last: it never leaves half of a secret in the text."""
    if not isinstance(text, str) or not text:
        return text
    head, separator, body = text.replace('\r\n', '\n').partition('\n\n')
    lines = mask_text(body).split('\n')
    body = '\n'.join(mask_text(line) if '=' in line and not any(c.isspace() for c in line) else line
                     for line in lines)
    return bound_exchange(mask_text(head) + separator + body)


def mask_evidence(evidence):
    """`dast_evidence` with every string masked; `request` and `response` as an exchange (`mask_exchange`)."""
    if not isinstance(evidence, dict):
        return mask_value(evidence)
    return {key: mask_exchange(item) if key in EXCHANGE_KEYS and isinstance(item, str) else mask_value(item)
            for key, item in evidence.items()}


#: The text fields of a `ParsedFinding` that can carry a request's or a response's text. Identity fields are not here.
MASKED_FIELDS = ('description', 'mitigation', 'steps_to_reproduce', 'refs', 'file_path')


def mask_dast_findings(findings):
    """Mask every finding in `findings` in place and return the list.

    Call it once, after the parser has built each finding's identity (`unique_id_from_tool`, `disambiguate`,
    `collapse_same_identity`): the identity reads the report's own text, and masking must not move it.
    """
    for finding in findings:
        for field in MASKED_FIELDS:
            setattr(finding, field, mask_text(getattr(finding, field, '')))
        if getattr(finding, 'dast_evidence', None):
            finding.dast_evidence = mask_evidence(finding.dast_evidence)
    return findings
