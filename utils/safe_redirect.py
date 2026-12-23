"""Where a user-supplied "go here next" value may send the browser.

Only a path on this site. Everything else is an open redirect: the login flow
sends the user to it right after they authenticate, which is exactly the link a
phishing mail wants to hand out.

`urlparse()` alone is not the check. It reads `/\\evil.com` as a path (no
scheme, no netloc), but browsers treat a backslash as a slash in http(s) URLs,
so the Location header `/\\evil.com` sends them to `//evil.com` -- another
host. Browsers also strip tabs and newlines from URLs, which turns `/\\t/evil.com`
into `//evil.com`. So the rule is spelled out character by character here.
"""
from urllib.parse import urlsplit


def safe_local_path(value):
    """`value` when it is a same-site path such as `/findings?x=1#y`, else None.

    Rejected: anything not starting with a single `/` (absolute URLs,
    `javascript:`, bare names), scheme-relative `//host`, any backslash, and any
    ASCII control character.
    """
    if not value or not isinstance(value, str):
        return None
    if not value.startswith('/') or value.startswith('//'):
        return None
    if '\\' in value:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value):
        return None
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return None
    return value


def safe_referrer():
    """The Referer of the current request as a same-site path, else None.

    For "go back to the page the form was on" redirects (SEC-01). A Referer is
    an absolute URL, so it is accepted only when its host is this request's
    host, and what remains (path and query) must pass `safe_local_path`.

    Only the host is compared, not the scheme: there is no ProxyFix, so behind
    the TLS-terminating ingress Flask sees `http` while the browser's Referer
    says `https`. The host is what decides where the browser goes; the redirect
    is built from the path alone and inherits the page's scheme.
    """
    from flask import has_request_context, request
    if not has_request_context():
        return None
    referrer = request.referrer
    if not referrer or not isinstance(referrer, str):
        return None
    try:
        parts = urlsplit(referrer)
    except ValueError:
        return None
    if parts.scheme not in ('http', 'https') or not parts.netloc:
        return None
    if parts.netloc.lower() != (request.host or '').lower():
        return None
    return safe_local_path(parts.path + (f'?{parts.query}' if parts.query else ''))
