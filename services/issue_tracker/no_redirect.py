"""services/issue_tracker/no_redirect.py -- `urlopen` that follows no redirect, for the adapters that still use urllib.

`urllib.request.urlopen`'s redirect handler copies the request's headers, `Authorization` included, to whatever host
a 3xx names: a tracker (or whoever sits in front of it) could be told to send the credential elsewhere. The Jira and
Azure DevOps adapters call `urlopen` from here instead; a 3xx raises `RedirectRefused` before anything is sent to the
new address. `IntegrationHttp` (GitLab, GitHub App) refuses redirects the same way on its side. Since sec-082b L9 the
legacy GitHub (`GITHUB_API_TOKEN`) path calls it too.

`read_capped` reads an answer's body up to a limit (sec-082b L5): the legacy paths read at most
`http.RESPONSE_MAX_BYTES` of an answer (`TooLarge` beyond it) and `http.ERROR_BODY_MAX_BYTES` of a refusal, as
`IntegrationHttp` does. Their per-read socket timeout is the request's `timeout`.
"""
import logging
import urllib.error
import urllib.request

from services.integrations.http import ERROR_BODY_MAX_BYTES, RESPONSE_MAX_BYTES
from services.issue_tracker.errors import IntegrationFailure, REJECTED

logger = logging.getLogger(__name__)


class RedirectRefused(urllib.error.URLError):
    """The tracker answered with a 3xx. `status` is its code; the address it named is not kept (it is only logged)."""

    def __init__(self, status):
        super().__init__(f'redirect refused (HTTP {status})')
        self.status = status


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None     # the default error handler then raises the 3xx as an HTTPError


_OPENER = urllib.request.build_opener(_RefuseRedirects)


def urlopen(req, timeout=None):
    """`urllib.request.urlopen(req, timeout=...)` without redirects; a 3xx raises `RedirectRefused`."""
    try:
        return _OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as error:
        if 300 <= error.code < 400:
            logger.warning("[TRACKER_REDIRECT] %s answered HTTP %s with a redirect to %r; not followed",
                           req.full_url.split('?', 1)[0], error.code, (error.headers or {}).get('Location'))
            raise RedirectRefused(error.code) from None
        raise


def redirect_failure(provider, exc):
    """The sentence for a refused redirect. Names the provider and what to check; no address, no credential."""
    return IntegrationFailure(
        f"{provider} answered with a redirect, which is not followed because it would carry the credential to "
        f"another address. Check the {provider} address in Settings.",
        status=exc.status, error_class=REJECTED)


class TooLarge(ValueError):
    """An answer larger than the legacy path reads."""

    def __init__(self, limit):
        super().__init__(f'the answer is larger than {limit} bytes; it is not read')


def read_capped(fp, limit):
    """`(data, over)`: at most `limit` bytes of a urllib answer `fp` (a response or an `HTTPError`), and whether it had
    more. The rest is never read."""
    data = fp.read(limit + 1) or b''
    return data[:limit], len(data) > limit


def read_answer(fp):
    """An answer's body, at most `RESPONSE_MAX_BYTES`; `TooLarge` beyond it."""
    data, over = read_capped(fp, RESPONSE_MAX_BYTES)
    if over:
        raise TooLarge(RESPONSE_MAX_BYTES)
    return data


def read_refusal(fp):
    """A refusal's body, cut at `ERROR_BODY_MAX_BYTES` (it only goes to the log)."""
    return read_capped(fp, ERROR_BODY_MAX_BYTES)[0]
