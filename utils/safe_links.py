"""Links built from stored data (SEC-04).

Jinja escapes quotes in `href="{{ value }}"`, not the URL scheme, so a stored
`javascript:...` becomes a working link that runs in this application's origin
when someone clicks it. The repository URL an import sends
(`source_code_management_uri`) reached four such links unchecked, and any CI
job holding an import token can set it.

- `safe_href` is the render-side filter: only http(s), mailto, a same-site path
  or a fragment survive; anything else renders as `#`.
- `http_repository_url` is the write-side check: a repository address is stored
  only when it is an http(s) URL. Anything else -- including the SSH scp form
  `git@host:group/repo`, which is not a link a browser can open -- is dropped
  and reported, and the import still succeeds.

SEC-14b: the server never stores credentials inside a repository address. An
http(s) address with userinfo (`https://user:secret@host/x.git`) is stored as
`https://host/x.git`; its query and fragment (`?private_token=...`, `#...`) go
with it, since nothing that reads a repository address needs them. The notice
says what was removed and never repeats it. Every writer reaches this through
`http_repository_url` / `repository_address`; the address columns' model
validators (`strip_url_userinfo`) are the backstop for a writer that does not.
"""
import re
from collections import namedtuple
from urllib.parse import urlsplit, urlunsplit

SAFE_HREF_SCHEMES = ('http', 'https', 'mailto')
REPOSITORY_URL_IGNORED = "{field} ignored: only http(s) is accepted"
REPOSITORY_URL_CLEANED = "{field}: {parts} removed from the address before it was stored"

#: The userinfo of an http(s) address: everything between `scheme://` and the last `@` of the authority (the part that
#: ends at the first `/`, `?` or `#`), which is where URL parsers end it too. An `@` in the path is a path.
_USERINFO = re.compile(r'^(\s*https?://)[^/?#]*@', re.IGNORECASE)

#: `url` is None when the value was ignored (then `warning` says so); `removed` lists what was taken out of a stored
#: address, from ('credentials', 'query string', 'fragment').
RepositoryAddress = namedtuple('RepositoryAddress', 'url warning removed')


def safe_href(value):
    """`value` if it is safe to put in an href, else '#'."""
    if value is None:
        return '#'
    text = str(value).strip()
    if not text:
        return '#'
    try:
        parts = urlsplit(text)   # also drops tab/CR/LF, so "java\tscript:" is seen as javascript
    except ValueError:
        return '#'
    if parts.scheme:
        return text if parts.scheme.lower() in SAFE_HREF_SCHEMES else '#'
    # No scheme: allow a same-site path or a fragment. `//host` and `/\host` leave the site.
    if text.startswith('#') or (text.startswith('/') and not text.startswith(('//', '/\\')) and '\\' not in text):
        return text
    return '#'


def strip_url_userinfo(value):
    """`value` without the userinfo of an http(s) address; anything else (None, '', 'main', an ssh remote) as it is.
    The model validators' backstop: it changes nothing else, so no writer's other behaviour moves."""
    if isinstance(value, str):
        return _USERINFO.sub(r'\1', value)
    return value


def _join(parts):
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def repository_address(value, field='source_code_management_uri'):
    """`RepositoryAddress(url, warning, removed)` for what a writer was sent.

    - empty: (None, None, ());
    - an http(s) address with a host: stored as it is, except that its userinfo, query and fragment are removed; the
      warning names what was removed and never repeats it;
    - anything else (an SSH remote, another scheme, no host, unreadable): (None, "<field> ignored: ...", ()). The
      warning does not repeat the value either.
    """
    text = (value or '').strip() if isinstance(value, str) or value is None else str(value).strip()
    if not text:
        return RepositoryAddress(None, None, ())
    ignored = RepositoryAddress(None, REPOSITORY_URL_IGNORED.format(field=field), ())
    try:
        parts = urlsplit(text)
    except ValueError:
        return ignored
    if parts.scheme.lower() not in ('http', 'https') or not parts.netloc:
        return ignored
    credentials = '@' in parts.netloc
    if not (credentials or '?' in text or '#' in text):
        return RepositoryAddress(text, None, ())
    host = parts.netloc.rpartition('@')[2]
    if not host:
        return ignored                  # `https://user:secret@/x`: nothing is left once the credentials are gone
    removed = tuple(name for name, present in (('credentials', credentials), ('query string', bool(parts.query)),
                                               ('fragment', bool(parts.fragment))) if present)
    cleaned = urlunsplit((parts.scheme.lower(), host, parts.path, '', ''))
    warning = REPOSITORY_URL_CLEANED.format(field=field, parts=_join(removed)) if removed else None
    return RepositoryAddress(cleaned, warning, removed)


def http_repository_url(value, field='source_code_management_uri'):
    """(url, warning): the http(s) address to store, or None for anything else non-empty. A warning with a url means
    the address was stored with something taken out (credentials, query, fragment); with None, that it was ignored."""
    address = repository_address(value, field)
    return address.url, address.warning
