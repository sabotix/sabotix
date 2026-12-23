"""services/integrations/scm/dependency_updates.py -- what GitLab's and GitHub's dependency update reads share (INTG-04
part D, plan §3.6, D16).

The "Dependency updates" page (`/renovate`) lists the open merge and pull requests of Renovate and Dependabot. Each
SCM provider reads its own (`ScmProvider.list_dependency_updates`); this module holds what both need:

- **Pages:** at most `MAX_PAGES` pages of `PER_PAGE` per repository, oldest first. The next page is the one the host
  names (`X-Next-Page`, else the `Link` header's `rel="next"`); a host that names none (a recorded answer) gets the
  next one only when the page was full. A request is made for the first page as before; a second only past 100.
- **Conditional requests (D16):** each page's `ETag` and what was read from it are kept in this process, per
  connection, repository and page. The next read sends `If-None-Match`; a `304 Not Modified` reuses the page. GitHub
  does not count a 304 against the rate limit. A host that sends no `ETag` is asked as before.
- **Resuming (GitHub, §3.7):** a walk that stops under the rate limit reserve or in a cool-down records where it
  stopped (`cursor`), and the next run starts there. The repositories it did not reach keep their last list
  (`last_items`) rather than disappearing from the page. `hold_until` keeps the next run from asking anything before
  the rate limit's reset.

The cursor, the last lists and the hold are shared by every worker and pod (sec-082b L7): `renovate_refresh` is
claimed per run, and any of the scheduler processes may win the next run, so a walk cut at its budget has to resume
where it stopped in whichever process runs next, with the lists it kept. They live in the application's shared cache
(`app.config['CACHE']`, Valkey in production; `_common.shared_set`) with a TTL (`_common.SHARED_STATE_TTL_SECONDS`;
a hold until it ends), and in this process too: outside an application context, or while the cache cannot be
reached, the process's copy is read, as before. The pages and their `ETag`s stay in this process (D16): a page asked
again unconditionally costs one request, not a wrong list. Nothing goes to the database. Keys carry the connection
key (`connection.key`: its id, `legacy:<provider>` for a virtual one), so connections, and with them organisations,
never share an entry.
"""
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit

from services.integrations.http import header_value
from services.integrations.scm import _common

#: Pages read per repository (plan §3.6 `DEPENDENCY_PR_MAX_PAGES`) and their size.
MAX_PAGES = 3
PER_PAGE = 100
#: Renovate's commit message convention, the rule the page has always used.
TITLE_PREFIXES = ('chore(deps):', 'fix(deps):')
#: The repositories whose pages are remembered, per process; the least recently read are dropped first.
MAX_REMEMBERED_REPOSITORIES = 5000

BOT_RENOVATE = 'renovate'
BOT_DEPENDABOT = 'dependabot'
BOT_UNKNOWN = 'unknown'

_NEXT_LINK = re.compile(r'<([^>]*)>\s*;\s*rel="?next"?', re.IGNORECASE)


@dataclass(frozen=True)
class Page:
    etag: str | None
    items: tuple
    next_page: int | None


_LOCK = threading.Lock()
_PAGES = OrderedDict()      # (connection key, repository) -> {page number: Page}
_ITEMS = {}                 # (connection key, repository) -> tuple of items, the last full read
_CURSORS = {}               # connection key -> the repository the next walk starts at
_HOLDS = {}                 # connection key -> epoch seconds before which the walk asks nothing

#: The shared cache's namespace for this module (`_common.shared_get`).
_SHARED = 'deps'


def _generation(key):
    """The connection's generation in the shared cache: `reset(key)` moves its kept lists to a new one."""
    value = _common.shared_get(_SHARED, f'{key}:gen')
    return 0 if _common.is_missing(value) or not isinstance(value, int) else value


def _items_name(key, repository):
    return f'{key}:{_generation(key)}:items:{_common.digest(repository)}'


def reset(connection_key=None):
    """Forget everything (every connection when None): pages, last lists, cursors and holds, here and in the shared
    cache."""
    with _LOCK:
        if connection_key is None:
            _PAGES.clear()
            _ITEMS.clear()
            _CURSORS.clear()
            _HOLDS.clear()
        else:
            key = str(connection_key)
            for entry in [entry for entry in _PAGES if entry[0] == key]:
                _PAGES.pop(entry, None)
            for entry in [entry for entry in _ITEMS if entry[0] == key]:
                _ITEMS.pop(entry, None)
            _CURSORS.pop(key, None)
            _HOLDS.pop(key, None)
    if connection_key is None:
        _common.shared_forget_all(_SHARED)
        return
    key = str(connection_key)
    _common.shared_delete(_SHARED, f'{key}:cursor')
    _common.shared_delete(_SHARED, f'{key}:hold')
    _common.shared_set(_SHARED, f'{key}:gen', _generation(key) + 1, _common.SHARED_STATE_TTL_SECONDS)


def cached_page(connection_key, repository, page):
    with _LOCK:
        return (_PAGES.get((str(connection_key), repository)) or {}).get(page)


def keep_page(connection_key, repository, page, etag, items, next_page):
    """Remember a page read with a 200. Without an `ETag` there is nothing to ask conditionally, so nothing is kept."""
    if not etag:
        return
    entry = (str(connection_key), repository)
    with _LOCK:
        pages = _PAGES.pop(entry, None) or {}
        pages[page] = Page(etag=str(etag), items=tuple(items), next_page=next_page)
        _PAGES[entry] = pages
        while len(_PAGES) > MAX_REMEMBERED_REPOSITORIES:
            dropped, _ = _PAGES.popitem(last=False)
            _ITEMS.pop(dropped, None)


def keep_items(connection_key, repository, items):
    key = str(connection_key)
    kept = tuple(items)
    with _LOCK:
        _ITEMS[(key, repository)] = kept
    _common.shared_set(_SHARED, _items_name(key, repository), kept, _common.SHARED_STATE_TTL_SECONDS)


def last_items(connection_key, repository):
    """The items of the repository's last complete read (by any process while the shared cache has it), or None."""
    key = str(connection_key)
    found = _common.shared_get(_SHARED, _items_name(key, repository))
    if _common.is_missing(found):
        with _LOCK:
            found = _ITEMS.get((key, repository))
    return list(found) if found is not None else None


def forget(connection_key, repository):
    """The repository is gone or refused: drop its pages and its last list."""
    key = str(connection_key)
    entry = (key, repository)
    with _LOCK:
        _PAGES.pop(entry, None)
        _ITEMS.pop(entry, None)
    _common.shared_delete(_SHARED, _items_name(key, repository))


def cursor(connection_key):
    key = str(connection_key)
    found = _common.shared_get(_SHARED, f'{key}:cursor')
    if _common.is_missing(found):
        with _LOCK:
            return _CURSORS.get(key)
    return found


def set_cursor(connection_key, repository):
    key = str(connection_key)
    with _LOCK:
        _CURSORS[key] = repository
    _common.shared_set(_SHARED, f'{key}:cursor', repository, _common.SHARED_STATE_TTL_SECONDS)


def clear_cursor(connection_key):
    key = str(connection_key)
    with _LOCK:
        _CURSORS.pop(key, None)
    _common.shared_delete(_SHARED, f'{key}:cursor')


def hold_until(connection_key):
    key = str(connection_key)
    found = _common.shared_get(_SHARED, f'{key}:hold')
    if _common.is_missing(found):
        with _LOCK:
            return _HOLDS.get(key)
    return found


def set_hold(connection_key, until):
    """The walk asks nothing before `until` (epoch seconds), in any process; None ends the hold. The shared entry lives
    until the hold ends (at least a minute)."""
    key = str(connection_key)
    with _LOCK:
        if until is None:
            _HOLDS.pop(key, None)
        else:
            _HOLDS[key] = until
    if until is None:
        _common.shared_delete(_SHARED, f'{key}:hold')
    else:
        _common.shared_set(_SHARED, f'{key}:hold', until, max(60, until - time.time() + 60))


def rotate(repositories, start):
    """`repositories` starting at `start` (where the last walk stopped), the ones before it after the rest."""
    if start in repositories:
        index = repositories.index(start)
        return repositories[index:] + repositories[:index]
    return list(repositories)


def next_page(response, page, count, *, per_page=PER_PAGE, guess=False):
    """The number of the page after `page`, or None. The host's `X-Next-Page` (GitLab) or `Link` `rel="next"`
    (GitHub, GitLab) names it; with neither, `guess` asks for the next one only when this page was full."""
    headers = getattr(response, 'headers', None)
    named = header_value(headers, 'X-Next-Page')
    if named is not None:
        try:
            number = int(str(named).strip())
        except ValueError:
            return None
        return number if number > page else None
    link = header_value(headers, 'Link')
    if link:
        match = _NEXT_LINK.search(link)
        if match is None:
            return None
        try:
            number = int(dict(parse_qsl(urlsplit(match.group(1)).query)).get('page', ''))
        except ValueError:
            return None
        return number if number > page else None
    if guess and count >= per_page:
        return page + 1
    return None


def age_days(created_at, now=None):
    """Whole days since `created_at` (ISO 8601, `Z` accepted)."""
    now = now or datetime.now(timezone.utc)
    created = datetime.fromisoformat(str(created_at).replace('Z', '+00:00'))
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return (now - created).days


def with_ages(items, now=None):
    """Copies of `items` with `age_days` set, oldest first. Ages are worked out on every read, never stored, so a list
    reused from a 304 still ages."""
    now = now or datetime.now(timezone.utc)
    found = []
    for item in items:
        entry = dict(item)
        entry['age_days'] = age_days(entry['created_at'], now)
        found.append(entry)
    found.sort(key=lambda entry: entry['age_days'], reverse=True)
    return found
