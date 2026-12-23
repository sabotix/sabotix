"""Namespace historical caches by database; never put credentials in cache keys."""
import hashlib
import re

from flask import current_app
from sqlalchemy.engine import make_url


def scoped_cache_key(name, session):
    bind = session.get_bind()
    # The URL identifies the database, which is what the namespace is for. A
    # SQLite branch used to hang off here, mixing the engine's `id()` into the
    # identity because every in-memory database rendered as the same URL. On
    # PostgreSQL distinct databases always have distinct URLs, so DB-01 removed
    # it: keying on object identity would have made namespaces unstable across
    # engine disposal, which is exactly what you do not want from a cache key.
    identity = bind.url.render_as_string(hide_password=True)
    identity += ':' + str(current_app.config.get('APP_MODE', ''))
    return 'secops:' + hashlib.sha256(identity.encode()).hexdigest()[:24] + ':' + name


#: Flask-Caching's own default prefix; kept so a Redis browsing tool still shows where the keys come from.
CACHE_PREFIX_BASE = 'flask_cache_'

_SEARCH_PATH_OPTION = re.compile(r'(?:^|\s)-c\s*search_path=(\S+)')


def database_identity(db_uri):
    """What names one database for the shared cache: `host:port/database`, plus the `search_path` schema if any.

    Only the parts that decide which rows a query sees. The password and the other query parameters (`sslmode`,
    `application_name`, timeouts) are left out on purpose: the web pods and the scheduler process reach one database
    with URLs that may differ in those, and they must still read each other's cache entries (the sign-in probe
    result is written by the scheduler and read by the web). The test harness pins each xdist worker to its own
    schema through the URL's libpq `options`, so the schema is part of the identity.
    """
    url = make_url(db_uri)
    options = (url.query.get('options') or '')
    if isinstance(options, (tuple, list)):
        options = ' '.join(options)
    match = _SEARCH_PATH_OPTION.search(options)
    schema = match.group(1).split(',')[0] if match else ''
    identity = f"{(url.host or '').lower()}:{url.port or ''}/{url.database or ''}"
    return f'{identity}#{schema}' if schema else identity


def cache_key_prefix(db_uri):
    """`CACHE_KEY_PREFIX` for `app.config['CACHE']`: every key of the shared cache, whoever builds it, carries the database.

    Valkey/Redis is shared by whatever points at it. Two databases behind one cache (a developer's local application
    and a test run, a restored dump, two installations on one Valkey) used to read each other's entries wherever a
    key was built from ids that repeat in every database: `my_queue_count:v1:<user id>`, `search:v2:...`, the
    sidebar and branding context, the licence snapshot. Prefixing at the cache closes that for every present and
    future key; `scoped_cache_key` stays for the historical aggregates, which also separate by application mode.
    """
    digest = hashlib.sha256(database_identity(db_uri).encode()).hexdigest()[:12]
    return f'{CACHE_PREFIX_BASE}{digest}:'
