"""INT-08 part 4: the intel feed's OCI registry front, as the application sees it.

The feed service also answers the OCI Distribution API (`/v2/`) on the feed address' host: the runner image
(`secops-center/scan-runner`) and, once INT-07-F2 allows it, Trivy's databases (`aquasecurity/trivy-db`,
`aquasecurity/trivy-java-db`). Its address is not a setting of its own: it is the host of `INTEL_FEED_URL`
(plan section 8.2). Nothing assumes a reference points there (K9 a); this module only answers whether one does.

- `front_host()` and `on_front()`: the front's host[:port], and whether an image or repository reference is on it.
- `token_probe()`: whether the front gives the application's own feed key a pull token (`FeedHttpClient.registry_token`,
  one `GET /v2/token`), for the scan readiness row. Only while the intel feed is on (`feed_enabled`), so no request
  goes to the feed host while an administrator has the feed off. The outcome is cached as raw values (never a
  translated sentence) in the shared cache for TOKEN_CACHE_SECONDS, so the readiness page asks at most once in five
  minutes per pod set. The answer is about the application's key: the Secret in the runner namespace is never read
  (it holds the same key only if the installation put it there).

No licence key, no token and no exception text leaves here: the outcome is a reason code, an HTTP status, the 402
verdict's date and a log reference.
"""
import logging

logger = logging.getLogger(__name__)

#: The repositories the front serves under fixed names (plan section 4.2). The runner image's path is the feed
#: section's to name; this one is the default the readiness probe asks a token for.
RUNNER_REPOSITORY = 'secops-center/scan-runner'
#: K10 a: what readiness recommends for MANUAL_SCAN_TRIVY_TIMEOUT when Trivy's databases come from the front (980 MB
#: of Java database within Trivy's default 5 minutes needs about 26 Mbit/s; plan B5).
RECOMMENDED_TRIVY_TIMEOUT = '15m'
#: How long a probe's outcome is kept in the shared cache (plan section 8.2). A constant: nobody tunes it.
TOKEN_CACHE_SECONDS = 300
_CACHE_KEY = 'registry_front:token:{host}'

#: Probe outcomes besides the client's own reasons (`intel_feed_client.LICENCE`, `KEY`, `NETWORK`, `HTTP`, ...).
OK = 'ok'
FEED_OFF = 'feed_off'


def _settings_service(settings=None):
    if settings is not None:
        return settings
    from services.settings_service import SettingsService
    return SettingsService()


def front_host(settings=None):
    """The registry front's `host` or `host:port` (the feed address' host), or None while no usable address is
    set. Lower case."""
    from services import intel_feed_card_service, intel_feed_client
    try:
        address = str(_settings_service(settings).get('INTEL_FEED_URL') or '').strip()
    except Exception:
        logger.warning('Registry front: the intel feed address could not be read.', exc_info=True)
        return None
    if not intel_feed_client.is_usable_address(address):
        return None
    host = intel_feed_card_service.host_of(address)
    return host.lower() if host else None


def reference_host(reference):
    """The registry host of an image or repository reference, the way container runtimes read it: the first path
    segment when it has a `.` or a `:` or is `localhost`, else Docker Hub. Lower case; '' for an empty reference."""
    text = str(reference or '').strip()
    if not text:
        return ''
    first, slash, _ = text.partition('/')
    if slash and ('.' in first or ':' in first or first == 'localhost'):
        return first.lower()
    return 'docker.io'


def reference_repository(reference):
    """The repository path of a reference on its registry, without the host, a tag or a digest
    (`front.example/secops-center/scan-runner:1.4@sha256:...` -> `secops-center/scan-runner`)."""
    text = str(reference or '').strip().split('@', 1)[0]
    host = reference_host(text)
    path = text[len(host) + 1:] if host != 'docker.io' or text.lower().startswith('docker.io/') else text
    slash, colon = path.rfind('/'), path.rfind(':')
    return path[:colon] if colon > slash else path


def on_front(reference, host):
    """Whether `reference` is on the registry front `host` (from `front_host`)."""
    return bool(host) and reference_host(reference) == str(host).lower()


def _cache():
    from services.intel_feed_client import _cache as shared_cache
    return shared_cache()


def token_probe(repository, settings=None):
    """`{'outcome', 'status', 'since', 'reference'}` for the front's answer to the application's own feed key:
    `ok` (200), `feed_off` (the feed is off or has no address or key: nothing was asked), or the client's reason
    (`licence` for a 402 with its verdict date in `since`, `key` for a 401, `network` with the log `reference`, `http`,
    `refused`, `not_found`). Cached raw for TOKEN_CACHE_SECONDS per host."""
    from services import intel_feed_client
    settings = _settings_service(settings)
    host = front_host(settings)
    if not host or not intel_feed_client.feed_enabled(settings):
        return {'outcome': FEED_OFF, 'status': None, 'since': None, 'reference': None}
    cache = _cache()
    key = _CACHE_KEY.format(host=host)
    if cache:
        try:
            cached = cache.get(key)
        except Exception:
            logger.warning('Registry front: the cached token probe could not be read.', exc_info=True)
            cached = None
        if isinstance(cached, dict) and cached.get('outcome'):
            return cached
    result = {'outcome': OK, 'status': 200, 'since': None, 'reference': None}
    try:
        client = intel_feed_client.FeedHttpClient(settings.get('INTEL_FEED_URL'),
                                                  settings.get('INTEL_FEED_LICENCE_KEY'))
        with client:
            client.registry_token(repository)
    except intel_feed_client.FeedHttpError as exc:
        result = {'outcome': exc.reason, 'status': exc.status, 'since': (exc.verdict or {}).get('since'),
                  'reference': exc.params.get('reference')}
    if cache:
        try:
            cache.set(key, result, timeout=TOKEN_CACHE_SECONDS)
        except Exception:
            logger.warning('Registry front: the token probe could not be cached.', exc_info=True)
    return result
