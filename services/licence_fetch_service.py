"""PROD-05-F: fetch the signed licence from the feed service with the installation's licence key, once, on request.

The licence page (`routes/licence.py`, "Get my licence") calls `fetch_licence`. It is the way a new or renewed licence
reaches an installation that is locked, without waiting for the nightly download (which asks the same `licence` path,
`intel_feed_client._renew_licence`, but only while the feed is switched on and the installation is open enough to run
it). It is also how a trial starts: the person who issues the trial hands over the key, not a file.

What it does, in this order:

1. Takes the address and the key typed on the page, or, for what was left empty, the saved settings
   (`INTEL_FEED_URL`, `INTEL_FEED_LICENCE_KEY`: the same two the Vuln Intelligence card writes; there is no second copy).
2. Asks the service for `licence` once through `intel_feed_client.FeedHttpClient`, so the client's rules hold as they
   do for the download: one session, no redirect followed, https (http only to this machine), the key sent as a bearer
   token by an `AuthBase` and in no log line, error text or stored value, one attempt (a person is waiting; the next
   attempt is a button press).
3. Hands the bytes to `licence_service.install_licence`. Nothing of the file is read before its signature has verified
   against the keys this version trusts, and only a licence issued after the installed one replaces it (so the newest
   valid licence is the one kept, and a service that serves an old one changes nothing).
4. Only after a verified licence arrived, keeps a typed address and key in the settings (the key as the write-only
   secret it is), so the daily renewal can use them. Nothing is stored for an answer that was not a licence.

The result is a `FetchOutcome` with a fixed `status`; no text of the service's answer is carried. The 402's JSON is
reduced by the client to a known reason code.
"""
import logging
from dataclasses import dataclass

from services import intel_feed_client as client, licence_service

logger = logging.getLogger(__name__)

#: `FetchOutcome.status`. The first two are `licence_service.INSTALLED` / `UNCHANGED`.
INSTALLED = licence_service.INSTALLED         # a newer licence was installed
UNCHANGED = licence_service.UNCHANGED         # the service's licence is the installed one
NOT_NEWER = 'not_newer'                       # the service's licence is older than the installed one: nothing changed
REJECTED = 'rejected'                         # a file came, and it was refused (`reason`: the LicenceRejected reason)
NOT_CONFIGURED = 'not_configured'             # no usable address or key
KEY_REJECTED = 'key_rejected'                 # 401
INACTIVE = 'inactive'                         # 402: the service says the licence is not active (`reason`: its code)
NOT_FOUND = 'not_found'                       # 404: the service has no licence for this key
REFUSED = 'refused'                           # 403, a redirect or another answer
UNREACHABLE = 'unreachable'                   # no usable answer: the network, TLS, a timeout, a server error
STATUSES = (INSTALLED, UNCHANGED, NOT_NEWER, REJECTED, NOT_CONFIGURED, KEY_REJECTED, INACTIVE, NOT_FOUND, REFUSED,
            UNREACHABLE)
#: The statuses in which a verified licence came and is the one in force: the typed address and key are kept.
SUCCESS = (INSTALLED, UNCHANGED)

#: The client's error reasons that are the network's, not the service's word.
_UNREACHABLE = (client.NETWORK, client.DEADLINE, client.TOO_LARGE)


@dataclass(frozen=True)
class FetchOutcome:
    """What one fetch did. `licence` is the verified `licence_service.Licence` of a success (and of a licence that was
    refused as not newer); `reason` the refused file's reason or the 402's code; `saved` whether the typed address and key
    were kept; `http_status` the last status the service gave, if any."""

    status: str
    licence: object | None = None
    reason: str | None = None
    saved: bool = False
    http_status: int | None = None

    @property
    def ok(self) -> bool:
        return self.status in SUCCESS


def _setting(settings, key):
    return str(settings.get(key) or '').strip()


def _customer_id(session):
    """The installed licence's customer id for the `X-Customer-Id` header (the service's logs only), or None."""
    try:
        licence = licence_service.licence_status(session).get('licence') or {}
    except Exception:
        return None
    value = licence.get('customer_id')
    return value if isinstance(value, str) and value else None


def _outcome_of(exc):
    """The `FetchOutcome` for a `FeedHttpError`."""
    status = exc.status
    if exc.reason == client.KEY:
        return FetchOutcome(KEY_REJECTED, http_status=status)
    if exc.reason == client.LICENCE:
        verdict = exc.verdict or {}
        return FetchOutcome(INACTIVE, reason=verdict.get('reason'), http_status=status)
    if exc.reason == client.NOT_FOUND:
        return FetchOutcome(NOT_FOUND, http_status=status)
    if exc.reason in (client.NOT_CONFIGURED, client.INSECURE_URL):
        return FetchOutcome(NOT_CONFIGURED, http_status=status)
    if exc.reason in _UNREACHABLE:
        return FetchOutcome(UNREACHABLE, http_status=status)
    return FetchOutcome(REFUSED, http_status=status)


def _remember(address, key, *, typed_address, typed_key, role, actor) -> bool:
    """Keep what was typed in the settings the daily renewal reads (the registry validates it, writes the audit rows and
    drops the caches). True when every typed value is now the saved one; a role that may not edit them, or a value the
    registry refuses, leaves them as they were (False)."""
    from services import setting_registry
    form = {}
    if typed_address:
        form[client.ADDRESS_SETTING] = address
    if typed_key:
        form[client.KEY_SETTING] = key
    if not form:
        return False
    try:
        result = setting_registry.save(setting_registry.INTEL_FEED_PAGE, form, role, actor=actor)
    except Exception:
        logger.warning('[LICENCE] the feed address and key could not be saved', exc_info=True)
        return False
    return not (result.errors or result.refused or result.unconfirmed)


def fetch_licence(*, actor, role, address=None, key=None, remember=True, session=None, now=None, clock=None,
                  sleep=None) -> FetchOutcome:
    """Fetch the licence from the feed service and install it when it is newer than the installed one.

    `address` and `key` are what was typed; empty means the saved setting. `actor` is the person
    (`utils.audit.human_actor`) and `role` their role, which decides whether their typed values may be saved
    (`remember`). `now`, `clock` and `sleep` are the tests'. Never raises for what the service or the network does;
    anything else propagates to the caller, who answers with a generic message (`internal_error_flash`).
    """
    from models import db
    from services.settings_service import SettingsService
    session = db.session if session is None else session
    settings = SettingsService()
    typed_address, typed_key = str(address or '').strip(), str(key or '').strip()
    address = typed_address or _setting(settings, client.ADDRESS_SETTING)
    key = typed_key or _setting(settings, client.KEY_SETTING)
    try:
        feed = client.FeedHttpClient(address, key, customer_id=_customer_id(session), clock=clock, sleep=sleep,
                                     attempts=1)
    except client.FeedHttpError as exc:
        return _outcome_of(exc)
    try:
        with feed:
            try:
                data = feed.fetch_file(client.LICENCE_PATH, limit=licence_service.MAX_FILE_BYTES)
            except client.FeedHttpError as exc:
                logger.info('[LICENCE] fetch from the feed service: %s (HTTP %s)', exc.reason, exc.status)
                return _outcome_of(exc)
            status_code = feed.last_status
    except client.FeedHttpError as exc:                  # a client that cannot be closed cleanly says nothing more
        return _outcome_of(exc)
    try:
        result = licence_service.install_licence(data, source=licence_service.SOURCE_FEED_SERVICE, actor=actor,
                                                 session=session, now=now)
    except licence_service.LicenceRejected as exc:
        logger.warning('[LICENCE] the licence the feed service sent was not installed: %s: %s', exc.reason, exc)
        return FetchOutcome(NOT_NEWER if exc.reason == 'older_licence' else REJECTED, reason=exc.reason,
                            http_status=status_code)
    saved = (_remember(address, key, typed_address=typed_address, typed_key=typed_key, role=role, actor=actor)
             if remember else False)
    logger.info('[LICENCE] licence %s from the feed service: %s', result.licence.licence_id, result.status)
    return FetchOutcome(result.status, licence=result.licence, saved=saved, http_status=status_code)
