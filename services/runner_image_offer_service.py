"""INT-09 part 7: the runner image the intel feed offers, and the administrator's approval of it.

The feed's `runner-image` section (`intel_feed_service._note_runner_image`) only records an offer. Nothing here and
nothing in an apply changes `MANUAL_SCAN_AGENT_IMAGE` or `MANUAL_SCAN_AGENT_IMAGE_DIGEST`, and `agent_image()` reads
only those two settings, so an offer that nobody approved never reaches a Job (K4 = 1: it changes the code that runs in
the customer's cluster).

- `offer()` is what the Intel feed card and the scan readiness page show: the newest applied offer, the image reference
  it would become, and whether it is already the image in use. It is None while the feed is not on (`feed_enabled`:
  the switch, the address and the key) or when no applied package carries the section.
- `approve()` is the Approve button: it re-reads the offer, refuses a digest that is not the one offered now (the
  page the administrator looked at may be old), and writes both settings through the settings registry
  (`setting_registry.save`, which validates the pair and writes the `settings_update` audit rows) as the person, then
  adds a `manual_scan_runner_image_approved` row that names the feed package.
- The image reference is `<feed address host>/<repository>:<tag>` and the digest pins it: the feed supplies a path on
  its own OCI front, never a host (the section is refused otherwise), so an offer cannot send a pull to another address.

No exception text and no licence key reaches a caller: a refusal is a code (`Refused.reason`) the route turns into a
fixed sentence.
"""
import logging
import re

from flask_babel import gettext

from services import intel_feed_card_service, intel_feed_client, intel_feed_service
from services import setting_registry as registry
from utils.audit import log_action

logger = logging.getLogger(__name__)

IMAGE_KEY = 'MANUAL_SCAN_AGENT_IMAGE'
DIGEST_KEY = 'MANUAL_SCAN_AGENT_IMAGE_DIGEST'
AUDIT_ACTION = 'manual_scan_runner_image_approved'

#: The states of an offer: it is the image in use, or it is not (and waits for an approval).
IN_USE, WAITING = 'in_use', 'waiting'

_DIGEST = re.compile(r'^sha256:[0-9a-f]{64}$')
_PINNED = re.compile(r'@(sha256:[0-9a-fA-F]{64})$')

#: Why an approval is refused (`Refused.reason`).
FEED_OFF, NO_OFFER, STALE, BAD_DIGEST, NO_ADDRESS, ALREADY_IN_USE, NOT_SAVED = (
    'feed_off', 'no_offer', 'stale', 'bad_digest', 'no_address', 'already_in_use', 'not_saved')


class Refused(Exception):
    """An approval that was not made. `reason` is one of the codes above; `detail` carries the registry's fixed
    sentences for `not_saved` (written for the person), never an exception's text."""

    def __init__(self, reason, detail=None):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail or []


def running_digest(manual_settings=None):
    """The digest of the runner image in use (`k8s_scan_job_service.agent_image`, which only reads the two settings), or
    None when the image is not pinned."""
    from services import k8s_scan_job_service as k8s
    from services import manual_scan_service as ms
    try:
        found = _PINNED.search(k8s.agent_image(manual_settings or ms.get_settings()))
    except ms.ManualScanError:
        return None
    return found.group(1).lower() if found else None


def image_reference(settings, repository, tag):
    """`<host>/<repository>:<tag>` on the feed address' host, or None when the address is not usable."""
    address = str(settings.get('INTEL_FEED_URL') or '').strip()
    host = intel_feed_card_service.host_of(address) if intel_feed_client.is_usable_address(address) else None
    return f'{host}/{repository}:{tag}' if host else None


def offer(session, settings=None, *, manual_settings=None):
    """The offer as the card and readiness show it, or None (see the module text). `settings` is the application's
    `SettingsService`; `manual_settings` the `ManualScanSettings` the digest in use is read from."""
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    if not intel_feed_client.feed_enabled(settings):
        return None
    found = intel_feed_service.runner_image_reference(session)
    if found is None:
        return None
    in_use = running_digest(manual_settings)
    return {**found, 'reference': image_reference(settings, found['repository'], found['tag']),
            'running_digest': in_use, 'state': IN_USE if in_use == found['digest'] else WAITING}


def readiness_note(session, settings=None, *, manual_settings=None):
    """The sentence the scan readiness page adds to its Runner image row while an offer waits, or None. Advisory only:
    the row's status, `ready` and `warnings` are the caller's. A state that cannot be read gives None."""
    try:
        with session.begin_nested():
            found = offer(session, settings, manual_settings=manual_settings)
    except Exception:       # advisory: the readiness page opens whatever this could not read
        logger.warning('Scan readiness: the runner image offered by the intel feed could not be read.', exc_info=True)
        return None
    if found is None or found['state'] != WAITING:
        return None
    return gettext('The intel feed offers another runner image (%(digest)s, created %(date)s, package %(sequence)s). '
                   'It is not used until an administrator approves it.', digest=found['digest'][:19],
                   date=f"{found['created']:%Y-%m-%d}", sequence=found['sequence'])


def approve(session, *, digest, user, settings=None, manual_settings=None):
    """Approve the offered runner image: write both settings as `user`. Returns the offer as it was approved.

    Raises `Refused`: `bad_digest` (the posted value is not `sha256:` and 64 hex digits), `feed_off`, `no_offer`,
    `stale` (the posted digest is not the one offered now), `already_in_use`, `no_address`, `not_saved` (the registry
    refused the pair; `detail` has its sentences). The settings and their `settings_update` rows are the registry's;
    the approval row is written after them, so a refused save leaves no approval behind.
    """
    from services.settings_service import SettingsService
    from utils.audit import human_actor
    digest = str(digest or '').strip()
    if not _DIGEST.match(digest):
        raise Refused(BAD_DIGEST)
    settings = settings or SettingsService()
    if not intel_feed_client.feed_enabled(settings):
        raise Refused(FEED_OFF)
    found = offer(session, settings, manual_settings=manual_settings)
    if found is None:
        raise Refused(NO_OFFER)
    if found['digest'] != digest:
        raise Refused(STALE)
    if found['state'] == IN_USE:
        raise Refused(ALREADY_IN_USE)
    if found['reference'] is None:
        raise Refused(NO_ADDRESS)
    actor = human_actor(user)
    before = found['running_digest']
    result = registry.save(registry.RUNNER_PAGE, {IMAGE_KEY: found['reference'], DIGEST_KEY: found['digest']},
                           user.role, actor=actor)
    if result.errors or result.unconfirmed or result.refused or not result.saved:
        raise Refused(NOT_SAVED, [str(message) for message in result.errors.values()])
    log_action(AUDIT_ACTION, target_type='setting', target_id=IMAGE_KEY, actor=actor,
               detail=f"Runner image {found['reference']}@{found['digest']} approved (intel feed package "
                      f"{found['sequence']}, created {found['created']:%Y-%m-%d}); was "
                      f"{before or 'not pinned'}")
    return found
