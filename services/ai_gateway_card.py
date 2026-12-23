"""INT-06 part H: what the "Included AI service" card on the AI Review settings tab shows (plan: internal plan
int-06-ai-gateway.md, sections 7.5, 8.5 and 13).

The card is the administrator's: `card_view` answers None for every other role, so the route passes nothing and the
template draws nothing. It answers None as well while the intel feed address and key are not both set
(`intel_feed_client.feed_configured`): an installation without the feed has no included AI service to tell about. It
is built only from `ai_gateway_service` (the switch, the acceptance, the host, the remembered usage numbers) and the
licence's right; it never reads the licence key, the installation id or a header, and the view holds none of them.
The three actions are `routes/ai_gateway.py`'s (enable, disable, test); this module only decides what to draw.

States (`view['state']`):

- `unavailable`: the feed address and key are set but not in a form the client accepts, or the licence leaves AI
  review out. The page shows one information line and nothing to press. (Address and key not both set: no card.)
- `off`: available, switched off. The data notice, the acknowledgement and the Enable form.
- `needs_acceptance`: switched on, but the data notice changed since it was accepted, so the service is not used until
  it is accepted again. Same notice and form as `off`.
- `on`: switched on and accepted. Disable, Test the connection, the pause (when there is one) and the last usage.
"""
import logging
from datetime import datetime, timezone

from flask_babel import lazy_gettext

from services import ai_gateway_service as gateway

logger = logging.getLogger(__name__)

STATE_UNAVAILABLE = 'unavailable'
STATE_OFF = 'off'
STATE_NEEDS_ACCEPTANCE = 'needs_acceptance'
STATE_ON = 'on'

#: The usage bands (`band` in the usage view): a notice at 90 % of the limit and another at the limit.
BAND_NONE = 'none'
BAND_NEAR = 'near'
BAND_REACHED = 'reached'
NEAR_PERCENT = 90

#: The gateway's period names (docs/ai-gateway-protocol.md) as a person reads them. An unknown name prints nothing.
PERIOD_LABELS = {
    'month': lazy_gettext('This month'),
    'licence': lazy_gettext('Over the whole licence'),
}


def band_for(used, limit) -> str:
    """`reached` at or past the limit, `near` from 90 % of it, else `none`; no limit (or no count) is no band."""
    if used is None or limit is None or limit <= 0:
        return BAND_NONE
    if used >= limit:
        return BAND_REACHED
    if used * 100 >= limit * NEAR_PERCENT:
        return BAND_NEAR
    return BAND_NONE


def usage_view(record) -> dict | None:
    """The numbers the card prints from `ai_gateway_service.last_usage()`, or None when none is remembered."""
    if not record or record.get('used') is None:
        return None
    used, limit = record['used'], record.get('limit')
    return {'used': used, 'limit': limit, 'period': record.get('period'),
            'period_label': PERIOD_LABELS.get(record.get('period')), 'resets_at': record.get('resets_at'),
            'band': band_for(used, limit)}


def _licence_allows_ai_review() -> bool:
    """Whether the licence in force grants AI review (no licence and no requirement is yes, as for AI review itself).
    A licence that cannot be read reads as no: the card then says nothing is available, it never breaks the page."""
    from services import licence_service
    try:
        return licence_service.allows(licence_service.RIGHT_AI_REVIEW)
    except Exception:  # noqa: BLE001
        logger.warning('AI gateway card: the licence could not be read', exc_info=True)
        return False


def _paused_until():
    from services import ai_review_service
    try:
        return ai_review_service.get_quota_cooldown_until(ai_review_service.GATEWAY_COOLDOWN_PROVIDER)
    except Exception:  # noqa: BLE001
        logger.warning('AI gateway card: the pause could not be read', exc_info=True)
        return None


def card_view(settings, user, *, now=None) -> dict | None:
    """The card for `user`, or None unless the user is an administrator (a security administrator reads the AI Review
    tab but does not decide where source code goes: `routes/ai_gateway.py` is admin only too)."""
    if user is None or not getattr(user, 'is_authenticated', False) or getattr(user, 'role', None) != 'admin':
        return None
    from services import intel_feed_client
    if not intel_feed_client.feed_configured(settings):
        # Open edition: no feed address and key, so there is no service to describe and the card is not drawn.
        return None
    available = gateway.configuration(settings) is not None and _licence_allows_ai_review()
    if not available:
        return {'state': STATE_UNAVAILABLE}
    view = {'host': gateway.host_of(settings), 'notice': gateway.data_notice(), 'usage': None, 'paused_until': None,
            'periods': {name: str(label) for name, label in PERIOD_LABELS.items()}, 'near_percent': NEAR_PERCENT,
            'priority': gateway.priority(settings)}
    if not gateway.switched_on(settings):
        view['state'] = STATE_OFF
    elif not gateway.acknowledged(settings):
        view['state'] = STATE_NEEDS_ACCEPTANCE
    else:
        view['state'] = STATE_ON
        now = now or datetime.now(timezone.utc)
        view['usage'] = usage_view(gateway.last_usage(now=now))
        view['paused_until'] = _paused_until()
    view['band'] = view['usage']['band'] if view['usage'] else BAND_NONE
    return view
