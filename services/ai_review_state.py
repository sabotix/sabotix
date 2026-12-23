"""Display state of AI review for the installation (ONBOARD-01 §2.3).

This module answers only what UI pages should say when a finding has no AI
review row yet (or whether AI-only notices belong on the page). It never
decides whether an AI call is made — ``ai_review_service.should_trigger_ai_review``
remains the single dispatch gate — and never makes an outbound call or writes
anything.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from flask import current_app, has_app_context

OFF = 'off'
NO_PROVIDER = 'no_provider'
READY = 'ready'
PAUSED = 'paused'
UNKNOWN = 'unknown'

AiStateKind = Literal['off', 'no_provider', 'ready', 'paused', 'unknown']

__all__ = (
    'AiState',
    'AiStateKind',
    'OFF',
    'NO_PROVIDER',
    'READY',
    'PAUSED',
    'UNKNOWN',
    'state',
)


@dataclass(frozen=True)
class AiState:
    """Installation-level AI review display state."""

    kind: AiStateKind

    @property
    def shows_as_off(self) -> bool:
        """True when pages should speak as though AI review is off."""
        return self.kind in (OFF, NO_PROVIDER)


def _any_provider_in_cooldown() -> bool:
    """True when at least one AI provider is waiting out a quota pause. The reading is the service's own
    (`get_quota_cooldown_until`), so this module never parses the deadline a second time."""
    from services import ai_review_service

    if not has_app_context():
        return False
    providers = ('OPENROUTER', 'GOOGLE_AI_STUDIO', 'CUSTOM_OPENAI', ai_review_service.GATEWAY_COOLDOWN_PROVIDER)
    return any(ai_review_service.get_quota_cooldown_until(provider) is not None for provider in providers)


def state(settings=None) -> AiState:
    """Classify the installation's AI review display state without side effects.

    Returns an :class:`AiState` whose ``kind`` is one of:

    - ``'off'``: ``AI_REVIEW_ENABLED`` is disabled.
    - ``'paused'``: switch is on, but the licence does not allow AI review.
    - ``'ready'``: switch is on, licence allows it, and at least one provider
      is usable or currently in quota cooldown.
    - ``'no_provider'``: switch is on, licence allows it, neither an own
      provider nor the AI gateway is usable, and no provider is in cooldown.
    - ``'unknown'``: settings could not be read.
    """
    if settings is None:
        if not has_app_context():
            return AiState(UNKNOWN)
        settings = current_app.config.get('SETTINGS_SERVICE')
    if settings is None:
        return AiState(UNKNOWN)

    from services.settings_service import parse_bool

    try:
        enabled = parse_bool(settings.get('AI_REVIEW_ENABLED'), False, key='AI_REVIEW_ENABLED')
    except Exception:  # noqa: BLE001 — unreadable settings read as unknown
        return AiState(UNKNOWN)

    if not enabled:
        return AiState(OFF)

    from services import ai_review_service

    try:
        if not ai_review_service._licence_allows_ai_review():
            return AiState(PAUSED)
        if ai_review_service.own_provider_usable(settings) or ai_review_service._gateway_usable(settings):
            return AiState(READY)
        if _any_provider_in_cooldown():
            return AiState(READY)
    except Exception:  # noqa: BLE001 — unreadable settings/licence read as unknown
        return AiState(UNKNOWN)

    return AiState(NO_PROVIDER)
