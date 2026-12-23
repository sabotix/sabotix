"""LOGIN-04: where "Continue" on the sign-in page goes (`kc_idp_hint`), and the empty hint of the other two buttons.

Every sign-in goes through Keycloak; the dashboard never authenticates anyone. The only choice it makes is which
Keycloak entry point to open: **Continue** sends the alias of one identity provider as `kc_idp_hint`, so Keycloak skips
its own page and redirects to that provider (GitLab in production). The alias is the setting `KEYCLOAK_IDP_HINT`
(services/setting_registry.py):

- empty (the default): no hint. Keycloak shows its own page, or its Identity Provider Redirector decides when the realm
  has a default provider. `none`, the 0.8.3 spelling of "no hint", reads the same;
- an alias: sent as it is, after the same strict check the registry makes on save (an environment value is not checked
  by the registry, so it is checked here).

There is no lookup through the admin API any more (LOGIN-04, D2a): "exactly one enabled identity provider" is not
"the only way in" (a realm with LDAP users and one SAML provider would have sent everyone to SAML), it needed an extra
realm-management role, and production could not use it.

**Other sign-in options** and **Sign in with a different account** send `kc_idp_hint` with an **empty** value
(`EMPTY_HINT`). Keycloak's Identity Provider Redirector treats an empty hint as "skip me", so a realm whose Redirector
has a default provider still shows its own page for those two buttons (the break-glass account, another provider),
while a realm without a Redirector is unaffected (internal review evidence LOGIN-04).

Resolving never raises and never waits on anything but the settings read: any error means "no hint".
"""
import logging

from services.setting_registry import IDP_ALIAS, default_of

logger = logging.getLogger(__name__)

IDP_HINT_KEY = 'KEYCLOAK_IDP_HINT'
#: The 0.8.3 spelling of "no hint"; the registry now stores it as '' and a stored value is still read as no hint.
LEGACY_DISABLED = 'none'
#: The value of `kc_idp_hint` that makes Keycloak's Identity Provider Redirector show the realm's own page.
EMPTY_HINT = ''


def valid_alias(value) -> bool:
    return isinstance(value, str) and IDP_ALIAS.fullmatch(value) is not None


def resolve_idp_hint(settings=None):
    """The alias to send as `kc_idp_hint` on Continue, or None for no hint. Never raises.

    `settings` defaults to the app's SettingsService."""
    try:
        if settings is None:
            from services.settings_service import SettingsService
            settings = SettingsService()
        # The key is named, not passed as IDP_HINT_KEY: the SET-04 guard reads keys off the source.
        configured = str(settings.get('KEYCLOAK_IDP_HINT', default_of('KEYCLOAK_IDP_HINT')) or '').strip()
    except Exception as exc:
        logger.warning("Sign-in: %s could not be read (%s); continuing without an identity provider hint",
                       IDP_HINT_KEY, type(exc).__name__)
        return None
    if not configured or configured.lower() == LEGACY_DISABLED:
        return None
    if valid_alias(configured):
        return configured
    logger.warning("Sign-in: %s is not a valid identity provider alias (letters, digits, '.', '_', '-'); "
                   "continuing without a hint", IDP_HINT_KEY)
    return None
