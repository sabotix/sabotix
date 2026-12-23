"""LOGIN-04 (P2-2): the application role of a person, from their Keycloak groups. One rule for both readers.

The sign-in (`routes/auth.py`) reads the `groups` claim of the token: group **paths** such as `/admin` or, for a
nested group, `/Dashboard/admin`. The 15-minute sync (`KeycloakService.sync_local_users`) reads the admin API's group
list: `path` (the same form) or, in older answers and fakes, the leaf `name`. Before this helper the sign-in matched
`strip('/')` of the whole path, so `/Dashboard/admin` gave `user` at sign-in and `admin` fifteen minutes later; the
role flapped. Both readers now match the **last path segment**, lower-cased.

The names of admin, sec_admin and po are fixed here, not a setting: they are also the groups
`KeycloakService.ROLE_TO_GROUP` writes (KC-01), and `services/keycloak_service.py` keeps that mapping.

KC-03: the manager group is the one exception. Its name is the registry setting `KEYCLOAK_MANAGER_GROUP` (user decision
S3 a, default `manager`), read by the caller (`configured_manager_group`) and passed in, so `role_from_groups` stays a
pure function. Both readers read it: the sign-in once per sign-in, the sync once per run, before its thread pool.
Renaming the setting without renaming the group in Keycloak turns every manager into `user` at their next sign-in or
within one sync run (15 minutes); the setting's help text says so.

Precedence (user decision S4 b): admin > sec_admin > manager > po > user. A person in both the manager and the
product-owner group is a manager: the read-only role wins over a role that carries no permission of its own.
"""
import logging
import re

logger = logging.getLogger(__name__)

#: KC-03: the registry key of the manager group's name, and its code default (services/setting_registry.py).
MANAGER_GROUP_KEY = 'KEYCLOAK_MANAGER_GROUP'
DEFAULT_MANAGER_GROUP = 'manager'
#: A Keycloak group name as the setting accepts it: letters, digits, '.', '_' and '-' (one path segment, no '/').
GROUP_NAME = re.compile(r'[A-Za-z0-9._-]{1,255}')

#: Role → the leaf group names that grant it, in precedence order (the first match wins). The manager row carries
#: the default group name; `role_groups(manager_group)` gives the rows with the configured one.
ROLE_GROUPS = (
    ('admin', ('admin',)),
    ('sec_admin', ('sec-admin', 'security-admin')),
    ('manager', (DEFAULT_MANAGER_GROUP,)),
    ('po', ('product-owner',)),
)
DEFAULT_ROLE = 'user'
#: The group names of the fixed roles; the manager group may not be one of them (the setting refuses it).
FIXED_ROLE_GROUP_NAMES = frozenset(name for role, names in ROLE_GROUPS if role != 'manager' for name in names)


def group_leaf_names(groups):
    """The lower-cased last path segment of each group: a list, a tuple, a single string, or nothing.

    `'/Dashboard/admin'` → `'admin'`; `'/admin'` and `'admin'` → `'admin'`. Values that are not strings and empty
    names are dropped."""
    if groups is None:
        return []
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, (list, tuple, set, frozenset)):
        return []
    names = []
    for value in groups:
        if not isinstance(value, str):
            continue
        leaf = value.strip().strip('/').rsplit('/', 1)[-1].strip().lower()
        if leaf:
            names.append(leaf)
    return names


def valid_manager_group(value) -> bool:
    """Whether `value` may name the manager group: one group name of the allowed characters, not a fixed role's."""
    return (isinstance(value, str) and GROUP_NAME.fullmatch(value) is not None
            and value.lower() not in FIXED_ROLE_GROUP_NAMES)


def role_groups(manager_group=DEFAULT_MANAGER_GROUP):
    """`ROLE_GROUPS` with the manager row naming `manager_group` (lower-cased, as the leaves are)."""
    group = (manager_group or DEFAULT_MANAGER_GROUP).strip().lower()
    return tuple((role, (group,) if role == 'manager' else names) for role, names in ROLE_GROUPS)


def role_from_groups(groups, manager_group=DEFAULT_MANAGER_GROUP) -> str:
    """`'admin'`, `'sec_admin'`, `'manager'`, `'po'` or `'user'` for the given Keycloak groups (see
    `group_leaf_names`). `manager_group` is the configured manager group (`configured_manager_group()`)."""
    names = set(group_leaf_names(groups))
    for role, grants in role_groups(manager_group):
        if names.intersection(grants):
            return role
    return DEFAULT_ROLE


def configured_manager_group(settings=None) -> str:
    """The manager group's name from `KEYCLOAK_MANAGER_GROUP`, else the default. Never raises.

    An environment value is not checked by the registry, so it is checked here: an invalid one, or one that names a
    fixed role's group, is logged and the default is used. `settings` defaults to the app's SettingsService."""
    try:
        if settings is None:
            from services.settings_service import SettingsService
            settings = SettingsService()
        # The key is named, not passed as MANAGER_GROUP_KEY: the SET-04 guard reads keys off the source.
        configured = str(settings.get('KEYCLOAK_MANAGER_GROUP', DEFAULT_MANAGER_GROUP) or '').strip()
    except Exception as exc:
        logger.warning("Roles: %s could not be read (%s); using the default group name",
                       MANAGER_GROUP_KEY, type(exc).__name__)
        return DEFAULT_MANAGER_GROUP
    if not configured:
        return DEFAULT_MANAGER_GROUP
    if not valid_manager_group(configured):
        logger.warning("Roles: %s is not a usable group name (letters, digits, '.', '_', '-', and not the group of "
                       "another role); using the default", MANAGER_GROUP_KEY)
        return DEFAULT_MANAGER_GROUP
    return configured
