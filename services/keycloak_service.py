import logging
import requests
import re
import secrets
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

from flask_babel import gettext

from utils.display_name import resolve_display_name
from utils.errors import LocalizedError, AdminInputError, log_internal_error, N_
from utils.role_mapping import (ROLE_GROUPS, configured_manager_group, group_leaf_names, role_from_groups,
                                role_groups)

logger = logging.getLogger(__name__)

# Map internal app roles to Keycloak group names
ROLE_TO_GROUP = {
    'admin': 'admin',
    'sec_admin': 'sec-admin',
    'po': 'product-owner',
}

# All managed groups (used to clear old role before setting new one)
MANAGED_GROUPS = set(ROLE_TO_GROUP.values())


def group_for_role(role):
    """The Keycloak group that gives `role` (None for 'user'). KC-03: the manager group is the setting
    `KEYCLOAK_MANAGER_GROUP` (utils/role_mapping.configured_manager_group); the other roles' groups are fixed."""
    if role == 'manager':
        return configured_manager_group()
    return ROLE_TO_GROUP.get(role)


def managed_groups():
    """`MANAGED_GROUPS` plus the configured manager group: the groups a role change takes the person out of."""
    return MANAGED_GROUPS | {configured_manager_group()}

_UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
    re.IGNORECASE
)

# KC-01: roles an admin can give a user created from User Management. 'deactivated' is not a starting role.
PROVISIONABLE_ROLES = ('user', 'po', 'manager', 'sec_admin', 'admin')

# Every Admin API call in this module waits at most this long (seconds).
ADMIN_API_TIMEOUT = 10

# KC-01: temporary passwords. Each one has a lower-case letter, an upper-case letter, a digit and a symbol, so a
# realm password policy that asks for any of them accepts it. Characters that read alike (0/O, 1/l/I) are left
# out, because the admin reads the password out to the person.
TEMP_PASSWORD_LENGTH = 20
_PASSWORD_CLASSES = (
    'abcdefghijkmnopqrstuvwxyz',
    'ABCDEFGHJKLMNPQRSTUVWXYZ',
    '23456789',
    '-_.!@#%+=',
)

_EMAIL_RE = re.compile(r'^[^@\s,]+@[^@\s,]+\.[^@\s,]+$')


def generate_temporary_password(length=TEMP_PASSWORD_LENGTH):
    """A random password from `secrets`, with one character of each class in `_PASSWORD_CLASSES`."""
    chars = [secrets.choice(pool) for pool in _PASSWORD_CLASSES]
    everything = ''.join(_PASSWORD_CLASSES)
    chars += [secrets.choice(everything) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return ''.join(chars)


class KeycloakGroupMissing(RuntimeError):
    """The realm has no group of this name (`_get_group_id`)."""

    def __init__(self, group_name):
        self.group_name = group_name
        super().__init__(
            f"Keycloak group '{group_name}' not found in realm. "
            f"Please create it in the Keycloak admin console."
        )


#: KC-NEST: at most this many paths of an ambiguous group are named in a message.
AMBIGUOUS_PATHS_SHOWN = 3


class KeycloakGroupAmbiguous(RuntimeError):
    """KC-NEST: more than one group of the realm matches this name at the same rank (`_get_group_id`): several nested
    ones and no top-level one, or top-level ones that differ only by case.

    Which one the dashboard means cannot be told, so none is used. `paths` are the candidates' group paths, sorted."""

    def __init__(self, group_name, paths):
        self.group_name = group_name
        self.paths = sorted(paths)
        super().__init__(
            f"Keycloak group '{group_name}' is ambiguous: {len(self.paths)} groups match this name."
        )

    def shown_paths(self):
        """The first `AMBIGUOUS_PATHS_SHOWN` paths, comma-separated, with '…' when there are more."""
        shown = ', '.join(self.paths[:AMBIGUOUS_PATHS_SHOWN])
        return shown + (', …' if len(self.paths) > AMBIGUOUS_PATHS_SHOWN else '')


#: KC-NEST round 2: the audit action of a role change Keycloak did not confirm (SIEM 1019).
ROLE_NOT_APPLIED_ACTION = 'role_change_unverified'


class KeycloakRoleNotApplied(RuntimeError):
    """KC-NEST round 2: after a role change, the person's real Keycloak groups do not give the role that was asked for.

    `actual` is the role the sign-in would give them (`role_from_groups`), or None when the groups could not be read
    back. `role_paths` are their role-group memberships (paths), for the audit row. Only group paths and role names:
    nothing secret."""

    def __init__(self, expected, actual, role_paths=()):
        self.expected = expected
        self.actual = actual
        self.role_paths = sorted(role_paths)
        self.step_error = None      # the first removal or add that failed, when one did (`_apply_role_groups`)
        super().__init__(
            f"Keycloak groups give the role {actual!r} after a change to {expected!r}" if actual is not None
            else f"Keycloak groups could not be read back after a change to {expected!r}"
        )

    def audit_detail(self, who, where):
        found = (f"its Keycloak groups give '{self.actual}'" if self.actual is not None
                 else "its Keycloak groups could not be read back")
        return (f"{where}: the change of {who} to '{self.expected}' was not confirmed by Keycloak: {found} "
                f"(role groups: {', '.join(self.role_paths) or 'none'}); the role here was not changed")


#: KC-NEST (b): at most this many foreign group paths are named in a message; the audit row names them all.
FOREIGN_PATHS_SHOWN = 5


class KeycloakForeignRoleGroups(KeycloakRoleNotApplied):
    """KC-NEST (b): the person is also in groups the dashboard does not resolve for its role names but whose last path
    segment is a role group's name (`/GitLab/admin`, `/HR/manager`), so the sign-in would still give a role from them.

    Raised before anything is written to Keycloak (`_apply_role_groups`). `role_paths` are those foreign paths."""

    def __init__(self, expected, actual, foreign_paths):
        super().__init__(expected, actual, foreign_paths)

    def audit_detail(self, who, where):
        return (f"{where}: the change of {who} to '{self.expected}' was refused before any Keycloak change: the "
                f"account is also in groups the dashboard does not manage that give a role at sign-in "
                f"({', '.join(self.role_paths)}); the role here was not changed")

    def shown_paths(self):
        """The first `FOREIGN_PATHS_SHOWN` paths, then "and N more" (translated)."""
        shown = ', '.join(self.role_paths[:FOREIGN_PATHS_SHOWN])
        more = len(self.role_paths) - FOREIGN_PATHS_SHOWN
        if more > 0:
            return gettext('%(paths)s and %(count)s more', paths=shown, count=more)
        return shown


#: Role precedence, highest first (utils/role_mapping.ROLE_GROUPS): removals go in this order.
_ROLE_RANK = {role: rank for rank, (role, _names) in enumerate(ROLE_GROUPS)}


def _membership_value(group):
    """What the sign-in would see of a membership: its path (the token's `groups` claim), else its name."""
    return group.get('path') or group.get('name') or ''


def _walk_groups(groups):
    """Every group representation in a `GET /groups?search=` answer, with its depth (0 = top level).

    Keycloak answers a search with the top-level groups whose subtree holds a match, each with `subGroups` filled along
    the matching branches only (checked on 26.5). Iterative, so a deep realm cannot exhaust the recursion limit."""
    stack = [(g, 0) for g in reversed(groups if isinstance(groups, list) else [])]
    while stack:
        group, depth = stack.pop()
        if not isinstance(group, dict):
            continue
        yield group, depth
        children = group.get('subGroups')
        if isinstance(children, list):
            stack.extend((child, depth + 1) for child in reversed(children))


class KeycloakProvisioningError(LocalizedError):
    """KC-01: why Keycloak did not create the user or reset the password, written for the admin.

    The text never carries a password or a Keycloak response body; the route flashes `user_message()`.
    """


def _permission_denied():
    return KeycloakProvisioningError(N_(
        'Keycloak refused the request: the service account of the dashboard\'s Keycloak client lacks the '
        'manage-users permission. Give it the realm-management role "manage-users" in Keycloak, then try again.'))


def _status_of(exc):
    response = getattr(exc, 'response', None)
    return getattr(response, 'status_code', None)


def _keycloak_error_code(resp):
    """Keycloak's short error key from a refusal (`invalidPasswordMinLengthMessage`), for the log; never the body."""
    try:
        body = resp.json()
    except Exception:
        return ''
    if not isinstance(body, dict):
        return ''
    code = body.get('errorMessage') or body.get('error') or ''
    return str(code)[:120] if re.fullmatch(r'[\w .:-]{0,120}', str(code)) else ''


@dataclass
class ProvisionedUser:
    """What `KeycloakService.create_user` did. `temporary_password` is None when an existing Keycloak account was
    linked (its password is left alone); it is never part of the repr."""
    keycloak_id: str
    email: str
    name: str
    role: str
    require_otp: bool
    onboarded: bool
    temporary_password: Optional[str] = field(default=None, repr=False)


class KeycloakService:
    """Manages Keycloak group memberships via the Admin REST API.

    Uses the existing OIDC client (secops-dash) with Service Account enabled
    (client_credentials grant) to obtain an admin-level access token.
    """

    def __init__(self, settings_service):
        self.settings = settings_service
        self._group_cache = {}  # group_name -> group_id

    # ── helpers ──────────────────────────────────────────────────────────

    def _base_url(self):
        url = self.settings.get('KEYCLOAK_URL', 'http://localhost:8080').rstrip('/')
        realm = self.settings.get('KEYCLOAK_REALM', 'master')
        return url, realm

    def _get_admin_token(self, timeout=ADMIN_API_TIMEOUT):
        """Obtain an access token via client_credentials grant."""
        url, realm = self._base_url()
        realm_safe = urllib.parse.quote(str(realm), safe='')
        token_url = f"{url}/realms/{realm_safe}/protocol/openid-connect/token"

        client_id = self.settings.get('KEYCLOAK_CLIENT_ID')
        client_secret = self.settings.get('KEYCLOAK_CLIENT_SECRET')

        if not client_id or not client_secret:
            raise RuntimeError("Keycloak client credentials are not configured")

        resp = requests.post(token_url, data={
            'grant_type': 'client_credentials',
            'client_id': client_id,
            'client_secret': client_secret,
        }, timeout=timeout)

        if resp.status_code != 200:
            raise RuntimeError(
                f"Failed to obtain Keycloak admin token: {resp.status_code} – {resp.text}"
            )

        return resp.json()['access_token']

    def _admin_headers(self, timeout=ADMIN_API_TIMEOUT):
        token = self._get_admin_token(timeout=timeout)
        return {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}

    def _admin_url(self):
        url, realm = self._base_url()
        realm_safe = urllib.parse.quote(str(realm), safe='')
        return f"{url}/admin/realms/{realm_safe}"

    # ── group helpers ────────────────────────────────────────────────────

    def _search_groups(self, name, exact):
        """`GET /groups?search=<name>&exact=<exact>`: the matching groups with their ancestors (see `_walk_groups`).

        `exact=true` compares the name case-sensitively; `exact=false` is a case-insensitive substring match (both
        checked on Keycloak 26.5.7, `internal review evidence`)."""
        resp = requests.get(
            f"{self._admin_url()}/groups", params={'search': name, 'exact': 'true' if exact else 'false'},
            headers=self._admin_headers(), timeout=10,
        )
        resp.raise_for_status()
        return resp.json()

    def _get_group_id(self, group_name):
        """Resolve a group name (or a group path) to its Keycloak ID (cached).

        The names are compared like the sign-in reads them (`utils/role_mapping.group_leaf_names`: the last path
        segment, case-insensitive), in this order:
        1. A **top-level** group whose name equals `group_name` exactly wins, as it always did: the first request,
           `GET /groups?search=<name>&exact=true`, is the one sent before KC-NEST, and this case ends there.
        2. Otherwise a second request, `exact=false` (Keycloak: case-insensitive substring), and of its answer:
           a. the top-level groups whose name equals `group_name` ignoring case: one is used, two or more (siblings may
              differ only by case) raise `KeycloakGroupAmbiguous`;
           b. else the nested groups whose name (the last segment of the path) equals it ignoring case: one is used,
              two or more raise `KeycloakGroupAmbiguous`.
        3. A value starting with '/' is a group **path**: the group whose `path` equals it exactly wins, else the one
           whose parent path equals it exactly and whose name matches ignoring case. No caller passes one today (role
           group names have no '/').
        Nothing found raises `KeycloakGroupMissing`, as before. At most two requests, each one answer: Keycloak 26.5
        does not page the matched hierarchy (105 matches came back in one answer).
        """
        if group_name in self._group_cache:
            return self._group_cache[group_name]

        is_path = isinstance(group_name, str) and group_name.startswith('/')
        parent_path, _sep, search_name = group_name.rpartition('/') if is_path else ('', '', group_name)
        if not search_name:
            raise KeycloakGroupMissing(group_name)

        if not is_path:
            for g in self._search_groups(search_name, exact=True):
                if g['name'] == group_name:
                    self._group_cache[group_name] = g['id']
                    return g['id']

        wanted = search_name.lower()
        found = [(g, depth) for g, depth in _walk_groups(self._search_groups(search_name, exact=False))
                 if g.get('id') and isinstance(g.get('name'), str) and g['name'].lower() == wanted]
        if is_path:
            exact_path = [g for g, _depth in found if g.get('path') == group_name]
            matches = exact_path or [g for g, _depth in found
                                     if str(g.get('path') or '').rpartition('/')[0] == parent_path]
        else:
            matches = [g for g, depth in found if depth == 0] or [g for g, depth in found if depth > 0]

        if len(matches) == 1:
            group_id = matches[0]['id']
            logger.info("Keycloak group '%s' resolved to %s", group_name, matches[0].get('path'))
            self._group_cache[group_name] = group_id
            return group_id
        if matches:
            raise KeycloakGroupAmbiguous(group_name, [str(g.get('path') or g.get('name')) for g in matches])
        raise KeycloakGroupMissing(group_name)

    def missing_role_groups(self):
        """KC-03: the role groups the dashboard writes (`managed_groups()`) that the realm has no group of, sorted.

        A role change adds the person to the role's group and fails when the group is missing, so a realm without the
        configured manager group is worth a warning before the first admin hits it. Never raises: a Keycloak that
        cannot be asked tells nothing about the groups (the sync has its own errors), so the answer is empty.
        """
        missing = []
        try:
            for name in sorted(managed_groups()):
                try:
                    self._get_group_id(name)
                except KeycloakGroupMissing:
                    missing.append(name)
                except KeycloakGroupAmbiguous as exc:
                    # KC-NEST: the group exists, more than once below other groups; a role change to it is refused
                    # with its own message. Not "missing", and not a reason to drop the other groups' answers.
                    logger.warning("Keycloak sync: role group '%s' is ambiguous: %d nested groups have this name "
                                   "and none is top-level", name, len(exc.paths))
        except Exception as exc:
            logger.warning("Keycloak sync: the role groups could not be checked (%s)", type(exc).__name__)
            return []
        return missing

    def _is_uuid(self, value):
        """Return True if value looks like a Keycloak UUID."""
        return bool(_UUID_RE.match(str(value)))

    def find_keycloak_id_by_email(self, email):
        """Look up a user's Keycloak UUID by email via the Admin API."""
        headers = self._admin_headers()
        admin_url = self._admin_url()
        resp = requests.get(
            f"{admin_url}/users",
            params={'email': email, 'exact': 'true'},
            headers=headers, timeout=10,
        )
        resp.raise_for_status()
        users = resp.json()
        if not users:
            raise RuntimeError(f"No Keycloak user found with email: {email}")
        return users[0]['id']

    def _resolve_keycloak_id(self, user_id, user_email):
        """Return the Keycloak UUID for a user, resolving by email if the
        stored ID is a legacy numeric value rather than a proper UUID."""
        if self._is_uuid(user_id):
            return user_id
        logger.warning(
            f"User {user_id} has a non-UUID ID — resolving Keycloak UUID via email ({user_email})"
        )
        return self.find_keycloak_id_by_email(user_email)

    def _own_role_group_ids(self, role_names):
        """KC-NEST (b): {group id: name} of the groups the dashboard itself resolves for the role group names
        (`_get_group_id`, case-insensitive). A name the realm lacks, or cannot be told apart (ambiguous), has none."""
        own = {}
        for name in sorted(role_names):
            try:
                own[self._get_group_id(name)] = name
            except (KeycloakGroupMissing, KeycloakGroupAmbiguous):
                continue
        return own

    def _apply_role_groups(self, kc_id, new_role):
        """Leave the user in exactly the role group of `new_role` (none for 'user'), then check it. Raises on failure.

        KC-NEST, organizer decision (b): the dashboard changes only the groups it resolves itself for the role group
        names of the sign-in (`utils/role_mapping.role_groups`: `admin`, `sec-admin`, `security-admin`,
        `product-owner` and the configured manager group, each through `_get_group_id`). The person's real memberships
        are read first; one whose last path segment (case-insensitive) is such a name but which is not one of those
        groups (`/GitLab/admin`, `/HR/manager`) would still give a role at sign-in and is not the dashboard's to remove,
        so nothing at all is written and `KeycloakForeignRoleGroups` names those paths.

        Order, for least privilege when a step fails midway:
        1. The target group is resolved first, then the other role names; a missing or ambiguous target, or a foreign
           membership, fails before anything changes.
        2. Removals from the dashboard's own groups, highest role first. Every one is tried even after one fails, so
           as much privilege as possible goes; a failed one is logged.
        3. The target group is added only when every removal succeeded. Adding it never lifts the person above the
           role asked for, but after a failed removal the change is already wrong, and a promotion is not completed on
           top of a membership that could not be cleaned up. A failed add is logged, not raised: step 4 decides.
        4. The groups are read back and the sign-in's rule (`role_from_groups`) must give `new_role`; otherwise
           `KeycloakRoleNotApplied` (a membership Keycloak would not remove, an add that failed, a membership that
           appeared meanwhile).
        So a failure leaves the person with at most the role of a membership Keycloak refused to remove, and the
        caller reports it instead of success.
        """
        manager_group = configured_manager_group()
        target_group = group_for_role(new_role)
        target_id = self._get_group_id(target_group) if target_group else None

        role_names = {name for _role, names in role_groups(manager_group) for name in names}
        own = self._own_role_group_ids(role_names)
        if target_id:
            own[target_id] = target_group
        current = self.get_user_groups(kc_id)
        role_memberships = [g for g in current if set(group_leaf_names([_membership_value(g)])) & role_names]
        foreign = [g for g in role_memberships if g.get('id') not in own]
        if foreign:
            raise KeycloakForeignRoleGroups(
                new_role, role_from_groups([_membership_value(g) for g in current], manager_group),
                [_membership_value(g) for g in foreign])

        to_remove = [g for g in role_memberships if g.get('id') != target_id]
        to_remove.sort(key=lambda g: _ROLE_RANK.get(role_from_groups([_membership_value(g)], manager_group), 99))

        step_error = None
        for g in to_remove:
            try:
                self.remove_user_from_group(kc_id, _membership_value(g), group_id=g['id'])
            except Exception as exc:
                step_error = step_error or exc
                logger.warning("Keycloak role change: user %s could not be removed from %s (%s)",
                               kc_id, _membership_value(g), type(exc).__name__)

        if target_id and step_error is None and target_id not in {g.get('id') for g in current}:
            try:
                self.add_user_to_group(kc_id, target_group)
            except Exception as exc:
                step_error = exc
                logger.warning("Keycloak role change: user %s could not be added to %s (%s)",
                               kc_id, target_group, type(exc).__name__)

        # The read-back decides: a step that failed but left the right groups (a timeout after Keycloak applied it)
        # is a success, and a wrong result is reported with the first failed step attached.
        try:
            self._verify_role(kc_id, new_role)
        except KeycloakRoleNotApplied as exc:
            exc.step_error = step_error
            raise

    def _verify_role(self, kc_id, expected):
        """Read the person's groups back; raise `KeycloakRoleNotApplied` unless the sign-in would give `expected`."""
        manager_group = configured_manager_group()
        role_names = {name for _role, names in role_groups(manager_group) for name in names}
        try:
            values = [_membership_value(g) for g in self.get_user_groups(kc_id)]
        except Exception as exc:
            raise KeycloakRoleNotApplied(expected, None) from exc
        actual = role_from_groups(values, manager_group)
        if actual != expected:
            raise KeycloakRoleNotApplied(expected, actual,
                                         [v for v in values if set(group_leaf_names([v])) & role_names])

    # ── public API ───────────────────────────────────────────────────────

    def get_user_groups(self, user_id):
        """Return list of group dicts for a user."""
        headers = self._admin_headers()
        admin_url = self._admin_url()
        user_id_safe = urllib.parse.quote(str(user_id), safe='')
        resp = requests.get(
            f"{admin_url}/users/{user_id_safe}/groups",
            headers=headers, timeout=10,
        )
        resp.raise_for_status()
        return resp.json()

    def add_user_to_group(self, user_id, group_name):
        """Add a user to a Keycloak group."""
        group_id = self._get_group_id(group_name)
        headers = self._admin_headers()
        admin_url = self._admin_url()
        user_id_safe = urllib.parse.quote(str(user_id), safe='')
        group_id_safe = urllib.parse.quote(str(group_id), safe='')
        resp = requests.put(
            f"{admin_url}/users/{user_id_safe}/groups/{group_id_safe}",
            headers=headers, timeout=10,
        )
        resp.raise_for_status()
        logger.info(f"Added user {user_id} to Keycloak group '{group_name}'")

    def remove_user_from_group(self, user_id, group_name, group_id=None):
        """Remove a user from a Keycloak group: `group_id` when the caller has it (a membership the person really has,
        KC-NEST round 2), else the group `group_name` resolves to."""
        if group_id is None:
            group_id = self._get_group_id(group_name)
        headers = self._admin_headers()
        admin_url = self._admin_url()
        user_id_safe = urllib.parse.quote(str(user_id), safe='')
        group_id_safe = urllib.parse.quote(str(group_id), safe='')
        resp = requests.delete(
            f"{admin_url}/users/{user_id_safe}/groups/{group_id_safe}",
            headers=headers, timeout=10,
        )
        resp.raise_for_status()
        logger.info(f"Removed user {user_id} from Keycloak group '{group_name}'")

    def _audit_role_not_applied(self, exc, who, where, actor):
        """KC-NEST round 2: a role change Keycloak did not confirm, as its own audit row (best-effort, never raises)."""
        from utils.audit import log_action
        log_action(ROLE_NOT_APPLIED_ACTION, target_type='user', target_id=who,
                   detail=exc.audit_detail(who, where), actor=actor)

    def set_user_role(self, user_id, new_role, user_email=None, *, actor=None):
        """High-level: leave the person in exactly the role group of `new_role` and check it (`_apply_role_groups`).

        Args:
            user_id: The stored user ID (may be a Keycloak UUID or legacy int).
            new_role: One of 'admin', 'sec_admin', 'manager', 'po', 'user'.
            user_email: Required when user_id is not a UUID, used to resolve the real KC ID.
            actor: who asked (`utils.audit.human_actor`), for the audit row of an unconfirmed change.

        Returns:
            (True, message) on success, (False, error_message) on failure. A change whose read-back does not give
            `new_role` is a failure (KC-NEST round 2): the caller keeps the local role, and a `role_change_unverified`
            audit row is written here.
        """
        try:
            # Resolve the real Keycloak UUID (handles legacy numeric IDs)
            kc_id = self._resolve_keycloak_id(user_id, user_email)
            self._apply_role_groups(kc_id, new_role)
            return True, f"Role synced to Keycloak ({new_role})"

        except Exception as e:
            # SEC-10: flashed as "Keycloak sync failed: …"; the exception stays in the log.
            reference = log_internal_error(f'KEYCLOAK_ROLE_SYNC user={user_id}', e)
            if isinstance(e, KeycloakRoleNotApplied):
                self._audit_role_not_applied(e, user_email or str(user_id), 'Role change', actor)
                if isinstance(e, KeycloakForeignRoleGroups):
                    return False, gettext(
                        'the person is also in Keycloak groups the dashboard does not manage that give a role at '
                        'sign-in: %(paths)s. Nothing was changed in Keycloak and the role here was not changed; '
                        'remove those memberships in Keycloak, then try again (reference %(reference)s).',
                        paths=e.shown_paths(), reference=reference)
                if e.actual is not None:
                    from services.locale_service import enum_label
                    return False, gettext(
                        'after the change, the person\'s Keycloak groups give the role "%(actual)s", not '
                        '"%(expected)s". The role here was not changed; check their groups in Keycloak '
                        '(reference %(reference)s).',
                        actual=enum_label(e.actual, 'role'), expected=enum_label(e.expected, 'role'),
                        reference=reference)
            if isinstance(e, KeycloakGroupMissing):
                # KC-03: our own exception, so its group name (a registry-validated value or a fixed role group)
                # may be shown; the exception text itself is not.
                return False, gettext(
                    'the Keycloak group "%(group)s" does not exist. An admin must create it as a top-level group '
                    'in the Keycloak realm, then try again (reference %(reference)s).',
                    group=e.group_name, reference=reference)
            if isinstance(e, KeycloakGroupAmbiguous):
                # KC-NEST: group paths from the realm (an admin's own configuration), never the exception text.
                return False, gettext(
                    'the Keycloak group "%(group)s" exists more than once below other groups (%(paths)s), so the '
                    'dashboard cannot tell which one to use. An admin must keep only one of them, or create '
                    '"%(group)s" as a top-level group, then try again (reference %(reference)s).',
                    group=e.group_name, paths=e.shown_paths(), reference=reference)
            return False, gettext('the group change was not applied (reference %(reference)s).', reference=reference)

    # ── KC-01: user provisioning ─────────────────────────────────────────
    #
    # The temporary password is generated here, sent to Keycloak in the request body and handed back to the caller
    # once. It is never logged, never put into an exception, an audit row or a database column: the caller shows
    # it in the response to the admin's POST and forgets it.

    def _require_admin_credentials(self):
        if not self.settings.get('KEYCLOAK_CLIENT_ID') or not self.settings.get('KEYCLOAK_CLIENT_SECRET'):
            raise KeycloakProvisioningError(N_(
                'Keycloak is not configured: set the Keycloak client ID and client secret in Settings, '
                'then try again.'))

    def _lookup_user_id_by_email(self, email):
        """The Keycloak id of the account whose e-mail is `email` (case-insensitive), or None."""
        resp = requests.get(
            f"{self._admin_url()}/users",
            params={'email': email, 'exact': 'true'},
            headers=self._admin_headers(), timeout=ADMIN_API_TIMEOUT,
        )
        resp.raise_for_status()
        for candidate in resp.json() or []:
            if str(candidate.get('email') or '').lower() == email and candidate.get('id'):
                return candidate['id']
        return None

    def _delete_user(self, kc_id):
        """Undo a user this request created (only ever one it created, never an onboarded account)."""
        kc_id_safe = urllib.parse.quote(str(kc_id), safe='')
        resp = requests.delete(
            f"{self._admin_url()}/users/{kc_id_safe}",
            headers=self._admin_headers(), timeout=ADMIN_API_TIMEOUT,
        )
        resp.raise_for_status()

    @staticmethod
    def _validated_new_user(email, name, initial_role):
        email = (email or '').strip().lower()
        name = (name or '').strip()
        if not email or len(email) > 255 or not _EMAIL_RE.fullmatch(email):
            raise AdminInputError(N_('Enter a valid e-mail address.'))
        if not name or len(name) > 255:
            raise AdminInputError(N_('Enter a name of at most 255 characters.'))
        if initial_role not in PROVISIONABLE_ROLES:
            raise AdminInputError(N_('Invalid role.'))
        return email, name

    def create_user(self, email, name, initial_role, require_otp=False, *, actor=None):
        """KC-01: create the Keycloak account first, then the local `User` row, with its role group in Keycloak.

        - The account gets a temporary password (`temporary: true`, so Keycloak makes the person change it at the
          first sign-in) and, when `require_otp`, the `CONFIGURE_TOTP` required action.
        - The role's group (`ROLE_TO_GROUP`) is assigned in the same operation. Without it the first sign-in
          (routes/auth.py derives the role from the token's groups) would drop the role to 'user'.
        - An address Keycloak already has (409) is onboarded: local row plus the role's group, no new password.
        - Nothing is written locally unless Keycloak succeeded, and an account this call created is deleted again
          when a later step fails, so a retry starts from a clean realm.
        - A 403 from the Admin API raises `KeycloakProvisioningError` naming the missing permission.

        The local row and its `user_created` audit row commit together. Returns a `ProvisionedUser`.
        """
        from models import db, User
        from sqlalchemy import func
        from services.whats_new import version_for_new_account
        from utils.audit import commit_audited_transaction

        email, name = self._validated_new_user(email, name, initial_role)
        require_otp = bool(require_otp)
        if db.session.query(User.id).filter(func.lower(User.email) == email).first():
            raise AdminInputError(N_('A user with this e-mail address already exists. Change their role or '
                                     'reset their password instead.'))
        self._require_admin_credentials()

        target_group = group_for_role(initial_role)
        created_id = None
        try:
            if target_group:
                # Resolved before anything is created: a missing group must not leave an account behind.
                self._get_group_id(target_group)

            password = generate_temporary_password()
            first_name, _sep, last_name = name.partition(' ')
            representation = {
                'username': email,
                'email': email,
                'firstName': first_name,
                'enabled': True,
                'emailVerified': True,
                'credentials': [{'type': 'password', 'value': password, 'temporary': True}],
                'requiredActions': ['CONFIGURE_TOTP'] if require_otp else [],
            }
            if last_name.strip():
                representation['lastName'] = last_name.strip()
            resp = requests.post(
                f"{self._admin_url()}/users", json=representation,
                headers=self._admin_headers(), timeout=ADMIN_API_TIMEOUT,
            )
            del representation

            if resp.status_code == 201:
                location = (resp.headers.get('Location') or '').rstrip('/')
                kc_id = location.rsplit('/', 1)[-1] if location else ''
                if not self._is_uuid(kc_id):
                    kc_id = self._lookup_user_id_by_email(email)
                if not kc_id:
                    raise RuntimeError('Keycloak created the user but returned no usable id')
                created_id = kc_id
                onboarded = False
            elif resp.status_code == 409:
                password = None
                kc_id = self._lookup_user_id_by_email(email)
                if not kc_id:
                    raise KeycloakProvisioningError(N_(
                        'A Keycloak account already uses this address as its user name, with a different e-mail '
                        'address. Resolve it in Keycloak first.'))
                from services.user_identity import find_by_subject
                if find_by_subject(db.session, kc_id) is not None:
                    raise AdminInputError(N_('This Keycloak account is already a user here. Change their role '
                                             'or reset their password instead.'))
                onboarded = True
            elif resp.status_code == 403:
                raise _permission_denied()
            else:
                logger.warning("Keycloak refused to create a user: HTTP %s %s",
                               resp.status_code, _keycloak_error_code(resp))
                raise KeycloakProvisioningError(N_(
                    'Keycloak rejected the new user (HTTP %(status)s), for example because of the realm\'s '
                    'password policy. Nothing was created.'), status=resp.status_code)

            if onboarded:
                self._apply_role_groups(kc_id, initial_role)
            else:
                if target_group:
                    self.add_user_to_group(kc_id, target_group)
                # KC-NEST round 2: a realm default group can give a new account a role of its own.
                self._verify_role(kc_id, initial_role)

            user = User(kc_id, name, email)
            user.role = initial_role
            user.whats_new_dismissed_version = version_for_new_account()
            db.session.add(user)
            what = 'Linked the existing Keycloak account of' if onboarded else 'Created in Keycloak'
            commit_audited_transaction(
                'user_created', target_type='user', target_id=email,
                detail=(f"{what} {name} ({email}) with role '{initial_role}'; "
                        f"temporary password={'no' if onboarded else 'yes'}; "
                        f"OTP setup required={'yes' if require_otp and not onboarded else 'no'}"),
                session=db.session, actor=actor)
        except Exception as exc:
            db.session.rollback()
            if created_id:
                self._undo_create(created_id, email)
            if _status_of(exc) == 403:
                raise _permission_denied() from exc
            if isinstance(exc, KeycloakGroupMissing):
                raise KeycloakProvisioningError(N_(
                    'The Keycloak group "%(group)s" for this role does not exist in the realm. Create it in '
                    'Keycloak, then try again.'), group=exc.group_name) from exc
            if isinstance(exc, KeycloakGroupAmbiguous):
                raise KeycloakProvisioningError(N_(
                    'The Keycloak group "%(group)s" for this role exists more than once below other groups '
                    '(%(paths)s), so the dashboard cannot tell which one to use. Keep only one of them, or create '
                    '"%(group)s" as a top-level group, then try again. Nothing was created.'),
                    group=exc.group_name, paths=exc.shown_paths()) from exc
            if isinstance(exc, KeycloakRoleNotApplied):
                self._audit_role_not_applied(exc, email, 'Add user', actor)
                if isinstance(exc, KeycloakForeignRoleGroups):
                    raise KeycloakProvisioningError(N_(
                        'This Keycloak account is also in groups the dashboard does not manage that give a role at '
                        'sign-in: %(paths)s. Nothing was created or changed; remove those memberships in Keycloak, '
                        'then try again.'), paths=exc.shown_paths()) from exc
                if _status_of(exc.step_error) == 403:
                    raise _permission_denied() from exc
                if exc.actual is not None:
                    from services.locale_service import enum_label
                    raise KeycloakProvisioningError(N_(
                        'Keycloak did not give the account the role "%(expected)s": its Keycloak groups give the role '
                        '"%(actual)s". Check the account\'s groups in Keycloak, then try again. Nothing was created '
                        'here.'), expected=enum_label(exc.expected, 'role'),
                        actual=enum_label(exc.actual, 'role')) from exc
            raise

        logger.info("KC-01: %s Keycloak user %s (%s) with role %s",
                    'onboarded' if onboarded else 'created', kc_id, email, initial_role)
        return ProvisionedUser(keycloak_id=kc_id, email=email, name=name, role=initial_role,
                               require_otp=require_otp and not onboarded, onboarded=onboarded,
                               temporary_password=password)

    def _undo_create(self, kc_id, email):
        try:
            self._delete_user(kc_id)
            logger.warning("KC-01: deleted the Keycloak user %s (%s) again after a later step failed", kc_id, email)
        except Exception as exc:
            reference = log_internal_error(f'KEYCLOAK_CREATE_UNDO user={kc_id}', exc)
            logger.error("KC-01: the Keycloak user %s (%s) was created but could not be deleted again "
                         "(reference %s); delete it in Keycloak before retrying", kc_id, email, reference)

    def reset_user_password(self, keycloak_id, require_otp=False, *, user_email=None):
        """KC-01: give an existing user a new temporary password; returns it (once).

        `require_otp` adds `CONFIGURE_TOTP` to the account's required actions first (left alone when off). A legacy
        non-UUID local id is resolved by `user_email`. A 403 raises `KeycloakProvisioningError`.
        """
        self._require_admin_credentials()
        try:
            kc_id = self._resolve_keycloak_id(keycloak_id, user_email)
            kc_id_safe = urllib.parse.quote(str(kc_id), safe='')
            user_url = f"{self._admin_url()}/users/{kc_id_safe}"
            if require_otp:
                # The whole representation goes back: a partial PUT can fail the realm's user-profile validation.
                resp = requests.get(user_url, headers=self._admin_headers(), timeout=ADMIN_API_TIMEOUT)
                resp.raise_for_status()
                representation = resp.json()
                actions = list(representation.get('requiredActions') or [])
                if 'CONFIGURE_TOTP' not in actions:
                    actions.append('CONFIGURE_TOTP')
                    representation['requiredActions'] = actions
                    resp = requests.put(user_url, json=representation, headers=self._admin_headers(),
                                        timeout=ADMIN_API_TIMEOUT)
                    resp.raise_for_status()

            password = generate_temporary_password()
            resp = requests.put(
                f"{user_url}/reset-password",
                json={'type': 'password', 'value': password, 'temporary': True},
                headers=self._admin_headers(), timeout=ADMIN_API_TIMEOUT,
            )
            if resp.status_code == 400:
                logger.warning("Keycloak refused a password reset: HTTP 400 %s", _keycloak_error_code(resp))
                raise KeycloakProvisioningError(N_(
                    'Keycloak rejected the new password (HTTP %(status)s), for example because of the realm\'s '
                    'password policy. The password was not changed.'), status=resp.status_code)
            resp.raise_for_status()
        except Exception as exc:
            if _status_of(exc) == 403:
                raise _permission_denied() from exc
            raise
        logger.info("KC-01: reset the Keycloak password of %s (OTP setup required: %s)", kc_id, bool(require_otp))
        return password

    def get_all_users(self):
        """Fetch all users from the Keycloak realm."""
        try:
            headers = self._admin_headers()
            admin_url = self._admin_url()
            resp = requests.get(
                f"{admin_url}/users",
                headers=headers, timeout=10,
            )
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            logger.error(f"Failed to fetch users from Keycloak: {e}")
            return []

    def sync_local_users(self, db_session):
        """Synchronize Keycloak users and their group roles into the local database."""
        from concurrent.futures import ThreadPoolExecutor
        from flask import current_app
        from models.dashboard import User

        kc_users = self.get_all_users()
        if not kc_users:
            return []

        # KC-03: a role group the realm lacks makes every role change to that role fail; the caller shows it.
        missing_groups = self.missing_role_groups()

        # Captured here (a real request/app context) because the worker
        # threads below have none of their own — SettingsService.get() only
        # reads DB-backed settings when has_app_context() is true, otherwise
        # it silently falls back to (empty, here) environment variables,
        # which made every per-user group fetch fail even when the Keycloak
        # credentials were configured correctly.
        app = current_app._get_current_object()
        # KC-03: the manager group's name, read once here for the same reason (the threads have no app context).
        manager_group = configured_manager_group()

        def fetch_user_data(ku):
            kc_id = ku.get('id')
            email = ku.get('email')
            # KC-02: same order as a sign-in (the Admin API has no `name` claim).
            name = resolve_display_name(
                given_name=ku.get('firstName'), family_name=ku.get('lastName'),
                username=ku.get('username'), email=email,
            )

            if not kc_id or not email:
                return None
            # LOGIN-08 step 1: observed only (services/user_identity.py), never used to decide the match.
            email_state = user_identity.email_verified_state(ku, 'emailVerified')

            try:
                with app.app_context():
                    groups = self.get_user_groups(kc_id)
                # LOGIN-04: the same rule as a sign-in (utils/role_mapping.py), on the group representations' `path`
                # (`name` when a fake or an old answer has no path), so the two never disagree on a nested group.
                group_values = [g.get('path') or g.get('name', '') for g in groups]
            except Exception as e:
                # A failed fetch (timeout, rate limit, transient error — the
                # 15-way concurrent fan-out below makes this a real risk, not
                # hypothetical) is NOT the same thing as "genuinely has no
                # elevated group". Defaulting to 'user' here demoted admins
                # on every /config/users page load whenever Keycloak hiccuped
                # for their specific request. role=None below means "unknown,
                # leave whatever's already stored alone".
                logger.error(f"Keycloak group fetch failed for user {kc_id} ({email}): {e}")
                return {'id': kc_id, 'email': email, 'name': name, 'role': None, 'email_state': email_state}

            role = role_from_groups(group_values, manager_group)

            return {
                'id': kc_id,
                'email': email,
                'name': name,
                'role': role,
                'email_state': email_state,
            }

        from services import user_identity
        from utils.audit import log_action, system_actor

        with ThreadPoolExecutor(max_workers=5) as executor:
            results = list(executor.map(fetch_user_data, kc_users))

        for res in results:
            if not res:
                continue
            # LOGIN-06: the sign-in's order. The e-mail is the person; then the row linked to this subject; else a new
            # row. Looking up by id alone added a second row with the same e-mail for an account re-created in
            # Keycloak, and the unique e-mail failed the whole run for everyone.
            match = user_identity.match_email(db_session, res['email'])  # LOGIN-07: case-insensitive, F2: exact first
            if match.refused:
                # LOGIN-07-F2: rows that differ only by the case of this e-mail, one of them deactivated. Which row is
                # the person cannot be told, so none is linked, given a role or added; the sign-in refuses it too.
                logger.warning("Keycloak sync: account %s skipped: its e-mail matches %d local accounts that differ "
                               "only by case, and one of them is deactivated", res['id'], match.count)
                continue
            local_user = match.user
            unverified_state = res.get('email_state') if local_user is not None else None
            if local_user is not None and user_identity.unverified_link_refused(local_user, res['id'],
                                                                                unverified_state):
                # LOGIN-08 step 2: an unverified e-mail does not move the account to another subject (the sign-in
                # refuses it too). Nothing on the row changes, not even its role; the observation is recorded once a
                # day. Verifying the e-mail in Keycloak lets the next run link it as LOGIN-06 does.
                user_identity.warn_refused_link(local_user, res['id'], unverified_state, 'Keycloak sync')
                detail = user_identity.unverified_match_detail('Keycloak sync', unverified_state, False,
                                                               refused_link=True)
                if not user_identity.unverified_match_seen_recently(db_session, local_user, detail):
                    log_action(user_identity.UNVERIFIED_MATCH_ACTION, target_type='user', target_id=local_user.id,
                               detail=detail, session=db_session, commit=False,
                               actor=system_actor('keycloak_sync_job'))
                continue
            local_user = local_user or user_identity.find_by_subject(db_session, res['id'])
            if not local_user:
                local_user = user_identity.new_user(db_session, res['id'], res['name'], res['email'])
                # A brand-new user with a failed group fetch has no prior
                # role to preserve — 'user' is the only sane default here.
                local_user.role = res['role'] or 'user'
                db_session.add(local_user)
                continue
            change = user_identity.subject_change(local_user, res['id'])
            if change:
                user_identity.warn_subject_change(local_user, change, 'Keycloak sync')
                user_identity.record_subject(local_user, res['id'])
                log_action(user_identity.SUBJECT_CHANGED_ACTION, target_type='user', target_id=local_user.id,
                           detail=user_identity.change_detail(local_user, change, 'Keycloak sync'),
                           session=db_session, commit=False, actor=system_actor('keycloak_sync_job'))
            if unverified_state:
                # LOGIN-08 step 1: observed only, at most once per account and day (the sync runs every 15 minutes).
                same_subject = change is None
                detail = user_identity.unverified_match_detail('Keycloak sync', unverified_state, same_subject)
                if not user_identity.unverified_match_seen_recently(db_session, local_user, detail):
                    user_identity.warn_unverified_match(local_user, 'Keycloak sync', unverified_state, same_subject)
                    log_action(user_identity.UNVERIFIED_MATCH_ACTION, target_type='user', target_id=local_user.id,
                               detail=detail, session=db_session, commit=False,
                               actor=system_actor('keycloak_sync_job'))
            if local_user.role != 'deactivated' and res['role'] is not None and local_user.role != res['role']:
                # KC-03: a role the sync changes is recorded like one an admin changes (`role_change`, SIEM 1001), in
                # the same transaction, as the sync job. A run that finds the same role writes nothing.
                old_role = local_user.role
                local_user.role = res['role']
                log_action('role_change', target_type='user', target_id=local_user.id,
                           detail=f"Changed {local_user.name} ({local_user.email}) from '{old_role}' to "
                                  f"'{res['role']}' (Keycloak sync)",
                           session=db_session, commit=False, actor=system_actor('keycloak_sync_job'))

        try:
            db_session.commit()
        except Exception as e:
            db_session.rollback()
            logger.error(f"Failed to commit synced users: {e}")
        return missing_groups


