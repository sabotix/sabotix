"""KC-03: the application roles' two questions, read and write, kept apart.

`manager` (KC-03) reads every Project and changes nothing. It is the first role whose read scope and write scope
differ, so a decision now has to say which one it asks:

- "Does this person see every Project?" (a list's scope, a report a person opens, the brief and metrics pages):
  `reads_everything(user)`, which is true for admin, sec_admin and manager.
- "May this person change it?" (the `('admin', 'sec_admin')` tuples of the write decisions: `require_product_access`'s
  short cut, `admin_required`, `security_config_required`, `ActionCapabilityService`, approver eligibility): those
  tuples stay as they are and never name `manager`.
- `is_read_only(user)`: the central guard (`services/read_only_guard.py`) answers 403 to every non-GET request of such
  a person, and the access service ignores their grants (`services/access_service.py`).

New code names roles through this module, not by spelling `'admin'` again.
"""

ADMIN = 'admin'
SEC_ADMIN = 'sec_admin'
MANAGER = 'manager'
PO = 'po'
USER = 'user'
DEACTIVATED = 'deactivated'

#: The roles that see every Project. Read decisions only.
READ_ALL_ROLES = (ADMIN, SEC_ADMIN, MANAGER)
#: The roles that may change anything anywhere. Write and bypass decisions; never widened for a read-only role.
STAFF_ROLES = (ADMIN, SEC_ADMIN)
#: The roles that change nothing, whatever their grants say.
READ_ONLY_ROLES = (MANAGER,)


def role_of(user):
    return getattr(user, 'role', None)


def reads_everything(user) -> bool:
    """True when `user` sees every Project (admin, sec_admin, manager)."""
    return role_of(user) in READ_ALL_ROLES


def is_read_only(user) -> bool:
    """True when `user` holds a read-only role (manager): no write path, and grants count for nothing."""
    return role_of(user) in READ_ONLY_ROLES
