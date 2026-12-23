"""The values an Environment's type and status may take, and the one check every person-facing write goes through.

`NativeEnvironment.type` and `.status` are plain strings, and every reader interprets them literally: a type that is
not `ci_cd` reads as a pentest scope, a status that is not `active` drops the Environment out of the Run scan picker
and the schedules. A value the form does not offer therefore silently changes what the Environment is, so the Environment
form refuses it (nothing is stored) instead of storing it as typed. Look-alikes ("CI/CD", "In Progress") are refused,
never normalised.

Rows that already hold another value stay readable and editable; the refusal is for new input. An edit that leaves the
field at the row's current value is accepted, whatever that value is.
"""
from flask_babel import lazy_gettext

# (stored value, label). The first entry of each is the default a missing field takes.
ENVIRONMENT_TYPES = (
    ('ci_cd', lazy_gettext('CI/CD Automation')),
    ('pentest', lazy_gettext('Pentest Assessment')),
)
ENVIRONMENT_STATUSES = (
    ('active', lazy_gettext('Active')),
    ('completed', lazy_gettext('Completed')),
    ('archived', lazy_gettext('Archived')),
)
DEFAULT_ENVIRONMENT_TYPE = 'ci_cd'
DEFAULT_ENVIRONMENT_STATUS = 'active'

ENVIRONMENT_TYPE_VALUES = frozenset(value for value, _label in ENVIRONMENT_TYPES)
ENVIRONMENT_STATUS_VALUES = frozenset(value for value, _label in ENVIRONMENT_STATUSES)


def checked_type_and_status(form, current_type=None, current_status=None):
    """The (type, status) a submitted Environment form asks for, or None when either is not an offered value.

    A missing field takes the default. A value equal to the row's current one (`current_type`, `current_status`, given
    only on an edit) is accepted even when it is not on the list, so saving a row that holds a legacy value without
    changing it stays possible. Nothing is trimmed or case-folded: the value is exactly one of the offered ones.
    """
    env_type = form.get('type', DEFAULT_ENVIRONMENT_TYPE)
    status = form.get('status', DEFAULT_ENVIRONMENT_STATUS)
    if env_type not in ENVIRONMENT_TYPE_VALUES and env_type != current_type:
        return None
    if status not in ENVIRONMENT_STATUS_VALUES and status != current_status:
        return None
    return env_type, status
