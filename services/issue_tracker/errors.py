"""services/issue_tracker/errors.py -- the tracker failure classes, under the names INTG-02 gave them.

The classes moved to `services/integrations/errors.py` in INTG-03 part A, so the SCM side shares them (D1). Every
name is re-exported here unchanged and `TrackerFailure` is `IntegrationFailure`: no caller changed, and
`isinstance(x, TrackerFailure)` holds for a failure built either way. The meaning of each class is documented there.
"""
from services.integrations.errors import (  # noqa: F401 -- re-exported under the INTG-02 names
    AUTH,
    FORBIDDEN,
    ISSUE_MISSING,
    MAX_RETRY_AFTER_SECONDS,
    NOT_CONFIGURED,
    NOT_FOUND,
    ORPHANING,
    PERMANENT_REFUSALS,
    RATE_LIMITED,
    REJECTED,
    STICKY,
    TARGET_MISSING,
    TARGET_REFUSED,
    TRACKER_WIDE,
    TRANSIENT,
    UNKNOWN,
    UNSUPPORTED,
    IntegrationFailure,
    classify_status,
    error_class_of,
    not_configured,
    parse_retry_after,
    retry_after_of,
    transient,
    unsupported,
)

TrackerFailure = IntegrationFailure

__all__ = [
    'AUTH', 'FORBIDDEN', 'NOT_FOUND', 'ISSUE_MISSING', 'TARGET_MISSING', 'RATE_LIMITED', 'TRANSIENT', 'REJECTED',
    'UNSUPPORTED', 'TARGET_REFUSED', 'NOT_CONFIGURED', 'UNKNOWN', 'TRACKER_WIDE', 'ORPHANING', 'PERMANENT_REFUSALS',
    'STICKY', 'MAX_RETRY_AFTER_SECONDS', 'classify_status', 'parse_retry_after', 'TrackerFailure', 'error_class_of',
    'retry_after_of', 'unsupported', 'not_configured', 'transient',
]
