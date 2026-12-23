"""Test helper (AUDIT-09): make the audit row of chosen actions impossible to build.

Only the named actions fail, so a test that expects a decision to roll back with its audit row cannot pass because
some other audit write in the same path failed first. Rows staged with `log_action(..., commit=False)` go through
`build_audit_entry`; a hand-built `AuditLog(...)` does not, which is what the red runs show.
"""
from contextlib import contextmanager
from unittest.mock import patch


@contextmanager
def audit_row_fails_for(*actions):
    from utils import audit
    real_build = audit.build_audit_entry

    def build(action, *args, **kwargs):
        if action in actions:
            raise RuntimeError(f'audit row for {action} cannot be built (test)')
        return real_build(action, *args, **kwargs)

    with patch('utils.audit.build_audit_entry', side_effect=build):
        yield
