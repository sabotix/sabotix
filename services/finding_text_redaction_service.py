"""SECRETS-01 D6: mask credentials already stored in a finding's display text, the rule the import now applies.

An administrator runs it once after the release, through a one-off script (dry run first, then apply with the
count the dry run printed). The rows are the findings whose `description`, `mitigation`,
`steps_to_reproduce` or `impact` (`ai_review_service.FINDING_DISPLAY_TEXT_FIELDS`) change under
`ai_review_service.redact_finding_display_text`; a finding written by a parser that masks its own value
(`import_service.SELF_MASKING_PARSERS`) is left as it is, as the import leaves it.

Apply is compare-and-set: each row is written only while every field still holds the text the selection read, and
one row that moved in between (a reimport, a person's edit) aborts the whole run with nothing written. Each rewritten
finding gets its own `finding_text_redacted` audit row naming the person who ran it, in the same transaction. Nothing
here prints or logs finding text: ids, scanner names, field names and counts.
"""
from dataclasses import dataclass, field
from types import SimpleNamespace

from sqlalchemy import and_, or_, text, update

#: Rows whose display text holds any of these (PostgreSQL, case-insensitive) are read; the rest cannot change. Words
#: the assignment rules key on, the provider and header shapes, an address with a password, and a run of 40 or more
#: base64 characters (key material without its header). The private key header is written in two pieces so that no
#: scanner reads this file as a key.
PREFILTER = ('(priv' 'ate key|passw|pwd|passphrase|secret|token|api.?key|access.?key|key|auth|pass|sas|sig=|code='
             '|signature|cookie|bearer|basic |-u |--user|-p|webhook|discord|logic\\.azure|chat\\.googleapis'
             '|hooks\\.slack|eyj|gl[a-z]{1,6}-|gh[pousr]_|github_pat_|xox|xapp-|aiza|akia|asia|sk-|sk_|rk_|sg\\.'
             '|npm_|hf_|gsk_|pplx-|r8_|mii|://[^/@[:space:]]*:[^/@[:space:]]+@|[a-z0-9+/]{40,})')
AUDIT_ACTION = 'finding_text_redacted'


class CountMismatch(Exception):
    """Apply was asked for another number of rows than the rule selects."""


class ConcurrentChange(Exception):
    """A selected finding's text changed between the selection and the write."""


@dataclass
class RedactRow:
    finding_id: int
    tool: str
    #: field name -> (the text read, its redacted form)
    changes: dict = field(default_factory=dict)


def select_rows(session):
    """Every finding whose stored display text the rule changes, in id order."""
    from models.native import NativeFinding, NativeScanTool, NativeTest
    from services.ai_review_service import FINDING_DISPLAY_TEXT_FIELDS, redact_finding_display_text
    from services.import_service import _scanner_masks_its_own_text

    columns = [getattr(NativeFinding, name) for name in FINDING_DISPLAY_TEXT_FIELDS]
    query = (session.query(NativeFinding.id, NativeScanTool.name, NativeScanTool.parser_key,
                           NativeScanTool.parser_definition_id, *columns)
             .outerjoin(NativeTest, NativeTest.id == NativeFinding.test_id)
             .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
             .filter(or_(*[column.op('~*')(PREFILTER) for column in columns]))
             .order_by(NativeFinding.id))
    rows = []
    for row in query.yield_per(500):
        finding_id, name, parser_key, definition_id = row[0], row[1], row[2], row[3]
        tool = SimpleNamespace(name=name, parser_key=parser_key, parser_definition_id=definition_id)
        if _scanner_masks_its_own_text(tool, None):
            continue
        changes = {}
        for field_name, value in zip(FINDING_DISPLAY_TEXT_FIELDS, row[4:]):
            if value is None:
                continue
            redacted = redact_finding_display_text(value)
            if redacted != value:
                changes[field_name] = (value, redacted)
        if changes:
            rows.append(RedactRow(finding_id, name or '(none)', changes))
    return rows


def apply_rows(session, rows, actor, expected):
    """Write `rows` (from `select_rows`) and one audit row per finding, committed together.

    Refuses with `CountMismatch` when `len(rows)` is not `expected`, and raises `ConcurrentChange` when a row no longer
    holds the text it was selected with; either way the caller rolls back and nothing is written. Returns the count."""
    from models.native import NativeFinding
    from utils.audit import commit_audited_transaction, log_action

    if len(rows) != expected:
        raise CountMismatch(f'the rule selects {len(rows)} finding(s), not the expected {expected}')
    if not rows:
        return 0
    for row in rows:
        guard = [getattr(NativeFinding, name).is_not_distinct_from(old) for name, (old, _new) in row.changes.items()]
        result = session.execute(
            update(NativeFinding)
            .where(NativeFinding.id == row.finding_id, and_(*guard))
            .values({name: new for name, (_old, new) in row.changes.items()})
            .execution_options(synchronize_session=False))
        if result.rowcount != 1:
            raise ConcurrentChange(f'finding {row.finding_id} changed after it was read')
    for index, row in enumerate(rows):
        detail = ('SECRETS-01 D6: credentials masked in the stored display text '
                  f'({", ".join(sorted(row.changes))}).')
        if index < len(rows) - 1:
            log_action(AUDIT_ACTION, target_type='finding', target_id=str(row.finding_id), detail=detail,
                       session=session, commit=False, actor=actor)
        else:
            commit_audited_transaction(AUDIT_ACTION, target_type='finding', target_id=str(row.finding_id),
                                       detail=detail, session=session, actor=actor)
    return len(rows)


def statement_timeout(session, seconds=600):
    """A longer statement timeout for the selection, in the current transaction only."""
    session.execute(text(f"SET LOCAL statement_timeout = '{int(seconds)}s'"))
