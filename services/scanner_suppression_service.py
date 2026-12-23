"""PARSE-08: a result the scanner itself suppressed is imported as a false positive (user decision K1 = a).

The parser reads the suppression (`ParsedFinding.suppression`, always built by `sarif.suppression_of`): the SARIF
parser from `suppressions`, and, since part 2, Gosec from `#nosec` / `suppressions`, Semgrep JSON from `is_ignored`
and Checkov from `skipped_checks`. This module does not know which parser it came from. The
import collects what each finding's rows said and calls `apply_import_suppressions` after its finding loop, in its
own transaction, so the finding, its false-positive bundle, the trace row and the audit rows commit together.

- A finding reported suppressed (accepted, or no status) that is open is made a false positive, by the system actor
  "Scanner suppression": what `mark_false_positive` does, for all such findings of the import at once
  (`false_positive_service.mark_false_positive_bulk`). The reason names the tool, the kind, the status and the
  developer's justification. The trace row `n_scanner_suppression` records that this import did it.
- A finding this path made a false positive that a later import reports without the suppression is reopened: what
  `transition_finding_status(false_p=False)` does, again for all of them at once
  (`false_positive_service.reopen_false_positive_bulk`), the same reactivation a reimport gives a closed finding.
- A false positive or risk acceptance a person made is never touched, and a finding a person took out of this
  path's false positive is never closed by it again ('human_reopened').
- `underReview`, `rejected` and an unrecognised status are not suppressions: the finding imports as it would
  today and carries an informational `suppression:*` tag while the report says so.

A report that suppresses a whole rule is thousands of findings in one synchronous request, so nothing here is one
statement per finding: `apply_import_suppressions` sorts the findings and writes each kind of change once. The bulk
functions are held to the one-at-a-time ones, row by row, by `tests/test_parse_08_suppression_bulk.py`.

Identity is not touched here: suppression is state (the parser keeps uid and hash as they were).
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.orm.attributes import set_committed_value

from services.parsers.sarif import REJECTED, SUPPRESSED, UNDER_REVIEW, UNRECOGNISED
from utils.bulk_sql import chunked, insert_many, update_each

logger = logging.getLogger(__name__)

SYSTEM_ACTOR_NAME = 'Scanner suppression'
SYSTEM_ACTOR_EMAIL = 'scanner-suppression@secops.local'

APPLIED = 'applied'
REMOVED = 'removed'
HUMAN_REOPENED = 'human_reopened'

TAG_PREFIX = 'suppression:'
#: The informational tag a finding carries while its report holds a suppression that is not one.
STATE_TAGS = {
    UNDER_REVIEW: 'suppression:under-review',
    REJECTED: 'suppression:rejected',
    UNRECOGNISED: 'suppression:unrecognised-status',
}


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


def combine(current, incoming):
    """One finding, several report rows: it is suppressed only when every row is. The first row that is not wins."""
    if current is None or current['state'] != SUPPRESSED:
        return current
    if incoming is None or incoming['state'] != SUPPRESSED:
        return incoming
    return current


def needs_review(finding, suppression) -> bool:
    """Whether the import must hand this finding to `apply_import_suppressions`.

    A reported suppression always; otherwise only a finding this path may have closed (a false positive) or one
    carrying a stale `suppression:*` tag. Keeps imports of every other scanner free of extra work.
    """
    if suppression is not None:
        return True
    if finding.false_p:
        return True
    return any(str(tag).startswith(TAG_PREFIX) for tag in (finding.tags or []))


def reason_text(tool, suppression) -> str:
    """"<tool> <kind> suppression (status <status>): <justification | no justification given>"."""
    kinds = '+'.join(suppression.get('kinds') or []) or 'unspecified kind'
    statuses = [s for s in (suppression.get('statuses') or []) if s != 'none']
    status = f"status {', '.join(statuses)}" if statuses else 'no status'
    justification = suppression.get('justification') or 'no justification given'
    return f"{tool or 'Scanner'} {kinds} suppression ({status}): {justification}"


def _wanted_tags(finding, suppression):
    """The tags the finding should carry: exactly the one informational tag the report's suppression calls for (none
    for a real suppression). None when they are what it has."""
    wanted = STATE_TAGS.get(suppression['state']) if suppression is not None else None
    tags = list(finding.tags or [])
    kept = [tag for tag in tags if not str(tag).startswith(TAG_PREFIX)]
    if wanted:
        kept.append(wanted)
    return kept if kept != tags else None


def _trace_values(suppression):
    """What the trace row records of the suppression the report carried."""
    return {
        'kinds': suppression['kinds'], 'statuses': suppression['statuses'],
        'justification': suppression['justification'] or None, 'guid': suppression['guid'] or None,
    }


@dataclass
class _Trace:
    """One `n_scanner_suppression` row as the import reads it (a plain row, not an entity: it is written by Core)."""
    finding_id: int
    state: str
    kinds: object
    statuses: object
    justification: object
    guid: object
    false_positive_id: object


def _load_traces(session, finding_ids):
    from models.native import NativeScannerSuppression as T
    traces = {}
    for part in chunked(sorted(finding_ids)):
        for row in session.execute(select(T.finding_id, T.state, T.kinds, T.statuses, T.justification, T.guid,
                                          T.false_positive_id).where(T.finding_id.in_(part))):
            traces[row.finding_id] = _Trace(*row)
    return traces


def apply_import_suppressions(session, reported, *, tool, test_import_id, allow_reopen=True) -> dict:
    """Apply what one import's report said about suppressions. Stages everything; the caller commits.

    `reported` maps finding id -> (finding, suppression or None), already combined over the finding's rows.
    `allow_reopen` is False when the caller asked not to reactivate findings (`do_not_reactivate`).
    Returns {'applied': [finding ids], 'reopened': [finding ids]}, each in ascending id order.

    The findings are first sorted into what happens to them (the decisions below are the ones made one finding at a
    time before this was set-based, in the same order), then each kind of change is written for all of them at once:
    a report that suppresses a whole rule is thousands of findings in one synchronous request, and a statement per
    finding was the cost (PARSE-08 part 2, open question 3). The statement count depends on the kinds of change in
    the batch, not on how many findings there are (one more per `bulk_sql.CHUNK` findings).
    """
    from models.native import NativeFinding, NativeScannerSuppression as T
    from services.false_positive_service import (
        live_bundle_ids, mark_false_positive_bulk, reopen_false_positive_bulk)
    from utils.audit import build_audit_entry, stage_audit_entries

    stats = {'applied': [], 'reopened': []}
    if not reported:
        return stats
    session.flush()
    now = _now()
    traces = _load_traces(session, reported)
    trace_table = T.__table__

    tags, human_reopened, refreshed, to_close, to_reopen = {}, [], [], {}, []
    for finding_id in sorted(reported):
        finding, suppression = reported[finding_id]
        trace = traces.get(finding_id)
        wanted = _wanted_tags(finding, suppression)
        if wanted is not None:
            tags[finding_id] = wanted

        if trace is not None and trace.state == APPLIED and not finding.false_p:
            # Taken out of this path's false positive by someone else since the last import: never again.
            trace.state = HUMAN_REOPENED
            human_reopened.append(finding_id)

        suppressed = suppression is not None and suppression['state'] == SUPPRESSED
        if suppressed:
            if trace is not None and trace.state == HUMAN_REOPENED:
                continue
            if trace is not None and trace.state == APPLIED:
                # Still suppressed and still ours: keep the reason current, change nothing else.
                current = _trace_values(suppression)
                if any(getattr(trace, name) != value for name, value in current.items()):
                    refreshed.append(dict(current, finding_id=finding_id))
                continue
            to_close[finding_id] = suppression
            continue

        if trace is None or trace.state != APPLIED or not allow_reopen:
            continue
        to_reopen.append(finding_id)

    if tags:
        update_each(session, NativeFinding, [{'id': finding_id, 'tags': wanted} for finding_id, wanted in tags.items()])
        for finding_id, wanted in tags.items():
            set_committed_value(reported[finding_id][0], 'tags', wanted)
    for part in chunked(human_reopened):
        session.execute(update(trace_table).where(trace_table.c.finding_id.in_(part))
                        .values(state=HUMAN_REOPENED, human_reopened_at=now))
    update_each(session, T, refreshed, key='finding_id')

    if to_close:
        # Only an open finding. A person's false positive or risk acceptance, and any other closed state, stay as
        # they are. The rows are read under their lock first: a decision committed since the import loaded them must
        # be seen.
        reasons = {finding_id: reason_text(tool, suppression) for finding_id, suppression in to_close.items()}
        closed = mark_false_positive_bulk(
            session,
            {finding_id: (reasons[finding_id], f"Scanner suppression: {reported[finding_id][0].title}"[:200])
             for finding_id in to_close},
            actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
            note_prefix='Imported as False Positive',
            eligible=lambda row: row.active and not row.false_p and not row.risk_accepted)
        fresh, again = [], []
        for finding_id in sorted(closed):
            row = dict(_trace_values(to_close[finding_id]), finding_id=finding_id, state=APPLIED,
                       false_positive_id=closed[finding_id], test_import_id=test_import_id, applied_at=now,
                       reopened_at=None)
            if finding_id in traces:
                again.append(row)
            else:
                fresh.append(dict(row, human_reopened_at=None))
        insert_many(session, T, fresh)
        update_each(session, T, again, key='finding_id')
        stage_audit_entries(session, [build_audit_entry(
            'scanner_suppression_applied', target_type='finding', target_id=str(finding_id),
            detail=(f"Import #{test_import_id} marked finding #{finding_id} false positive: the scanner "
                    f"reported it suppressed. {reasons[finding_id]}")[:2000],
            actor=_actor()) for finding_id in sorted(closed)])
        stats['applied'] = sorted(closed)

    if to_reopen:
        # This path's false positive, and the report no longer suppresses the result.
        live = live_bundle_ids(session, to_reopen)
        ours = [finding_id for finding_id in to_reopen
                if traces[finding_id].false_positive_id
                and live.get(finding_id, set()) == {traces[finding_id].false_positive_id}]
        opened = {}
        if ours:
            opened = reopen_false_positive_bulk(
                session, ours, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
                reason='Scanner suppression removed in source: the report no longer suppresses this result.')
            for finding_id in sorted(set(ours) - set(opened)):
                logger.warning('[IMPORT] Scanner suppression: reopening finding #%s failed: it is gone', finding_id)
        ours_set = set(ours)
        removed = [finding_id for finding_id in to_reopen if finding_id not in ours_set or finding_id in opened]
        for part in chunked(removed):
            session.execute(update(trace_table).where(trace_table.c.finding_id.in_(part))
                            .values(state=REMOVED, reopened_at=now))
        stage_audit_entries(session, [build_audit_entry(
            'scanner_suppression_removed', target_type='finding', target_id=str(finding_id),
            detail=(f"Import #{test_import_id}: the scanner no longer reports finding #{finding_id} "
                    f"suppressed. " + ('Reopened.' if opened.get(finding_id) else
                                       'It stays closed: another false positive decision covers it.')),
            actor=_actor()) for finding_id in removed])
        stats['reopened'] = sorted(finding_id for finding_id in removed if opened.get(finding_id))
    return stats
