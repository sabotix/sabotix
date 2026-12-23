"""Every finding the installation has seen, counted once, in exclusive states (METRICS-ALLTIME, 0.8.26).

The Posture page counts the open backlog. This module answers the other question, "how many findings have we seen
since day one, and what became of them?". A finding carries several flags at once (mitigated and false positive,
duplicate and risk accepted, ...), so counting each flag on its own adds up to more than the total. Instead every
finding lands in exactly ONE state, by a fixed precedence:

    open  >  false positive  >  duplicate  >  out of scope  >  awaiting-fix acceptance  >  risk accepted
          >  fixed (mitigated)  >  closed without a recorded reason

* ``open``            -- ``FindingsService._robust_active_filter()``, the one definition of "open" everywhere.
* ``false_positive``  -- ``false_p``.
* ``duplicate``       -- ``duplicate`` and not a false positive.
* ``out_of_scope``    -- ``out_of_scope`` and neither of the above.
* ``awaiting_fix``    -- ``risk_accepted``, none of the above, and an awaiting-fix acceptance in force
                         (``n_no_fix_auto_ra.status = 'active'``: the registry has no fixed version yet).
* ``accepted``        -- ``risk_accepted``, none of the above, accepted by a person (or a rule) rather than awaiting a fix.
* ``mitigated``       -- ``mitigated`` is set and no flag above applies: fixed, or no longer reported by the scanner.
* ``other``           -- not open, no flag, never mitigated (inactive without a recorded reason). Normally zero.

``total = open + false_positive + duplicate + out_of_scope + awaiting_fix + accepted + mitigated + other`` by
construction, and the Findings list's ``closed=<state>`` filter uses the SAME conditions, so a number on the card and
the list it links to have the same length.

The card counts every finding of the viewer's scope, licence obligations and duplicates included (it is a ledger of what
was recorded, not a vulnerability account); the vulnerability-only numbers stay on the rest of the Posture page.
"""
from __future__ import annotations

from typing import Iterable, Optional

from flask_babel import gettext
from sqlalchemy import and_, exists, func, not_

from models.native import (
    NativeEnvironment, NativeFinding, NativeNoFixAutoRA, NativeTest,
)

#: The closed states in precedence order; also the order the card draws them and the values `closed=` accepts.
CLOSED_STATES = ('false_positive', 'duplicate', 'out_of_scope', 'awaiting_fix', 'accepted', 'mitigated', 'other')
#: `closed=` also accepts these two: every closed finding, and the open ones (the list's default view).
LIST_STATES = ('closed', 'open') + CLOSED_STATES


def _awaiting_fix_exists():
    return exists().where(NativeNoFixAutoRA.finding_id == NativeFinding.id, NativeNoFixAutoRA.status == 'active')


def state_condition(state: str):
    """The exclusive condition of one state (see the module docstring); a ValueError for an unknown name."""
    from services.findings_service import FindingsService
    F = NativeFinding
    if state == 'open':
        return FindingsService._robust_active_filter()
    if state == 'false_positive':
        return F.false_p == True                                                                   # noqa: E712
    if state == 'duplicate':
        return and_(F.false_p == False, F.duplicate == True)                                       # noqa: E712
    if state == 'out_of_scope':
        return and_(F.false_p == False, F.duplicate == False, F.out_of_scope == True)              # noqa: E712
    no_flag_above = and_(F.false_p == False, F.duplicate == False, F.out_of_scope == False)        # noqa: E712
    if state == 'awaiting_fix':
        return and_(no_flag_above, F.risk_accepted == True, _awaiting_fix_exists())                # noqa: E712
    if state == 'accepted':
        return and_(no_flag_above, F.risk_accepted == True, not_(_awaiting_fix_exists()))          # noqa: E712
    no_flag = and_(no_flag_above, F.risk_accepted == False)                                        # noqa: E712
    if state == 'mitigated':
        return and_(no_flag, F.mitigated.isnot(None))
    if state == 'other':
        return and_(no_flag, F.mitigated.is_(None), F.active == False)                             # noqa: E712
    raise ValueError(f'unknown finding state {state!r}')


def list_filter(value: str):
    """The condition `closed=<value>` puts on the Findings list: one state, `closed` (every state but open) or `open`."""
    if value == 'closed':
        return not_(state_condition('open'))
    return state_condition(value)


def alltime_counts(session, *, project_ids: Optional[Iterable[int]] = None, environment_id: Optional[int] = None,
                   severity: Optional[str] = None) -> dict:
    """One aggregate over the viewer's scope: the total, the date of the first finding and every state's count.

    `project_ids` is the list the metrics page already authorized (None: no restriction; an empty list: nothing).
    One statement however many projects: the states are FILTER clauses over a single scan.
    """
    result = {'total': 0, 'first_seen': None, **{s: 0 for s in ('open',) + CLOSED_STATES}}
    if environment_id is None and project_ids is not None and not list(project_ids):
        return result
    columns = [func.count().label('total'), func.min(NativeFinding.created).label('first_seen')]
    columns += [func.count().filter(state_condition(s)).label(s) for s in ('open',) + CLOSED_STATES]
    q = (session.query(*columns).select_from(NativeFinding)
         .join(NativeTest, NativeTest.id == NativeFinding.test_id)
         .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id))
    if environment_id is not None:
        q = q.filter(NativeEnvironment.id == environment_id)
    elif project_ids is not None:
        q = q.filter(NativeEnvironment.product_id.in_(sorted(project_ids)))
    if severity:
        q = q.filter(NativeFinding.severity.ilike(severity))
    row = q.one()
    for key in ('total',) + ('open',) + CLOSED_STATES:
        result[key] = int(getattr(row, key) or 0)
    result['first_seen'] = row.first_seen
    return result


def state_of(row: dict, awaiting_fix: bool = False) -> str:
    """The same precedence for one finding row of the list (`awaiting_fix`: it has an awaiting-fix acceptance in force)."""
    if row.get('false_p'):
        return 'false_positive'
    if row.get('duplicate'):
        return 'duplicate'
    if row.get('out_of_scope'):
        return 'out_of_scope'
    if row.get('risk_accepted'):
        return 'awaiting_fix' if awaiting_fix else 'accepted'
    if row.get('active') and not row.get('mitigated'):
        return 'open'
    return 'mitigated' if row.get('mitigated') else 'other'


def awaiting_fix_ids(session, finding_ids) -> set:
    """Which of `finding_ids` have an awaiting-fix acceptance in force: one statement (none for an empty list)."""
    ids = [i for i in finding_ids if i is not None]
    if not ids:
        return set()
    return {r[0] for r in session.query(NativeNoFixAutoRA.finding_id).filter(
        NativeNoFixAutoRA.finding_id.in_(ids), NativeNoFixAutoRA.status == 'active').all()}


def state_labels() -> dict:
    """What people read for each state (the card, the list's chip and the filter chip), in the active language."""
    return {
        'open': gettext('Open now'),
        'false_positive': gettext('False positive'),
        'duplicate': gettext('Duplicate'),
        'out_of_scope': gettext('Out of scope'),
        'awaiting_fix': gettext('Awaiting-fix acceptance'),
        'accepted': gettext('Risk accepted'),
        'mitigated': gettext('Fixed or no longer reported'),
        'other': gettext('Closed, no reason recorded'),
        'closed': gettext('Closed, any reason'),
    }


def view_set(filters: dict) -> str:
    """Which set of findings a list shows, for its count line and the Open / All control: `open` (the default),
    `all` (`status=all`), `closed` (`closed=` names a closed state) or `other` (an older filter that lists closed ones)."""
    closed = filters.get('closed')
    if closed == 'open':
        return 'open'
    if closed:
        return 'closed'
    if filters.get('status') == 'all':
        return 'all'
    return 'open' if filters.get('active_only', True) else 'other'
