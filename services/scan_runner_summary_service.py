"""RUNNER-01 part 1.5b: the runner summary on the Job Health page (plan 5.3, 10 part 1.5).

Only in `runner` dispatch mode. In `direct` mode `runner_summary` reads the mode (one settings read) and returns None:
no runner table and no job table is touched, so the page costs what it did before runners existed.

In `runner` mode it is two statements: one SELECT on `scan_runner` (the runners that are not deleted, read through
`dast_runner_gate.runners`, which keeps them for the rest of the request, so the scanner data card of part 4.3 on the
same page reads no second time) and one aggregate on `manual_scan_job` (the jobs in runners' hands and the jobs that
wait for a runner). A page of any number of runners and jobs costs the same.

What it returns is counts only: no runner name, token prefix or address, so the card is safe for every role that may
open Job Health (`admin` and `sec_admin`); the link to the Runners page, which is `admin` only, is the template's
decision.

A runner counts in exactly one bucket: `paused` first (a paused runner takes no job whatever it last reported), else
its status word from `scan_runner_registry.runner_status`. The buckets add up to `total`.
"""
from sqlalchemy import and_, func, or_

from models import db
from models.manual_scan import ManualScanJob
from services import manual_scan_service as ms
from services import scan_runner_registry as registry

BUCKET_PAUSED = 'paused'
#: The buckets in the order the card draws them.
BUCKETS = (registry.STATUS_ONLINE, registry.STATUS_OFFLINE, registry.STATUS_STALE, registry.STATUS_NEVER_CONTACTED,
           BUCKET_PAUSED)


def _runner_counts(session, now):
    from services import dast_runner_gate
    counts = dict.fromkeys(BUCKETS, 0)
    for row in dast_runner_gate.runners(session):
        counts[BUCKET_PAUSED if row.paused else registry.runner_status(row, now)] += 1
    return counts


def _job_counts(session):
    """`(held, waiting)` in one statement. `held`: jobs in a runner's hands (the registry's own definition,
    `IN_FLIGHT_STATUSES`). `waiting`: queued, or failed with an attempt left (parked), and not being cancelled."""
    in_flight = ManualScanJob.status.in_(registry.IN_FLIGHT_STATUSES)
    waiting = and_(ManualScanJob.cancel_requested_at.is_(None),
                   or_(ManualScanJob.status == ms.QUEUED,
                       and_(ManualScanJob.status == ms.FAILED, ManualScanJob.attempt < ManualScanJob.max_attempts)))
    held, queued = (session.query(func.count(ManualScanJob.id).filter(and_(ManualScanJob.runner_id.is_not(None),
                                                                           in_flight)),
                                  func.count(ManualScanJob.id).filter(waiting))
                    .filter(ManualScanJob.status.in_((ms.QUEUED, ms.FAILED) + tuple(registry.IN_FLIGHT_STATUSES)))
                    .one())
    return int(held or 0), int(queued or 0)


def runner_summary(app, session=None, now=None):
    """The card's numbers, or None in `direct` mode.

    Keys: `counts` (bucket word to number, every bucket present), `total`, `held` (jobs in runners' hands), `waiting`
    (scans that wait for a runner to ask). Raises what the database raises: the caller draws the page without the card.
    """
    if ms.get_settings(app).dispatch_mode != ms.DISPATCH_MODE_RUNNER:
        return None
    session = session or db.session
    counts = _runner_counts(session, now)
    held, waiting = _job_counts(session)
    return {'counts': counts, 'total': sum(counts.values()), 'held': held, 'waiting': waiting}
