"""Per-run claims for scheduled jobs: one execution per slot across every worker and pod.

The boot-time scheduler lock is not a per-run guard, so every periodic job claims its slot on each run. Both kinds of
slot live on `ScheduledJobClaim`, one row per claim name, with the established atomic pattern: a conditional UPDATE
whose rowcount decides the race, falling back to an INSERT caught on IntegrityError.

- `claim_date`: a daily job claims its day, a weekly one the Monday of its week (`week_start`).
- `claim_time_window`: an interval job claims `window_seconds` from the moment it ran.
- `claim_interval`: a person's action that may run at most once per `seconds` (INTG-09 part B: "Poll now"), with no
  tolerance: there is no scheduler tick to be early.

OPS-02 R8, the window's tolerance. The window used to be compared with a strict `<` against a length equal to the
job's own interval, measured from the claiming run's start. A tick that started a moment earlier than the one before
it lost its own slot and waited a whole tick more, so a 120-second reconcile measured once per 154 seconds in
production. A window now ends `window_tolerance_seconds` early: an on-time tick always wins, and a second worker
ticking in the same window still loses, because ticks are much further apart than the tolerance.
"""
from datetime import date, datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError

#: The tolerance is this share of the window, and never more than WINDOW_TOLERANCE_MAX_SECONDS. The cap is 30, not
#: 10: the scheduler's startup runs (Keycloak and Renovate 5 s, issue sync 10 s after the scheduler starts) claim the
#: same window as the interval runs, and the first interval run must not lose to them.
WINDOW_TOLERANCE_RATIO = 0.1
WINDOW_TOLERANCE_MAX_SECONDS = 30


def window_tolerance_seconds(window_seconds):
    """How much earlier than `window_seconds` after the last claim a new claim may be taken."""
    return min(float(window_seconds) * WINDOW_TOLERANCE_RATIO, WINDOW_TOLERANCE_MAX_SECONDS)


def _naive_utc(value):
    """The form the claim columns store: naive UTC."""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def utc_now():
    """The scheduled jobs' clock, aware UTC: the one place a test sets the time a job runs at."""
    return datetime.now(timezone.utc)


def utc_today():
    """Today's date in UTC: the day the date claims are keyed by, and the application's "today"."""
    return utc_now().date()


def week_start(day: date) -> date:
    """The Monday of `day`'s ISO week: a weekly job's date claim."""
    return day - timedelta(days=day.weekday())


def _is_unique_violation(exc) -> bool:
    """True for a duplicate key (SQLSTATE 23505), the only IntegrityError that means "lost the race". A deadlock, a
    not-null or a foreign-key failure is a real fault and the caller sees it. A driver that carries no `pgcode` is
    read by its error class name, as `manual_scan_service` does."""
    original = getattr(exc, 'orig', None)
    pgcode = getattr(original, 'pgcode', None)
    if pgcode is not None:
        return pgcode == '23505'
    return type(original).__name__ == 'UniqueViolation'


def _claim(session, job_name, condition, values):
    from models import db
    from models.dashboard import ScheduledJobClaim

    result = session.execute(
        db.update(ScheduledJobClaim)
        .where(ScheduledJobClaim.job_name == job_name, condition(ScheduledJobClaim))
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount > 0:
        session.commit()
        return True
    session.rollback()

    if session.query(ScheduledJobClaim.job_name).filter_by(job_name=job_name).first():
        return False
    try:
        session.add(ScheduledJobClaim(job_name=job_name, **values))
        session.commit()
        return True
    except IntegrityError as exc:
        session.rollback()
        if not _is_unique_violation(exc):
            raise  # only a duplicate job_name means another worker took the slot first (SQLSTATE 23505)
        return False


def claim_time_window(session, job_name, window_seconds, now=None) -> bool:
    """Whether this run takes `job_name`'s window: no claim in the last `window_seconds` minus the tolerance."""
    from models import db

    stamp = _naive_utc(now or datetime.now(timezone.utc))
    window = max(1.0, float(window_seconds))
    threshold = stamp - timedelta(seconds=window - window_tolerance_seconds(window))
    return _claim(session, job_name,
                  lambda claim: db.or_(claim.updated_at.is_(None), claim.updated_at < threshold),
                  {'updated_at': stamp, 'last_run_date': stamp.date()})


def claim_interval(session, name, seconds, now=None) -> bool:
    """Whether this action takes `name`: no claim in the last `seconds`. Unlike `claim_time_window` the window has no
    tolerance; across pods and workers the conditional UPDATE decides, as for the jobs."""
    from models import db

    stamp = _naive_utc(now or datetime.now(timezone.utc))
    threshold = stamp - timedelta(seconds=max(1.0, float(seconds)))
    return _claim(session, name,
                  lambda claim: db.or_(claim.updated_at.is_(None), claim.updated_at <= threshold),
                  {'updated_at': stamp, 'last_run_date': stamp.date()})


def claim_date(session, job_name, run_date: date) -> bool:
    """Whether this run takes `job_name`'s slot for `run_date`: a daily job passes its day, a weekly one
    `week_start(day)`. A second run with the same date loses."""
    from models import db

    return _claim(session, job_name,
                  lambda claim: db.or_(claim.last_run_date.is_(None), claim.last_run_date != run_date),
                  {'last_run_date': run_date, 'updated_at': _naive_utc(datetime.now(timezone.utc))})
