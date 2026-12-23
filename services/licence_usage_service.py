"""PROD-05: what the licence's limits count: Projects (a ledger that is never emptied) and AI reviews (one counter).

Plan: internal plan PROD-05, section 8.4 and 8.5 of internal plan PROD-02.
The limits are fields of the signed licence (`licence_service`: `limits.projects`, `limits.ai_reviews`); this module
counts against them. **Everything here is behind `SECOPS_LICENCE_REQUIRED`**: with the flag unset every function
answers "no limit" before it reads the database or the cache, so an installation that does not use licences
(ours, development, the tests) is byte for byte what it was.

Projects (K19 a)
- `claim_project_slot(session, project)` is the one gate for creating a Project. The four places that create one
  (the Products form, the two import paths, repository discovery) call it right after the Project has its id. It takes a
  transaction lock per customer, counts the customer's rows in `n_licence_project_slot`, refuses when the count has
  reached `limits.projects` (`LicenceProjectLimit`), and otherwise inserts the slot in the caller's transaction: a
  Project whose transaction rolls back leaves no slot, a Project that is deleted later leaves its slot.
- `used` is the number of slots for the licence's `customer_id`, whatever licence (trial, then subscription) was in
  force when each was written. No code deletes a slot, and `project_id` has no foreign key.
- **Projects that exist before the licence count too (R5, the reviewer default).** Every Project the installation has
  holds a slot: `project_quota` counts the Projects that have none yet as used, and `claim_project_slot` writes their
  slots (under the same lock, in the caller's transaction) before it counts. There is no start marker and nothing to
  re-run: the rule "every existing Project has a slot" is the same at every look. It is **fail-safe for a customer**:
  an installation that already has more Projects than a new licence allows is never locked or cut down. It keeps all
  of them, imports into them go on (only creating a Project claims a slot), and it simply may not create another
  until the licence allows more. The licence page shows e.g. 12 / 3.
- A trial's Projects cannot be deleted (`project_delete_refusal`): the ledger already makes deleting pointless, and the
  refusal says so instead of letting a person find out by running out.

AI reviews (K20 b, narrowed by INT-06 K3 a)
- **Only the reviews the included AI gateway serves are counted** (INT-06 K3 a, plan
  internal plan INT-06 section 14). A review made with the customer's own provider key (OpenRouter,
  Google AI Studio, a custom endpoint: BYO) costs the customer, not us, and never touches the counter; the licence's
  `ai_review` right still governs all of them (`licence_service.allows`).
- The gateway keeps the count that decides (docs/ai-gateway-protocol.md sections 3 and 6). This counter is its
  **mirror** plus a second line in front of it. `GatewayReviewMeter` is the one user: `ai_review_service._dispatch_llm`
  calls `take()` right before a request goes to the gateway and `settle()` with what came back; fallbacks to other
  providers never call it, and a dispatch asks the gateway at most once.
  - `take()` reserves one review with one UPDATE whose WHERE holds the capacity test (`used + 1 <= limit`), so any
    number of workers, pods and restarts share one answer. When the counter is full but the gateway's own numbers of
    the last minute (`ai_gateway_service.last_usage`) show room, those numbers are written first and the take is tried
    once more: the gateway's count wins over ours (plan 7.5), so a stale counter never holds the gateway back.
  - `settle()` after an answer with the usage headers (`X-Secops-AI-Used`, a good answer or a 429 `limit_reached`)
    **sets** the count to the gateway's `used`, never above the licence's limit (`AiReviewCount.mirror`); the
    reservation is part of that number. A served answer without the headers (the gateway's `commit_failed`: its sweep
    counts the unit later) keeps the reservation. Any other refusal or failure gives it back: the gateway counted
    nothing either. A retry of the same review carries the same Idempotency-Key, so the gateway answers it with its
    own count (or refuses a key it counted already, which gives our reservation back): it is never counted twice.
  - Setting the number, not adding to it, means a concurrent review's reservation can be overwritten for a moment
    and an answer that arrives late can lower the count by one; the next answer puts the gateway's number back. The
    gateway refuses past the limit whatever this mirror says.
- The counter is keyed by the period: `month:YYYY-MM` (UTC) or `licence:<licence_id>`. The limit is read from the
  signed licence on every call, so a larger limit from a newly installed licence works at once. Headers that name
  another period than the licence's are not mirrored (the reservation is kept or given back as above).
- The first time a period's limit is reached an audit row `licence_limit_reached` is written, once: whoever sets
  `limit_reached_at` (a conditional UPDATE, `rowcount`) writes it.
- `ai_review_cap_reached` is the cheap look, cached for a minute; `ai_review_service` asks it only for the gateway
  (`_gateway_usable`, `_stopped_by_licence_cap`), never as a gate for the other providers. `ai_review_cap` is the same
  look with the period and the reset day (the finding page's notice, PROD-05-E-F1).
"""
import logging
from calendar import monthrange
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text

from services import licence_service
from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

#: The meter of the AI review counter.
METER_AI_REVIEWS = 'ai_reviews'
#: One slot-writing transaction at a time per customer: a transaction lock keyed by schema, like the licence install.
_SLOT_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext(coalesce(current_schema(), '') || ':' || :name))"
#: How long the cheap look at the AI review cap is cached, in seconds.
CAP_CACHE_TTL = 60
CAP_CACHE_KEY = 'licence_usage:ai_cap'
#: The audit action written once per period when the AI review limit is first reached.
AUDIT_LIMIT_REACHED = 'licence_limit_reached'


class LicenceProjectLimit(LocalizedError):
    """The licence's Project limit is used up: the Project was not created. `used` and `limit` are numbers; the text is
    written for the person (a flash, an API answer) and names nothing of the licence file."""

    reason = 'licence_project_limit'

    def __init__(self, used, limit, kind):
        self.used, self.limit, self.kind = used, limit, kind
        super().__init__(N_('The licence allows %(limit)s Projects, and all of them have been created. Deleting a '
                            'Project does not free its place. Ask for a licence with more Projects.'), limit=limit)


class LicenceTrialDelete(LocalizedError):
    """A Project cannot be deleted while the installed licence is a trial."""

    reason = 'licence_trial_delete'

    def __init__(self):
        super().__init__(N_('Projects cannot be deleted during a trial. Deleting one would not free its place under '
                            'the licence.'))


def project_limit_body(exc) -> dict:
    """The JSON body of the 403 an import gets when its new Project does not fit the licence: the gate's own shape
    (`licence_gate.machine_body`), `reason` naming the limit. English, like every API answer."""
    return {'error': 'licence_not_valid', 'reason': LicenceProjectLimit.reason, 'kind': exc.kind,
            'limit': exc.limit, 'used': exc.used, 'message': str(exc)}


def enforcing() -> bool:
    """Whether the licence's limits are counted at all: the deployment requires a licence (`SECOPS_LICENCE_REQUIRED`).
    The first thing every function below asks, before it reads anything."""
    return licence_service.licence_required()


def _active(session=None, now=None):
    """The licence state when its limits apply now: `licence_status` for an installation that requires a licence and
    has an active one, else None. A state that is not active has no limits to count: the gate (`licence_gate`) has
    closed the installation by then."""
    if not enforcing():
        return None
    state = licence_service.licence_status(session, now=now)
    if state['status'] != licence_service.ACTIVE or state['licence'] is None:
        return None
    return state


def limits_of(state) -> dict:
    """The limits of the licence in `state` ({} for none)."""
    licence = state.get('licence') if state else None
    return dict((licence or {}).get('limits') or {})


# ---------------------------------------------------------------------------
# Projects
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProjectQuota:
    customer_id: str
    kind: str
    used: int
    limit: int | None            # None: the licence names no Project limit


def _unledgered_projects(session, customer, *, exclude_id=None):
    """The Projects (id, name) that hold no slot for `customer` yet: the ones that exist from before the licence (R5)."""
    from models.licence import LicenceProjectSlot
    from models.native import NativeProject
    from sqlalchemy import select
    ledgered = (session.query(LicenceProjectSlot.project_id)
                .filter(LicenceProjectSlot.customer_id == customer, LicenceProjectSlot.project_id.isnot(None)))
    query = session.query(NativeProject.id, NativeProject.name).filter(~NativeProject.id.in_(select(ledgered.subquery())))
    if exclude_id is not None:
        query = query.filter(NativeProject.id != exclude_id)
    return query.all()


def project_quota(session=None, *, now=None) -> ProjectQuota | None:
    """Slots used and the limit for the licence in force; None when no limit machinery applies (flag unset, or no active
    licence). The used number is the customer's slots plus the Projects that hold none yet (R5). Two COUNTs."""
    from models import db
    from models.licence import LicenceProjectSlot
    state = _active(session, now)
    if state is None:
        return None
    session = db.session if session is None else session
    licence = state['licence']
    used = (session.query(LicenceProjectSlot).filter(LicenceProjectSlot.customer_id == licence['customer_id'])
            .count()) + len(_unledgered_projects(session, licence['customer_id']))
    return ProjectQuota(customer_id=licence['customer_id'], kind=licence['kind'], used=used,
                        limit=limits_of(state).get('projects'))


def claim_project_slot(session, project, *, now=None):
    """The gate for creating a Project: call it after `project` has been added and flushed (it has its id), in the
    transaction that creates it. Returns the slot row (added to the session, flushed), or None when no licence
    machinery applies. Raises `LicenceProjectLimit` when the customer's slots have reached the limit; the caller's
    transaction then rolls back with the Project in it, as for any other refusal."""
    from models.licence import LicenceProjectSlot
    state = _active(session, now)
    if state is None:
        return None
    licence = state['licence']
    customer = licence['customer_id']
    session.execute(text(_SLOT_LOCK_SQL), {'name': f'licence_project_slot:{customer}'})
    project_id = getattr(project, 'id', None)
    if project_id is not None:
        # A Project that holds a slot already (an earlier claim, or the start-up of the ledger below) is not counted twice.
        held = (session.query(LicenceProjectSlot)
                .filter(LicenceProjectSlot.customer_id == customer, LicenceProjectSlot.project_id == project_id)
                .first())
        if held is not None:
            return held
    # R5: the Projects that exist from before the licence take their slots first (the new Project is not one of them:
    # it gets its own below), so they count against the limit and a limit below their number refuses the new one.
    for existing_id, existing_name in _unledgered_projects(session, customer, exclude_id=project_id):
        session.add(LicenceProjectSlot(customer_id=customer, licence_id=licence['licence_id'], project_id=existing_id,
                                       project_name=(existing_name or '')[:255]))
    session.flush()
    used = session.query(LicenceProjectSlot).filter(LicenceProjectSlot.customer_id == customer).count()
    limit = limits_of(state).get('projects')
    if limit is not None and used >= limit:
        raise LicenceProjectLimit(used, limit, licence['kind'])
    slot = LicenceProjectSlot(customer_id=customer, licence_id=licence['licence_id'],
                              project_id=project_id, project_name=(project.name or '')[:255])
    session.add(slot)
    session.flush()
    return slot


def project_delete_refusal(session=None, *, now=None):
    """A `LicenceTrialDelete` when the licence in force is a trial (deleting a Project is closed then), else None."""
    state = _active(session, now)
    if state is not None and state['licence']['kind'] == licence_service.KIND_TRIAL:
        return LicenceTrialDelete()
    return None


# ---------------------------------------------------------------------------
# AI reviews
# ---------------------------------------------------------------------------

def _utc(now):
    return licence_service._utc(now)


def period_key(period, licence_id, now) -> str:
    """The counter's period: `month:YYYY-MM` (UTC calendar month) or `licence:<licence id>`."""
    if period == licence_service.PERIOD_MONTH:
        return f'month:{now:%Y-%m}'
    return f'licence:{licence_id}'


def period_resets_on(period, now) -> date | None:
    """The first day of the next month for a monthly period; None for a licence-long one."""
    if period != licence_service.PERIOD_MONTH:
        return None
    last = monthrange(now.year, now.month)[1]
    return date(now.year, now.month, last) + timedelta(days=1)


@dataclass(frozen=True)
class AiReviewLimit:
    count: int
    period: str
    key: str
    licence_id: str
    resets_on: date | None


def ai_review_limit(session=None, *, now=None) -> AiReviewLimit | None:
    """The AI review limit now in force, or None (no flag, no active licence, or a licence that names none)."""
    state = _active(session, now)
    if state is None:
        return None
    spec = limits_of(state).get('ai_reviews')
    if not spec:
        return None
    moment = _utc(now)
    licence = state['licence']
    return AiReviewLimit(count=spec['count'], period=spec['period'],
                         key=period_key(spec['period'], licence['licence_id'], moment),
                         licence_id=licence['licence_id'], resets_on=period_resets_on(spec['period'], moment))


class AiReviewLimitReached(Exception):
    """The AI review limit of the period is used up: no provider is called. `limit` is the `AiReviewLimit`."""

    reason = 'licence_limit'

    def __init__(self, limit):
        self.limit = limit
        super().__init__(f'the AI review limit ({limit.count} for {limit.key}) is used up')


class AiReviewLimitUnavailable(Exception):
    """The counter could not be read or written. The review is not made: a licence limit that cannot be counted is not
    one that is obeyed (the token budget fails the other way on purpose; that one is a cost control, this a licence)."""

    reason = 'licence_limit_unavailable'


@dataclass
class AiReviewCount:
    """One review's count, taken. `confirm()` keeps it (the gateway served the review), `release()` gives it back
    (it did not), `mirror(usage)` replaces the count with the gateway's own number. Whichever is called first decides;
    the others do nothing."""

    session: object
    key: str
    done: bool = False
    limit: 'AiReviewLimit | None' = None

    def confirm(self):
        self.done = True

    def mirror(self, usage) -> bool:
        """Set the period's count to the gateway's `used` (the usage headers of its answer; this review included),
        never above the licence's limit. False, and nothing done, when `usage` carries no count, names another period
        than the licence's, or this count was settled already; the caller then confirms or releases instead. A write
        that fails leaves the reservation counted (the conservative side) and still answers True: it is settled."""
        used = getattr(usage, 'used', None)
        period = getattr(usage, 'period', None)
        if self.done or self.limit is None or used is None or (period is not None and period != self.limit.period):
            return False
        self.done = True
        value = max(0, min(int(used), self.limit.count))
        reached = value >= self.limit.count
        first_time = False
        try:
            self.session.execute(text(
                "UPDATE n_licence_usage SET used = :used, updated_at = now() AT TIME ZONE 'utc' "
                "WHERE meter = :meter AND period_key = :key"),
                {'meter': METER_AI_REVIEWS, 'key': self.key, 'used': value})
            if reached:
                first_time = self.session.execute(text(
                    "UPDATE n_licence_usage SET limit_reached_at = now() AT TIME ZONE 'utc' "
                    "WHERE meter = :meter AND period_key = :key AND limit_reached_at IS NULL"),
                    {'meter': METER_AI_REVIEWS, 'key': self.key}).rowcount == 1
            self.session.commit()
        except Exception:
            self.session.rollback()
            logger.warning('[LICENCE] could not mirror the AI gateway\'s count (%s); the reservation stays counted',
                           self.key, exc_info=True)
            return True
        if first_time:
            _audit_limit_reached(self.limit)
        _remember_cap(self.limit, reached)
        return True

    def release(self):
        if self.done:
            return
        self.done = True
        try:
            self.session.execute(text(
                "UPDATE n_licence_usage SET used = GREATEST(used - 1, 0), updated_at = now() AT TIME ZONE 'utc' "
                "WHERE meter = :meter AND period_key = :key"), {'meter': METER_AI_REVIEWS, 'key': self.key})
            self.session.commit()
        except Exception:
            self.session.rollback()
            logger.warning('[LICENCE] could not give an AI review count back (%s); it stays counted', self.key,
                           exc_info=True)
            return
        # PROD-05 review L3: the cheap look may have cached "reached" when this count was the last one; a place is free
        # again, so it is looked at afresh instead of saying no for up to CAP_CACHE_TTL.
        _drop_cap_cache()


def _cache():
    return licence_service._cache()


def _drop_cap_cache():
    cache = _cache()
    if cache:
        try:
            cache.delete(CAP_CACHE_KEY)
        except Exception:
            logger.warning('[LICENCE] could not drop the cached AI review cap', exc_info=True)


def reserve_ai_review(session, *, now=None) -> AiReviewCount | None:
    """Take one AI review from the period's count (see the module note; only `GatewayReviewMeter.take` calls it, for a
    request to the AI gateway). Returns None when no limit applies, else an
    `AiReviewCount`. Raises `AiReviewLimitReached` when the limit is used up and `AiReviewLimitUnavailable` when the
    counter cannot be used. Commits `session` (the caller passes the ledger session of the AI review call, whose
    commit never touches the caller's own work)."""
    try:
        limit = ai_review_limit(session, now=now)
    except Exception as exc:
        session.rollback()
        logger.error('[LICENCE] the licence could not be read for the AI review count (%s)', type(exc).__name__)
        raise AiReviewLimitUnavailable() from exc
    if limit is None:
        return None
    try:
        session.execute(text(
            "INSERT INTO n_licence_usage (meter, period_key, used, updated_at) "
            "VALUES (:meter, :key, 0, now() AT TIME ZONE 'utc') "
            "ON CONFLICT (meter, period_key) DO NOTHING"), {'meter': METER_AI_REVIEWS, 'key': limit.key})
        taken = session.execute(text(
            "UPDATE n_licence_usage SET used = used + 1, updated_at = now() AT TIME ZONE 'utc' "
            "WHERE meter = :meter AND period_key = :key AND used + 1 <= :limit RETURNING used"),
            {'meter': METER_AI_REVIEWS, 'key': limit.key, 'limit': limit.count}).first()
        reached = taken is None or taken[0] >= limit.count
        first_time = False
        if reached:
            first_time = session.execute(text(
                "UPDATE n_licence_usage SET limit_reached_at = now() AT TIME ZONE 'utc' "
                "WHERE meter = :meter AND period_key = :key AND limit_reached_at IS NULL"),
                {'meter': METER_AI_REVIEWS, 'key': limit.key}).rowcount == 1
        session.commit()
    except Exception as exc:
        session.rollback()
        logger.error('[LICENCE] the AI review count could not be taken (%s)', type(exc).__name__, exc_info=True)
        raise AiReviewLimitUnavailable() from exc
    if first_time:
        _audit_limit_reached(limit)
    if reached:
        _remember_cap(limit, True)
    if taken is None:
        raise AiReviewLimitReached(limit)
    return AiReviewCount(session=session, key=limit.key, limit=limit)


def _gateway_room(limit):
    """The gateway's own `used` from the last minute (`ai_gateway_service.last_usage`) when it shows room under the
    licence's limit in the licence's period, else None."""
    try:
        from services import ai_gateway_service
        record = ai_gateway_service.last_usage()
    except Exception:  # noqa: BLE001 -- no numbers is "no room known", never a reason to send
        return None
    if not record or record.get('used') is None or record.get('period') not in (None, limit.period):
        return None
    ceiling = limit.count if record.get('limit') is None else min(limit.count, int(record['limit']))
    used = int(record['used'])
    return used if used < ceiling else None


def _lower_count_to(session, limit, used):
    """Write the gateway's lower number over the period's count (plan 7.5: the gateway's count wins)."""
    session.execute(text(
        "UPDATE n_licence_usage SET used = :used, updated_at = now() AT TIME ZONE 'utc' "
        "WHERE meter = :meter AND period_key = :key AND used > :used"),
        {'meter': METER_AI_REVIEWS, 'key': limit.key, 'used': used})
    session.commit()
    _drop_cap_cache()


class GatewayReviewMeter:
    """INT-06 K3 a: the licence's AI review count for one review on the AI gateway path (see the module note). Made
    once per `_call_llm` (`ai_review_service._call_llm_with_budget_session`) on its ledger session and handed to the
    dispatch, which calls `take()` right before the request goes to the gateway and `settle()` with what came back.
    Another provider never calls it, so a review made with the customer's own key is never counted."""

    def __init__(self, session, *, now=None):
        self.session = session
        self.now = now
        self.count = None

    def take(self):
        """Reserve one review before the gateway is asked. None when the request may go (also when no limit applies),
        'reached' when the licence's limit is used up, 'unavailable' when the counter cannot be used (nothing is sent
        then either: a licence limit that cannot be counted is not one that is obeyed)."""
        self.release()
        try:
            self.count = reserve_ai_review(self.session, now=self.now)
            return None
        except AiReviewLimitReached as exc:
            room = _gateway_room(exc.limit)
            if room is None:
                logger.error('[LICENCE] the AI review limit (%s for %s) is used up; the AI gateway is not asked.',
                             exc.limit.count, exc.limit.key)
                return 'reached'
            try:
                _lower_count_to(self.session, exc.limit, room)
                self.count = reserve_ai_review(self.session, now=self.now)
                return None
            except AiReviewLimitReached:
                return 'reached'
            except Exception:  # noqa: BLE001
                self.session.rollback()
                logger.error('[LICENCE] the AI review count could not follow the gateway\'s number', exc_info=True)
                return 'unavailable'
        except AiReviewLimitUnavailable:
            logger.error('[LICENCE] the AI review count could not be used; the AI gateway is not asked.')
            return 'unavailable'

    def settle(self, *, served, usage=None):
        """What the gateway answered: `served` for a completion it served (whatever our parser makes of it: the
        gateway counted it), `usage` its usage headers (a `GatewayUsage`, or None). The headers set the count; a
        served answer without them keeps the reservation; anything else gives it back."""
        count, self.count = self.count, None
        if count is None:
            return
        if usage is not None and count.mirror(usage):
            return
        if served:
            count.confirm()
        else:
            count.release()

    def release(self):
        """Give back a reservation that was never settled (an exception left the dispatch)."""
        count, self.count = self.count, None
        if count is not None:
            count.release()


def _audit_limit_reached(limit):
    from utils.audit import log_action, system_actor
    when = f'{limit.period} {limit.key.split(":", 1)[1]}' if limit.period == licence_service.PERIOD_MONTH \
        else f'the licence {limit.licence_id}'
    log_action(AUDIT_LIMIT_REACHED, target_type='licence', target_id=limit.licence_id,
               detail=f'The AI review limit of {limit.count} for {when} has been reached.',
               actor=system_actor('licence limits'))


def _remember_cap(limit, reached):
    cache = _cache()
    if not cache:
        return
    try:
        cache.set(CAP_CACHE_KEY, {'key': limit.key, 'count': limit.count, 'reached': bool(reached)},
                  timeout=CAP_CACHE_TTL)
    except Exception:
        logger.warning('[LICENCE] could not cache the AI review cap', exc_info=True)


def ai_review_used(session, limit) -> int:
    """How many reviews the period of `limit` has counted so far (0 before the first)."""
    row = session.execute(text("SELECT used FROM n_licence_usage WHERE meter = :meter AND period_key = :key"),
                          {'meter': METER_AI_REVIEWS, 'key': limit.key}).first()
    return int(row[0]) if row else 0


@dataclass(frozen=True)
class AiReviewCap:
    """The cheap look at the AI review cap (`ai_review_cap`): whether this period's limit is used up, and, for a
    monthly limit, the day the count starts again (`resets_on`, UTC; None for a licence-long limit)."""
    reached: bool
    period: str
    resets_on: date | None


def ai_review_cap(session=None, *, now=None) -> AiReviewCap | None:
    """The cheap, cached look at the AI review cap: None without the flag, without a limit, or when the counter cannot
    be read; else an `AiReviewCap`. `reached` is the cached answer (CAP_CACHE_TTL seconds, under the limit's own period
    and count, so a new period or a new licence is looked at again at once). `period` and `resets_on` come from the
    limit worked out of the licence state, which is itself cached: the reset day costs no extra read and needs no
    entry of its own in the cap cache (PROD-05-E-F1)."""
    if not enforcing():
        return None
    from models import db
    session = db.session if session is None else session
    try:
        limit = ai_review_limit(session, now=now)
        if limit is None:
            return None
        cache = _cache()
        if cache:
            cached = cache.get(CAP_CACHE_KEY)
            if isinstance(cached, dict) and cached.get('key') == limit.key and cached.get('count') == limit.count:
                return AiReviewCap(bool(cached.get('reached')), limit.period, limit.resets_on)
        reached = ai_review_used(session, limit) >= limit.count
        _remember_cap(limit, reached)
        return AiReviewCap(reached, limit.period, limit.resets_on)
    except Exception:
        logger.warning('[LICENCE] could not look at the AI review count', exc_info=True)
        try:
            session.rollback()
        except Exception:
            pass
        return None


def ai_review_cap_reached(session=None, *, now=None) -> bool:
    """The cheap look at the AI review limit: is this period's limit used up? False without the flag, without a limit,
    or when the counter cannot be read. Since INT-06 K3 a it stops only the AI gateway (`ai_review_service.
    _gateway_usable`), never the customer's own providers; the gateway and the take in `GatewayReviewMeter` are the
    authority, this only spares the dispatch loops a call per finding that would be refused. See `ai_review_cap` for
    the cache."""
    cap = ai_review_cap(session, now=now)
    return cap is not None and cap.reached


def gateway_cap_reached(session=None, *, now=None) -> bool:
    """INT-06 K3 a, the cheap look before the AI gateway is asked: the cap is reached (`ai_review_cap_reached`) and
    the gateway's own numbers of the last minute do not show room. When they do, the mirror is behind and the gateway
    is asked (plan 7.5: the gateway's count wins). False without the flag or a limit, before anything else is read."""
    if not ai_review_cap_reached(session, now=now):
        return False
    try:
        limit = ai_review_limit(session, now=now)
    except Exception:  # noqa: BLE001 -- the cap said reached; an unreadable licence does not open it
        logger.warning('[LICENCE] could not read the AI review limit for the gateway look', exc_info=True)
        return True
    return limit is not None and _gateway_room(limit) is None


# ---------------------------------------------------------------------------
# What the licence page shows
# ---------------------------------------------------------------------------

def ai_review_usage(session=None, *, now=None) -> dict | None:
    """The AI review limit and its use as raw values: {'used', 'limit', 'period', 'resets_on', 'key', 'retake_days',
    'reached'}, or None (no flag, no active licence, a licence that names no limit). One read of the counter row, and
    none at all without the flag: the licence page and the AI Review settings page ask, never a page every person
    opens (those use `ai_review_cap_reached`)."""
    from models import db
    session = db.session if session is None else session
    limit = ai_review_limit(session, now=now)
    if limit is None:
        return None
    # `retake_days` (review L5): the catch-up sweep takes a review the limit stopped again only for findings
    # created within its window (`ai_review_service._SWEEP_LOOKBACK_DAYS`, which may not be widened), so the pages
    # say so.
    from services.ai_review_service import _SWEEP_LOOKBACK_DAYS
    used = ai_review_used(session, limit)
    return {'used': used, 'limit': limit.count, 'period': limit.period, 'resets_on': limit.resets_on,
            'key': limit.key, 'retake_days': _SWEEP_LOOKBACK_DAYS, 'reached': used >= limit.count}


def usage_summary(session=None, *, now=None) -> dict:
    """The licence's limits and their use as raw values for the licence page: {'projects': {'used', 'limit'},
    'ai_reviews': {'used', 'limit', 'period', 'resets_on', 'key', 'retake_days', 'reached'} , 'history': [{'key',
    'used', 'reached'}]}. A part the licence names no limit for has `limit` None; a missing part (no active licence)
    is None."""
    from models import db
    session = db.session if session is None else session
    out = {'projects': None, 'ai_reviews': None, 'history': []}
    quota = project_quota(session, now=now)
    if quota is not None:
        out['projects'] = {'used': quota.used, 'limit': quota.limit, 'kind': quota.kind}
    out['ai_reviews'] = ai_review_usage(session, now=now)
    if enforcing():
        rows = session.execute(text(
            "SELECT period_key, used, limit_reached_at FROM n_licence_usage WHERE meter = :meter "
            "ORDER BY id DESC LIMIT 6"), {'meter': METER_AI_REVIEWS}).all()
        out['history'] = [{'key': key, 'used': used, 'reached': reached} for key, used, reached in rows]
    return out
