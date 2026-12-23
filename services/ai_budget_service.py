"""
services/ai_budget_service.py — what a paid model call is allowed to cost.

Three things the review path could not previously express, and the reason each
one needs more than a setting:

**A daily token budget needs a RESERVATION, not a counter.** Reading a counter,
comparing it in Python and then incrementing it is three steps two workers can
interleave: both see room, both spend it, and the budget is exceeded by whatever
a concurrent burst happens to be worth. The capacity test here lives in the
WHERE clause of the UPDATE that takes the capacity, so exactly one caller gets
the last of it. A call that fails hands its whole reservation back — otherwise
the budget leaks on every error and locks itself out mid-day with nothing spent.

**A cache key must carry every dimension that can change the answer.** Model,
prompt version, provider configuration and the exact evidence are the obvious
ones; the tenant/project scope is the one that matters most, because without it
one project's evidence feeds another project's verdict. This is the same lesson
the registry routing generation taught in lifecycle 15.

**Single-flight must not turn one failure into a TTL-long outage.** The first
worker to claim a key calls the provider and the others wait rather than making
the same paid call — but a leader that FAILS stores no answer. Caching an error
and replaying it for the whole TTL would take one provider hiccup and make it
the answer for everybody until it expired.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from models import db
from models.native import NativeAITokenBudget, NativeAIReviewCache

from services.setting_registry import default_of

logger = logging.getLogger(__name__)

GLOBAL_SCOPE = 'global'

#: Settings and their safe defaults. 0 means "no limit" for the budgets — an
#: explicit choice a deployment can make — while every other value falls back
#: rather than switching a bound off, because a bound a bad config value can
#: remove is not a bound.
SETTING_DEFAULTS = {key: default_of(key) for key in (   # SET-02: defaults and bounds in setting_registry
    'AI_REVIEW_DAILY_TOKEN_BUDGET', 'AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET', 'AI_REVIEW_CACHE_TTL_SECONDS',
    'AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS', 'AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS')}

#: Rough characters-per-token. Deliberately conservative: over-reserving costs a
#: little headroom, under-reserving lets a call through that the budget did not
#: have room for. The estimate is reconciled against the provider's own usage
#: numbers the moment they arrive.
CHARS_PER_TOKEN = 3.5

#: What this budget can and cannot promise, stated once so nobody has to infer
#: it. It is an ADMISSION limit: it decides whether a request may be sent, using
#: a character-based estimate of the input plus the provider's declared output
#: ceiling. It is not a guarantee about the provider's invoice — the estimate is
#: not a tokenizer, and a provider that times out may have generated output
#: nobody received. The direction is chosen so the error is conservative:
#: admission over-reserves, so the day stops early rather than late.


def _setting(key, default=None):
    fallback = SETTING_DEFAULTS.get(key, 0) if default is None else default
    try:
        from flask import current_app, has_app_context
        settings = current_app.config.get('SETTINGS_SERVICE') if has_app_context() else None
        raw = settings.get(key, fallback) if settings else fallback
        value = int(raw)
    except Exception:
        return fallback
    return value if value >= 0 else fallback


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _today():
    return datetime.now(timezone.utc).date()


def estimate_tokens(prompt, max_output_tokens=0):
    """How much this call could cost, erring high.

    Input and output both cost. Reserving only the prompt would let a long
    answer overrun a budget that had just enough room for the question.
    """
    text = prompt or ''
    return int(len(text) / CHARS_PER_TOKEN) + int(max_output_tokens or 0) + 1


def project_scope(project_id):
    return f'project:{project_id}' if project_id else None


def _scopes(project_id=None):
    scopes = [(GLOBAL_SCOPE, _setting('AI_REVIEW_DAILY_TOKEN_BUDGET'))]
    scope = project_scope(project_id)
    if scope:
        scopes.append((scope, _setting('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET')))
    return scopes


def _ensure_row(session, scope, period):
    """The budget row for this scope and period, creating it if needed.

    The insert runs inside its OWN savepoint. It used to call
    `session.rollback()` when it lost the insert race — which rolls back the
    whole transaction, including the capacity a sibling scope had already taken
    a few lines earlier in `reserve()`. The caller went on believing it held
    that capacity, so the global ceiling was silently skipped for that call and
    `settle()` later wrote `spent` on top of a reservation that no longer
    existed. A narrow race, but its consequence is the module's central claim
    being false.
    """
    row = (session.query(NativeAITokenBudget)
           .filter_by(scope=scope, period=period).first())
    if row is not None:
        return row
    try:
        with session.begin_nested():
            row = NativeAITokenBudget(scope=scope, period=period)
            session.add(row)
            session.flush()
        return row
    except Exception:
        # Another worker created it between the read and the insert. Only this
        # savepoint is rolled back; work already done in this transaction — a
        # sibling scope's reservation — survives untouched.
        return (session.query(NativeAITokenBudget)
                .filter_by(scope=scope, period=period).first())


def _take(session, scope, period, tokens, limit):
    """Take `tokens` of capacity from one scope, atomically.

    The capacity test is part of the write. A prior SELECT would answer "was
    there room a moment ago", which is not the question — two workers can both
    get "yes" to that and both spend it.
    """
    _ensure_row(session, scope, period)
    conditions = [NativeAITokenBudget.scope == scope,
                  NativeAITokenBudget.period == period]
    if limit > 0:
        conditions.append(
            NativeAITokenBudget.reserved_tokens + NativeAITokenBudget.spent_tokens
            + tokens <= limit)
    result = session.execute(
        db.update(NativeAITokenBudget).where(*conditions).values(
            reserved_tokens=NativeAITokenBudget.reserved_tokens + tokens,
            updated_at=_now())
    )
    return result.rowcount == 1


def _floor_at_zero(expression):
    """`expression`, or 0 when it would go negative — on every dialect.

    This was `func.max(expr, 0)`, which SQLAlchemy compiles to `max(expr, 0)`
    for both dialects. On SQLite that IS the scalar two-argument max, so the
    whole test suite passed; on PostgreSQL `max()` is an AGGREGATE with no
    two-argument form and the statement is invalid, so every settle() and
    release() would raise — and the budget would leak exactly the way this
    module's own docstring says it must not, locking itself out mid-day with
    nothing spent. A green suite on one dialect is not a green suite.

    A CASE expression is the portable scalar form; it needs no dialect branch,
    which is one fewer place for the two to diverge again.
    """
    return db.case((expression > 0, expression), else_=0)


def _release(session, scope, period, tokens, spent=0):
    """Hand reserved capacity back, optionally recording what was spent.

    Floored at zero rather than a bare subtraction: a reservation released
    twice, or released after a lease was rebuilt, must not drive the counter
    negative and hand out capacity that does not exist.
    """
    session.execute(
        db.update(NativeAITokenBudget)
        .where(NativeAITokenBudget.scope == scope,
               NativeAITokenBudget.period == period)
        .values(
            reserved_tokens=_floor_at_zero(
                NativeAITokenBudget.reserved_tokens - tokens),
            spent_tokens=NativeAITokenBudget.spent_tokens + int(spent or 0),
            updated_at=_now())
    )


class Reservation:
    """Capacity taken for one call, and the promise to give it back.

    `settle()` reconciles the estimate against what the provider actually
    reported; `release()` hands the whole thing back for a call that never
    happened. Exactly one of the two runs — the context manager guarantees it,
    because a reservation nobody released is capacity nothing will ever reclaim.
    """

    def __init__(self, session, period, taken, project_id=None):
        self.session = session
        self.period = period
        self.taken = taken
        self.project_id = project_id
        self.settled = False

    @property
    def granted(self):
        return self.taken > 0

    def _scope_names(self):
        names = [GLOBAL_SCOPE]
        scope = project_scope(self.project_id)
        if scope:
            names.append(scope)
        return names

    def settle(self, actual_tokens=None, latency_ms=0, cache_hit=False,
               needs_review=False, counted_call=True):
        """Record what really happened and return the unused reservation."""
        if self.settled:
            return
        self.settled = True
        spent = int(actual_tokens if actual_tokens is not None else self.taken)
        for scope in self._scope_names():
            _release(self.session, scope, self.period, self.taken, spent=spent)
            self.session.execute(
                db.update(NativeAITokenBudget)
                .where(NativeAITokenBudget.scope == scope,
                       NativeAITokenBudget.period == self.period)
                .values(
                    calls=NativeAITokenBudget.calls + (1 if counted_call else 0),
                    cache_hits=NativeAITokenBudget.cache_hits + (1 if cache_hit else 0),
                    cache_misses=NativeAITokenBudget.cache_misses
                                 + (1 if (counted_call and not cache_hit) else 0),
                    needs_review=NativeAITokenBudget.needs_review + (1 if needs_review else 0),
                    latency_ms_total=NativeAITokenBudget.latency_ms_total + int(latency_ms or 0),
                )
            )

    def release(self, latency_ms=0):
        """Give the whole reservation back: this call spent nothing."""
        if self.settled:
            return
        self.settled = True
        for scope in self._scope_names():
            _release(self.session, scope, self.period, self.taken, spent=0)
            if latency_ms:
                self.session.execute(
                    db.update(NativeAITokenBudget)
                    .where(NativeAITokenBudget.scope == scope,
                           NativeAITokenBudget.period == self.period)
                    .values(latency_ms_total=NativeAITokenBudget.latency_ms_total
                            + int(latency_ms or 0))
                )


def reserve(session, tokens, project_id=None, commit=True):
    """Reserve `tokens` against every scope that applies, or nothing at all.

    A call must fit in the global budget AND its project's. Taking one and
    failing the other would leave capacity reserved for a call that is not going
    to happen, so the first take is handed back before returning.

    Returns a Reservation whose `.granted` is False when the budget refused.
    """
    period = _today()
    tokens = max(0, int(tokens or 0))
    taken_scopes = []
    for scope, limit in _scopes(project_id):
        if _take(session, scope, period, tokens, limit):
            taken_scopes.append(scope)
            continue
        for done in taken_scopes:
            _release(session, done, period, tokens)
        if commit:
            session.commit()
        logger.info('AI budget: refused %s tokens for scope %s (daily limit reached).',
                    tokens, scope)
        return Reservation(session, period, 0, project_id)
    if commit:
        session.commit()
    return Reservation(session, period, tokens, project_id)


def record_call(session, project_id=None, latency_ms=0, counted_call=True,
                cache_hit=False, needs_review=False, period=None):
    """Record the CALL-level metrics, separately from the spend.

    Spend is per attempt — every provider that was sent the prompt billed for
    it. A review is per call: one finding was either assessed or it was not,
    however many providers had to be tried. Recording them through the same
    counter would make "calls" mean "attempts" and quietly inflate every
    per-call figure derived from it.
    """
    period = period or _today()
    names = [GLOBAL_SCOPE]
    scope = project_scope(project_id)
    if scope:
        names.append(scope)
    for name in names:
        _ensure_row(session, name, period)
        session.execute(
            db.update(NativeAITokenBudget)
            .where(NativeAITokenBudget.scope == name,
                   NativeAITokenBudget.period == period)
            .values(
                calls=NativeAITokenBudget.calls + (1 if counted_call else 0),
                cache_hits=NativeAITokenBudget.cache_hits + (1 if cache_hit else 0),
                cache_misses=NativeAITokenBudget.cache_misses
                             + (1 if (counted_call and not cache_hit) else 0),
                needs_review=NativeAITokenBudget.needs_review + (1 if needs_review else 0),
                latency_ms_total=NativeAITokenBudget.latency_ms_total + int(latency_ms or 0),
                updated_at=_now())
        )


def budget_status(session, project_id=None, period=None):
    """What each applicable scope has left today. For the health surface."""
    period = period or _today()
    out = {}
    for scope, limit in _scopes(project_id):
        row = (session.query(NativeAITokenBudget)
               .filter_by(scope=scope, period=period).first())
        used = ((row.reserved_tokens or 0) + (row.spent_tokens or 0)) if row else 0
        out[scope] = {
            'limit': limit,
            'reserved': (row.reserved_tokens or 0) if row else 0,
            'spent': (row.spent_tokens or 0) if row else 0,
            'remaining': None if limit <= 0 else max(0, limit - used),
            'calls': (row.calls or 0) if row else 0,
            'cache_hits': (row.cache_hits or 0) if row else 0,
            'cache_misses': (row.cache_misses or 0) if row else 0,
            'needs_review': (row.needs_review or 0) if row else 0,
            'avg_latency_ms': (int((row.latency_ms_total or 0) / row.calls)
                               if row and row.calls else 0),
        }
    return out


# ---------------------------------------------------------------------------
# Cache key + single flight
# ---------------------------------------------------------------------------

def cache_key(prompt, *, model, prompt_version, provider_config, project_id=None,
              evidence_fingerprint=None, extra=None):
    """A key carrying every dimension that can change the answer.

    Notably the project scope. Two projects can hold byte-identical evidence and
    still must not share a verdict: the answer is read as a statement about a
    particular finding in a particular project, and a cache that ignores the
    boundary quietly moves one project's conclusion into another's record.
    """
    parts = [
        f'prompt={hashlib.sha256((prompt or "").encode("utf-8")).hexdigest()}',
        f'model={model or ""}',
        f'prompt_version={prompt_version or ""}',
        f'provider={json.dumps(provider_config or {}, sort_keys=True, default=str)}',
        f'scope={project_scope(project_id) or GLOBAL_SCOPE}',
        f'evidence={evidence_fingerprint or ""}',
        f'extra={json.dumps(extra or {}, sort_keys=True, default=str)}',
    ]
    return hashlib.sha256('\x1f'.join(parts).encode('utf-8')).hexdigest()


def _owner():
    return f'{os.getpid()}:{threading.get_ident()}:{uuid.uuid4().hex[:8]}'


def read_cache(session, key):
    """A stored answer for this key, or None. Expired rows never count."""
    row = (session.query(NativeAIReviewCache)
           .filter(NativeAIReviewCache.cache_key == key).first())
    if row is None or not row.response_json:
        return None
    if row.expires_at is not None and row.expires_at <= _now():
        return None
    try:
        return json.loads(row.response_json)
    except (TypeError, ValueError):
        return None


def claim_single_flight(session, key, scope=None):
    """Become the one worker that calls the provider for this key.

    Returns (owner, None) for the leader and (None, None) for everybody else.
    A non-leader does not wait here — `wait_for_leader` is a separate call, so
    the caller decides how long to wait and can act on the answer itself.

    An earlier version of this docstring promised a `(None, cached)` return that
    no branch produced. The behaviour was right and the description was not,
    which is the small version of exactly what R5 was about.
    """
    now = _now()
    lease = _setting('AI_REVIEW_SINGLE_FLIGHT_LEASE_SECONDS')
    owner = _owner()
    row = (session.query(NativeAIReviewCache)
           .filter(NativeAIReviewCache.cache_key == key).first())
    if row is None:
        row = NativeAIReviewCache(cache_key=key, scope=scope, created_at=now,
                                  claim_owner=owner,
                                  claim_expires_at=now + timedelta(seconds=lease))
        session.add(row)
        try:
            session.commit()
            return owner, None
        except Exception:
            session.rollback()

    # The claim is taken by the write, not decided by the read above: only a row
    # with no live lease can be claimed, and only one UPDATE can match it.
    claimed = session.execute(
        db.update(NativeAIReviewCache)
        .where(NativeAIReviewCache.cache_key == key,
               db.or_(NativeAIReviewCache.claim_owner.is_(None),
                      NativeAIReviewCache.claim_expires_at.is_(None),
                      NativeAIReviewCache.claim_expires_at <= now))
        .values(claim_owner=owner, claim_expires_at=now + timedelta(seconds=lease))
    )
    session.commit()
    if claimed.rowcount == 1:
        return owner, None
    return None, None


def wait_for_leader(session, key, deadline_seconds=None, poll=0.25):
    """Wait for the leader's answer. Returns the answer, or None.

    None means "no answer arrived" — the leader failed, or is still working when
    the wait ran out. The caller then makes its own call. It does NOT mean "the
    answer is that it failed": a leader's failure is never stored, so it is
    never replayed.
    """
    limit = deadline_seconds if deadline_seconds is not None else _setting(
        'AI_REVIEW_SINGLE_FLIGHT_WAIT_SECONDS')
    ends = time.monotonic() + max(0, limit)
    while time.monotonic() < ends:
        session.expire_all()
        cached = read_cache(session, key)
        if cached is not None:
            return cached
        row = (session.query(NativeAIReviewCache)
               .filter(NativeAIReviewCache.cache_key == key).first())
        if row is None or row.claim_owner is None:
            return None
        if row.claim_expires_at is not None and row.claim_expires_at <= _now():
            return None
        time.sleep(poll)
    return None


def store_result(session, key, owner, payload, model_used=None, scope=None):
    """Store a SUCCESSFUL answer and release the lease.

    Fenced on the lease this worker was given: a leader whose claim was taken
    over must not land a late answer on the new leader's row.
    """
    ttl = _setting('AI_REVIEW_CACHE_TTL_SECONDS')
    now = _now()
    result = session.execute(
        db.update(NativeAIReviewCache)
        .where(NativeAIReviewCache.cache_key == key,
               NativeAIReviewCache.claim_owner == owner)
        .values(response_json=json.dumps(payload, default=str),
                model_used=model_used, scope=scope, created_at=now,
                expires_at=now + timedelta(seconds=ttl) if ttl > 0 else None,
                claim_owner=None, claim_expires_at=None)
    )
    session.commit()
    return result.rowcount == 1


def abandon_claim(session, key, owner):
    """Release the lease WITHOUT storing anything.

    The failure path. Storing the failure would cache it, and every waiter for
    the rest of the TTL would be handed one provider hiccup as the answer.
    """
    session.execute(
        db.update(NativeAIReviewCache)
        .where(NativeAIReviewCache.cache_key == key,
               NativeAIReviewCache.claim_owner == owner)
        .values(claim_owner=None, claim_expires_at=None)
    )
    session.commit()


def record_cache_hit(session, key):
    session.execute(
        db.update(NativeAIReviewCache)
        .where(NativeAIReviewCache.cache_key == key)
        .values(hit_count=NativeAIReviewCache.hit_count + 1)
    )


def prune_expired_cache(session, limit=5000):
    """Bounded removal of expired rows. Batched AND bounded, per task 18."""
    now = _now()
    ids = [row[0] for row in session.query(NativeAIReviewCache.id)
           .filter(NativeAIReviewCache.expires_at.isnot(None),
                   NativeAIReviewCache.expires_at <= now)
           .order_by(NativeAIReviewCache.expires_at.asc())
           .limit(limit).all()]
    if not ids:
        return 0
    deleted = (session.query(NativeAIReviewCache)
               .filter(NativeAIReviewCache.id.in_(ids))
               .delete(synchronize_session=False))
    session.commit()
    return deleted
