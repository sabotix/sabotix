"""RETRO-01: apply an automatic decision to the findings that existed before it was turned on.

Every automatic decision today acts on new findings (or on its own schedule). A *kind* registered here lets an
administrator run it over the existing ones, in three steps that are the same for every kind:

1. **Preview** (`preview`): the kind's own `decide` -- the function its live path uses, not a copy -- over the
   candidates. Nothing is written to a finding. The run keeps the counts, the refusal reasons, a sample, the eligible
   finding ids (the items) and a fingerprint of the settings `decide` read.
2. **Apply** (`start_apply` then `execute_apply`): refused unless the preview is younger than `PREVIEW_MAX_AGE`, the
   settings still match its fingerprint and the typed count is the previewed one -- the admin applies what they saw,
   never a new set. The claim is an atomic status UPDATE, held by the partial unique index `uq_retro_run_active_kind`
   (one applying/undoing run per kind, across workers and pods) and a lease. A run whose lease ran out lost its worker
   (a pod that died mid-run); the page, `start_apply` and `start_undo` reap it before they look at a status
   (`_reap_expired`). Items are re-decided under a row lock in batches of `BATCH_SIZE`; one that changed since the
   preview is skipped and counted. Each batch's counts reach the run row with the batch's commit.
3. **Undo** (`start_undo` then `execute_undo`): the kind reverses each applied item through its existing path and
   skips one a person changed since. No time limit (K3).

Job Health records each apply and undo (`retro_<kind>`, `retro_<kind>_undo`). The audit log has the run's start,
finish and undo under the admin, and each action under the kind's system actor with the run id and the admin in its
detail -- the same actor its live path uses.

A kind is an object with:
    key, settings_keys, system_actor_name
    title(), live_mode(), reason_label(code)          -- page text
    fingerprint_extra(session)                       -- anything else `decide` reads (JSON-able), or None
    candidates(session, snapshot)                    -- finding ids to evaluate
    decide(session, finding, snapshot)               -- (eligible: bool, reason_code: str | None)
    sample_row(finding)                              -- raw values for the preview's sample
    apply(session, finding, snapshot, ctx)           -- the live mutation, uncommitted; returns created_ref. Its audit
                                                        row is staged in the session and passed to ctx.stage() to be
                                                        forwarded after the batch commits. ctx.memo is the run's memo
    undo(session, finding, item, ctx)                -- True when reversed, False when a person changed it since
    after_commit(finding_ids)                        -- optional: what the live path does after its commit (issue
                                                        sync), for the findings a batch changed
    before_run(session, ctx)                         -- optional: preparation that may commit (e.g. resolving users
                                                        a live helper creates on demand), before the first batch
    uses_memo = True                                 -- optional: decide() and sample_row() then also get `memo`, a
                                                        dict that lives for one preview or one apply (lookups shared
                                                        by findings); in an apply it is ctx.memo, apply()'s too
    prefetch(session, finding_ids, snapshot, memo)   -- optional: with uses_memo, called before decide() for the ids
                                                        it is about to be asked about (a preview: all candidates,
                                                        once; an apply: each locked batch), to read what decide()
                                                        needs for all of them at once and store it in `memo`
    preview_metrics(session, eligible_ids, snapshot, memo) -- optional: the kind's own figures for the preview
                                                        (stored raw in metrics_json); metric_lines(metrics) says them
    preview_only = True                              -- optional: the kind previews and never applies (`start_apply`
                                                        refuses it, the page offers no Apply); may be a property
                                                        (ADV-14: while its switch is off), with preview_only_text()
    preview_only_for(run) / apply_note(run)          -- optional (SBOM-01 K13): `preview_only_for(run)` decides per run
                                                        and wins over `preview_only` in `start_apply` and on the page
                                                        (a scoped run may apply while the kind's switch is off);
                                                        `apply_note(run)` is a plain-text sentence added to the run's
                                                        "started" audit row (e.g. that the switch was off)
    count_label(count)                               -- optional: the page's words after the eligible count, when
                                                        "findings would change" is not what the kind does
    load_items(session, ids) / lock_items(session, ids) -- optional (MAL-01): the kind's items are not findings (the
                                                        malicious package kind's are component rows); {id: object}
                                                        read, or read and locked in id order, instead of NativeFinding.
                                                        The run item's `finding_id` then holds that object's id, and
                                                        a sample row with `no_finding` is drawn without a finding link
Neither apply nor undo may commit or roll back the session: each item runs in a savepoint of the batch transaction.
`snapshot` is the settings as the preview saw them; apply decides with it, and the fingerprint check guarantees it is
still today's.
"""
import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_, update
from sqlalchemy.exc import IntegrityError

from models import db, User
from models.native import NativeFinding
from models.retro import (
    ACTIVE_STATUSES, APPLIED, APPLYING, EXPIRED, FAILED, ITEM_APPLIED, ITEM_FAILED, ITEM_PREVIEWED, ITEM_SKIPPED,
    ITEM_UNDO_SKIPPED, ITEM_UNDONE, PREVIEWED, UNDOING, UNDONE, RetroRun, RetroRunItem,
)
from services.job_health_service import job_run
from utils.audit import forward_audit, human_actor, log_action, system_actor

logger = logging.getLogger(__name__)

#: How old a preview may be when it is applied (organizer rule, 2026-09-30). Code constant: nobody tunes it.
PREVIEW_MAX_AGE = timedelta(minutes=15)
#: Rows per transaction (the priority-recompute pattern).
BATCH_SIZE = 500
#: How long a claim holds without progress; each batch renews it. A run past it is reaped by the next page view,
#: apply or undo of its kind.
LEASE = timedelta(minutes=10)
#: Sample rows kept with a preview.
PREVIEW_SAMPLE_SIZE = 20
#: Runs shown per kind on the page.
HISTORY_SIZE = 10

_KINDS = {}
_BUILTIN_LOADED = False


def _load_builtin_kinds():
    """The kinds this application ships, registered on first use (their modules import the services they drive)."""
    global _BUILTIN_LOADED
    if _BUILTIN_LOADED:
        return
    _BUILTIN_LOADED = True
    from services.retro_ai_fp import AiFalsePositiveKind
    from services.retro_content_artifact import ContentArtifactIdentityKind
    from services.retro_auto_ra import AutoRiskAcceptanceKind
    from services.retro_derived import DerivedFindingKind
    from services.retro_cross_ecosystem_fp import CrossEcosystemFpKind
    from services.retro_kernel_header_fp import KernelHeaderFpKind
    from services.retro_pip_extras_fp import PipExtrasFpKind
    from services.retro_malicious_packages import MaliciousPackageKind
    from services.retro_inventory_matches import InventoryMatchKind
    from services.retro_sla import SlaExtensionKind
    register(AiFalsePositiveKind())
    register(AutoRiskAcceptanceKind())
    register(SlaExtensionKind())
    register(DerivedFindingKind())
    register(KernelHeaderFpKind())
    register(CrossEcosystemFpKind())
    register(PipExtrasFpKind())
    register(MaliciousPackageKind())
    register(InventoryMatchKind())
    register(ContentArtifactIdentityKind())


class BatchLost(Exception):
    """A kind rolled back the batch transaction from inside an item's savepoint."""


class LeaseLost(Exception):
    """The run's lease was reaped while this worker still held it: another claim may be running now, so stop."""


class RetroRefused(Exception):
    """An apply or undo that must not start. `code` is stable; the route turns it into text."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass
class RunContext:
    run_id: int
    admin_email: str
    actor: object
    #: Audit entries the kind staged, forwarded to the SIEM after their batch commits (`stage`).
    staged: list = field(default_factory=list)
    #: The kind's own state across the items of one run (e.g. the bundle it is building per rule). An entry made by
    #: an item whose savepoint rolled back may point at nothing: check before reuse.
    cache: dict = field(default_factory=dict)
    #: The memo `decide` gets in this run (`uses_memo`), for the kind's `apply` too. Made with the context, which
    #: `_process` makes per run: it cannot outlive the run.
    memo: dict = field(default_factory=dict)

    def stage(self, entry):
        if entry is not None:
            self.staged.append(entry)


def register(kind):
    _KINDS[kind.key] = kind
    return kind


def kinds():
    _load_builtin_kinds()
    return list(_KINDS.values())


def get_kind(key):
    _load_builtin_kinds()
    kind = _KINDS.get(key)
    if kind is None:
        raise RetroRefused('unknown_kind')
    return kind


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _settings():
    from flask import current_app
    return current_app.config['SETTINGS_SERVICE']


def settings_snapshot(kind, session=None):
    """(snapshot, fingerprint): the settings `decide` reads, and a hash of them plus the kind's extra inputs."""
    settings = _settings()
    snapshot = {key: settings.get(key) for key in kind.settings_keys}
    extra = kind.fingerprint_extra(session or db.session)
    material = json.dumps({'settings': snapshot, 'extra': extra}, sort_keys=True, default=str)
    return snapshot, hashlib.sha256(material.encode()).hexdigest()


#: Lifecycle events that mean someone decided about a finding, or reopened it.
DECISION_EVENTS = ('false_positive', 'risk_accepted', 'reopened')


def decided_since(session, finding_id, since, except_ref=None):
    """Did anything decide or reopen the finding after `since`, whoever did it? `except_ref` leaves out one
    decision (a run's own). Kinds use it for "a person changed it since" -- conservative on purpose."""
    from sqlalchemy import or_
    from models.native import NativeFindingLifecycleEvent
    query = (session.query(NativeFindingLifecycleEvent.id)
             .filter(NativeFindingLifecycleEvent.finding_id == finding_id,
                     NativeFindingLifecycleEvent.event_type.in_(DECISION_EVENTS),
                     NativeFindingLifecycleEvent.created_at > since))
    if except_ref:
        query = query.filter(or_(NativeFindingLifecycleEvent.decision_ref.is_(None),
                                 NativeFindingLifecycleEvent.decision_ref != except_ref))
    return session.query(query.exists()).scalar()


def _decide(kind, session, finding, snapshot, memo):
    if getattr(kind, 'uses_memo', False):
        return kind.decide(session, finding, snapshot, memo=memo)
    return kind.decide(session, finding, snapshot)


def _prefetch(kind, session, finding_ids, snapshot, memo):
    if getattr(kind, 'uses_memo', False) and hasattr(kind, 'prefetch'):
        kind.prefetch(session, finding_ids, snapshot, memo)


def _sample_row(kind, finding, memo):
    if getattr(kind, 'uses_memo', False):
        return kind.sample_row(finding, memo=memo)
    return kind.sample_row(finding)


def _load_items(kind, session, ids):
    """The objects a preview decides about, in id order: findings, or the kind's own items (`load_items`)."""
    if hasattr(kind, 'load_items'):
        found = kind.load_items(session, ids)
        return [found[item_id] for item_id in sorted(found)]
    return session.query(NativeFinding).filter(NativeFinding.id.in_(ids)).order_by(NativeFinding.id).all()


def _chunks(ids, size):
    for start in range(0, len(ids), size):
        yield ids[start:start + size]


# -- preview ----------------------------------------------------------------------------------------------------------

def preview(kind_key, user, scope=None):
    """Preview a kind. `scope` is optional and only a kind with `supports_scope` reads it (SBOM-01 staged first apply:
    `{'project_ids': [...], 'environment_ids': [...]}`, normalised by the kind's `normalize_scope`); every other kind
    ignores it and previews everything, as before. The scope rides in the memo for the kind's own `decide` and
    `preview_metrics`, which record it on the run (`metrics_json`) for the apply, the audit row and the page."""
    kind = get_kind(kind_key)
    session = db.session
    snapshot, fingerprint = settings_snapshot(kind, session)
    scope = kind.normalize_scope(scope) if getattr(kind, 'supports_scope', False) else None
    ids = list(kind.candidates(session, snapshot, scope=scope) if scope else kind.candidates(session, snapshot))
    reasons, sample, eligible, memo = {}, [], [], ({'scope': scope} if scope else {})
    _prefetch(kind, session, ids, snapshot, memo)
    for chunk in _chunks(ids, BATCH_SIZE):
        for finding in _load_items(kind, session, chunk):
            ok, reason = _decide(kind, session, finding, snapshot, memo)
            if ok:
                eligible.append(finding.id)
                if len(sample) < PREVIEW_SAMPLE_SIZE:
                    sample.append(_sample_row(kind, finding, memo))
            else:
                reasons[reason or 'other'] = reasons.get(reason or 'other', 0) + 1
    run = RetroRun(kind=kind.key, status=PREVIEWED, settings_fingerprint=fingerprint,
                   settings_snapshot_json=json.dumps(snapshot, default=str), previewed_at=_now(),
                   previewed_by_id=str(user.id), previewed_by_email=getattr(user, 'email', None),
                   candidate_count=len(ids), eligible_count=len(eligible),
                   reasons_json=json.dumps(reasons), sample_json=json.dumps(sample, default=str),
                   metrics_json=(json.dumps(kind.preview_metrics(session, eligible, snapshot, memo), default=str)
                                 if hasattr(kind, 'preview_metrics') else None))
    session.add(run)
    session.flush()
    session.bulk_insert_mappings(RetroRunItem, [{'run_id': run.id, 'finding_id': fid, 'state': ITEM_PREVIEWED}
                                                for fid in eligible])
    session.commit()
    return run


def preview_age(run):
    return _now() - run.previewed_at


def is_fresh(run):
    return run.status == PREVIEWED and preview_age(run) <= PREVIEW_MAX_AGE


# -- claim ------------------------------------------------------------------------------------------------------------

def _reap_expired(session, kind_key):
    """A run whose lease ran out lost its worker. An apply stops as failed (its applied items stay undoable); an undo
    goes back to applied, so it can be undone again -- the items already undone are not touched twice. The counts
    stay as the last committed batch left them.

    Everything that looks at a run's status reaps its kind first: the page (which disables Preview, Apply and Undo
    while a run is active), `start_apply` and `start_undo`. Otherwise a pod that died mid-run -- a rolling deploy is
    enough -- would leave its kind busy until someone edited the database. A worker that is only slow loses nothing
    by it: its next lease renewal finds the run no longer active and stops (`LeaseLost`)."""
    now = _now()
    stale = (RetroRun.kind == kind_key) & (RetroRun.lease_expires_at < now)
    session.execute(update(RetroRun).where(stale, RetroRun.status == APPLYING)
                    .values(status=FAILED, finished_at=now, lease_expires_at=None,
                            error='The run stopped without finishing (lease expired).'))
    session.execute(update(RetroRun).where(stale, RetroRun.status == UNDOING)
                    .values(status=APPLIED, lease_expires_at=None))
    session.commit()


def _claim(session, run, from_statuses, to_status, **values):
    """Atomic UPDATE ... WHERE status IN from_statuses. A second active run of the kind breaks the partial unique index:
    that, or a lost race on this run's own status, is 'busy'. The callers have reaped the kind already."""
    try:
        result = session.execute(update(RetroRun)
                                 .where(RetroRun.id == run.id, RetroRun.status.in_(from_statuses))
                                 .values(status=to_status, lease_expires_at=_now() + LEASE, **values))
        session.commit()
    except IntegrityError:
        session.rollback()
        raise RetroRefused('busy')
    if result.rowcount != 1:
        raise RetroRefused('busy')
    session.refresh(run)


def _audit_run(action, run, user_id, detail):
    """The run's own events, under the admin who started it (loaded again: the worker thread has no current_user)."""
    user = db.session.get(User, user_id) if user_id else None
    actor = human_actor(user) if user else system_actor('Retroactive actions')
    log_action(action, 'retro_run', str(run.id), detail, actor=actor)


def kind_preview_only(kind, run):
    """Whether `run` may not be applied now: the kind's own per-run answer when it has one (SBOM-01 K13: a scoped run
    applies while the kind's switch is off), else its `preview_only`."""
    if hasattr(kind, 'preview_only_for'):
        return bool(kind.preview_only_for(run))
    return bool(getattr(kind, 'preview_only', False))


def start_apply(run_id, user, confirm_count):
    session = db.session
    run = session.get(RetroRun, run_id)
    if run is None:
        raise RetroRefused('not_found')
    kind = get_kind(run.kind)
    if kind_preview_only(kind, run):
        # A kind that may not apply now (ADV-14: its switch is off) shows its preview and nothing else.
        raise RetroRefused('preview_only')
    _reap_expired(session, run.kind)
    if run.status != PREVIEWED:
        raise RetroRefused('not_previewed')
    if preview_age(run) > PREVIEW_MAX_AGE:
        run.status = EXPIRED
        session.commit()
        raise RetroRefused('stale_preview')
    if settings_snapshot(kind, session)[1] != run.settings_fingerprint:
        run.status = EXPIRED
        session.commit()
        raise RetroRefused('settings_changed')
    try:
        typed = int(confirm_count)
    except (TypeError, ValueError):
        typed = None
    if typed != run.eligible_count:
        raise RetroRefused('count_mismatch')
    _claim(session, run, (PREVIEWED,), APPLYING, applied_at=_now(), applied_by_id=str(user.id),
           applied_by_email=getattr(user, 'email', None))
    scope = run_scope(run)
    _audit_run('retro_run_started', run, run.applied_by_id,
               f'{kind.key}: applying a preview of {run.previewed_at:%Y-%m-%d %H:%M} UTC to {run.eligible_count} '
               f'finding(s)' + (f'; scope: {kind.scope_detail(scope)}' if scope else '')
               + (f'; {kind.apply_note(run)}' if getattr(kind, 'apply_note', None) and kind.apply_note(run) else ''))
    return run


def run_scope(run):
    """The scope a run was previewed with (a kind with `supports_scope` records it in `metrics_json['scope']`), or None
    for an unscoped run and for every other kind."""
    kind = _KINDS.get(run.kind)
    if kind is None or not getattr(kind, 'supports_scope', False) or not run.metrics_json:
        return None
    return json.loads(run.metrics_json).get('scope') or None


def start_undo(run_id, user):
    session = db.session
    run = session.get(RetroRun, run_id)
    if run is None:
        raise RetroRefused('not_found')
    get_kind(run.kind)
    # A dead apply becomes failed and a dead undo applied here, so this very run can be undone now.
    _reap_expired(session, run.kind)
    if run.status not in (APPLIED, FAILED) or not undoable_count(run.id):
        raise RetroRefused('not_undoable')
    _claim(session, run, (APPLIED, FAILED), UNDOING, undone_by_id=str(user.id),
           undone_by_email=getattr(user, 'email', None))
    return run


def undoable_count(run_id):
    return db.session.query(RetroRunItem).filter_by(run_id=run_id, state=ITEM_APPLIED).count()


def undoable_counts(run_ids):
    """{run id: applied items left} for `run_ids`, in one grouped query (the page's history, instead of a count per
    run)."""
    if not run_ids:
        return {}
    left = dict(db.session.query(RetroRunItem.run_id, func.count(RetroRunItem.id))
                .filter(RetroRunItem.run_id.in_(run_ids), RetroRunItem.state == ITEM_APPLIED)
                .group_by(RetroRunItem.run_id).all())
    return {run_id: left.get(run_id, 0) for run_id in run_ids}


# -- execution --------------------------------------------------------------------------------------------------------

def _spawn(target, *args):
    threading.Thread(target=target, args=args, daemon=True, name='retro-run').start()


def _item_batches(session, run_id, state):
    """Ids of the run's items in `state`, in batches. Read once: processing moves an item out of `state`."""
    ids = [item_id for (item_id,) in session.query(RetroRunItem.id)
           .filter_by(run_id=run_id, state=state).order_by(RetroRunItem.finding_id)]
    return _chunks(ids, BATCH_SIZE)


def _locked(session, items, kind=None):
    """The batch's findings, locked in id order (one order everywhere, so two runs cannot deadlock). A kind whose items
    are not findings locks its own (`lock_items`)."""
    ids = sorted(item.finding_id for item in items)
    if kind is not None and hasattr(kind, 'lock_items'):
        return kind.lock_items(session, ids)
    rows = (session.query(NativeFinding).filter(NativeFinding.id.in_(ids))
            .order_by(NativeFinding.id).with_for_update().all())
    return {finding.id: finding for finding in rows}


#: The run column that counts each item outcome, per direction. An undo's failed item has none: it stays applied.
APPLY_COUNT_COLUMNS = {ITEM_APPLIED: 'applied_count', ITEM_SKIPPED: 'skipped_count', ITEM_FAILED: 'failed_count'}
UNDO_COUNT_COLUMNS = {ITEM_UNDONE: 'undone_count', ITEM_UNDO_SKIPPED: 'undo_skipped_count'}


def _process(app, run_id, *, job_suffix, state, active_status, handle, count_columns, finish):
    """Shared loop of apply and undo: batches, one savepoint per item, a commit and a lease renewal per batch.

    An item that raises is rolled back alone. In an apply it becomes `failed`; in an undo it stays `applied`, so a
    later undo tries it again. The renewal is conditional on the run still being `active_status`: a worker whose run
    was reaped stops instead of working beside the next one. The same UPDATE adds the batch's counts to the run
    (`count_columns`), so they commit with the batch: a run whose worker dies keeps the counts of what it committed,
    and a worker that lost its lease writes none. `finish` leaves the counts alone; `counts` is what this pass
    committed, for its report."""
    with app.app_context():
        session = db.session
        run = session.get(RetroRun, run_id)
        kind = get_kind(run.kind)
        admin_email = run.undone_by_email if job_suffix else run.applied_by_email
        ctx = RunContext(run_id=run.id, admin_email=admin_email or '', actor=system_actor(kind.system_actor_name))
        counts = {}
        try:
            with job_run(f'retro_{kind.key}{job_suffix}') as outcome:
                snapshot = json.loads(run.settings_snapshot_json or '{}')
                if hasattr(kind, 'before_run'):
                    kind.before_run(session, ctx)
                    session.commit()
                for batch in _item_batches(session, run_id, state):
                    items = session.query(RetroRunItem).filter(RetroRunItem.id.in_(batch)).all()
                    findings = _locked(session, items, kind)
                    if not job_suffix:
                        # An apply decides again: what it reads is read after the batch's locks, for the batch.
                        _prefetch(kind, session, list(findings), snapshot, ctx.memo)
                    changed, batch_counts = [], {}
                    for item in items:
                        staged_before = len(ctx.staged)
                        savepoint = session.begin_nested()
                        try:
                            result = handle(session, kind, item, findings.get(item.finding_id), snapshot, ctx)
                            if not savepoint.is_active:
                                # The kind rolled the session back: the whole batch is gone, and counting it as
                                # done would be a lie. Stop the run (fail closed); its items stay unprocessed.
                                raise BatchLost()
                            savepoint.commit()
                            if result in (ITEM_APPLIED, ITEM_UNDONE):
                                changed.append(item.finding_id)
                        except BatchLost:
                            # Before leaving job_run: its bookkeeping commits the session, and whatever the item
                            # wrote after the kind's rollback must not ride along.
                            session.rollback()
                            raise
                        except Exception:
                            del ctx.staged[staged_before:]
                            savepoint.rollback()
                            logger.exception('[RETRO] run %s: finding %s failed', run_id, item.finding_id)
                            result = ITEM_FAILED
                            if not job_suffix:
                                item.state = ITEM_FAILED
                        batch_counts[result] = batch_counts.get(result, 0) + 1
                    added = {column: getattr(RetroRun, column) + batch_counts.get(item_state, 0)
                             for item_state, column in count_columns.items()}
                    renewed = session.execute(update(RetroRun)
                                              .where(RetroRun.id == run_id, RetroRun.status == active_status)
                                              .values(lease_expires_at=_now() + LEASE, **added))
                    if renewed.rowcount != 1:
                        session.rollback()
                        raise LeaseLost()
                    session.commit()
                    for item_state, count in batch_counts.items():
                        counts[item_state] = counts.get(item_state, 0) + count
                    for entry in ctx.staged:
                        forward_audit(entry)
                    ctx.staged.clear()
                    if changed and hasattr(kind, 'after_commit'):
                        try:
                            kind.after_commit(changed)
                        except Exception:
                            logger.exception('[RETRO] run %s: after-commit work failed', run_id)
                finish(session, run, counts, outcome)
                session.commit()
        except LeaseLost:
            session.rollback()
            logger.error('[RETRO] run %s lost its lease; this worker stopped', run_id)
        except Exception:
            session.rollback()
            logger.exception('[RETRO] run %s stopped', run_id)
            run = session.get(RetroRun, run_id)
            run.status = FAILED if job_suffix == '' else APPLIED
            run.lease_expires_at = None
            run.finished_at = run.finished_at or _now()
            run.error = 'The run stopped with an error; see the application log.'
            session.commit()


def _apply_one(session, kind, item, finding, snapshot, ctx):
    ok, reason = (False, 'gone') if finding is None else _decide(kind, session, finding, snapshot, ctx.memo)
    if not ok:
        item.state, item.reason_code = ITEM_SKIPPED, reason or 'other'
        return ITEM_SKIPPED
    item.created_ref = kind.apply(session, finding, snapshot, ctx)
    item.state, item.applied_at = ITEM_APPLIED, _now()
    return ITEM_APPLIED


def _finish_apply(session, run, counts, outcome):
    # The counts are in the row already: each batch added its own with its commit. An apply starts at zero, so the
    # row's counts are this run's.
    run.status, run.finished_at, run.lease_expires_at = APPLIED, _now(), None
    outcome.report(succeeded=run.applied_count, failed=run.failed_count, skipped=run.skipped_count,
                   processed=run.applied_count + run.skipped_count + run.failed_count)
    session.commit()
    _audit_run('retro_run_finished', run, run.applied_by_id,
               f'{run.kind}: applied {run.applied_count}, skipped {run.skipped_count} (changed since the preview), '
               f'failed {run.failed_count}')


def execute_apply(app, run_id):
    _process(app, run_id, job_suffix='', state=ITEM_PREVIEWED, active_status=APPLYING, handle=_apply_one,
             count_columns=APPLY_COUNT_COLUMNS, finish=_finish_apply)


def _undo_one(session, kind, item, finding, snapshot, ctx):
    if kind.undo(session, finding, item, ctx):
        item.state, item.undone_at = ITEM_UNDONE, _now()
        return ITEM_UNDONE
    item.state = ITEM_UNDO_SKIPPED
    return ITEM_UNDO_SKIPPED


def _finish_undo(session, run, counts, outcome):
    # An item whose undo failed is still applied: the run stays undoable until none is left. The row's counts add up
    # every undo of the run (each batch added its own with its commit); `counts` is this undo's share.
    left = session.query(RetroRunItem).filter_by(run_id=run.id, state=ITEM_APPLIED).count()
    run.status, run.undone_at, run.lease_expires_at = (APPLIED if left else UNDONE), _now(), None
    failed = counts.get(ITEM_FAILED, 0)
    outcome.report(succeeded=counts.get(ITEM_UNDONE, 0), failed=failed, skipped=counts.get(ITEM_UNDO_SKIPPED, 0),
                   processed=sum(counts.values()))
    session.commit()
    _audit_run('retro_run_undone', run, run.undone_by_id,
               f'{run.kind}: undid {counts.get(ITEM_UNDONE, 0)}, skipped {counts.get(ITEM_UNDO_SKIPPED, 0)} '
               f'(changed by a person since), failed {failed}')


def execute_undo(app, run_id):
    _process(app, run_id, job_suffix='_undo', state=ITEM_APPLIED, active_status=UNDOING, handle=_undo_one,
             count_columns=UNDO_COUNT_COLUMNS, finish=_finish_undo)


def apply_in_background(app, run_id):
    _spawn(execute_apply, app, run_id)


def undo_in_background(app, run_id):
    _spawn(execute_undo, app, run_id)


# -- page -------------------------------------------------------------------------------------------------------------

def scope_options_for(kind, user):
    """What a kind with a scope offers `user` in its Project and Environment control (SELECTOR-STD-01), or None for a
    kind without one. The set is `options_for(user, 'report', with_environments=True)` (admin and sec_admin: every
    Project and Environment, which is who the page is open to; anyone else would get what they own, and the route
    refuses them before this) narrowed to the Environments that hold a current component list and the Projects of those
    (`restrict_environments`: it never adds). The page draws this object and the preview POST asks it `require_offered`."""
    if not getattr(kind, 'supports_scope', False):
        return None
    from services.scope_options_service import options_for, options_from_rows, restrict_environments
    environment_ids = kind.offerable_environment_ids(db.session)
    if not environment_ids:
        return options_from_rows('report', 'project')
    return restrict_environments(options_for(user, 'report', kind='project', with_environments=True), environment_ids)


def scope_options_for_key(kind_key, user):
    """`scope_options_for` by kind key; None for an unknown key too (the preview then refuses it as it always did)."""
    try:
        return scope_options_for(get_kind(kind_key), user)
    except RetroRefused:
        return None


def page_context(user=None):
    """One card per kind: its latest preview (with freshness and whether the settings still match) and its history.
    A run whose worker died is reaped first, so it neither shows as running nor keeps the kind busy. `user` is the
    person the scope control is built for (None: no control)."""
    cards = []
    for kind in kinds():
        _reap_expired(db.session, kind.key)
        runs = (db.session.query(RetroRun).filter_by(kind=kind.key)
                .order_by(RetroRun.previewed_at.desc(), RetroRun.id.desc()).limit(HISTORY_SIZE).all())
        # Only the newest run is "the preview": an older one left behind by a later run is never offered for apply.
        latest = runs[0] if runs and runs[0].status == PREVIEWED else None
        current = settings_snapshot(kind)[1] if latest else None
        cards.append({
            'kind': kind,
            'latest': latest,
            'latest_fresh': bool(latest and is_fresh(latest)),
            'latest_preview_only': bool(latest and kind_preview_only(kind, latest)),
            'latest_settings_match': bool(latest and current == latest.settings_fingerprint),
            'latest_reasons': json.loads(latest.reasons_json or '{}') if latest else {},
            'latest_sample': json.loads(latest.sample_json or '[]') if latest else [],
            'latest_snapshot': json.loads(latest.settings_snapshot_json or '{}') if latest else {},
            'latest_metric_lines': (kind.metric_lines(json.loads(latest.metrics_json))
                                    if latest and latest.metrics_json and hasattr(kind, 'metric_lines') else []),
            # SBOM-01 phase 3: a kind that draws its preview as tables (`metric_blocks`) instead of one bullet list.
            'latest_metric_blocks': (kind.metric_blocks(json.loads(latest.metrics_json))
                                     if latest and latest.metrics_json and hasattr(kind, 'metric_blocks') else []),
            'history': [r for r in runs if r.status not in (PREVIEWED, EXPIRED)],
            # SBOM-01 staged first apply: a kind with `supports_scope` offers a picker and names the scope of each run.
            'scope_options': scope_options_for(kind, user) if user is not None else None,
            'latest_scope': (kind.scope_label(run_scope(latest)) if latest and run_scope(latest) else None),
            'run_scopes': {r.id: kind.scope_label(run_scope(r)) for r in runs if run_scope(r)},
            'undoable': undoable_counts([r.id for r in runs if r.status in (APPLIED, FAILED)]),
            'busy': any(r.status in ACTIVE_STATUSES for r in runs),
        })
    return cards


def no_fix_card():
    """No-Fix on this page (RETRO-01 part 4, organizer decision A): not a kind -- its decision is a live registry
    answer and its check claims and commits on its own -- but its queue health, from the No-Fix page's own reader,
    and a way to its claimed "run now"."""
    from services.no_fix_auto_ra_service import get_no_fix_queue_health
    from services.setting_registry import default_of
    return {'enabled': _settings().get_bool('NO_FIX_AUTO_RA_ENABLED', default_of('NO_FIX_AUTO_RA_ENABLED')),
            'health': get_no_fix_queue_health(db.session)}
