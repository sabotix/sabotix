"""services/scan_report_jobs.py — the scan report queue: claim, generate, requeue, notify (RPT-01 part 3, K3).

A request writes a `queued` `NativeScanReport` row (`scan_report_service.enqueue`) and returns. The PDF is made here,
by the minute sweep `scan_report_jobs` (`app.py`, `services/schedule.py`), never in a request and never in a thread a
request started.

Topology: two pods x four gunicorn workers, each able to run a scheduler, and the boot lock can race.
Two sweeps running at the same moment are therefore expected, and harmless, because every step is a
conditional UPDATE whose rowcount says who won:

- `claim_report` takes one row: `queued` (and past its retry delay), or `running` with an expired lease. Exactly one
  worker gets rowcount 1; the other gets 0 and moves on.
- the result is written `WHERE lease_owner = <us> AND status = 'running'`: a worker whose lease was taken over (or
  put back by `requeue_stale`) writes nothing, and its PDF is dropped.
- `extend_lease` pushes the lease out between collect and render (RPT-01-F2), guarded by `lease_owner` and
  `status = 'running'`; a worker whose row was taken over by then renders nothing.
- `requeue_stale` puts an expired lease back to `queued`, or ends it `failed` after `SCAN_REPORT_MAX_ATTEMPTS`.
- the e-mail is claimed by bumping `notify_attempts` from the value just read, so one worker sends it. The claim
  records its time (`notify_claimed_at`, RPT-01-F1): a claim older than `SCAN_REPORT_NOTIFY_CLAIM_SECONDS` with
  nothing recorded is a worker that died mid-send, and the e-mail is due again within the attempt cap.

The states, and the only writes that change them (`transition`):

    queued  -> running          claim
    running -> running          claim of an expired lease (the worker that held it died)
    running -> ready            the lease owner's result
    running -> failed           a permanent failure, or the attempts are spent
    running -> queued           a retryable failure (after a delay), or an expired lease put back
    running -> unchanged        RPT-04: a scheduled report whose data is the same as its schedule's last ready
                                report's; no PDF is drawn, the recipients are told the previous report still holds

The limits are code constants, not settings (SET-02: nobody tunes them). Plan:
internal plan RPT-01, sections 5.3, 5.7 and 5.8.

AUD-01 part 5 (internal plan AUD-01, 4.1): an audit evidence pack (`kind='evidence_pack'`,
`format='zip'`) goes through the same claim, lease and three attempts. `process_report` collects it with
`audit_evidence_pack.collect` (through `collect_for`), builds the zip with `build_zip` (through `render(..., 'zip')`),
and seals the pack's `manifest.pdf` with the report seal (`_seal`); the zip itself is not sealed and its SHA-256 is the
row's `pdf_sha256`. A limit the pack passes (`PackTooLarge`) is a permanent failure with the narrowing hint. Its audit
rows are `audit_evidence_pack_generated` and `audit_evidence_pack_failed` (the system actor), the request's is
`audit_evidence_pack_requested` and the download's `audit_evidence_pack_downloaded`.

RPT-04 (internal plan RPT-04, 3.3): a report a schedule asked for (`schedule_id`,
`origin='scheduled'`) goes through the same claim, lease and attempts. Its result also moves the schedule (the last
ready report, the last error) in the result's own commit, and its e-mail goes to the schedule's recipients, one message
per language, or for a failure to the schedule's creator only.
"""
import gzip
import hashlib
import logging
import os
import socket
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import and_, or_, select, update

from utils.errors import LocalizedError, N_, log_internal_error

logger = logging.getLogger(__name__)

#: The job_run name of the sweep, and the audit actor of what it does.
JOB_NAME = 'scan_report_jobs'

#: Reports one sweep claims and generates, one after the other: one render at a time per process (memory, plan 8).
SCAN_REPORT_BATCH = 2
#: Ten times the render target (60 s for 1,000 rows): an expired lease means the worker died, not that it is slow.
SCAN_REPORT_LEASE_SECONDS = 600
#: Unfinished reports one person may have at once. Read by the request path (part 4), defined beside the queue.
SCAN_REPORT_MAX_PENDING_PER_USER = 3
#: RPT-01-F1: the class key of `pg_advisory_xact_lock(class, user)` that makes the pending count and the insert of one
#: person's request one step ('srpq'; two-integer keys are a space apart from one-bigint keys).
SCAN_REPORT_PENDING_LOCK_CLASS = 0x73727071
#: Claims a report gets: a failure or a lost worker after the last one ends it `failed`.
SCAN_REPORT_MAX_ATTEMPTS = 3
#: Seconds before a report whose attempt failed may be claimed again, by the attempt that failed (1st, 2nd).
SCAN_REPORT_BACKOFF_SECONDS = (60, 300)
#: A report file above this is never stored, whatever its format: a permanent failure ("narrow the scope"), not
#: retried (RPT-02: was `SCAN_REPORT_MAX_PDF_BYTES`, which stays as the old name).
SCAN_REPORT_MAX_FILE_BYTES = 25 * 1024 * 1024
SCAN_REPORT_MAX_PDF_BYTES = SCAN_REPORT_MAX_FILE_BYTES
#: RPT-06 K2: the stored data snapshot (`n_scan_report.snapshot_data`, gzip JSON) above this is not stored: the report
#: still succeeds, the row just has no snapshot (a comparison then rebuilds its state from dates).
SCAN_REPORT_MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
#: E-mails one report may cost: the first, and one retry when it failed (plan 5.8 item 5).
SCAN_REPORT_NOTIFY_MAX_ATTEMPTS = 2
#: RPT-01-F1: an e-mail claim older than this with no result recorded (no `notified_at`, no `notify_error`) belongs to
#: a worker that died between the claim and `_record_notify`; the e-mail is due again. A send takes at most
#: `MAIL_TIMEOUT_SECONDS` (30) per message and a scheduled report sends one message per language, so five minutes is
#: well past any live attempt.
SCAN_REPORT_NOTIFY_CLAIM_SECONDS = 300


class ScanReportJobError(LocalizedError):
    """A failure the sweep writes to the report (`error` in English, `error_i18n` for the page; I18N-09)."""


def _model():
    from models.native import NativeScanReport
    return NativeScanReport


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def worker_identity():
    """`<host>:<pid>:<run>` of one sweep. The run part makes two sweeps of one process two owners."""
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"[:120]


def _system_actor():
    from utils.audit import system_actor
    return system_actor(JOB_NAME)


def pending_lock_key(user_id):
    """The second key of a person's pending lock: CRC-32 of the user id as a signed 32-bit integer. Stable across
    processes and releases (Python's `hash()` is not); two people sharing a key only wait for each other."""
    value = zlib.crc32(str(user_id).encode('utf-8'))
    return value - (1 << 32) if value >= (1 << 31) else value


def pending_count(session, user_id):
    """How many of `user_id`'s reports are queued or running, counted under that person's transaction-scoped advisory
    lock (RPT-01-F1). The lock is held until the caller's transaction ends, so a second request of the same person
    (the request form or a schedule's "Run now", on any worker) counts only after the first one's insert committed or
    rolled back: two concurrent requests can no longer both pass `SCAN_REPORT_MAX_PENDING_PER_USER`. The caller must
    insert in this same transaction (`scan_report_service.enqueue` commits it) and not commit in between."""
    from sqlalchemy import text
    model = _model()
    session.execute(text('SELECT pg_advisory_xact_lock(:lock_class, :lock_key)'),
                    {'lock_class': SCAN_REPORT_PENDING_LOCK_CLASS, 'lock_key': pending_lock_key(user_id)})
    return (session.query(model.id)
            .filter(model.requested_by_id == user_id, model.status.in_(model.UNFINISHED_STATUSES))
            .count())


# --- state machine ----------------------------------------------------------------------------------------------

QUEUED, RUNNING, READY, FAILED, UNCHANGED = 'queued', 'running', 'ready', 'failed', 'unchanged'

#: Every status change the queue makes. A pair not listed here is a bug, and `transition` refuses it.
TRANSITIONS = frozenset({
    (QUEUED, RUNNING),
    (RUNNING, RUNNING),
    (RUNNING, READY),
    (RUNNING, FAILED),
    (RUNNING, QUEUED),
    (RUNNING, UNCHANGED),
})


def transition(session, report_id, from_statuses, to_status, *, where=(), values=None):
    """Move one report from one of `from_statuses` to `to_status`, only if `where` also holds. True when it moved.

    One conditional UPDATE: the rowcount is the answer, and the caller commits. Every status write of the queue comes
    through here, so the allowed moves are in one place (`TRANSITIONS`).
    """
    if isinstance(from_statuses, str):
        from_statuses = (from_statuses,)
    for source in from_statuses:
        if (source, to_status) not in TRANSITIONS:
            raise ValueError(f'scan report: {source} -> {to_status} is not a transition the queue makes')
    model = _model()
    statement = (update(model)
                 .where(model.id == report_id, model.status.in_(tuple(from_statuses)), *where)
                 .values(status=to_status, **(values or {}))
                 .execution_options(synchronize_session=False))
    return session.execute(statement).rowcount == 1


def _claimable(now):
    """A report a worker may take now. The same predicate for the candidate SELECT and the claiming UPDATE.

    A queued report's `lease_expires_at` is its retry delay after a failed attempt (NULL when it was never tried): it
    may not be claimed before then. A running report is claimable once its lease has expired.
    """
    model = _model()
    return and_(
        model.attempts < SCAN_REPORT_MAX_ATTEMPTS,
        or_(
            and_(model.status == QUEUED,
                 or_(model.lease_expires_at.is_(None), model.lease_expires_at <= now)),
            and_(model.status == RUNNING,
                 model.lease_expires_at.isnot(None), model.lease_expires_at <= now),
        ),
    )


def claim_report(session, report_id, owner, now=None, *, commit=True):
    """Take report `report_id` for `owner`: one UPDATE. True when this worker has it.

    `attempts` counts claims, so a report is generated at most `SCAN_REPORT_MAX_ATTEMPTS` times however its workers
    die. Of two workers claiming the same row, one gets rowcount 1 and the other 0: the second UPDATE waits for the
    first one's row lock, and PostgreSQL then re-checks the WHERE against the row the first one committed.
    `commit=False` leaves the transaction (and the row lock) open; the tests use it to hold one claim mid-flight.
    """
    model = _model()
    now = now or _now()
    try:
        claimed = transition(
            session, report_id, (QUEUED, RUNNING), RUNNING,
            where=(_claimable(now),),
            values={'lease_owner': owner,
                    'lease_expires_at': now + timedelta(seconds=SCAN_REPORT_LEASE_SECONDS),
                    'claimed_at': now,
                    'attempts': model.attempts + 1})
        if commit:
            session.commit()
    except Exception:
        session.rollback()
        raise
    return claimed


def extend_lease(session, report_id, owner, now=None, *, commit=True):
    """Push `owner`'s lease on a running report out by `SCAN_REPORT_LEASE_SECONDS` from `now`: one UPDATE, guarded by
    `lease_owner` and `status = 'running'`. True when the row was still ours; False when it was taken over, put back in
    the queue or finished, and nothing changed (RPT-01-F2). A worker that renders for longer than the lease calls this
    first, so that another worker does not take the expired lease and render the same report in parallel.
    """
    model = _model()
    now = now or _now()
    try:
        extended = session.execute(
            update(model)
            .where(model.id == report_id, model.status == RUNNING, model.lease_owner == owner)
            .values(lease_expires_at=now + timedelta(seconds=SCAN_REPORT_LEASE_SECONDS))
            .execution_options(synchronize_session=False)).rowcount == 1
        if commit:
            session.commit()
    except Exception:
        session.rollback()
        raise
    return extended


def requeue_stale(session, now=None):
    """Expired leases: back to `queued`, or `failed` once the attempts are spent. Returns (requeued, failed ids).

    A worker that held a lease past `SCAN_REPORT_LEASE_SECONDS` died (OOM, pod stopped); it never wrote a result.
    Each row moves by its own conditional UPDATE, so a worker that writes its result in the meantime, or another
    sweep, wins or loses cleanly.
    """
    model = _model()
    now = now or _now()
    stale = (session.query(model.id, model.attempts, model.kind)
             .filter(model.status == RUNNING, model.lease_expires_at.isnot(None), model.lease_expires_at <= now)
             .order_by(model.requested_at.asc(), model.id.asc())
             .all())
    session.rollback()  # end the read transaction; nothing was written
    requeued, failed = 0, []
    expired = (model.status == RUNNING, model.lease_expires_at.isnot(None), model.lease_expires_at <= now)
    for report_id, attempts, kind in stale:
        try:
            if (attempts or 0) >= SCAN_REPORT_MAX_ATTEMPTS:
                error = ScanReportJobError(
                    N_('The report could not be completed in %(attempts)s attempts: the worker generating it stopped '
                       'responding. Narrow the scope and request it again.'), attempts=attempts)
                moved = transition(session, report_id, RUNNING, FAILED,
                                   where=expired + (model.attempts >= SCAN_REPORT_MAX_ATTEMPTS,),
                                   values=_failure_values(error, now))
                if moved:
                    _note_failure_on_schedule(session, report_id, error)
                    _commit_with_audit(session, _failed_action(kind), report_id, str(error))
                    failed.append(report_id)
                else:
                    session.rollback()
            else:
                moved = transition(session, report_id, RUNNING, QUEUED,
                                   where=expired + (model.attempts < SCAN_REPORT_MAX_ATTEMPTS,),
                                   values={'lease_owner': None, 'lease_expires_at': None})
                session.commit()
                if moved:
                    requeued += 1
                    logger.warning('Scan report #%s: lease expired after attempt %s; queued again.',
                                   report_id, attempts)
        except Exception as exc:
            session.rollback()
            log_internal_error('SCAN_REPORT_REQUEUE', exc)
    return requeued, failed


def _failure_values(error, now):
    """`error` in English and as `{msgid, params}` (I18N-09), the attempt closed, the lease released."""
    return {'error': str(error)[:2000], 'error_i18n': error.i18n if isinstance(error, LocalizedError) else None,
            'finished_at': now, 'lease_owner': None, 'lease_expires_at': None}


def _load(session, report_id):
    """The row as the database has it now: the queue's writes are UPDATEs the identity map did not see."""
    return session.get(_model(), report_id, populate_existing=True) if report_id is not None else None


def _is_pack(kind):
    return kind == _model().KIND_EVIDENCE_PACK


def _failed_action(kind):
    """The audit action of a report that failed for good: a pack has its own (AUD-01 part 5)."""
    return 'audit_evidence_pack_failed' if _is_pack(kind) else 'scan_report_failed'


def _commit_with_audit(session, action, report_id, detail):
    """Commit the status change together with its audit row (`system_actor('scan_report_jobs')`)."""
    from utils.audit import commit_audited_transaction
    return commit_audited_transaction(action, target_type='scan_report', target_id=str(report_id),
                                      detail=detail, session=session, actor=_system_actor())


# --- generation -------------------------------------------------------------------------------------------------

def _scope_of(report, session=None):
    """The report's scope, from its row: part 2's `scope_for_report` (environment, scanner stream, run, the form's
    options with the row's own language, label, recipient and title laid over them, and the row itself, which
    supplies the document control section: number, revision, requester). `resolve_scope` alone left the row out and
    printed "Not recorded" for the number and the revision (found in the RPT-01 acceptance run)."""
    from services import scan_report_service
    return scan_report_service.scope_for_report(report, session=session)


def process_report(report_id, owner, *, session=None, clock=None):
    """Claim report `report_id` for `owner`, generate it, write the result, e-mail the requester.

    Returns what happened: 'ready', 'unchanged' (RPT-04: a scheduled report with the same data as its schedule's last
    ready report; no PDF), 'failed' (for good: a refusal, or the last attempt), 'retry' (queued again after a
    delay), 'lost' (the row is no longer ours: our result or failure is dropped) or 'not_claimed' (another worker has
    it, or it is not due).

    Not one transaction: the claim is committed first, then `collect` and `render_pdf` run with no transaction left
    open between them (they take seconds to a minute; an open one would keep locks a rolling deploy's migration waits
    for), then the result is written guarded by `lease_owner`.
    """
    from models import db
    session = session or db.session
    clock = clock or _now
    if not claim_report(session, report_id, owner, now=clock()):
        return 'not_claimed'
    report = _load(session, report_id)
    if report is None:  # nothing deletes a report (K2)
        return 'lost'
    attempts, report_no, language = report.attempts, report.report_no, report.language or 'en'
    fmt = report.format or 'pdf'
    is_pack = _is_pack(report.kind)
    failed_action = _failed_action(report.kind)     # read now: the rollbacks below expire the row
    unchanged_since = None
    signature_info = None
    try:
        from services import scan_report_service
        previous = previous_ready(session, report)
        # RPT-08: the collector follows the report's kind (an environment report keeps `collect`).
        data = scan_report_service.collect_for(_scope_of(report, session))
        session.rollback()  # end collect's read transaction before the lease UPDATE
        # RPT-01-F2: the render may outlast the lease the claim set. Extend it while it is still ours; a row that is
        # not ours any more is not rendered a second time.
        if not extend_lease(session, report_id, owner, now=clock()):
            logger.warning('Scan report #%s: the lease of %s was taken over before the render; nothing is rendered.',
                           report_id, owner)
            return 'lost'
        if is_pack:
            # AUD-01 part 5: the zip, with its manifest.pdf sealed; the data snapshot is manifest.json (plan 7), the
            # hash of it the snapshot hash. A pack is never `unchanged` (no schedule), and has no severity counts.
            pdf, signature_info, snapshot, snapshot_values = _render_pack(session, data, report_no, language, clock)
            counts = None
        else:
            snapshot = scan_report_service.snapshot_hash(data)
            counts = data.get('counts') if isinstance(data, dict) else None
        if previous is not None and _same_document(previous, report) and previous.snapshot_sha256 == snapshot \
                and not _unsealed_while_signing(previous, fmt):
            # RPT-04 K2 (a): nothing changed since the schedule's last ready report; that PDF still holds.
            unchanged_since = previous
            session.rollback()
        elif not is_pack:
            # RPT-03: a PDF is sealed when a signing key is installed (K1 a). The key is opened once, here: the
            # document control row names the certificate that signs it. A key that cannot sign fails the report for
            # good (K5 a, `SigningRefused`); Word and CSV files are never sealed.
            material, timestamper, tsa_host = _signing_for(fmt, clock)
            # The seal prints the site name and the verify address: read them here, with the other reads, so the
            # rollback below leaves no transaction open while the time stamp server is asked (review 2).
            site = scan_report_signing().report_site() if material is not None else None
            if material is not None and isinstance(data, dict) and isinstance(data.get('document'), dict):
                data['document']['seal'] = scan_report_signing().document_seal(material, tsa_host=tsa_host)
            snapshot_values = _snapshot_values(scan_report_service, data, report_no)
            session.rollback()  # end collect's read transaction before the long render
            pdf = scan_report_service.render(data, language, fmt)
            session.rollback()
            if not isinstance(pdf, (bytes, bytearray)):
                raise TypeError(f'render returned {type(pdf).__name__}, not bytes')
            # The row was expired by the rollbacks above: reading it again would open a transaction that stays idle
            # for the whole time stamp exchange, so the seal gets the three values it needs, read at the start.
            target = SimpleNamespace(format=fmt, report_no=report_no, language=language)
            pdf, signature_info = _seal(bytes(pdf), target, material, timestamper, tsa_host, clock, site=site)
            if len(pdf) > SCAN_REPORT_MAX_FILE_BYTES:
                mb = 1024 * 1024
                raise ScanReportJobError(
                    N_('The PDF is %(size)s MB, above the %(limit)s MB limit. Narrow the scope and request it '
                       'again.') if fmt == 'pdf' else
                    N_('The report file is %(size)s MB, above the %(limit)s MB limit. Narrow the scope and request '
                       'it again.'),
                    size=f'{len(pdf) / mb:.1f}', limit=SCAN_REPORT_MAX_FILE_BYTES // mb)
    except LocalizedError as refusal:
        # A deliberate refusal (the PDF is too large; part 2 refusing the scope): the same request fails the same way
        # again, so it is not retried.
        session.rollback()
        return _write_failure(session, report_id, report_no, owner, refusal, attempts=attempts, permanent=True,
                              now=clock(), action=failed_action)
    except SealFailed as exc:
        session.rollback()
        error = ScanReportJobError(N_('The report could not be sealed (reference %(reference)s).'),
                                   reference=exc.reference)
        return _write_failure(session, report_id, report_no, owner, error, attempts=attempts,
                              permanent=attempts >= SCAN_REPORT_MAX_ATTEMPTS, now=clock(),
                              action=failed_action)
    except Exception as exc:
        session.rollback()
        # The exception's text is for the log (SEC-10): the row gets a reference to it.
        reference = log_internal_error('SCAN_REPORT_GENERATE', exc)
        error = ScanReportJobError(N_('The report could not be generated (reference %(reference)s).'),
                                   reference=reference)
        return _write_failure(session, report_id, report_no, owner, error, attempts=attempts,
                              permanent=attempts >= SCAN_REPORT_MAX_ATTEMPTS, now=clock(),
                              action=failed_action)

    if unchanged_since is not None:
        return _write_unchanged(session, report_id, report_no, owner, snapshot, counts, unchanged_since, now=clock())

    finished = clock()
    pdf_sha256 = hashlib.sha256(pdf).hexdigest()
    model = _model()
    try:
        written = transition(
            session, report_id, RUNNING, READY,
            where=(model.lease_owner == owner,),
            values={'pdf_data': pdf, 'pdf_sha256': pdf_sha256, 'size_bytes': len(pdf),
                    'signature_info': signature_info,
                    'snapshot_sha256': snapshot, 'counts': counts, **snapshot_values,
                    'generated_at': finished, 'finished_at': finished,
                    'error': None, 'error_i18n': None,
                    'lease_owner': None, 'lease_expires_at': None})
        if not written:
            session.rollback()
            logger.warning('Scan report #%s: the lease of %s was taken over; its result is dropped.',
                           report_id, owner)
            return 'lost'
        _note_ready_on_schedule(session, report_id)
        _commit_with_audit(session, 'audit_evidence_pack_generated' if is_pack else 'scan_report_generated', report_id,
                           f'{report_no}: {len(pdf)} bytes, sha256 {pdf_sha256}'
                           + ('' if fmt == 'pdf' else f', {fmt}')
                           + (', manifest.pdf' + _seal_note(signature_info) if is_pack else '')
                           + (_seal_note(signature_info) if fmt == 'pdf' else '')
                           + ('' if snapshot_values['snapshot_data'] is not None else ', data snapshot not stored'))
    except Exception as exc:
        session.rollback()
        log_internal_error('SCAN_REPORT_WRITE', exc)
        # Still ours and `running`: its lease expires and the sweep puts it back, or ends it.
        return 'lost'

    notify(_load(session, report_id), session=session, now=clock())
    return READY


# --- RPT-03: the electronic seal ---------------------------------------------------------------------------------

class SealFailed(Exception):
    """The seal could not be made for a reason that is not the key's (pyHanko, the PDF): logged under `reference`,
    and the attempt is retried like any other failure."""

    def __init__(self, reference):
        super().__init__(reference)
        self.reference = reference


def scan_report_signing():
    from services import scan_report_signing as module
    return module


def _signing_for(fmt, now):
    """(material, timestamper, tsa host) for a report of `fmt`: (None, None, None) unless it is a PDF and a key is
    installed (`now` is the queue's clock, read only then). `SigningRefused` when the key cannot sign (a permanent failure with its reason)."""
    if fmt != 'pdf':
        return None, None, None
    signing = scan_report_signing()
    if not signing.is_configured():
        return None, None, None
    material = signing.material_for_queue(now=now())
    if material is None:
        return None, None, None
    timestamper, tsa_host = signing.configured_timestamper()
    return material, timestamper, tsa_host


def _seal(pdf, report, material, timestamper, tsa_host, now, site=None):
    """(bytes, signature_info): the PDF sealed when `material` is set, after the render and before the size check
    and the file hash, so both are the sealed file's. pyHanko's text goes to the log under a reference."""
    if material is None:
        return pdf, None
    try:
        return scan_report_signing().seal_report(pdf, report=report, material=material, now=now(),
                                                 timestamper=timestamper, tsa_host=tsa_host, site=site)
    except LocalizedError:
        raise
    except Exception as exc:
        raise SealFailed(log_internal_error('SCAN_REPORT_SIGN', exc)) from None


def _seal_note(signature_info):
    """The audit detail's words for a PDF's seal: never the key, the first 16 hex of the certificate fingerprint."""
    if not signature_info:
        return ', not sealed'
    note = f", sealed {str(signature_info.get('fingerprint_sha256') or '')[:16]}"
    tsa = signature_info.get('tsa') or 'none'
    if tsa == 'ok':
        note += ', timestamped'
    elif tsa.startswith('failed'):
        note += f', time stamp {tsa}'
    return note


def _signing_expiry_warning(outcome):
    """Once per sweep: a WARNING when the installed certificate expires within `SIGNING_CERT_WARN_DAYS` (or has),
    and a warning on the run's outcome. Reads the open summary only; never fails the sweep."""
    try:
        signing = scan_report_signing()
        status = signing.warn_days_left()
    except Exception as exc:
        log_internal_error('SCAN_REPORT_SIGN', exc)
        return None
    if status is None:
        return None
    info = status.get('info') or {}
    message = (f"The scan report signing certificate {str(info.get('fingerprint_sha256') or '')[:16]} "
               f"expires {info.get('not_after')}" + (' (expired: PDF reports fail until a key is installed)'
                                                      if status['state'] == 'expired' else '') + '.')
    logger.warning('[SCAN_REPORT_SIGN] %s', message)
    if outcome is not None and hasattr(outcome, 'warn'):
        outcome.warn(message)
    return status


def _render_pack(session, data, report_no, language, clock):
    """`(zip bytes, manifest seal, snapshot hash, snapshot values)` of an audit evidence pack (AUD-01 part 5).

    The zip is built in memory by `scan_report_service.render(data, language, 'zip')`; its `manifest.pdf` is drawn there
    and handed to `seal`, which is this queue's `_seal` (RPT-03) with the key opened once, here: the same K5 (a) refusal
    of a key that cannot sign, the same B-B when a time stamp cannot be had (K6 a), the same rule that nothing reads the
    database while the time stamp server is asked (everything the seal prints is read first, then the rollback). The
    zip is not sealed (PAdES is a PDF's); `signature_info` is the manifest's seal, marked `file: manifest.pdf`.
    The data snapshot of a pack is its `manifest.json` (plan 7), and its hash the snapshot hash."""
    from services import audit_evidence_pack, scan_report_service
    material, timestamper, tsa_host = _signing_for('pdf', clock)
    site = scan_report_signing().report_site()
    data['document']['generated_at'] = clock()
    session.rollback()  # end collect's read transaction before the build
    target = SimpleNamespace(format='pdf', report_no=report_no, language=language)
    sealed = {}

    def seal(pdf):
        pdf, info = _seal(bytes(pdf), target, material, timestamper, tsa_host, clock, site=site)
        sealed['info'] = info
        return pdf

    archive = scan_report_service.render(data, language, 'zip', seal=seal if material is not None else None,
                                         site_name=site[0])
    if not isinstance(archive, (bytes, bytearray)):
        raise TypeError(f'render returned {type(archive).__name__}, not bytes')
    manifest_bytes = audit_evidence_pack.manifest_json_of(bytes(archive))
    compressed = gzip.compress(manifest_bytes, mtime=0)
    values = ({'snapshot_data': compressed, 'snapshot_schema': None} if len(compressed) <= SCAN_REPORT_MAX_SNAPSHOT_BYTES
              else {'snapshot_data': None, 'snapshot_schema': None})
    info = dict(sealed['info'], file='manifest.pdf') if sealed.get('info') else None
    return bytes(archive), info, hashlib.sha256(manifest_bytes).hexdigest(), values


def _snapshot_values(service, data, report_no):
    """The `snapshot_data` / `snapshot_schema` values for the result write: the exact data the PDF and the snapshot
    hash were made from (`canonical_snapshot`, `document` included), gzipped. Over `SCAN_REPORT_MAX_SNAPSHOT_BYTES`
    nothing is stored (both None) and the log says so: the report itself still succeeds."""
    compressed = gzip.compress(service.canonical_snapshot(data, with_document=True), mtime=0)
    if len(compressed) > SCAN_REPORT_MAX_SNAPSHOT_BYTES:
        logger.warning('Scan report %s: the data snapshot is %d bytes compressed, above the %d limit; it is not stored.',
                       report_no, len(compressed), SCAN_REPORT_MAX_SNAPSHOT_BYTES)
        return {'snapshot_data': None, 'snapshot_schema': None}
    return {'snapshot_data': compressed, 'snapshot_schema': data.get('schema')}


def _write_failure(session, report_id, report_no, owner, error, *, attempts, permanent, now,
                   action='scan_report_failed'):
    """Record a failed attempt: `failed` when permanent, else `queued` until its retry delay has passed. `action` is
    the audit action of a permanent failure (`audit_evidence_pack_failed` for a pack)."""
    model = _model()
    values = _failure_values(error, now)
    if permanent:
        target = FAILED
    else:
        target = QUEUED
        delay = SCAN_REPORT_BACKOFF_SECONDS[min(max(attempts - 1, 0), len(SCAN_REPORT_BACKOFF_SECONDS) - 1)]
        values.update(finished_at=None, lease_expires_at=now + timedelta(seconds=delay))
    try:
        moved = transition(session, report_id, RUNNING, target, where=(model.lease_owner == owner,), values=values)
        if not moved:
            session.rollback()
            logger.warning('Scan report #%s: the lease of %s was taken over; its failure is not recorded.',
                           report_id, owner)
            return 'lost'
        if permanent:
            _note_failure_on_schedule(session, report_id, error)
            _commit_with_audit(session, action, report_id, f'{report_no}: {values["error"]}')
        else:
            session.commit()
    except Exception as exc:
        session.rollback()
        log_internal_error('SCAN_REPORT_WRITE', exc)
        return 'lost'
    if not permanent:
        logger.warning('Scan report #%s: attempt %s failed; queued again.', report_id, attempts)
        return 'retry'
    notify(_load(session, report_id), session=session, now=now)
    return FAILED


# --- RPT-04: a scheduled report and its schedule ----------------------------------------------------------------

def previous_ready(session, report, *, with_file=True):
    """The report a scheduled `report` is compared with, and whose PDF an `unchanged` one points to: the latest
    `ready` report of the same schedule requested before it that still holds its file. None for a manual report or a
    schedule's first.

    Read from the report rows, not from `schedule.last_report_id`. The comparison stores the report it used on the
    `unchanged` row (`baseline_report_id`, review 086 R4), and the e-mail and the page read that (`compared_report`):
    asked again later, this function can name another report (a Run now report with a lower id that finished since).

    RPT-02 part 3: a report whose file the retention job removed (`pruned_at`) is skipped. Otherwise a schedule whose
    data never changes would stay `unchanged` against a file nobody can download any more; with the skip, the first
    run after the removal draws a new PDF. `with_file=False` is for the page of an `unchanged` report only: it names
    the report that held when it was made, even if that file has been removed since (the page says so).
    """
    schedule_id = getattr(report, 'schedule_id', None)
    if report is None or schedule_id is None:
        return None
    if (getattr(report, 'kind', None) or 'environment') != 'environment':
        return None      # RPT-08: a project or portfolio report, and (RPT-06) a comparison, never is `unchanged`
    model = _model()
    query = session.query(model).filter(model.schedule_id == schedule_id, model.status == READY, model.id < report.id)
    if with_file:
        query = query.filter(model.pruned_at.is_(None))
    return query.order_by(model.id.desc()).first()


def compared_report(session, report):
    """The report an `unchanged` scheduled report was compared with, as stored when it was made
    (`baseline_report_id`; for an environment report it is never a comparison's baseline). A row made before that
    was stored falls back to `previous_ready(..., with_file=False)`. None when there is none (or it was deleted)."""
    if report is None:
        return None
    if getattr(report, 'baseline_report_id', None) is not None:
        return session.get(_model(), report.baseline_report_id)
    return previous_ready(session, report, with_file=False)


def _same_document(previous, report):
    """Whether the previous PDF is the document this report would be: the snapshot hash leaves out the document
    section, so the language, the classification, the recipient's name and the title are compared here."""
    return all(getattr(previous, column) == getattr(report, column)
               for column in ('language', 'classification', 'prepared_for', 'title', 'scan_tool_id', 'format'))


def _unsealed_while_signing(previous, fmt):
    """Whether the previous ready PDF is one this run would have sealed and is not (RPT-03 review 11): signing is on
    now and that report carries no `signature_info`, so it was made before the key was installed. Recipients are not
    pointed at an unsealed file for as long as the data stays the same; the run renders and seals a new one. A
    previous report that is sealed stays valid whatever has become of the key since (it was valid when it was sealed),
    and a Word or CSV file is never sealed."""
    return fmt == 'pdf' and getattr(previous, 'signature_info', None) is None \
        and scan_report_signing().is_configured()


def _this_schedule(report_id):
    """The schedule of report `report_id` as a scalar subquery (NULL for a manual report: nothing matches)."""
    model = _model()
    return select(model.schedule_id).where(model.id == report_id).scalar_subquery()


def _schedule_update(session, report_id, *conditions, **values):
    """UPDATE the schedule of report `report_id` (none for a manual report) in the caller's transaction. Its edit
    trail (`updated_at`) is kept: the queue is not a person editing the schedule."""
    from models.native import NativeScanReportSchedule as schedule
    session.execute(update(schedule)
                    .where(schedule.id == _this_schedule(report_id), *conditions)
                    .values(updated_at=schedule.updated_at, **values)
                    .execution_options(synchronize_session=False))


def _note_ready_on_schedule(session, report_id):
    """A ready scheduled report is its schedule's last ready report (the next one is compared with it) and clears its
    last error. Never moves back to an older report that happened to finish later."""
    from models.native import NativeScanReportSchedule as schedule
    _schedule_update(session, report_id,
                     or_(schedule.last_report_id.is_(None), schedule.last_report_id < report_id),
                     last_report_id=report_id, last_error=None, last_error_i18n=None)


def _note_failure_on_schedule(session, report_id, error):
    """A scheduled report that failed for good leaves its reason on the schedule's page (K4 a)."""
    _schedule_update(session, report_id, last_error=str(error)[:2000],
                     last_error_i18n=error.i18n if isinstance(error, LocalizedError) else None)


def _write_unchanged(session, report_id, report_no, owner, snapshot, counts, previous, *, now):
    """Record `running -> unchanged` (the lease owner only): the snapshot hash and the counts, no PDF. The schedule's
    last ready report stays the previous one; its last error is cleared. Then the recipients are told."""
    model = _model()
    previous_no = previous.report_no
    try:
        written = transition(
            session, report_id, RUNNING, UNCHANGED,
            where=(model.lease_owner == owner,),
            values={'snapshot_sha256': snapshot, 'counts': counts, 'pdf_data': None, 'pdf_sha256': None,
                    'size_bytes': None, 'finished_at': now, 'error': None, 'error_i18n': None,
                    'lease_owner': None, 'lease_expires_at': None,
                    # Review 086 R4: the report this one was compared with, which its e-mail and page name.
                    'baseline_report_id': previous.id})
        if not written:
            session.rollback()
            logger.warning('Scan report #%s: the lease of %s was taken over; its result is dropped.',
                           report_id, owner)
            return 'lost'
        _schedule_update(session, report_id, last_error=None, last_error_i18n=None)
        _commit_with_audit(session, 'scan_report_unchanged', report_id,
                           f'{report_no}: same snapshot as {previous_no}, no PDF drawn')
    except Exception as exc:
        session.rollback()
        log_internal_error('SCAN_REPORT_WRITE', exc)
        return 'lost'
    notify(_load(session, report_id), session=session, now=now)
    return UNCHANGED


# --- e-mail -----------------------------------------------------------------------------------------------------

def _notify_due(now):
    """A finished report whose e-mail is owed at `now`: never tried; tried and failed (`notify_error` says so); or
    claimed more than `SCAN_REPORT_NOTIFY_CLAIM_SECONDS` ago with nothing recorded (the claiming worker died
    mid-send, RPT-01-F1). The last two only while attempts are left (`SCAN_REPORT_NOTIFY_MAX_ATTEMPTS`).

    A try in flight has bumped `notify_attempts`, stamped `notify_claimed_at` and written no `notify_error` yet, so
    it is not due again until its claim is that old. A claim made before migration 220 has no time and is never
    taken over: whether it is still in flight cannot be told.
    """
    model = _model()
    abandoned = now - timedelta(seconds=SCAN_REPORT_NOTIFY_CLAIM_SECONDS)
    return and_(
        model.status.in_((READY, FAILED, UNCHANGED)),
        model.notified_at.is_(None),
        or_(model.notify_attempts == 0,
            and_(model.notify_attempts < SCAN_REPORT_NOTIFY_MAX_ATTEMPTS,
                 or_(model.notify_error.isnot(None),
                     and_(model.notify_claimed_at.isnot(None), model.notify_claimed_at <= abandoned)))),
    )


def notify(report, *, session=None, now=None):
    """E-mail the requester that `report` is ready or failed: a link to its page, never the PDF (K3). A scheduled
    report (RPT-04) goes to its schedule's recipients instead (`_notify_scheduled`).

    Claimed first (`notify_attempts` moves from the value read, in one UPDATE that also stamps `notify_claimed_at`), so
    one worker sends it; a claim whose worker died is due again after `SCAN_REPORT_NOTIFY_CLAIM_SECONDS`. Returns True
    when it went (or was suppressed outside production), False when it did not, None when it was not this call's to
    send (already sent, in flight elsewhere, or out of attempts). The report keeps its status either way; a failed
    send is tried once more by the next sweep, then `notify_error` stays for the page.
    """
    from models import db
    session = session or db.session
    model = _model()
    if report is None:
        return None
    now = now or _now()
    seen = report.notify_attempts or 0
    try:
        claimed = session.execute(
            update(model)
            .where(model.id == report.id, model.notify_attempts == seen, _notify_due(now))
            # Review 086 R5: the previous try's error goes with the claim, or the try in flight would already count as
            # due (`notify_error IS NOT NULL`) for a second worker whenever attempts are left.
            .values(notify_attempts=seen + 1, notify_claimed_at=now, notify_error=None)
            .execution_options(synchronize_session=False)).rowcount == 1
        session.commit()
    except Exception as exc:
        session.rollback()
        log_internal_error('SCAN_REPORT_NOTIFY', exc)
        return None
    if not claimed:
        return None
    report = _load(session, report.id)
    if report.origin == model.ORIGIN_SCHEDULED:
        return _notify_scheduled(session, report, now)

    recipient = getattr(report.requested_by, 'email', None) if report.requested_by_id else None
    if recipient and getattr(report.requested_by, 'role', None) == 'deactivated':
        # Review 086 R1: a person deactivated after the request gets no report e-mail.
        return _record_notify(session, report, sent=False, now=now,
                              error='The requester is deactivated; nothing was sent.', final=True)
    if not recipient:
        # Nobody to tell (the user was removed, or has no address); a retry changes nothing.
        return _record_notify(session, report, sent=False, now=now,
                              error='The requester has no e-mail address; nothing was sent.', final=True)
    try:
        from services import email_service
        sent = email_service.send_scan_report_ready(report, report.status == READY) is True
    except Exception as exc:
        log_internal_error('SCAN_REPORT_NOTIFY', exc)
        sent = False
    return _record_notify(session, report, sent=sent, now=now,
                          error=None if sent else 'The e-mail could not be sent; the report page has the result.')


def _notify_scheduled(session, report, now):
    """RPT-04: the e-mail of a scheduled report, after `notify` claimed it.

    Ready or unchanged: the schedule's recipients (`scan_report_schedule_service.recipients`, read now, so a grant or
    an opt-out changed since counts), one message per language (I18N-07); unchanged links the previous report, whose
    PDF still holds (K2 a). Failed: the schedule's creator only (K4 a). Nobody to send to is final, and a ready or
    unchanged report says so on the schedule. The addresses a sent e-mail went to are kept on the report.
    """
    from models.native import NativeScanReportSchedule
    from services import scan_report_schedule_service as schedules
    schedule = session.get(NativeScanReportSchedule, report.schedule_id) if report.schedule_id else None
    if schedule is None:
        return _record_notify(session, report, sent=False, now=now, final=True,
                              error='The schedule of this report was deleted; nothing was sent.')
    if report.status == FAILED:
        kind = 'failed'
        creator = schedules.creator_email(session, schedule)
        emails = [creator] if creator else []
    else:
        kind = UNCHANGED if report.status == UNCHANGED else READY
        emails = list(schedules.recipients(session, schedule)['emails'])
    if not emails:
        if kind != 'failed':   # a failure has already left its own reason on the schedule
            reason = ScanReportJobError(N_('The scheduled report was made, but nobody receives it: the project has '
                                           'no owner with an e-mail address who receives reports.'))
            _schedule_update(session, report.id, last_error=str(reason), last_error_i18n=reason.i18n)
        return _record_notify(session, report, sent=False, now=now, final=True,
                              error='The schedule has no recipient for this e-mail; nothing was sent.')
    previous = compared_report(session, report) if kind == UNCHANGED else None
    try:
        from services import email_service
        sent = email_service.send_scheduled_scan_report(report, emails, kind, previous=previous) is True
    except Exception as exc:
        log_internal_error('SCAN_REPORT_NOTIFY', exc)
        sent = False
    return _record_notify(session, report, sent=sent, now=now, recipients=emails,
                          error=None if sent else 'The e-mail could not be sent; the report page has the result.')


def _record_notify(session, report, *, sent, now, error=None, final=False, recipients=None):
    model = _model()
    values = {'notified_at': now, 'notify_error': None} if sent else {'notify_error': error}
    if sent and recipients is not None:
        values['recipients'] = list(recipients)
    if final:
        values['notify_attempts'] = SCAN_REPORT_NOTIFY_MAX_ATTEMPTS
    report_id, report_no, status = report.id, report.report_no, report.status
    if recipients is None:
        went_to = 'the requester'
    else:
        went_to = f'{len(recipients)} recipient' + ('' if len(recipients) == 1 else 's')
    try:
        session.execute(update(model).where(model.id == report_id).values(**values)
                        .execution_options(synchronize_session=False))
        if sent:
            _commit_with_audit(session, 'scan_report_notified', report_id,
                               f'{report_no}: the {status} e-mail went to {went_to}')
        else:
            session.commit()
    except Exception as exc:
        session.rollback()
        log_internal_error('SCAN_REPORT_NOTIFY', exc)
        return False
    return sent


# --- the sweep --------------------------------------------------------------------------------------------------

def has_work(session, now=None):
    """Whether a sweep has anything to do: a claimable report, an expired lease, or an e-mail owed.

    One cheap read before `job_run`, so an idle minute records no Job Health run (`scan_report_jobs` is in
    CONDITIONAL_JOBS).
    """
    model = _model()
    now = now or _now()
    found = (session.query(model.id)
             .filter(or_(_claimable(now),
                         and_(model.status == RUNNING, model.lease_expires_at.isnot(None),
                              model.lease_expires_at <= now),
                         _notify_due(now)))
             .first())
    session.rollback()
    return found is not None


def run_sweep(session=None, *, outcome=None, clock=None, owner=None):
    """One minute of the queue: expired leases, then at most `SCAN_REPORT_BATCH` reports one after the other, then the
    e-mails still owed. Returns the counts, and reports them on `outcome` (a `job_run` JobOutcome):
    succeeded = reports made ready (or unchanged), failed = attempts that failed (for good or to retry),
    skipped = expired leases put back in the queue, processed = reports claimed.
    """
    from models import db
    session = session or db.session
    clock = clock or _now
    model = _model()
    owner = owner or worker_identity()
    stats = {'claimed': 0, 'ready': 0, 'unchanged': 0, 'failed': 0, 'retry': 0, 'lost': 0, 'requeued': 0,
             'notified': 0, 'notify_failed': 0}

    _signing_expiry_warning(outcome)
    requeued, stale_failed = requeue_stale(session, now=clock())
    stats['requeued'], stats['failed'] = requeued, len(stale_failed)
    for report_id in stale_failed:
        _count_notify(stats, notify(_load(session, report_id), session=session, now=clock()))

    tried = set()
    while stats['claimed'] < SCAN_REPORT_BATCH:
        conditions = [_claimable(clock())]
        if tried:
            conditions.append(model.id.notin_(tried))
        candidates = [report_id for (report_id,) in (
            session.query(model.id).filter(*conditions)
            .order_by(model.requested_at.asc(), model.id.asc())
            .limit(SCAN_REPORT_BATCH).all())]
        session.rollback()
        if not candidates:
            break
        for report_id in candidates:
            if stats['claimed'] >= SCAN_REPORT_BATCH:
                break
            tried.add(report_id)
            result = process_report(report_id, owner, session=session, clock=clock)
            if result == 'not_claimed':
                continue  # another worker took it first
            stats['claimed'] += 1
            stats[{READY: 'ready', UNCHANGED: 'unchanged', FAILED: 'failed', 'retry': 'retry'}.get(result, 'lost')] += 1

    # The e-mails a failed send still owes (its one retry), and any a dead worker never sent (its claim is stale).
    owed = [report_id for (report_id,) in (
        session.query(model.id).filter(_notify_due(clock()))
        .order_by(model.finished_at.asc(), model.id.asc())
        .limit(SCAN_REPORT_BATCH).all())]
    session.rollback()
    for report_id in owed:
        _count_notify(stats, notify(_load(session, report_id), session=session, now=clock()))

    stats['remaining'] = session.query(model.id).filter(model.status.in_((QUEUED, RUNNING))).count()
    session.rollback()
    if outcome is not None:
        outcome.report(succeeded=stats['ready'] + stats['unchanged'], failed=stats['failed'] + stats['retry'],
                       skipped=stats['requeued'], processed=stats['claimed'])
    logger.info('Scan report sweep: claimed %(claimed)s (%(ready)s ready, %(unchanged)s unchanged, %(failed)s failed, '
                '%(retry)s to retry, '
                '%(lost)s lost), %(requeued)s expired leases requeued, %(notified)s e-mails sent '
                '(%(notify_failed)s failed); %(remaining)s still queued or running.', stats)
    return stats


def _count_notify(stats, sent):
    if sent is not None:
        stats['notified' if sent else 'notify_failed'] += 1
