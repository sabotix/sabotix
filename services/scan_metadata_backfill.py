"""RPT-02 part 4 (K9 a): scan metadata for old manual scan imports, read afterwards from their stored receipts.

`n_test_import.scan_metadata` came with migration 215 (0.8.5); imports made before it have none, and the scan report
prints "Not recorded" for their scan details. A manual scan keeps the scanner's report it received
(`manual_scan_report.artifact_data`) for `MANUAL_SCAN_REPORT_RETENTION_DAYS` (30) after its job ends, so for those
imports the same parser can read the metadata again. CI uploads keep no file, and nothing is read for them.

What this touches, and only this: `n_test_import.scan_metadata` of an import whose value is SQL NULL, through one
conditional UPDATE per import (`fill`). The receipt is read through the parser's `describe_report`, the check that
runs before a parse; `parse` is never called, so no finding, hash, observation, state or close decision is read or
written. Two schedulers that both got here (the day's claim makes that rare) write each import once: the second
UPDATE matches no row.

The document is exactly what the parser's `describe_report` gives in `coverage['scan_meta']`, capped as the import
caps it, plus the markers in `scan_meta.BACKFILL_MARKERS` (source, time, result). An import the parser reads nothing
from, cannot recognise, or raises on is marked too, so it leaves the candidates and the job ends: nothing is retried
forever, and nothing is guessed. The candidates disappear by themselves as the receipts are pruned (about 2026-11-07
for the last import before migration 215); the job then finds nothing and records nothing.

Plan: internal plan RPT-02, section 3.2 and part 4.
"""
import logging
import time
from io import BytesIO

from sqlalchemy import update as sql_update
from sqlalchemy.exc import SQLAlchemyError

from models import db
from models.manual_scan import ManualScanReport, ManualScanTask
from models.native import NativeTestImport
from services.parsers import scan_meta

logger = logging.getLogger(__name__)

#: The `job_run` name, the day's claim and the audit actor.
JOB_NAME = 'scan_metadata_backfill'
#: The audit action of a run that wrote something.
AUDIT_ACTION = 'scan_metadata_backfilled'
#: `backfill_source`: the stored manual scan receipt.
SOURCE_MANUAL_SCAN_ARTIFACT = 'manual_scan_artifact'

#: Receipts read per query; a run reads batch after batch until none is left or the time budget is spent.
SCAN_METADATA_BACKFILL_BATCH = 50
#: A run starts no new receipt after this many seconds (a large report is read whole by `describe_report`).
SCAN_METADATA_BACKFILL_MAX_SECONDS = 120

RESULT_READ = scan_meta.BACKFILL_READ
RESULT_EMPTY = 'empty'
RESULT_UNREADABLE = 'unreadable'
RESULT_ERROR = 'error'


def _candidates(session):
    """The receipts whose import may be filled: a scanner report (not an SBOM) that was imported, still holds its
    file, and whose import's `scan_metadata` is SQL NULL."""
    return (session.query(ManualScanReport.id, ManualScanReport.result_test_import_id, ManualScanTask.scanner,
                          ManualScanReport.filename)
            .join(ManualScanTask, ManualScanTask.id == ManualScanReport.task_id)
            .join(NativeTestImport, NativeTestImport.id == ManualScanReport.result_test_import_id)
            .filter(ManualScanReport.result_test_import_id.isnot(None),
                    ManualScanReport.artifact_data.isnot(None),
                    ManualScanReport.report_kind != 'sbom',
                    ManualScanReport.status == ManualScanReport.STATUS_IMPORTED,
                    NativeTestImport.scan_metadata.is_(None)))


def has_work(session=None):
    """Whether any import is left to fill: the cheap check before the day's claim, so an empty day records nothing."""
    s = session if session is not None else db.session
    return bool(s.query(_candidates(s).exists()).scalar())


def candidates(session, *, limit=SCAN_METADATA_BACKFILL_BATCH, skip_import_ids=()):
    """[(receipt id, import id, scanner, file name)], in import id order; imports in `skip_import_ids` left out."""
    query = _candidates(session)
    if skip_import_ids:
        query = query.filter(ManualScanReport.result_test_import_id.notin_(list(skip_import_ids)))
    return query.order_by(ManualScanReport.result_test_import_id, ManualScanReport.id).limit(limit).all()


def read_metadata(session, scanner, artifact_text, filename):
    """(`scan_meta` document or None, result) of one receipt, as the import would have read it.

    Only `describe_report`; the parser is the one the callback imported with (`import_scan_type`). The severity word
    tally is suspended as `parse_report` suspends it around this call. Raises what the parser raises.
    """
    from services.manual_scan_service import import_scan_type
    from services.parsers import get_parser
    from services.parsers.severity_words import not_collected
    parser = get_parser(import_scan_type(scanner), session)
    payload = BytesIO((artifact_text or '').encode('utf-8'))
    with not_collected():
        format_valid, _complete, _diagnostics, coverage = parser.describe_report(
            payload, filename or f'{scanner.lower()}-report.json')
    meta = scan_meta.cap((coverage or {}).get('scan_meta'))
    if meta:
        return meta, RESULT_READ
    return None, (RESULT_UNREADABLE if format_valid is False else RESULT_EMPTY)


def document(meta, result, read_at, error_ref=None):
    """What is stored: the parser's keys (when it read any) and the markers."""
    stored = dict(meta or {})
    stored[scan_meta.BACKFILL_SOURCE] = SOURCE_MANUAL_SCAN_ARTIFACT
    stored[scan_meta.BACKFILLED_AT] = read_at
    stored[scan_meta.BACKFILL_RESULT] = result
    if error_ref:
        stored[scan_meta.BACKFILL_ERROR_REF] = error_ref
    return stored


def fill(session, import_id, stored):
    """Write `stored` into the import when its `scan_metadata` is still SQL NULL; whether this call wrote it.

    The statement is `UPDATE n_test_import SET scan_metadata = :stored WHERE id = :id AND scan_metadata IS NULL`, in a
    savepoint; the caller commits. False: someone else filled it first (another scheduler, or an import of the same
    run), and nothing changed.
    """
    statement = (sql_update(NativeTestImport)
                 .where(NativeTestImport.id == import_id, NativeTestImport.scan_metadata.is_(None))
                 .values(scan_metadata=stored)
                 .execution_options(synchronize_session=False))
    with session.begin_nested():
        written = session.execute(statement).rowcount
    return written == 1


def run(session=None, *, batch=SCAN_METADATA_BACKFILL_BATCH, max_seconds=SCAN_METADATA_BACKFILL_MAX_SECONDS,
        now=None, outcome=None, clock=time.monotonic):
    """Fill what can be filled, receipt by receipt, each in its own transaction. Returns the counts.

    `read`, `empty`, `unreadable`, `error`: imports written with that result; `already`: an UPDATE that matched no
    row; `write_failed`: an UPDATE that raised (the import stays a candidate for the next day; this run does not
    take it again). `first_import` / `last_import`: the lowest and highest import id written.
    """
    from services.job_claim_service import utc_now
    from utils.errors import log_internal_error
    s = session if session is not None else db.session
    read_at = scan_meta.iso_utc(now or utc_now())
    counts = {RESULT_READ: 0, RESULT_EMPTY: 0, RESULT_UNREADABLE: 0, RESULT_ERROR: 0, 'already': 0,
              'write_failed': 0, 'first_import': None, 'last_import': None}
    started, seen, out_of_time = clock(), set(), False
    while not out_of_time:
        rows = candidates(s, limit=batch, skip_import_ids=seen)
        s.rollback()                     # no read transaction is held while a file is read
        if not rows:
            break
        for receipt_id, import_id, scanner, filename in rows:
            if import_id in seen:
                continue                 # two receipts of one import: the first decides
            if seen and clock() - started >= max_seconds:
                out_of_time = True
                break
            seen.add(import_id)
            error_ref = None
            try:
                artifact = s.query(ManualScanReport.artifact_data).filter_by(id=receipt_id).scalar()
                s.rollback()
                meta, result = read_metadata(s, scanner, artifact, filename)
            except Exception as exc:     # SEC-10: the text goes to the log under the reference, never into the row
                s.rollback()
                error_ref = log_internal_error(f'SCAN_METADATA_BACKFILL import={import_id}', exc)
                meta, result = None, RESULT_ERROR
            try:
                written = fill(s, import_id, document(meta, result, read_at, error_ref))
                s.commit()
            except SQLAlchemyError as exc:
                s.rollback()
                log_internal_error(f'SCAN_METADATA_BACKFILL_WRITE import={import_id}', exc)
                counts['write_failed'] += 1
                continue
            if not written:
                counts['already'] += 1
                continue
            counts[result] += 1
            counts['first_import'] = import_id if counts['first_import'] is None else min(counts['first_import'],
                                                                                            import_id)
            counts['last_import'] = max(counts['last_import'] or import_id, import_id)
    written = sum(counts[key] for key in (RESULT_READ, RESULT_EMPTY, RESULT_UNREADABLE, RESULT_ERROR))
    if outcome is not None:
        outcome.report(succeeded=counts[RESULT_READ], skipped=counts[RESULT_EMPTY] + counts[RESULT_UNREADABLE]
                       + counts['already'], failed=counts[RESULT_ERROR] + counts['write_failed'],
                       processed=written + counts['already'] + counts['write_failed'])
    if written:
        _audit(counts)
    logger.info('Scan metadata backfill: read %s, empty %s, unreadable %s, error %s, already filled %s, write failed '
                '%s%s.', counts[RESULT_READ], counts[RESULT_EMPTY], counts[RESULT_UNREADABLE], counts[RESULT_ERROR],
                counts['already'], counts['write_failed'], ' (time budget spent)' if out_of_time else '')
    return counts


def _audit(counts):
    """One audit row per run that wrote something. Best effort: the metadata is evidence, not a decision."""
    from utils.audit import log_action, system_actor
    log_action(AUDIT_ACTION, target_type='test_import',
               target_id=f"{counts['first_import']}-{counts['last_import']}",
               detail=(f"Scan details read afterwards from stored manual scan reports: read {counts[RESULT_READ]}, "
                       f"nothing to read {counts[RESULT_EMPTY]}, not recognised {counts[RESULT_UNREADABLE]}, "
                       f"error {counts[RESULT_ERROR]}; imports {counts['first_import']} to {counts['last_import']}."),
               actor=system_actor(JOB_NAME))


def run_daily(session=None, *, now=None):
    """The nightly job (`scan_metadata_backfill_job`): nothing left → return before the claim (no Job Health row);
    else the day's claim (`claim_date`), then `run` inside `job_run`. None when there was nothing to do or another
    worker or pod has today's run."""
    from services.job_claim_service import claim_date, utc_now
    from services.job_health_service import job_run
    s = session if session is not None else db.session
    if not has_work(s):
        s.rollback()
        return None
    moment = now or utc_now()
    if not claim_date(s, JOB_NAME, moment.date()):
        logger.info('Scan metadata backfill: another worker has run today.')
        return None
    with job_run(JOB_NAME) as outcome:
        return run(s, now=moment, outcome=outcome)
