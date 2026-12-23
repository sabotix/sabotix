"""RPT-01 part 3: the scan report queue (services/scan_report_jobs.py, K3).

Production runs two pods x four gunicorn workers, and more than one of them may run the minute sweep at the same time
(the scheduler rule). What keeps one report from being generated twice, or a dead worker's report from staying
`running` forever, is the database: an atomic claim per row, a lease, a result written only by the lease owner, and a
bounded number of attempts. The races here are real: two sessions, two threads, one row, on PostgreSQL.

Part 2's `scan_report_service` (collect, snapshot_hash, render_pdf) is replaced by a fake: this file tests the queue,
not the PDF. The scheduler is never started; its registered job function is called directly.
"""
import gzip
import hashlib
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

T0 = datetime(2026, 10, 7, 12, 0, 0)
FINDING_TITLE = 'SQL Injection in LoginController'


@pytest.fixture(scope='module')
def app():
    from tests.test_ops_02_claims import scheduler_app
    application, _startup = scheduler_app()
    with application.app_context():
        from models import db
        assert db.engine.dialect.name == 'postgresql'
        yield application
        db.session.remove()


@pytest.fixture
def db(app):
    from models import db as _db
    from models.dashboard import AuditLog, ScheduledJobRun
    from models.native import NativeScanReport
    _db.session.query(NativeScanReport).delete()
    _db.session.query(AuditLog).filter(AuditLog.target_type == 'scan_report').delete()
    _db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_jobs').delete()
    _db.session.commit()
    yield _db
    _db.session.rollback()


class FakeReportService:
    """Part 2's interface: scope_for_report, collect, snapshot_hash, canonical_snapshot, render_pdf."""

    def __init__(self):
        self.renders = 0
        self.formats = []
        self.render_hook = None
        self.collect_hook = None
        self.pdf = b'%PDF-1.4 fake report'

    def scope_for_report(self, report, session=None):
        return {'environment_id': report.environment_id, 'options': dict(report.options or {}), 'report_id': report.id}

    def collect(self, scope):
        return {'schema': 3, 'scope': scope, 'counts': {'High': {'open': 1}}, 'findings': [{'title': FINDING_TITLE}],
                'document': {'report_no': 'SR-FAKE'}}

    def collect_for(self, scope, session=None):
        if self.collect_hook is not None:
            self.collect_hook(scope)
        return self.collect(scope)

    def canonical_snapshot(self, data, *, with_document=False):
        body = {k: v for k, v in data.items() if with_document or k != 'document'}
        return json.dumps(body, sort_keys=True, separators=(',', ':')).encode()

    def snapshot_hash(self, data):
        return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    def render_pdf(self, data, language):
        self.renders += 1
        if self.render_hook is not None:
            return self.render_hook(data, language)
        return self.pdf

    def render(self, data, language, fmt='pdf'):
        self.formats.append(fmt)
        return self.render_pdf(data, language)


@pytest.fixture
def service(monkeypatch):
    import services
    fake = FakeReportService()
    monkeypatch.setitem(sys.modules, 'services.scan_report_service', fake)
    monkeypatch.setattr(services, 'scan_report_service', fake, raising=False)
    return fake


@pytest.fixture
def mail():
    with patch('services.email_service.send_scan_report_ready', return_value=True) as sender:
        yield sender


def _scope_rows(db):
    from models.dashboard import User
    from models.native import NativeEnvironment, NativeProduct, NativeProject
    env = db.session.query(NativeEnvironment).filter_by(name='Tag Release').first()
    if env is None:
        portfolio = NativeProduct(name='rpt01-jobs')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='rpt01-jobs-app', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id)
        db.session.add(env)
        if db.session.get(User, 'rpt01-requester') is None:
            db.session.add(User('rpt01-requester', 'Requester', 'requester@example.com'))
        db.session.commit()
    return env


def _report(db, requested_at=T0, **values):
    from models.native import NativeScanReport
    env = _scope_rows(db)
    report = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session, requested_at),
                              environment_id=env.id, project_id=env.product_id, language='en',
                              requested_by_id='rpt01-requester', requested_at=requested_at, options={},
                              **values)
    db.session.add(report)
    db.session.commit()
    return report.id


def _row(db, report_id):
    from models.native import NativeScanReport
    db.session.expire_all()
    return db.session.get(NativeScanReport, report_id)


def _clock(moment):
    return lambda: moment


def _audit(db, action):
    from models.dashboard import AuditLog
    return db.session.query(AuditLog).filter_by(action=action, target_type='scan_report').all()


# --- the constants ------------------------------------------------------------------------------------------------

def test_the_limits_are_code_constants():
    from services import scan_report_jobs as jobs
    assert (jobs.SCAN_REPORT_BATCH, jobs.SCAN_REPORT_LEASE_SECONDS, jobs.SCAN_REPORT_MAX_PENDING_PER_USER,
            jobs.SCAN_REPORT_MAX_ATTEMPTS) == (2, 600, 3, 3)
    assert jobs.SCAN_REPORT_MAX_PDF_BYTES == 25 * 1024 * 1024
    assert jobs.SCAN_REPORT_MAX_SNAPSHOT_BYTES == 8 * 1024 * 1024


def test_transition_refuses_a_move_the_queue_does_not_make(db):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    for source, target in (('ready', 'running'), ('failed', 'queued'), ('queued', 'ready'), ('ready', 'failed')):
        with pytest.raises(ValueError):
            jobs.transition(db.session, report_id, source, target)
    assert _row(db, report_id).status == 'queued'


# --- the claim: real concurrent transactions ---------------------------------------------------------------------

def _race(db, report_id, moment, owners):
    """Every owner claims `report_id` in its own session, released together by a barrier."""
    from services import scan_report_jobs as jobs
    engine = db.engine
    barrier = Barrier(len(owners), timeout=10)

    def claim(owner):
        with Session(engine) as session:
            session.execute(text("SET statement_timeout = '10s'"))
            session.commit()
            barrier.wait()
            return owner, jobs.claim_report(session, report_id, owner, now=moment)

    with ThreadPoolExecutor(max_workers=len(owners)) as pool:
        return dict(future.result(timeout=20) for future in [pool.submit(claim, owner) for owner in owners])


def test_two_sessions_claiming_one_queued_report_one_gets_it(db):
    for _ in range(5):
        report_id = _report(db)
        outcome = _race(db, report_id, T0, ['worker-a', 'worker-b'])
        assert sorted(outcome.values()) == [False, True]
        (winner,) = [owner for owner, won in outcome.items() if won]
        row = _row(db, report_id)
        assert (row.status, row.lease_owner, row.attempts) == ('running', winner, 1)
        assert row.lease_expires_at == T0 + timedelta(seconds=600)


def test_the_second_claim_waits_for_the_first_then_finds_the_row_taken(db):
    """Deterministic: the first claim holds its row lock until we commit it; the second UPDATE is seen waiting on that
    lock, and once the first commits it re-checks its WHERE and changes nothing (rowcount 0)."""
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    engine = db.engine
    with Session(engine) as first:
        assert jobs.claim_report(first, report_id, 'worker-a', now=T0, commit=False) is True
        pid = {}

        def second():
            with Session(engine) as session:
                pid['value'] = session.execute(text('SELECT pg_backend_pid()')).scalar_one()
                session.execute(text("SET statement_timeout = '15s'"))
                return jobs.claim_report(session, report_id, 'worker-b', now=T0)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(second)
            waiting = None
            with Session(engine) as watcher:
                for _ in range(100):
                    if 'value' in pid:
                        waiting = watcher.execute(
                            text('SELECT wait_event_type FROM pg_stat_activity WHERE pid = :pid'),
                            {'pid': pid['value']}).scalar()
                        watcher.rollback()
                        if waiting == 'Lock':
                            break
                    time.sleep(0.05)
            assert waiting == 'Lock', 'the second claim waits on the first claim\'s row lock'
            assert not future.done()
            first.commit()
            assert future.result(timeout=20) is False
    row = _row(db, report_id)
    assert (row.lease_owner, row.attempts) == ('worker-a', 1)


def test_two_sessions_racing_for_an_expired_lease_one_takes_it_over(db):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    assert jobs.claim_report(db.session, report_id, 'dead-worker', now=T0)
    later = T0 + timedelta(seconds=601)
    outcome = _race(db, report_id, later, ['worker-a', 'worker-b'])
    assert sorted(outcome.values()) == [False, True]
    row = _row(db, report_id)
    assert row.lease_owner in ('worker-a', 'worker-b') and row.attempts == 2


def test_a_live_lease_is_not_claimable(db):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    assert jobs.claim_report(db.session, report_id, 'worker-a', now=T0)
    assert not jobs.claim_report(db.session, report_id, 'worker-b', now=T0 + timedelta(seconds=599))
    assert _row(db, report_id).lease_owner == 'worker-a'


# --- stale leases and attempts -----------------------------------------------------------------------------------

def test_an_expired_lease_is_queued_again_and_the_third_one_ends_failed(db, mail):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    moment = T0
    for attempt in (1, 2, 3):
        assert jobs.claim_report(db.session, report_id, f'worker-{attempt}', now=moment)
        assert _row(db, report_id).attempts == attempt
        moment += timedelta(seconds=601)
        requeued, failed = jobs.requeue_stale(db.session, now=moment)
        row = _row(db, report_id)
        if attempt < 3:
            assert (requeued, failed) == (1, [])
            assert (row.status, row.lease_owner, row.lease_expires_at) == ('queued', None, None)
        else:
            assert (requeued, failed) == (0, [report_id])
            assert row.status == 'failed' and row.finished_at == moment
            assert row.error_i18n['params'] == {'attempts': 3}
            assert 'stopped responding' in row.error
    assert not jobs.claim_report(db.session, report_id, 'worker-4', now=moment + timedelta(seconds=601))
    (entry,) = _audit(db, 'scan_report_failed')
    assert (entry.actor_type, entry.user_name) == ('system', 'scan_report_jobs')


def test_a_worker_whose_lease_was_taken_over_writes_nothing(db, service, mail):
    """Worker A renders past its lease; B takes the row over meanwhile. A's result is dropped (rowcount 0)."""
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    engine = db.engine

    def taken_over_while_rendering(data, language):
        with Session(engine) as other:
            assert jobs.claim_report(other, report_id, 'worker-b', now=T0 + timedelta(seconds=601))
        return b'%PDF-1.4 from worker a'
    service.render_hook = taken_over_while_rendering

    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'lost'
    row = _row(db, report_id)
    assert (row.status, row.lease_owner, row.attempts, row.pdf_sha256) == ('running', 'worker-b', 2, None)
    assert _audit(db, 'scan_report_generated') == []
    mail.assert_not_called()


def test_a_worker_whose_lease_was_put_back_in_the_queue_writes_nothing(db, service, mail):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    engine = db.engine

    def requeued_while_rendering(data, language):
        with Session(engine) as other:
            assert jobs.requeue_stale(other, now=T0 + timedelta(seconds=601)) == (1, [])
        return b'%PDF-1.4 late'
    service.render_hook = requeued_while_rendering

    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'lost'
    row = _row(db, report_id)
    assert (row.status, row.lease_owner, row.pdf_sha256) == ('queued', None, None)


def test_a_worker_whose_failure_comes_after_a_takeover_records_nothing(db, service, mail):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    engine = db.engine

    def taken_over_then_fails(data, language):
        with Session(engine) as other:
            assert jobs.claim_report(other, report_id, 'worker-b', now=T0 + timedelta(seconds=601))
        raise RuntimeError('render crashed')
    service.render_hook = taken_over_then_fails

    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'lost'
    row = _row(db, report_id)
    assert (row.status, row.lease_owner, row.error) == ('running', 'worker-b', None)


# --- the lease follows a long render (RPT-01-F2) -----------------------------------------------------------------

def test_the_owner_extends_its_lease_from_the_moment_of_the_extension(db):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    assert jobs.claim_report(db.session, report_id, 'worker-a', now=T0)
    later = T0 + timedelta(seconds=400)
    assert jobs.extend_lease(db.session, report_id, 'worker-a', now=later) is True
    row = _row(db, report_id)
    assert row.lease_expires_at == later + timedelta(seconds=600)
    assert (row.status, row.lease_owner, row.attempts) == ('running', 'worker-a', 1)
    # the original lease would have ended at T0 + 600: the report is not claimable at T0 + 601 any more
    assert not jobs.claim_report(db.session, report_id, 'worker-b', now=T0 + timedelta(seconds=601))
    assert _row(db, report_id).lease_owner == 'worker-a'


def test_a_worker_that_does_not_hold_the_lease_cannot_extend_it(db):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    assert jobs.claim_report(db.session, report_id, 'worker-a', now=T0)
    assert jobs.extend_lease(db.session, report_id, 'worker-b', now=T0 + timedelta(seconds=300)) is False
    row = _row(db, report_id)
    assert (row.lease_owner, row.lease_expires_at) == ('worker-a', T0 + timedelta(seconds=600))


def test_a_report_that_is_not_running_has_no_lease_to_extend(db):
    from services import scan_report_jobs as jobs
    queued = _report(db)
    assert jobs.extend_lease(db.session, queued, 'worker-a', now=T0) is False
    row = _row(db, queued)
    assert (row.status, row.lease_owner, row.lease_expires_at) == ('queued', None, None)
    ready = _report(db)
    assert jobs.claim_report(db.session, ready, 'worker-a', now=T0)
    db.session.execute(text("UPDATE n_scan_report SET status = 'ready' WHERE id = :i"), {'i': ready})
    db.session.commit()
    assert jobs.extend_lease(db.session, ready, 'worker-a', now=T0 + timedelta(seconds=300)) is False
    assert _row(db, ready).lease_expires_at == T0 + timedelta(seconds=600)


def test_process_report_extends_the_lease_before_it_renders(db, service, mail):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    seen = {}

    def render(data, language):
        with Session(db.engine) as other:
            seen['lease'] = other.execute(text('SELECT lease_expires_at FROM n_scan_report WHERE id = :i'),
                                          {'i': report_id}).scalar()
        return b'%PDF-1.4 slow'
    service.render_hook = render
    ticks = iter([T0, T0 + timedelta(seconds=500), T0 + timedelta(seconds=900), T0 + timedelta(seconds=901)])
    assert jobs.process_report(report_id, 'worker-a', clock=lambda: next(ticks)) == 'ready'
    # claimed at T0, extended at T0 + 500: the render saw the later lease
    assert seen['lease'] == T0 + timedelta(seconds=1100)


def test_a_report_taken_over_before_the_render_is_not_rendered_twice(db, service, mail):
    """A's collect is slow; B takes the expired lease meanwhile. A's extension changes no row, so A stops without
    rendering, and B alone renders the report."""
    from services import scan_report_jobs as jobs
    report_id = _report(db)

    def taken_over_while_collecting(scope):
        with Session(db.engine) as other:
            assert jobs.claim_report(other, report_id, 'worker-b', now=T0 + timedelta(seconds=601))
    service.collect_hook = taken_over_while_collecting

    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'lost'
    assert service.renders == 0
    row = _row(db, report_id)
    assert (row.status, row.lease_owner, row.attempts, row.pdf_sha256) == ('running', 'worker-b', 2, None)
    assert _audit(db, 'scan_report_generated') == []
    mail.assert_not_called()


# --- results and failures ----------------------------------------------------------------------------------------

def test_a_ready_report_keeps_the_pdf_its_hashes_and_counts(db, service, mail):
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'ready'
    row = _row(db, report_id)
    assert (row.status, row.lease_owner, row.lease_expires_at, row.attempts) == ('ready', None, None, 1)
    assert row.pdf_data == service.pdf
    assert row.pdf_sha256 == hashlib.sha256(service.pdf).hexdigest() and row.size_bytes == len(service.pdf)
    assert row.snapshot_sha256 == service.snapshot_hash(service.collect(service.scope_for_report(row)))
    assert row.counts == {'High': {'open': 1}}
    assert row.generated_at == row.finished_at == T0
    (entry,) = _audit(db, 'scan_report_generated')
    assert (entry.actor_type, entry.user_name, entry.target_id) == ('system', 'scan_report_jobs', str(report_id))
    assert row.pdf_sha256 in entry.detail
    mail.assert_called_once()
    assert mail.call_args.args[1] is True


def test_a_ready_report_keeps_the_data_snapshot_its_pdf_was_drawn_from(db, service, mail):
    """RPT-06 K2: the exact `collect` data (document section included) is stored gzipped beside the PDF, with the
    layout version, and it hashes to the stored `snapshot_sha256`."""
    from sqlalchemy.orm import undefer
    from models.native import NativeScanReport
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'ready'
    db.session.expire_all()
    row = db.session.query(NativeScanReport).options(undefer(NativeScanReport.snapshot_data)).filter_by(
        id=report_id).one()
    assert row.snapshot_schema == 3
    stored = json.loads(gzip.decompress(bytes(row.snapshot_data)))
    assert stored == service.collect(service.scope_for_report(row))
    assert stored['document'] == {'report_no': 'SR-FAKE'}
    # The fake's hash covers the whole dict; the real one leaves `document` out (tests/test_rpt_06_migration_217.py).
    assert service.snapshot_hash(stored) == row.snapshot_sha256
    (entry,) = _audit(db, 'scan_report_generated')
    assert 'not stored' not in entry.detail


def test_a_snapshot_over_the_limit_is_not_stored_and_the_report_still_succeeds(db, service, mail, monkeypatch, caplog):
    from models.native import NativeScanReport
    from services import scan_report_jobs as jobs
    monkeypatch.setattr(jobs, 'SCAN_REPORT_MAX_SNAPSHOT_BYTES', 10)
    report_id = _report(db)
    with caplog.at_level('WARNING', logger='services.scan_report_jobs'):
        assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'ready'
    row = _row(db, report_id)
    assert row.status == 'ready' and row.pdf_data == service.pdf and row.snapshot_sha256
    assert row.snapshot_data is None and row.snapshot_schema is None
    assert any('not stored' in record.getMessage() for record in caplog.records)
    (entry,) = _audit(db, 'scan_report_generated')
    assert 'data snapshot not stored' in entry.detail
    mail.assert_called_once()
    assert db.session.query(NativeScanReport).filter(NativeScanReport.snapshot_data.isnot(None)).count() == 0


def test_a_csv_request_is_made_in_its_format_and_hashed_as_the_file(db, service, mail):
    """RPT-02: the queue hands the row's format to `render`, and the stored hash is the hash of that file."""
    from services import scan_report_jobs as jobs
    service.pdf = b'\xef\xbb\xbfReport no\r\n'
    report_id = _report(db, format='csv')
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'ready'
    row = _row(db, report_id)
    assert (row.status, row.format) == ('ready', 'csv')
    assert service.formats == ['csv']
    assert row.pdf_data == service.pdf
    assert row.pdf_sha256 == row.file_sha256 == hashlib.sha256(service.pdf).hexdigest()
    (entry,) = _audit(db, 'scan_report_generated')
    assert entry.detail.startswith(f'{row.report_no}: {len(service.pdf)} bytes') and ', csv' in entry.detail
    plain = _report(db)
    assert jobs.process_report(plain, 'worker-a', clock=_clock(T0)) == 'ready'
    assert service.formats == ['csv', 'pdf']


def test_a_csv_over_the_file_limit_fails_for_good_with_its_own_sentence(db, service, mail, monkeypatch):
    from services import scan_report_jobs as jobs
    monkeypatch.setattr(jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 10)
    service.pdf = b'x' * 11
    report_id = _report(db, format='csv')
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'failed'
    row = _row(db, report_id)
    assert row.error_i18n['msgid'].startswith('The report file is %(size)s MB')
    assert row.pdf_data is None


def test_a_word_request_is_made_in_its_format_and_hashed_as_the_file(db, service, mail):
    """RPT-02 part 2: a `docx` row goes through the same queue; the stored hash and size are the Word file's."""
    from services import scan_report_jobs as jobs
    service.pdf = b'PK\x03\x04 a Word file'
    report_id = _report(db, format='docx')
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'ready'
    row = _row(db, report_id)
    assert (row.status, row.format) == ('ready', 'docx')
    assert service.formats == ['docx']
    assert row.pdf_data == service.pdf and row.size_bytes == len(service.pdf)
    assert row.pdf_sha256 == row.file_sha256 == hashlib.sha256(service.pdf).hexdigest()
    (entry,) = _audit(db, 'scan_report_generated')
    assert ', docx' in entry.detail


def test_a_word_file_over_the_file_limit_fails_for_good_with_the_file_sentence(db, service, mail, monkeypatch):
    from services import scan_report_jobs as jobs
    monkeypatch.setattr(jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 10)
    service.pdf = b'x' * 11
    report_id = _report(db, format='docx')
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'failed'
    row = _row(db, report_id)
    assert row.error_i18n['msgid'].startswith('The report file is %(size)s MB')
    assert row.pdf_data is None
    assert not jobs.claim_report(db.session, report_id, 'worker-b', now=T0 + timedelta(days=1))


def test_the_format_is_part_of_what_makes_two_scheduled_documents_the_same(db):
    from services import scan_report_jobs as jobs
    pdf, other_pdf, csv_row = (_row(db, _report(db, format=f)) for f in ('pdf', 'pdf', 'csv'))
    assert jobs._same_document(pdf, other_pdf)
    assert not jobs._same_document(pdf, csv_row)


def test_a_pdf_over_the_limit_fails_for_good(db, service, mail, monkeypatch):
    from services import scan_report_jobs as jobs
    monkeypatch.setattr(jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 10)
    service.pdf = b'x' * 11
    report_id = _report(db)
    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'failed'
    row = _row(db, report_id)
    assert (row.status, row.attempts, row.pdf_data, row.lease_owner) == ('failed', 1, None, None)
    assert row.error_i18n['msgid'].startswith('The PDF is %(size)s MB')
    assert row.finished_at == T0
    # Not retried: nothing claims it again, however late.
    assert not jobs.claim_report(db.session, report_id, 'worker-b', now=T0 + timedelta(days=1))
    (entry,) = _audit(db, 'scan_report_failed')
    assert entry.actor_type == 'system'
    mail.assert_called_once()
    assert mail.call_args.args[1] is False


def test_a_render_error_is_retried_after_a_delay_and_the_third_failure_is_final(db, service, mail):
    from services import scan_report_jobs as jobs

    def crash(data, language):
        raise RuntimeError('connection to 10.0.0.5 refused, password=hunter2')
    service.render_hook = crash
    report_id = _report(db)

    assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'retry'
    row = _row(db, report_id)
    assert (row.status, row.attempts, row.lease_owner) == ('queued', 1, None)
    assert row.lease_expires_at == T0 + timedelta(seconds=60), 'the retry delay of the first failure'
    assert 'reference' in row.error and 'hunter2' not in row.error and '10.0.0.5' not in row.error
    assert row.error_i18n['msgid'] == 'The report could not be generated (reference %(reference)s).'
    # Not before its delay.
    assert jobs.process_report(report_id, 'worker-b', clock=_clock(T0 + timedelta(seconds=59))) == 'not_claimed'

    second = T0 + timedelta(seconds=60)
    assert jobs.process_report(report_id, 'worker-b', clock=_clock(second)) == 'retry'
    assert _row(db, report_id).lease_expires_at == second + timedelta(seconds=300)
    third = second + timedelta(seconds=300)
    assert jobs.process_report(report_id, 'worker-c', clock=_clock(third)) == 'failed'
    row = _row(db, report_id)
    assert (row.status, row.attempts, row.finished_at) == ('failed', 3, third)
    assert service.renders == 3
    mail.assert_called_once()


# --- the sweep ---------------------------------------------------------------------------------------------------

def test_the_sweep_takes_at_most_two_reports_oldest_first_and_reports_the_counts(db, service, mail):
    from services import scan_report_jobs as jobs
    from services.job_health_service import JobOutcome
    newest = _report(db, requested_at=T0 + timedelta(seconds=30))
    oldest = _report(db, requested_at=T0)
    middle = _report(db, requested_at=T0 + timedelta(seconds=10))
    stale = _report(db, requested_at=T0 - timedelta(hours=1))
    assert jobs.claim_report(db.session, stale, 'dead-worker', now=T0 - timedelta(hours=1))

    outcome = JobOutcome()
    stats = jobs.run_sweep(outcome=outcome, clock=_clock(T0 + timedelta(minutes=1)), owner='sweeper')
    # The expired lease is put back first, and is then the oldest request in the queue.
    assert stats['requeued'] == 1
    assert (stats['claimed'], stats['ready']) == (2, 2)
    assert [_row(db, i).status for i in (stale, oldest, middle, newest)] == ['ready', 'ready', 'queued', 'queued']
    assert stats['remaining'] == 2
    assert (outcome.succeeded, outcome.failed, outcome.skipped, outcome.processed) == (2, 0, 1, 2)
    assert service.renders == 2


def test_the_sweep_skips_a_report_another_worker_holds(db, service, mail):
    from services import scan_report_jobs as jobs
    held = _report(db, requested_at=T0)
    free = _report(db, requested_at=T0 + timedelta(seconds=1))
    assert jobs.claim_report(db.session, held, 'other-worker', now=T0)
    stats = jobs.run_sweep(clock=_clock(T0 + timedelta(seconds=5)), owner='sweeper')
    assert (stats['claimed'], stats['ready']) == (1, 1)
    assert (_row(db, held).lease_owner, _row(db, free).status) == ('other-worker', 'ready')


def test_has_work_sees_queued_reports_expired_leases_and_owed_mail_only(db, service, mail):
    from services import scan_report_jobs as jobs
    assert not jobs.has_work(db.session, now=T0)
    report_id = _report(db)
    assert jobs.has_work(db.session, now=T0)
    assert jobs.claim_report(db.session, report_id, 'worker-a', now=T0)
    assert not jobs.has_work(db.session, now=T0 + timedelta(seconds=10)), 'a live lease is nobody else\'s work'
    assert jobs.has_work(db.session, now=T0 + timedelta(seconds=601))


def test_the_scheduled_job_records_a_run_only_when_there_is_work(app, db, service, mail):
    from models.dashboard import ScheduledJobRun
    from services import schedule
    from services.job_health_service import CONDITIONAL_JOBS, KNOWN_DAILY_JOBS
    assert 'scan_report_jobs' in KNOWN_DAILY_JOBS and 'scan_report_jobs' in CONDITIONAL_JOBS
    assert schedule.TIMETABLE['scan_report_jobs_job'] == schedule.Every(60, runs=('scan_report_jobs',))
    job = app.apscheduler.get_job('scan_report_jobs_job')
    assert job is not None

    job.func()  # nothing queued
    assert db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_jobs').count() == 0

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for offset in (0, 1, 2):
        _report(db, requested_at=now - timedelta(seconds=10 - offset))
    job.func()
    db.session.expire_all()
    (run,) = db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_jobs').all()
    assert (run.status, run.items_processed) == ('success', 2)


# --- RPT-01-F1: an e-mail claim whose worker died ----------------------------------------------------------------

def _die_mid_send(db, report_id, now):
    """`notify` claims the e-mail and the process stops before `_record_notify` (SystemExit is not an Exception, so
    nothing in `notify` catches it): the claim is committed, nothing else is."""
    from services import scan_report_jobs as jobs
    with patch('services.email_service.send_scan_report_ready', side_effect=SystemExit):
        with pytest.raises(SystemExit):
            jobs.notify(_row(db, report_id), session=db.session, now=now)
    db.session.rollback()


def test_a_requester_deactivated_after_the_request_gets_no_mail(db, service, mail):
    # Review 086 R1: the ready notice of a manual report does not reach a deactivated person.
    from models.dashboard import User
    from models.native import NativeScanReport
    from services import scan_report_jobs as jobs
    report_id = _report(db)
    db.session.get(User, 'rpt01-requester').role = 'deactivated'
    db.session.commit()
    try:
        assert jobs.process_report(report_id, 'worker-a', clock=_clock(T0)) == 'ready'
        db.session.expire_all()
        report = db.session.get(NativeScanReport, report_id)
        assert mail.call_count == 0
        assert report.notify_error == 'The requester is deactivated; nothing was sent.'
    finally:
        db.session.get(User, 'rpt01-requester').role = 'user'
        db.session.commit()


def test_a_retry_in_flight_is_not_due_for_another_worker(db, service, monkeypatch):
    # Review 086 R5: the claim clears the previous error. With a higher attempt cap, a retry in flight used to be due
    # at once (`notify_error IS NOT NULL`), so a second worker could claim it and send the e-mail twice.
    from models.native import NativeScanReport
    from services import scan_report_jobs as jobs
    monkeypatch.setattr(jobs, 'SCAN_REPORT_NOTIFY_MAX_ATTEMPTS', 3)
    report_id = _report(db, status='ready', finished_at=T0, notify_attempts=1,
                        notify_error='The e-mail could not be sent; the report page has the result.')
    now = T0 + timedelta(minutes=5)
    seen_due = []

    def send(report, ready):
        with Session(db.engine) as other:
            seen_due.append(other.query(NativeScanReport.id)
                            .filter(NativeScanReport.id == report_id, jobs._notify_due(now)).count())
        return True

    with patch('services.email_service.send_scan_report_ready', side_effect=send):
        assert jobs.notify(db.session.get(NativeScanReport, report_id), now=now) is True
    assert seen_due == [0]


def test_a_mail_claim_whose_worker_died_is_sent_again_exactly_once(db, service, mail):
    from services import scan_report_jobs as jobs
    assert jobs.SCAN_REPORT_NOTIFY_CLAIM_SECONDS == 300
    report_id = _report(db, status='ready', finished_at=T0)
    _die_mid_send(db, report_id, T0)
    row = _row(db, report_id)
    assert (row.notify_attempts, row.notify_claimed_at, row.notify_error, row.notified_at) == (1, T0, None, None)

    # While the claim may still be live, nobody takes it over.
    soon = T0 + timedelta(seconds=299)
    assert not jobs.has_work(db.session, now=soon)
    assert jobs.run_sweep(db.session, clock=_clock(soon), owner='sweep-a')['notified'] == 0
    mail.assert_not_called()

    # Past the window the e-mail is due again, and the next sweep sends it once.
    later = T0 + timedelta(seconds=300)
    assert jobs.has_work(db.session, now=later)
    assert jobs.run_sweep(db.session, clock=_clock(later), owner='sweep-a')['notified'] == 1
    assert mail.call_count == 1
    row = _row(db, report_id)
    assert (row.notified_at, row.notify_attempts, row.notify_claimed_at, row.notify_error) == (later, 2, later, None)
    assert jobs.run_sweep(db.session, clock=_clock(later + timedelta(hours=1)), owner='sweep-a')['notified'] == 0
    assert mail.call_count == 1


def test_a_second_dead_claim_is_not_retried_the_attempt_cap_holds(db, service, mail):
    from services import scan_report_jobs as jobs
    report_id = _report(db, status='failed', finished_at=T0)
    _die_mid_send(db, report_id, T0)
    retry = T0 + timedelta(seconds=301)
    _die_mid_send(db, report_id, retry)
    row = _row(db, report_id)
    assert (row.notify_attempts, row.notify_claimed_at, row.notified_at) == (2, retry, None)
    much_later = retry + timedelta(days=1)
    assert not jobs.has_work(db.session, now=much_later)
    assert jobs.run_sweep(db.session, clock=_clock(much_later), owner='sweep-a')['notified'] == 0
    mail.assert_not_called()


def test_a_claim_made_before_migration_220_has_no_time_and_is_never_taken_over(db, service, mail):
    """A claim without `notify_claimed_at` may be an older pod's send still in flight: it is left alone."""
    from services import scan_report_jobs as jobs
    report_id = _report(db, status='ready', finished_at=T0, notify_attempts=1)
    assert not jobs.has_work(db.session, now=T0 + timedelta(days=1))
    mail.assert_not_called()


def test_two_workers_finding_one_dead_claim_send_the_mail_once(app, db, service, mail):
    from models.native import NativeScanReport
    from services import scan_report_jobs as jobs
    report_id = _report(db, status='ready', finished_at=T0)
    _die_mid_send(db, report_id, T0)
    later = T0 + timedelta(seconds=301)
    engine = db.engine
    barrier = Barrier(2, timeout=10)

    def worker():
        with app.app_context():
            with Session(engine) as session:
                session.execute(text("SET statement_timeout = '10s'"))
                report = session.get(NativeScanReport, report_id)
                assert report.notify_attempts == 1
                barrier.wait()
                return jobs.notify(report, session=session, now=later)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [future.result(timeout=20) for future in [pool.submit(worker) for _ in range(2)]]
    assert sorted(results, key=str) == [None, True]
    assert mail.call_count == 1
    row = _row(db, report_id)
    assert (row.notified_at, row.notify_attempts) == (later, 2)


# --- RPT-01-F1: one person's pending count and insert are one step -------------------------------------------------

def test_the_pending_lock_key_is_stable_and_a_signed_32_bit_integer():
    from services import scan_report_jobs as jobs
    keys = [jobs.pending_lock_key(uid) for uid in ('rpt01-requester', 'a' * 100, '', 'ü-user')]
    assert all(-(1 << 31) <= key < (1 << 31) for key in keys)
    assert jobs.pending_lock_key('rpt01-requester') == jobs.pending_lock_key('rpt01-requester')
    assert jobs.SCAN_REPORT_PENDING_LOCK_CLASS < (1 << 31)


def test_a_second_request_of_the_same_person_counts_after_the_first_one_inserted(db):
    """Deterministic: the first request holds the person's advisory lock with its new row not yet committed; the
    second request's count is seen waiting on that lock, and once the first commits it counts the new row too, so the
    two cannot both pass `SCAN_REPORT_MAX_PENDING_PER_USER`. Another person is not held up."""
    from models.dashboard import User
    from models.native import NativeScanReport
    from services import scan_report_jobs as jobs
    env = _scope_rows(db)
    if db.session.get(User, 'rpt01-other') is None:
        db.session.add(User('rpt01-other', 'Other', 'other@example.com'))
        db.session.commit()
    for _ in range(jobs.SCAN_REPORT_MAX_PENDING_PER_USER - 1):
        _report(db)
    engine = db.engine
    with Session(engine) as first:
        assert jobs.pending_count(first, 'rpt01-requester') == jobs.SCAN_REPORT_MAX_PENDING_PER_USER - 1
        first.add(NativeScanReport(report_no=NativeScanReport.next_report_no(first, T0), environment_id=env.id,
                                   project_id=env.product_id, language='en', requested_by_id='rpt01-requester',
                                   requested_at=T0, options={}))
        first.flush()
        pid = {}

        def second():
            with Session(engine) as session:
                pid['value'] = session.execute(text('SELECT pg_backend_pid()')).scalar_one()
                session.execute(text("SET statement_timeout = '15s'"))
                try:
                    return jobs.pending_count(session, 'rpt01-requester')
                finally:
                    session.rollback()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(second)
            waiting = None
            with Session(engine) as watcher:
                for _ in range(100):
                    if 'value' in pid:
                        waiting = watcher.execute(
                            text('SELECT wait_event_type FROM pg_stat_activity WHERE pid = :pid'),
                            {'pid': pid['value']}).scalar()
                        watcher.rollback()
                        if waiting == 'Lock':
                            break
                    time.sleep(0.05)
            assert waiting == 'Lock', 'the second count waits on the first request\'s advisory lock'
            assert not future.done()
            with Session(engine) as someone_else:
                someone_else.execute(text("SET statement_timeout = '5s'"))
                assert jobs.pending_count(someone_else, 'rpt01-other') == 0
                someone_else.rollback()
            first.commit()
            assert future.result(timeout=20) == jobs.SCAN_REPORT_MAX_PENDING_PER_USER
