"""RPT-04 part 2: the daily dispatch of scheduled scan reports, the `unchanged` result and the recipients' e-mail.

Production runs two pods x four gunicorn workers, and more than one may run `scan_report_schedule_job` at 07:45
(the scheduler rule). Two layers keep one slot from becoming two reports, and both are tested here with real
concurrent transactions on PostgreSQL (two sessions, two threads):
  * the day: `claim_date('scan_report_schedule', <UTC date>)`; the loser does nothing and records no Job Health run;
  * the row: `claim_slot`, one conditional UPDATE on `next_run_at`, uncommitted until the report row is written.

The queue (`scan_report_jobs`) is the RPT-01 one; for the `unchanged` and e-mail tests part 2's `collect` and
`render_pdf` are replaced by a fake (tests/test_rpt_01_scan_report_jobs.py's), and SMTP by a recorder. The Turkish of
the e-mail comes from a small test catalog, so the real gettext path is what is checked.

Plan: internal plan RPT-04, part 2, tests (a)-(j).
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time as time_module
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, time, timedelta, timezone
from threading import Barrier
from unittest.mock import patch

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

UTC = timezone.utc
#: Monday 2026-10-05 07:45 Turkey time is 04:45 UTC: the slot of a weekly Monday schedule.
SLOT = datetime(2026, 10, 5, 4, 45)
NOW = datetime(2026, 10, 5, 4, 45, 30, tzinfo=UTC)
NEXT_SLOT = datetime(2026, 10, 12, 4, 45)
T0 = datetime(2026, 10, 5, 4, 50)
#: The real `services.scan_report_service`, kept while a test swaps it for the fake.
REAL = {}
DASHBOARD = 'https://dash.example.com'
FINDING_TITLE = 'SQL Injection in LoginController'

TEST_TR = {
    'Scheduled scan report ready: %(report_no)s': 'Zamanlanmış tarama raporu hazır: %(report_no)s',
    'No change since scan report %(report_no)s': '%(report_no)s raporundan bu yana değişiklik yok',
    'Open the report page': 'Rapor sayfasını açın',
    'Open the current report': 'Geçerli raporu açın',
    'Weekly, on %(day)s': 'Her hafta, %(day)s',
}


# --- fixtures -----------------------------------------------------------------------------------------------------

@pytest.fixture(scope='module')
def app():
    from tests.test_ops_02_claims import scheduler_app
    application, _startup = scheduler_app()
    # Imported before any test swaps `services.scan_report_service` for the fake (it imports names from it).
    import services.scan_report_schedule_service  # noqa: F401
    import services.scan_report_service as real_service
    REAL['scan_report_service'] = real_service
    catalog_dir = tempfile.mkdtemp(prefix='rpt04-mail-')
    _compile_test_catalog(catalog_dir)
    application.extensions['babel'].translation_directories.append(catalog_dir)
    with application.app_context():
        from models import db
        assert db.engine.dialect.name == 'postgresql'
        yield application
        db.session.remove()
    shutil.rmtree(catalog_dir, True)


def _compile_test_catalog(directory):
    from babel.messages.catalog import Catalog
    from babel.messages.mofile import write_mo
    catalog = Catalog(locale='tr')
    for msgid, msgstr in TEST_TR.items():
        catalog.add(msgid, msgstr)
    path = os.path.join(directory, 'tr', 'LC_MESSAGES')
    os.makedirs(path)
    with open(os.path.join(path, 'messages.mo'), 'wb') as f:
        write_mo(f, catalog)


class World:
    """The rows every test reads: one project with an active and an archived environment, a scanner stream, the
    schedule's creator (an owner, as review 086 R1 requires to keep receiving), two owners (Turkish and English), an
    owner who turned e-mails off and a developer."""


@pytest.fixture
def world(app):
    from models import db
    from models.dashboard import AuditLog, ScheduledJobClaim, ScheduledJobRun, User
    from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                               NativeScanReport, NativeScanReportSchedule, NativeScanTool, NativeTest,
                               NativeUserNotificationPref)
    s = db.session
    s.query(NativeScanReport).delete()
    s.query(NativeScanReportSchedule).delete()
    s.query(AuditLog).filter(AuditLog.action.like('scan_report%')).delete(synchronize_session=False)
    s.query(ScheduledJobRun).filter(ScheduledJobRun.job_name.in_(('scan_report_schedule', 'scan_report_jobs'))) \
        .delete(synchronize_session=False)
    s.query(ScheduledJobClaim).filter_by(job_name='scan_report_schedule').delete()
    s.commit()

    w = World()
    w.project = s.query(NativeProject).filter_by(name='rpt04-dispatch-app').first()
    if w.project is None:
        portfolio = NativeProduct(name='rpt04-dispatch')
        s.add(portfolio)
        s.flush()
        w.project = NativeProject(name='rpt04-dispatch-app', prod_type_id=portfolio.id)
        s.add(w.project)
        s.flush()
        s.add_all([NativeEnvironment(name='Tag Release', product_id=w.project.id),
                   NativeEnvironment(name='Old', product_id=w.project.id, status='archived')])
        tool = NativeScanTool(name='rpt04-trivy')
        s.add(tool)
        s.flush()
        env = s.query(NativeEnvironment).filter_by(product_id=w.project.id, name='Tag Release').one()
        s.add(NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='stream'))
        for uid, locale, level in (('rpt04-creator', 'en', 'owner'), ('rpt04-owner-tr', 'tr', 'owner'),
                                   ('rpt04-owner-en', 'en', 'owner'), ('rpt04-owner-off', 'en', 'owner'),
                                   ('rpt04-dev', 'tr', 'developer')):
            user = User(uid, uid, f'{uid[6:]}@example.com')
            user.locale = locale
            s.add(user)
            if level:
                s.add(NativeProjectMember(product_id=w.project.id, user_id=uid, access_level=level))
        s.add(NativeUserNotificationPref(user_id='rpt04-owner-off', product_id=None, level='disabled'))
        s.commit()
    w.env = s.query(NativeEnvironment).filter_by(product_id=w.project.id, name='Tag Release').one()
    w.archived = s.query(NativeEnvironment).filter_by(product_id=w.project.id, name='Old').one()
    w.tool = s.query(NativeScanTool).filter_by(name='rpt04-trivy').one()
    settings = app.config['SETTINGS_SERVICE']
    settings.set('APP_MODE', 'production')
    settings.set('DEFAULT_LOCALE', 'en')
    settings.set('DASHBOARD_URL', DASHBOARD)
    from services.branding_service import BrandingService
    BrandingService.invalidate_cache()
    from flask_babel import get_domain
    get_domain().cache.clear()
    yield w
    s.rollback()


def _schedule(world, *, environment=None, run='current', next_run_at=SLOT, enabled=True, scan_tool=None,
              language='en', creator='rpt04-creator', cadence='weekly'):
    from models import db
    from models.native import NativeScanReportSchedule
    environment = environment or world.env
    options = REAL['scan_report_service'].normalize_options({'run': run, 'language': language})
    options['scan_tool_id'] = scan_tool.id if scan_tool is not None else None
    row = NativeScanReportSchedule(environment_id=environment.id, project_id=environment.product_id,
                                   scan_tool_id=scan_tool.id if scan_tool is not None else None, enabled=enabled,
                                   cadence=cadence, weekday=0 if cadence == 'weekly' else None,
                                   day_of_month=5 if cadence == 'monthly' else None,
                                   options=options, next_run_at=next_run_at,
                                   created_by_id=creator)
    db.session.add(row)
    db.session.commit()
    return row.id


def _get(model, row_id):
    from models import db
    db.session.expire_all()
    return db.session.get(model, row_id)


def _schedule_row(schedule_id):
    from models.native import NativeScanReportSchedule
    return _get(NativeScanReportSchedule, schedule_id)


def _report_row(report_id):
    from models.native import NativeScanReport
    return _get(NativeScanReport, report_id)


def _reports():
    from models import db
    from models.native import NativeScanReport
    db.session.expire_all()
    return db.session.query(NativeScanReport).order_by(NativeScanReport.id).all()


def _audit(action):
    from models import db
    from models.dashboard import AuditLog
    db.session.expire_all()
    return db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


def _job_runs():
    from models import db
    from models.dashboard import ScheduledJobRun
    db.session.expire_all()
    return db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_schedule').all()


# --- registration -------------------------------------------------------------------------------------------------

def test_the_job_is_in_the_timetable_at_0745_with_a_daily_cadence(app):
    from services import schedule
    from services import scan_report_schedule_service as service
    from services.job_health_service import (CONDITIONAL_JOBS, JOB_EXPECTED_INTERVAL_SECONDS,
                                             JOB_MAX_RUNTIME_SECONDS, KNOWN_DAILY_JOBS)
    assert schedule.TIMETABLE[service.JOB_ID] == schedule.Cron('45', hour='7', runs=(service.JOB_NAME,))
    assert schedule.clock(service.JOB_ID) == '07:45' and service.send_time() == time(7, 45)
    assert schedule.catches_up(service.JOB_ID)
    assert service.JOB_NAME in KNOWN_DAILY_JOBS and service.JOB_NAME not in CONDITIONAL_JOBS
    assert JOB_EXPECTED_INTERVAL_SECONDS[service.JOB_NAME] == 86400
    assert JOB_MAX_RUNTIME_SECONDS[service.JOB_NAME] == 600
    assert app.apscheduler.get_job(service.JOB_ID) is not None


def test_the_registered_job_runs_the_day_once(app, world):
    """`job.func()` as the scheduler calls it: the first call takes the day and records one Job Health run; the second
    (a second worker, or the catch-up after a restart) finds the day taken and records nothing."""
    schedule_id = _schedule(world)
    job = app.apscheduler.get_job('scan_report_schedule_job')
    with patch('services.job_claim_service.utc_now', return_value=NOW):
        job.func()
        job.func()
    (run,) = _job_runs()
    assert (run.status, run.items_processed) == ('success', 1)
    assert [r.schedule_id for r in _reports()] == [schedule_id]


# --- (a) the day's claim ------------------------------------------------------------------------------------------

def test_two_workers_at_0745_one_takes_the_day_the_other_writes_nothing(app, world):
    from models import db
    from services import scan_report_schedule_service as service
    _schedule(world)
    barrier = Barrier(2, timeout=10)

    def worker(_name):
        with app.app_context():
            try:
                db.session.execute(text("SET statement_timeout = '15s'"))
                db.session.commit()
                barrier.wait()
                return service.run_daily(db.session, now=NOW)
            finally:
                db.session.remove()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [f.result(timeout=30) for f in [pool.submit(worker, n) for n in ('a', 'b')]]
    winners = [r for r in results if r is not None]
    assert len(winners) == 1 and results.count(None) == 1
    assert (winners[0]['claimed'], winners[0]['queued']) == (1, 1)
    assert len(_job_runs()) == 1, 'the worker that lost the day records no Job Health run'
    assert len(_reports()) == 1
    # Later the same day (a restart's catch-up): nothing.
    assert service.run_daily(db.session, now=NOW + timedelta(minutes=50)) is None
    assert len(_job_runs()) == 1 and len(_reports()) == 1


# --- (b) the row's claim ------------------------------------------------------------------------------------------

def _run_due_race(app, now):
    from models import db
    from services import scan_report_schedule_service as service
    engine = db.engine
    barrier = Barrier(2, timeout=10)

    def worker(_name):
        with app.app_context(), Session(engine) as session:
            session.execute(text("SET statement_timeout = '15s'"))
            session.commit()
            barrier.wait()
            return service.run_due(session, now=now)

    with ThreadPoolExecutor(max_workers=2) as pool:
        return [f.result(timeout=30) for f in [pool.submit(worker, n) for n in ('a', 'b')]]


def test_two_sessions_dispatching_one_due_slot_make_one_report(app, world):
    """Both read the row as due, both claim it; one UPDATE changes it, the other waits for its row lock and then finds
    `next_run_at` moved (rowcount 0). Five rounds, so the threads interleave differently."""
    from models import db
    from models.native import NativeScanReport
    schedule_id = _schedule(world, scan_tool=world.tool)
    for _round in range(5):
        db.session.query(NativeScanReport).delete()
        row = _schedule_row(schedule_id)
        row.next_run_at = SLOT
        db.session.commit()
        stats = _run_due_race(app, NOW)
        assert sorted(s['claimed'] for s in stats) == [0, 1], stats
        assert sorted(s['queued'] for s in stats) == [0, 1], stats
        reports = _reports()
        assert [r.schedule_id for r in reports] == [schedule_id]
        assert _schedule_row(schedule_id).next_run_at == NEXT_SLOT


def test_the_second_claim_waits_for_the_first_then_finds_the_slot_taken(app, world):
    """Deterministic: the first claim's UPDATE is left uncommitted (the dispatch holds it until the report row is
    written); the second is seen waiting on that row lock, and once the first commits it changes nothing."""
    from models import db
    from services import scan_report_schedule_service as service
    schedule_id = _schedule(world)
    engine = db.engine
    now = NOW.replace(tzinfo=None)
    with Session(engine) as first:
        assert service.claim_slot(first, schedule_id, SLOT, NEXT_SLOT, now) is True
        pid = {}

        def second():
            with Session(engine) as session:
                pid['value'] = session.execute(text('SELECT pg_backend_pid()')).scalar_one()
                session.execute(text("SET statement_timeout = '15s'"))
                won = service.claim_slot(session, schedule_id, SLOT, NEXT_SLOT, now)
                session.commit()
                return won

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
                    time_module.sleep(0.05)
            assert waiting == 'Lock', "the second claim waits on the first claim's row lock"
            assert not future.done()
            first.commit()
            assert future.result(timeout=20) is False
    row = _schedule_row(schedule_id)
    assert (row.next_run_at, row.last_run_at) == (NEXT_SLOT, now)


def test_a_claim_rolled_back_with_its_worker_leaves_the_slot_for_the_next_day(app, world):
    """(c) A worker that dies after claiming but before the report row commits takes its claim with it: the slot stays
    due, the next day's run makes the one report, and a second run that day makes none."""
    from models import db
    from services import scan_report_schedule_service as service
    schedule_id = _schedule(world)
    with Session(db.engine) as dying:
        assert service.claim_slot(dying, schedule_id, SLOT, NEXT_SLOT, NOW.replace(tzinfo=None))
        dying.rollback()
    assert _schedule_row(schedule_id).next_run_at == SLOT
    tuesday = NOW + timedelta(days=1)
    stats = service.run_daily(db.session, now=tuesday)
    assert (stats['claimed'], stats['queued']) == (1, 1)
    assert service.run_due(db.session, now=tuesday + timedelta(minutes=5))['claimed'] == 0
    assert len(_reports()) == 1
    assert _schedule_row(schedule_id).next_run_at == NEXT_SLOT


def test_a_slot_missed_for_weeks_makes_one_report_and_moves_past_now(app, world):
    from models import db
    from services import scan_report_schedule_service as service
    schedule_id = _schedule(world, next_run_at=SLOT - timedelta(days=21))
    assert service.run_due(db.session, now=NOW)['queued'] == 1
    assert service.run_due(db.session, now=NOW + timedelta(minutes=1))['claimed'] == 0
    assert len(_reports()) == 1
    assert _schedule_row(schedule_id).next_run_at == NEXT_SLOT


def test_a_disabled_or_not_yet_due_schedule_is_not_taken(app, world):
    """(d)"""
    from models import db
    from services import scan_report_schedule_service as service
    disabled = _schedule(world, enabled=False)
    future = _schedule(world, scan_tool=world.tool, next_run_at=NEXT_SLOT)
    stats = service.run_due(db.session, now=NOW)
    assert (stats['due'], stats['claimed']) == (0, 0)
    assert _reports() == []
    assert _schedule_row(disabled).next_run_at == SLOT and _schedule_row(disabled).last_run_at is None
    assert _schedule_row(future).next_run_at == NEXT_SLOT
    # A schedule switched off between the read and the claim is not taken either.
    with Session(db.engine) as session:
        row = _schedule_row(future)
        row.enabled = False
        db.session.commit()
        assert service.claim_slot(session, future, NEXT_SLOT, NEXT_SLOT + timedelta(days=7), NOW) is False
        session.rollback()


# --- (e), (f): claimed, but no report -----------------------------------------------------------------------------

def test_an_archived_environment_gets_no_report_and_the_reason_on_the_schedule(app, world):
    from models import db
    from services import scan_report_schedule_service as service
    from services.job_health_service import JobOutcome
    schedule_id = _schedule(world, environment=world.archived)
    outcome = JobOutcome()
    stats = service.run_due(db.session, now=NOW, outcome=outcome)
    assert (stats['claimed'], stats['queued'], stats['skipped']) == (1, 0, 1)
    assert (outcome.processed, outcome.succeeded, outcome.skipped, outcome.failed) == (1, 0, 1, 0)
    row = _schedule_row(schedule_id)
    assert row.last_error_i18n['msgid'] == 'The environment is not active; no report was made.'
    assert row.last_error == 'The environment is not active; no report was made.'
    assert row.next_run_at == NEXT_SLOT, 'the slot is used up: next week asks again'
    assert row.enabled is True
    assert _reports() == []


def test_an_environment_moved_to_another_project_or_a_deleted_scanner_gets_no_report(app, world):
    from models import db
    from models.native import NativeProject
    from services import scan_report_schedule_service as service
    from models.native import NativeScanReportSchedule
    moved = _schedule(world, cadence='monthly')     # 5 October is a Monday too: the same due slot
    gone = _schedule(world, scan_tool=world.tool)
    other = db.session.query(NativeProject).filter_by(name='rpt04-elsewhere').first()
    if other is None:
        other = NativeProject(name='rpt04-elsewhere', prod_type_id=world.project.prod_type_id)
        db.session.add(other)
        db.session.flush()
    # The environment's project is not the schedule's any more; the stream's scanner was deleted (ON DELETE SET NULL
    # leaves the column NULL while `options` still names it).
    db.session.query(NativeScanReportSchedule).filter_by(id=moved).update({'project_id': other.id})
    db.session.query(NativeScanReportSchedule).filter_by(id=gone).update({'scan_tool_id': None})
    db.session.commit()
    assert service.run_due(db.session, now=NOW)['skipped'] == 2
    assert _schedule_row(moved).last_error_i18n['msgid'] == \
        'The environment was moved to another project; no report was made.'
    assert _schedule_row(gone).last_error_i18n['msgid'] == \
        "The schedule's scanner no longer exists; no report was made."
    assert _reports() == []


def test_a_scope_over_the_row_limit_is_refused_with_the_reason_on_the_schedule(app, world, monkeypatch):
    from models import db
    from services import scan_report_schedule_service as service
    from services import scan_report_service
    from services.job_health_service import JobOutcome
    monkeypatch.setattr(scan_report_service, 'SCAN_REPORT_MAX_ROWS', -1)
    schedule_id = _schedule(world)
    outcome = JobOutcome()
    stats = service.run_due(db.session, now=NOW, outcome=outcome)
    assert (stats['claimed'], stats['failed']) == (1, 1)
    assert (outcome.processed, outcome.failed) == (1, 1)
    row = _schedule_row(schedule_id)
    assert row.last_error_i18n['msgid'].startswith('The report would list %(rows)d findings')
    assert row.next_run_at == NEXT_SLOT
    assert _reports() == []
    assert _audit('scan_report_requested') == []


def test_a_latest_run_schedule_without_a_run_is_refused_and_a_later_success_clears_the_error(app, world):
    from models import db
    from services import scan_report_schedule_service as service
    schedule_id = _schedule(world, run='latest')
    assert service.run_due(db.session, now=NOW)['failed'] == 1
    assert _schedule_row(schedule_id).last_error_i18n['msgid'] == 'No scan run was found for this scope.'
    row = _schedule_row(schedule_id)
    row.options = dict(row.options, run='current')
    row.next_run_at = SLOT
    db.session.commit()
    assert service.run_due(db.session, now=NOW)['queued'] == 1
    row = _schedule_row(schedule_id)
    assert (row.last_error, row.last_error_i18n) == (None, None)


# --- (g) the queued row -------------------------------------------------------------------------------------------

def test_the_queued_report_has_no_requester_and_a_system_audit_row(app, world):
    from models import db
    from services import scan_report_schedule_service as service
    schedule_id = _schedule(world, language='tr', scan_tool=world.tool)
    assert service.run_due(db.session, now=NOW)['queued'] == 1
    (report,) = _reports()
    assert (report.status, report.origin, report.schedule_id, report.requested_by_id) == (
        'queued', 'scheduled', schedule_id, None)
    assert (report.environment_id, report.project_id, report.scan_tool_id) == (
        world.env.id, world.project.id, world.tool.id)
    assert report.language == 'tr' and report.options['run'] == 'current'
    (entry,) = _audit('scan_report_requested')
    assert (entry.actor_type, entry.user_name) == ('system', 'scan_report_schedule_job')
    assert entry.detail.startswith(report.report_no) and f'schedule #{schedule_id}' in entry.detail
    row = _schedule_row(schedule_id)
    assert (row.last_run_at, row.next_run_at) == (NOW.replace(tzinfo=None), NEXT_SLOT)
    assert (row.updated_at, row.updated_by_id) == (None, None), "the dispatch is not a person's edit"


def test_enqueue_without_a_user_still_needs_a_schedule(app, world):
    from services import scan_report_service
    scope = scan_report_service.resolve_scope(world.env, None, None, {'run': 'current'})
    with pytest.raises(scan_report_service.ScanReportError):
        scan_report_service.enqueue(scope)


# --- (h) unchanged ------------------------------------------------------------------------------------------------

class SameData:
    """Part 2's interface with data that depends only on `version`, not on the report row: two reports of one
    schedule have the same snapshot until `version` changes."""

    def __init__(self):
        self.version = 1
        self.renders = 0
        self.pdf = b'%PDF-1.4 scheduled'

    def scope_for_report(self, report, session=None):
        return {'environment_id': report.environment_id}

    def collect(self, scope):
        return {'schema': 3, 'scope': scope, 'version': self.version, 'counts': {'High': {'open': 1}},
                'findings': [{'id': 1, 'title': FINDING_TITLE}], 'document': {'report_no': 'not hashed'}}

    def collect_for(self, scope, session=None):
        return self.collect(scope)

    def canonical_snapshot(self, data, *, with_document=False):
        body = {k: v for k, v in data.items() if with_document or k != 'document'}
        return json.dumps(body, sort_keys=True, separators=(',', ':')).encode()

    def snapshot_hash(self, data):
        return hashlib.sha256(self.canonical_snapshot(data)).hexdigest()

    def render_pdf(self, data, language):
        self.renders += 1
        return self.pdf

    def render(self, data, language, fmt='pdf'):
        return self.render_pdf(data, language)


@pytest.fixture
def fake(monkeypatch):
    import services
    service = SameData()
    monkeypatch.setitem(sys.modules, 'services.scan_report_service', service)
    monkeypatch.setattr(services, 'scan_report_service', service, raising=False)
    return service


@pytest.fixture
def sent():
    """Every message handed to SMTP; `sent.down = True` makes every send fail."""
    class Sent(list):
        down = False
    messages = Sent()

    def send(mail, message, timeout=None):
        if messages.down:
            raise ConnectionError('smtp down')
        messages.append(message)
    with patch('services.email_service.send_with_timeout', side_effect=send):
        yield messages


def _queued(world, schedule_id, *, language='en', requested_at=T0, origin='scheduled'):
    from models import db
    from models.native import NativeScanReport
    report = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session, requested_at),
                              environment_id=world.env.id, project_id=world.project.id, language=language,
                              requested_at=requested_at, options={'run': 'current'}, origin=origin,
                              schedule_id=schedule_id if origin == 'scheduled' else None,
                              requested_by_id=None if origin == 'scheduled' else 'rpt04-creator')
    db.session.add(report)
    db.session.commit()
    return report.id


def _process(report_id, moment=T0):
    from services import scan_report_jobs
    return scan_report_jobs.process_report(report_id, 'worker-a', clock=lambda: moment)


def test_the_same_snapshot_is_unchanged_no_pdf_and_the_previous_report_stays_current(app, world, fake, sent):
    from models import db
    from services import scan_report_jobs
    schedule_id = _schedule(world)
    first = _queued(world, schedule_id)
    assert _process(first) == 'ready'
    assert _schedule_row(schedule_id).last_report_id == first
    second = _queued(world, schedule_id)
    assert _process(second, T0 + timedelta(days=7)) == 'unchanged'
    assert fake.renders == 1, 'no PDF is drawn for an unchanged report'
    row = _report_row(second)
    assert (row.status, row.pdf_data, row.pdf_sha256, row.size_bytes, row.lease_owner) == (
        'unchanged', None, None, None, None)
    assert row.snapshot_sha256 == _report_row(first).snapshot_sha256
    assert row.finished_at == T0 + timedelta(days=7) and row.counts == {'High': {'open': 1}}
    assert _schedule_row(schedule_id).last_report_id == first
    (entry,) = _audit('scan_report_unchanged')
    assert (entry.actor_type, entry.user_name) == ('system', 'scan_report_jobs')
    assert _report_row(first).report_no in entry.detail
    assert scan_report_jobs.previous_ready(db.session, row).id == first
    assert not scan_report_jobs.has_work(db.session, now=T0 + timedelta(days=7, minutes=1))
    # Nothing to verify: there is no file (the download answers 409 for the same reason: not ready, no pdf_data).
    # RPT-01-F1: its own answer ("no PDF of its own"), not "has not been generated yet".
    assert REAL['scan_report_service'].verify(row.report_no, '0' * 64)['result'] == 'unchanged'


def test_after_the_previous_file_was_removed_the_next_run_draws_a_new_pdf(app, world, fake, sent):
    """RPT-02 part 3: `previous_ready` skips a report whose file the retention job removed, so a schedule whose data
    did not change is not `unchanged` against a file nobody can download; the next run is a new ready report."""
    from models import db
    from models.native import NativeScanReport
    from services import scan_report_jobs
    schedule_id = _schedule(world)
    first = _queued(world, schedule_id)
    assert _process(first) == 'ready'
    db.session.query(NativeScanReport).filter(NativeScanReport.id == first).update(
        {'pdf_data': None, 'snapshot_data': None, 'pruned_at': T0 + timedelta(days=40)}, synchronize_session=False)
    db.session.commit()
    second = _queued(world, schedule_id)
    assert scan_report_jobs.previous_ready(db.session, _report_row(second)) is None
    assert _process(second, T0 + timedelta(days=41)) == 'ready'
    assert fake.renders == 2, 'same data, but the previous file is gone: a new PDF is drawn'
    assert _schedule_row(schedule_id).last_report_id == second
    third = _queued(world, schedule_id)
    assert _process(third, T0 + timedelta(days=48)) == 'unchanged'
    assert scan_report_jobs.previous_ready(db.session, _report_row(third)).id == second


def test_a_new_snapshot_or_another_language_is_a_new_ready_report(app, world, fake, sent):
    schedule_id = _schedule(world)
    first = _queued(world, schedule_id)
    assert _process(first) == 'ready'
    fake.version = 2
    second = _queued(world, schedule_id)
    assert _process(second) == 'ready'
    assert _schedule_row(schedule_id).last_report_id == second
    third = _queued(world, schedule_id, language='tr')       # same data, but the previous PDF is in English
    assert _process(third) == 'ready'
    assert fake.renders == 3
    assert _schedule_row(schedule_id).last_report_id == third


def test_a_failed_report_between_is_skipped_and_the_first_is_never_unchanged(app, world, fake, sent, monkeypatch):
    from models import db
    from services import scan_report_jobs
    schedule_id = _schedule(world)
    first = _queued(world, schedule_id)
    assert _process(first) == 'ready', 'nothing to compare with'
    monkeypatch.setattr(scan_report_jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 1)
    fake.version = 2
    failed = _queued(world, schedule_id)
    assert _process(failed) == 'failed'
    monkeypatch.setattr(scan_report_jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 25 * 1024 * 1024)
    fake.version = 1
    third = _queued(world, schedule_id)
    assert _process(third) == 'unchanged', 'compared with the last ready report, not the failed one'
    assert scan_report_jobs.previous_ready(db.session, _report_row(third)).id == first


def test_a_manual_report_is_never_unchanged(app, world, fake, sent):
    schedule_id = _schedule(world)
    _process(_queued(world, schedule_id))
    manual = _queued(world, None, origin='manual')
    assert _process(manual) == 'ready'
    assert _schedule_row(schedule_id).last_report_id != manual


def test_the_last_ready_report_never_moves_back_to_an_older_one(app, world, fake, sent):
    schedule_id = _schedule(world)
    older = _queued(world, schedule_id)
    fake.version = 2
    newer = _queued(world, schedule_id)
    assert _process(newer) == 'ready'
    fake.version = 3
    assert _process(older) == 'ready'
    assert _schedule_row(schedule_id).last_report_id == newer


def test_the_sweep_counts_an_unchanged_report_as_done(app, world, fake, sent):
    from services import scan_report_jobs
    from services.job_health_service import JobOutcome
    schedule_id = _schedule(world)
    _process(_queued(world, schedule_id))
    _queued(world, schedule_id, requested_at=T0 + timedelta(minutes=1))
    outcome = JobOutcome()
    stats = scan_report_jobs.run_sweep(outcome=outcome, clock=lambda: T0 + timedelta(minutes=2), owner='sweeper')
    assert (stats['claimed'], stats['unchanged'], stats['lost']) == (1, 1, 0)
    assert (outcome.succeeded, outcome.failed) == (1, 0)


# --- (i) the e-mail -----------------------------------------------------------------------------------------------

def _site():
    from services.branding_service import BrandingService
    return BrandingService.get_site_name()


def test_a_ready_report_goes_to_the_owners_and_the_creator_one_message_per_language(app, world, fake, sent):
    schedule_id = _schedule(world)
    report_id = _queued(world, schedule_id)
    assert _process(report_id) == 'ready'
    report = _report_row(report_id)
    en, tr = sent
    assert en.recipients == ['creator@example.com', 'owner-en@example.com']
    assert tr.recipients == ['owner-tr@example.com'], 'the developer and the owner who opted out get nothing'
    assert en.subject == f'[{_site()}] Scheduled scan report ready: {report.report_no}'
    assert tr.subject == f'[{_site()}] Zamanlanmış tarama raporu hazır: {report.report_no}'
    assert 'Rapor sayfasını açın' in tr.html and 'Her hafta, Pazartesi' in tr.html
    assert 'Open the report page' in en.html and 'Weekly, on Monday' in en.html
    for message in (en, tr):
        assert f'href="{DASHBOARD}/reports/scan/{report_id}/"' in message.html
        assert message.attachments == [], 'never the PDF (K3)'
        assert FINDING_TITLE not in message.html and '%PDF' not in message.html
        assert 'rpt04-dispatch-app' in message.html and 'Tag Release' in message.html
    assert report.recipients == ['creator@example.com', 'owner-en@example.com', 'owner-tr@example.com']
    assert (report.notified_at, report.notify_attempts, report.notify_error) == (T0, 1, None)
    (entry,) = _audit('scan_report_notified')
    assert (entry.actor_type, entry.user_name) == ('system', 'scan_report_jobs')
    assert entry.detail == f'{report.report_no}: the ready e-mail went to 3 recipients'


def test_an_unchanged_report_mail_names_and_links_the_report_that_still_holds(app, world, fake, sent):
    schedule_id = _schedule(world)
    first = _queued(world, schedule_id)
    _process(first)
    del sent[:]
    second = _queued(world, schedule_id)
    assert _process(second, T0 + timedelta(days=7)) == 'unchanged'
    first_no = _report_row(first).report_no
    en, tr = sent
    assert en.subject == f'[{_site()}] No change since scan report {first_no}'
    assert tr.subject == f'[{_site()}] {first_no} raporundan bu yana değişiklik yok'
    for message in (en, tr):
        assert f'href="{DASHBOARD}/reports/scan/{first}/"' in message.html
        assert first_no in message.html and message.attachments == []
        assert FINDING_TITLE not in message.html
    assert 'Geçerli raporu açın' in tr.html
    assert _report_row(second).recipients == ['creator@example.com', 'owner-en@example.com',
                                              'owner-tr@example.com']


def test_the_unchanged_mail_names_the_report_that_was_compared_even_when_another_one_finished_since(
        app, world, fake, sent):
    # Review 086 R4: a Run now report with a lower id becomes ready after the comparison; the e-mail (sent again
    # here) and the page still name the report the comparison used, stored on the row.
    from models import db
    from models.native import NativeScanReport
    from services import scan_report_jobs
    schedule_id = _schedule(world)
    first = _queued(world, schedule_id)
    assert _process(first) == 'ready'
    run_now = _queued(world, schedule_id, language='tr')         # another document: it gets its own PDF
    second = _queued(world, schedule_id)
    assert _process(second, T0 + timedelta(days=7)) == 'unchanged'
    assert _report_row(second).baseline_report_id == first
    assert _process(run_now, T0 + timedelta(days=7)) == 'ready'
    assert scan_report_jobs.previous_ready(db.session, _report_row(second)).id == run_now
    del sent[:]
    db.session.query(NativeScanReport).filter_by(id=second).update(
        {'notified_at': None, 'notify_attempts': 0, 'notify_error': None, 'notify_claimed_at': None})
    db.session.commit()
    scan_report_jobs.notify(_report_row(second), now=T0 + timedelta(days=7, minutes=1))
    first_no = _report_row(first).report_no
    assert sent and all(f'href="{DASHBOARD}/reports/scan/{first}/"' in m.html for m in sent)
    assert all(first_no in m.subject for m in sent)
    assert scan_report_jobs.compared_report(db.session, _report_row(second)).id == first


def test_a_failed_report_mails_only_the_creator_and_marks_the_schedule(app, world, fake, sent, monkeypatch):
    from services import scan_report_jobs
    monkeypatch.setattr(scan_report_jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 1)
    schedule_id = _schedule(world)
    report_id = _queued(world, schedule_id)
    assert _process(report_id) == 'failed'
    (message,) = sent
    report = _report_row(report_id)
    assert message.recipients == ['creator@example.com']
    assert message.subject == f'[{_site()}] Scheduled scan report could not be generated: {report.report_no}'
    assert 'Narrow the scope and request it again.' in message.html
    assert message.attachments == []
    assert report.recipients == ['creator@example.com']
    row = _schedule_row(schedule_id)
    assert row.last_error_i18n['msgid'].startswith('The PDF is %(size)s MB')
    assert row.last_report_id is None


def test_nobody_to_tell_is_final_and_the_report_stays_ready(app, world, fake, sent):
    from models import db
    from models.native import NativeUserNotificationPref
    from services import scan_report_jobs
    schedule_id = _schedule(world, creator=None)
    project_id = world.project.id
    prefs = [NativeUserNotificationPref(user_id=uid, product_id=project_id, level='disabled')
             for uid in ('rpt04-owner-tr', 'rpt04-owner-en', 'rpt04-creator')]
    db.session.add_all(prefs)
    db.session.commit()
    try:
        report_id = _queued(world, schedule_id)
        assert _process(report_id) == 'ready'
        assert sent == []
        report = _report_row(report_id)
        assert report.status == 'ready' and report.notified_at is None and report.recipients is None
        assert report.notify_attempts == scan_report_jobs.SCAN_REPORT_NOTIFY_MAX_ATTEMPTS and report.notify_error
        assert _schedule_row(schedule_id).last_error_i18n['msgid'].startswith(
            'The scheduled report was made, but nobody receives it')
        assert not scan_report_jobs.has_work(db.session, now=T0 + timedelta(minutes=1))
    finally:
        for pref in prefs:
            db.session.delete(pref)
        db.session.commit()


def test_an_smtp_failure_is_tried_once_more_by_the_next_sweep(app, world, fake, sent):
    from services import email_service, scan_report_jobs
    schedule_id = _schedule(world)
    report_id = _queued(world, schedule_id)
    sent.down = True
    assert _process(report_id) == 'ready'
    report = _report_row(report_id)
    assert (report.notified_at, report.notify_attempts, report.recipients) == (None, 1, None)
    assert report.notify_error
    with patch.object(email_service, 'send_scheduled_scan_report',
                      wraps=email_service.send_scheduled_scan_report) as sender:
        scan_report_jobs.run_sweep(clock=lambda: T0 + timedelta(minutes=1))
        assert sender.call_count == 1, 'the one retry'
        sent.down = False
        scan_report_jobs.run_sweep(clock=lambda: T0 + timedelta(minutes=2))
        assert sender.call_count == 1, 'no third e-mail'
    assert _report_row(report_id).notify_attempts == 2


def test_a_send_that_goes_through_on_the_retry_is_recorded(app, world, fake, sent):
    from services import scan_report_jobs
    schedule_id = _schedule(world)
    report_id = _queued(world, schedule_id)
    sent.down = True
    _process(report_id)
    sent.down = False
    stats = scan_report_jobs.run_sweep(clock=lambda: T0 + timedelta(minutes=1))
    assert stats['notified'] == 1
    report = _report_row(report_id)
    assert (report.notified_at, report.notify_error, report.notify_attempts) == (T0 + timedelta(minutes=1), None, 2)
    assert len(sent) == 2 and report.recipients


def test_outside_production_the_mail_is_suppressed_and_counts_as_sent(app, world, fake, sent):
    app.config['SETTINGS_SERVICE'].set('APP_MODE', 'development')
    schedule_id = _schedule(world)
    report_id = _queued(world, schedule_id)
    assert _process(report_id) == 'ready'
    assert sent == []
    assert _report_row(report_id).notified_at == T0


def test_an_unknown_kind_is_a_bug(app, world):
    from services import email_service
    with pytest.raises(ValueError):
        email_service.send_scheduled_scan_report(object(), ['a@example.com'], 'weekly')
