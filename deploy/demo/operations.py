"""What the invented company runs beside its findings: scans, reports, policies, rules, its own advisories.

Two calls of `load._Loader`: `before_uploads` (the deadline policy, which every upload reads, and the record of what the
seed stored about EPSS and KEV) and `after_uploads` (everything that needs the uploads to be there).

Nothing here can start, send or fetch anything, and a visitor cannot make it:

- Scanning is switched on so its pages look the way they do in a real installation, but no scan can be queued: the
  visitor's forms are refused (services/demo_mode.py), and for everybody else a scan needs an integration connection
  (guard.py refuses a demo that has one) or public cloning (written as off by load.SETTINGS). The dispatch mode is
  `runner`, so the application never starts a job itself, and the runners below exist only as rows: their token hash is
  a word, no token hashes to it, so nothing can ask for a job.
- Every seeded scan has ended. Every schedule is next due more than a day after the following reset.
- The PDF reports are drawn here by the product itself; their e-mail is marked as used up before that, so none is tried.
- Issue rules are in dry run and their switch is off. The active risk rules name packages no finding has.

The product's services write whatever a service exists for, each with its audit row (which keeps the true time, the
night of the reset). This module then writes the dates of its own rows, and by hand only what has no service or would
need a running scanner: how a scan ended, the two runners, the deadline policy and the risk rules.
"""
from datetime import datetime, time, timedelta
from types import SimpleNamespace

from deploy.demo import backdate

STAFF = 'tansy.brambleworth'
SCM_HOST = 'git.wobblewick.example.com'

# -- deadlines ----------------------------------------------------------------------------------------------------

#: The instance's own days (Critical 7, High 30, Medium 90, Low 180) stay as an installation starts with them.
SLA_PRODUCTS = (('Warehouse Operations', 'High', 45), ('Back Office', 'Medium', 120), ('Back Office', 'Low', 270))
SLA_PROJECTS = (('parcel-api', 'High', 21),)
#: By risk level, for the default prioritization engine. The shorter of this and the severity's days counts. Shorter
#: ones than these make a third of the open findings late, and the demo's story is that most are in time.
SLA_RISK = (('urgent', 30), ('needs_action', 90))

# -- scans --------------------------------------------------------------------------------------------------------

#: What the runners say they carry; the version is stored with each scan as well.
SCANNERS = {'Trivy': '0.77.0', 'Semgrep': '1.177.0', 'Gitleaks': '8.30.1'}
#: Two days ahead of the reset, so the "online" of a contact at most a minute old holds until the next one.
RUNNER_CONTACT = timedelta(days=2)
#: (name, tags, takes untagged scans, paused)
RUNNERS = (('depot-runner-1', (), True, False), ('dockside-runner-2', ('dast',), False, True))

#: (project, name, scanner, options, scope paths)
DEFINITIONS = (
    ('parcel-api', 'code-rules', 'Semgrep', {'severity_min': 'WARNING'}, ['src/main']),
    ('portal-web', 'packages-high-and-up', 'Trivy', {'severity': ['HIGH', 'CRITICAL']}, []),
    ('warehouse-api', 'packages', 'Trivy', {}, []),
    ('portal-notify', 'leaked-secrets', 'Gitleaks', {}, []),
)
#: (product, name, scanner, options): a template every project of the product inherits.
TEMPLATES = (('Parcel Platform', 'secrets-check', 'Gitleaks', {}),)
#: (project, definition, days from today to its next run, local time, on). At least three days ahead: see `schedules`.
SCHEDULES = (
    ('parcel-api', 'code-rules', 3, '02:30', True),
    ('portal-web', 'packages-high-and-up', 4, '03:00', True),
    ('warehouse-api', 'packages', 5, '01:15', True),
    ('portal-notify', 'leaked-secrets', 5, '02:00', False),
)

#: Scans a person started: (project, scanners, days ago, hour, minute, minutes it took, who, how it ended)
MANUAL_SCANS = (
    ('parcel-label-service', ('Gitleaks',), 26, 8, 40, 2, 'juniper.noodleman', 'succeeded'),
    ('portal-web', ('Trivy', 'Semgrep'), 24, 12, 5, 9, 'elif.bulutgezer', 'succeeded'),
    ('warehouse-sorter', ('Trivy', 'Semgrep'), 21, 7, 55, 11, 'ines.pepperpot', 'partial_success'),
    ('parcel-tracking-web', ('Trivy',), 17, 13, 20, 4, 'juniper.noodleman', 'succeeded'),
    ('office-billing', ('Trivy',), 13, 9, 10, 30, 'mert.zerdalioglu', 'timed_out'),
    ('office-billing', ('Trivy',), 13, 11, 25, 6, 'mert.zerdalioglu', 'succeeded'),
    ('warehouse-api', ('Trivy', 'Semgrep', 'Gitleaks'), 8, 14, 45, 13, STAFF, 'succeeded'),
    ('portal-bff', ('Trivy',), 6, 10, 30, 3, 'elif.bulutgezer', 'dead_letter'),
    ('portal-bff', ('Trivy',), 6, 11, 15, 5, 'elif.bulutgezer', 'succeeded'),
    ('portal-web', ('Trivy',), 4, 8, 20, 4, 'wren.gigglesford', 'succeeded'),
    ('parcel-api', ('Trivy', 'Gitleaks'), 1, 9, 35, 7, STAFF, 'succeeded'),
)

# -- reports ------------------------------------------------------------------------------------------------------

#: (project, environment, who asked, the report form's choices)
REPORTS = (
    ('portal-web', 'main', 'wren.gigglesford', {'run': 'current', 'states': ['open'], 'min_severity': 'High'}),
    ('office-billing', 'release', STAFF, {'run': 'latest'}),
)
#: (project, environment, cadence, days from today to a weekly one's next run)
REPORT_SCHEDULES = (('parcel-api', 'main', 'weekly', 4), ('office-billing', 'release', 'monthly', None))

# -- rules --------------------------------------------------------------------------------------------------------

#: (name, scope type, scope names, component, at most this severity, active, days ago, who). An active rule names a
#: package no finding of the demo has, so the nightly job accepts nothing and the stories stay as they are.
RISK_RULES = (
    ('Kernel headers in build images', 'global', (), 'linux-libc-dev', 'Low', True, 140, STAFF),
    ('Development web server, never deployed', 'product', ('Parcel Platform', 'Customer Portal'),
     'webpack-dev-server', 'Low', True, 75, STAFF),
    ('minimist in build scripts (until the upgrade)', 'project', ('warehouse-scanner-app',), 'minimist', 'Low', False,
     96, STAFF),
)
#: What issue_rule_service.create_rule takes; `scope` is a product's or a project's name.
ISSUE_RULES = (
    {'name': 'Known to be exploited, anywhere', 'scope_type': 'installation', 'kev_only': True, 'daily_cap': 10},
    {'name': 'Critical findings of the Parcel Platform', 'scope_type': 'portfolio', 'scope': 'Parcel Platform',
     'severities': ['Critical'], 'min_age_days': 1, 'daily_cap': 5},
    {'name': 'One issue per vulnerable library', 'scope_type': 'project', 'scope': 'portal-web',
     'severities': ['Critical', 'High'], 'categories': ['package'], 'grouping': 'component_version', 'daily_cap': 5},
)
#: Advisories about the company's own libraries, which exist nowhere: (title, severity, CVSS, text, affected package,
#: days ago written, published, withdrawn, reason)
ADVISORIES = (
    ('Label templates can read files of the server', 'High', 7.5,
     'wobblewick-label-kit resolves "include" paths in a label template without checking them. A customer who may '
     'upload a template can print any file the service can read. Update to 2.4.1; until then, turn off template '
     'uploads.',
     {'ecosystem': 'maven', 'package': 'com.example.wobblewick:wobblewick-label-kit',
      'vulnerable_version_range': '>=2.0.0, <2.4.1', 'first_patched_version': '2.4.1'}, 41, 39, None, None),
    ('Session cookie of the shared login widget is readable by scripts', 'Medium', 5.4,
     'The login widget sets its session cookie without HttpOnly. Combined with any script injection the session can be '
     'taken over. Fixed in 5.2.0.',
     {'ecosystem': 'npm', 'package': '@wobblewick/login-widget',
      'vulnerable_version_range': '<5.2.0', 'first_patched_version': '5.2.0'}, 88, 86, 80,
     'The widget was replaced by the sign-in page everywhere; no project uses it any more.'),
    ('Sorter client accepts any certificate', 'High', 7.4,
     'With the setting "depot_mode" the client does not verify the certificate of the sorter. To be confirmed with the '
     'Warehouse Crew before it is published.',
     {'ecosystem': 'pip', 'package': 'wobblewick-sorter-client',
      'vulnerable_version_range': '<1.9.0', 'first_patched_version': '1.9.0'}, 3, None, None, None),
)


def before_uploads(loader):
    _deadline_policy(loader)
    _intel_record(loader)


def after_uploads(loader):
    runner_id = _runners(loader)
    definitions = _definitions(loader)
    scheduled = _schedules(loader, definitions)
    _scan_history(loader, definitions, scheduled, runner_id)
    _reports(loader)
    _risk_rules(loader)
    _issue_rules(loader)
    _internal_advisories(loader)
    _dast_route(loader)
    _own_jobs(loader)


def _at(loader, days_ago, hour=9, minute=0):
    """A moment of the past in the plan's time (naive UTC, as the application stores it)."""
    return datetime.combine(loader.today - timedelta(days=days_ago), time(hour, minute))


def _staff(loader):
    return loader.users[STAFF]


def _environment(loader, project, name='main'):
    from models.native import NativeEnvironment
    return loader.db.session.query(NativeEnvironment).filter_by(
        product_id=loader.projects[project][0].id, name=name).one()


# -- before the uploads -------------------------------------------------------------------------------------------

def _deadline_policy(loader):
    from models.native import (NativePrioritizationEngine, SLAProductConfig, SLAProjectConfig, SLARiskConfig)
    from utils.audit import commit_audited_transaction, human_actor
    session = loader.db.session
    for name, severity, days in SLA_PRODUCTS:
        session.add(SLAProductConfig(product_type_id=loader.products[name].id, severity=severity, days=days))
    for name, severity, days in SLA_PROJECTS:
        session.add(SLAProjectConfig(product_id=loader.projects[name][0].id, severity=severity, days=days))
    engine = session.query(NativePrioritizationEngine).filter_by(is_default=True).one()
    for level, days in SLA_RISK:
        session.add(SLARiskConfig(engine_id=engine.id, risk_level=level, days=days))
    with backdate.happened(session, _at(loader, 75)):
        commit_audited_transaction('sla_override_bulk_update', target_type='sla_override_config',
                                   detail=f'Demo seed: {len(SLA_PRODUCTS)} product, {len(SLA_PROJECTS)} project and '
                                          f'{len(SLA_RISK)} risk level deadlines',
                                   session=session, actor=human_actor(_staff(loader)))


def _intel_record(loader):
    """The EPSS and KEV values load.intel() stored, recorded as what they are: values loaded by hand (`manual`), at the
    time and in the number the seed wrote them. Not a download: `auto` rows and the download jobs' runs stay empty."""
    from models.native import NativeVulnIntel, NativeVulnIntelIngestLog
    session = loader.db.session
    scored = session.query(NativeVulnIntel).filter(NativeVulnIntel.epss_score.isnot(None)).count()
    listed = session.query(NativeVulnIntel).filter(NativeVulnIntel.kev_listed.is_(True)).count()
    session.add(NativeVulnIntelIngestLog(source='epss', mode='manual', record_count=scored))
    session.add(NativeVulnIntelIngestLog(source='kev', mode='manual', record_count=listed))
    session.commit()


# -- scans --------------------------------------------------------------------------------------------------------

def _runners(loader):
    """Two rows no process stands behind. `scan_runner_registry.create_runner` would make a working token, so the row
    is written here: `token_hash` holds a word, and the application compares it with a SHA-256 in hexadecimal."""
    from models.manual_scan import ScanRunner
    from services import runner_protocol as protocol
    from services.scan_runner_registry import ACTION_CREATED, AUDIT_TARGET, sanitize_info
    from utils.audit import commit_audited_transaction, human_actor
    session = loader.db.session
    actor = human_actor(_staff(loader))
    info = sanitize_info({
        protocol.INFO_EXECUTOR: protocol.EXECUTOR_IN_PROCESS, protocol.INFO_CONTRACT: protocol.CONTRACT,
        protocol.INFO_PLATFORM: 'linux', protocol.INFO_ARCHITECTURE: 'amd64',
        protocol.INFO_FEATURES: {protocol.FEATURE_SCANNERS: SCANNERS,
                                 protocol.FEATURE_SCANNER_DATA: protocol.SCANNER_DATA_NONE,
                                 protocol.FEATURE_ISOLATION: protocol.ISOLATION_UID}})
    first = None
    for number, (name, tags, untagged, paused) in enumerate(RUNNERS, 1):
        contact = _at(loader, 0) + RUNNER_CONTACT if not paused else _at(loader, 12, 16, 20)
        runner = ScanRunner(
            name=name, token_hash=f'demo: no token, runner {number}', token_prefix='no token', tag_list=list(tags),
            run_untagged=untagged, paused=paused, executor=protocol.EXECUTOR_IN_PROCESS, contract=protocol.CONTRACT,
            info=info, last_contact_at=contact, created_by_user_id=actor.user_id, created_by_email=actor.email,
            created_at=_at(loader, 120 - 60 * (number - 1)))
        session.add(runner)
        session.flush()
        first = first or runner.id
        with backdate.happened(session, runner.created_at):
            commit_audited_transaction(ACTION_CREATED, target_type=AUDIT_TARGET, target_id=runner.id,
                                       detail=f"Runner '{name}' of the demo; it has no token and cannot connect",
                                       session=session, actor=actor)
    return first


def _definitions(loader):
    """{(project or product, name): definition}. A project's definition runs in its Environment `main` only."""
    from services import scan_definition_service
    session, staff, made = loader.db.session, _staff(loader), {}
    with backdate.happened(session, _at(loader, 60)):
        for project, name, scanner, options, paths in DEFINITIONS:
            made[project, name] = scan_definition_service.create_definition(
                session, staff, project_id=loader.projects[project][0].id, name=name, scanner=scanner, options=options,
                scope_paths=paths, environment_id=_environment(loader, project).id)
        for product, name, scanner, options in TEMPLATES:
            made[product, name] = scan_definition_service.create_definition(
                session, staff, product_type_id=loader.products[product].id, name=name, scanner=scanner,
                options=options)
    for definition in made.values():
        definition.created_at = _at(loader, 60)
        definition.updated_at = None
    session.commit()
    return made


def _schedules(loader, definitions):
    """The weekly schedules; [(schedule, project, definition, moment of a past run)] for the ones that are on.

    The next run is at least three days away and the reset comes every night, so no run is ever due. Were resets to
    stop, a due run would be refused for want of a connection and only write that reason on the schedule."""
    from services import scan_definition_runs as runs
    session, staff, past = loader.db.session, _staff(loader), []
    for project, name, days_ahead, local_time, enabled in SCHEDULES:
        audit = []
        with backdate.happened(session, _at(loader, 58)):
            schedule, _created = runs.stage_schedule(
                session, staff, project=loader.projects[project][0], definition=definitions[project, name],
                cadence='weekly', weekday=(loader.today + timedelta(days=days_ahead)).weekday(),
                local_time=local_time, enabled=enabled, staged_audit=audit)
            schedule.created_at = _at(loader, 58)
            runs.commit_staged(session, audit)
        # The slots before the next one, a week apart; a schedule that is off ran last before it was turned off.
        next_slot = schedule.next_run_at or _next_slot(schedule)
        slots = [next_slot - timedelta(weeks=weeks) for weeks in ((4, 3, 2, 1) if enabled else (4,))]
        slots = [slot for slot in slots if slot > _at(loader, 27, 0)]
        past += [(schedule, project, definitions[project, name], slot) for slot in slots]
        schedule.last_run_at = schedule.last_success_at = slots[-1] if slots else next_slot - timedelta(weeks=4)
        schedule.updated_at = None
        session.commit()
    return past


def _next_slot(schedule):
    """Where the next run would be, naive UTC; a schedule that is off stores none."""
    from services.scan_schedule_service import next_run_at
    moment = next_run_at(cadence=schedule.cadence, weekday=schedule.weekday, local_time=schedule.local_time,
                         timezone_name=schedule.timezone)
    return moment.replace(tzinfo=None)


def _scan_history(loader, definitions, scheduled, runner_id):
    """Finished scans, oldest first, so their numbers rise with time. Each is queued through the product's own
    enqueue, which calls nothing outside, and then moved to its end. The scans carry no import: every upload of the
    demo came from the CI pipeline, and a scan that claimed one would say otherwise."""
    from services import manual_scan_service
    settings = manual_scan_service.get_settings(loader.app)
    if not settings.enabled:
        raise RuntimeError('MANUAL_SCAN_ENABLED is off: load.SETTINGS writes it')
    entries = []
    for project, scanners, days_ago, hour, minute, minutes, who, ending in MANUAL_SCANS:
        entries.append((_at(loader, days_ago, hour, minute), project, scanners, minutes, loader.users[who], None,
                        ending))
    for index, (schedule, project, definition, slot) in enumerate(scheduled):
        requester = SimpleNamespace(id=f'schedule:{schedule.id}', email=None, name='Scheduled scan', role='system',
                                    actor_type='system', api_token_id=None, api_token_prefix=None)
        entries.append((slot, project, (definition.scanner,), 3 + index % 4, requester, definition, 'succeeded'))
    for entry in sorted(entries, key=lambda e: (e[0], e[1])):
        _finished_scan(loader, settings, runner_id, *entry)


def _commit_before(loader, project, moment):
    """The commit of the project's newest upload from `main` before `moment`."""
    uploads = [u for u in loader.plan['uploads'] if u['project'] == project and u['environment'] == 'main'
               and loader.today - timedelta(days=u['days_ago']) <= moment.date()]
    return min(uploads, key=lambda u: u['days_ago'])['commit']


def _finished_scan(loader, settings, runner_id, queued, project, scanners, minutes, requester, definition, ending):
    from models.manual_scan import ManualScanTask
    from services import manual_scan_service, runner_lease_service, runner_protocol, scan_definition_service
    from utils.audit import human_actor, system_actor
    from utils.errors import LocalizedError, N_
    session = loader.db.session
    by_schedule = str(requester.id).startswith('schedule:')
    snapshot = scan_definition_service.apply_definition({}, definition) if definition is not None else {}
    with backdate.happened(session, queued):
        job = manual_scan_service.enqueue_manual_scan(
            session, environment=_environment(loader, project), ref='main', scanners=list(scanners),
            scm={'uri': f'https://{SCM_HOST}/{project}', 'host': SCM_HOST, 'project_path': project},
            commit_sha=_commit_before(loader, project, queued), settings=settings, requested_by=requester,
            scope_paths=list(definition.scope_paths or []) if definition is not None else None,
            config_snapshot=snapshot, definition_id=definition.id if definition is not None else None,
            definition_version=definition.version if definition is not None else None,
            now=queued,
            audit_action='scheduled_scan_enqueued' if by_schedule else 'manual_scan_enqueued',
            audit_actor=system_actor(f'Scan schedule {requester.id}') if by_schedule else human_actor(requester),
            audit_detail=f'Demo seed: a finished scan of {project}')
    started, finished = queued + timedelta(seconds=20), queued + timedelta(minutes=minutes)
    # Each ending in the application's own words, so the pages show it in the reader's language.
    errors = {
        'timed_out': LocalizedError(N_('The scan exceeded its deadline.')),
        'dead_letter': LocalizedError(
            runner_lease_service.RUNNER_FAILURE_SENTENCES[runner_protocol.REASON_RUNNER_SHUTDOWN]),
        'partial_success': LocalizedError(N_('The runner finished without delivering this report.')),
    }
    job.attempt, job.runner_id = 1, runner_id
    manual_scan_service.advance_to(session, job, 'running', now=started)
    job_error = errors[ending] if ending in ('timed_out', 'dead_letter') else None
    if not manual_scan_service.advance_to(session, job, ending, error=job_error, now=finished):
        raise RuntimeError(f'a scan of {project} could not be ended as {ending}')
    stages = _stage_times(started, finished, scanners, uploaded=ending not in ('timed_out', 'dead_letter'))
    for task in job.tasks:
        failed = ending != 'succeeded' and task.scanner == scanners[-1]
        task.attempt, (task.started_at, task.finished_at) = 1, stages[task.scanner]
        task.scanner_version = SCANNERS[task.scanner]
        task.created_at = queued
        task.status = ManualScanTask.STATUS_SUCCEEDED
        if failed:
            task.status = (ManualScanTask.STATUS_TIMED_OUT if ending == 'timed_out' else ManualScanTask.STATUS_FAILED)
            manual_scan_service.set_error(task, errors[ending])
    job.created_at, job.started_at, job.finished_at, job.resources_cleaned_at = queued, started, finished, finished
    job.updated_at = finished
    job.runner_leased_at = started
    _log(session, job, settings, project, stages, ending, last=scanners[-1])
    session.commit()


def _stage_times(started, finished, scanners, uploaded):
    """{stage: (start, end)}: the checkout, the scanners one after the other, and the upload when there was one."""
    times = {'checkout': (started, started + timedelta(seconds=7))}
    end = finished - timedelta(seconds=9) if uploaded else finished
    each = (end - times['checkout'][1]) // len(scanners)
    for number, scanner in enumerate(scanners):
        times[scanner] = (times['checkout'][1] + number * each, times['checkout'][1] + (number + 1) * each)
    if uploaded:
        times['uploader'] = (end, finished)
    return times


def _log(session, job, settings, project, stages, ending, last):
    """The timeline and a short log, stored the way a runner's are. The log says in its first line that it is a sample,
    and tells no number a page could contradict."""
    from services import scan_log_service
    timeline = {}
    for name, (start, end) in stages.items():
        failed = name == last and ending != 'succeeded'
        cut = failed and ending != 'partial_success'
        if name == 'checkout':
            container, said = name, ['Sample log of the demo: no runner produced it.',
                                     f'checkout: {project}, branch {job.ref}, commit {job.commit_sha[:12]}',
                                     'checkout: done']
        elif name == 'uploader':
            container, said = name, ['upload: the reports were handed over', 'upload: done']
        else:
            container = f'scanner-{name.lower()}'
            said = [f'{name} {SCANNERS[name]}: scanning the source of {project}',
                    f'{name}: stopped before it finished' if cut else
                    f'{name}: ended without a report' if failed else f'{name}: finished, report written']
        moments = [start + (end - start) * number // len(said) for number in range(len(said) - 1)] + [end]
        lines = ''.join(f'{moment:%Y-%m-%dT%H:%M:%S.%f}000Z {line}\n' for moment, line in zip(moments, said))
        scan_log_service.append_runner_trace(session, job, attempt=1, stage=container, first=0,
                                             data=lines.encode(), settings=settings)
        timeline[container] = {'started_at': f'{start:%Y-%m-%dT%H:%M:%SZ}', 'finished_at': f'{end:%Y-%m-%dT%H:%M:%SZ}',
                               'exit_code': 137 if cut else 1 if failed else 0,
                               'reason': 'Error' if failed else 'Completed'}
    job.stage_timeline = timeline


# -- reports ------------------------------------------------------------------------------------------------------

def _reports(loader):
    """Reports drawn by the product's own job, and the schedules. The report of tonight is dated tonight; it was
    asked for the evening before."""
    from services import scan_report_jobs, scan_report_schedule_service, scan_report_service
    session = loader.db.session
    for project, environment, who, options in REPORTS:
        scope = scan_report_service.resolve_scope(_environment(loader, project, environment), None, None,
                                                  dict(options, language='en'))
        with backdate.happened(session, _at(loader, 1, 18)):
            report = scan_report_service.enqueue(scope, None, loader.users[who])
        # The e-mail's tries are used up before there is anything to send: `_notify_due` never holds for this row.
        report.notify_attempts = scan_report_jobs.SCAN_REPORT_NOTIFY_MAX_ATTEMPTS
        session.commit()
        outcome = scan_report_jobs.process_report(report.id, 'demo-seed')
        if outcome != scan_report_jobs.READY:
            raise RuntimeError(f'the report of {project} ended {outcome!r}')
    for project, environment, cadence, days_ahead in REPORT_SCHEDULES:
        form = {'cadence': cadence, 'environment_id': str(_environment(loader, project, environment).id),
                'run': 'latest', 'language': 'en'}
        if cadence == 'weekly':
            form['weekday'] = str((loader.today + timedelta(days=days_ahead)).weekday())
        else:
            # Whichever of the two is not among the next days.
            form['day_of_month'] = '1' if 2 <= loader.today.day <= 20 else '15'
        with backdate.happened(session, _at(loader, 45)):
            schedule = scan_report_schedule_service.create(form, _staff(loader))
        schedule.created_at = _at(loader, 45)
        session.commit()


# -- rules and advisories -----------------------------------------------------------------------------------------

def _risk_rules(loader):
    """Rules of /config/rules, written as that page writes them (it has no service)."""
    from models.dashboard import AutoRiskAcceptanceRule
    from utils.audit import commit_audited_transaction, human_actor
    session = loader.db.session
    for name, scope, targets, component, severity, active, days_ago, who in RISK_RULES:
        ids = [str((loader.products[t] if scope == 'product' else loader.projects[t][0]).id) for t in targets]
        user = loader.users[who]
        rule = AutoRiskAcceptanceRule(
            rule_name=name, target_type=scope, target_id=int(ids[0]) if ids else None,
            target_ids=','.join(ids) or None, component_name=component, max_severity=severity, is_active=active,
            created_at=_at(loader, days_ago), created_by_id=user.id, created_by_name=user.name,
            created_by_email=user.email)
        session.add(rule)
        session.flush()
        with backdate.happened(session, rule.created_at):
            commit_audited_transaction('create_auto_rule', target_type='auto_risk_acceptance_rule', target_id=rule.id,
                                       detail=f'Created rule {name}', session=session, actor=human_actor(user))


def _issue_rules(loader):
    """Saved in dry run, as every new rule is. ISSUE_RULES_ENABLED stays off, and there is no tracker to write to."""
    from services import issue_rule_service
    session = loader.db.session
    for number, entry in enumerate(ISSUE_RULES):
        data = {key: value for key, value in entry.items() if key != 'scope'}
        if entry['scope_type'] == 'portfolio':
            data['scope_id'] = loader.products[entry['scope']].id
        elif entry['scope_type'] == 'project':
            data['scope_id'] = loader.projects[entry['scope']][0].id
        with backdate.happened(session, _at(loader, 50 - 12 * number)):
            rule = issue_rule_service.create_rule(data, _staff(loader))
        rule.created_at = _at(loader, 50 - 12 * number)
        rule.updated_at = rule.created_at
        loader.db.session.commit()


def _internal_advisories(loader):
    """Published ones reach the advisory table like any other; no project uses these packages, so nothing matches."""
    from services import internal_advisory_service as service
    session, staff = loader.db.session, _staff(loader)
    for title, severity, cvss, text, affected, written, published, withdrawn, reason in ADVISORIES:
        with backdate.happened(session, _at(loader, written)):
            advisory = service.create_draft(session, staff, title=title, description=text, severity=severity,
                                            cvss_score=cvss, affected=[affected])
        if published is not None:
            with backdate.happened(session, _at(loader, published)):
                service.publish(session, advisory.id, staff)
        if withdrawn is not None:
            with backdate.happened(session, _at(loader, withdrawn)):
                service.withdraw(session, advisory.id, staff, reason=reason)
        advisory.created_at = advisory.updated_at = _at(loader, written)
        if published is not None:
            advisory.published_at = advisory.updated_at = _at(loader, published)
        if withdrawn is not None:
            advisory.withdrawn_at = advisory.updated_at = _at(loader, withdrawn)
        session.commit()


def _dast_route(loader):
    """One DAST routing rule, which says what already happens: this host's findings are in this project."""
    from services import dast_route_service
    from utils.audit import human_actor
    session, project = loader.db.session, loader.projects['parcel-tracking-web'][0]
    with backdate.happened(session, _at(loader, 70)):
        route = dast_route_service.save_route(
            loader.db.session, product_id=loader.products['Parcel Platform'].id,
            host='parcel-tracking-web.wobblewick.example.com', path_prefix='', target_project_id=project.id,
            actor=human_actor(_staff(loader)))
    route.created_at = _at(loader, 70)
    loader.db.session.commit()


# -- the night's own jobs -----------------------------------------------------------------------------------------

def _own_jobs(loader):
    """Three jobs that only read and write this database, run here for real, so Job Health has their run. The reset
    replaces the runs of the night before, and these would otherwise come too late (or, before 04:00, be wiped)."""
    from services.metrics_flow_service import run_sla_outcome_freeze
    from services.parser_health_service import run_daily
    from services.settings_meaning_check import run_settings_meaning_check
    from services.settings_service import SettingsService
    loader.db.session.commit()
    run_sla_outcome_freeze(loader.app, today=loader.today)
    run_settings_meaning_check(SettingsService())
    run_daily(loader.db.session, loader.today)
