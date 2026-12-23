"""SCANCFG-03: a scan definition at the centre of its runs and schedules (internal plan SCANCFG-03
runs.md).

Three things live here, each one used by more than one page:

* saving the settings of a plain run as a definition, and a schedule that runs it, staged in the caller's transaction
  (`stage_definition`, `stage_schedule`): the run form commits them with the job it queues (`prepare_and_enqueue`
  commits once), "Save only" and the schedule form commit them alone (`commit_staged`). Each write stages its own
  audit row; nothing is committed half;
* what a definition did and will do: its last run and its next scheduled run on the definitions list
  (`activity`, two statements for the whole list), its recent runs and the schedules that use it on its edit page
  (`recent_runs`, `schedules_using`);
* the count chip of the project page's Scan menu (`runnable_count`, one statement).

Owner decision (2026-10-23): every schedule runs a definition. `stage_schedule` refuses one without; migration 254
gave each schedule that had none a definition of its own where its stored settings fit one (one scanner with
definition options).
"""
import re
from dataclasses import dataclass

from sqlalchemy import and_, exists, func, select

from models.manual_scan import ManualScanJob, ScanDefinition, ScanSchedule
from services import scan_definition_service as sds
from utils.errors import N_

#: How many runs the edit page lists.
RECENT_RUNS = 10
SCHEDULE_TIMEZONE = 'Europe/Istanbul'
CADENCES = ('daily', 'weekly')

_NAME_JUNK = re.compile(r'[^A-Za-z0-9._-]+')
_DASHES = re.compile(r'-{2,}')


def suggest_name(scanner, scope_paths=None, ref=None) -> str:
    """A definition name from the scanner, the scope and the branch: `semgrep-services-api-main`. Only the characters
    a definition name takes (`scan_definition_service.validate_name`), at most its length. The run form's script
    writes the same suggestion as the person types (`static/js/secops.js` `initKeepSettings`)."""
    parts = [str(scanner or 'scan')]
    parts.extend(str(path) for path in (scope_paths or []) if path)
    if ref:
        text = str(ref).strip()
        parts.append(text[len('refs/heads/'):] if text.startswith('refs/heads/') else text)
    name = _DASHES.sub('-', _NAME_JUNK.sub('-', '-'.join(parts).replace('/', '-'))).strip('-._').lower()
    name = name[:sds.NAME_MAX_LENGTH].rstrip('-._')
    return name or 'scan'


def definition_options(scanner, semgrep_rulesets=None, registry_login=None) -> dict:
    """The definition options a plain run's settings stand for: a Semgrep run's rulesets and (MS-07C-SEL) a Trivy Image
    run's registry login choice, nothing else (a plain run has no other option; a blank ruleset choice means the
    installation's default, and no login choice means the image's host decides, which is what an unset option says)."""
    if scanner == 'Semgrep':
        rulesets = [value for value in (semgrep_rulesets or []) if value]
        if rulesets:
            return {'rulesets': rulesets}
    if scanner == 'Trivy Image' and registry_login not in (None, ''):
        return {'registry_login': registry_login}
    return {}


def can_hold(scanner) -> bool:
    """Whether a definition can be written for `scanner` (it has a definition option catalogue)."""
    return scanner in sds.SCANNER_OPTION_CATALOG


def stage_definition(session, user, *, project_id, scanner, scope_paths=None, semgrep_rulesets=None, name=None,
                     ref=None, settings=None, staged_audit, registry_login=None):
    """Stage a new definition of Project `project_id` from a plain run's settings; nothing is committed. A blank
    `name` is the suggestion (`suggest_name`). The service checks everything it checks for the form: the rights,
    the name (unique in the Project: a duplicate is a `ScanDefinitionConflict`), the scanner and the scope."""
    if not scanner:
        raise sds.ScanDefinitionError(N_('Choose one scanner to save these settings as a scan definition.'))
    if not can_hold(scanner):
        raise sds.ScanDefinitionError(N_('%(scanner)s has no scan definition options.'), scanner=str(scanner)[:50])
    chosen = (name or '').strip() or suggest_name(scanner, scope_paths, ref)
    return sds.create_definition(
        session, user, project_id=project_id, name=chosen, scanner=scanner,
        options=definition_options(scanner, semgrep_rulesets, registry_login), scope_paths=list(scope_paths or []),
        settings=settings, staged_audit=staged_audit)


def read_schedule(form, prefix=''):
    """(cadence, weekday, local_time) of a posted schedule. `prefix` names the run form's fields (`schedule_`)."""
    cadence = (form.get(f'{prefix}cadence') or 'daily').strip().lower()
    weekday = form.get(f'{prefix}weekday', type=int) if cadence == 'weekly' else None
    local_time = (form.get(f'{prefix}local_time') or '02:00').strip()
    return cadence, weekday, local_time


def stage_schedule(session, user, *, project, definition, cadence, weekday, local_time, enabled=True,
                   staged_audit, now=None):
    """Stage the schedule of `project` (a Project has one; an existing one is changed) to run `definition`; nothing is
    committed. Returns `(schedule, created)`. Every schedule runs a definition (owner decision 2026-10-23), so None is
    refused. The schedule keeps the definition's scanner and scope as what its list shows; `definition_id` is what
    runs. The audit row (`scan_schedule_created` / `scan_schedule_updated`) is staged into `staged_audit`."""
    from services.scan_schedule_service import next_run_at
    from utils.audit import human_actor, log_action
    if definition is None:
        raise sds.ScanDefinitionError(N_('A schedule runs a saved scan definition: choose one, or save the settings '
                                         'as a new one.'))
    if project.prod_type_id is None:
        raise sds.ScanDefinitionError(N_('The Project must belong to a Product before it can be scheduled.'))
    sds.require_manage(user, project.id)
    sds.assert_schedulable(definition)      # DAST-20-C: a ZAP definition is scheduled too (its own Environment)
    sds.assert_runs_now(definition)
    next_slot = next_run_at(cadence=cadence, weekday=weekday, local_time=local_time,
                            timezone_name=SCHEDULE_TIMEZONE, after=now)
    actor = human_actor(user)
    schedule = session.query(ScanSchedule).filter_by(project_id=project.id).first()
    created = schedule is None
    if created:
        schedule = ScanSchedule(project_id=project.id, product_id=project.prod_type_id,
                                created_by_email=actor.email or None)
        session.add(schedule)
    schedule.product_id = project.prod_type_id
    schedule.enabled = bool(enabled)
    schedule.cadence = cadence
    schedule.weekday = weekday
    schedule.local_time = local_time
    schedule.timezone = SCHEDULE_TIMEZONE
    schedule.scope_paths = list(definition.scope_paths or [])
    schedule.scanners = [definition.scanner]
    schedule.definition_id = definition.id
    schedule.next_run_at = next_slot
    schedule.last_error = None
    schedule.last_error_i18n = None
    session.flush()
    detail = (f'Scan schedule for Product {project.prod_type_id}, Project {project.id}: {cadence} '
              f'{local_time}, definition={definition.name}')
    if definition.scanner in sds.DEFINITION_ONLY_SCANNERS:
        # DAST-20-C: what the schedule will do to which host, in the row that records the decision (host only).
        from services import dast_target
        options = definition.options or {}
        try:
            host = dast_target.parse_target(options.get('target_url')).host
        except dast_target.TargetRefused:
            host = '?'
        detail += f'; DAST {options.get("mode") or "passive"} scan of {host}'
    staged_audit.append(log_action(
        'scan_schedule_created' if created else 'scan_schedule_updated', target_type='scan_schedule',
        target_id=str(schedule.id),
        detail=detail,
        session=session, commit=False, actor=actor))
    return schedule, created


def commit_staged(session, staged_audit):
    """Commit what was staged and forward its audit rows (after the commit, as `commit_audited_transaction` does);
    roll everything back on a failure."""
    try:
        session.commit()
    except Exception:
        session.rollback()
        raise
    forward_staged(staged_audit)


def forward_staged(staged_audit):
    from utils.audit import forward_audit
    for entry in staged_audit or ():
        if entry is not None:
            forward_audit(entry)


# -- what a definition did and will do ------------------------------------------------------------------------------

@dataclass(frozen=True)
class LastRun:
    job_id: int
    status: str
    at: object


def last_runs(session, project_id, definition_ids) -> dict:
    """definition id -> its latest run in Project `project_id` (`LastRun`), one statement for every id. A template's
    runs in other projects are not this project's."""
    ids = sorted({definition_id for definition_id in definition_ids if definition_id})
    if not ids or project_id is None:
        return {}
    rows = session.execute(
        select(ManualScanJob.definition_id, ManualScanJob.id, ManualScanJob.status,
               func.coalesce(ManualScanJob.finished_at, ManualScanJob.started_at, ManualScanJob.queued_at))
        .where(ManualScanJob.definition_id.in_(ids), ManualScanJob.project_id == project_id)
        .distinct(ManualScanJob.definition_id)
        .order_by(ManualScanJob.definition_id, ManualScanJob.id.desc())).all()
    return {definition_id: LastRun(job_id, status, at) for definition_id, job_id, status, at in rows}


def next_runs(session, project, definitions) -> dict:
    """definition id -> the schedule of `project` that runs it next (enabled, with a next slot). A Project has one
    schedule, so one statement. The schedule names its definition by id and runs the row that name resolves to in the
    Project (SCANCFG-02 K4), so it is shown on that row: an override stands in for its template."""
    schedule = (session.query(ScanSchedule)
                .filter(ScanSchedule.project_id == project.id, ScanSchedule.enabled.is_(True),
                        ScanSchedule.next_run_at.isnot(None), ScanSchedule.definition_id.isnot(None))
                .first())
    if schedule is None:
        return {}
    by_id = {definition.id: definition for definition in definitions}
    named = by_id.get(schedule.definition_id)
    if named is None:
        return {}
    own = [definition for definition in definitions
           if definition.project_id == project.id and definition.name.lower() == named.name.lower()]
    runs = own[0] if own else named
    return {runs.id: schedule}


def activity(session, project, definitions) -> dict:
    """definition id -> {'last': LastRun or None, 'next': ScanSchedule or None} for the definitions list."""
    definitions = list(definitions)
    last = last_runs(session, project.id, [definition.id for definition in definitions])
    upcoming = next_runs(session, project, definitions)
    return {definition.id: {'last': last.get(definition.id), 'next': upcoming.get(definition.id)}
            for definition in definitions}


def recent_runs(session, definition_id, *, project_id=None, limit=RECENT_RUNS):
    """The latest runs of a definition, newest first: `(job, project_name)`; one statement. `project_id` narrows them to
    one Project (a Project's own definition runs only there; a template runs in every Project of its Product)."""
    from models.native import NativeProject
    query = (session.query(ManualScanJob, NativeProject.name)
             .outerjoin(NativeProject, NativeProject.id == ManualScanJob.project_id)
             .filter(ManualScanJob.definition_id == definition_id))
    if project_id is not None:
        query = query.filter(ManualScanJob.project_id == project_id)
    return query.order_by(ManualScanJob.id.desc()).limit(limit).all()


def schedules_using(session, definition_id):
    """The schedules that name a definition: `(schedule, project_name)`, one statement."""
    from models.native import NativeProject
    return (session.query(ScanSchedule, NativeProject.name)
            .join(NativeProject, NativeProject.id == ScanSchedule.project_id)
            .filter(ScanSchedule.definition_id == definition_id)
            .order_by(NativeProject.name.asc(), ScanSchedule.id.asc()).all())


def runnable_count(session, project) -> int:
    """How many definitions `project` (a `NativeProject`) can run now: its own live, turned-on rows plus its Product's
    live, turned-on templates that none of its own live rows shadows (an override or an opt-out). One statement; the
    number on the Scan menu's "Scan definitions" item."""
    own = select(func.count()).select_from(ScanDefinition).where(
        ScanDefinition.project_id == project.id, ScanDefinition.deleted_at.is_(None),
        ScanDefinition.enabled.is_(True)).scalar_subquery()
    if project.prod_type_id is None:
        return int(session.execute(select(own)).scalar() or 0)
    shadow = ScanDefinition.__table__.alias('shadow')
    templates = select(func.count()).select_from(ScanDefinition).where(
        ScanDefinition.product_type_id == project.prod_type_id, ScanDefinition.deleted_at.is_(None),
        ScanDefinition.enabled.is_(True),
        ~exists().where(and_(shadow.c.project_id == project.id, shadow.c.deleted_at.is_(None),
                             func.lower(shadow.c.name) == func.lower(ScanDefinition.name)))).scalar_subquery()
    return int(session.execute(select(own + templates)).scalar() or 0)


def job_scanner(job):
    """The one scanner of a job, or None when it ran several (a definition holds one)."""
    scanners = {task.scanner for task in getattr(job, 'tasks', None) or [] if task.scanner}
    return next(iter(scanners)) if len(scanners) == 1 else None


def job_settings(job) -> dict:
    """What a definition saved from `job` would hold: scanner, scope and (Semgrep) rulesets, from the job's own
    record (`scope_paths`, the frozen `config_snapshot`). Empty when the job ran several scanners or one no definition
    can hold."""
    scanner = job_scanner(job)
    if not can_hold(scanner):
        return {}
    snapshot = getattr(job, 'config_snapshot', None) or {}
    rulesets = snapshot.get('semgrep_rulesets') if scanner == 'Semgrep' else None
    if isinstance(rulesets, str):
        rulesets = [item for item in rulesets.split(',') if item]
    return {'scanner': scanner, 'scope_paths': list(getattr(job, 'scope_paths', None) or []),
            'semgrep_rulesets': list(rulesets or []), 'ref': getattr(job, 'ref', None),
            'name': suggest_name(scanner, getattr(job, 'scope_paths', None), getattr(job, 'ref', None))}
