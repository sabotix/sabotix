"""Manual scan routes: the Run Scan form, the status page, and the callback.

Thin by design. Access control and refusals live in the services; this module
turns a request into a service call and a service error into an HTTP status.
The one thing it decides is *who may do this*:

* reading a scan's status and reports: any project access the rest of the app
  would grant (viewer and up);
* starting one (the Run scan form, its scope check and "Run now" of a saved definition): developer and up
  (`SCAN_START_LEVELS`, MS-RUN-DEV-01);
* cancelling or retrying one, scheduling, and writing saved definitions: maintainer and up (`MAINTAINER_LEVELS`);
  both are resolved through `environment.product_id` -> `NativeProject`, never through the legacy engagement chain.

The callback endpoint is the exception: it is not a user route at all. It is
authenticated by the job-scoped credential and is deliberately exempt from CSRF
(it is a machine POST from inside the cluster, with its own credential).
"""

import logging

from sqlalchemy import func

from flask_babel import gettext
from flask import (Blueprint, abort, current_app, flash, jsonify, redirect,
                   render_template, request, url_for)
from flask_login import current_user, login_required
from werkzeug.exceptions import HTTPException

from models import db
from models.manual_scan import (ManualScanJob, ManualScanTask, ManualScanReport,
                                ScanSchedule)
from models.native import (NativeEnvironment, NativeProject, NativeFinding,
                           NativeFindingObservation)
from services import manual_scan_service as ms
from services import manual_scan_callback_service as callback_service
from services import manual_scan_scm_service as scm
from services import scan_runner_service as runner
from services import scan_runner_view_service as runner_view
from services import licence_gate
from services.setting_registry import default_of
from services.access_service import get_all_project_access_levels, get_project_access_level
from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
from services.scope_options_service import (options_for, options_from_rows, require_offered,
                                            restrict_environments)
from utils.audit import log_action
from utils.content_disposition import content_disposition
from utils.roles import ADMIN, is_read_only, reads_everything, role_of
from utils.stored_text import i18n_text
from utils.errors import (AdminInputError, LocalizedError, internal_error_flash, internal_error_response,
                          log_internal_error, N_)

logger = logging.getLogger(__name__)

manual_scans_bp = Blueprint('manual_scans', __name__)

MAINTAINER_LEVELS = ('maintainer', 'owner')
#: MS-RUN-DEV-01: who may START a scan (the Run scan form and its POST, the scope check, "Run now" of a saved
#: definition): a Project's developer too. Cancelling, retrying, schedules and definition writes stay on
#: `MAINTAINER_LEVELS`; do not widen those through this name.
SCAN_START_LEVELS = ms.SCAN_START_LEVELS
#: Statuses offered in the list filter, in lifecycle order.
FILTER_STATUSES = (ms.QUEUED, ms.DISPATCHING, ms.RUNNING, ms.IMPORTING,
                   ms.SUCCEEDED, ms.PARTIAL_SUCCESS, ms.FAILED, ms.TIMED_OUT,
                   ms.CANCELLED, ms.DEAD_LETTER)
LIST_PAGE_SIZE = 50


def _access_level(project_id):
    """The current user's level on `project_id`, resolved once per request and Project: the Run scan form asks for it
    for the scope check, the locked definition and "Keep these settings" (MS-RUN-DEV-01), each a few statements."""
    if project_id is None:
        return None
    if getattr(current_user, 'role', None) in ('admin', 'sec_admin'):
        return 'owner'
    seen = request.environ.setdefault('scan_access_levels', {})
    if project_id not in seen:
        seen[project_id] = get_project_access_level(current_user, project_id)
    return seen[project_id]


def _require_access(job, levels=None):
    """Refuse a job the current user has no business seeing or touching."""
    level = _access_level(job.project_id)
    if level is None:
        abort(403)
    if levels is not None and level not in levels:
        abort(403)
    return level


def _recipient_warning(project, level):
    """RUNSCAN-05: warning payload when `project` resolves to no scan e-mail recipients, else None.

    Uses `NotificationService.has_recipients` (the same resolution as the sender, once per page
    render). The link to the project's Notification Settings page is offered only to people who
    may edit that page (`config.config_product_notifications`: maintainer, owner, admin, sec_admin,
    never a read-only role); everyone else sees the warning text without a link.
    """
    if project is None:
        return None
    from services.notification_service import NotificationService
    if NotificationService.has_recipients(db.session, project):
        return None
    can_edit = level in MAINTAINER_LEVELS and not is_read_only(current_user)
    return {
        'settings_url': (url_for('config.config_product_notifications', prod_id=project.id)
                         if can_edit else None),
    }


def _visible_access_map():
    """project_id -> access level, for filtering a page of jobs.

    KC-03: the read scope is `reads_everything` (admin, sec_admin, manager), not the write tuple: a manager sees every
    job as an admin does. What the map decides besides reading (`options_for(user, 'scan')`) refuses a read-only role."""
    if reads_everything(current_user):
        return None  # no restriction
    if not getattr(current_user, 'is_authenticated', False):
        return {}
    return get_all_project_access_levels(current_user)


def _can_see(access_map, job):
    if access_map is None:
        return True
    return access_map.get(job.project_id) is not None


def _environment_or_404(environment_id):
    environment = db.session.get(NativeEnvironment, environment_id)
    if environment is None:
        abort(404)
    return environment


def _environment_name_map(jobs):
    env_ids = {job['environment_id'] for job in jobs}
    if not env_ids:
        return {}
    rows = (db.session.query(NativeEnvironment.id, NativeEnvironment.name)
            .filter(NativeEnvironment.id.in_(env_ids))
            .all())
    return {env_id: name for env_id, name in rows}


def _manifest_preview(environment, ref, scope_paths, settings):
    """Resolve the ref and detect manifests, without queueing anything.

    Shown before the scan is queued so "this scope cannot answer the question
    you are asking" is visible up front rather than as a clean result later.
    """
    # MS-PUBLIC-01: one of the three callers that let a public repository through without a connection; its refs and
    # tree are then read without a token (`scm.client_for_target`).
    target = ms.resolve_scm_target(environment, settings=settings, allow_public=True)
    resolved_ref = ms.validate_ref(ref)
    scope = ms.normalize_scope_paths(scope_paths)
    client = scm.client_for_target(target)
    sha = client.resolve_ref(target['project_path'], resolved_ref)
    if not sha:
        raise scm.ScmLookupError(
            N_('Could not resolve %(resolved_ref)r in %(project_path)s.'), resolved_ref=resolved_ref, project_path=target["project_path"])
    sha = ms.validate_commit_sha(sha)
    paths, truncated = client.list_repository_tree(target['project_path'], sha, scope_paths=scope)
    snapshot = scm.detect_manifests(paths, scope, truncated=truncated)
    snapshot.update({'commit_sha': sha, 'ref': resolved_ref})
    if settings.build_sca_enabled and any(m.get('ecosystem') == 'nuget' for m in snapshot.get('build_required') or []):
        # MS-07N section 6: the root NuGet.Config's feeds and the profiles that cover them, before anything is queued.
        # A hint only: it never refuses (the sandbox decides), and a failed read shows no chip.
        try:
            snapshot['nuget_feeds'] = scm.nuget_feed_check(client, target['project_path'], sha, paths, settings)
        except Exception:
            db.session.rollback()
            logger.warning('Manual scan preview: the NuGet feed check could not be made.', exc_info=True)
            snapshot['nuget_feeds'] = None
    return snapshot


def _build_resolution_of(task, reports, job=None):
    """The `build_resolution` artifact of the task's latest attempt, read for the page (`build_resolution_summary`);
    None when the task has none."""
    from services.scan_diagnostics_service import build_resolution_summary
    if 'build_resolution' not in (task.expected_report_kinds or []):
        return None
    attempt = int(task.attempt or 0)
    receipt = next((r for r in reversed(reports)
                    if r.report_kind == 'build_resolution' and int(r.attempt or 0) == attempt), None)
    if receipt is None:
        return None
    from services.scan_diagnostics_service import build_reason_message, reason_code, with_unresolvable_manifests
    summary = with_unresolvable_manifests(build_resolution_summary(receipt.artifact_data or '', task.scanner),
                                          getattr(job, 'scope_snapshot', None))
    if summary and summary.get('readable'):
        # MS-07N: a .NET project's reason as a fixed sentence in the viewer's language (never the tool's text).
        for module in summary['modules']:
            if module.get('tool') == 'dotnet':
                message = build_reason_message(module.get('reason_code'), module.get('reason_host'),
                                               module.get('reason_kind', ''), module.get('reason_path', ''))
                module['reason_text'] = message.user_message() if message is not None else ''
        # A Maven or Gradle account has no `refusal_code` key (only a .NET one carries it), so a refused workspace's
        # code is read from its reason as well.
        refusal_code = summary.get('refusal_code') or (
            reason_code(summary.get('reason')) if summary.get('refused') else '')
        if refusal_code:
            # REG-CA-01 part 4: a Job that carried a registry CA and was refused as `invalid_arguments` ran on a
            # sandbox image that predates `--ca-file`; the snapshot holds the CA Secret's name, never its content.
            has_ca = bool((getattr(job, 'config_snapshot', None) or {}).get('registry_ca_secret'))
            message = build_reason_message(refusal_code, summary.get('refusal_host'),
                                           summary.get('refusal_kind', ''), summary.get('refusal_path', ''),
                                           registry_ca=has_ca)
            summary['refusal_text'] = message.user_message() if message is not None else ''
    return summary


def _scanner_options(settings):
    """Every delivered adapter, annotated with its current admin policy. Page-only: the reasons are translated."""
    import services.k8s_scan_job_service as k8s_jobs

    options = []
    for name in k8s_jobs.SCANNER_ARGV_BUILDERS:
        if name in k8s_jobs.DAST_SCANNERS:
            continue    # DAST-20-B: a web address scanner runs from a saved DAST definition only (run_dast_form)
        configured = name in settings.scanners
        supported = configured and k8s_jobs.scanner_is_supported(name)
        reason = None
        if not configured:
            reason = gettext('not enabled in Settings › Scans')
        elif not supported:
            reason = gettext('adapter not delivered')
        elif name == 'Dependency-Check' and not settings.build_sca_enabled:
            supported, reason = False, gettext('build sandbox disabled')
        elif (name == 'Dependency-Check' and getattr(settings, 'feed_mode', False)
              and not str(getattr(settings, 'scanner_db_volume', '') or '').strip()):
            # INT-09 part 9: the same two refusals as `assert_scanner_data_allowed`, in the form's words.
            supported, reason = False, gettext('needs the scanner database volume while the intel feed is on')
        elif (name == 'Dependency-Check' and getattr(settings, 'feed_mode', False)
              and not str(getattr(settings, 'build_registry_profile', '') or '').strip()):
            supported, reason = False, gettext('needs your own Maven registry profile while the intel feed is on')
        elif name == 'Dependency-Check' and not ms.build_image_pinned(getattr(settings, 'build_image', '')):
            # Manual scan 07-2: the build sandbox needs its own pinned image.
            supported, reason = False, gettext('needs the build sandbox image (MANUAL_SCAN_BUILD_IMAGE)')
        elif name == 'Dependency-Check' and ms.build_registry_refusal(getattr(settings, 'build_registry', None)):
            supported, reason = False, gettext('needs a Maven registry profile on https with TLS verification')
        elif (name == 'OSV-Scanner' and getattr(settings, 'feed_mode', False)
              and not str(getattr(settings, 'scanner_db_volume', '') or '').strip()):
            supported, reason = False, gettext('needs the offline database volume while the intel feed is on')
        elif name == 'Grype' and ms.grype_needs_online_database(settings):
            # MS-GRYPE-01: the same refusal as `assert_grype_database_available`, in the form's words.
            supported, reason = False, gettext('needs an online database: not available while the intel feed is on or a '
                                               'scanner database volume is set')
        elif name == 'Trivy Image' and not settings.image_scan_enabled:
            supported, reason = False, gettext('container image scans disabled')
        options.append({'name': name, 'supported': supported,
                        'disabled_reason': reason})
    return options


def _scan_options(project_id=None, levels=SCAN_START_LEVELS):
    """Where this person may start a scan: `options_for(user, 'scan')`, the one rule (SELECTOR-STD-01 P5). `levels` is
    the tuple of levels that count (developer and up to start one; the schedule form passes `MAINTAINER_LEVELS`, because
    a schedule stays maintainer and up); its first entry is the minimum level the service asks for."""
    return options_for(current_user, 'scan', kind='environment', project_id=project_id, level=levels[0])


def _runnable_environments(project_id=None, levels=SCAN_START_LEVELS, options=None):
    """The Environments of `options` (default: `_scan_options(project_id, levels)`) as the Run scan page and its checks
    read them: id, name, Project and Product names, and the branch the newest import recorded. The decision is the
    service's; this only adds the branch (one statement over the Environments that are offered)."""
    from services.scan_schedule_service import latest_environment_ref_info

    if options is None:
        options = _scan_options(project_id, levels)
    projects = {row.id: row for row in options.projects}
    latest_refs = latest_environment_ref_info(db.session, [row.id for row in options.environments])
    return [{'id': row.id, 'name': row.name, 'project_id': row.project_id,
             # The newest import that recorded a branch: its branch and its date.
             'latest_ref': latest_refs[row.id][0] if row.id in latest_refs else None,
             'latest_ref_date': (latest_refs[row.id][1].strftime('%Y-%m-%d')
                                 if row.id in latest_refs and latest_refs[row.id][1] else ''),
             'project_name': projects[row.project_id].name,
             'portfolio_name': projects[row.project_id].product_name}
            for row in options.environments]


def _enqueue_takes_definition():
    """Whether `prepare_and_enqueue` knows the `definition=` keyword (SCANCFG-01 phase 2). A build without it refuses a
    saved definition on the run form instead of running the scan without it."""
    import inspect
    return 'definition' in inspect.signature(scm.prepare_and_enqueue).parameters


def _definition_choices(project_id, environment_id, scanner_options, include_dast=False):
    """The saved definitions a person may pick for a run in `environment_id` (SCANCFG-01 phase 4): the project's live,
    enabled ones, bound to that environment or to none. One whose scanner this installation cannot run now is listed
    but disabled, with the reason.

    SCANCFG-02: the effective definitions (`effective_definitions`): the project's own rows and the templates of its
    Product, less the templates the project turned off or overrode. A template is labelled with its source."""
    from services import scan_definition_form as definition_forms
    from services import scan_definition_service as definitions
    by_scanner = {item['name']: item for item in scanner_options}
    choices = []
    for definition, source in definitions.effective_definitions(db.session, project_id):
        dast_definition = definition.scanner in definitions.DEFINITION_ONLY_SCANNERS
        if (source == definitions.SOURCE_OPT_OUT or not definition.enabled
                # A ZAP definition runs from its own page, or on a schedule (`include_dast`, DAST-20-C): there its
                # own Environment decides, not the form's.
                or (dast_definition and not include_dast)
                or (not dast_definition and definition.environment_id not in (None, environment_id))):
            continue
        scanner = by_scanner.get(definition.scanner) or {}
        warning = None
        if dast_definition:
            from services import dast_scan_service
            reason = dast_scan_service.not_running_reason()
            scanner = {'supported': reason is None,
                       'disabled_reason': reason.user_message() if reason is not None else None}
            warning = _dast_active_warning(definition)
        choices.append({
            'id': definition.id, 'name': definition.name, 'scanner': definition.scanner, 'source': source,
            'label': (gettext('%(name)s (product template)', name=definition.name)
                      if source == definitions.SOURCE_PRODUCT else definition.name),
            'supported': bool(scanner.get('supported')), 'disabled_reason': scanner.get('disabled_reason'),
            # DAST-20-C: the red line of an active scan, the sentence Run scan shows (None for any other definition).
            'warning': warning,
            # MS-07C-SEL: a definition that keeps its registry login hides the run's own choice when picked.
            'keeps_registry_login': _definition_registry_login(definition) is not None,
            'summary': '; '.join(f'{label}: {text}' for label, text in
                                 definition_forms.summary_lines(definition.scanner, definition))})
    return choices


def _dast_active_warning(definition):
    """The sentence of an active DAST definition (the one Run scan's DAST page shows in red), naming the saved host;
    None for a passive one or any other scanner."""
    from services import dast_target
    from services import scan_definition_service as definitions
    if definition.scanner not in definitions.DEFINITION_ONLY_SCANNERS:
        return None
    options = definition.options or {}
    if options.get('mode') != 'active':
        return None
    try:
        host = dast_target.parse_target(options.get('target_url')).host
    except dast_target.TargetRefused:
        host = ''
    return gettext("Active scan: ZAP submits forms and sends attack payloads to %(host)s; it may create, change or "
                   "delete data there. The definition's confirmation and the host's permission allow it.", host=host)


def _schedule_warnings(schedules):
    """schedule id -> the red line, for the schedules whose definition is an active DAST scan; one statement."""
    from models.manual_scan import ScanDefinition
    ids = {schedule.definition_id for schedule in schedules if schedule.definition_id}
    if not ids:
        return {}
    rows = db.session.query(ScanDefinition).filter(ScanDefinition.id.in_(ids)).all()
    by_id = {row.id: _dast_active_warning(row) for row in rows}
    return {schedule.id: by_id[schedule.definition_id] for schedule in schedules
            if by_id.get(schedule.definition_id)}


def _definition_names(schedules):
    """definition id -> name for the schedules that run a saved definition, in one statement."""
    from models.manual_scan import ScanDefinition
    ids = {schedule.definition_id for schedule in schedules if schedule.definition_id}
    if not ids:
        return {}
    return dict(db.session.query(ScanDefinition.id, ScanDefinition.name).filter(ScanDefinition.id.in_(ids)).all())


def _runnable_definition(project_id, environment_id, definition_id, *, any_environment=False, scheduling=False):
    """The saved definition `definition_id` for a run in `environment_id` (a schedule passes None: it runs every
    environment): 404 when it is not this project's live definition, a `ManualScanError` (shown to the person) when it
    is disabled or bound to another environment than that.

    SCANCFG-02: a live template of the project's Product is the project's definition too, as the name resolves in the
    project (`resolve_by_name`): when the project overrode or turned the template off, the row that did so is the one
    returned (and refused when it is turned off). A template of another Product is a 404, as another project's row."""
    from models.native import NativeProject
    from services import scan_definition_service as definitions
    try:
        definition = definitions.get_definition(db.session, definition_id)
    except definitions.ScanDefinitionNotFound:
        abort(404)
    if definitions.is_template(definition):
        project = db.session.get(NativeProject, project_id)
        if project is None or project.prod_type_id != definition.product_type_id:
            abort(404)
        definition = definitions.resolve_by_name(db.session, project, definition.name) or definition
    elif definition.project_id != project_id:
        abort(404)
    if not definition.enabled:
        raise definitions.ScanDefinitionError(N_('This scan definition is disabled.'))
    definitions.assert_runs_now(definition)     # DAST-20-B: a ZAP definition runs only where ZAP is configured
    # SCANCFG-03: the Run scan form opened from the definitions list has no environment yet (`any_environment`); the
    # submit checks the environment the person picks.
    # DAST-20-C: a schedule runs a ZAP definition in the definition's own Environment, which it is always bound to.
    dast_schedule = scheduling and definition.scanner in definitions.DEFINITION_ONLY_SCANNERS
    if not any_environment and not dast_schedule and definition.environment_id not in (None, environment_id):
        raise definitions.ScanDefinitionError(N_('This scan definition is bound to one environment and cannot be used '
                                                 'here.'))
    return definition


def _registry_login_label(stored, profiles):
    """The text of a definition's kept registry login: "No login", the profile's name and host when this Project may
    still use it, else its id (the run then refuses it with its sentence)."""
    if stored == ms.IMAGE_REGISTRY_NO_LOGIN:
        return gettext('No login')
    found = next((item for item in profiles if item['id'] == stored), None)
    if found is not None:
        return f"{found['name']} ({found['host']})"
    return gettext('registry profile #%(id)s', id=stored)


def _registry_login_choice(project_id, locked_definition=None):
    """MS-07C-SEL: what the Run scan form's "Registry login" offers the Project `project_id`: the profiles it may use
    (id, name, host), the hosts that have a login but none for it, and, when the form runs a definition that keeps its
    own login, that login's text (`fixed`): the form then shows it instead of the choice. Never a user name, a
    credential or a setting's name."""
    choices = ms.image_registry_run_choices(project_id)
    fixed = None
    stored = (locked_definition or {}).get('registry_login')
    if stored is not None:
        fixed = _registry_login_label(stored, choices['profiles'])
    return {'profiles': choices['profiles'], 'blocked_hosts': choices['blocked_hosts'], 'fixed': fixed}


def _definition_registry_login(definition):
    """The registry login a Trivy Image definition keeps (a profile id or "none"), or None."""
    if definition.scanner != 'Trivy Image':
        return None
    try:
        return ms.parse_image_registry_choice((definition.options or {}).get('registry_login'))
    except ValueError:
        return None


@manual_scans_bp.route('/manual-scans')
@manual_scans_bp.route('/scans')
@login_required
def list_jobs():
    settings = ms.get_settings(current_app)
    status = (request.args.get('status') or '').strip()
    environment_id = request.args.get('environment_id', type=int)

    query = db.session.query(ManualScanJob)
    access_map = _visible_access_map()
    if access_map is not None:
        query = query.filter(ManualScanJob.project_id.in_(list(access_map)))
    # The Environment filter (SELECTOR-STD-01 F9): the Environments of the jobs this person may see, read in the one
    # statement the page always made, now with the Project's name joined in (the old template read it per row).
    environment_rows = (db.session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id,
                                         NativeProject.name)
                        .outerjoin(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                        .filter(NativeEnvironment.id.in_(
                            query.with_entities(ManualScanJob.environment_id)))
                        .order_by(NativeEnvironment.name).all())
    environment_options = options_from_rows(
        'view', 'environment',
        environments=[(eid, f'{project_name} · {name}' if project_name else name, pid)
                      for eid, name, pid, project_name in environment_rows])
    if status in FILTER_STATUSES:
        query = query.filter(ManualScanJob.status == status)
    if environment_id:
        query = query.filter(ManualScanJob.environment_id == environment_id)
    page = max(1, request.args.get('page', 1, type=int))
    pagination = query.order_by(ManualScanJob.id.desc()).paginate(
        page=page, per_page=LIST_PAGE_SIZE, error_out=False)
    jobs = [dict(ms.job_summary(job, settings=settings), error_i18n=job.error_i18n,
                 # RUNNER-01 finding 3: the stored error of an attempt before the current one is shown as that.
                 earlier_attempt=(ms.earlier_attempt_note(job, i18n_text(job.error, job.error_i18n))
                                  if ms.error_is_from_earlier_attempt(job) else None))
            for job in pagination.items]
    return render_template('manual_scans/list.html',
                           jobs=jobs, pagination=pagination,
                           environment_options=environment_options,
                           environment_names=_environment_name_map(jobs),
                           project_names={p.id: p.name for p in db.session.query(NativeProject)
                                          .filter(NativeProject.id.in_(
                                              [j['project_id'] for j in jobs])).all()},
                           setup_issues=runner.configuration_issues(settings),
                           filter_status=status,
                           filter_environment_id=environment_id,
                           statuses=FILTER_STATUSES,
                           status_labels=ms.STATUS_LABELS,
                           enabled=settings.enabled)


@manual_scans_bp.route('/scans/api')
@login_required
def api_guide():
    return render_template('manual_scans/api.html')


def _schedule_refusal(msgid):
    from services import scan_definition_service as definitions
    return definitions.ScanDefinitionError(msgid)


def _new_definition_prefill(project_id):
    """The schedule form's "new definition" values: from a job (`?from_job=<id>`, the job page's "Schedule this": its
    scanner, scope and Semgrep rulesets, a suggested name) or as a refused post typed them (`new_*`). A job of another
    Project, or one no definition can hold, prefills nothing."""
    from models.manual_scan import ManualScanJob
    from services import scan_definition_runs as definition_runs
    if not project_id:
        return {}
    job_id = request.args.get('from_job', type=int)
    if job_id:
        job = db.session.get(ManualScanJob, job_id)
        saved = definition_runs.job_settings(job) if job is not None and job.project_id == project_id else {}
        if saved:
            return {'from_job': job_id, 'name': saved['name'], 'scanner': saved['scanner'],
                    'scope': ', '.join(saved['scope_paths']), 'rulesets': saved['semgrep_rulesets']}
        return {}
    rulesets = [value for value in (request.args.get('new_rulesets') or '').split(',') if value]
    return {'name': request.args.get('new_definition_name') or '', 'scanner': request.args.get('new_scanner') or '',
            'scope': request.args.get('new_scope') or '', 'rulesets': rulesets}


def _new_definition_args(form, mode):
    """The schedule form's "new definition" fields, carried through a refusal's redirect so they come back as typed."""
    if mode != 'new':
        return {'definition_mode': 'existing'}
    scanners = form.getlist('scanners')
    args = {'definition_mode': 'new', 'new_definition_name': (form.get('new_definition_name') or '').strip() or None,
            'new_scanner': scanners[0] if len(scanners) == 1 else None,
            'new_scope': (form.get('scope') or '').strip() or None,
            'new_rulesets': ','.join(value for value in form.getlist('semgrep_rulesets') if value) or None}
    return {key: value for key, value in args.items() if value is not None}


@manual_scans_bp.route('/scans/schedules', methods=['GET', 'POST'])
@login_required
def schedules():
    settings = ms.get_settings(current_app)
    if request.method == 'POST':
        project_id = request.form.get('project_id', type=int)
        project = db.session.get(NativeProject, project_id) if project_id else None
        if project is None:
            abort(404)
        if _access_level(project.id) not in MAINTAINER_LEVELS:
            abort(403)
        verdict = ProjectPolicyService.evaluate_project(project)
        if verdict.is_excluded:
            flash(gettext("Project '%(name)s' is excluded by policy and cannot be scheduled.", name=project.name), 'danger')
            return redirect(url_for('manual_scans.schedules'))
        if project.prod_type_id is None:
            flash(gettext('The Project must belong to a Product before it can be scheduled.'), 'danger')
            return redirect(url_for('manual_scans.schedules'))
        # SELECTOR-STD-01 P5 (plan finding 2): the form lists the Projects of `options_for(user, 'schedule')`, and the
        # POST accepts exactly those, before anything is written: a maintainer Project with no active Environment that
        # has a repository and no live ZAP definition was accepted here though the form never offered it.
        require_offered(options_for(current_user, 'schedule', kind='project'), 'project', project.id)

        # SCANCFG-03 (owner decision 2026-10-23): every schedule runs a saved definition. The form either picks one
        # (`definition_mode=existing`, `definition_id`) or saves the entered scanner and scope as a new one
        # (`definition_mode=new`; a post without a definition is read that way). The definition and the schedule are
        # staged and committed together with their audit rows; a refusal leaves neither.
        from services import scan_definition_runs as definition_runs
        from services import scan_definition_service as definitions
        cadence, weekday, local_time = definition_runs.read_schedule(request.form)
        mode = (request.form.get('definition_mode')
                or ('existing' if request.form.get('definition_id', type=int) else 'new'))
        back = url_for('manual_scans.schedules', project_id=project.id, **_new_definition_args(request.form, mode))
        runnable_ids = set(_scan_options(project.id, MAINTAINER_LEVELS).ids('project'))
        # A DAST definition needs no repository (DAST-20-C): the check below is made once the definition is known.
        if project.id not in runnable_ids and mode != 'existing':
            flash(gettext('This Project has no active Environment with an SCM repository.'), 'danger')
            return redirect(back)

        staged = []
        try:
            if mode == 'existing':
                definition_id = request.form.get('definition_id', type=int)
                if not definition_id:
                    raise _schedule_refusal(N_('Choose a scan definition, or save the settings as a new one.'))
                # A schedule runs every environment, so a definition bound to one is refused (as before).
                definition = _runnable_definition(project.id, None, definition_id, scheduling=True)
                if (project.id not in runnable_ids
                        and definition.scanner not in definitions.DEFINITION_ONLY_SCANNERS):
                    raise _schedule_refusal(N_('This Project has no active Environment with an SCM repository.'))
            else:
                scanners = [name for name in request.form.getlist('scanners') if name in settings.scanners]
                if not scanners:
                    raise _schedule_refusal(N_('Select at least one enabled scanner.'))
                if len(scanners) > 1:
                    raise _schedule_refusal(N_('A scan definition holds one scanner: choose one.'))
                definition = definition_runs.stage_definition(
                    db.session, current_user, project_id=project.id, scanner=scanners[0],
                    scope_paths=ms.normalize_scope_paths(request.form.get('scope') or ''),
                    semgrep_rulesets=request.form.getlist('semgrep_rulesets'),
                    name=request.form.get('new_definition_name'), settings=settings, staged_audit=staged)
            definition_runs.stage_schedule(
                db.session, current_user, project=project, definition=definition, cadence=cadence, weekday=weekday,
                local_time=local_time, enabled=request.form.get('enabled') == 'on', staged_audit=staged)
            definition_runs.commit_staged(db.session, staged)
        except HTTPException:
            db.session.rollback()
            raise
        except AdminInputError as exc:
            db.session.rollback()
            flash(exc.user_message(), 'danger')
            return redirect(back)
        except ms.ManualScanError as exc:
            db.session.rollback()
            flash(exc.user_message(), 'danger')
            return redirect(back)
        except Exception as exc:
            db.session.rollback()
            internal_error_flash('SCAN_SCHEDULE_SAVE', exc, gettext('Could not save the scan schedule.'))
            return redirect(back)
        if mode == 'new':
            flash(gettext('Scan schedule saved. It runs the new scan definition %(name)s.', name=definition.name),
                  'success')
        else:
            flash(gettext('Scan schedule saved.'), 'success')
        return redirect(url_for('manual_scans.schedules', project_id=project.id))

    access_map = _visible_access_map()
    # The Projects a schedule may be written for (repository Environments at maintainer level, or a live ZAP
    # definition): the form's picker and, below, the POST's check are this one set.
    schedule_options = options_for(current_user, 'schedule', kind='project')
    query = db.session.query(ScanSchedule)
    if access_map is not None:
        query = query.filter(ScanSchedule.project_id.in_(list(access_map)))
    schedule_rows = query.order_by(ScanSchedule.id.desc()).all()
    selected_project_id = request.args.get('project_id', type=int)
    editing_schedule = None
    if selected_project_id and _access_level(selected_project_id) in MAINTAINER_LEVELS:
        editing_schedule = (db.session.query(ScanSchedule)
                            .filter_by(project_id=selected_project_id).first())
    scanner_options = _scanner_options(settings)
    definition_names = _definition_names(schedule_rows)
    may_schedule = bool(selected_project_id) and _access_level(selected_project_id) in MAINTAINER_LEVELS
    # A schedule runs every environment, so only the definitions open to every one are offered.
    definition_choices = (_definition_choices(selected_project_id, None, scanner_options, include_dast=True)
                          if may_schedule else [])
    new_definition = _new_definition_prefill(selected_project_id if may_schedule else None)
    return render_template('manual_scans/schedules.html', schedules=schedule_rows,
                           definition_choices=definition_choices,
                           # SCANCFG-03: the definition the list's "Schedule" opened the form with, and the form's
                           # "save these settings as a new definition" half (prefilled from a job's "Schedule this").
                           preselect_definition_id=request.args.get('definition_id', type=int),
                           new_definition=new_definition,
                           definition_mode=(request.args.get('definition_mode')
                                            or ('new' if new_definition.get('from_job') or not definition_choices
                                                else 'existing')),
                           definition_scanner_options=[option for option in scanner_options
                                                       if option['name'] in _definition_scanners()],
                           definition_names=definition_names, schedule_warnings=_schedule_warnings(schedule_rows),
                           # SCANCFG-02: a schedule names its definition again at run time, so the picker selects the
                           # choice of the stored definition's name (an override or a template stands in for it).
                           editing_definition_name=(definition_names.get(editing_schedule.definition_id)
                                                    if editing_schedule is not None
                                                    and editing_schedule.definition_id else None),
                           schedule_options=schedule_options, scanner_options=scanner_options,
                           selected_project_id=selected_project_id,
                           editing_schedule=editing_schedule,
                           weekday_names=_weekday_names())


def _weekday_names():
    """Monday..Sunday in the viewer's language (CLDR), index = ScanSchedule.weekday (I18N-04)."""
    from babel.dates import get_day_names
    from flask_babel import get_locale
    names = get_day_names('wide', locale=get_locale() or 'en')
    return tuple(names[i] for i in range(7))


@manual_scans_bp.route('/scans/schedules/<int:schedule_id>/delete', methods=['POST'])
@login_required
def delete_schedule(schedule_id):
    schedule = db.session.get(ScanSchedule, schedule_id)
    if schedule is None:
        abort(404)
    if _access_level(schedule.project_id) not in MAINTAINER_LEVELS:
        abort(403)
    project_id = schedule.project_id
    db.session.delete(schedule)
    db.session.commit()
    log_action('scan_schedule_deleted', target_type='scan_schedule',
               target_id=str(schedule_id), detail=f'Deleted scan schedule for Project {project_id}.')
    flash(gettext('Scan schedule deleted.'), 'success')
    return redirect(url_for('manual_scans.schedules'))


@manual_scans_bp.route('/scans/readiness.json')
@login_required
def scan_readiness_json():
    environment_id = request.args.get('environment_id', type=int)
    environment = db.session.get(NativeEnvironment, environment_id) if environment_id else None
    if environment is not None:
        if _access_level(ms.environment_project_id(environment)) is None:
            abort(403)
    from services.scan_readiness_service import check_readiness
    response = jsonify(check_readiness(db.session, environment=environment,
                                       settings=ms.get_settings(current_app)))
    response.headers['Cache-Control'] = 'no-store'
    return response


@manual_scans_bp.route('/manual-scans/run')
@manual_scans_bp.route('/scans/preview', methods=['POST'], endpoint='preview_scan')
@manual_scans_bp.route('/scans/run')
@login_required
def run_scan_form():
    if request.method == 'POST':
        selected_rulesets = [value for value in
                             request.form.getlist('semgrep_rulesets') if value]
        return redirect(url_for('manual_scans.run_scan_form',
                                environment_id=request.form.get('environment_id', type=int),
                                project_id=request.form.get('project_id', type=int),
                                ref=request.form.get('ref', ''),
                                scope=request.form.get('scope', ''),
                                image_ref=request.form.get('image_ref', ''),
                                # MS-07C-SEL: the registry login chosen survives the Check as chosen.
                                image_registry_id=request.form.get('image_registry_id') or None,
                                scanner=request.form.get('scanner', ''),
                                definition_id=request.form.get('definition_id', type=int),
                                semgrep_rulesets=','.join(selected_rulesets),
                                # SCANCFG-03: "Keep these settings" survives the Check as typed.
                                **_read_keep_settings(request.form)['form_args']))
    environment_id = request.args.get('environment_id', type=int)
    project_id = request.args.get('project_id', type=int)
    environment = _environment_or_404(environment_id) if environment_id else None
    settings = ms.get_settings(current_app)
    if environment is not None:
        level = _access_level(ms.environment_project_id(environment))
        if level not in SCAN_START_LEVELS or is_read_only(current_user):
            abort(403)
        verdict = ProjectPolicyService.evaluate_project_id(
            db.session, ms.environment_project_id(environment))
        if verdict.is_excluded:
            flash(gettext("Project '%(name)s' is excluded by policy and cannot be scanned.", name=verdict.project_name), 'danger')
            return redirect(url_for('manual_scans.list_jobs'))

    # The ref is the person's explicit choice: no default branch and no last-scanned branch is filled in (both are
    # offered as suggestions instead), so the queue section stays hidden until one is chosen.
    ref = (request.args.get('ref') or '').strip()
    scope_raw = request.args.get('scope') or ''
    image_ref = request.args.get('image_ref') or ''
    preview = None
    preview_error = None
    if environment is not None and ref:
        try:
            preview = _manifest_preview(environment, ref, scope_raw, settings)
        except ms.ManualScanError as exc:
            preview_error = exc.user_message()
        except Exception as exc:  # a GitLab outage must not 500 the form
            # SEC-10: the form shows a reference; the exception (an internal URL, a token) stays in the log.
            reference = log_internal_error('MANUAL_SCAN_PREVIEW', exc)
            preview_error = gettext('Could not build the scan preview (reference %(reference)s).',
                                    reference=reference)

    locked_definition = _locked_definition(environment, project_id)
    from services.k8s_scan_job_service import DAST_SCANNERS
    if locked_definition and locked_definition['scanner'] in DAST_SCANNERS:
        # DAST-20-B: a DAST definition runs from its own page (a web address, no branch); "Run now" lands there. Read
        # from the definition `_locked_definition` already loaded: no statement of its own (SCANCFG-04 budget).
        return redirect(url_for('manual_scans.run_dast_form', definition_id=locked_definition['id']))
    from services.scan_readiness_service import check_readiness
    from services.scan_schedule_service import branch_differs_from_last_scan
    readiness = check_readiness(db.session, environment=environment, settings=settings)
    # SELECTOR-STD-01 P5: the Environment picker (`ui.scope_select`, `target` mode) draws `options_for(user, 'scan')`.
    scan_options = _scan_options(locked_definition['project_id'] if locked_definition else project_id)
    if locked_definition and locked_definition['environment_id']:
        # A definition bound to one environment runs there only: the select offers that one (and so picks it).
        scan_options = restrict_environments(scan_options, [locked_definition['environment_id']])
    environments_for_form = _runnable_environments(options=scan_options)
    if locked_definition and environment is None and len(environments_for_form) == 1:
        # "Run now" with one environment to run in: open the form on it, so only the branch is left to choose.
        args = request.args.to_dict()
        args.update(environment_id=environments_for_form[0]['id'], project_id=locked_definition['project_id'])
        return redirect(url_for('manual_scans.run_scan_form', **args))
    # The Environment's last branch comes from the same single query that fills the Environment select.
    last_scan = next((row for row in environments_for_form
                      if environment is not None and row['id'] == environment.id), None)
    form_project_id = ms.environment_project_id(environment) if environment is not None else project_id
    form_level = _access_level(form_project_id) if form_project_id else None
    # RUNSCAN-05: resolve recipients once per page render once a Project is chosen on the form.
    recipient_warning = None
    if form_project_id and form_level in SCAN_START_LEVELS and not is_read_only(current_user):
        form_project = (environment.product if environment is not None
                        else db.session.get(NativeProject, form_project_id))
        recipient_warning = _recipient_warning(form_project, form_level)
    scanner_options = _scanner_options(settings)
    ruleset_options = ms.semgrep_ruleset_options(settings)
    if 'semgrep_rulesets' in request.args:
        selected_rulesets = {
            value.strip()
            for value in request.args.get('semgrep_rulesets', '').split(',')
            if value.strip()
        }
    else:
        selected_rulesets = {item['value'] for item in ruleset_options
                             if item['selected']}
    # AIR-08: the bundled rules are offered from this application's manifest, but they live in the runner image. What
    # the scans on the configured image's digest say about that is a warning on the form, never a block.
    bundled_evidence = None
    if any(item['value'] == ms.SEMGREP_BUNDLED_RULES_PATH for item in ruleset_options):
        from services.scan_diagnostics_service import bundled_rules_evidence
        try:
            bundled_evidence = bundled_rules_evidence(db.session, settings)
        except Exception:      # a diagnostic must not take the form down
            db.session.rollback()
            logger.warning('Manual scan run form: the bundled rules evidence could not be read.', exc_info=True)
        if (bundled_evidence or {}).get('state') == 'unknown' and not ms.bundled_rules_may_be_missing(settings):
            bundled_evidence = None      # nothing to warn of: a scan runner's own image carries the rules
    # MS-07C: the hosts a Trivy Image scan has a registry credential for (hosts only: no profile name, no user name),
    # said while no Environment is chosen. MS-07C-SEL: with one, the "Registry login" choice of its Project instead.
    image_scan_on = 'Trivy Image' in [item['name'] for item in scanner_options if item['supported']]
    image_registry_hosts, registry_login = [], None
    try:
        if image_scan_on and environment is None:
            image_registry_hosts = ms.image_registry_hosts()
        elif image_scan_on:
            registry_login = _registry_login_choice(ms.environment_project_id(environment), locked_definition)
    except Exception:      # a hint must not take the form down
        db.session.rollback()
        image_registry_hosts, registry_login = [], None
    return render_template('manual_scans/run_scan.html',
                           bundled_evidence=bundled_evidence,
                           image_registry_hosts=image_registry_hosts,
                           registry_login=registry_login,
                           selected_registry_login=(request.args.get('image_registry_id') or '').strip(),
                           bundled_release=ms.SEMGREP_BUNDLED_RULES_MIN_RELEASE,
                           environments=environments_for_form,
                           scan_options=scan_options,
                           # The branch each Environment was last scanned on, as `data-` attributes of its option: the
                           # same-stream warning and the branch suggestions read them.
                           environment_option_data={row['id']: {'latest-ref': row['latest_ref'] or '',
                                                                'latest-ref-date': row['latest_ref_date'] or ''}
                                                    for row in environments_for_form},
                           environment=environment,
                           ref=ref,
                           default_branch=str(settings._get('MANUAL_SCAN_DEFAULT_BRANCH',
                                                            default_of('MANUAL_SCAN_DEFAULT_BRANCH'))),
                           last_scan=last_scan,
                           branch_warning=bool(last_scan and branch_differs_from_last_scan(ref, last_scan['latest_ref'])),
                           scope_raw=scope_raw,
                           image_ref=image_ref,
                           preview=preview,
                           preview_error=preview_error,
                           # MS-07N: the chips of a build-required manifest name the sandbox and its scanner.
                           build_sca_on=settings.build_sca_enabled,
                           sandbox_consumers=scm.SANDBOX_CONSUMERS,
                           # MS-SCOPE-01: the Scope check's note says which scanners its warning is about.
                           manifest_scanner_names=', '.join(scm.MANIFEST_SCANNERS),
                           scanner_options=scanner_options,
                           semgrep_ruleset_options=ruleset_options,
                           # PROD-02-F2-4: Registry packs are offered only once an administrator turned them on
                           semgrep_registry_off=not ms.registry_rules_enabled(settings),
                           selected_semgrep_rulesets=selected_rulesets,
                           setup_issues=runner.configuration_issues(settings),
                           readiness=readiness,
                           selected_scanner=request.args.get('scanner', ''),
                           selected_project_id=project_id,
                           definition_choices=(_definition_choices(ms.environment_project_id(environment), environment.id,
                                                                   scanner_options)
                                               if environment is not None else []),
                           selected_definition_id=request.args.get('definition_id', type=int),
                           locked_definition=locked_definition,
                           keep=_read_keep_settings(request.args),
                           # MS-RUN-DEV-01: "Keep these settings" writes a definition and a schedule: maintainer and up.
                           can_keep=(not form_project_id or form_level in MAINTAINER_LEVELS),
                           recipient_warning=recipient_warning,
                           # SCANCFG-03 "Keep these settings": the scanners a definition can hold, the schedule fields.
                           definition_scanners=sorted(_definition_scanners()),
                           project_schedule=_project_schedule(
                               ms.environment_project_id(environment) if environment is not None else project_id),
                           weekday_names=_weekday_names(),
                           default_definition_name=_suggested_name(),
                           first_supported_scanner=next(
                               (item['name'] for item in scanner_options if item['supported']), None),
                           # DAST-20-B: the "Web address (DAST)" section: the DAST definitions this person may start.
                           dast_choices=_dast_choices() if environment is None else [],
                           enabled=settings.enabled)


def _definition_scanners():
    from services import scan_definition_service as definitions
    # DAST-20-A: the scanners a definition can be saved for from a run; a definition-only scanner (ZAP) is made on the
    # definitions page, never from a run.
    return [name for name in definitions.SCANNER_OPTION_CATALOG if name not in definitions.DEFINITION_ONLY_SCANNERS]


def _suggested_name():
    """The run form's first name suggestion, from what the URL carries (the script keeps it in step after that)."""
    from services import scan_definition_runs as definition_runs
    scanner = (request.args.get('scanner') or '').strip()
    if not scanner:
        return ''
    try:
        scope = ms.normalize_scope_paths(request.args.get('scope') or '')
    except ms.ManualScanError:
        scope = []
    return definition_runs.suggest_name(scanner, scope, request.args.get('ref'))


def _project_schedule(project_id):
    """The schedule a Project already has (a Project has one), so the run form can say that saving one replaces it."""
    if not project_id:
        return None
    return db.session.query(ScanSchedule).filter_by(project_id=project_id).first()


def _locked_definition(environment, project_id):
    """SCANCFG-03 "Run now": the definition the Run scan form was opened with (`?definition_id=`), as the read-only
    card shows it, or None. The form then asks only for the environment (when the definition is not bound to one) and
    the branch. A definition this person may not run, or one that is turned off, is refused with its sentence and the
    form opens without it."""
    from services import scan_definition_form as definition_forms
    from services import scan_definition_service as definitions
    definition_id = request.args.get('definition_id', type=int)
    owner_id = ms.environment_project_id(environment) if environment is not None else project_id
    if not definition_id or not owner_id:
        return None
    if _access_level(owner_id) not in SCAN_START_LEVELS or is_read_only(current_user):
        abort(403)
    try:
        definition = _runnable_definition(owner_id, environment.id if environment is not None else None,
                                          definition_id, any_environment=environment is None)
    except ms.ManualScanError as exc:
        flash(exc.user_message(), 'danger')
        return None
    template = definitions.is_template(definition)
    return {'id': definition_id, 'project_id': owner_id, 'name': definition.name, 'scanner': definition.scanner,
            'version': definition.version, 'environment_id': definition.environment_id, 'template': template,
            'summary': definition_forms.summary_lines(definition.scanner, definition),
            # MS-07C-SEL K3: a Trivy Image definition may keep its registry login; the run then shows it, not a choice.
            'registry_login': _definition_registry_login(definition)}


# -- SCANCFG-03: "Keep these settings" of the Run scan form ---------------------------------------------------------

def _read_keep_settings(source=None):
    """What the "Keep these settings" section asks for: save the run's settings as a definition (with a name; blank is
    the suggestion), run them on a schedule (which needs the definition), and whether the run is skipped ("Save
    only"). `form_args` carries the section's fields through a refusal's redirect, so the form comes back as typed."""
    from services import scan_definition_runs as definition_runs
    source = source if source is not None else request.form
    save_definition = source.get('save_definition') == 'on'
    save_schedule = source.get('save_schedule') == 'on'
    save_only = source.get('action') == 'save_only'
    cadence, weekday, local_time = definition_runs.read_schedule(source, prefix='schedule_')
    name = (source.get('definition_name') or '').strip()
    form_args = {'save_definition': 'on' if save_definition else None, 'definition_name': name or None,
                 'save_schedule': 'on' if save_schedule else None, 'schedule_cadence': cadence,
                 'schedule_weekday': source.get('schedule_weekday', type=int), 'schedule_local_time': local_time}
    return {'wanted': save_definition or save_schedule or save_only, 'save_definition': save_definition,
            'save_schedule': save_schedule, 'save_only': save_only, 'name': name, 'cadence': cadence,
            'weekday': weekday, 'local_time': local_time,
            'form_args': {key: value for key, value in form_args.items() if value is not None}}


def _stage_kept_settings(environment, keep, *, scanner, scope_raw, semgrep_rulesets, ref, settings, staged,
                         registry_login=None):
    """Stage the definition (and the schedule) "Keep these settings" asks for; None after a refusal, which is flashed
    and leaves nothing in the session. MS-07C-SEL: a Trivy Image run's registry login choice is kept with it."""
    from services import scan_definition_runs as definition_runs
    project_id = ms.environment_project_id(environment)
    try:
        definition = definition_runs.stage_definition(
            db.session, current_user, project_id=project_id, scanner=scanner,
            scope_paths=ms.normalize_scope_paths(scope_raw), semgrep_rulesets=semgrep_rulesets, name=keep['name'],
            ref=ref, settings=settings, staged_audit=staged, registry_login=registry_login)
        if keep['save_schedule']:
            definition_runs.stage_schedule(
                db.session, current_user, project=db.session.get(NativeProject, project_id), definition=definition,
                cadence=keep['cadence'], weekday=keep['weekday'], local_time=keep['local_time'], staged_audit=staged)
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return None
    except ms.ManualScanError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return None
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SCAN_DEFINITION_SAVE', exc, gettext('Could not save the scan definition.'))
        return None
    return definition


def _commit_kept_settings(environment, definition, keep, staged, form_args):
    """"Save only": commit the staged definition and schedule without a run, then open the definitions list."""
    from services import scan_definition_runs as definition_runs
    try:
        definition_runs.commit_staged(db.session, staged)
    except Exception as exc:
        internal_error_flash('SCAN_DEFINITION_SAVE', exc, gettext('Could not save the scan definition.'))
        return redirect(url_for('manual_scans.run_scan_form', **form_args))
    flash(gettext('Saved as the scan definition %(name)s, with a schedule that runs it.', name=definition.name)
          if keep['save_schedule'] else gettext('Saved as the scan definition %(name)s.', name=definition.name),
          'success')
    return redirect(url_for('scan_definitions.project_definitions',
                            project_id=ms.environment_project_id(environment)))


@manual_scans_bp.route('/manual-scans/run', methods=['POST'])
@manual_scans_bp.route('/scans/run', methods=['POST'])
@login_required
def run_scan_submit():
    settings = ms.get_settings(current_app)
    environment_id = request.form.get('environment_id', type=int)
    environment = _environment_or_404(environment_id)
    level = _access_level(ms.environment_project_id(environment))
    if level not in SCAN_START_LEVELS or is_read_only(current_user):
        abort(403)
    verdict = ProjectPolicyService.evaluate_project_id(
        db.session, ms.environment_project_id(environment))
    if verdict.is_excluded:
        abort(403)

    ref = request.form.get('ref') or ''
    scope_raw = request.form.get('scope') or ''
    image_ref = request.form.get('image_ref') or ''
    scanner = (request.form.get('scanner') or '').strip()
    scanners = [scanner] if scanner else None
    semgrep_rulesets = request.form.getlist('semgrep_rulesets')
    if scanner != 'Semgrep':
        semgrep_rulesets = None
    # MS-07C-SEL: the "Registry login" choice (absent when the image's host has no login, or the select is hidden). Its
    # empty placeholder is "no choice", so the service answers with the sentence that asks for one.
    image_registry_id = (request.form.get('image_registry_id') or '').strip() or None

    # SCANCFG-01 phase 4: a saved definition is the single source of the scanner, scope and rulesets (K7), so the form's
    # own values are not passed beside it; the image reference is the run's own (a Trivy Image definition has none).
    definition, definition_kwargs = None, {}
    definition_id = request.form.get('definition_id', type=int)
    form_args = dict(environment_id=environment.id, ref=ref, scope=scope_raw, image_ref=image_ref, scanner=scanner,
                     image_registry_id=image_registry_id,
                     definition_id=definition_id, semgrep_rulesets=','.join(semgrep_rulesets or ()))
    if definition_id:
        try:
            definition = _runnable_definition(ms.environment_project_id(environment), environment.id, definition_id)
        except ms.ManualScanError as exc:
            flash(exc.user_message(), 'danger')
            return redirect(url_for('manual_scans.run_scan_form', **form_args))
        if not _enqueue_takes_definition():
            flash(gettext('Saved scan definitions cannot be run by this version yet.'), 'danger')
            return redirect(url_for('manual_scans.run_scan_form', **form_args))
        scanners, scope_raw, semgrep_rulesets = None, None, None
        definition_kwargs = {'definition': definition}

    # SCANCFG-03 "Keep these settings": a run without a definition may save its settings as one, and a schedule that
    # runs it. Both are staged in this transaction, which `prepare_and_enqueue` commits with the job, so a refused
    # name, schedule or scan leaves nothing behind. "Save only" commits them without a run.
    keep = _read_keep_settings()
    staged = []
    if keep['wanted'] and level not in MAINTAINER_LEVELS:
        # MS-RUN-DEV-01: a developer starts a scan but does not write definitions or schedules; nothing runs, nothing is saved.
        from services import scan_definition_service as definitions
        try:
            definitions.require_manage(current_user, ms.environment_project_id(environment))
        except ms.ManualScanError as exc:
            flash(exc.user_message(), 'danger')
            return redirect(url_for('manual_scans.run_scan_form', **form_args))
    if definition_id is not None and keep['save_only']:
        # "Save only" saves new settings; with a saved definition chosen there is nothing new, and no scan is meant.
        flash(gettext('A saved definition is chosen, so there is nothing new to save.'), 'danger')
        return redirect(url_for('manual_scans.run_scan_form', **form_args))
    if definition_id is None and keep['wanted']:
        form_args.update(keep['form_args'])
        if not keep['save_definition']:
            flash(gettext('A schedule runs a saved scan definition: tick "Save as a definition" as well.')
                  if keep['save_schedule'] else gettext('Tick "Save as a definition" to save these settings.'),
                  'danger')
            return redirect(url_for('manual_scans.run_scan_form', **form_args))
        definition = _stage_kept_settings(environment, keep, scanner=scanner, scope_raw=scope_raw,
                                          semgrep_rulesets=semgrep_rulesets, ref=ref, settings=settings,
                                          staged=staged,
                                          registry_login=image_registry_id if scanner == 'Trivy Image' else None)
        if definition is None:
            return redirect(url_for('manual_scans.run_scan_form', **form_args))
        if keep['save_only']:
            return _commit_kept_settings(environment, definition, keep, staged, form_args)
        scanners, scope_raw, semgrep_rulesets = None, None, None
        definition_kwargs = {'definition': definition}

    try:
        job = scm.prepare_and_enqueue(
            db.session, environment, ref=ref, scope_paths=scope_raw,
            scanners=scanners, requested_by=current_user, settings=settings,
            image_ref=image_ref, semgrep_rulesets=semgrep_rulesets,
            audit_action='manual_scan_enqueued', audit_actor=current_user,
            audit_detail=(f'Manual scan queued for environment {environment.id} '
                          f'({environment.name})'),
            image_registry_id=image_registry_id, **definition_kwargs)
    except (ms.ManualScanError, ProjectExcludedError) as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        if staged:
            flash(gettext('The scan definition and its schedule were not saved either.') if keep['save_schedule']
                  else gettext('The scan definition was not saved either.'), 'warning')
        return redirect(url_for('manual_scans.run_scan_form', **form_args))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('MANUAL_SCAN_ENQUEUE', exc, gettext('Could not queue the scan.'))
        if staged:
            flash(gettext('The scan definition and its schedule were not saved either.') if keep['save_schedule']
                  else gettext('The scan definition was not saved either.'), 'warning')
        return redirect(url_for('manual_scans.run_scan_form', **form_args))
    if staged:
        # Committed with the job: forward their audit rows (the job's own was forwarded by the enqueue).
        from services import scan_definition_runs as definition_runs
        definition_runs.forward_staged(staged)
        flash(gettext('Saved as the scan definition %(name)s, with a schedule that runs it.', name=definition.name)
              if keep['save_schedule'] else gettext('Saved as the scan definition %(name)s.', name=definition.name),
              'success')

    # Dispatch inline so the requester gets a real answer, but the reconcile
    # sweep is the authority: a dispatch that cannot run right now (no cluster
    # access, concurrency limit) leaves the job queued rather than failing it.
    dispatch_note = None
    try:
        result = runner.dispatch_job(db.session, job, settings=settings)
        if not result.get('dispatched'):
            # SEC-11: the reason can come from an exception (Fortify CWE-201); it goes to the log.
            logger.info('Manual scan job %s: not dispatched inline: %s', job.id, result.get('reason'))
            dispatch_note = gettext('It is queued and will be dispatched by the next reconcile pass.')
    except Exception as exc:
        db.session.rollback()
        logger.warning('Manual scan job %s: inline dispatch failed: %s', job.id, exc)
        dispatch_note = gettext('It is queued and will be dispatched by the next reconcile pass.')

    if job.status == ms.FAILED:
        # SEC-11: why is on the scan's own page (job.error, a message of ours or a reference).
        flash(gettext('Scan #%(id)s could not start; the scan page shows why.', id=job.id), 'danger')
    else:
        flash(gettext('Scan #%(id)s. %(note)s', id=job.id,
                      note=dispatch_note or gettext('The runner has been started.')),
              'warning' if dispatch_note else 'success')
    return redirect(url_for('manual_scans.job_detail', job_id=job.id))


# -- DAST-20-B: Run scan's "Web address (DAST)" page -----------------------------------------------------------------

def _dast_choices():
    """The live, turned-on ZAP definitions the current user may start (owner decision Q2: maintainer, owner, staff),
    with their environment: `[{definition, environment, project_name, portfolio_name}]`, ordered by Product, Project,
    environment and name. A ZAP definition always has its environment (DAST-20-A), which needs no repository."""
    from models.manual_scan import ScanDefinition
    from services import dast_scan_service as dast
    if is_read_only(current_user):
        return []
    access_map = _visible_access_map()
    rows = (db.session.query(ScanDefinition, NativeEnvironment)
            .join(NativeEnvironment, NativeEnvironment.id == ScanDefinition.environment_id)
            .filter(ScanDefinition.scanner == dast.ZAP, ScanDefinition.deleted_at.is_(None),
                    ScanDefinition.enabled.is_(True), ScanDefinition.project_id.isnot(None))
            .order_by(ScanDefinition.name.asc()).all())
    choices = []
    for definition, environment in rows:
        if environment.status != 'active':
            continue
        level = 'owner' if access_map is None else access_map.get(definition.project_id)
        if not dast.can_start(current_user, definition.project_id, level=level):
            continue
        project = environment.product
        choices.append({'definition': definition, 'environment': environment,
                        'project_name': project.name if project else '',
                        'portfolio_name': project.product.name if project and project.product else ''})
    return sorted(choices, key=lambda row: (row['portfolio_name'].lower(), row['project_name'].lower(),
                                            row['environment'].name.lower(), row['definition'].name.lower()))


def _dast_definition_or_404(definition_id):
    """The ZAP definition `definition_id` and its environment for a person who may start it: 404 for anything else
    (another scanner, deleted, no environment), 403 for a person below maintainer (Q2) or a project excluded by policy."""
    from models.manual_scan import ScanDefinition
    from services import dast_scan_service as dast
    definition = db.session.get(ScanDefinition, definition_id) if definition_id else None
    if (definition is None or definition.scanner != dast.ZAP or definition.deleted_at is not None
            or definition.project_id is None or definition.environment_id is None):
        abort(404)
    environment = _environment_or_404(definition.environment_id)
    if not dast.can_start(current_user, definition.project_id):
        abort(403)
    if ProjectPolicyService.evaluate_project_id(db.session, definition.project_id).is_excluded:
        abort(403)
    return definition, environment


def _dast_routing_lines(product_type_id, host):
    """The Product's enabled DAST routing rules for the target's host: `[(path prefix, Project name)]`."""
    from services import dast_route_service
    rules = dast_route_service.routes_for_product(db.session, product_type_id)
    lines = []
    for rule in rules:
        if (rule.host or '').split(':', 1)[0] != host:
            continue
        lines.append((rule.path_prefix or '/', rule.target_project.name if rule.target_project else ''))
    return sorted(lines)


def _dast_last_import(definition):
    """The latest delivered import of a definition's runs: `(job id, import id, received at)` or None; one statement."""
    row = (db.session.query(ManualScanReport.job_id, ManualScanReport.result_test_import_id,
                            ManualScanReport.imported_at)
           .join(ManualScanJob, ManualScanJob.id == ManualScanReport.job_id)
           .filter(ManualScanJob.definition_id == definition.id, ManualScanReport.result_test_import_id.isnot(None))
           .order_by(ManualScanReport.id.desc()).first())
    return row


@manual_scans_bp.route('/scans/dast/run')
@manual_scans_bp.route('/scans/dast/preview', methods=['POST'], endpoint='preview_dast')
@login_required
def run_dast_form():
    """Run scan with a DAST definition (plan 1.3): the saved target read-only, its stream, mode, spider, last run and
    import, and the Product's routing rules for the host; "Override for this run" states what an other address does
    before anything runs (the preview is this page again, server-rendered); "Update the definition" is offered to the
    people who may change it. Without a definition: the definitions this person may start."""
    from services import dast_scan_service as dast
    from services import dast_target
    from services import scan_definition_runs as definition_runs
    from services import scan_definition_service as definitions
    from services.scan_readiness_service import check_readiness
    if request.method == 'POST':
        return redirect(url_for('manual_scans.run_dast_form',
                                definition_id=request.form.get('definition_id', type=int),
                                override=(request.form.get('override') or '').strip() or None,
                                update='1' if request.form.get('update_definition') else None))
    settings = ms.get_settings(current_app)
    definition_id = request.args.get('definition_id', type=int)
    if not definition_id:
        return render_template('manual_scans/run_dast.html', dast_choices=_dast_choices(), card=None,
                               not_running=dast.not_running_reason(settings), enabled=settings.enabled)
    definition, environment = _dast_definition_or_404(definition_id)
    options = definition.options or {}
    project = db.session.get(NativeProject, definition.project_id)
    override = (request.args.get('override') or '').strip()
    effect, override_error = None, None
    try:
        case, target = dast.classify(options.get('target_url'), override or options.get('target_url'))
        effect = dast.effect_of(case, options, target)
        effect['text'] = LocalizedError(effect['sentence'], **effect['params']).user_message()
    except dast_target.TargetRefused as exc:
        override_error = LocalizedError(dast_target.REFUSALS[exc.code], **exc.params).user_message()
        target = dast_target.parse_target(options.get('target_url'))
    saved = dast_target.parse_target(options.get('target_url'))
    activity = definition_runs.activity(db.session, project, [definition]).get(definition.id) or {}
    card = {
        'definition': definition, 'environment': environment, 'project': project,
        'target': options.get('target_url'), 'host': saved.host, 'stream': options.get('stream_title'),
        'service': options.get('service') or 'web', 'mode': options.get('mode') or 'passive',
        'spider_minutes': options.get('spider_minutes') or 5, 'last': activity.get('last'),
        'last_import': _dast_last_import(definition),
        'routing': _dast_routing_lines(getattr(project, 'prod_type_id', None), saved.host),
        'override': override, 'override_target': target.url if override and not override_error else None,
        'effect': effect if override else None, 'override_error': override_error,
        'update_requested': request.args.get('update') == '1',
        'can_update': definitions.can_manage(current_user, definition.project_id),
        # DAST-20-D: the scan login's name (None without one); a run checks the row again when it is queued.
        'login': _dast_login_name(options.get('login')),
        # DAST-20-E: the API document of an API definition (None for a web scan); read again when a run is queued.
        'api': _dast_api_spec_describe(options),
    }
    readiness = check_readiness(db.session, environment=environment, settings=settings, dast_definition=definition)
    recipient_warning = _recipient_warning(project, _access_level(project.id) if project else None)
    return render_template('manual_scans/run_dast.html', dast_choices=None, card=card, readiness=readiness,
                           recipient_warning=recipient_warning,
                           status_labels=ms.STATUS_LABELS, status_tones=ms.STATUS_TONES,
                           not_running=dast.not_running_reason(settings), enabled=settings.enabled,
                           setup_issues=runner.configuration_issues(settings))


@manual_scans_bp.route('/scans/dast/run', methods=['POST'])
@login_required
def run_dast_submit():
    """Queue the DAST scan (`dast_scan_service.prepare_and_enqueue_dast` through `prepare_and_enqueue`), audited as
    `manual_scan_enqueued` with the target host, mode and any override; then dispatch inline as Run scan does."""
    settings = ms.get_settings(current_app)
    definition, environment = _dast_definition_or_404(request.form.get('definition_id', type=int))
    override = (request.form.get('override') or '').strip() or None
    update = bool(request.form.get('update_definition'))
    back = url_for('manual_scans.run_dast_form', definition_id=definition.id, override=override,
                   update='1' if update else None)
    try:
        job = scm.prepare_and_enqueue(
            db.session, environment, ref=None, definition=definition, requested_by=current_user, settings=settings,
            audit_action='manual_scan_enqueued', audit_actor=current_user,
            dast={'override_url': override, 'update_definition': update, 'user': current_user})
    except (ms.ManualScanError, ProjectExcludedError) as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return redirect(back)
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('DAST_SCAN_ENQUEUE', exc, gettext('Could not queue the scan.'))
        return redirect(back)
    dispatch_note = None
    try:
        result = runner.dispatch_job(db.session, job, settings=settings)
        if not result.get('dispatched'):
            logger.info('DAST scan job %s: not dispatched inline: %s', job.id, result.get('reason'))
            dispatch_note = gettext('It is queued and will be dispatched by the next reconcile pass.')
    except Exception as exc:
        db.session.rollback()
        logger.warning('DAST scan job %s: inline dispatch failed: %s', job.id, exc)
        dispatch_note = gettext('It is queued and will be dispatched by the next reconcile pass.')
    if job.status in (ms.FAILED, ms.DEAD_LETTER):
        flash(gettext('Scan #%(id)s could not start; the scan page shows why.', id=job.id), 'danger')
    else:
        flash(gettext('Scan #%(id)s. %(note)s', id=job.id,
                      note=dispatch_note or gettext('The runner has been started.')),
              'warning' if dispatch_note else 'success')
    return redirect(url_for('manual_scans.job_detail', job_id=job.id))


def _dast_block(job, level):
    """DAST-20-B (plan 6): the scan page's target block of a DAST job, from its frozen snapshot: the target (host and
    path; the full address for maintainers), the stream, the mode, the override line, the visited-URL list (count; its
    download is the receipt's, for maintainers) and whether the run closed findings. None for a repository job."""
    from services import dast_scan_service as dast
    from services import dast_target
    if getattr(job, 'kind', None) != ms.JOB_KIND_DAST:
        return None
    snapshot = job.config_snapshot or {}
    try:
        target = dast_target.parse_target(snapshot.get('dast_target_url') or job.target_url)
    except dast_target.TargetRefused:
        target = None
    case = snapshot.get('dast_case')
    visited_report = html_report = None
    closes = None
    import_id = None
    zap_ran = False
    for task in job.tasks:
        reports = [r for r in task.reports if r.attempt == job.attempt]
        # ZAP ran when it ended with a completed code or its report arrived (DAST-20-E-F2: a refused document, exit
        # 79, sent nothing, so the API line must not say what was sent).
        zap_ran = zap_ran or task.exit_code in dast.COMPLETED_EXIT_CODES or any(
            r.report_kind == 'zap_report'
            and r.status in (ManualScanReport.STATUS_RECEIVED, ManualScanReport.STATUS_IMPORTED)
            and (r.size_bytes or 0) > 0 and bool(r.artifact_data)
            for r in reports)
        visited_report = next((r for r in reports if r.report_kind == 'zap_visited_urls'), visited_report)
        html_report = next((r for r in reports if r.report_kind == 'zap_html' and r.artifact_data), html_report)
        imported = next((r for r in reports if r.report_kind == 'zap_report' and r.result_test_import_id), None)
        if imported is not None:
            import_id = imported.result_test_import_id
            closes = (case == dast.CASE_SAVED and bool(visited_report and visited_report.artifact_data)
                      and task.exit_code in dast.COMPLETED_EXIT_CODES)
    routing = None
    if import_id is not None:
        # The import's routing summary (DAST-01/03): per routed Project what opened, closed and stayed open because
        # the scan did not visit it. Project names for maintainers; everyone else reads the counts.
        from models.native import NativeTestImport
        row = db.session.get(NativeTestImport, import_id)
        stored = (row.routing or {}) if row is not None else {}
        job_project = db.session.get(NativeProject, job.project_id) if job.project_id else None
        if stored.get('applied'):
            routing = {
                'targets': [{'project': target.get('project') if level in MAINTAINER_LEVELS else None,
                             'new': target.get('new') or 0, 'closed': target.get('closed') or 0,
                             'kept_open': ((target.get('kept_open') or {}).get('url_not_visited') or 0)}
                            for target in stored.get('targets') or [] if isinstance(target, dict)],
                'unrouted': ((stored.get('unrouted') or {}).get('count') or 0),
                'url': (url_for('dast_routing.index', product_type_id=job_project.prod_type_id)
                        if level in MAINTAINER_LEVELS and job_project is not None and job_project.prod_type_id
                        else None),
            }
    visited_count = None
    if visited_report is not None and visited_report.artifact_data:
        visited_count = sum(1 for line in visited_report.artifact_data.splitlines()
                            if line.strip() and not line.strip().startswith('#'))
    override = None
    if case in (dast.CASE_PATH, dast.CASE_HOST) and target is not None:
        override = LocalizedError(dast.EFFECT_SENTENCES[case], stream=snapshot.get('dast_stream_title') or '',
                                  path=target.path).user_message()
    return {
        'host': target.host if target else job.target_host,
        'path': target.path if target else '',
        'url': (target.url if target else job.target_url) if level in MAINTAINER_LEVELS else None,
        'saved_url': snapshot.get('dast_saved_url') if level in MAINTAINER_LEVELS else None,
        'stream': snapshot.get('dast_stream_title'), 'service': snapshot.get('service'),
        'mode': snapshot.get('zap_mode') or 'passive', 'case': case, 'override': override,
        'visited_count': visited_count, 'visited_report_id': visited_report.id if visited_report else None,
        'visited_missing': visited_report is not None and not visited_report.artifact_data,
        'closes': closes, 'routing': routing,
        # The HTML report is for maintainers only (plan 7, Evidence): the download route asks MAINTAINER_LEVELS too.
        'html_report_id': html_report.id if html_report is not None and level in MAINTAINER_LEVELS else None,
        # DAST-20-D: the scan login (its name, from the snapshot) and what the runner reported about it.
        'login': _dast_login_line(job, snapshot),
        # DAST-20-E: an API scan's document (where it came from; the address with its path for maintainers only).
        'api': _dast_api_line(snapshot, level, zap_ran),
    }


def _dast_api_line(snapshot, level, ran=False):
    """DAST-20-E: the scan page's API document line of a DAST job, from its snapshot (`dast_api_spec.describe`), or
    None for a web scan. The document's address carries a path, so like the target it is shown to maintainers only.
    `ran` (ZAP ran) is what lets the page say which operations were sent."""
    from services import dast_api_spec
    line = dast_api_spec.describe(snapshot)
    if line is not None:
        line['ran'] = bool(ran)
        if level not in MAINTAINER_LEVELS:
            line['url'] = None
    return line


def _dast_api_spec_describe(options):
    from services import dast_api_spec
    return dast_api_spec.describe(options)


def _dast_login_name(login_id):
    """The name of a definition's scan login for the DAST run page, `#<id>` when the row is gone, None without one."""
    if login_id is None:
        return None
    from models.native import NativeDastLogin
    row = db.session.get(NativeDastLogin, login_id) if isinstance(login_id, int) else None
    return row.name if row is not None else f'#{login_id}'


def _dast_login_line(job, snapshot):
    """The scan page's login line of a DAST job with a login: `{'name', 'auth'}` where `auth` is `yes`, `not_checked`,
    the refusal word itself (`grant_refused`, `grant_failed`, `target_refused`, `login_missing`: nothing was scanned, and
    each has its own line) or None (the runner has not reported yet). None without a login."""
    frozen = snapshot.get('dast_login')
    if not isinstance(frozen, dict):
        return None
    reported = next((task.dast_auth for task in job.tasks if task.scanner == 'ZAP' and task.dast_auth), None)
    return {'name': frozen.get('name') or '', 'auth': reported}


def _job_or_404(job_id):
    job = db.session.get(ManualScanJob, job_id)
    if job is None:
        abort(404)
    return job


@manual_scans_bp.route('/manual-scans/<int:job_id>')
@manual_scans_bp.route('/scans/<int:job_id>')
@login_required
def job_detail(job_id):
    job = _job_or_404(job_id)
    level = _require_access(job)
    settings = ms.get_settings(current_app)

    # I18N-09: the page shows stored errors from their {msgid, params}; job_summary() is also the API's answer and
    # stays as it is, so the page adds the key here.
    summary = dict(ms.job_summary(job, settings=settings), error_i18n=job.error_i18n)
    environment = db.session.get(NativeEnvironment, job.environment_id)
    project = db.session.get(NativeProject, job.project_id) if job.project_id else None
    tasks = []
    for task in sorted(job.tasks, key=lambda t: t.scanner or ''):
        display_status = task.status
        display_error, display_error_i18n = task.error, task.error_i18n
        if job.is_terminal and display_status == ManualScanTask.STATUS_PENDING:
            display_status = ManualScanTask.STATUS_FAILED
            if job.error:
                display_error, display_error_i18n = job.error, job.error_i18n
            else:
                display_error, display_error_i18n = gettext('The scan ended before this scanner could run.'), None
        reports = sorted(task.reports, key=lambda r: (r.attempt, r.report_kind))
        tasks.append({
            'obj': task,
            'display_status': display_status,
            'display_error': display_error,
            'display_error_i18n': display_error_i18n,
            'reports': reports,
            # Manual scan 07-2: the build sandbox's account of the task's latest attempt (untrusted text, bounded).
            'build_resolution': _build_resolution_of(task, reports, job),
        })

    # Keep the headline useful without parsing scanner artifacts in the
    # browser. Observations are the authoritative per-import record, so this
    # also works for reports that arrived on a previous attempt.
    import_ids = [r.result_test_import_id
                  for task in tasks for r in task['reports']
                  if r.result_test_import_id]
    severity_rows = []
    kept_open_rules = 0
    if import_ids:
        # SEMGREP-CLOSE-RULES-01: written by the import (`scan_meta.KEPT_OPEN_RULE_NOT_RUN`); absent when none.
        from models.native import NativeTestImport
        from services.parsers.scan_meta import KEPT_OPEN_RULE_NOT_RUN, int_of
        kept_open_rules = sum(
            int_of((meta or {}).get(KEPT_OPEN_RULE_NOT_RUN)) or 0
            for (meta,) in db.session.query(NativeTestImport.scan_metadata).filter(NativeTestImport.id.in_(import_ids)))
        severity_rows = (db.session.query(NativeFinding.severity, func.count(NativeFinding.id))
                         .join(NativeFindingObservation,
                               NativeFindingObservation.finding_id == NativeFinding.id)
                         .filter(NativeFindingObservation.test_import_id.in_(import_ids),
                                 NativeFindingObservation.outcome == 'new')
                         .group_by(NativeFinding.severity)
                         .all())
    severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
    new_findings_by_severity = sorted(
        ((severity or 'Unknown', int(count)) for severity, count in severity_rows),
        key=lambda item: (severity_order.get(item[0], 99), item[0]))
    finding_summary = {
        # The receipt tally is the import contract; observations provide the
        # optional severity split and may be absent for older imports.
        'new': sum((r.findings_new or 0) for task in tasks for r in task['reports']),
        'by_severity': new_findings_by_severity,
        'reopened': sum((r.findings_reactivated or 0) for task in tasks for r in task['reports']),
        'closed': sum((r.findings_closed or 0) for task in tasks for r in task['reports']),
        'kept_open_rules': kept_open_rules,
    }
    # SCAN-DETAIL-01: the page's first paint is the live answer from the database alone (no cluster call, no log);
    # scan_detail.js takes the pod's states and the log from live.json straight away.
    from services import scan_live_service as live
    live_initial = live.live_view(db.session, job, settings=settings, client=None, want_log=False)
    return render_template('manual_scans/detail.html',
                           live_initial=live_initial,
                           # The zone `|utc_to_ist` shows every other time of the page in; the script formats with it.
                           display_tz='Europe/Istanbul',
                           job=summary,
                           job_obj=job,
                           environment=environment,
                           project=project,
                           finding_summary=finding_summary,
                           tasks=tasks,
                           settings=settings,
                           setup_issues=runner.configuration_issues(settings),
                           recipient_warning=_recipient_warning(project, level),
                           can_manage=level in MAINTAINER_LEVELS,
                           definition_block=_definition_block(job),
                           # MS-PUBLIC-01: the job froze a tokenless clone (one label under Repository).
                           clone_anonymous=ms.clone_is_anonymous(job),
                           dast_block=_dast_block(job, level),
                           keep_offer=_keep_offer(job, level),
                           # RUNNER-01 part 1.5: the runner that took the scan, why it waits, why it failed (fixed
                           # sentences); the Runners page link is for an administrator only.
                           runner_block=runner_view.runner_block(db.session, job, settings,
                                                                 is_admin=role_of(current_user) == ADMIN),
                           # AIR-08: the job's frozen selection, not the runner's report (an older image says nothing)
                           semgrep_bundled_only=ms.semgrep_bundled_only(
                               (getattr(job, 'config_snapshot', None) or {}).get('semgrep_rulesets')),
                           # PROD-02-F2-4: which rules the job was frozen with, in the request's language
                           semgrep_rule_source=_semgrep_rule_source_text(job))


def _keep_offer(job, level):
    """SCANCFG-03: the job page's "Save as definition" and "Schedule this" for a run without a definition, or None.
    Offered to the people who may run and schedule scans of the job's Project, for a job that ran one scanner a
    definition can hold; both open their form filled from the job's own settings."""
    from services import scan_definition_runs as definition_runs
    if job.definition_id is not None or (getattr(job, 'config_snapshot', None) or {}).get('definition_name'):
        return None
    if not job.project_id or level not in MAINTAINER_LEVELS or is_read_only(current_user):
        return None
    saved = definition_runs.job_settings(job)
    if not saved:
        return None
    return {'scanner': saved['scanner'], 'name': saved['name'],
            'definition_url': url_for('scan_definitions.new_definition', project_id=job.project_id,
                                      scanner=saved['scanner'], from_job=job.id),
            'schedule_url': url_for('manual_scans.schedules', project_id=job.project_id, from_job=job.id)}


def _definition_block(job):
    """SCANCFG-01 phase 6: the job page's "Scan definition" and "Left out" block, from the job's frozen snapshot (what the
    run used, whatever the definition says now). None for a job without a definition. The definition is linked only
    for a viewer who may manage it and only while it is not deleted; everyone who may see the job sees its name,
    version and what it left out."""
    from models.manual_scan import ScanDefinition
    from services import scan_definition_service as definitions
    from services import scan_left_out as left_out
    snapshot = getattr(job, 'config_snapshot', None) or {}
    summary = definitions.run_summary(snapshot)
    if summary is None:
        return None
    linkable = False
    if job.definition_id is not None and definitions.can_manage(current_user, job.project_id):
        definition = db.session.get(ScanDefinition, job.definition_id)
        linkable = definition is not None and definition.deleted_at is None
    version = job.definition_version if job.definition_version is not None else summary.get('definition_version')
    return {'name': summary.get('definition_name'), 'version': version, 'linkable': linkable,
            # SCANCFG-02 K5: the run came from a Product's template (the stored key is written for that source only).
            'product_template': summary.get('definition_source') == definitions.SOURCE_PRODUCT,
            'left_out': left_out.lines(summary)}


def _semgrep_rule_source_text(job):
    """The sentence naming the rule source of a job's Semgrep tasks (PROD-02-F2-4); '' for a job without Semgrep."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    if 'Semgrep' not in (snapshot.get('scanners') or ()):
        return ''
    from services import scan_diagnostics_service as diagnostics
    return diagnostics.semgrep_rule_source(
        diagnostics.semgrep_configs_of(job), snapshot.get('semgrep_rules_volume')).user_message()


@manual_scans_bp.route('/manual-scans/<int:job_id>/retry', methods=['POST'])
@manual_scans_bp.route('/scans/<int:job_id>/retry', methods=['POST'])
@login_required
def retry_job(job_id):
    job = _job_or_404(job_id)
    _require_access(job, MAINTAINER_LEVELS)
    if not ms.reset_for_manual_retry(db.session, job):
        flash(gettext('Scan #%(id)s cannot be retried from its current state.', id=job.id), 'warning')
        return redirect(url_for('manual_scans.job_detail', job_id=job.id))
    log_action('manual_scan_retried', target_type='manual_scan_job',
               target_id=str(job.id), detail=f'Manual scan #{job.id} manually retried.')
    settings = ms.get_settings(current_app)
    try:
        result = runner.dispatch_job(db.session, job, settings=settings)
        if not result.get('dispatched'):
            logger.info('Manual scan retry %s: not dispatched inline: %s', job.id, result.get('reason'))
            flash(gettext('Scan #%(id)s is queued for retry; the next reconcile pass dispatches it.', id=job.id), 'warning')
        else:
            flash(gettext('Scan #%(id)s retry started.', id=job.id), 'success')
    except Exception as exc:
        db.session.rollback()
        logger.warning('Manual scan retry %s dispatch failed: %s', job.id, exc)
        flash(gettext('Scan #%(id)s queued for retry; dispatcher will retry it.', id=job.id), 'warning')
    return redirect(url_for('manual_scans.job_detail', job_id=job.id))


@manual_scans_bp.route('/manual-scans/<int:job_id>/status.json')
@manual_scans_bp.route('/scans/<int:job_id>/status.json')
@login_required
def job_status_json(job_id):
    job = _job_or_404(job_id)
    _require_access(job)
    settings = ms.get_settings(current_app)
    summary = ms.job_summary(job, settings=settings)
    summary['tasks'] = [
        {
            'id': task.id,
            'scanner': task.scanner,
            'status': task.status,
            'attempt': task.attempt,
            'exit_code': task.exit_code,
            'error': task.error,
            # INT-09-MVN-SEEDS: {'coordinates': [...], 'total': n} on an incomplete Maven scan, else null.
            'maven_missing_parents': task.maven_missing_parents,
            'reports': [
                {'report_kind': r.report_kind, 'status': r.status,
                 'import_id': r.result_test_import_id, 'attempt': r.attempt}
                for r in task.reports
            ],
        }
        for task in job.tasks
    ]
    return jsonify(summary)


@manual_scans_bp.route('/scans/<int:job_id>/live.json')
@login_required
def job_live_json(job_id):
    """SCAN-DETAIL-01: where the scan is (header, stage rail, outcome, cadence) for anyone with access to it.

    The runner's log lines (`log`, from the client's `cursor` and optional `attempt`) are in the answer only for
    `MAINTAINER_LEVELS`, the same people `logs.json` serves; for everyone else `log` is null and no log is read.
    """
    from services import scan_live_service as live
    job = live.load_job(db.session, job_id)
    if job is None:
        abort(404)
    level = _require_access(job)
    settings = ms.get_settings(current_app)
    answer = live.live_view(db.session, job, settings=settings, client=live.cluster_client(job, settings),
                            want_log=level in MAINTAINER_LEVELS, cursor=request.args.get('cursor') or None,
                            log_attempt=request.args.get('attempt', type=int))
    response = jsonify(answer)
    response.headers['Cache-Control'] = 'no-store'
    return response



@manual_scans_bp.route('/scans/<int:job_id>/logs.json')
@login_required
def job_logs_json(job_id):
    job = _job_or_404(job_id)
    _require_access(job, MAINTAINER_LEVELS)
    from services.scan_log_service import get_job_logs
    try:
        result = get_job_logs(db.session, job, container=request.args.get('container'),
                              attempt=request.args.get('attempt', type=int),
                              settings=ms.get_settings(current_app))
    except ms.ManualScanError as exc:
        return jsonify({'detail': exc.user_message()}), exc.http_status
    # I18N-08 F5: the status line in the reader's language; the API answers with the English one.
    from utils.stored_text import i18n_text
    result['message'] = i18n_text(result['message'], result.pop('message_i18n', None))
    response = jsonify(result)
    response.headers['Cache-Control'] = 'no-store'
    return response


@manual_scans_bp.route('/scans/<int:job_id>/logs.txt')
@login_required
def job_logs_text(job_id):
    job = _job_or_404(job_id)
    _require_access(job, MAINTAINER_LEVELS)
    from services.scan_log_service import attempt_log_text, get_job_logs
    if request.args.get('all') == '1':
        # SCAN-DETAIL-01: the whole attempt, every container in order under a header line each. `container` is ignored.
        attempt = request.args.get('attempt', type=int) or job.attempt
        if not 1 <= attempt <= (job.attempt or 1):
            abort(404)
        text, attempt = attempt_log_text(db.session, job, attempt=attempt, settings=ms.get_settings(current_app))
        from flask import Response
        response = Response(text, mimetype='text/plain; charset=utf-8')
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Content-Disposition'] = content_disposition(f'scan-{job.id}-attempt-{attempt}.log')
        return response
    try:
        result = get_job_logs(
            db.session, job, container=request.args.get('container'),
            attempt=request.args.get('attempt', type=int),
            settings=ms.get_settings(current_app))
    except ms.ManualScanError as exc:
        return jsonify({'detail': exc.user_message()}), exc.http_status
    from flask import Response
    response = Response(result.get('text', ''), mimetype='text/plain; charset=utf-8')
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Content-Disposition'] = content_disposition(
        f'scan-{job.id}-attempt-{result.get("attempt", job.attempt)}.log')
    return response


@manual_scans_bp.route('/scans/<int:job_id>/attempts.json')
@login_required
def job_attempts_json(job_id):
    job = _job_or_404(job_id)
    _require_access(job)
    attempts = {}
    for attempt in [job.attempt] + [report.attempt for report in job.reports]:
        attempts.setdefault(int(attempt), {'attempt': int(attempt), 'reports': 0,
                                           'containers': [], 'current': int(attempt) == job.attempt})
    for report in job.reports:
        attempts[int(report.attempt)]['reports'] += 1
    from models.manual_scan import ManualScanLogArchive
    for archive in (db.session.query(ManualScanLogArchive)
                    .filter_by(job_id=job.id).order_by(ManualScanLogArchive.attempt,
                                                       ManualScanLogArchive.container_name).all()):
        row = attempts.setdefault(int(archive.attempt), {
            'attempt': int(archive.attempt), 'reports': 0,
            'containers': [], 'current': int(archive.attempt) == job.attempt})
        if archive.container_name not in row['containers']:
            row['containers'].append(archive.container_name)
    return jsonify({'job_id': job.id, 'attempts': [attempts[key] for key in sorted(attempts)]})


@manual_scans_bp.route('/manual-scans/<int:job_id>/cancel', methods=['POST'])
@manual_scans_bp.route('/scans/<int:job_id>/cancel', methods=['POST'])
@login_required
def cancel_job(job_id):
    job = _job_or_404(job_id)
    _require_access(job, MAINTAINER_LEVELS)
    reason = (request.form.get('reason') or '').strip()

    def _stop(runner_job):
        import services.k8s_scan_job_service as k8s_jobs
        if not runner_job.k8s_job_name:
            return True
        settings = ms.get_settings(current_app)
        # OSS-01 P4h: the Job's own namespace, else the setting; with neither there is nothing to ask the cluster.
        namespace = runner_job.k8s_namespace or settings.namespace
        if not namespace:
            return False
        client = k8s_jobs.default_client(settings)
        if not client.available():
            return False
        if not client.delete_job(runner_job.k8s_job_name, namespace=namespace):
            return False
        return client.get_job(runner_job.k8s_job_name, namespace=namespace) is None

    cancelled = ms.cancel_manual_scan(db.session, job, actor=current_user,
                                      reason=reason, stop_callback=_stop)
    if cancelled:
        log_action('manual_scan_cancelled', target_type='manual_scan_job',
                   target_id=str(job.id),
                   detail=f'Manual scan #{job.id} cancelled. {reason}'.strip())
        if job.status == ms.CANCELLED:
            flash(gettext('Scan #%(id)s cancelled.', id=job.id), 'success')
        else:
            flash(gettext('Scan #%(id)s cancellation requested; the Environment remains locked until the runner is '
                          'confirmed stopped.', id=job.id), 'warning')
    else:
        flash(gettext('Scan #%(id)s cannot be cancelled; its status is %(status)s. An import it already committed '
                      'stays visible.', id=job.id, status=ms.STATUS_LABELS.get(job.status, job.status)), 'warning')
    return redirect(url_for('manual_scans.job_detail', job_id=job.id))


# ---------------------------------------------------------------------------
# The runner callback. Not a user route: job-scoped credential only.
# ---------------------------------------------------------------------------
def _bearer_token():
    header = (request.headers.get('Authorization') or '').strip()
    for prefix in ('Bearer ', 'Token '):
        if header.startswith(prefix):
            return header[len(prefix):].strip()
    return (request.headers.get('X-API-Key') or '').strip()


def _callback_error(exc):
    status = getattr(exc, 'http_status', getattr(exc, 'code', 400))
    logger.info('Manual scan callback refused (%s): %s', status, exc)
    if hasattr(exc, 'to_dict'):
        return jsonify(exc.to_dict()), status
    return jsonify({'detail': str(exc)}), status


@manual_scans_bp.route('/api/manual-scans/<int:job_id>/tasks/<int:task_id>/reports',
                       methods=['POST'])
def submit_report(job_id, task_id):
    """Receive one report from a runner.

    No `@login_required`: a runner is not a user, and it does not hold a session.
    Its authorization is the job-scoped credential it was given, which is
    checked against the job, task, attempt, report kind and checksum before a
    single byte reaches the import pipeline.

    Note that this does NOT check `MANUAL_SCAN_ENABLED`: turning the feature off
    stops new enqueues and dispatches, it must not orphan a scan already
    running.
    """
    settings = ms.get_settings(current_app)

    # Authenticate before asking Werkzeug to parse a potentially large
    # multipart body. A general API token is deliberately not accepted here.
    raw_token = _bearer_token()
    credential = ms.resolve_callback_credential(db.session, raw_token)
    if credential is None or credential.job_id != job_id:
        return _callback_error(ms.CallbackUnauthorized(
            'The callback credential is missing, expired, revoked or unknown.'))

    # PROD-05 review L1 (plan section 8.3): the licence gate lets this endpoint through (`CHECKED_BY_VIEW`), so a
    # locked installation is asked about only now, after the credential: the job ends as dead_letter and the report
    # is not read. With SECOPS_LICENCE_REQUIRED unset `locked()` answers None on its first line.
    try:
        locked_state = licence_gate.locked(db.session)
    except Exception:
        db.session.rollback()
        logger.error('[LICENCE] the licence could not be read; manual scan callback job=%s refused', job_id,
                     exc_info=True)
        return licence_gate.unreadable_response(request)
    if locked_state is not None:
        job = db.session.get(ManualScanJob, job_id)
        if job is not None:
            callback_service.dead_letter_for_licence(db.session, job)
        return licence_gate.machine_response(locked_state)

    # This endpoint legitimately has a different limit from the global scan
    # import endpoint. Set the cap per request so multipart parsing itself is
    # bounded, then perform an exact artifact-size check below (multipart
    # headers account for the small allowance).
    max_bytes = settings.report_max_bytes
    if max_bytes:
        request.max_content_length = max_bytes + (1024 * 1024)

    form = request.form
    upload = request.files.get('file')
    if upload is not None:
        payload = upload.stream.read(max_bytes + 1 if max_bytes else -1)
        filename = upload.filename
    else:
        payload = request.stream.read(max_bytes + 1 if max_bytes else -1) or b''
        filename = form.get('filename')

    if max_bytes and len(payload) > max_bytes:
        return jsonify({
            'detail': f'Report is above the configured limit of {max_bytes} '
                      '(MANUAL_SCAN_REPORT_MAX_BYTES).'
        }), 413

    try:
        attempt = int(form.get('attempt') or 0)
    except (TypeError, ValueError):
        return jsonify({'detail': 'attempt must be an integer.'}), 400
    report_kind = (form.get('report_kind') or '').strip()
    if not report_kind:
        return jsonify({'detail': 'report_kind is required.'}), 400

    exit_code = form.get('exit_code')
    try:
        exit_code = int(exit_code) if exit_code not in (None, '') else None
    except (TypeError, ValueError):
        exit_code = None

    try:
        result = callback_service.ingest_report(
            db.session,
            job_id=job_id,
            task_id=task_id,
            raw_token=raw_token,
            attempt=attempt,
            report_kind=report_kind,
            filename=filename,
            payload=payload,
            reported_checksum=form.get('checksum_sha256'),
            exit_code=exit_code,
            scanner_version=form.get('scanner_version'),
            ruleset_version=form.get('ruleset_version'),
            db_version=form.get('db_version'),
            # The failed scanner's last stderr lines, redacted and bounded by the runner; bounded again on our side.
            scanner_error=(form.get('scanner_error') or '')[:2000] or None,
            # How often Trivy said it could not determine a Maven dependency's version (INT-09-MVN-C): a count only.
            maven_versions_unresolved=form.get('maven_versions_unresolved'),
            # The parent POMs and BOMs the Maven repository lacked (INT-09-MVN-SEEDS): a JSON list and its length.
            # Cut here so a huge field is not carried on; the callback service validates and bounds them again.
            maven_missing_parents=(form.get('maven_missing_parents') or '')[:16 * 1024 + 1] or None,
            maven_missing_parents_total=(form.get('maven_missing_parents_total') or '')[:20] or None,
            # DAST-20-D: what the scan login did (a fixed word; the callback service keeps only a known one).
            dast_auth=(form.get('dast_auth') or '')[:24] or None,
            settings=settings,
        )
    except ms.ManualScanError as exc:
        db.session.rollback()
        return _callback_error(exc)
    except Exception as exc:
        # 500 on purpose: the uploader retries a 5xx, and a delivery that could
        # not be processed must not be acknowledged as received.
        db.session.rollback()
        return internal_error_response(f'MANUAL_SCAN_CALLBACK job={job_id} task={task_id}', exc,
                                       what='the report')

    return jsonify(result), 200


@manual_scans_bp.route('/manual-scans/reports/<int:report_id>/download')
@manual_scans_bp.route('/scans/reports/<int:report_id>/download')
@login_required
def download_report(report_id):
    report = db.session.get(ManualScanReport, report_id)
    if report is None:
        abort(404)
    job = report.job
    if job is None:
        abort(404)
    _require_access(job, levels=MAINTAINER_LEVELS)
    if not report.artifact_data:
        abort(404)
    from flask import Response
    mimetype = 'application/json' if report.report_kind == 'sbom' else 'application/octet-stream'
    filename = report.filename or f'report-{report.id}.json'
    return Response(
        report.artifact_data,
        mimetype=mimetype,
        headers={'Content-Disposition': content_disposition(filename, default=f'report-{report.id}.json')}
    )


# CSRF: the callback is exempted by string view location in `app.py`
# (`csrf.exempt('routes.manual_scans.submit_report')`). Doing it here with a
# fresh CSRFProtect() would silently do nothing -- `exempt` records the view on
# the instance it is called on, and the app protects with its own instance.
