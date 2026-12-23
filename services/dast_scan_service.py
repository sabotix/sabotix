"""DAST-20-B: a saved DAST scan definition (ZAP) run by the platform, from Run scan to the import.

Plan: internal plan DAST-20, sections 1.3, 1.4, 2, 5 and 6, part B of section 9; owner decisions
DAST-20 Q2 (maintainers, owners and staff start a DAST scan, developers do not) and Q3 (a run closes findings only when
it scanned exactly the saved target, completed and wrote its visited list).

- **When ZAP runs at all** (`runs_now`): the deployment pinned the ZAP image (`k8s_scan_job_service.zap_image`:
  MANUAL_SCAN_IMAGE__ZAP with its digest, a Settings, Runner value since ZAP-IMAGE-UI-01) and an administrator lists ZAP
  in MANUAL_SCAN_SCANNERS.
  Otherwise a ZAP definition stays what part A made it: saved, not run (`scan_definition_service.assert_runs_now`).
- **The run** (`prepare_and_enqueue_dast`): the definition's saved target, or a one-run override. The override's effect
  (`classify`, `effect_of`): the same address after normalisation is the saved stream and closes; another path of the
  same host is the saved stream and closes nothing (zap-baseline.py starts from the address but spiders the host, so the
  path does not narrow the scan); another host is a separate ad-hoc stream (`DAST <name> (ad hoc)`,
  service `<service>-adhoc`) and closes nothing. "Update the definition" first writes a new version with the new
  address (its own audit row) and then runs it as the saved target. Mode and spider minutes never change at run time;
  an active definition cannot be pointed at another host by an override.
- **The allow-list** is asked at enqueue (here) and again at dispatch (`recheck_at_dispatch`, called by
  `scan_runner_service.dispatch_job`): a row removed or disabled in between fails the job with
  `DAST_TARGET_NOT_ALLOWED`. The application never resolves the host.
- **One in-flight DAST job per host** across the installation (`manual_scan_service.enqueue_manual_scan`, kind 'dast').
- **From CI** (DAST-20-C, `POST /api/v3/scans/` with `definition=` of a ZAP definition): `token_can_start` is Q2 for a
  token (a self-service token follows its creator's level on every call; an administrator's token stands for staff),
  `api_view` is what the API answer shows of a DAST job: the host, never the path.
- **Schedules** (DAST-20-C): `scan_schedule_service.run_due_schedules` runs a ZAP definition in its own Environment,
  with no repository and no ref, through `prepare_and_enqueue_dast`, so the allow-list, the per-host limit and the
  dispatch re-check apply exactly as on Run scan.
- **The import** (`manual_scan_callback_service`): the stream (`stream_identity`), the visited list the uploader stored
  before the report (`visited_urls_for`) and the close rule (`closes_old_findings`).
"""
import logging

from utils.errors import N_, LocalizedError

from services import manual_scan_service as ms

logger = logging.getLogger(__name__)

ZAP = 'ZAP'
#: Owner decision Q2 (2026-10-25): a DAST scan is started by the Project's maintainers and owners, an admin or a
#: sec_admin; never by a developer or a read-only role (`can_start`).
DAST_START_LEVELS = ('maintainer', 'owner')
STAFF_ROLES = ('admin', 'sec_admin')

#: The three cases of a run's target against the saved one (plan 1.3).
CASE_SAVED = 'saved'
CASE_PATH = 'path'
CASE_HOST = 'host'
CASES = (CASE_SAVED, CASE_PATH, CASE_HOST)
#: An ad-hoc run (another host) opens its own stream: the title and the service say so.
ADHOC_TITLE_SUFFIX = ' (ad hoc)'
ADHOC_SERVICE_SUFFIX = '-adhoc'
#: ZAP's own "the scan completed" exit codes (0 clean, 1 FAIL, 2 WARN); 3 is ZAP's failure, 78 the runner's.
COMPLETED_EXIT_CODES = (0, 1, 2)

#: The sentence a dispatch fails with when the host list no longer allows the frozen target (plan 1.2, MS-07C-SEL's
#: "one rule at queue, one at dispatch").
DAST_TARGET_NOT_ALLOWED = N_('The DAST host list no longer allows %(host)s for this scan, so it was not started. Ask '
                             'an owner of the product to list the host again on the Hosts tab of the '
                             "product's DAST routing page, then run the scan again.")
#: The fixed sentences of the three cases (Run scan's preview, the detail page). `%(stream)s` is the stream title.
EFFECT_SENTENCES = {
    CASE_SAVED: N_('This run belongs to the stream %(stream)s. Findings the scan does not see again are closed.'),
    CASE_PATH: N_('This run belongs to the stream %(stream)s. ZAP starts from %(path)s and may follow links across the '
                  'whole host, so the scan is not limited to that path. Nothing is closed; findings of the saved '
                  'target stay as they are.'),
    CASE_HOST: N_('This run does not belong to the saved stream. Its findings open in a separate stream %(stream)s and '
                  'nothing of the saved stream changes.'),
}
#: Why a run that scanned the saved target still closed nothing (the detail page).
VISITED_NOT_WRITTEN = N_('The visited-URL list was not written, so this run closed nothing.')


class DastScanError(ms.ManualScanConflict):
    """A DAST run is refused; the sentence is shown to the person."""


# -- when ZAP runs --------------------------------------------------------------------------------------------------

#: The sentence of "ZAP is not an enabled scanner", the same in both dispatch modes.
ZAP_NOT_ENABLED = N_('ZAP is not among the enabled scanners: an administrator adds it to MANUAL_SCAN_SCANNERS '
                     '(Settings, Scans).')
#: RUNNER-01 part 3.2: `runner` mode, no runner takes a DAST scan. Fixed: it names no runner and no installation detail
#: beyond what the readiness card says; the page and the API say it in these words.
NO_DAST_RUNNER = N_('No scan runner takes DAST scans: an administrator needs to add one that carries the dast tag and '
                    'has ZAP.')
#: What `GateRefusal.kind` says about a refusal of `runner` mode (a `direct` refusal has no `kind`).
GATE_ZAP_NOT_ENABLED = 'zap_not_enabled'
GATE_NO_DAST_RUNNER = 'no_dast_runner'


class GateRefusal(LocalizedError):
    """A `runner`-mode refusal of `not_running_reason`, with `kind` for the page (the Runners link, the readiness row)."""

    def __init__(self, msgid, kind, **params):
        super().__init__(msgid, **params)
        self.kind = kind


def _runner_mode(settings):
    return getattr(settings, 'dispatch_mode', ms.DISPATCH_MODE_DIRECT) == ms.DISPATCH_MODE_RUNNER


def zap_image_required(settings=None):
    """Whether the dashboard's ZAP image setting matters here: always in `direct` mode (the Job runs it); in `runner`
    mode only when a runner that fits a DAST scan takes the image from the job answer (not an `in-process` one)."""
    settings = settings or ms.get_settings()
    if not _runner_mode(settings):
        return True
    from services import dast_runner_gate as pool
    return any(pool.needs_zap_image_setting(runner) for runner in pool.dast_runners())


def not_running_reason(settings=None):
    """Why a ZAP definition cannot run in this deployment now (a `LocalizedError`), or None when it can.

    `direct` (the default): the ZAP image is pinned (`MANUAL_SCAN_IMAGE__ZAP`) and ZAP is among `MANUAL_SCAN_SCANNERS`.
    `runner` (RUNNER-01 part 3.2, plan 7.2): ZAP is among `MANUAL_SCAN_SCANNERS` and a runner that is not deleted and not
    paused carries the tag `dast` and reported ZAP (`dast_runner_gate.dast_runners`, one statement a request); when one
    of them is not an `in-process` runner the ZAP image must be pinned as in `direct` mode (its job answer takes the
    image from it), while an `in-process` runner keeps the image in its own Compose file. Online is not asked: a runner
    that is offline makes a scan wait, and the scan page says so (plan 5.2)."""
    from services import k8s_scan_job_service as k8s
    settings = settings or ms.get_settings()
    if _runner_mode(settings):
        if ZAP not in tuple(getattr(settings, 'scanners', None) or ()):
            return GateRefusal(ZAP_NOT_ENABLED, GATE_ZAP_NOT_ENABLED)
        from services import dast_runner_gate as pool
        fitting = pool.dast_runners()
        if not fitting:
            return GateRefusal(NO_DAST_RUNNER, GATE_NO_DAST_RUNNER)
        if any(pool.needs_zap_image_setting(runner) for runner in fitting):
            try:
                k8s.zap_image(settings)
            except ms.ManualScanError as exc:
                return exc
        return None
    try:
        k8s.zap_image(settings)
    except ms.ManualScanError as exc:
        return exc
    if ZAP not in tuple(getattr(settings, 'scanners', None) or ()):
        return LocalizedError(ZAP_NOT_ENABLED)
    return None


def runs_now(settings=None) -> bool:
    return not_running_reason(settings) is None


def can_start(user, project_id, level=None) -> bool:
    """Owner decision Q2: an admin or a sec_admin, or the Project's maintainer or owner; never a read-only role."""
    from services import scan_definition_service as sds
    from utils.roles import is_read_only
    if user is None or is_read_only(user):
        return False
    return sds.can_manage(user, project_id, level=level)


#: The 403 of a token whose creator may not start a DAST scan (owner decision Q2), and the 400s of fields that do not
#: belong to a DAST scan. API answers are English, like the trigger's other `detail` sentences; fixed, so nothing of
#: the account or the host list is named.
DAST_TOKEN_REFUSED = ('This API token cannot start a DAST scan: it was made by a person who is not a maintainer or '
                      'owner of the project. A maintainer, an owner, an admin or a security admin starts DAST '
                      'scans, or makes the token.')
DAST_REF_REFUSED = 'A DAST scan definition scans a web address, not a branch: do not send ref with it.'
DAST_FIELDS_REFUSED = 'image_ref and image_registry_id do not apply to a DAST scan definition.'
#: Keys of a DAST job's frozen configuration that carry the target with its path.
_TARGET_SNAPSHOT_KEYS = ('dast_target_url', 'dast_saved_url', 'zap_target_url', 'zap_auth_check_url', 'zap_api_spec_url')
#: The same, as options of the frozen definition (DAST-20-D added the check address).
_TARGET_OPTION_KEYS = ('target_url', 'auth_check_url', 'api_spec_url')


def token_can_start(token, project_id) -> bool:
    """Owner decision Q2 for an API token: may `token` start a DAST scan of Project `project_id`?

    A self-service token (TOK-SELF-01) is its creator's: the creator must be able to start one (`can_start`: a staff
    role, or maintainer or owner on the Project by any grant source, never a read-only role), read now, on every call,
    as `api_token_service.self_service_creator_allows` reads the creator's developer access. A developer's token is
    therefore refused. A token an administrator made (`self_service` false) is not bound to a person: an administrator
    chose its Projects, and only admin and sec_admin reach that page, so it stands for staff. The shared API key never
    reaches here (it cannot scan)."""
    if token is None:
        return False
    if not getattr(token, 'self_service', False):
        return True
    user_id = getattr(token, 'created_by_user_id', None)
    if not user_id:
        return False
    from models import User, db
    creator = db.session.get(User, user_id)
    return creator is not None and can_start(creator, project_id)


def api_view(summary, job):
    """`summary` (`manual_scan_service.job_summary`) as the API shows a DAST job: `target` is the host only, and the
    frozen configuration loses every key that holds the address with its path (the path of a saved target can name a
    tenant or a token-like segment). Any other job has `target` null, so every job body has the key."""
    if getattr(job, 'kind', None) != ms.JOB_KIND_DAST:
        return dict(summary, target=None)
    snapshot = dict(summary.get('config_snapshot') or {})
    for key in _TARGET_SNAPSHOT_KEYS:
        snapshot.pop(key, None)
    options = snapshot.get('definition_options')
    if isinstance(options, dict):
        snapshot['definition_options'] = {key: value for key, value in options.items()
                                          if key not in _TARGET_OPTION_KEYS}
    return dict(summary, config_snapshot=snapshot, target=job.target_host)


# -- the target and the stream ---------------------------------------------------------------------------------------

def classify(saved_url, url):
    """`(case, target)` of `url` against the saved address: `saved` when they are equal after normalisation (lower-case
    scheme and host, default port dropped, an empty path read as `/`), `path` when the host is the same, `host`
    otherwise. Raises `dast_target.TargetRefused` for an address that cannot be a target."""
    from services import dast_target
    target = dast_target.parse_target(url)
    saved = dast_target.parse_target(saved_url)
    if target.url == saved.url:
        return CASE_SAVED, target
    if target.host == saved.host:
        return CASE_PATH, target
    return CASE_HOST, target


def stream_names(options, case):
    """`(title, service)` of the stream a run in `case` lands in, from the definition's options."""
    title = options.get('stream_title') or ''
    service = options.get('service') or 'web'
    if case == CASE_HOST:
        return f'{title}{ADHOC_TITLE_SUFFIX}', f'{service}{ADHOC_SERVICE_SUFFIX}'
    return title, service


def effect_of(case, options, target):
    """The preview of a run: `{case, closes, stream, service, sentence, params}`. `sentence` is a msgid of
    `EFFECT_SENTENCES`, filled with `params` where it is shown."""
    title, service = stream_names(options, case)
    return {'case': case, 'closes': case == CASE_SAVED, 'stream': title, 'service': service,
            'sentence': EFFECT_SENTENCES[case], 'params': {'stream': title, 'path': target.path}}


def stream_identity(snapshot):
    """`(title, service)` the import of a DAST job uses, from its frozen snapshot (never from the runner)."""
    snapshot = snapshot or {}
    return snapshot.get('dast_stream_title') or '', snapshot.get('service') or 'web'


# -- the run ---------------------------------------------------------------------------------------------------------

def _refusal(exc):
    from services import scan_definition_service as sds
    return sds.ScanDefinitionError(exc.msgid, **getattr(exc, 'params', {}))


def _project_and_product(session, environment):
    from models.native import NativeProject
    project = session.get(NativeProject, ms.environment_project_id(environment))
    product = getattr(project, 'product', None)
    return project, getattr(project, 'prod_type_id', None), getattr(product, 'name', None)


def prepare_and_enqueue_dast(session, environment, definition, *, override_url=None, update_definition=False,
                             user=None, settings=None, requested_by=None, audit_action=None, audit_actor=None,
                             audit_detail=None, now=None):
    """Queue one DAST scan of `definition` (a resolved ZAP `ScanDefinition` of `environment`'s Project) and return the
    job. `override_url` is the run's own address (None or the saved one: the saved target); `update_definition`
    (a person who may manage the definition) saves it as the definition's new target first. The caller has checked
    that the person may start a DAST scan (`can_start`).

    Refusals, in order: ZAP not runnable here, an address that cannot be a target, an active definition pointed at
    another host, the allow-list (scheme, port and, for active mode, the row's `active_allowed`), a spider that does not
    fit the job timeout, then `enqueue_manual_scan`'s own (intake, queue depth, the host's in-flight job, the
    Environment's slot)."""
    from services import dast_scan_host_service as hosts
    from services import dast_target
    from services import k8s_scan_job_service as k8s
    from services import scan_definition_service as sds
    settings = settings or ms.get_settings()
    reason = not_running_reason(settings)
    if reason is not None:
        raise DastScanError(reason.msgid, **getattr(reason, 'params', {}))
    if definition.scanner != ZAP:
        raise DastScanError(N_('Only a DAST scan definition runs as a DAST scan.'))
    options = dict(definition.options or {})
    saved_url = options.get('target_url')
    try:
        case, target = classify(saved_url, (override_url or '').strip() or saved_url)
    except dast_target.TargetRefused as exc:
        raise sds.ScanDefinitionError(dast_target.REFUSALS[exc.code], **exc.params) from None
    updated_from = None
    if update_definition and case != CASE_SAVED:
        # "Update the definition": a new version with the new target (allow-list, audit row, change summary), then the
        # run of that version as the saved target. `update_definition` commits on its own.
        if not sds.can_manage(user, definition.project_id):
            raise sds.ScanDefinitionError(N_('Only a maintainer or owner of the project can change the saved target.'))
        updated_from = saved_url
        definition = sds.update_definition(session, user, definition.id, expected_version=definition.version,
                                           options=dict(options, target_url=target.url))
        options = dict(definition.options or {})
        saved_url = options.get('target_url')
        case, target = classify(saved_url, saved_url)
    from services import dast_api_spec
    mode = options.get('mode') or 'passive'
    api = dast_api_spec.is_api_scan(options)
    # DAST-20-E: an API scan that may send the document's operations beyond GET changes data like active mode does.
    writes = dast_api_spec.writes_requested(options)
    if api and case == CASE_HOST:
        # The document and its servers belong to the saved host; another host would get requests built for this one.
        raise sds.ScanDefinitionError(N_('This definition scans an API from its document for its saved host only: a run '
                                         'against %(host)s needs its own definition.'), host=target.host)
    active_allowed = False
    if writes:
        confirmed_host = options.get('active_confirmed_host')
        if not options.get('active_confirmed_by') or confirmed_host != target.host:
            # Plan 2.2 and 7: an active scan is a saved, confirmed choice for its host, never an override at run time.
            if mode == 'active':
                raise sds.ScanDefinitionError(N_('This definition runs an active scan, which was confirmed for its saved '
                                                 'host only: an active scan of %(host)s needs its own confirmed '
                                                 'definition.'), host=target.host)
            raise sds.ScanDefinitionError(N_('This definition sends operations that change data, which was confirmed '
                                             'for its saved host only: %(host)s needs its own confirmed definition.'),
                                          host=target.host)
    project, product_type_id, product_name = _project_and_product(session, environment)
    try:
        hosts.assert_target_allowed(session, product_type_id, target.url, mode=dast_api_spec.host_mode(options),
                                    product_name=product_name)
    except hosts.DastHostError as exc:
        raise _refusal(exc) from None
    if writes:
        active_allowed = True
    login = None
    if options.get('login') is not None:
        # DAST-20-D: a login is bound to one host. A run against another host never takes it (the token would go where
        # its owner did not allow), so such an override is refused rather than run without signing in unnoticed.
        from services import dast_login_service as logins
        if case == CASE_HOST:
            raise sds.ScanDefinitionError(N_('This definition signs in with a scan login for its saved host only: a run '
                                             'against %(host)s cannot use it. Save a definition for that host.'),
                                          host=target.host)
        try:
            login = logins.assert_usable(session, product_type_id, options.get('login'), target.host)
        except logins.DastLoginError as exc:
            raise _refusal(exc) from None
    spider = int(options.get('spider_minutes') or 5)
    if api:
        if k8s.ZAP_API_WAIT_MINUTES > settings.job_timeout_minutes:
            raise sds.ScanDefinitionError(N_('An API scan waits up to %(minutes)s minutes for ZAP and its passive scan, '
                                             'which does not fit the scan time limit of %(limit)s minutes.'),
                                          minutes=k8s.ZAP_API_WAIT_MINUTES, limit=settings.job_timeout_minutes)
    elif spider + k8s.ZAP_PASSIVE_WAIT_EXTRA_MINUTES > settings.job_timeout_minutes:
        raise sds.ScanDefinitionError(N_('This definition spiders for %(minutes)s minutes, which with the passive scan '
                                         'does not fit the scan time limit of %(limit)s minutes.'),
                                      minutes=spider, limit=settings.job_timeout_minutes)
    api_frozen, api_document = None, None
    if api:
        # DAST-20-E: a repository document is read and checked now (servers, size, methods); an address is frozen and
        # read by the runner in the pod with the same rules.
        try:
            api_frozen, api_document = dast_api_spec.run_plan(project, options, target.url,
                                                              writes_allowed=active_allowed)
        except dast_api_spec.DastApiSpecError as exc:
            raise sds.ScanDefinitionError(exc.msgid, **exc.params) from None
    title, service = stream_names(options, case)
    snapshot = {
        'contract_version': ms.RUNNER_CONTRACT_VERSION,
        'service': service,
        'scanners': [ZAP],
        # Decided at import (`closes_old_findings`), never by the runner: False here is the safe default.
        'close_old_findings': False,
        'verified': False,
        'job_timeout_minutes': settings.job_timeout_minutes,
        'max_attempts': settings.max_attempts,
        'namespace': settings.namespace,
        'environment_name': getattr(environment, 'name', None),
        'images': {ZAP: {'image': settings.image_for(ZAP), 'digest': settings.image_digest_for(ZAP),
                         'report_kinds': list(settings.report_kinds_for(ZAP))}},
    }
    snapshot = sds.apply_definition(snapshot, definition)
    snapshot.update({
        'dast_target_url': target.url,
        'dast_saved_url': saved_url,
        'dast_case': case,
        'dast_stream_title': title,
        'dast_active_allowed': active_allowed,
    })
    if api_frozen:
        snapshot.update(api_frozen)
    if login is not None:
        from services import dast_login_service as logins
        # Identity only (id, name, host, kind): the dispatcher reads the row and its secret again at dispatch.
        snapshot['dast_login'] = logins.snapshot_entry(login)
    else:
        snapshot.pop('zap_auth_check_url', None)
    detail = (f'DAST scan queued for environment {environment.id}: definition={definition.name} '
              f'v{definition.version}; target host {target.host} ({mode})')
    if login is not None:
        detail += f'; signs in with DAST login {login.name}'
    if api_frozen:
        source = api_frozen['zap_api_source']
        detail += (f"; API scan from {api_frozen.get('zap_api_spec_repository')}:{api_frozen.get('zap_api_spec_path')}"
                   f"@{api_frozen.get('zap_api_spec_ref')} ({(api_frozen.get('zap_api_spec_sha') or '')[:12]})"
                   if source == dast_api_spec.SOURCE_REPOSITORY else '; API scan from a document on the target')
        if api_frozen.get('dast_api_writes_allowed'):
            detail += ', operations that change data allowed'
    if case != CASE_SAVED:
        detail += f'; target overridden ({target.host}{target.path if case == CASE_PATH else ""})'
    if updated_from is not None:
        detail += '; definition target updated before the run'
    if audit_detail:
        detail = f'{audit_detail}; {detail}'
    return ms.enqueue_manual_scan(
        session, environment=environment, scm={}, ref=None, commit_sha=None, scope_paths=[], scope_snapshot={},
        config_snapshot=snapshot, scanners=[ZAP], requested_by=requested_by, settings=settings, now=now,
        project_id=getattr(project, 'id', None), audit_action=audit_action, audit_actor=audit_actor,
        audit_detail=detail, definition_id=definition.id, definition_version=definition.version,
        kind=ms.JOB_KIND_DAST, target_url=target.url, target_host=target.host, dast_api_document=api_document)


def recheck_at_dispatch(session, job):
    """The allow-list once more, for the target the job froze (plan 1.2): None when it still allows it, otherwise the
    `LocalizedError` the job fails with (`DAST_TARGET_NOT_ALLOWED`, naming the host). Active mode needs the row's
    `active_allowed` again."""
    from models.native import NativeProject
    from services import dast_scan_host_service as hosts
    snapshot = getattr(job, 'config_snapshot', None) or {}
    url = snapshot.get('dast_target_url') or job.target_url
    project = session.get(NativeProject, job.project_id) if job.project_id else None
    from services import dast_api_spec
    decision = hosts.target_allowed(session, getattr(project, 'prod_type_id', None), url or '',
                                    mode=dast_api_spec.host_mode(snapshot))
    if decision.allowed:
        return None
    return LocalizedError(DAST_TARGET_NOT_ALLOWED, host=job.target_host or getattr(decision.target, 'host', '') or '')


# -- the import ------------------------------------------------------------------------------------------------------

def visited_urls_for(session, task, attempt):
    """The lines of the visited-URL list the uploader stored for `task`'s `attempt` (`zap_visited_urls`, artifact-only,
    sent before the report), or None when there is none or it is empty: an empty list proves nothing was visited only
    when the hook ran, and the hook writes no file when it fails (DAST-13), so empty reads as "not written"."""
    from services.dast_route_service import read_visited_urls
    from io import BytesIO
    stored = ms.report_for_delivery(session, task, int(attempt), 'zap_visited_urls')
    if stored is None or not stored.artifact_data:
        return None
    lines = read_visited_urls(BytesIO(stored.artifact_data.encode('utf-8')))
    return lines or None


def closes_old_findings(job, exit_code, payload, visited) -> bool:
    """Owner decision Q3: True only for a run of exactly the saved target (case `saved`, which an override to the same
    address after normalisation also is) that completed (ZAP exit 0, 1 or 2 with a report) and wrote its visited list.
    Every other run (another path, another host, a failed or partial run, no visited list) only observes."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    if snapshot.get('dast_case') != CASE_SAVED:
        return False
    try:
        code = int(exit_code)
    except (TypeError, ValueError):
        return False
    return code in COMPLETED_EXIT_CODES and bool(payload) and bool(visited)

