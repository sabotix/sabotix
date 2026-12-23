"""The live view of one scan (SCAN-DETAIL-01, part 1): job header, stage rail, outcome and polling cadence.

`live_view()` is what `GET /scans/<id>/live.json` answers. It never writes. The page's old pollers re-read the job
from `status.json` and one container's tail from `logs.json`; this answer says, in one read, where the scan is:

* ``job``      the status, its label and tone, the attempt, the times, the fixed reason and the cancel record;
* ``stages``   one row per stage in pod order: checkout, one per scanner, upload and import. A stage's state comes
               from the pod's container statuses while the pod exists (live), and from the task rows and the job's
               stored stage timeline once it is gone. A task row the database already ended wins over a stale
               container state, so the rail and the task cards never contradict each other;
* ``outcome``  what the reports delivered: new findings (with their severity split), reopened, closed, the imports;
* ``poll_after_ms``  the server's cadence: 2000 while a stage runs, 5000 while queued, 0 once the scan has ended.

Bounds (tests/test_scan_live_status.py holds them): the job, its tasks and their reports are read with
`load_job()` (three statements) and the severity split is one more; everything else is built from those rows. The
cluster is called at most twice (the Job, its pods) and only for a job that is being dispatched or running; a
terminal job, and a job nobody can reach the cluster for, make no cluster call at all.

Texts that come from the database (the job's and a task's stored errors) go through `i18n_text`, then `redact_log`,
because a runner can put anything into them. A Kubernetes container reason (`OOMKilled`, `Error`) is Kubernetes' own
word: it is masked and not translated, as `scan_log_service` does.

`want_log` (the viewer may read runner logs: maintainer, owner, admin) adds the `log` key, the incremental stream of
`scan_log_service.log_since` from the client's `cursor`; without it `log` is None and no log line is read. The Job and
its pods are read once for both: the rail and the stream share one memoised client.

`sections` is a number over the database rows the page's server-rendered cards are drawn from (job status, tasks,
reports); the page re-reads those cards when it changes and not when only a pod state moved.
"""
import json
import re
import logging
import zlib
from datetime import datetime, timezone

from flask import url_for
from flask_babel import gettext
from sqlalchemy import func
from sqlalchemy.orm import selectinload

from models.manual_scan import ManualScanJob, ManualScanTask
from models.native import NativeFinding, NativeFindingObservation
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services.scan_log_service import redact_log
from utils.stored_text import i18n_text

logger = logging.getLogger(__name__)

QUEUED, RUNNING, SUCCEEDED, FAILED = 'queued', 'running', 'succeeded', 'failed'
SKIPPED, STOPPED = 'skipped', 'stopped'
STAGE_STATES = (QUEUED, RUNNING, SUCCEEDED, FAILED, SKIPPED, STOPPED)

#: The container names the runner pod gives its fixed stages (services/k8s_scan_job_service.py).
CHECKOUT_CONTAINER = 'checkout'
UPLOADER_CONTAINER = 'uploader'

#: Cadence, in milliseconds (owner decision SCAN-DETAIL-01: 2 s running, 5 s queued, none once ended).
POLL_RUNNING_MS = 2000
POLL_QUEUED_MS = 5000

#: Job statuses in which a runner pod can exist, so the one status worth two cluster calls.
_CLUSTER_STATUSES = (ms.DISPATCHING, ms.RUNNING, ms.IMPORTING)
#: A job that was cancelled or timed out *stopped* its running stage; any other end *failed* it.
_STOPPING_STATUSES = (ms.CANCELLED, ms.TIMED_OUT)
_SEVERITY_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}


# -- reading ---------------------------------------------------------------------------------------------------------
def load_job(session, job_id):
    """The job with its tasks and their reports in three statements, or None."""
    return (session.query(ManualScanJob)
            .options(selectinload(ManualScanJob.tasks).selectinload(ManualScanTask.reports))
            .filter(ManualScanJob.id == job_id).first())


def cluster_client(job, settings):
    """The Kubernetes client for this answer, or None when the job needs none or none can be configured.

    A terminal job (or one that was never submitted) never reaches the cluster, and neither does a job a pull runner
    holds (RUNNER-01 plan 4.5: its stages are the runner's `stage_timeline`, its log the archive). A client that cannot
    be built is not an error for the rail: it is drawn from the database alone, and the reason stays in the log (SEC-10).
    """
    if job.status not in _CLUSTER_STATUSES or not job.k8s_job_name or ms.runner_attempt(job):
        return None
    try:
        client = k8s.default_client(settings)
    except (ms.ManualScanConflict, OSError):
        logger.warning('Manual scan job %s: live view: the Kubernetes API client could not be configured.',
                       job.id, exc_info=True)
        return None
    return client if client.available() else None


class _MemoClient:
    """The Kubernetes client for one answer: `get_job` and `list_job_pods` are asked once however many readers there
    are (the rail and the log stream read the same Job and pods); every other call goes straight through."""

    def __init__(self, client):
        self._client = client
        self._memo = {}

    def __getattr__(self, name):
        target = getattr(self._client, name)
        if name not in ('get_job', 'list_job_pods'):
            return target

        def memoised(*args, **kwargs):
            key = (name, args, tuple(sorted(kwargs.items())))
            if key not in self._memo:
                self._memo[key] = target(*args, **kwargs)
            return self._memo[key]
        return memoised


def live_view(session, job, *, settings, client=None, want_log=False, cursor=None, log_attempt=None):
    """The live answer for `job`: ``{version, sections, job, stages, outcome, log, poll_after_ms}``.

    `session` is used for one statement (the severity split) and only when a report was imported. `client` is a
    Kubernetes API client or None; it is called (the Job, then its pods) only while the job is dispatching, running
    or importing. `log` is None unless `want_log`; then it is `log_since`'s answer from `cursor` (for `log_attempt`,
    the current attempt when None) with its status sentence in the reader's language.
    """
    if ms.runner_attempt(job):
        client = None           # RUNNER-01: the stages come from `stage_timeline`, the log from the archive
    if want_log and client is not None:
        client = _MemoClient(client)
    now = datetime.now(timezone.utc)
    tasks = sorted(job.tasks, key=lambda t: (t.scanner or '', t.id))
    ended = not job.is_active
    containers = _pod_containers(job, settings, client) if not ended and client is not None else None
    if containers is None:
        containers = {}
    # The pod wins while it exists; the stored timeline fills what the pod can no longer say.
    for name, record in _timeline(job).items():
        containers.setdefault(name, record)

    reason = _job_reason(job)
    dast = getattr(job, 'kind', None) == ms.JOB_KIND_DAST
    # DAST-20-B: a DAST job clones nothing, so it has no checkout stage; its ZAP stage has sub-stages (`_zap_substages`).
    stages = [] if dast else [_checkout_stage(job, tasks, containers, reason, ended)]
    stages += [_scanner_stage(job, task, containers.get(_container_of(task)), reason, ended) for task in tasks]
    if dast:
        for stage in stages:
            if stage['container'] == ZAP_CONTAINER:
                stage['substages'] = _zap_substages(session, job, stage, ended)
    stages.append(_upload_stage(job, tasks, stages, containers.get(UPLOADER_CONTAINER), reason, ended))
    for stage in stages:
        _finish_stage(stage, job, now, ended)

    answer = {
        'job': _job_block(job, tasks, reason),
        'stages': stages,
        'outcome': _outcome(session, job, tasks),
        'log': None,
        'poll_after_ms': poll_after_ms(job),
    }
    answer['version'] = version_of(answer)
    answer['sections'] = sections_of(job, tasks)
    if want_log:
        answer['log'] = _log_block(session, job, cursor, log_attempt, settings=settings, client=client)
    return answer


def poll_after_ms(job):
    """How long the client waits before asking again; 0 means "this was the last fetch"."""
    if job.status in (ms.RUNNING, ms.IMPORTING):
        return POLL_RUNNING_MS
    if job.status in (ms.QUEUED, ms.DISPATCHING):
        return POLL_QUEUED_MS
    if job.status == ms.FAILED and (job.attempt or 0) < (job.max_attempts or 0):
        return POLL_QUEUED_MS            # parked, and a budgeted retry can resume it
    return 0


def version_of(answer):
    """A number that changes when the page needs redrawing: the job, the stages (without their ticking durations)
    and the outcome. `poll_after_ms` and `duration_s` are left out on purpose."""
    stable = {'job': answer['job'],
              'stages': [{k: v for k, v in stage.items() if k != 'duration_s'} for stage in answer['stages']],
              'outcome': answer['outcome']}
    return zlib.crc32(json.dumps(stable, sort_keys=True, default=str).encode())


def sections_of(job, tasks):
    """A number over the stored rows the page's cards show: the job's status, error and times, each task's status,
    exit code, error and reports. Pod states are not in it, so a scanner finishing in the pod does not make the page
    re-read cards that still say what the database says."""
    stable = [job.status, job.attempt, job.error, str(job.finished_at), job.cancel_reason,
              [[t.id, t.status, t.exit_code, t.error, str(t.finished_at),
                [[r.id, r.status, r.scan_status, r.attempt, r.result_test_import_id, r.findings_new, r.findings_closed,
                  r.findings_reactivated] for r in sorted(t.reports, key=lambda r: r.id)]]
               for t in sorted(tasks, key=lambda t: t.id)]]
    return zlib.crc32(json.dumps(stable, default=str).encode())


def _log_block(session, job, cursor, attempt, *, settings, client):
    """`log_since` for the answer, or an unavailable block with a fixed sentence when reading it failed.

    Nothing of an exception reaches the person (SEC-10): the log keeps it, the page gets the same sentence the stream
    uses when Kubernetes cannot be read."""
    from services.scan_log_service import log_since
    if attempt is not None and not 1 <= attempt <= (job.attempt or 1):
        attempt = None
    try:
        block = log_since(session, job, cursor, client=client, settings=settings, attempt=attempt)
    except Exception:                                                     # noqa: BLE001 -- see the docstring
        logger.warning('Manual scan job %s: live view: the runner log could not be read.', job.id, exc_info=True)
        session.rollback()
        block = {'available': False, 'attempt': attempt or job.attempt, 'pod': None, 'entries': [], 'complete': [],
                 'truncated': {}, 'cursor': cursor or '', 'more': False, 'archived': False,
                 'message': gettext('Kubernetes logs are temporarily unavailable. Try refreshing.'),
                 'message_i18n': None}
    block['message'] = i18n_text(block['message'], block.pop('message_i18n', None))
    return block


# -- the pod ---------------------------------------------------------------------------------------------------------
def _container_of(task):
    return k8s.SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{k8s._slug(task.scanner)}')


def _pod_containers(job, settings, client):
    """``{container: record}`` from the newest pod of the job's attempt; None when the cluster said nothing."""
    from services.scan_diagnostics_service import read_job_pods
    namespace = job.k8s_namespace or settings.namespace
    try:
        cluster_job = client.get_job(job.k8s_job_name, namespace=namespace)
    except k8s.K8sError:
        logger.info('Manual scan job %s: live view: the Kubernetes Job could not be read.', job.id)
        return None
    # Without the Job's uid a pod cannot be shown to be this job's, and `read_job_pods` would take any pod.
    if not ((cluster_job or {}).get('metadata') or {}).get('uid'):
        return None
    pods = read_job_pods(job, cluster_job, client=client, settings=settings)
    if not pods:
        return None
    status = pods[0].get('status') or {}
    records = {}
    for entry in (status.get('initContainerStatuses') or []) + (status.get('containerStatuses') or []):
        records[entry.get('name')] = _record_of_state(entry.get('state') or {})
    return records


def _record_of_state(state):
    if 'terminated' in state:
        done = state['terminated'] or {}
        return {'phase': 'terminated', 'started_at': _parse(done.get('startedAt')),
                'finished_at': _parse(done.get('finishedAt')), 'exit_code': done.get('exitCode'),
                'reason': done.get('reason')}
    if 'running' in state:
        return {'phase': 'running', 'started_at': _parse((state['running'] or {}).get('startedAt')),
                'finished_at': None, 'exit_code': None, 'reason': None}
    return {'phase': 'waiting', 'started_at': None, 'finished_at': None, 'exit_code': None, 'reason': None}


def _timeline(job):
    """The job's stored stage timeline as records. `stage_timeline` is part 2's column
    (`{container: {started_at, finished_at, exit_code, reason}}`); until it exists this is empty."""
    stored = getattr(job, 'stage_timeline', None)
    if not isinstance(stored, dict):
        return {}
    records = {}
    for name, entry in stored.items():
        if not isinstance(entry, dict):
            continue
        started, finished = _parse(entry.get('started_at')), _parse(entry.get('finished_at'))
        exit_code = entry.get('exit_code')
        phase = 'terminated' if (finished or exit_code is not None) else 'running' if started else 'waiting'
        records[name] = {'phase': phase, 'started_at': started, 'finished_at': finished,
                         'exit_code': exit_code, 'reason': entry.get('reason')}
    return records


def _state_of_record(record, scanner=None):
    """(state, reason) of a container record, or (None, None) when there is none."""
    if record is None:
        return None, None
    phase = record['phase']
    if phase == 'waiting':
        return QUEUED, None
    if phase == 'running':
        return RUNNING, None
    code, word = record['exit_code'], record['reason']
    failed = (code not in (None, 0) and code not in (k8s.SCANNER_FINDINGS_EXIT_CODES.get(scanner) or ())) or \
             (code is None and word not in (None, 'Completed'))
    return (FAILED, _masked(word)) if failed else (SUCCEEDED, None)


# -- stages ----------------------------------------------------------------------------------------------------------
def _stage(key, kind, label, container, task_id=None):
    return {'key': key, 'kind': kind, 'label': label, 'container': container, 'task_id': task_id,
            'state': QUEUED, 'started_at': None, 'finished_at': None, 'duration_s': None, 'exit_code': None,
            'reason': None}


def _apply_record(stage, record, state, reason):
    stage['state'], stage['reason'] = state, reason
    if record:
        stage['started_at'], stage['finished_at'] = record['started_at'], record['finished_at']
        stage['exit_code'] = record['exit_code']


def _checkout_stage(job, tasks, containers, reason, ended):
    stage = _stage(CHECKOUT_CONTAINER, 'checkout', gettext('Checkout'), CHECKOUT_CONTAINER)
    record = containers.get(CHECKOUT_CONTAINER)
    state, why = _state_of_record(record)
    if state is None:
        ran = any(t.started_at or t.status not in (ManualScanTask.STATUS_PENDING, ManualScanTask.STATUS_CANCELLED,
                                                   ManualScanTask.STATUS_SKIPPED) for t in tasks)
        if job.status in (ms.SUCCEEDED, ms.PARTIAL_SUCCESS) or ran or job.status == ms.IMPORTING:
            state = SUCCEEDED
        elif job.status in (ms.QUEUED, ms.DISPATCHING):
            state = QUEUED
        elif not ended:
            state = RUNNING
        elif job.started_at is None:
            state, why = SKIPPED, None            # never dispatched: nothing ran
        else:
            state, why = (STOPPED, None) if job.status in _STOPPING_STATUSES else (FAILED, reason)
        if state == SUCCEEDED:
            starts = [t.started_at for t in tasks if t.started_at]
            record = {'started_at': _aware(job.started_at), 'finished_at': _aware(min(starts)) if starts else None,
                      'exit_code': None}
        elif state in (RUNNING, FAILED, STOPPED):
            record = {'started_at': _aware(job.started_at), 'finished_at': None, 'exit_code': None}
    _apply_record(stage, record, state, why)
    return stage


def _scanner_stage(job, task, record, reason, ended):
    stage = _stage(_container_of(task), 'scanner', task.scanner, _container_of(task), task.id)
    state, why = _state_of_record(record, task.scanner)
    status = task.status
    # The database wins over a pod the sweep has not caught up with.
    if status in (ManualScanTask.STATUS_SUCCEEDED, ManualScanTask.STATUS_IMPORTING):
        state, why = SUCCEEDED, None
    elif status == ManualScanTask.STATUS_TIMED_OUT and job.status == ms.TIMED_OUT:
        state, why = STOPPED, _task_reason(task) or why or reason      # the deadline stopped it: grey, not red
    elif status in (ManualScanTask.STATUS_FAILED, ManualScanTask.STATUS_TIMED_OUT):
        state, why = FAILED, _task_reason(task) or why or reason
    elif status == ManualScanTask.STATUS_CANCELLED:
        started = task.started_at or (record and record['phase'] != 'waiting')
        state, why = (STOPPED, None) if started else (SKIPPED, None)       # never started: nothing to stop
    elif status == ManualScanTask.STATUS_SKIPPED:
        state, why = SKIPPED, _task_reason(task)
    elif status == ManualScanTask.STATUS_RUNNING:
        state = state or RUNNING
    elif state is None:                                   # pending, and the pod says nothing about it
        state = QUEUED
    if ended and state == QUEUED:
        state, why = SKIPPED, why or reason or gettext('The scan ended before this scanner could run.')
    if record is None and (task.started_at or task.finished_at):
        record = {'started_at': _aware(task.started_at), 'finished_at': _aware(task.finished_at),
                  'exit_code': task.exit_code}
    elif record is not None and record.get('exit_code') is None and task.exit_code is not None:
        record = dict(record, exit_code=task.exit_code)
    if record is not None and getattr(job, 'kind', None) == ms.JOB_KIND_DAST:
        # DAST-20-D-F2: `scanner-zap` always exits 0 so the uploader runs; its container code beside a "exit code 78"
        # reason read as a contradiction. A DAST run shows the scan's own recorded exit code, or none.
        record = dict(record, exit_code=task.exit_code)
    _apply_record(stage, record, state, why)
    stage['reports'] = [_report_row(task, report, job) for report in
                        sorted(task.reports, key=lambda r: (r.attempt, r.report_kind))]
    return stage


ZAP_CONTAINER = 'scanner-zap'
#: DAST-20-B (plan 6): the ZAP container's steps, in order, from the fixed `SECOPS_STAGE <name>` markers run-scanner and
#: its scan hook write to the container log. Spider and passive (or active) scan are one step: ZAP's Automation
#: Framework runs them as one plan, and the hook has no call between them.
ZAP_SUBSTAGES = ('reachability', 'scan', 'report')
#: DAST-20-D: a scan with a login has a Login step after Reachability (run-scanner's `SECOPS_STAGE login`).
ZAP_LOGIN_SUBSTAGES = ('reachability', 'login', 'scan', 'report')
#: DAST-20-E: an API scan has a Document step before the scan (run-scanner's `SECOPS_STAGE document`: the OpenAPI
#: document read and checked); exit 79 stops there.
ZAP_API_DOCUMENT_EXIT = 79
_ZAP_MARKER = re.compile(r'SECOPS_STAGE (reachability|login|document|scan|report)\b')


def _zap_markers(session, job):
    """The `SECOPS_STAGE` markers in the stored log of the job's ZAP container for its current attempt (one statement;
    the text itself is never returned). The store is filled while someone reads the log and when the job ends."""
    from models.manual_scan import ManualScanLogArchive
    texts = (session.query(ManualScanLogArchive.text)
             .filter(ManualScanLogArchive.job_id == job.id, ManualScanLogArchive.attempt == (job.attempt or 1),
                     ManualScanLogArchive.container_name == ZAP_CONTAINER)
             .all())
    return {match.group(1) for (text,) in texts for match in _ZAP_MARKER.finditer(text or '')}


def _zap_substages(session, job, stage, ended):
    """The ZAP stage's steps (Reachability, Spider and passive scan or Spider and active scan, Report) with a state
    each: a succeeded stage succeeded in every step; otherwise the furthest marker seen holds the stage's state, the
    steps before it succeeded and the ones after it wait (skipped once the job ended). Exit 78 stops at Reachability."""
    snapshot = getattr(job, 'config_snapshot', None) or {}
    active = snapshot.get('zap_mode') == 'active'
    steps = ZAP_LOGIN_SUBSTAGES if snapshot.get('dast_login') else ZAP_SUBSTAGES
    api = snapshot.get('zap_api_source') in ('url', 'repository')
    if api:
        steps = tuple(step for step in steps if step not in ('scan', 'report')) + ('document', 'scan', 'report')
    labels = {'reachability': gettext('Reachability'), 'login': gettext('Login'),
              'document': gettext('API document'),
              'scan': gettext('Spider and active scan') if active else gettext('Spider and passive scan'),
              'report': gettext('Report')}
    if api:
        labels['scan'] = gettext('API requests and active scan') if active else gettext('API requests and passive scan')
    state = stage['state']
    if state == SUCCEEDED or state in (QUEUED, SKIPPED):
        return [{'key': key, 'label': labels[key], 'state': state} for key in steps]
    from services.dast_login_service import failed_before_the_pod
    if 'login' in steps and any(failed_before_the_pod(task) for task in getattr(job, 'tasks', None) or []):
        # DAST-20-D-F2: the login was gone, off or unset when the job was dispatched, so no pod ran: the failure is
        # the Login step's, and nothing before it was tried.
        return [{'key': key, 'label': labels[key], 'state': state if key == 'login' else SKIPPED} for key in steps]
    if stage.get('exit_code') == 78:
        # Exit 78 stops at Reachability, or at Login when the runner reported a refused login (DAST-20-D).
        from services.dast_login_service import AUTH_FAILURES
        refused = any(getattr(task, 'dast_auth', None) in AUTH_FAILURES for task in getattr(job, 'tasks', None) or [])
        reached = steps.index('login') if refused and 'login' in steps else 0
    elif stage.get('exit_code') == ZAP_API_DOCUMENT_EXIT and 'document' in steps:
        # DAST-20-E: the runner refused the API document (servers, size, format, nothing to scan after the writes were removed).
        reached = steps.index('document')
    else:
        try:
            markers = _zap_markers(session, job) if session is not None else set()
        except Exception:                                                 # noqa: BLE001 -- a hint, never the page
            logger.debug('Manual scan job %s: live view: the ZAP markers could not be read.', job.id, exc_info=True)
            session.rollback()
            markers = set()
        reached = max([steps.index(name) for name in markers if name in steps] or [0])
    rows = []
    for index, key in enumerate(steps):
        if index < reached:
            step = SUCCEEDED
        elif index == reached:
            step = state
        else:
            step = SKIPPED if ended else QUEUED
        rows.append({'key': key, 'label': labels[key], 'state': step})
    return rows


def _upload_stage(job, tasks, stages, record, reason, ended):
    stage = _stage(UPLOADER_CONTAINER, 'upload', gettext('Upload & import'), UPLOADER_CONTAINER)
    state, why = _state_of_record(record)
    if job.status in (ms.SUCCEEDED, ms.PARTIAL_SUCCESS):
        state, why = SUCCEEDED, None
    elif state is None:
        if job.status == ms.IMPORTING:
            state = RUNNING
        elif not ended:
            finished = tasks and all(t.status in (ManualScanTask.STATUS_IMPORTING, ManualScanTask.STATUS_SUCCEEDED,
                                                  *ManualScanTask.FAILURE_STATUSES) for t in tasks)
            state = RUNNING if (finished and job.status == ms.RUNNING) else QUEUED
        elif any(s['state'] != SUCCEEDED for s in stages):
            state = SKIPPED                               # something before it ended the pod
        else:
            state, why = (STOPPED, None) if job.status in _STOPPING_STATUSES else (FAILED, reason)
    elif state == FAILED:
        why = why or reason
    if state == SUCCEEDED and record is None:
        ends = [t.finished_at for t in tasks if t.finished_at]
        record = {'started_at': _aware(max(ends)) if ends else None, 'finished_at': _aware(job.finished_at),
                  'exit_code': None}
    _apply_record(stage, record, state, why)
    return stage


def _finish_stage(stage, job, now, ended):
    """A job that has ended has no running or waiting stage; then the times, as ISO strings and a duration."""
    state = stage['state']
    if ended and state == RUNNING:
        state = stage['state'] = STOPPED if job.status in _STOPPING_STATUSES else FAILED
        if state == FAILED and not stage['reason']:
            stage['reason'] = _job_reason(job)
    elif ended and state == QUEUED:
        state = stage['state'] = SKIPPED
    started, finished = stage['started_at'], stage['finished_at']
    if finished is None and ended and state in (FAILED, STOPPED) and job.finished_at:
        finished = _aware(job.finished_at)
    if started:
        end = finished or (now if state == RUNNING else None)
        stage['duration_s'] = max(0, int((end - started).total_seconds())) if end else None
    stage['started_at'], stage['finished_at'] = _iso(started), _iso(finished)


def _report_row(task, report, job):
    import_id = report.result_test_import_id
    return {'kind': report.report_kind, 'status': report.status, 'attempt': report.attempt,
            'import_id': import_id, 'import_url': _import_url(job, import_id),
            'findings_new': report.findings_new, 'findings_closed': report.findings_closed,
            'findings_reactivated': report.findings_reactivated,
            # SYFT-INV-01: `inventory` for a stored SBOM (the scan page says "inventory only"), as the receipt table does.
            'scan_status': report.scan_status}


def _import_url(job, import_id):
    """There is no page of its own for an import; the Environment's project page is where the page already sends."""
    if not import_id or not job.project_id:
        return None
    return url_for('projects.project_page', project_id=job.project_id, environment_id=job.environment_id)


# -- job and outcome -------------------------------------------------------------------------------------------------
def _job_block(job, tasks, reason):
    # RUNNER-01 finding 3: the error of an attempt before the current one is not the job's reason (red); it is shown as
    # what it is, one neutral sentence (`earlier_attempt`), and `reason` stays empty. The stored error is unchanged.
    earlier_attempt = None
    if reason and ms.error_is_from_earlier_attempt(job):
        earlier_attempt, reason = ms.earlier_attempt_note(job, reason), None
    attempts = sorted({int(job.attempt or 0)} | {int(r.attempt) for t in tasks for r in t.reports
                                                 if r.attempt is not None})
    cancel = None
    if job.cancel_requested_at or job.cancelled_by_email or job.cancel_reason:
        cancel = {'requested_at': _iso(_aware(job.cancel_requested_at)), 'by': job.cancelled_by_email,
                  'reason': _masked(job.cancel_reason) if job.cancel_reason else None}
    return {'id': job.id, 'status': job.status, 'status_label': str(ms.STATUS_LABELS.get(job.status, job.status)),
            'status_tone': ms.STATUS_TONES.get(job.status, 'default'), 'attempt': job.attempt,
            'attempts': attempts, 'is_active': job.is_active,
            'queued_at': _iso(_aware(job.queued_at)), 'started_at': _iso(_aware(job.started_at)),
            'finished_at': _iso(_aware(job.finished_at)), 'deadline_at': _iso(_aware(job.deadline_at)),
            'reason': reason, 'earlier_attempt': earlier_attempt, 'cancel': cancel}


def _outcome(session, job, tasks):
    rows = [(task, report) for task in tasks for report in task.reports]
    import_ids = sorted({report.result_test_import_id for _, report in rows if report.result_test_import_id})
    by_severity = []
    if import_ids:
        found = (session.query(NativeFinding.severity, func.count(NativeFinding.id))
                 .join(NativeFindingObservation, NativeFindingObservation.finding_id == NativeFinding.id)
                 .filter(NativeFindingObservation.test_import_id.in_(import_ids),
                         NativeFindingObservation.outcome == 'new')
                 .group_by(NativeFinding.severity).all())
        by_severity = [[severity or 'Unknown', int(count)] for severity, count in sorted(
            found, key=lambda item: (_SEVERITY_ORDER.get(item[0] or 'Unknown', 99), item[0] or ''))]
    imports, seen = [], set()
    for task, report in rows:
        import_id = report.result_test_import_id
        if import_id and import_id not in seen:
            seen.add(import_id)
            imports.append({'id': import_id, 'scanner': task.scanner, 'url': _import_url(job, import_id)})
    return {'findings_new': sum(r.findings_new or 0 for _, r in rows), 'by_severity': by_severity,
            'reopened': sum(r.findings_reactivated or 0 for _, r in rows),
            'closed': sum(r.findings_closed or 0 for _, r in rows), 'imports': imports}


# -- small helpers ---------------------------------------------------------------------------------------------------
def _masked(text):
    return redact_log(text) if text else None


def _job_reason(job):
    return _masked(i18n_text(job.error, job.error_i18n)) if job.error else None


def _task_reason(task):
    return _masked(i18n_text(task.error, task.error_i18n)) if task.error else None


def _aware(value):
    """A database datetime (naive, UTC) as an aware one."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _parse(value):
    """An RFC 3339 time from the cluster or the stored timeline as an aware datetime; None when unreadable."""
    if not value or not isinstance(value, str):
        return None
    try:
        return _aware(datetime.fromisoformat(value.replace('Z', '+00:00')))
    except ValueError:
        return None


def _iso(value):
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') if value else None
