"""Job-scoped report delivery for manual scans (Phase 03).

This is the only way a runner's output becomes findings. Three properties it
has to hold, because everything about the callback contract rests on them:

* **Authentication is per job.** The credential is resolved from
  `manual_scan_credential` only -- a general `ApiToken`, even with the `import`
  scope, cannot authenticate here.
* **The target is never the runner's to choose.** Environment, project, scanner,
  ref, commit and import options all come from the job's frozen snapshot. The
  runner supplies an artifact, a checksum and its own metadata, and nothing
  else.
* **A delivery is idempotent.** The receipt is keyed on (task, attempt, report
  kind); replaying the same bytes re-imports (which `ImportService` recognises
  as the same run and returns the same import for) and returns the same import
  id. Different bytes for the same delivery are refused, not merged.

Findings are not failures: a scan that finds a thousand vulnerabilities
delivered exactly what it promised. Only delivery and import outcome decide the
job's status.
"""

import hashlib
import logging
from datetime import timedelta
from io import BytesIO

from models import db
from models.manual_scan import (
    ManualScanJob, ManualScanTask, ManualScanReport,
)
from models.native import NativeEnvironment, NativeProject, NativeTest, NativeTestImport
from services import manual_scan_service as ms
from services import k8s_scan_job_service as k8s
from services.import_service import ImportProvenance, ImportService, ScanValidationError, import_audit_suffix
from services.project_policy_service import ProjectExcludedError
from sqlalchemy.exc import IntegrityError

from utils.errors import LocalizedError, log_internal_error, N_

logger = logging.getLogger(__name__)

# A receipt is claimed before the import so concurrent deliveries cannot both
# start work.  A worker can die after that claim, therefore it is a lease, not
# a permanent lock: after this interval the same bytes may take it over and the
# import pipeline's own idempotency key recovers whichever side committed.
DELIVERY_LEASE_SECONDS = 300

#: RUNNER-01 F11: how many times one request tries a delivery that PostgreSQL rolled back for a collision with another
#: transaction (`ms.is_lock_conflict`: a deadlock's victim, a serialization failure). The delivery's receipt is
#: released after each one (`_release_claim`), so the next try, or the uploader's next retry, takes it again.
LOCK_CONFLICT_ATTEMPTS = 3


class _Claim:
    """The receipt this request holds as `received` (its id and its `received_at` as stored), once it holds one."""

    def __init__(self):
        self.receipt_id = None
        self.received_at = None


def manual_scan_test_title(task) -> str:
    """The stable stream title for a scanner's run scans (repository jobs).

    Stable across runs on purpose, and never renamed: every run re-imports into the stream (RUNSCAN-01), whose
    lifecycle is scoped to (environment, scan_tool, test_title, service). A per-run or changed title would start a new
    stream and leave the earlier runs' findings in one nothing closes any more. `service` keeps run scans apart from a
    CI stream that happens to use the same title. How the title is shown is the page's business, not this value's.
    """
    return f'Manual Scan ({task.scanner})'


def manual_scan_build_id(job, task, attempt) -> str:
    """Deterministic build id: part of the import idempotency identity, and the run's position in its stream.

    `ImportService` only treats a repeat as the same run when the commit hash
    AND the build id both match, which is exactly the retry case here: same job,
    same task, same attempt, same artifact. A different attempt gets a different
    build id and is therefore a new run.

    Every job re-imports and may close (DAST-20-B for DAST jobs, RUNSCAN-01 for repository jobs), and a re-import
    closes only when its run is provably the newest of the day (`ImportService._is_authoritative_run`), which takes a
    plain integer build id. Job ids grow, a job has one task per scanner (`uq_manual_scan_task_job_scanner`) and each
    scanner is its own stream: job * 1000 + attempt orders the runs of a stream, so the report of an older job that
    arrives after a newer one is superseded instead of closing what the newer run saw, and the id stays the same for a
    retried delivery of one attempt. Repository jobs used `mscan-<job>-<task>-<attempt>` before RUNSCAN-01, which
    orders nothing.
    """
    return str(int(job.id) * 1000 + int(attempt))


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _resolve_target(session, job):
    """The Environment the job was queued against, resolved by identity.

    The import resolves its target by (project name, environment name), so a
    second Environment with the same name in the same project would make the
    import land somewhere else. That is refused rather than guessed at: a
    finding filed under the wrong Environment is worse than a failed delivery.
    """
    environment = session.get(NativeEnvironment, job.environment_id)
    if environment is None:
        raise ms.CallbackRejected(
            N_('Environment %(job_environment_id)s no longer exists; this job cannot be delivered.'), job_environment_id=job.environment_id)
    project = session.get(NativeProject, job.project_id) if job.project_id else None
    if project is None:
        raise ms.CallbackRejected(
            N_('The Project this job was queued against no longer exists.'))

    matches = (session.query(NativeEnvironment)
               .filter(NativeEnvironment.product_id == project.id,
                       NativeEnvironment.name == environment.name)
               .all())
    if len(matches) != 1 or matches[0].id != environment.id:
        raise ms.CallbackRejected(
            N_('Environment name %(environment_name)r is ambiguous inside project %(project_name)r; refusing to guess which one this report belongs to.'), environment_name=environment.name, project_name=project.name)
    return project, environment


def _replaced_artifact_error(existing):
    """The refusal for a second, different artifact for the same delivery.

    Shared by the two places that can notice it (a live job, and a finished one
    being replayed), so the answer reads the same either way.
    """
    return ms.CallbackRejected(
        f'A different artifact ({existing.checksum_sha256[:12]}…) was already '
        f'accepted for this delivery; the report for the same attempt cannot be '
        f'replaced.')


def _checksum_mismatch_error():
    return ms.CallbackRejected(
        'The delivered artifact does not match the checksum it was announced '
        'with; refusing to import it.')


def _announced_checksum_matches(announced, actual):
    """Whether the runner's own claim about the bytes agrees with them."""
    return not announced or announced.strip().lower() == actual


def _logical_attempt(value):
    """Parse the delivery's attempt, or None when it is not a number.

    A missing or non-numeric attempt is a malformed delivery, not a crash: it is
    refused below by the same comparison a wrong attempt is.
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def authorize_delivery(session, *, job_id, task_id, raw_token, attempt, report_kind,
                       payload_checksum=None, announced_checksum=None):
    """Resolve the credential, the job and the task, and check the delivery.

    Returns ``(job, task, credential)``. Every check here exists because the
    thing after it cannot be undone: an import that lands is a finding.

    A terminal job refuses new work, with exactly one exception: when the
    delivery already has a receipt whose bytes hash to `payload_checksum`, this
    is a replay of something the job itself imported -- the runner retrying
    after a lost response -- and the caller answers it with the same import id.
    """
    credential = ms.resolve_callback_credential(session, raw_token)
    if credential is None:
        raise ms.CallbackUnauthorized(
            N_('The callback credential is missing, expired, revoked or unknown.'))

    job = session.get(ManualScanJob, job_id)
    if credential.job_id != job_id or job is None:
        # Deliberately the same answer for both: a credential for another job
        # is not a licence to deliver here.
        raise ms.CallbackUnauthorized(N_('This credential does not authorize this job.'))

    if job.is_terminal:
        replay = None
        if payload_checksum:
            replayed_task = session.get(ManualScanTask, task_id)
            if replayed_task is not None and replayed_task.job_id == job.id:
                replay = ms.report_for_delivery(
                    session, replayed_task, _logical_attempt(attempt), report_kind)
        announced_ok = _announced_checksum_matches(announced_checksum, payload_checksum)
        if (replay is not None and (replay.result_test_import_id
                                    or replay.status == ManualScanReport.STATUS_STORED)
                and announced_ok and replay.checksum_sha256 == payload_checksum):
            # A byte-identical replay of a delivery this job already imported:
            # the runner is retrying because its response was lost. Nothing new
            # is imported, so this is not "a late report changing a finished
            # job" -- it is the idempotency the receipt key exists for.
            return job, replayed_task, credential
        if replay is not None and replay.checksum_sha256 != payload_checksum:
            raise _replaced_artifact_error(replay)
        if not announced_ok:
            raise _checksum_mismatch_error()
        raise ms.CallbackRejected(
            N_('Job %(job_id)s is %(job_status)s; a late report cannot change it. Any import already committed by this job is kept.'), job_id=job.id, job_status=job.status)

    if credential.attempt is not None and int(credential.attempt) != int(job.attempt):
        raise ms.CallbackRejected(
            N_('This credential was issued for attempt %(credential_attempt)s; the job is on attempt %(job_attempt)s.'), credential_attempt=credential.attempt, job_attempt=job.attempt)

    task = session.get(ManualScanTask, task_id)
    if task is None or task.job_id != job.id:
        raise ms.CallbackRejected(N_('That task does not belong to this job.'))

    if _logical_attempt(attempt) != int(task.attempt):
        raise ms.CallbackRejected(
            N_('Delivery claims attempt %(attempt)s but task %(task_id)s is on attempt %(task_attempt)s.'), attempt=attempt, task_id=task.id, task_attempt=task.attempt)

    if report_kind not in (task.expected_report_kinds or []):
        raise ms.CallbackRejected(
            N_('Report kind %(report_kind)r is not expected from task %(task_id)s (%(task_scanner)s).'), report_kind=report_kind, task_id=task.id, task_scanner=task.scanner)
    return job, task, credential


def _import_payload(session, job, task, payload, filename, attempt,
                    import_service=None, exit_code=None, incomplete=False):
    """Hand the artifact to the existing import pipeline.

    Everything the pipeline needs is read from the job's snapshot: the runner
    does not get to say which project, which scanner, which branch or which
    import options it is importing under. `incomplete`: the caller already knows
    the run left dependencies unchecked (`repository_closes_old_findings`).
    """
    project, environment = _resolve_target(session, job)
    settings = job.config_snapshot or {}
    service = settings.get('service') or 'manual-scan'

    from utils.audit import AuditActor

    actor_type = job.requested_by_actor_type
    if not actor_type:
        if str(job.requested_by_id or '').startswith('api:'):
            actor_type = 'api_token'
        elif str(job.requested_by_id or '').startswith('schedule:'):
            actor_type = 'system'
        elif job.requested_by_id:
            actor_type = 'human'
        else:
            actor_type = 'anonymous'
    initiator = AuditActor(
        actor_type=actor_type,
        user_id=(job.requested_by_id if actor_type == 'human' else None),
        name=job.requested_by_name or 'Unknown scan initiator',
        # A token's stored email historically named its creator. That person
        # is not proven to be the caller of this later machine request.
        email=('' if actor_type == 'api_token' else job.requested_by_email or ''),
        role=job.requested_by_role or actor_type,
        api_token_id=(job.requested_by_token_id
                      if actor_type == 'api_token' else None),
        api_token_prefix=(job.requested_by_token_prefix
                          if actor_type == 'api_token' else None),
    )
    provenance = ImportProvenance(
        channel='manual_scan_callback',
        actor=initiator,
        executor_name='Manual scan callback',
    )

    importer = import_service or ImportService(session)
    # SCANCFG-01 phase 2: a job that ran from a saved scan definition says so in the import's scan metadata (name,
    # version, what it left out, its extra arguments), from the snapshot frozen at enqueue; a job without one adds nothing.
    from services.parsers import scan_meta
    from services.scan_definition_service import run_summary
    with scan_meta.declared_run_settings(run_summary(job.config_snapshot, task.scanner)), \
            scan_meta.scanner_ran_to_end(exit_code_proves_run_finished(task.scanner, exit_code)):
        return _import_scan(importer, job, task, project, environment, payload, filename, attempt, service,
                            provenance, exit_code=exit_code, session=session, incomplete=incomplete)


def stream_identity(job, task):
    """`(title, service)` of the stream a task's report lands in: `Manual Scan (<scanner>)` and the snapshot's service
    (default `manual-scan`) for a repository job; for a DAST job (DAST-20-B) the definition's stream (`DAST <name>`, its
    service) or the ad-hoc one an override to another host froze (`dast_scan_service.stream_identity`).

    Both kinds re-import into this stream and may close in it, so the identity is fixed: a repository stream holds
    every earlier run's findings (RUNSCAN-01), and a new title or service would orphan them."""
    if getattr(job, 'kind', None) == ms.JOB_KIND_DAST:
        from services import dast_scan_service
        return dast_scan_service.stream_identity(job.config_snapshot)
    return manual_scan_test_title(task), (job.config_snapshot or {}).get('service') or 'manual-scan'


def _import_dast_scan(importer, job, task, project, environment, payload, filename, attempt, provenance, *,
                      exit_code=None, session=None):
    """DAST-20-B (plan 1.4): the ZAP report of a DAST job, under the definition's stream, with the visited-URL list the
    uploader stored for this attempt (routing closes per Project only what was visited) and `close_old_findings` true
    only for a completed run of exactly the saved target that wrote its list (owner decision Q3). No branch, no commit
    (a DAST job has neither); tagged `dast`.

    A re-import, not an import: the saved definition is its stream's authority, as DAST-13's CI job is for its own, so
    a run matches the stream's findings instead of adding copies, and only a re-import can close (`ImportService`
    never closes on the import path). The ad-hoc and other-path runs re-import too, with `close_old_findings` false."""
    from services import dast_scan_service
    session = session if session is not None else importer.db
    visited = dast_scan_service.visited_urls_for(session, task, attempt)
    closes = dast_scan_service.closes_old_findings(job, exit_code, payload, visited)
    title, service = dast_scan_service.stream_identity(job.config_snapshot)
    result = importer.reimport_scan(
        product_name=project.name,
        project_name=environment.name,
        environment_name=environment.name,
        scan_type=ms.import_scan_type(task.scanner),
        file_obj=BytesIO(payload),
        # The runner's report paths end in .json whatever the format (`k8s.report_path_for`); ZAP's is XML.
        filename='zap-report.xml',
        tags=['manual-scan', f'manual-scan-job-{job.id}', 'dast'],
        branch_tag=None,
        commit_hash=None,
        build_id=manual_scan_build_id(job, task, attempt),
        service=service,
        product_type_name=None,
        source_code_management_uri=None,
        minimum_severity=None,
        verified=False,
        test_title=title,
        version=task.scanner_version,
        close_old_findings=closes,
        do_not_reactivate=False,
        provenance=provenance,
        visited_urls=visited,
    )
    # DAST-20-E: a completed API scan's document becomes a routing source (`origin='scan'`); best effort, own savepoint.
    from services import dast_api_spec
    dast_api_spec.store_scanned_document(session, job, task, attempt, exit_code)
    return result


#: RUNSCAN-01: job and task statuses after which a run proves nothing about what the repository holds. A terminal job
#: refuses deliveries (`authorize_delivery`); this is the second line for a task stopped while its report was in flight.
_STOPPED_JOB_STATUSES = (ManualScanJob.STATUS_CANCELLED, ManualScanJob.STATUS_TIMED_OUT)
_STOPPED_TASK_STATUSES = (ManualScanTask.STATUS_CANCELLED, ManualScanTask.STATUS_TIMED_OUT)


#: GITLEAKS-CLEAN-01: scanners whose report cannot say that the run finished (Gitleaks' clean report is a bare `[]`), so the
#: runner's own exit code is the proof. Listed by name: for every other scanner the report, or the parser, decides.
EXIT_CODE_PROVES_RUN_SCANNERS = frozenset({'Gitleaks'})


def exit_code_proves_run_finished(scanner, exit_code):
    """GITLEAKS-CLEAN-01: whether the runner's delivered exit code proves the scanner ran to the end, so an empty report
    from it is a clean result and not a possibly cut-off one. True only for a scanner in `EXIT_CODE_PROVES_RUN_SCANNERS`
    whose exit code was delivered (not absent, not blank, not a word) and is exactly 0. Gitleaks always runs with
    `--exit-code 0` (`k8s_scan_job_service._gitleaks_argv`), so a finding exits 0 too and every other code is a start
    refusal (78), a missing binary (127), an error (1) or a kill: none of those proves anything. The same value reaches
    the callback from a Kubernetes Job's uploader and from a runner's in-process one; a report with no exit code (an
    older sender, a CI upload) is not proven."""
    if scanner not in EXIT_CODE_PROVES_RUN_SCANNERS or exit_code is None or isinstance(exit_code, bool):
        return False
    try:
        return int(exit_code) == 0
    except (TypeError, ValueError):
        return False


def repository_closes_old_findings(job, task, exit_code, *, incomplete=False):
    """RUNSCAN-01 (owner: "normal bir scan streamden farklı olmamalı runscan"): whether a repository job's report may
    close the findings of its stream that it no longer reports. True only when all hold:

    * the job and the task cover the whole repository (`scope_paths` empty on both): a scan of one subdirectory says
      nothing about the rest. Trivy Image's task scope is its image reference, so an image run never closes either:
      every image scanned into an Environment shares one stream;
    * the scanner did not fail: its exit code is 0, one of its "findings found" codes
      (`k8s_scan_job_service.SCANNER_FINDINGS_EXIT_CODES`, the reading `_accept` uses), or absent;
    * the job and the task were not cancelled or timed out;
    * the run did not leave dependencies unchecked (`incomplete`: Trivy's unresolved Maven versions, or a .NET build
      that did not restore every project), which the scan page already calls an incomplete scan.

    The rest is the import's own rule and stays there: a report that did not parse as complete (`may_close_old`), a
    run that is not provably the newest of its stream (late arrival), the scan classes the run declared
    (`k8s_scan_job_service.declared_scan_scope`) and the rules a Semgrep run had (`semgrep_rule_scope`) each still keep
    findings open. Who started the job (the Run scan form,
    `POST /api/v2|v3/scans/`, a schedule, a definition) plays no part."""
    if getattr(job, 'scope_paths', None) or getattr(task, 'scope_paths', None):
        return False
    if _exit_code_is_failure(task.scanner, exit_code):
        return False
    if getattr(job, 'status', None) in _STOPPED_JOB_STATUSES or getattr(task, 'status', None) in _STOPPED_TASK_STATUSES:
        return False
    return not incomplete


def _import_scan(importer, job, task, project, environment, payload, filename, attempt, service, provenance,
                 exit_code=None, session=None, incomplete=False):
    """A repository job's report, re-imported into the scanner's stream (RUNSCAN-01, the DAST-20-B pattern).

    A re-import, not an import: the run matches the stream's findings (earlier runs' included, whatever commit they
    ran on) instead of adding copies, reactivates a closed one it sees again, and only a re-import can close
    (`ImportService` never closes on the import path). `close_old_findings` is `repository_closes_old_findings`; a
    run that may not close still re-imports, with it false: it matches and never closes. A Semgrep run closes only the
    findings of rules it had (SEMGREP-CLOSE-RULES-01, `semgrep_rule_scope`)."""
    if getattr(job, 'kind', None) == ms.JOB_KIND_DAST:
        return _import_dast_scan(importer, job, task, project, environment, payload, filename, attempt, provenance,
                                 exit_code=exit_code, session=session)
    title, _service = stream_identity(job, task)
    rule_scope = None
    if task.scanner == 'Semgrep':
        from services.semgrep_rule_scope import rule_scope_of
        rule_scope = rule_scope_of(payload, k8s.semgrep_excluded_rules(job))
    return importer.reimport_scan(
        product_name=project.name,
        project_name=environment.name,
        environment_name=environment.name,
        # The runner's scanner name is translated to the parser registry's name
        # here. The runner never chooses its own import type.
        scan_type=ms.import_scan_type(task.scanner),
        file_obj=BytesIO(payload),
        filename=filename or f'{task.scanner.lower()}-report.json',
        tags=['manual-scan', f'manual-scan-job-{job.id}'],
        branch_tag=job.ref,
        commit_hash=job.commit_sha,
        build_id=manual_scan_build_id(job, task, attempt),
        service=service,
        # Deliberately not passed: this callback must not be able to rewrite the
        # Environment's SCM connection, auto-create a product type, or change
        # the project's portfolio.
        product_type_name=None,
        source_code_management_uri=None,
        minimum_severity=None,
        verified=False,
        test_title=title,
        version=task.scanner_version,
        close_old_findings=repository_closes_old_findings(job, task, exit_code, incomplete=incomplete),
        do_not_reactivate=False,
        provenance=provenance,
        # Trivy's `--scanners` value: a vulnerability run closes no licence, secret or misconfiguration finding.
        scan_scope=k8s.declared_scan_scope(task.scanner),
        rule_scope=rule_scope,
    )


def _record_exit_code(task, exit_code):
    if exit_code is None:
        return
    try:
        task.exit_code = int(exit_code)
    except (TypeError, ValueError):
        logger.warning('Manual scan task %s: ignoring non-numeric exit code %r',
                       task.id, exit_code)


#: Fixed text and a count: the runner's log never reaches a person (SEC-07).
MAVEN_INCOMPLETE_MESSAGE = N_(
    'Incomplete scan: Trivy could not determine the version of some Maven dependencies (reported %(count)s times), so '
    'those dependencies and their child dependencies were not checked. Versions that come from a parent POM or an '
    'imported BOM need a Maven registry, which this scan did not have. The findings listed are real; a scan with no '
    'findings here is not a clean result.')
#: MS-07N plan section 5: a Trivy report delivered while the build sandbox did not restore every .NET project (or refused
#: a NuGet feed, K6 a). Fixed text: the sandbox's own output never reaches a person.
NUGET_INCOMPLETE_MESSAGE = N_(
    'Incomplete scan: the build sandbox did not restore every .NET project of the scope, or refused a NuGet feed, so '
    'the packages of the projects it did not restore were not checked. The findings listed are real; the build '
    'resolution on this page says which projects and why.')


def _nuget_build_incomplete(session, job, task, attempt):
    """MS-07N: whether a Trivy task whose job restored .NET projects in the build sandbox has an incomplete build: no
    readable account for this attempt (the uploader sends it before the report), a refused workspace, a project that did
    not restore, a feed no profile covered, or no project at all. False for every other task."""
    if task.scanner != 'Trivy' or 'build_resolution' not in (task.expected_report_kinds or []):
        return False
    from services.scan_diagnostics_service import build_resolution_summary, with_unresolvable_manifests
    stored = ms.report_for_delivery(session, task, int(attempt), 'build_resolution')
    summary = with_unresolvable_manifests(
        build_resolution_summary(stored.artifact_data or '', task.scanner) if stored is not None else None,
        getattr(job, 'scope_snapshot', None))
    return not summary or not summary.get('complete') or not summary.get('total')


def _exit_code_is_failure(scanner, exit_code):
    """Whether the scanner's own exit code means the scan did not run.

    `Trivy` exits non-zero only on an error; `Semgrep` exits 1 when it FOUND
    something. Reading those the same way would either mark every finding run a
    failure or hide a real scanner crash, so the per-scanner set of
    "this code means findings, not failure" codes decides.
    """
    if exit_code is None:
        return False
    try:
        code = int(exit_code)
    except (TypeError, ValueError):
        return False
    if code == 0:
        return False
    return code not in (k8s.SCANNER_FINDINGS_EXIT_CODES.get(scanner) or ())


def _payload_too_large(payload, settings):
    limit = settings.report_max_bytes
    return bool(limit) and len(payload) > limit


def _delivery_is_in_progress(receipt, now):
    if (receipt is None or receipt.result_test_import_id is not None
            or receipt.status != ManualScanReport.STATUS_RECEIVED):
        return False
    received_at = ms.as_utc(receipt.received_at)
    if received_at is None:
        return False
    return now - received_at < timedelta(seconds=DELIVERY_LEASE_SECONDS)


def _delivery_in_progress_error():
    return ms.CallbackRejected(
        'This delivery is already being processed. Retry it after the current '
        'callback finishes; it has not been acknowledged as imported yet.')


def _registry_masking(job, settings=None):
    """`scan_log_service.build_registry_secrets`: the registry credentials a delivery of this job is masked with.

    SEC-24: when one of them is stored but cannot be opened with this installation's settings encryption key, the
    delivery is refused (409, a fixed sentence) before anything of it is kept: what cannot be masked is not stored,
    shown or imported. Raised outside the handler, so no exception of the read travels with it."""
    from services.scan_log_service import build_registry_secrets
    from services.settings_service import SettingUnreadable
    try:
        return build_registry_secrets(job, settings)
    except SettingUnreadable:
        pass
    logger.warning('Manual scan job %s: a report delivery was refused: a registry credential it is masked with is '
                   'stored but cannot be read.', job.id)
    raise ms.CallbackRejected(N_('The report was not stored: a credential it is masked with is stored but cannot be '
                                 'read.'))


def _stored_ruleset_version(registry_forms, ruleset_version):
    """`ruleset_version` as it is stored (SEC-REV-F1).

    The Semgrep runner builds it from the `--config` text, which can carry a URL login, a token or a key=value secret.
    It is masked like the scanner output (`scan_log_service.redact_log`, the registry credential forms too), and only
    then cut to the column's 100 characters, so a credential at the limit is replaced, not left half-readable."""
    from services.scan_log_service import mask_registry_credential, redact_log
    return redact_log(mask_registry_credential(registry_forms, str(ruleset_version)))[:100]


def recordable_scanner_version(value):
    """The scanner version a task stores, or None. The runner sends 'unknown' when its image names no version for the
    scanner: that is "not recorded", and a report must not print a scanner called "Trivy Scan unknown"."""
    text = str(value).strip() if value is not None else ''
    return text[:100] if text and text.lower() != 'unknown' else None


def ingest_report(session, *, now=None, **delivery):
    """Accept, verify and import one report (`_ingest_report`). Returns a response payload dict.

    RUNNER-01 F11: a try that PostgreSQL rolled back for a collision with another transaction on the same job
    (`ms.is_lock_conflict`) is rolled back here, its receipt released (`_release_claim`) and tried again, at most
    `LOCK_CONFLICT_ATTEMPTS` times in all. Every try uses the same `now`, so the receipt a try takes is recognisably
    this request's. When the last one collides too, the receipt is left `failed` (never `received`, which would answer
    every retry 409 for `DELIVERY_LEASE_SECONDS`) and `CallbackBusy` (503) is raised: the uploader retries it, and its
    retry takes the receipt over. Idempotence holds as before: a try that collided imported nothing the next one does
    not find (`ImportService` returns the same import for the same run), and a receipt another request holds is never
    released."""
    now = now or ms._now()
    for number in range(1, LOCK_CONFLICT_ATTEMPTS + 1):
        claim = _Claim()
        try:
            return _ingest_report(session, now=now, claim=claim, retrying=number > 1, **delivery)
        except Exception as exc:
            if not ms.is_lock_conflict(exc):
                raise
            session.rollback()
            last = number == LOCK_CONFLICT_ATTEMPTS
            reference = None
            if last:
                reference = log_internal_error(
                    f'MANUAL_SCAN_CALLBACK_LOCK_CONFLICT job={delivery.get("job_id")} task={delivery.get("task_id")}',
                    exc)
            else:
                logger.warning('Manual scan job %s task %s: the delivery collided with another transaction (%s), '
                               'try %s of %s; trying again.', delivery.get('job_id'), delivery.get('task_id'),
                               type(getattr(exc, 'orig', None) or exc).__name__, number, LOCK_CONFLICT_ATTEMPTS)
            _release_claim(session, claim, reference=reference)
            if last:
                raise ms.CallbackBusy(
                    'The report could not be processed this time because another update of the same scan was in '
                    'progress. Nothing of it was kept; send it again.') from None
    raise AssertionError('unreachable')                     # pragma: no cover


def _release_claim(session, claim, *, reference=None):
    """Give up the receipt a collided try took (F11): `failed`, so `_delivery_is_in_progress` no longer holds it and
    the next delivery of the same bytes takes it over (the lease-takeover branch of `_ingest_report`). Only this
    request's own claim is released: still `received`, no import linked, `received_at` as this request stored it; a
    receipt another request took over since is left alone. `reference` (the last try) is the logged failure's, shown
    as the receipt's error. Returns whether it was released.

    The receipt's row is the only row locked here, so this statement cannot be part of a deadlock itself."""
    if claim.receipt_id is None:
        return False
    from sqlalchemy import select
    receipt = session.execute(select(ManualScanReport).where(ManualScanReport.id == claim.receipt_id)
                              .with_for_update()
                              .execution_options(populate_existing=True)).scalars().first()
    if (receipt is None or receipt.status != ManualScanReport.STATUS_RECEIVED
            or receipt.result_test_import_id is not None or receipt.received_at != claim.received_at):
        session.rollback()
        return False
    receipt.status = ManualScanReport.STATUS_FAILED
    receipt.scan_status = 'error'
    if reference is not None:
        ms.set_error(receipt, LocalizedError(N_('Report import failed (reference %(reference)s).'),
                                             reference=reference))
    else:
        receipt.error = receipt.error_i18n = None
    session.commit()
    return True


def _ingest_report(session, *, job_id, task_id, raw_token, attempt, report_kind,
                   filename, payload, reported_checksum=None, exit_code=None,
                   scanner_version=None, ruleset_version=None, db_version=None,
                   scanner_error=None, maven_versions_unresolved=None, maven_missing_parents=None,
                   maven_missing_parents_total=None, dast_auth=None, now=None, import_service=None, settings=None,
                   claim=None, retrying=False):
    """Accept, verify and import one report. Returns a response payload dict.

    Raises `manual_scan_service.CallbackUnauthorized` / `CallbackRejected` /
    `ScopeError` for refusals the caller maps to an HTTP status, and re-raises a
    failed import so the runner retries.

    An empty payload with a failure exit code is a scanner that produced no
    report: the task is failed with what the code means (and the scanner's last
    output, `scanner_error`, which the runner delivers redacted and bounded),
    and nothing is imported. Until the runner delivered that, a failed scanner
    ended the pod before the uploader ran, and the scan page showed only the
    Kubernetes Job condition.
    """
    settings = settings or ms.get_settings()
    now = now or ms._now()
    payload = payload or b''

    checksum = sha256_hex(payload)
    job, task, credential = authorize_delivery(
        session, job_id=job_id, task_id=task_id, raw_token=raw_token,
        attempt=attempt, report_kind=report_kind, payload_checksum=checksum,
        announced_checksum=reported_checksum)
    # RUNNER-01 plan 4.6: an upload of a pull runner's attempt keeps its lease, as the state report and trace do (the
    # next commit takes it; nothing for a job no runner holds).
    from services.runner_lease_service import renew_lease_on_delivery
    renew_lease_on_delivery(job, now=now)

    if _payload_too_large(payload, settings):
        raise ms.CallbackRejected(
            N_('Report is %(size)s bytes, above the configured limit of %(report_max_bytes)s (MANUAL_SCAN_REPORT_MAX_BYTES).'), size=len(payload), report_max_bytes=settings.report_max_bytes)

    if not _announced_checksum_matches(reported_checksum, checksum):
        raise _checksum_mismatch_error()

    existing = ms.report_for_delivery(session, task, int(attempt), report_kind)
    if existing is not None and existing.checksum_sha256 != checksum:
        raise _replaced_artifact_error(existing)
    if existing is not None and existing.result_test_import_id:
        # Idempotent replay: the same bytes, already imported. Returning the same
        # import id is the whole point of the receipt key.
        if retrying and not job.is_terminal:
            # F11: this request's previous try linked the import and then collided while it brought the job's status
            # in line (`_accept`'s second commit); that step is done here, the job row first.
            job = ms.lock_job_row(session, job)
            _touch_credential(credential, now)
            ms.refresh_job_status(session, job, now=now)
            session.commit()
            # The collided try never reached its own audit line.
            _audit(job, task, existing, f'import {existing.result_test_import_id} ({existing.scan_status})')
        else:
            _touch_credential(credential, now)
        return _response(job, task, existing, duplicate=True)

    if report_kind in ms.ARTIFACT_ONLY_REPORT_KINDS:
        return _store_artifact(session, job, task, credential, existing, report_kind=report_kind,
                               filename=filename, payload=payload, checksum=checksum, now=now)

    if _delivery_is_in_progress(existing, now):
        # Never answer a concurrent retry with a successful-looking response
        # whose import_id is still NULL. The uploader must retry; if the first
        # worker died, the bounded lease below eventually permits takeover.
        raise _delivery_in_progress_error()

    receipt = existing
    # MS07-01: repository build code runs next to the registry credential and writes into the trees the scanners read, so
    # a scanner report can carry it (a file name, a path). What is stored, shown, downloadable and imported never holds it,
    # whatever the report kind. The delivery's checksum stays that of the bytes as sent.
    from services.scan_log_service import mask_registry_credential
    registry_forms = _registry_masking(job, settings)
    stored_payload = mask_registry_credential(registry_forms, payload)
    filename = mask_registry_credential(registry_forms, filename)
    scanner_error = mask_registry_credential(registry_forms, scanner_error)
    artifact_text = (stored_payload.decode('utf-8', errors='replace') if isinstance(stored_payload, (bytes, bytearray))
                     else str(stored_payload))
    if receipt is None:
        receipt = ManualScanReport(
            job_id=job.id, task_id=task.id, attempt=int(attempt),
            report_kind=report_kind, filename=(filename or '')[:500] or None,
            checksum_sha256=checksum, size_bytes=len(payload),
            artifact_data=artifact_text,
            status=ManualScanReport.STATUS_RECEIVED, received_at=now,
        )
        session.add(receipt)
        try:
            # Committed before the import so a concurrent redelivery of the same
            # (task, attempt, kind) hits the unique key instead of racing the
            # import itself.
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            if not ms._is_unique_violation(exc):
                # Only the receipt's unique key is a concurrent delivery (23505); any other failure is not (F11).
                raise
            raced = ms.report_for_delivery(session, task, int(attempt), report_kind)
            if (raced is not None and raced.checksum_sha256 == checksum
                    and (raced.result_test_import_id or raced.report_kind == 'sbom')):
                return _response(job, task, raced, duplicate=True)
            if raced is not None and raced.checksum_sha256 == checksum:
                raise _delivery_in_progress_error()
            raise ms.CallbackRejected(
                N_('Another delivery for this report is already being processed.'))
    else:
        # The previous worker's lease expired (or it recorded a failed attempt)
        # without linking an import. Reclaim the same immutable delivery; a
        # committed import is recovered idempotently by ImportService.
        receipt.status = ManualScanReport.STATUS_RECEIVED
        receipt.artifact_data = artifact_text
        receipt.error = receipt.error_i18n = None
        receipt.scan_status = None
        receipt.received_at = now
        session.commit()
    if claim is not None:
        # F11: what this request holds, as stored (read back after the commit), so a collision releases only its own.
        claim.receipt_id, claim.received_at = receipt.id, receipt.received_at

    # F11: the job row first, as the runner's state report and trace take it (`ms.lock_job_row`): this transaction
    # writes the credential, the task and then the job, and wrote the job last while the state report held it and
    # waited for the task.
    job = ms.lock_job_row(session, job)
    _touch_credential(credential, now)
    _record_exit_code(task, exit_code)
    recorded_version = recordable_scanner_version(scanner_version)
    if recorded_version:
        task.scanner_version = recorded_version
    if ruleset_version:
        task.ruleset_version = _stored_ruleset_version(registry_forms, ruleset_version)
    if db_version:
        task.db_version = str(db_version)[:100]
    if task.scanner == 'ZAP' and dast_auth:
        # DAST-20-D: what the scan login did (`dast_login_service.AUTH_STATES`); any other text is dropped, never stored.
        from services.dast_login_service import AUTH_STATES
        if dast_auth in AUTH_STATES:
            task.dast_auth = dast_auth
    if task.status in (ManualScanTask.STATUS_PENDING, ManualScanTask.STATUS_RUNNING):
        task.status = ManualScanTask.STATUS_IMPORTING
    ms.refresh_job_status(session, job, now=now)
    session.commit()

    if not payload and _exit_code_is_failure(task.scanner, exit_code):
        return _record_scanner_failure(session, job, task, receipt, exit_code, scanner_error, now=now)

    # RUNSCAN-01: a run that left dependencies unchecked imports what it found but closes nothing; the same two facts
    # mark the task incomplete in `_accept`. Read before the import: the uploader sends the build account first.
    unresolved = _unresolved_count(task.scanner, maven_versions_unresolved)
    incomplete = bool(unresolved) or _nuget_build_incomplete(session, job, task, int(attempt))
    try:
        test_import = _import_payload(session, job, task, stored_payload, filename,
                                      int(attempt), import_service=import_service, exit_code=exit_code,
                                      incomplete=incomplete)
    except ScanValidationError as exc:
        # The exception itself, not its text: a `LocalizedError` (IMPORT-FIELD-WIDTHS) keeps its msgid for the scan page.
        return _reject(session, job, task, receipt, exc, now=now)
    except ProjectExcludedError as exc:
        return _reject_policy_excluded(session, job, task, receipt, exc, now=now)
    except Exception as exc:
        session.rollback()
        if ms.is_lock_conflict(exc):
            # F11: a collision is not a failed import: nothing is marked, `ingest_report` releases the receipt and
            # tries again (the import pipeline returns the same import for the same run).
            raise
        # SEC-10: both errors are shown on the scan page; the exception is in the log under the reference.
        reference = log_internal_error(f'MANUAL_SCAN_IMPORT job={job.id} task={task.id}', exc)
        shown = LocalizedError(N_('Report import failed (reference %(reference)s).'), reference=reference)
        receipt = session.get(ManualScanReport, receipt.id) or receipt
        receipt.status = ManualScanReport.STATUS_FAILED
        ms.set_error(receipt, shown)
        receipt.scan_status = 'error'
        task.status = ManualScanTask.STATUS_FAILED
        ms.set_error(task, shown)
        session.commit()
        ms.refresh_job_status(session, job, now=now)
        session.commit()
        raise
    return _accept(session, job, task, receipt, test_import, exit_code, now=now, scanner_error=scanner_error,
                   maven_versions_unresolved=unresolved,
                   maven_missing_parents=_missing_parents(task.scanner, maven_missing_parents,
                                                          maven_missing_parents_total))


#: A runner never counts more than a log can hold; a larger number is a malformed form, not a bigger warning.
_MAX_UNRESOLVED = 1_000_000


def _unresolved_count(scanner, raw):
    """How many times Trivy said it could not determine a Maven dependency's version, from the runner's form field:
    0 for a scanner other than Trivy, a missing, non-numeric or negative value (never an error: the report itself is
    valid and must be imported)."""
    if scanner not in ('Trivy', 'Trivy Image') or raw in (None, ''):
        return 0
    try:
        count = int(raw)
    except (TypeError, ValueError):
        return 0
    return min(count, _MAX_UNRESOLVED) if count > 0 else 0


#: INT-09-MVN-SEEDS: the runner lists at most this many parent POMs / BOMs, as a JSON list in a form field of at most
#: this many bytes (20 labels of at most 503 characters plus the JSON punctuation fit in about 11 KiB).
MAX_MISSING_PARENTS = 20
MAX_MISSING_PARENTS_FIELD_BYTES = 16 * 1024


def _missing_parents(scanner, raw_list, raw_total):
    """The parent POMs and BOMs a Trivy scan needed and the Maven repository lacked, from the runner's two form fields,
    as `{"coordinates": [...], "total": n}`; None when there is nothing usable (never an error: the report itself is
    valid and must be imported, exactly as `_unresolved_count` reasons).

    `raw_list` is the JSON text of a list. A scanner other than Trivy (the filesystem scan is the one that reads
    `pom.xml`), a missing or empty field, one over 16 KiB, text that is not JSON or not a list give None. Each item
    must be a string that `scan_diagnostics_service.maven_plain_coordinate` accepts (`group:artifact:version` in the
    updater's plain-coordinate rule): anything else is dropped, so nothing but a coordinate the updater could turn
    into a path is ever stored or shown. The rest is deduplicated, sorted and cut to 20. `total` is the runner's
    number when it is a non-negative integer not below the kept count, else the kept count."""
    import json
    from services import scan_diagnostics_service as diagnostics
    if scanner != 'Trivy' or raw_list in (None, ''):
        return None
    if isinstance(raw_list, (bytes, bytearray)):
        raw_list = raw_list.decode('utf-8', errors='replace')
    if (not isinstance(raw_list, str)
            or len(raw_list.encode('utf-8', errors='replace')) > MAX_MISSING_PARENTS_FIELD_BYTES):
        return None
    try:
        items = json.loads(raw_list)
    except (ValueError, RecursionError):
        return None
    if not isinstance(items, list):
        return None
    labels = sorted({item for item in items if diagnostics.maven_plain_coordinate(item) is not None})
    if not labels:
        return None
    kept = labels[:MAX_MISSING_PARENTS]
    total = len(kept)
    try:
        reported = int(str(raw_total).strip()) if raw_total not in (None, '') else None
    except (TypeError, ValueError):
        reported = None
    if reported is not None and reported >= len(kept):
        total = min(reported, _MAX_UNRESOLVED)
    return {'coordinates': kept, 'total': total}


def _store_artifact(session, job, task, credential, existing, *, report_kind, filename, payload, checksum, now):
    """Manual scan 07-2: keep an artifact-only report (`ms.ARTIFACT_ONLY_REPORT_KINDS`: the build sandbox's
    `build_resolution`) as a receipt with its bytes, and import nothing.

    The task and the job do not move: the scanner's own report decides them. The same bytes again are a replay and get
    the same receipt back; other bytes for the same delivery were refused before this. An empty payload (a runner that
    did not write the file) is kept too, so the scan page can say the sandbox left no account."""
    if existing is not None and existing.status == ManualScanReport.STATUS_STORED:
        _touch_credential(credential, now)
        payload_out = _response(job, task, existing, duplicate=True)
        payload_out['scan_status'] = 'stored'
        return payload_out
    artifact_text = payload.decode('utf-8', errors='replace') if isinstance(payload, (bytes, bytearray)) else str(payload)
    # The sandbox ran repository build code that could read the registry credential: whatever it wrote, the stored
    # copy (shown and downloadable on the scan page) never holds the credential. The checksum stays the delivery's.
    from services.scan_log_service import mask_registry_credential
    artifact_text = mask_registry_credential(_registry_masking(job), artifact_text)
    receipt = existing or ManualScanReport(
        job_id=job.id, task_id=task.id, attempt=int(task.attempt), report_kind=report_kind,
        filename=(filename or '')[:500] or None, checksum_sha256=checksum, size_bytes=len(payload),
        received_at=now)
    receipt.artifact_data = artifact_text
    receipt.status = ManualScanReport.STATUS_STORED
    receipt.error = receipt.error_i18n = None
    receipt.scan_status = None
    if existing is None:
        session.add(receipt)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if not ms._is_unique_violation(exc):
            raise                                   # only the receipt's unique key is a concurrent delivery (F11)
        raced = ms.report_for_delivery(session, task, int(task.attempt), report_kind)
        if raced is not None and raced.checksum_sha256 == checksum:
            payload_out = _response(job, task, raced, duplicate=True)
            payload_out['scan_status'] = 'stored'
            return payload_out
        raise ms.CallbackRejected(N_('Another delivery for this report is already being processed.'))
    _touch_credential(credential, now)
    session.commit()
    _audit(job, task, receipt, f'stored, not imported ({len(payload)} bytes)')
    payload_out = _response(job, task, receipt)
    payload_out['scan_status'] = 'stored'
    return payload_out


def _record_scanner_failure(session, job, task, receipt, exit_code, scanner_error, *, now):
    """A scanner that exited with a failure code and wrote no report: the task fails with the reason, no import.

    The receipt stays (empty, `failed`), so the attempt is auditable and a retried delivery of the same empty
    upload records the same outcome again instead of racing an import.
    """
    from services import scan_diagnostics_service as diagnostics
    errors = diagnostics.scanner_failure_errors(job, task, exit_code, output=scanner_error)
    errors.insert(0, LocalizedError(
        N_('%(scanner)s exited with exit code %(exit_code)s and produced no report.'),
        scanner=task.scanner, exit_code=exit_code))
    receipt.status = ManualScanReport.STATUS_FAILED
    ms.set_error(receipt, errors, limit=2000)
    receipt.scan_status = 'failed'
    receipt.imported_at = now
    task.status = ManualScanTask.STATUS_FAILED
    ms.set_error(task, errors, limit=2000)
    task.finished_at = now
    session.commit()
    ms.refresh_job_status(session, job, now=now)
    session.commit()
    _audit(job, task, receipt, f'no report, exit code {exit_code}')
    payload = _response(job, task, receipt, message=receipt.error)
    payload['scan_status'] = 'failed'
    return payload


def _touch_credential(credential, now):
    """Record credential use, throttled to once a minute (same as ApiToken)."""
    last = ms.as_utc(credential.last_used_at)
    if last is None or (now - last).total_seconds() > 60:
        credential.last_used_at = now


def _audit(job, task, receipt, detail):
    try:
        from utils.audit import log_action, system_actor
        import_id = receipt.result_test_import_id
        log_action('manual_scan_report_received',
                   target_type=('test_import' if import_id else 'manual_scan_job'),
                   target_id=str(import_id or job.id),
                   detail=f'job {job.id} task {task.id} ({task.scanner}) {receipt.report_kind}: {detail}',
                   actor=system_actor('Manual scan callback'))
    except Exception:
        logger.warning('Manual scan job %s: audit write failed', job.id, exc_info=True)


def _response(job, task, receipt, *, duplicate=False, message=None):
    return {
        'job_id': job.id,
        'task_id': task.id,
        'receipt_id': receipt.id,
        'report_kind': receipt.report_kind,
        'attempt': receipt.attempt,
        'checksum_sha256': receipt.checksum_sha256,
        'scan_status': receipt.scan_status,
        'import_id': receipt.result_test_import_id,
        'findings': {
            'new': receipt.findings_new,
            'closed': receipt.findings_closed,
        },
        'task_status': task.status,
        'job_status': job.status,
        'duplicate': duplicate,
        'detail': message,
    }


def _reject(session, job, task, receipt, message, *, now):
    """A refused import. The receipt stays, marked, so the attempt is auditable."""
    receipt.status = ManualScanReport.STATUS_REJECTED
    ms.set_error(receipt, message or '', limit=2000)
    receipt.scan_status = 'rejected'
    receipt.imported_at = now
    task.status = ManualScanTask.STATUS_FAILED
    ms.set_error(task, message or '', limit=2000)
    task.finished_at = now
    session.commit()
    ms.refresh_job_status(session, job, now=now)
    session.commit()
    _audit(job, task, receipt, f'rejected: {message}')
    payload = _response(job, task, receipt, message=str(message))
    payload['scan_status'] = 'rejected'
    return payload


def _reject_policy_excluded(session, job, task, receipt, message, *, now):
    """A delivery refused due to project exclusion policy.

    Unlike transient format errors, project exclusion is permanent and non-retryable.
    The task fails, receipt records rejection, and the job transitions immediately to
    DEAD_LETTER so it is never re-dispatched. The active slot is released and credentials
    are revoked. A successful 200 payload with scan_status='rejected' and code='project_excluded'
    is returned to the uploader so the runner does not retry transport uploads.
    """
    receipt.status = ManualScanReport.STATUS_REJECTED
    ms.set_error(receipt, message or '', limit=2000)
    receipt.scan_status = 'rejected'
    receipt.imported_at = now
    task.status = ManualScanTask.STATUS_FAILED
    ms.set_error(task, message or '', limit=2000)
    task.finished_at = now
    ms.apply_transition(session, job, ms.DEAD_LETTER, error=message, now=now)
    session.commit()
    _audit(job, task, receipt, f'policy rejected: {message}')
    payload = _response(job, task, receipt, message=str(message))
    payload['scan_status'] = 'rejected'
    payload['code'] = 'project_excluded'
    return payload


#: Why a job ended as `dead_letter` when its report arrived while the installation had no valid licence (PROD-05).
LICENCE_DEAD_LETTER = N_('The report arrived while this installation had no valid licence, so it was not kept and the '
                         'scan was ended. Run the scan again once a valid licence is installed.')


def dead_letter_for_licence(session, job, *, now=None):
    """End `job` as `dead_letter` because a report arrived while the installation has no valid licence (PROD-05 review
    L1, plan section 8.3). The caller (the callback view) has already checked the job-scoped credential and asked
    `licence_gate.locked()`; nothing of the report is read or kept.

    The job's unfinished tasks fail with the same reason and the job moves through `apply_transition`, which releases
    the Environment's slot and revokes the credential, so the runner's retries get a 401 from then on and
    `manual_scan_reconcile_job` cleans the Secrets up as for any terminal job. A job that is already terminal is left
    as it is. Returns whether the job is `dead_letter` now."""
    from services.scan_runner_service import _finish_unfinished_tasks
    from utils.audit import log_action, system_actor
    if job.is_terminal:
        return job.status == ms.DEAD_LETTER
    now = now or ms._now()
    message = LocalizedError(LICENCE_DEAD_LETTER)
    _finish_unfinished_tasks(job, ManualScanTask.STATUS_FAILED, message, now=now)
    moved = ms.apply_transition(session, job, ms.DEAD_LETTER, error=message, now=now)
    session.commit()
    log_action('manual_scan_dead_lettered', target_type='manual_scan_job', target_id=str(job.id),
               detail=f'job {job.id}: a report arrived while the installation had no valid licence; the job is '
                      'dead_letter and the report was not kept.',
               actor=system_actor('Manual scan callback'))
    return moved


#: MS-RECEIPT-STATUS: a receipt's `scan_status` for an import is the word its audit action ends with
#: (`import_service.import_audit_suffix`), so the receipt, the audit trail and the SIEM name the same outcome the same
#: way. The one exception is the clean scan: its audit word is `scan` and this contract has always said `ok`.
RECEIPT_STATUS_OK = 'ok'
#: `receipt_scan_status` for a stored SBOM (`import_service.AUDIT_SUFFIX_INVENTORY`).
RECEIPT_STATUS_INVENTORY = 'inventory'

#: SYFT-INV-01: the task's reason when a vulnerability scanner delivered only a component inventory.
INVENTORY_UNEXPECTED_MESSAGE = N_(
    '%(scanner)s delivered only a component inventory (a report with no vulnerabilities list), not a vulnerability '
    'scan result. The components were stored, but no vulnerabilities were checked, so the scan is not complete.')


def receipt_scan_status(status, scan_metadata=None):
    """`ok`, `inventory`, `unverified`, `incomplete` or `rejected` for an import's status (and its stored scan
    metadata, which marks a BOM with no `vulnerabilities` array as inventory only). Only a refused upload is
    `rejected`; an SBOM that was stored is `inventory`, a status the parser could not vouch for `unverified`, and a run
    that did not finish `incomplete`."""
    word = import_audit_suffix(status, scan_metadata)
    return RECEIPT_STATUS_OK if word == 'scan' else word


def _accept(session, job, task, receipt, test_import, exit_code, *, now, scanner_error=None,
            maven_versions_unresolved=0, maven_missing_parents=None):
    # A retry that delivers no list (or a clean report) must not keep the previous attempt's.
    task.maven_missing_parents = None
    receipt.result_test_import_id = test_import.id
    receipt.findings_new = test_import.findings_new
    receipt.findings_closed = test_import.findings_closed
    receipt.findings_reactivated = test_import.findings_reactivated
    # `scan_status` is the import outcome in the words the audit trail uses (`receipt_scan_status`): `ok`,
    # `inventory`, `unverified`, `incomplete` or `rejected`. The registry's own status ('format_invalid', 'unknown',
    # ...) is a diagnostic detail, and belongs in `error` -- putting it here would make the status page show a
    # scanner-specific string as the scan's verdict.
    receipt.scan_status = receipt_scan_status(test_import.status, test_import.scan_metadata)
    receipt.imported_at = now
    # The import's diagnostics are the parser's English text: stored as it is, no msgid.
    inventory = receipt.scan_status == RECEIPT_STATUS_INVENTORY
    # SYFT-INV-01: what an inventory scanner is for. Its BOM has no `vulnerabilities` array by design, so the parser's
    # note ("an SBOM is not evidence a vulnerability scan ran") is no error for it and the receipt carries none.
    inventory_expected = inventory and ms.is_inventory_scanner(task.scanner)
    receipt.error = ((test_import.diagnostics or None)
                     if test_import.status != 'ok' and not inventory_expected else None)
    receipt.error_i18n = None

    if test_import.status != 'ok' and not inventory_expected:
        # The artifact was stored and the attempt recorded, but the import had
        # no authority: an incomplete or invalid report is not a clean scan.
        receipt.status = ManualScanReport.STATUS_REJECTED
        task.status = ManualScanTask.STATUS_FAILED
        detail = (test_import.diagnostics or '').strip()
        if inventory:
            # A scanner whose job is vulnerabilities delivered only a component inventory: stored, but not the scan.
            ms.set_error(task, LocalizedError(INVENTORY_UNEXPECTED_MESSAGE, scanner=task.scanner))
        elif detail:
            ms.set_error(task, LocalizedError(
                N_('The report was not a valid, complete %(scanner)s report (import status: %(status)s). %(detail)s'),
                scanner=task.scanner, status=test_import.status, detail=detail))
        else:
            ms.set_error(task, LocalizedError(
                N_('The report was not a valid, complete %(scanner)s report (import status: %(status)s).'),
                scanner=task.scanner, status=test_import.status))
    elif _exit_code_is_failure(task.scanner, exit_code):
        # A valid report with a scanner failure exit code: the findings are real
        # and are imported, but the run is not a success. Reported as a failure
        # so it never counts as coverage.
        receipt.status = ManualScanReport.STATUS_IMPORTED
        task.status = ManualScanTask.STATUS_FAILED
        from services import scan_diagnostics_service as diagnostics
        ms.set_error(task, [LocalizedError(
            N_('%(scanner)s exited with exit code %(exit_code)s; the report was imported but the scan did not '
               'complete successfully.'), scanner=task.scanner, exit_code=exit_code)]
            + diagnostics.scanner_failure_errors(job, task, exit_code, output=scanner_error))
    else:
        receipt.status = ManualScanReport.STATUS_IMPORTED
        task.status = ManualScanTask.STATUS_SUCCEEDED
        task.error = task.error_i18n = None
        if maven_versions_unresolved:
            # INT-09-MVN-C: the report is valid and imported, but Trivy could not read some Maven dependencies'
            # versions (a parent POM or a BOM it had no registry for) and skipped them and their subtrees. Like a
            # build that did not fully resolve (MS-07), the task stays delivered and the page marks it incomplete: the
            # note is the task's `error`, which the scan page shows under a warning chip and the task API carries.
            ms.set_error(task, LocalizedError(MAVEN_INCOMPLETE_MESSAGE, count=maven_versions_unresolved))
            # INT-09-MVN-SEEDS: which parents and BOMs the repository lacked. A list without the incomplete note is
            # meaningless (the scan is not incomplete), so it is stored only here.
            task.maven_missing_parents = maven_missing_parents
        if _nuget_build_incomplete(session, job, task, receipt.attempt):
            # MS-07N: delivered and imported, but not every .NET project was restored: the same note pattern as above.
            notes = ([LocalizedError(MAVEN_INCOMPLETE_MESSAGE, count=maven_versions_unresolved)]
                     if maven_versions_unresolved else [])
            ms.set_error(task, notes + [LocalizedError(NUGET_INCOMPLETE_MESSAGE)])
    task.finished_at = now if ms.task_is_finished(task) else task.finished_at
    session.commit()
    ms.refresh_job_status(session, job, now=now)
    session.commit()
    _audit(job, task, receipt,
           f'import {test_import.id} ({test_import.status}), '
           f'{test_import.findings_new} new / {test_import.findings_closed} closed')
    return _response(job, task, receipt)


def recover_missing_receipt(session, job, task, *, now=None):
    """Attach an import that exists to the receipt that was never written.

    `ImportService` commits the import before this service writes the receipt,
    so a crash in between leaves a delivered scan with no receipt -- which would
    otherwise be read as "the report never arrived" and turn a successful scan
    into partial success or a failure. The lookup uses the deterministic build
    id, commit and stream identity, i.e. the same identity the import's own
    idempotency check uses, so it can find only the import this delivery would
    have produced.

    Returns True when a receipt was recovered.
    """
    now = now or ms._now()
    kinds = list(task.expected_report_kinds or [])
    if not kinds:
        return False
    attempt = int(task.attempt or 0)
    for report_kind in kinds:
        if report_kind in ms.ARTIFACT_ONLY_REPORT_KINDS:
            continue    # never imported, so there is no import to recover it from
        if ms.report_for_delivery(session, task, attempt, report_kind) is not None:
            continue
        build_id = manual_scan_build_id(job, task, attempt)
        # DAST-20-B: a DAST job's stream is the definition's (or the ad-hoc one), and its ref and commit are NULL.
        title, service = stream_identity(job, task)
        import_row = (
            session.query(NativeTestImport)
            .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
            .filter(NativeTest.environment_id == job.environment_id,
                    NativeTest.title == title,
                    NativeTest.service == service,
                    NativeTest.branch_tag == job.ref,
                    NativeTest.commit_hash == job.commit_sha,
                    NativeTest.build_id == build_id)
            .order_by(NativeTestImport.id.desc())
            .first()
        )
        if import_row is None:
            continue

        accepted = import_row.status == 'ok' or (
            receipt_scan_status(import_row.status, import_row.scan_metadata) == RECEIPT_STATUS_INVENTORY
            and ms.is_inventory_scanner(task.scanner))
        receipt = ManualScanReport(
            job_id=job.id, task_id=task.id, attempt=attempt,
            report_kind=report_kind, filename=None,
            checksum_sha256=(import_row.artifact_hash or ''),
            status=(ManualScanReport.STATUS_IMPORTED
                    if accepted else ManualScanReport.STATUS_REJECTED),
            result_test_import_id=import_row.id,
            findings_new=import_row.findings_new,
            findings_closed=import_row.findings_closed,
            findings_reactivated=import_row.findings_reactivated,
            scan_status=receipt_scan_status(import_row.status, import_row.scan_metadata),
            error=None if accepted else 'Recovered from the import record.',
            error_i18n=None if accepted else {'msgid': N_('Recovered from the import record.'), 'params': {}},
            received_at=now, imported_at=now,
        )
        session.add(receipt)
        session.flush()
        if accepted:
            task.status = ManualScanTask.STATUS_SUCCEEDED
            task.error = task.error_i18n = None
            task.maven_missing_parents = None
        else:
            task.status = ManualScanTask.STATUS_FAILED
            if receipt.scan_status == RECEIPT_STATUS_INVENTORY:
                ms.set_error(task, LocalizedError(INVENTORY_UNEXPECTED_MESSAGE, scanner=task.scanner))
            else:
                ms.set_error(task, LocalizedError(N_('The recovered import is %(status)s.'),
                                                  status=import_row.status))
        task.finished_at = now
        logger.info('Manual scan job %s task %s: recovered import %s into a new receipt.',
                    job.id, task.id, import_row.id)
        return True
    return False
