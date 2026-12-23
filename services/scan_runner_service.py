"""Dispatch and reconcile for manual scan jobs (Phase 03/04).

The invariant this module exists to keep: **the database is the record of what
was asked for, and Kubernetes is a best effort execution of it.** Nothing here
trusts the API server's answer to be the truth, and nothing here re-decides
what a job was for.

Three mechanisms:

* a fenced lease on the job row, taken with an atomic `UPDATE ... WHERE`, so two
  workers cannot dispatch the same job;
* a deterministic Kubernetes Job name (`mscan-<id>-<attempt>`), so a lost submit
  response is recovered by adopting the Job that already exists rather than by
  creating a second one;
* a reconcile sweep guarded by the scheduler's own atomic slot claim (the
  established `ScheduledJobClaim` pattern), which adopts, times out and cleans
  up. It wraps its real body in `job_run` so the admin panel sees the work.
"""

import logging
import os
import socket
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from flask_babel import gettext
from sqlalchemy.orm.attributes import flag_modified

from models import db
from models.manual_scan import ManualScanJob, ManualScanTask
from services import manual_scan_service as ms
from services import k8s_scan_job_service as k8s
from services.integrations import github_app
from services.job_health_service import job_run

from utils.errors import LocalizedError, log_internal_error, N_

logger = logging.getLogger(__name__)

RECONCILE_JOB_NAME = 'manual_scan_reconcile'

#: Max jobs examined in one sweep, and the keyset page size. A sweep that
#: examined every job ever would grow with the table; the oldest ids are
#: processed first so nothing starves.
RECONCILE_BATCH_SIZE = 200

#: RUNNER-01 plan 4.6: when this process started (as near as the import of this module). For the first
#: `runner_lease_service.RUNNER_LEASE_SECONDS` after it the reconcile pass counts no runner lease as expired: a
#: dashboard back from an outage does not end healthy scans whose runners could not reach it meanwhile.
PROCESS_STARTED_AT = datetime.now(timezone.utc)


def lease_owner_id():
    return f'{socket.gethostname()}-{os.getpid()}'


def _naive_utc(value):
    """A datetime in the form the database stores.

    The schema's datetime columns are naive (the local DB stores
    naive datetimes; an externally-sourced timestamp is treated as UTC-aware), and
    SQLAlchemy drops the offset on write. Comparing a column against an AWARE
    datetime is therefore a comparison between a naive UTC value and an aware
    one, which SQLite resolves by string and Postgres by truncation -- in both
    cases not something to leave to chance in a lease check.
    """
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _lease_deadline(settings, now):
    return now + timedelta(seconds=settings.lease_seconds)


def claim_job_for_dispatch(session, job, *, settings=None, now=None, owner=None):
    """Take the dispatch lease. Returns True when this worker owns the job.

    The lease is claimed with a conditional UPDATE, so the decision is made by
    the database in one statement: two workers cannot both read "not leased"
    and both proceed. A worker that dies holding the lease loses it when it
    expires, and the job is picked up again -- which is why the lease is
    bounded rather than held until the job finishes.
    """
    settings = settings or ms.get_settings()
    now = now or ms._now()
    owner = owner or lease_owner_id()

    claimable = (ManualScanJob.status.in_([ms.QUEUED, ms.FAILED]),
                 db.or_(ManualScanJob.lease_expires_at.is_(None),
                        ManualScanJob.lease_expires_at < _naive_utc(now)),
                 ManualScanJob.cancel_requested_at.is_(None))
    result = session.execute(
        db.update(ManualScanJob)
        .where(ManualScanJob.id == job.id, *claimable)
        .values(lease_owner=owner,
                lease_expires_at=_naive_utc(_lease_deadline(settings, now)),
                generation=ManualScanJob.generation + 1,
                updated_at=_naive_utc(now))
        # A conditional claim must not try to keep in-memory objects in sync:
        # the row is re-read right after, and SQLAlchemy's `evaluate` strategy
        # cannot evaluate a datetime comparison against naive DB values anyway.
        .execution_options(synchronize_session=False)
    )
    if result.rowcount:
        session.commit()
        session.refresh(job)
        return True
    session.rollback()
    return False


def release_lease(session, job, *, now=None):
    job.lease_owner = None
    job.lease_expires_at = None
    job.updated_at = now or ms._now()


def active_runner_count(session, *, exclude_job_id=None):
    query = session.query(ManualScanJob).filter(
        ManualScanJob.status.in_([ms.DISPATCHING, ms.RUNNING, ms.IMPORTING]))
    if exclude_job_id is not None:
        query = query.filter(ManualScanJob.id != exclude_job_id)
    return query.count()


#: A GitHub App runner token (INTG-03 D, INTG-04 D6) is minted at dispatch and must outlive the clone: the process's
#: token for the same repository is reused only while it has at least this long left (installation tokens live an
#: hour), otherwise a new one is minted. The clone is the Job's first container, minutes after dispatch. Since
#: INTG-04 part C the provider applies it (`GitHubScmProvider.clone_credential`); the value lives in `github_app`.
RUNNER_TOKEN_MIN_LIFETIME_SECONDS = github_app.RUNNER_TOKEN_MIN_LIFETIME_SECONDS


class CloneCredentialError(LocalizedError):
    """The clone credential of a job cannot be had, for a reason worth more than "no credential found": the host's
    connection is switched off, or a GitHub App could not mint the runner's token. Dispatch fails the attempt with
    this sentence; nothing else is tried, since another credential would be sent to a host it does not belong to."""


class CloneCredentialUnreadable(CloneCredentialError):
    """SEC-24: a credential of the clone chain (a Project or Product clone token, the host connection's secret, a
    legacy host token) is stored but cannot be opened with this installation's settings encryption key. The chain stops
    there in every mode: dispatch fails the attempt with the sentence, readiness says no credential, and the log masking
    refuses to show or store text it cannot mask. It never moves on to the next, broader credential."""

    def __init__(self):
        super().__init__(N_('A credential this scan needs is stored but cannot be read; the scan was not started.'))


def _clone_setting(ss, key):
    """A clone chain setting, read strictly (SEC-24): '' when unset; `CloneCredentialUnreadable` when its stored value
    cannot be opened (raised outside the handler: no chained exception)."""
    from services.secret_seal import SecretUnreadable
    try:
        return (ss.get_secret(key) or '').strip()
    except SecretUnreadable:
        pass
    raise CloneCredentialUnreadable()


#: `_resolve_clone_credential` modes. `dispatch` may call the provider (a GitHub App token is minted) and raises
#: `CloneCredentialError`; `cached` never sends a request (log masking: a GitHub App's token only when this process
#: still holds it); `check` never sends a request either and answers whether a credential would be found.
_MODE_DISPATCH, _MODE_CACHED, _MODE_CHECK = 'dispatch', 'cached', 'check'
#: What `check` mode answers for a GitHub App with a key: a token would be minted at dispatch.
_MINTABLE = object()


def clone_credential(session, job, settings=None, *, mint=True):
    """Hierarchical clone token resolution (INTG-03 part D: the host's token comes from its connection).

    Resolution order:

    1. ``CLONE_TOKEN_PROJECT_{project_id}``  -- project-scoped override
    2. ``CLONE_TOKEN_PRODUCT_{product_id}``  -- product-scoped override
    3. The connection of ``job.scm_host`` (`connections.by_host`): its provider's clone credential
       (`scm_provider(connection).clone_credential(repo)`, INTG-04 part C): GitLab's and a token connection's secret,
       a GitHub App's token minted for this one repository (`github_app.runner_profile`), never its private key, an
       Azure DevOps Entra connection's access token (INTG-07 part C; sent as a bearer header,
       `clone_credential_and_scheme`), never its client secret or key. A saved connection that is disabled or does
       not read repositories stops here
       (`CloneCredentialError`). A host no connection has keeps the legacy host table (`_global_scm_token`:
       ``GITLAB_API_TOKEN``, ``GITHUB_API_TOKEN``, ``AZURE_DEVOPS_TOKEN``); since part D such a host is refused
       at enqueue, so only a job queued before it gets there.
    4. ``MANUAL_SCAN_CLONE_TOKEN``           -- deprecated global fallback
    5. ``None`` -> dispatch refused

    `mint=False` (the log viewer, which only masks) sends no request: a GitHub App's token is the one this process
    holds, else None, and nothing is raised.
    """
    return _resolve_clone_credential(
        session, project_id=job.project_id, scm_host=job.scm_host, scm_project_path=job.scm_project_path,
        settings=settings, mode=_MODE_DISPATCH if mint else _MODE_CACHED)


def clone_credential_and_scheme(session, job, settings=None):
    """`clone_credential` for dispatch, with how the runner sends it (INTG-07 part C): `(credential, scheme)`.

    The scheme is the provider's (`ScmProvider.clone_auth_scheme`: `bearer` for an Azure DevOps Entra connection's
    access token) only when step 3 gave the credential; an override (`CLONE_TOKEN_*`), the legacy host table and
    `MANUAL_SCAN_CLONE_TOKEN` are `basic`, as they always were."""
    found = {}
    credential = _resolve_clone_credential(
        session, project_id=job.project_id, scm_host=job.scm_host, scm_project_path=job.scm_project_path,
        settings=settings, mode=_MODE_DISPATCH, found=found)
    return credential, found.get('auth_scheme') or k8s.CLONE_AUTH_BASIC


def clone_credential_available(session, *, project_id, scm_host, scm_project_path=None, settings=None):
    """Whether `clone_credential` would find a credential, without reading a token from
    any provider: scan readiness. A GitHub App with a key counts (its token is minted at dispatch)."""
    try:
        value = _resolve_clone_credential(session, project_id=project_id, scm_host=scm_host,
                                          scm_project_path=scm_project_path, settings=settings, mode=_MODE_CHECK)
    except CloneCredentialError:
        return False
    return value is not None


def _resolve_clone_credential(session, *, project_id, scm_host, scm_project_path, settings, mode, found=None):
    """The credential by `clone_credential`'s order; `found['auth_scheme']` is set when step 3's provider gave it."""
    from models.native import NativeProject
    from services.settings_service import SettingsService

    settings = settings or ms.get_settings()
    ss = SettingsService()

    # 1. Project-scoped token
    if project_id:
        project_token = _clone_setting(ss, f'CLONE_TOKEN_PROJECT_{project_id}')
        if project_token:
            return project_token

        # 2. Product-scoped token
        project = session.get(NativeProject, project_id)
        if project and project.prod_type_id:
            product_token = _clone_setting(ss, f'CLONE_TOKEN_PRODUCT_{project.prod_type_id}')
            if product_token:
                return product_token

    # 3. The host's connection, else the legacy host table
    connection = clone_connection(scm_host, ss)
    if connection is not None:
        host_token = _connection_clone_secret(connection, scm_host, scm_project_path, ss, mode, found)
    else:
        host_token = _global_scm_token(scm_host, settings, ss)
    if host_token:
        return host_token

    # 4. Deprecated: MANUAL_SCAN_CLONE_TOKEN (backward compat)
    legacy_token = str(settings._get('MANUAL_SCAN_CLONE_TOKEN', '')).strip()
    if legacy_token:
        if mode != _MODE_CHECK:
            logger.warning(
                'MANUAL_SCAN_CLONE_TOKEN is deprecated; configure the SCM token '
                'via the provider-specific setting (GITLAB_API_TOKEN, '
                'GITHUB_API_TOKEN, AZURE_DEVOPS_TOKEN) or set a project/product '
                'override instead.')
        return legacy_token

    return None


def clone_connection(scm_host, settings_service=None):
    """The connection a job on `scm_host` clones through (`connections.by_host`: saved, else the legacy one), or
    None when no connection has the host."""
    if not scm_host:
        return None
    from services.integrations import connections
    return connections.by_host(scm_host, settings_service)


def _connection_clone_secret(connection, scm_host, scm_project_path, ss, mode, found=None):
    """Step 3 for a host with a connection: what its provider clones with (`ScmProvider.clone_credential`, INTG-04
    part C, D14) -- GitLab's and a token connection's own secret, a GitHub App's token minted for this one repository,
    never its private key, an Azure DevOps Entra connection's access token (INTG-07 part C). None when it has none (the
    next steps follow, as they always did for an empty token). When the provider says why it has none (GitHub or
    Microsoft Entra refused the token), dispatch stops with that reason, naming the provider, instead: another
    credential would go to a host it does not belong to. `found['auth_scheme']` gets the provider's
    `clone_auth_scheme()` when it gave a credential."""
    from services.integrations import connections, providers

    if not connection.legacy and not connections.usable(connection, 'scm'):
        if mode == _MODE_DISPATCH:
            raise CloneCredentialError(
                N_('The connection for %(host)s is disabled or does not read repositories (Integrations › '
                   'Connections).'), host=scm_host)
        return None
    if connections.secret_state(connection, ss) == connections.SECRET_UNREADABLE:
        # SEC-24: the connection's own credential is stored but does not open. Its provider would read it as "not set"
        # and the chain would go on to MANUAL_SCAN_CLONE_TOKEN; it stops here in every mode instead.
        raise CloneCredentialUnreadable()
    if mode == _MODE_CHECK:
        # Readiness asks no provider for a token: a GitHub App with a key, or an Entra connection with its secret,
        # counts, since dispatch mints one.
        secret = connections.secret_of(connection, ss)
        if connection.auth_kind in providers.HEADER_ONLY_AUTH_KINDS:
            return _MINTABLE if secret else None
        return secret
    provider = connections.scm_provider(connection, settings=ss, client=False)
    if provider is None:
        # A legacy connection of a provider without an `ScmProvider` (a host only the old settings name).
        return connections.secret_of(connection, ss)
    credential = provider.clone_credential(scm_project_path, mint=mode == _MODE_DISPATCH)
    if not credential and mode == _MODE_DISPATCH and provider.last_clone_failure is not None:
        # The failure's sentence carries a reference; the provider's answer is in the log under it, masked.
        raise CloneCredentialError(
            N_('%(provider)s did not give a clone token for %(host)s: %(reason)s'),
            provider=providers.label_of(connection.provider), host=scm_host, reason=str(provider.last_clone_failure))
    if credential and found is not None:
        found['auth_scheme'] = provider.clone_auth_scheme()
    return credential


#: The providers whose scans clone `ScmProvider.clone_url()` instead of the Environment's address (INTG-08 part C,
#: D12): a Bitbucket Data Center web address (`.../projects/KEY/repos/slug`) is not a git endpoint. sec-082b L3/L8:
#: Azure DevOps too, so an Environment written on `<org>.visualstudio.com` is cloned from the connection's own
#: `dev.azure.com/<org>` address (its token goes nowhere else, and the firewall needs only that host). GitLab and GitHub
#: clone the Environment's address, as they always did (`resolve_scm_target` holds it to https and the connection's
#: own host and port).
CLONE_URL_PROVIDERS = frozenset({'bitbucket', 'azure_devops'})


def clone_options(job):
    """What the checkout container needs from the job's connection besides the token (INTG-03 D): the clone user
    name (`providers` table: `oauth2` for GitLab, `x-access-token` for GitHub; None without a connection, which the
    runner reads as `oauth2`), the connection's own CA bundle (PEM), or None, and the clone address (`uri`): the
    provider's `clone_url(job.scm_project_path)` for a provider in `CLONE_URL_PROVIDERS`, built from the connection's
    own address and never from an answer; None for every other provider (the job's `scm_uri` is cloned).

    `ScmTargetError` when a Bitbucket or Azure DevOps job's clone address cannot be built from its connection now (the
    connection's workspace, organization, collection or context path changed since the job was queued): dispatch
    fails rather than clone another address."""
    from services.integrations import connections, providers
    if ms.clone_is_anonymous(job):
        # MS-PUBLIC-01: nothing of any connection (no user name, no CA bundle), and the clone address built from the
        # public scan host's own constant address (`<web address>/<project path>.git`), never the stored one: an alias
        # host (`www.github.com`) would answer with a redirect, which a tokenless checkout does not follow.
        connection = connections.public_scan_connection(job.scm_host)
        uri = f'{connection.web_url}/{job.scm_project_path}.git' if connection is not None else None
        return {'username': None, 'ca_pem': None, 'uri': uri}
    connection = clone_connection(job.scm_host)
    if connection is None:
        return {'username': None, 'ca_pem': None, 'uri': None}
    spec = providers.PROVIDERS.get(connection.provider)
    uri = None
    if connection.provider in CLONE_URL_PROVIDERS:
        provider = connections.scm_provider(connection, client=False)
        try:
            uri = provider.clone_url(job.scm_project_path) if provider is not None else None
        except ValueError:
            uri = None
        if not uri:
            raise ms.ScmTargetError(
                N_('The clone address of %(project_path)s could not be built from the %(provider)s connection for '
                   '%(host)s: check its address in Integrations › Connections.'),
                project_path=str(job.scm_project_path), provider=providers.label_of(connection.provider),
                host=job.scm_host)
    return {'username': spec.clone_username if spec is not None else None,
            'ca_pem': (getattr(connection, 'ca_bundle_pem', None) or '').strip() or None,
            'uri': uri}


def _global_scm_token(scm_host, settings, ss):
    """Pick the right global SCM token based on the job's SCM host.

    Matches the host recorded on the job at enqueue time against:
    - the configured ``GITLAB_URL`` host,
    - well-known GitHub domains,
    - well-known Azure DevOps domains.
    """
    if not scm_host:
        return None

    from urllib.parse import urlparse

    scm_host_lower = scm_host.lower()

    # GitLab: compare against configured GITLAB_URL
    gitlab_url = str(settings._get('GITLAB_URL', '')).strip()
    if gitlab_url:
        gitlab_parsed = urlparse(gitlab_url if '//' in gitlab_url
                                 else f'https://{gitlab_url}')
        if gitlab_parsed.hostname and scm_host_lower == gitlab_parsed.hostname.lower():
            token = _clone_setting(ss, 'GITLAB_API_TOKEN')
            return token or None

    # GitHub
    if scm_host_lower in ('github.com', 'www.github.com'):
        token = _clone_setting(ss, 'GITHUB_API_TOKEN')
        return token or None

    # Azure DevOps
    if 'dev.azure.com' in scm_host_lower or 'visualstudio.com' in scm_host_lower:
        token = _clone_setting(ss, 'AZURE_DEVOPS_TOKEN')
        return token or None

    return None


def callback_base_url(settings=None, explicit=None):
    """Where runners post their reports.

    Required in production: a runner that cannot call back produces a job that
    looks hung, and guessing the URL from the request that queued the job would
    bake one pod's hostname into a Job that runs later, from another pod.
    """
    if explicit:
        return explicit.rstrip('/')
    settings = settings or ms.get_settings()
    value = str(settings._get('MANUAL_SCAN_CALLBACK_BASE_URL', '')).strip()
    if not value:
        raise ms.ManualScanConflict(
            N_('MANUAL_SCAN_CALLBACK_BASE_URL is not configured; runners have no address to deliver reports to.'))
    return value.rstrip('/')


def _configured_callback_base_url(settings, explicit=None):
    """`callback_base_url` without its refusal: the address when one is set, else None (the lease path, plan 4.2)."""
    try:
        return callback_base_url(settings, explicit=explicit)
    except ms.ManualScanError:
        return None


def configuration_issues(settings=None):
    """Non-secret, local configuration checks; no network calls or mutations."""
    settings = settings or ms.get_settings()
    issues = []
    if not settings.enabled:
        issues.append(gettext('Scanning is disabled. An administrator must enable Scans in Settings.'))
    direct_path = []
    for check in (callback_base_url, k8s.agent_image):
        try:
            check(settings)
        except ms.ManualScanError as exc:
            direct_path.append(exc.user_message())      # the scan pages' setup box only
    # RUNNER-01 part 1.5: the callback address and the runner image are the direct path's; in `runner` mode the pull
    # runners need neither, so their absence is no setup problem. The mode is read only when one is missing, so a
    # configured installation's pages read no setting more than before.
    if direct_path and settings.dispatch_mode != ms.DISPATCH_MODE_RUNNER:
        issues.extend(direct_path)
    return issues


def _fail(session, job, message, *, now):
    """Park a job as failed and hand back the lease.

    The lease exists to serialize the *dispatch attempt*; once the attempt is
    over, holding it would only stop the next pass from retrying the job until
    it expired.
    """
    # A dispatch failure is a task failure too. Leaving tasks pending makes a
    # dead-lettered job look as if a scanner is still waiting for a report.
    for task in job.tasks:
        if not ms.task_is_finished(task):
            task.status = ManualScanTask.STATUS_FAILED
            ms.set_error(task, message)
            task.finished_at = now
    ms.apply_transition(session, job, ms.FAILED, error=message, now=now)
    if not ms.retry_available(job):
        ms.apply_transition(session, job, ms.DEAD_LETTER, error=message, now=now)
    release_lease(session, job, now=now)
    session.commit()
    return str(message)


def _end_refused(session, job, refusal, *, now):
    """End a job a dispatch gate refuses for good (a DAST host no longer listed, a tokenless clone no longer allowed):
    every unfinished task and the job carry `refusal`, the job goes to dead letter, its Environment's slot is freed, its
    credentials revoked and its lease handed back, in one commit. Returns the reason text."""
    for task in job.tasks:
        if not ms.task_is_finished(task):
            task.status = ManualScanTask.STATUS_FAILED
            ms.set_error(task, refusal)
            task.finished_at = now
    ms.apply_transition(session, job, ms.FAILED, error=refusal, now=now)
    ms.apply_transition(session, job, ms.DEAD_LETTER, error=refusal, now=now)
    ms.release_active_slot(session, job.environment_id, job_id=job.id)
    ms.revoke_credentials(session, job, now=now)
    release_lease(session, job, now=now)
    session.commit()
    return str(refusal)


def _anonymous_clone_failed(job):
    from services import scan_diagnostics_service
    return scan_diagnostics_service.anonymous_clone_no_retry_errors(job) is not None


@dataclass
class PreparedDispatch:
    """A job `prepare_dispatch` won and made ready to run, before anything is submitted (RUNNER-01 part 1.3a).

    The claim is committed. The attempt increment, the lease fields, the `dispatching` transition, the Environment's
    slot (when it had to be inserted) and the task reset are pending in the session, NOT committed: the caller that
    runs the job commits them with its own first commit (the direct path: `_submit`'s intent commit) or rolls them
    back, in which case the lease keeps the job until it expires, as a crash at the same point would.

    The callback credential is not issued yet. It records the attempt, so it is issued once the attempt is final, by
    the caller, with `ms.issue_callback_credential(..., commit=False)` inside the transaction that commits the rest
    (`_submit` does exactly that); a credential issued earlier would outlive a caller that never runs the job.
    """
    job: ManualScanJob
    #: The attempt this run is (already incremented on `job`; every task carries it too).
    attempt: int
    #: The job's tasks after the reset, in the order `job.tasks` lists them.
    tasks: list
    #: Where the runner delivers its reports (`callback_base_url`). Without a Kubernetes client (the lease path) None
    #: when MANUAL_SCAN_CALLBACK_BASE_URL is unset: a pull runner delivers to its own configured address.
    callback_base_url: object
    #: The clone credential read at the gate (None for a DAST job, which clones nothing) and its scheme (None = basic).
    #: A secret: kept out of the repr, so logging the object never prints it.
    clone_token: object = field(repr=False)
    clone_auth_scheme: object
    #: The result dict so far (`dispatched` False); the caller completes it, as `_submit` does.
    result: dict


def prepare_dispatch(session, job, *, settings=None, now=None, owner=None, base_url=None,
                     clone_token=None, clone_auth_scheme=None, k8s_client=None):
    """Everything `dispatch_job` does before it submits: the gates, the claim, the attempt, the slot and the task reset.

    Returns a result dict when the dispatch ends here (a refusal, with the same reason, side effects and commits as
    `dispatch_job`; or, on the direct path only, the adoption of an earlier attempt's Job), otherwise a
    `PreparedDispatch`. The runner namespace is not checked here: it is a Kubernetes setting, and `dispatch_job`
    checks it before calling this, at the place it always had.

    `k8s_client` is the direct path's Kubernetes client. With one, the two steps that ask Kubernetes run at their
    places: the API access check (after the concurrency limit) and the search for the Job an earlier attempt may have
    created (right after the claim). Without one (a caller that hands the job to a runner) neither runs and this
    function makes no Kubernetes call at all. Unlike `dispatch_job`, None here never means "the default client".

    The callback address is the third direct-path check (RUNNER-01 plan 4.2 step 5): with a client an unset
    MANUAL_SCAN_CALLBACK_BASE_URL fails the job as it always did; without one it refuses nothing (a runner delivers to
    its own configured address) and `callback_base_url` is the setting's value or None.
    """
    settings = settings or ms.get_settings()
    now = now or ms._now()
    result = {'job_id': job.id, 'dispatched': False, 'reason': None}

    if not settings.enabled:
        result['reason'] = 'manual scanning is disabled'
        return result
    if job.status not in (ms.QUEUED, ms.FAILED):
        result['reason'] = f'job is {job.status}'
        return result
    if job.cancel_requested_at is not None:
        result['reason'] = 'cancel requested'
        return result
    if ms.dead_letter_refused_login(session, job, now=now):
        # DAST-20-D-F2: a job parked by a refused scan login (before this rule, or by a path that did not apply it)
        # is not retried: it ends here (the transition frees the Environment's slot and revokes the credential).
        release_lease(session, job, now=now)
        session.commit()
        if job.kind == ms.JOB_KIND_DAST:
            result['reason'] = 'the scan login was refused; not retried'
        elif ms.clone_is_anonymous(job) and _anonymous_clone_failed(job):
            # MS-PUBLIC-01: a tokenless clone that failed is not retried either.
            result['reason'] = 'the repository could not be cloned without a token; not retried'
        else:
            result['reason'] = 'the image was not found in its registry; not retried'
        return result
    from services.project_policy_service import ProjectPolicyService
    verdict = ProjectPolicyService.evaluate_project_id(session, job.project_id)
    if verdict.is_excluded:
        message = LocalizedError(N_("Dispatch rejected: project '%(project)s' is excluded by policy (%(reason)s)."),
                                 project=verdict.project_name, reason=verdict.reason_code)
        ms.apply_transition(session, job, ms.DEAD_LETTER, error=message, now=now)
        ms.release_active_slot(session, job.environment_id, job_id=job.id)
        ms.revoke_credentials(session, job, now=now)
        release_lease(session, job, now=now)
        session.commit()
        result['reason'] = str(message)
        return result
    if active_runner_count(session, exclude_job_id=job.id) >= settings.max_concurrent_jobs:
        # A queue limit, not a failure: the job stays queued for the next sweep.
        result['reason'] = 'concurrency limit reached'
        return result
    if k8s_client is not None and not k8s_client.available():
        result['reason'] = 'no Kubernetes API access from this process'
        return result

    dast = k8s.is_dast_job(job)
    # MS-PUBLIC-01: a job that froze a tokenless clone gets no credential of any kind, whatever the caller passed: the
    # credential order (`CLONE_TOKEN_PROJECT_*`, `CLONE_TOKEN_PRODUCT_*`, a connection, `MANUAL_SCAN_CLONE_TOKEN`) is not
    # read at all, since the overrides answer whatever the host is and would otherwise send a token to a host the
    # installation has no connection for. One gate, here, for both paths (`dispatch_job` and the runner's lease).
    anonymous = not dast and ms.clone_is_anonymous(job)
    if dast:
        # DAST-20-B: no repository, so no clone credential. The host list is asked once more for the frozen target (a
        # row removed or disabled since the queue fails the job: one rule at queue, one at dispatch).
        from services import dast_scan_service
        refusal = dast_scan_service.recheck_at_dispatch(session, job)
        if refusal is not None:
            # Not a passing fault a retry would cure: the job ends now (dead letter) and frees the Environment's slot,
            # as a policy exclusion does; a new run is asked for once the host is listed again.
            result['reason'] = _end_refused(session, job, refusal, now=now)
            return result
    elif anonymous:
        clone_token, clone_auth_scheme = None, None
        # The switch and the host list are asked once more (plan 3.2): a job queued before the switch was turned off
        # ends here with a fixed sentence, as a DAST host removed from its list does.
        refusal = ms.anonymous_clone_refusal(job, settings)
        if refusal is not None:
            result['reason'] = _end_refused(session, job, refusal, now=now)
            return result
    elif clone_token is None:
        try:
            clone_token, clone_auth_scheme = clone_credential_and_scheme(session, job, settings)
        except CloneCredentialError as exc:
            result['reason'] = _fail(session, job, exc, now=now)
            return result
    if clone_token is None and not dast and not anonymous:
        result['reason'] = _fail(
            session, job,
            LocalizedError(N_('No clone credential found. Checked: project override, product override, global SCM '
                              'token (by host), MANUAL_SCAN_CLONE_TOKEN. Configure a token in project/product '
                              'settings or in System Settings for the matching SCM provider.')), now=now)
        return result

    if k8s_client is not None:
        # The direct path: a Job that cannot deliver its reports must not be created (`callback_base_url`).
        try:
            url = callback_base_url(settings, explicit=base_url)
        except ms.ManualScanError as exc:
            result['reason'] = _fail(session, job, exc, now=now)
            return result
    else:
        # RUNNER-01 plan 4.2 step 5: a runner delivers to the address of its own configuration (plan 9.6), so an unset
        # MANUAL_SCAN_CALLBACK_BASE_URL refuses nothing here; the address is passed on when it is set (None otherwise).
        url = _configured_callback_base_url(settings, explicit=base_url)

    if not claim_job_for_dispatch(session, job, settings=settings, now=now, owner=owner):
        result['reason'] = 'lease held by another worker'
        return result

    # A previous attempt may have reached the API server without its response
    # reaching us. The Job name is deterministic, so before spending a new
    # attempt we look for the Job that attempt may already have created: a
    # second scan of the same Environment is worse than an adopted one.
    if k8s_client is not None:
        adopted = _adopt_existing_job(session, job, client=k8s_client, settings=settings,
                                      now=now, result=result)
        if adopted is not None:
            return adopted

    # From here the job is leased to this worker: everything below must either
    # finish the dispatch or leave a state reconcile can act on.
    job.attempt += 1
    job.lease_owner = owner or lease_owner_id()
    job.lease_expires_at = _lease_deadline(settings, now)
    if not ms.advance_to(session, job, ms.DISPATCHING, now=now):
        result['reason'] = f'could not move job from {job.status} to dispatching'
        return result

    if not ms.reserve_active_slot(session, job.environment_id, job_id=job.id,
                                  generation=job.generation):
        # The Environment's slot belongs to somebody else: this retry cannot
        # proceed, and saying so beats running two scans at once.
        ms.apply_transition(session, job, ms.DEAD_LETTER, now=now,
                            error=LocalizedError(N_('The active slot for this Environment was taken by another job '
                                                    'before this retry could start.')))
        session.commit()
        result['reason'] = 'active slot unavailable'
        return result

    for task in job.tasks:
        task.attempt = job.attempt
        if task.status in (ManualScanTask.STATUS_PENDING, ManualScanTask.STATUS_FAILED,
                           ManualScanTask.STATUS_TIMED_OUT):
            task.status = ManualScanTask.STATUS_PENDING
            task.error = task.error_i18n = None
            task.maven_missing_parents = None
            task.dast_auth = None
            task.finished_at = None

    return PreparedDispatch(job=job, attempt=job.attempt, tasks=list(job.tasks), callback_base_url=url,
                            clone_token=clone_token, clone_auth_scheme=clone_auth_scheme, result=result)


def dispatch_job(session, job, *, settings=None, k8s_client=None, base_url=None,
                 now=None, owner=None, clone_token=None, clone_auth_scheme=None):
    """Dispatch one queued (or retryable) job. Returns a result dict.

    Refusals are explicit and never silent: the caller gets a reason and the job
    stays in a state a person can see. A `clone_token` the caller gives is sent
    with `clone_auth_scheme` (basic when None); otherwise both come from
    `clone_credential_and_scheme`.

    The direct path: the runner namespace gate, `prepare_dispatch` with this
    process's Kubernetes client, then `_submit` (RUNNER-01 part 1.3a).
    """
    settings = settings or ms.get_settings()
    now = now or ms._now()
    client = k8s_client or k8s.default_client(settings)
    result = {'job_id': job.id, 'dispatched': False, 'reason': None}

    # The switch wins over the namespace, as it always did: with scanning off, `prepare_dispatch` gives the
    # "disabled" refusal; only with it on does an unset namespace refuse here.
    if settings.enabled and settings.dispatch_mode != ms.DISPATCH_MODE_DIRECT:
        # RUNNER-01 plan 5.2: in `runner` mode the runners take the scans (`runner_lease_service.request_job`); this
        # path, inline or from the sweep, creates no Job and asks Kubernetes nothing. The job stays queued.
        result['reason'] = 'scans are handed to runners'
        return result
    if settings.enabled and not settings.namespace:
        # OSS-01 P4h: no runner namespace, no Secret, no Job, no API call; the job stays queued and the
        # readiness row `namespace` tells an administrator what to set.
        result['reason'] = 'the runner namespace is not configured'
        return result

    prepared = prepare_dispatch(session, job, settings=settings, now=now, owner=owner, base_url=base_url,
                                clone_token=clone_token, clone_auth_scheme=clone_auth_scheme, k8s_client=client)
    if isinstance(prepared, dict):
        return prepared
    return _submit(session, prepared.job, settings=settings, client=client, url=prepared.callback_base_url,
                   now=now, result=prepared.result, clone_token=prepared.clone_token,
                   clone_auth_scheme=prepared.clone_auth_scheme)


def _adopt_existing_job(session, job, *, client, settings, now, result):
    """Adopt the Job an earlier attempt of the SAME attempt number created.

    Returns a result dict when there was one to adopt, or None to carry on with
    a fresh attempt. A submitted-at timestamp means the submit was acknowledged,
    so there is nothing to look for; an unknown outcome is exactly the case this
    exists for.
    """
    if not job.k8s_job_name or job.k8s_submitted_at is not None:
        return None
    namespace = job.k8s_namespace or settings.namespace
    try:
        existing = client.get_job(job.k8s_job_name, namespace=namespace)
    except k8s.K8sError as exc:
        logger.warning('Manual scan job %s: could not check for an existing Job: %s',
                       job.id, exc)
        return None
    phase = k8s.job_phase(existing) if existing is not None else 'gone'
    if existing is None or phase in ('gone', 'failed'):
        return None

    if not ms.advance_to(session, job, ms.DISPATCHING, now=now):
        result['reason'] = f'could not move job from {job.status} to dispatching'
        return result
    if not ms.reserve_active_slot(session, job.environment_id, job_id=job.id,
                                  generation=job.generation):
        ms.apply_transition(session, job, ms.DEAD_LETTER, now=now,
                            error=LocalizedError(N_('The active slot for this Environment was taken while adopting an'
                                                    ' earlier attempt.')))
        session.commit()
        result['reason'] = 'active slot unavailable'
        return result
    job.k8s_submitted_at = now
    job.updated_at = now
    session.commit()
    result.update({'dispatched': True, 'adopted': True,
                   'k8s_job_name': job.k8s_job_name, 'reason': None})
    logger.info('Manual scan job %s: adopted the existing Job %s from an earlier '
                'attempt instead of starting a second run.', job.id, job.k8s_job_name)
    return result


def _build_sandbox_for(job, settings):
    """Manual scan 07-2: the job's build sandbox plan (`k8s.job_sandbox_plan`, from the frozen snapshot) and the data
    of the attempt's registry Secret, or (None, None) without a sandbox; (plan, None) when no profile needs a
    credential.

    The frozen Maven profile must still exist and be enabled; its credential is read from its secret setting now, and
    goes only into the Secret: never into an argument, an environment value, the snapshot, a log line or a sentence.
    MS-07N: likewise every frozen NuGet profile (its id, its feed and its authentication type unchanged), whose
    credential goes into the same Secret as `nuget-<id>-secret` (and `nuget-<id>-username`).
    `ManualScanConflict` (the job fails) when a profile is gone or changed, or its credential is no longer set."""
    tasks = list(job.tasks)
    if not any(task.scanner in ('Dependency-Check', 'Trivy') for task in tasks):
        return None, None
    sandbox = k8s.job_sandbox_plan(job, tasks, settings, attempt=job.attempt)
    if sandbox is None:
        return None, None
    data = {}
    if sandbox['profile']:
        if ms.live_build_registry(sandbox['profile']) is None:
            raise ms.ManualScanConflict(
                N_('The Maven registry profile %(name)s this scan was queued with is gone or disabled; queue the scan '
                   'again.'), name=sandbox['profile'])
        if sandbox['auth_type'] != 'none':
            credential = ms.scan_credential(settings, sandbox['secret_setting_key'])     # SEC-24: unreadable refuses
            if not credential.strip():
                raise ms.ManualScanConflict(
                    N_('The credential of the Maven registry profile %(name)s is no longer set; set it under Package '
                       'Registries and queue the scan again.'), name=sandbox['profile'])
            data.update(k8s.build_registry_secret_data(sandbox, credential))
    nuget = sandbox.get('nuget')
    if nuget:
        credentials = {}
        for source in nuget['sources']:
            live = ms.live_nuget_registry(source['id'])
            if (live is None or ms.nuget_feed_key(live.get('base_url')) != ms.nuget_feed_key(source['url'])
                    or str(live.get('auth_type') or 'none') != source['auth_type']):
                raise ms.ManualScanConflict(
                    N_('The NuGet registry profile %(name)s this scan was queued with is gone, disabled or changed; '
                       'queue the scan again.'), name=source['name'])
            if source['auth_type'] == 'basic':
                credential = ms.scan_credential(settings, source['secret_setting_key'])
                if not credential.strip():
                    raise ms.ManualScanConflict(
                        N_('The credential of the NuGet registry profile %(name)s is no longer set; set it under '
                           'Package Registries and queue the scan again.'), name=source['name'])
                credentials[source['id']] = credential
        data.update(k8s.nuget_secret_data(nuget, credentials))
    if not sandbox['secret_name']:
        return sandbox, None
    return sandbox, data


def _image_registry_for(job, settings):
    """MS-07C: the image scan's registry login for this attempt: (plan, Secret data), or (None, None) when the scan froze
    no `oci` profile. The plan comes from the frozen snapshot (`k8s.image_registry_plan`).

    The frozen profile must still exist, be enabled, be the same profile (its id) and still name the host the image names;
    otherwise its credential could go to another registry. Its credential is read from its secret setting now and goes
    only into the attempt's Secret: never into an argument, an environment value, the snapshot, a log line or a sentence.
    `ManualScanConflict` (the job fails) when the profile is gone, changed, no longer usable or its credential is unset."""
    if not any(task.scanner == 'Trivy Image' for task in job.tasks):
        return None, None
    plan = k8s.image_registry_plan(job, attempt=job.attempt)
    if plan is None:
        return None, None
    live = ms.live_image_registry(plan['profile'])
    if (live is None or live['id'] != plan['profile_id']
            or ms.profile_registry_host(live['base_url']) != ms.normalize_registry_host(plan['host'])):
        raise ms.ManualScanConflict(
            N_('The image registry profile %(name)s this scan was queued with is gone, disabled or changed; queue the '
               'scan again.'), name=plan['profile'])
    if not ms.image_registry_usable_now(live, project_id=getattr(job, 'project_id', None)):
        # MS-07C-SEL: the profile is still there, but no longer open to this scan's Project (its Products and
        # Projects changed since the scan was queued, or it was made bound-only).
        raise ms.ManualScanConflict(ms.IMAGE_REGISTRY_NOT_FOR_PROJECT, name=plan['profile'])
    refusal = ms.image_registry_refusal(live)
    if refusal is not None:
        raise refusal
    credential = ms.scan_credential(settings, live['secret_setting_key'])           # SEC-24: unreadable refuses
    if not credential.strip():
        raise ms.ManualScanConflict(
            N_('The credential of the image registry profile %(name)s is no longer set; set it under Package '
               'Registries and queue the scan again.'), name=plan['profile'])
    return plan, k8s.image_registry_secret_data(live, plan['host'], credential)


def _registry_ca_for(job, sandbox, image_registry):
    """REG-CA-01 part 2: the attempt's registry CA Secret: (name, data), or (None, None) when no profile the Job uses has a
    CA (then the Job has no CA volume at all). The profiles are the ones the scan froze: the Maven profile and the NuGet
    feeds of the build sandbox, and the `oci` profile of the image scan. Their PEM is read now, from the profiles, never from
    the snapshot, and every certificate is written once however many profiles hold it. The text goes only into the Secret:
    never into the manifest, the snapshot, a log line, an audit row or a sentence.
    `ManualScanConflict` (the job fails) when a profile's text holds no certificate."""
    ids = []
    if sandbox is not None:
        frozen = k8s.frozen_build_registry(job, None) if sandbox.get('profile') else None
        ids.append((frozen or {}).get('id'))
        ids.extend(source.get('id') for source in (sandbox.get('nuget') or {}).get('sources') or [])
    if image_registry is not None:
        ids.append(image_registry.get('profile_id'))
    found = ms.live_registry_ca_pems(ids)
    for _profile_id, name, pem in found:
        if not k8s.registry_ca_certificates(pem):
            raise ms.ManualScanConflict(
                N_('The CA of the registry profile %(name)s holds no certificate; fix it under Package Registries and '
                   'queue the scan again.'), name=name)
    data = k8s.registry_ca_secret_data([pem for _profile_id, _name, pem in found])
    if data is None:
        return None, None
    return k8s.registry_ca_secret_name(job.id, job.attempt), data


def record_runtime_images(job, scanner_images):
    """Record on each task, and in the snapshot's `images`, the pinned image its scanner step runs in this attempt.

    `scanner_images` is `{container (step) name: "<reference>@sha256:<digest>"}`: the direct path reads it off the Job
    manifest it submits (`_submit`), a pull runner reports it in its state report (RUNNER-01 plan 4.4, `images`). A
    value without `@` is ignored. No commit.

    The snapshot's `images` named the scanner catalog's own images at enqueue (`settings.image_for`, e.g.
    semgrep/semgrep:<tag>), which is not what runs either. It now names the runner image and digest this attempt
    dispatches, per scanner; the catalog value moves to `catalog_image`/`catalog_digest`, and the keys an older
    reader looks for (`image`, `digest`, `report_kinds`) keep their place."""
    images = dict((job.config_snapshot or {}).get('images') or {})
    for task in job.tasks:
        container_name = k8s.SCANNER_CONTAINER_NAMES.get(
            task.scanner, f'scanner-{k8s._slug(task.scanner)}')
        runtime_image = scanner_images.get(container_name)
        if runtime_image and '@' in runtime_image:
            task.image, task.image_digest = runtime_image.rsplit('@', 1)
            entry = dict(images.get(task.scanner) or {})
            if 'catalog_image' not in entry and entry.get('image') and entry.get('image') != task.image:
                entry['catalog_image'] = entry.get('image')
                entry['catalog_digest'] = entry.get('digest')
            entry.update({'image': task.image, 'digest': task.image_digest,
                          'container': container_name, 'attempt': job.attempt})
            images[task.scanner] = entry
    job.config_snapshot = dict(job.config_snapshot or {}, images=images)


def _submit(session, job, *, settings, client, url, now, result, clone_token, clone_auth_scheme=None):
    """Build, validate and submit the manifest for the job's current attempt."""
    namespace = job.k8s_namespace or settings.namespace
    job.k8s_namespace = namespace
    job.k8s_job_name = k8s.job_name(job.id, job.attempt)
    callback_secret = k8s.callback_secret_name(job.id, job.attempt)
    clone_secret_name = k8s.clone_secret_name(job.id, job.attempt)

    _, raw_token = ms.issue_callback_credential(session, job, settings=settings,
                                                now=now, commit=False)
    dast = k8s.is_dast_job(job)
    try:
        # DAST-20-B: a DAST job clones nothing (no clone options, no clone Secret) and runs ZAP from its own image.
        clone = {'username': None, 'ca_pem': None, 'uri': None} if dast else clone_options(job)
        if dast:
            # Refused here first when it is not pinned, as before part 4.2a (the plan carries the reference).
            k8s.zap_image(settings)
        # Manual scan 07-2: the build sandbox (Dependency-Check only) and its registry credential, read now.
        sandbox, registry_data = _build_sandbox_for(job, settings)
        # MS-07C: the image scan's registry login (Trivy Image with a frozen `oci` profile only), read now.
        image_registry, image_registry_data = _image_registry_for(job, settings)
        # REG-CA-01 part 2: the CA certificates of the registry profiles those two use (none: no Secret, no mount).
        registry_ca_secret, registry_ca_data = _registry_ca_for(job, sandbox, image_registry)
        # DAST-20-D: the scan login of a DAST job that froze one: the row and its secret read now (gone, off, another
        # host or no secret: the job fails with a sentence); the secret goes only into the attempt's Secret.
        dast_login_data = None
        if dast:
            from services import dast_login_service
            dast_login_data = dast_login_service.dispatch_material(session, job)
        dast_login = k8s.dast_login_plan(job, job.attempt) if dast_login_data is not None else None
        # DAST-20-E: the repository OpenAPI document of an API scan, frozen on the job when it was queued, goes into the
        # attempt's ConfigMap (mounted into scanner-zap only). A job without it cannot run that scan.
        dast_spec, dast_spec_data = _dast_spec_for(job) if dast else (None, None)
        # RUNNER-01 part 4.2a: the Job's two plain values, kept for the admission check below (one derivation of the
        # names the Job is rendered from and checked against; `build_job_manifest` renders the same two values).
        plan, cluster = k8s.job_manifest_inputs(
            job, list(job.tasks),
            callback_base_url=url,
            callback_secret=callback_secret,
            clone_secret=clone_secret_name,
            settings=settings,
            attempt=job.attempt,
            clone_username=clone['username'],
            clone_ca=bool(clone['ca_pem']),
            proxy_env=k8s.proxy_environment(),
            clone_auth_scheme=clone_auth_scheme,
            clone_uri=clone['uri'],
            registry_ca_secret=registry_ca_secret,
        )
        manifest = k8s.render_job_manifest(plan, cluster)
    except ms.ManualScanError as exc:
        result['reason'] = _fail(session, job, exc, now=now)
        return result

    # RUNNER-01 part 4.2a: the names the check needs (the frozen feed login, the build and ZAP images, the attempt's
    # Secrets and ConfigMap) are the ones the Job was rendered from, as the Kubernetes runner checks its own Job.
    violations = k8s.admission_violations_for(manifest, plan, cluster)
    if violations:
        # Fail closed: the cluster would reject the pod spec anyway, and a
        # rejected spec would look like an infrastructure problem rather than
        # a manifest this service got wrong.
        result['reason'] = _fail(
            session, job,
            LocalizedError(N_('The scan Job was not submitted: its manifest breaks the runner security rules (%(violations)s).'),
                           violations='; '.join(violations)),
            now=now)
        return result

    # Record what the pod will actually execute, not the scanner catalog tag
    # captured at enqueue time. The runner image contains the adapter and
    # scanner binary, so task provenance must name this pinned runtime image.
    pod_spec = manifest['spec']['template']['spec']
    scanner_images = {
        container.get('name'): container.get('image')
        for container in (pod_spec.get('initContainers') or [])
        if str(container.get('name') or '').startswith('scanner-')
    }
    record_runtime_images(job, scanner_images)
    if sandbox and sandbox['secret_name']:
        # The Secret's NAME, for the cleanup of this attempt; never its value.
        job.config_snapshot['build_registry_secret'] = sandbox['secret_name']
    if image_registry:
        # MS-07C: likewise the NAME of the image registry Secret, for the cleanup of this attempt.
        job.config_snapshot['image_registry_secret'] = image_registry['secret_name']
        job.config_snapshot.pop(IMAGE_SECRET_DELETED_KEY, None)
    if registry_ca_secret:
        # REG-CA-01: likewise the NAME of the registry CA Secret, for the cleanup of every attempt (an earlier attempt's
        # name stays derivable: a retry without a CA does not clear it).
        job.config_snapshot['registry_ca_secret'] = registry_ca_secret
    if dast_login:
        # DAST-20-D: likewise the NAME of the scan login Secret, for its cleanup (earlier attempts' names are derived).
        job.config_snapshot[DAST_LOGIN_SECRET_KEY] = dast_login['secret_name']
        job.config_snapshot.pop(DAST_LOGIN_SECRET_DELETED_KEY, None)
    if dast_spec:
        # DAST-20-E: likewise the NAME of the API document ConfigMap, for its cleanup (earlier attempts' names derived).
        job.config_snapshot[DAST_SPEC_CONFIG_MAP_KEY] = dast_spec['config_map']
        job.config_snapshot.pop(DAST_SPEC_CONFIG_MAP_DELETED_KEY, None)
    flag_modified(job, 'config_snapshot')

    # Persist the intent BEFORE submitting. The attempt, the deterministic Job
    # name and the credential are all knowable now, so a crash between here and
    # the submit leaves something reconcile can adopt instead of an
    # unattributed Job running in the cluster that nothing tracks.
    session.commit()

    labels = k8s.job_labels(job.id, job.attempt)
    try:
        if not dast:
            client.apply_secret(clone_secret_name,
                                k8s.clone_secret_data(clone_token, ca_pem=clone['ca_pem']),
                                namespace=namespace, labels=labels)
        client.apply_secret(callback_secret, {'token': raw_token},
                            namespace=namespace, labels=labels)
        if registry_data is not None:
            client.apply_secret(sandbox['secret_name'], registry_data, namespace=namespace, labels=labels)
        if image_registry_data is not None:
            client.apply_secret(image_registry['secret_name'], image_registry_data, namespace=namespace,
                                labels=labels, secret_type=k8s.IMAGE_REGISTRY_SECRET_TYPE)
        if registry_ca_data is not None:
            client.apply_secret(registry_ca_secret, registry_ca_data, namespace=namespace, labels=labels)
        if dast_login_data is not None:
            client.apply_secret(dast_login['secret_name'], dast_login_data, namespace=namespace, labels=labels)
        if dast_spec_data is not None:
            client.apply_config_map(dast_spec['config_map'], dast_spec_data, namespace=namespace, labels=labels)
        _, adopted = client.create_job(manifest)
    except k8s.K8sError as exc:
        # SEC-10: the API's own text names namespaces, service accounts and the API host; it stays in the log.
        reference = log_internal_error(f'MANUAL_SCAN_SUBMIT job={job.id}', exc)
        if exc.status:
            message = LocalizedError(N_('Kubernetes submit failed (HTTP %(status)s) (reference %(reference)s).'),
                                     status=exc.status, reference=reference)
        else:
            message = LocalizedError(N_('Kubernetes submit failed (reference %(reference)s).'), reference=reference)
        result['reason'] = _fail(session, job, message, now=now)
        if image_registry is not None:
            # The Job was not created: the login Secret written a moment ago has no pod to serve (a retry writes it again).
            delete_image_registry_secrets(session, job, client=client, settings=settings, force=True)
        if dast_login is not None:
            # DAST-20-D: likewise the scan login Secret.
            delete_dast_login_secrets(session, job, client=client, settings=settings, force=True)
        if dast_spec is not None:
            # DAST-20-E: likewise the API document ConfigMap.
            delete_dast_spec_config_maps(session, job, client=client, settings=settings, force=True)
        return result

    job.k8s_submitted_at = now
    job.updated_at = now
    session.commit()

    result.update({'dispatched': True, 'adopted': adopted,
                   'k8s_job_name': job.k8s_job_name, 'reason': None})
    logger.info('Manual scan job %s dispatched as %s%s', job.id, job.k8s_job_name,
                ' (adopted existing Job)' if adopted else '')
    return result


# ---------------------------------------------------------------------------
# Reconcile
# ---------------------------------------------------------------------------
def _claim_reconcile_slot(session, now, interval_seconds, job_name=RECONCILE_JOB_NAME):
    """Atomic per-sweep claim, so multi-worker gunicorn runs one sweep.

    The established pattern: a conditional UPDATE whose `rowcount` decides the
    race, falling back to an INSERT caught against IntegrityError. The slot is
    time-based rather than date-based because this sweep runs every couple of
    minutes, and a daily claim would let exactly one sweep a day happen. The
    shared time-window claim ends the window a little early, so an on-time tick
    is never pushed to the next one (OPS-02 R8).
    """
    from services.job_claim_service import claim_time_window
    return claim_time_window(session, job_name, int(interval_seconds), now=now)


def release_orphan_slots(session, *, now=None, limit=RECONCILE_BATCH_SIZE):
    """Free slots whose job is gone or no longer active.

    A slot is the only thing standing between a person and a new scan, so one
    that outlives its job is not a cosmetic problem. The guard is the job id:
    a slot whose job is still active is left alone.
    """
    from models.manual_scan import ManualScanActiveSlot

    now = now or ms._now()
    slots = (session.query(ManualScanActiveSlot)
             .order_by(ManualScanActiveSlot.environment_id.asc())
             .limit(limit)
             .all())
    released = 0
    for slot in slots:
        job = session.get(ManualScanJob, slot.job_id) if slot.job_id else None
        if job is None or not job.is_active:
            session.delete(slot)
            released += 1
    if released:
        session.commit()
    return released


def _finish_unfinished_tasks(job, status, message, *, now):
    for task in job.tasks:
        if not ms.task_is_finished(task):
            task.status = status
            ms.set_error(task, message)
            task.finished_at = now


def _recover_missing_receipts(session, job, *, now):
    """Look for an import whose receipt was never written.

    The import commits inside its own transaction; the receipt is written
    afterwards. A crash in between leaves a delivered scan with no receipt,
    which would otherwise be counted as a missing report. Called before any
    "the report never arrived" decision, so the recovery is what makes that
    decision safe.
    """
    from services import manual_scan_callback_service as callback_service

    recovered = 0
    for task in job.tasks:
        if ms.task_is_finished(task):
            continue
        try:
            if callback_service.recover_missing_receipt(session, job, task, now=now):
                recovered += 1
        except Exception:
            logger.warning('Manual scan job %s: receipt recovery failed for task %s',
                           job.id, task.id, exc_info=True)
    if recovered:
        session.commit()
        # RUNNER-01 F11: the commit expired the job, so the caller's next write would load it while its tasks are
        # already marked, and flush the tasks before the job: the report callback's old, inverted order. The rest of
        # the reconciliation takes the job row first again (`ms.lock_job_row`), as every other writer of a job does.
        ms.lock_job_row(session, job)
    return recovered


def cleanup_job_resources(session, job, *, client=None, settings=None, now=None):
    """Delete the Secrets of every attempt of the job. Best effort, and never the DB rows.

    Returns the names whose delete was acknowledged (a 404 counts: the Secret is gone either way). Callers run it
    only for a terminal job; `cleanup_expired_terminal_secrets` additionally waits for the callback credentials to be
    revoked or expired.

    The Kubernetes objects are provably dead once the job is terminal; a Secret
    left behind is a live credential in the cluster, which is the one thing this
    feature must not leave lying around.
    """
    settings = settings or ms.get_settings()
    now = now or ms._now()
    if job.resources_cleaned_at is None and ms.runner_attempt(job) and not job.k8s_job_name:
        # RUNNER-01: a job only pull runners ran left nothing in a cluster (the runner deletes what its executor made);
        # nothing to ask, nothing to delete. Its log is already in the archive (the trace call wrote it).
        job.resources_cleaned_at = now
        session.commit()
        return []
    client = client or k8s.default_client(settings)
    if job.resources_cleaned_at is not None:
        return []
    namespace = job.k8s_namespace or settings.namespace
    attempt = job.attempt or 1

    # Archive the runner output before the Secrets go, for two reasons. The
    # pod outlives this call only until its TTL, and the log masking needs the
    # clone credential that the very next loop deletes. Until this call
    # existed, logs were only ever archived when somebody opened the log view,
    # so an unattended run -- especially a failed one nobody watched live --
    # kept nothing at all. Best effort: a capture failure must never stop a
    # live credential from being removed.
    try:
        from services.scan_log_service import capture_job_logs
        captured = capture_job_logs(session, job, attempt=attempt,
                                    settings=settings, client=client)
        if captured:
            logger.info('Manual scan job %s: archived %s container log(s) before cleanup',
                        job.id, captured)
    except Exception:
        logger.warning('Manual scan job %s: log capture before cleanup failed',
                       job.id, exc_info=True)

    cleaned = []
    complete = True
    # Every attempt wrote its own clone and callback Secrets (`mscan-clone-<job>-<attempt>`, `mscan-callback-<job>-<attempt>`),
    # and a retry is routine, so the earlier attempts' copies of both credentials go too. The names are deterministic and
    # derived from this job's own id and attempt counter, so nothing outside the job can be named (MS07-F2).
    names = []
    for number in range(1, attempt + 1):
        names.append(k8s.callback_secret_name(job.id, number))
        names.append(k8s.clone_secret_name(job.id, number))
    # Manual scan 07-2: the build sandbox's registry Secret, when the attempt wrote one (its name is in the snapshot).
    # Same rule (MS07-06): `_submit` records only the last attempt's name, the earlier ones are derived.
    if (job.config_snapshot or {}).get('build_registry_secret'):
        names.extend(k8s.build_registry_secret_name(job.id, number) for number in range(1, attempt + 1))
    # MS-07C: the image scan's registry Secret, when the attempt wrote one; same derivation for the earlier attempts.
    if (job.config_snapshot or {}).get('image_registry_secret'):
        names.extend(k8s.image_registry_secret_name(job.id, number) for number in range(1, attempt + 1))
    # REG-CA-01: the registry CA Secret, when an attempt wrote one; same derivation for the earlier attempts.
    if (job.config_snapshot or {}).get('registry_ca_secret'):
        names.extend(k8s.registry_ca_secret_name(job.id, number) for number in range(1, attempt + 1))
    # DAST-20-D: the scan login Secret, when an attempt wrote one; same derivation for the earlier attempts.
    if (job.config_snapshot or {}).get(DAST_LOGIN_SECRET_KEY):
        names.extend(k8s.dast_login_secret_name(job.id, number) for number in range(1, attempt + 1))
    if (job.config_snapshot or {}).get(DAST_SPEC_CONFIG_MAP_KEY):
        # DAST-20-E: the API document ConfigMaps (not a credential, but nothing outside the job reads them).
        for number in range(1, attempt + 1):
            name = k8s.dast_spec_config_map_name(job.id, number)
            try:
                if not client.delete_config_map(name, namespace=namespace):
                    complete = False
            except Exception as exc:
                complete = False
                logger.warning('Manual scan job %s: cleanup of %s failed: %s', job.id, name, exc)
    for name in names:
        try:
            if client.delete_secret(name, namespace=namespace):
                cleaned.append(name)
            else:
                complete = False
        except Exception as exc:
            complete = False
            logger.warning('Manual scan job %s: cleanup of %s failed: %s',
                           job.id, name, exc)
    if complete:
        job.resources_cleaned_at = now
        session.commit()
    return cleaned


def _observe_stage_timeline(job, client, job_object):
    """SCAN-DETAIL-01: while the pod exists, keep the job's per-container timing (`stage_timeline`) current. One pod
    read per active job per sweep; best effort, and the caller's commit stores it."""
    from services.scan_log_service import observe_stage_timeline
    observe_stage_timeline(job, client=client, job_object=job_object)


def runner_lease_live(job, now):
    """Whether the runner's lease on `job` still stands at `now` (RUNNER-01 plan 4.6): `lease_expires_at` not passed,
    or this process started less than `RUNNER_LEASE_SECONDS` ago (the grace after a dashboard restart)."""
    from services.runner_lease_service import RUNNER_LEASE_SECONDS
    expires = ms.as_utc(job.lease_expires_at)
    if expires is not None and expires >= now:
        return True
    return now < PROCESS_STARTED_AT + timedelta(seconds=RUNNER_LEASE_SECONDS)


def runner_phase(job, now):
    """The phase of a job a pull runner holds (RUNNER-01 plan 4.7), in `k8s.job_phase`'s words where one fits:

    - `complete`: the runner reported `success`;
    - `failed`: it reported `failed` (or `cancelled` that nobody asked for), or its acknowledged lease ran out: the
      runner stopped reporting (plan 4.6 "a runner dying": the attempt is spent and a retry follows within budget);
    - `running` / `pending`: the lease stands and the runner said `running` / has not acknowledged yet;
    - `unacknowledged`: the lease was never acknowledged and ran out (the job answer was lost): no attempt is spent.
    """
    from services import runner_protocol as protocol
    state = job.runner_state
    if state == protocol.STATE_SUCCESS:
        return 'complete'
    if state in (protocol.STATE_FAILED, protocol.STATE_CANCELLED):
        return 'failed'
    if runner_lease_live(job, now):
        return 'running' if state == protocol.STATE_RUNNING else 'pending'
    return 'unacknowledged' if state == protocol.STATE_LEASED else 'failed'


def execution_phase(job, *, client, settings, now):
    """`(phase, job_object)`: where the job's current attempt is (RUNNER-01 plan 4.7). A Kubernetes Job's phase
    (`k8s.job_phase` of the Job read now; `k8s.K8sError` propagates) on the direct path; `runner_phase` for a job a
    runner holds, read from the database alone (no client is asked, `job_object` is None)."""
    if ms.runner_attempt(job):
        return runner_phase(job, now), None
    job_object = None
    if job.k8s_job_name:
        job_object = client.get_job(job.k8s_job_name, namespace=job.k8s_namespace or settings.namespace)
    return k8s.job_phase(job_object), job_object


def _runner_stop_confirmed(job, now):
    """A cancel of a runner job is over when the runner says it stopped (or ended anyway), or its lease ran out."""
    from services import runner_protocol as protocol
    if job.status in (ms.QUEUED, ms.FAILED):
        return True
    return job.runner_state in protocol.FINAL_STATES or not runner_lease_live(job, now)


def _reconcile_runner_waiting(session, job, *, settings, now):
    """A queued or parked job in `runner` mode (RUNNER-01 plan 4.6): it waits for a runner to ask. A parked job with
    no attempt left goes to dead letter (the direct sweep's rule, which `runner` mode does not run); a job that is
    still waiting when its deadline passes is timed out with a fixed sentence. A job under a claim is left alone."""
    from services import runner_lease_service as lease_service
    if settings.dispatch_mode != ms.DISPATCH_MODE_RUNNER:
        return 'awaiting-dispatch'
    held = ms.as_utc(job.lease_expires_at)
    if held is not None and held >= now:
        return 'awaiting-dispatch'
    if job.status == ms.FAILED and not ms.retry_available(job):
        ms.dead_letter_exhausted(session, job, now=now)
        release_lease(session, job, now=now)
        session.commit()
        return 'dead-letter'
    if not ms.expired_deadline(job, now=now):
        return 'awaiting-dispatch'
    message = LocalizedError(lease_service.RUNNER_QUEUE_EXPIRED if job.status == ms.QUEUED
                             else N_('The scan exceeded its deadline.'))
    _finish_unfinished_tasks(job, ManualScanTask.STATUS_TIMED_OUT, message, now=now)
    ms.advance_to(session, job, ms.TIMED_OUT, now=now, error=message)
    release_lease(session, job, now=now)
    session.commit()
    return 'queue-timed-out'


def _reconcile_runner_unacknowledged(session, job, *, now):
    """A lease nobody acknowledged ran out (RUNNER-01 plan 4.6: the job answer was lost on its way). The attempt number
    stays spent, so every attempt stays unique, but the budget gets it back (`max_attempts` + 1, at most
    `UNACKED_LEASE_REFUNDS` times a job); the credential of that attempt is revoked and the job is parked for the next
    runner. Nothing ran, so the tasks go back to `pending`."""
    from services import runner_lease_service as lease_service
    ms.revoke_credentials(session, job, now=now)
    snapshot = dict(job.config_snapshot or {})
    refunds = int(snapshot.get(lease_service.UNACKED_REFUNDS_KEY) or 0)
    if refunds < lease_service.UNACKED_LEASE_REFUNDS:
        job.max_attempts = int(job.max_attempts or 0) + 1
        snapshot[lease_service.UNACKED_REFUNDS_KEY] = refunds + 1
        job.config_snapshot = snapshot
    for task in job.tasks:
        if task.status == ManualScanTask.STATUS_RUNNING:
            task.status = ManualScanTask.STATUS_PENDING
            task.started_at = None
    message = LocalizedError(lease_service.RUNNER_NOT_ACKNOWLEDGED)
    ms.advance_to(session, job, ms.FAILED, now=now, error=message)
    if job.status == ms.FAILED and not ms.retry_available(job):
        ms.dead_letter_exhausted(session, job, now=now)
    release_lease(session, job, now=now)
    session.commit()
    return 'unacknowledged'


def _runner_failure_errors(job):
    """`(prefix, diagnosis)` of a failed runner job: the fixed sentence of what the runner said (or of its silence) and
    the failed steps of its `stage_timeline` (`scan_diagnostics_service.diagnose_runner_failure`, None when none
    failed). `step_failed` with a diagnosis needs no sentence of its own: the steps say it."""
    from services import runner_lease_service as lease_service
    from services import runner_protocol as protocol
    from services import scan_diagnostics_service as diagnostics
    diagnosis = diagnostics.diagnose_runner_failure(job)
    if job.runner_state == protocol.STATE_FAILED:
        reason = job.runner_failure_reason
        if reason == protocol.REASON_STEP_FAILED and diagnosis is not None:
            return [], diagnosis
        stuck = diagnostics.runner_start_failure(job)
        if stuck is not None:
            # F9: a step that could not start: the direct path's own sentence for its waiting reason.
            return stuck.sentences(job), diagnosis
        sentence = lease_service.RUNNER_FAILURE_SENTENCES.get(reason) or lease_service.RUNNER_FAILED_UNSAID
    elif job.runner_state == protocol.STATE_CANCELLED:
        sentence = lease_service.RUNNER_CANCELLED_UNASKED
    else:
        sentence = lease_service.RUNNER_LOST
    return [LocalizedError(sentence)], diagnosis


def _stuck_pod_failure(job, job_object, *, client, settings, now):
    """MS-DIRECT-STUCK-01: the `ContainerFailure` of the wait that has kept the current attempt's pod from starting for
    its time (`scan_stuck_pod_service`), else None. One pod list, the one `read_job_pods` makes for a failed Job; a list
    that cannot be read (no `pods` right, an API error) judges nothing."""
    from services import scan_diagnostics_service as diagnostics
    from services import scan_stuck_pod_service as stuck_pods
    pods = diagnostics.read_job_pods(job, job_object, client=client, settings=settings)
    if not pods:
        return None
    return stuck_pods.stuck_failure(pods[0], now)


def _end_stuck_job(session, job, stuck, *, client, settings):
    """Delete the Kubernetes Job of an attempt whose pod cannot start (the delete the cancel path makes: Foreground, so its
    pod goes with it). The earlier containers' output is archived first, as `cleanup_job_resources` does for a finished
    job, because the pod is gone with the Job. True once the delete was accepted; False leaves the job as it was, and the
    next sweep finds the same wait and tries again."""
    namespace = job.k8s_namespace or settings.namespace
    logger.warning('Manual scan job %s: attempt %s could not start (%s%s); its Kubernetes Job %s is deleted and the '
                   'attempt ends as failed.', job.id, job.attempt, stuck.reason,
                   '' if stuck.container == 'pod' else f', container {stuck.container}', job.k8s_job_name)
    try:
        from services.scan_log_service import capture_job_logs
        capture_job_logs(session, job, attempt=job.attempt, settings=settings, client=client)
    except Exception:
        logger.warning('Manual scan job %s: log capture before deleting a stuck Job failed', job.id, exc_info=True)
    if not client.delete_job(job.k8s_job_name, namespace=namespace):
        logger.warning('Manual scan job %s: the stuck Job %s could not be deleted; the next sweep tries again.',
                       job.id, job.k8s_job_name)
        return False
    return True


def reconcile_job(session, job, *, settings=None, client=None, now=None):
    """Bring one job's status in line with reality. Returns a short outcome tag.

    The decisions, in order, because the order is the contract:

    1. A terminal job is left alone -- the database already knows more about a
       scan whose report was imported than the cluster does.
    2. A receipt that exists but was never linked (a crash between the import
       commit and the receipt write) is recovered before anything is declared
       missing.
    3. A deadline that has passed, with the grace window gone, ends the job as
       timed out. Unfinished tasks are marked, never silently dropped.
    4. Otherwise the Kubernetes Job's own phase is synced, and a Job that is
       gone *after* being submitted is a dispatch that did not take effect --
       not a success. On the direct path a Job whose pod is stuck in a waiting state that never resolves (past the
       times of `scan_stuck_pod_service`) is deleted and handled as a failed attempt (MS-DIRECT-STUCK-01).

    RUNNER-01 plan 4.7: for a job a pull runner holds (`ms.runner_attempt`) the phase comes from what the runner
    reported and its lease (`execution_phase` / `runner_phase`), not from Kubernetes, and no Kubernetes client is
    built or asked; the decisions and their order are the same. A queued or parked job in `runner` mode waits for a
    runner (`_reconcile_runner_waiting`); a lease nobody acknowledged gives its attempt back
    (`_reconcile_runner_unacknowledged`).
    """
    settings = settings or ms.get_settings()
    runner = ms.runner_attempt(job) or (
        job.status in (ms.QUEUED, ms.FAILED) and job.k8s_submitted_at is None
        and settings.dispatch_mode == ms.DISPATCH_MODE_RUNNER)
    if not runner:
        client = client or k8s.default_client(settings)
    now = now or ms._now()

    if job.is_terminal:
        return 'terminal'
    if job.cancel_requested_at is not None:
        if runner:
            # RUNNER-01 plan 4.8: the runner was told `canceling` on its next call; the slot is kept until it says
            # `cancelled` (or ended anyway) or its lease runs out.
            if not _runner_stop_confirmed(job, now):
                return 'cancel-pending'
        # A cancel that was recorded but not yet confirmed. Keep the active
        # slot until Kubernetes says the pod is gone; a DELETE request alone
        # is not proof that repository code has stopped executing.
        elif job.k8s_job_name:
            try:
                existing = client.get_job(
                    job.k8s_job_name,
                    namespace=job.k8s_namespace or settings.namespace)
                if k8s.job_phase(existing) != 'gone':
                    client.delete_job(
                        job.k8s_job_name,
                        namespace=job.k8s_namespace or settings.namespace)
                    existing = client.get_job(
                        job.k8s_job_name,
                        namespace=job.k8s_namespace or settings.namespace)
                if k8s.job_phase(existing) != 'gone':
                    return 'cancel-pending'
            except k8s.K8sError as exc:
                logger.warning('Manual scan job %s: cancellation confirmation failed: %s',
                               job.id, exc)
                return 'cancel-pending'
        ms.advance_to(session, job, ms.CANCELLED, now=now)
        _finish_unfinished_tasks(job, ManualScanTask.STATUS_CANCELLED,
                                 LocalizedError(N_('Job was cancelled.')), now=now)
        if runner:
            release_lease(session, job, now=now)
        session.commit()
        return 'cancelled'

    if runner:
        if job.status in (ms.QUEUED, ms.FAILED):
            return _reconcile_runner_waiting(session, job, settings=settings, now=now)
    elif job.status in (ms.QUEUED, ms.FAILED) and job.k8s_submitted_at is None:
        return 'awaiting-dispatch'

    try:
        phase, job_object = execution_phase(job, client=client, settings=settings, now=now)
    except k8s.K8sError as exc:
        logger.warning('Manual scan job %s: could not read its Kubernetes Job: %s',
                       job.id, exc)
        return 'api-error'

    if phase == 'unacknowledged':
        return _reconcile_runner_unacknowledged(session, job, now=now)

    # MS-DIRECT-STUCK-01: a pod that can never start (an image that cannot be pulled, a missing volume path, no node
    # for it) keeps its Job "active" until the Job's own time limit. Past the same times a runner's executor uses, the
    # attempt ends like any failed one: the Job is deleted here, and the `failed` branch below frees the slot and decides
    # on the retry. A job that passed its deadline is left to the timeout below; a pod that cannot be read is not judged.
    stuck = None
    if not runner and phase in ('running', 'pending') and job_object is not None \
            and not ms.grace_expired(job, settings, now=now):
        stuck = _stuck_pod_failure(job, job_object, client=client, settings=settings, now=now)
        if stuck is not None:
            if not _end_stuck_job(session, job, stuck, client=client, settings=settings):
                return 'stuck-delete-pending'
            phase = 'failed'

    # MS-07C: once the pod is over (complete, failed, or its Job reaped after a submit) the image registry login is not
    # needed; it is deleted now, not when the callback credential expires. The commit below keeps the marker.
    if not runner and (phase in ('complete', 'failed') or (phase == 'gone' and job.k8s_submitted_at is not None)):
        delete_image_registry_secrets(session, job, client=client, settings=settings, force=True, commit=False)
        # DAST-20-D: the scan login likewise; the runner needs it only while the pod runs.
        delete_dast_login_secrets(session, job, client=client, settings=settings, force=True, commit=False)
        # DAST-20-E: and the API document ConfigMap.
        delete_dast_spec_config_maps(session, job, client=client, settings=settings, force=True, commit=False)

    if phase == 'gone':
        if ms.handed_over_at(job) is None:
            # Never submitted (a crash before the submit): put it back in a
            # dispatchable state rather than call it failed -- nothing ran.
            if job.status in (ms.DISPATCHING, ms.RUNNING):
                ms.advance_to(session, job, ms.FAILED, now=now)
                session.commit()
            return 'not-submitted'
        if not ms.grace_expired(job, settings, now=now):
            # The TTL may have reaped the Job while its reports were still in
            # flight; the grace window is what keeps that from reading as a
            # failure.
            return 'gone-awaiting-grace'
        _recover_missing_receipts(session, job, now=now)
        _finish_unfinished_tasks(
            job, ManualScanTask.STATUS_TIMED_OUT,
            LocalizedError(N_('The runner and its Kubernetes Job are gone and no report was received within the '
                              'callback grace window.')), now=now)
        ms.refresh_job_status(session, job, now=now)
        if not job.is_terminal:
            ms.advance_to(session, job, ms.TIMED_OUT, now=now,
                          error=LocalizedError(N_('The runner disappeared before delivering a report.')))
        job.lease_owner = None
        job.lease_expires_at = None
        session.commit()
        return 'gone-timed-out'

    if phase == 'complete':
        _recover_missing_receipts(session, job, now=now)
        if job.status == ms.DISPATCHING:
            ms.advance_to(session, job, ms.RUNNING, now=now)
        # The pod is done, so every scanner in it has finished: what is left is
        # delivery. Tasks move to `importing` rather than `running` -- saying a
        # scanner is still running after its pod completed would be a guess.
        for task in job.tasks:
            if task.status in (ManualScanTask.STATUS_PENDING,
                               ManualScanTask.STATUS_RUNNING):
                task.status = ManualScanTask.STATUS_IMPORTING
        # A task with no report then gets the grace window, after which it is
        # declared missing: a completed pod is evidence the scan ran, not
        # evidence that every scanner delivered.
        if ms.grace_expired(job, settings, now=now):
            _finish_unfinished_tasks(
                job, ManualScanTask.STATUS_TIMED_OUT,
                LocalizedError(N_('The runner finished without delivering this report.')), now=now)
        ms.refresh_job_status(session, job, now=now)
        if not runner:
            _observe_stage_timeline(job, client, job_object)
        session.commit()
        return 'complete'

    if phase == 'failed':
        _recover_missing_receipts(session, job, now=now)
        # The Job condition says only that the pod failed ("Job has reached the specified backoff limit"). Which
        # container failed, with what exit code, is in the pod's status: read it and say what it means, per task.
        # Without it (no pod, or no permission to read pods), the condition's own message is Kubernetes' text and
        # is stored as it is; only our fallback has a msgid.
        from services import scan_diagnostics_service as diagnostics
        # RUNNER-01: a runner job is read from what the runner reported (`stage_timeline`), never from a pod; its
        # fixed sentence (`RUNNER_FAILURE_SENTENCES`, or why it stopped reporting) leads the reasons.
        prefix = []
        if runner:
            prefix, diagnosis = _runner_failure_errors(job)
        elif stuck is not None:
            # MS-DIRECT-STUCK-01: the fixed sentence of the wait that ended it, never the kubelet's text.
            prefix, diagnosis = stuck.sentences(job), None
        else:
            diagnosis = diagnostics.diagnose_failed_job(job, job_object, client=client, settings=settings)
        if diagnosis is None:
            if runner or stuck is not None:
                reason = prefix
            else:
                reason = (k8s.job_condition(job_object, 'Failed') or {}).get('message') or \
                    LocalizedError(N_('The Kubernetes Job failed.'))
            _finish_unfinished_tasks(job, ManualScanTask.STATUS_FAILED, reason, now=now)
        else:
            reason = prefix + diagnosis.job_errors()
            for task in job.tasks:
                if ms.task_is_finished(task):
                    continue
                task.status = ManualScanTask.STATUS_FAILED
                ms.set_error(task, prefix + diagnosis.task_errors(task))
                task.finished_at = now
                failure = diagnosis.failure_for(task)
                if failure is not None and isinstance(failure.exit_code, int):
                    task.exit_code = failure.exit_code
        ms.refresh_job_status(session, job, now=now, error=reason)
        if job.status not in ms.TERMINAL_STATUSES and job.status != ms.FAILED:
            ms.advance_to(session, job, ms.FAILED, now=now, error=reason)
        if job.status == ms.FAILED and not ms.retry_available(job):
            ms.dead_letter_exhausted(session, job, now=now)
        # DAST-20-D-F2: a refused scan login is not retried, whatever budget is left.
        ms.dead_letter_refused_login(session, job, now=now)
        job.lease_owner = None
        job.lease_expires_at = None
        if runner:
            if job.runner_state not in _runner_final_states():
                # The runner stopped reporting: its attempt's credential goes, so a runner that comes back gets 403
                # on every job call and its late report is refused (plan 4.6, "zombie runner").
                ms.revoke_credentials(session, job, now=now)
        else:
            _observe_stage_timeline(job, client, job_object)
        session.commit()
        return 'failed'

    # phase in ('running', 'pending')
    if ms.grace_expired(job, settings, now=now):
        _recover_missing_receipts(session, job, now=now)
        _finish_unfinished_tasks(
            job, ManualScanTask.STATUS_TIMED_OUT,
            LocalizedError(N_('The job deadline passed while the runner was still working.')), now=now)
        ms.refresh_job_status(session, job, now=now)
        if not job.is_terminal:
            ms.advance_to(session, job, ms.TIMED_OUT, now=now,
                          error=LocalizedError(N_('The scan exceeded its deadline.')))
        job.lease_owner = None
        job.lease_expires_at = None
        session.commit()
        return 'timed-out'

    if job.status == ms.DISPATCHING and phase == 'running':
        ms.advance_to(session, job, ms.RUNNING, now=now)
    for task in job.tasks:
        if task.status == ManualScanTask.STATUS_PENDING:
            task.status = ManualScanTask.STATUS_RUNNING
            if task.started_at is None:
                task.started_at = now
    if not runner:
        _observe_stage_timeline(job, client, job_object)
    session.commit()
    return phase


def _runner_final_states():
    from services import runner_protocol as protocol
    return protocol.FINAL_STATES


def prune_report_receipts(session, *, settings=None, now=None, limit=RECONCILE_BATCH_SIZE):
    """Drop receipts past their retention window.

    Only the receipts: the imports and findings they point at are the actual
    record and are not this feature's to delete. A receipt exists to make a
    retry idempotent, and a job that has been terminal for longer than the
    retention window cannot be retried, so nothing is lost by pruning it.
    """
    from models.manual_scan import ManualScanReport

    settings = settings or ms.get_settings()
    now = now or ms._now()
    cutoff = now - timedelta(days=settings.retention_days)
    terminal_job_ids = [
        row[0] for row in session.query(ManualScanJob.id)
        .filter(ManualScanJob.status.in_(ms.TERMINAL_STATUSES),
                ManualScanJob.finished_at.isnot(None),
                ManualScanJob.finished_at < cutoff)
        .limit(limit)
        .all()
    ]
    if not terminal_job_ids:
        return 0
    deleted = (session.query(ManualScanReport)
               .filter(ManualScanReport.job_id.in_(terminal_job_ids))
               .delete(synchronize_session=False))
    if deleted:
        session.commit()
        logger.info('Manual scan: pruned %s report receipt(s) past retention.', deleted)
    return deleted


def dispatch_pending_jobs(session, *, settings=None, k8s_client=None, base_url=None,
                          now=None, limit=RECONCILE_BATCH_SIZE, owner=None):
    """Dispatch what can be dispatched. Returns the per-job results."""
    settings = settings or ms.get_settings()
    now = now or ms._now()
    results = []
    if settings.dispatch_mode != ms.DISPATCH_MODE_DIRECT:
        # RUNNER-01 plan 5.2: `runner` mode, the runners take the scans; this sweep sends nothing and opens no client.
        return results
    client = k8s_client or k8s.default_client(settings)
    if not settings.enabled or not settings.namespace or not client.available():
        return results

    candidates = (session.query(ManualScanJob)
                  .filter(ManualScanJob.status.in_([ms.QUEUED, ms.FAILED]),
                          ManualScanJob.cancel_requested_at.is_(None))
                  .order_by(ManualScanJob.id.asc())
                  .limit(limit)
                  .all())
    for job in candidates:
        if active_runner_count(session) >= settings.max_concurrent_jobs:
            break
        if job.status == ms.FAILED and not ms.retry_available(job):
            ms.dead_letter_exhausted(session, job, now=now)
            session.commit()
            continue
        try:
            results.append(dispatch_job(session, job, settings=settings,
                                        k8s_client=client, base_url=base_url,
                                        now=now, owner=owner))
        except Exception as exc:
            session.rollback()
            logger.error('Manual scan job %s: dispatch raised: %s', job.id, exc,
                         exc_info=True)
            results.append({'job_id': job.id, 'dispatched': False,
                            'reason': f'dispatch error: {exc}'})
    return results


def reconcile_parked_runner_jobs(session, *, settings=None, now=None, limit=RECONCILE_BATCH_SIZE):
    """RUNNER-01 plan 4.6, `runner` mode only: the parked (`failed`) jobs that wait for a runner. The reconcile pass reads
    in-flight jobs and the direct dispatch pass (which dead-letters a parked job with no attempt left) sends nothing in
    this mode, so this step of the same sweep (no job name, no claim of its own) applies `reconcile_job`'s waiting rule
    to them: no attempt left is dead letter, a deadline passed is timed out. A job whose last attempt was a Kubernetes
    Job is left to the direct path. Returns the outcome tags."""
    settings = settings or ms.get_settings()
    now = now or ms._now()
    if settings.dispatch_mode != ms.DISPATCH_MODE_RUNNER:
        return []
    parked = (session.query(ManualScanJob)
              .filter(ManualScanJob.status == ms.FAILED, ManualScanJob.cancel_requested_at.is_(None))
              .order_by(ManualScanJob.id.asc())
              .limit(limit)
              .all())
    outcomes = []
    for job in parked:
        if not (ms.runner_attempt(job) or job.k8s_submitted_at is None):
            continue
        try:
            outcomes.append(reconcile_job(session, job, settings=settings, now=now))
        except Exception:
            session.rollback()
            logger.error('Manual scan job %s: parked runner job reconcile failed', job.id, exc_info=True)
    return outcomes


def capture_terminal_job_logs(session, *, settings=None, client=None, now=None,
                              limit=RECONCILE_BATCH_SIZE):
    """Archive runner output for finished attempts whose pod is still alive.

    This cannot live in ``cleanup_job_resources``. Measured on the dev cluster:
    a successful job keeps its callback credential so a lost HTTP response can
    be replayed, and cleanup waits for that credential to expire -- job #10
    finished at 05:34:22 with the pod set to be reclaimed by its 3600s TTL at
    06:34:22, while the credential did not expire until 06:48:02. Cleanup would
    have run a quarter of an hour after the logs it was meant to save had
    already been deleted.

    So the capture runs on its own pass, every sweep. The sweep interval (120s)
    is far inside the pod TTL, which is the window that actually matters.

    It covers **every attempt**, not just the current one, and parked `failed`
    jobs as well as terminal ones -- which is the "and before retry" half of
    what SCANS-01 asks for. A retry does not delete the previous attempt's
    Kubernetes Job (the names are per-attempt), so attempt 1's pod keeps its
    output until its own TTL; looking only at ``job.attempt`` would walk past a
    failed attempt's logs, which are the ones worth reading. Live evidence:
    job #1 timed out on attempt 2 and archived nothing.

    Candidates are bounded to one pod TTL of history. Past that no attempt of
    that job can still have a pod, so a job that can never be archived (its
    pod is gone, or was never created) stops being re-queried against the API
    server on every sweep instead of costing a request forever.
    """
    from models.manual_scan import ManualScanLogArchive

    settings = settings or ms.get_settings()
    client = client or k8s.default_client(settings)
    now = now or ms._now()
    if not client.available():
        return 0

    horizon = _naive_utc(now - timedelta(
        seconds=k8s.POD_TTL_SECONDS_AFTER_FINISHED))
    # `failed` is a parked state a budgeted retry can resume from, so it is not
    # in TERMINAL_STATUSES -- but its attempt has finished and its pod is
    # sitting there with the reason why.
    capturable = tuple(ms.TERMINAL_STATUSES) + (ManualScanJob.STATUS_FAILED,)
    jobs = (session.query(ManualScanJob)
            .filter(ManualScanJob.status.in_(capturable),
                    ManualScanJob.k8s_job_name.isnot(None),
                    db.or_(ManualScanJob.finished_at >= horizon,
                           db.and_(ManualScanJob.finished_at.is_(None),
                                   ManualScanJob.k8s_submitted_at >= horizon)))
            .order_by(ManualScanJob.id.desc())
            .limit(limit)
            .all())

    from services.scan_log_service import SOURCE_CAPTURE, capture_job_logs
    captured = 0
    for job in jobs:
        # Only a full pass counts as done. Skipping an attempt that merely has
        # *a* row would let one click decide the outcome twice over: the read
        # path archives the single container the viewer was looking at, and a
        # retried job carries rows for its earlier attempts. Both would leave
        # the sweep walking past logs it exists to collect.
        swept = {row[0] for row in
                 session.query(ManualScanLogArchive.attempt)
                 .filter(ManualScanLogArchive.job_id == job.id,
                         ManualScanLogArchive.source == SOURCE_CAPTURE)
                 .distinct()}
        for attempt in range(1, (job.attempt or 0) + 1):
            if attempt in swept:
                continue
            try:
                captured += capture_job_logs(session, job, attempt=attempt,
                                             settings=settings, client=client)
            except Exception:
                logger.warning('Manual scan job %s attempt %s: log capture failed',
                               job.id, attempt, exc_info=True)
    return captured


#: Snapshot marker: the image registry Secrets of this job were deleted (the names stay in `image_registry_secret`).
IMAGE_SECRET_DELETED_KEY = 'image_registry_secret_deleted'


#: DAST-20-D: the snapshot key naming the attempt's scan login Secret, and its "deleted" marker (the same rule).
DAST_LOGIN_SECRET_KEY = 'dast_login_secret'
DAST_LOGIN_SECRET_DELETED_KEY = 'dast_login_secret_deleted'
#: DAST-20-E: the snapshot key naming the attempt's API document ConfigMap, and its "deleted" marker.
DAST_SPEC_CONFIG_MAP_KEY = 'dast_spec_config_map'
DAST_SPEC_CONFIG_MAP_DELETED_KEY = 'dast_spec_config_map_deleted'


def _dast_spec_for(job):
    """DAST-20-E: `(plan, ConfigMap data)` of a DAST API scan with a repository document (`k8s.dast_api_plan`), or
    `(None, None)`. The document is the job's frozen `dast_api_document`; its size is checked again (a ConfigMap holds at
    most 1 MiB). `ManualScanConflict` when it is missing or too large: the job fails with that sentence."""
    from services import dast_api_spec
    plan = k8s.dast_api_plan(job, job.attempt)
    if plan is None or not plan.get('config_map'):
        return None, None
    document = job.dast_api_document
    if not document or len(document.encode('utf-8')) > dast_api_spec.DOCUMENT_MAX_BYTES:
        raise ms.ManualScanConflict(N_('This DAST API scan has no usable OpenAPI document frozen with it; run the '
                                       'definition again.'))
    return plan, {plan['key']: document}


def delete_dast_spec_config_maps(session, job, *, client, settings=None, force=False, commit=True):
    """DAST-20-E: delete every attempt's API document ConfigMap by the login Secret's rule (terminal job, or `force`
    when the pod is over; 404 counts; marked once gone). A job that wrote none asks nothing of the client."""
    snapshot = job.config_snapshot or {}
    if not snapshot.get(DAST_SPEC_CONFIG_MAP_KEY) or snapshot.get(DAST_SPEC_CONFIG_MAP_DELETED_KEY):
        return False
    return _delete_attempt_secrets(session, job, client=client, settings=settings, force=force, commit=commit,
                                   name_key=DAST_SPEC_CONFIG_MAP_KEY, deleted_key=DAST_SPEC_CONFIG_MAP_DELETED_KEY,
                                   name_for=k8s.dast_spec_config_map_name, what='a DAST API document ConfigMap',
                                   delete=client.delete_config_map)


def delete_image_registry_secrets(session, job, *, client, settings=None, force=False, commit=True):
    """MS-07C: delete every attempt's image registry Secret once it is not needed any more: the job is terminal (done,
    failed for good, cancelled, timed out), or `force` says the pod is over (reconcile saw its Kubernetes Job complete or
    fail; a retry writes the Secret again). A 404 counts as deleted. Best effort and retried by the next sweep until the
    delete is acknowledged, then marked in the snapshot so it is not asked again. Returns True when they are gone."""
    return _delete_attempt_secrets(session, job, client=client, settings=settings, force=force, commit=commit,
                                   name_key='image_registry_secret', deleted_key=IMAGE_SECRET_DELETED_KEY,
                                   name_for=k8s.image_registry_secret_name, what='an image registry Secret')


def delete_dast_login_secrets(session, job, *, client, settings=None, force=False, commit=True):
    """DAST-20-D: delete every attempt's scan login Secret by the same rule as the image registry login (terminal job,
    or `force` when the pod is over; 404 counts; marked once gone). `cleanup_job_resources` deletes them too."""
    return _delete_attempt_secrets(session, job, client=client, settings=settings, force=force, commit=commit,
                                   name_key=DAST_LOGIN_SECRET_KEY, deleted_key=DAST_LOGIN_SECRET_DELETED_KEY,
                                   name_for=k8s.dast_login_secret_name, what='a DAST login Secret')


def _delete_attempt_secrets(session, job, *, client, settings, force, commit, name_key, deleted_key, name_for, what,
                            delete=None):
    snapshot = job.config_snapshot or {}
    if not snapshot.get(name_key) or snapshot.get(deleted_key):
        return False
    if not force and job.status not in ms.TERMINAL_STATUSES:
        return False
    settings = settings or ms.get_settings()
    namespace = job.k8s_namespace or settings.namespace
    gone = True
    attempt = job.attempt or 1
    for number in range(1, attempt + 1):
        name = name_for(job.id, number)
        try:
            if not (delete or client.delete_secret)(name, namespace=namespace):
                gone = False
        except Exception as exc:
            gone = False
            logger.warning('Manual scan job %s: deleting %s failed: %s', job.id, what, type(exc).__name__)
    if gone:
        # Re-read the row under a lock before writing the marker (MS-07C review): a manual retry that raced this sweep
        # has already written its own attempt and Secret into the snapshot, and a marker written from the copy read
        # above would hide that Secret from the next sweep. The marker is written only when the row still describes the
        # attempts that were just deleted, and onto the row's current snapshot.
        latest, latest_attempt = (session.query(ManualScanJob.config_snapshot, ManualScanJob.attempt)
                                  .filter(ManualScanJob.id == job.id).with_for_update().one())
        latest = dict(latest or {})
        if ((latest_attempt or 1) != attempt
                or latest.get(name_key) != snapshot.get(name_key)
                or latest.get(deleted_key)):
            if commit:
                session.commit()            # releases the lock; the next sweep looks again
            return False
        job.config_snapshot = dict(latest, **{deleted_key: True})
        flag_modified(job, 'config_snapshot')
        if commit:
            session.commit()
    return gone


def delete_parked_login_secrets(session, *, settings, client, limit=RECONCILE_BATCH_SIZE):
    """DAST-20-D-F1 and F2: delete the login Secrets of a job parked in `failed` (a budgeted retry may follow): a DAST
    job's scan login and a repository job's image registry login (MS-07C).

    A parked job has no pod that still needs a login: the callback parks it once every scanner has ended (the uploader
    runs last), reconcile parks it once its Kubernetes Job is over, and a failed submit made no pod. Neither the
    reconcile pass (in-flight jobs only) nor the terminal cleanup reads a parked job, so without this pass the Secret
    waited for the retry's dispatch or the dead letter (5 to 6 minutes on `mscan`, measured for the DAST login; the
    image registry login has the same path and is the very Secret a refused registry login leaves behind). A retry
    writes its own attempt's Secret and clears the marker (`_submit`); `_delete_attempt_secrets` deletes only the
    attempts it read. Returns the number of jobs that had a Secret and now have none."""
    if not client.available():
        return 0
    parked = (session.query(ManualScanJob)
              .filter(ManualScanJob.status == ms.FAILED)
              .order_by(ManualScanJob.id.asc())
              .limit(limit)
              .all())
    gone = 0
    for job in parked:
        try:
            # Each returns False without asking the cluster when the job has no such Secret or it is marked gone.
            # DAST-20-E: the parked job's API document ConfigMap goes at the same pass (a retry writes its own).
            delete_dast_spec_config_maps(session, job, client=client, settings=settings, force=True)
            image = delete_image_registry_secrets(session, job, client=client, settings=settings, force=True)
            login = delete_dast_login_secrets(session, job, client=client, settings=settings, force=True)
            if image or login:
                gone += 1
        except Exception as exc:
            session.rollback()
            logger.warning('Manual scan job %s: deleting a parked login Secret failed: %s', job.id,
                           type(exc).__name__)
    return gone


def cleanup_expired_terminal_secrets(session, *, settings=None, client=None, now=None,
                                     limit=RECONCILE_BATCH_SIZE):
    """Delete terminal runner Secrets once callback credentials are dead.

    Successful jobs keep their callback credential until expiry so a lost HTTP
    response can be replayed. Cancel/timeout revoke immediately. A durable
    ``resources_cleaned_at`` marker makes this retryable after outages instead
    of relying on a narrow time window a scheduler can miss.
    """
    settings = settings or ms.get_settings()
    client = client or k8s.default_client(settings)
    now = now or ms._now()
    delete_parked_login_secrets(session, settings=settings, client=client, limit=limit)
    jobs = (session.query(ManualScanJob)
            .filter(ManualScanJob.status.in_(ms.TERMINAL_STATUSES),
                    ManualScanJob.resources_cleaned_at.is_(None))
            .order_by(ManualScanJob.id.asc())
            .limit(limit)
            .all())
    if not jobs or not client.available():
        return 0
    cleaned = 0
    for job in jobs:
        # MS-07C: the image registry login is needed only while the image scan starts; it goes as soon as the job is
        # over, without waiting for the callback credential to expire.
        delete_image_registry_secrets(session, job, client=client, settings=settings)
        delete_dast_login_secrets(session, job, client=client, settings=settings)
        delete_dast_spec_config_maps(session, job, client=client, settings=settings)
        if any(credential.revoked_at is None
               and ms.as_utc(credential.expires_at) > now
               for credential in job.credentials):
            continue
        try:
            cleaned += len(cleanup_job_resources(session, job, client=client,
                                                 settings=settings, now=now))
        except Exception as exc:
            logger.warning('Manual scan job %s: retention cleanup failed: %s', job.id, exc)
    return cleaned


def run_reconcile_sweep(app=None, *, session=None, settings=None, k8s_client=None,
                        base_url=None, now=None, owner=None, force=False):
    """The scheduled sweep: claim, dispatch, reconcile, clean up.

    Wrapped in `job_run` *around the real work*, not around its imports -- the
    job health panel is only worth reading if the block it measures is the work
    itself.
    """
    session = session or db.session
    settings = settings or ms.get_settings(app)
    now = now or ms._now()
    summary = {
        'claimed': False,
        'dispatched': 0,
        'reconciled': 0,
        'slots_released': 0,
        'secrets_cleaned': 0,
        'logs_captured': 0,
        'receipts_pruned': 0,
        'errors': 0,
    }

    if not force and not _claim_reconcile_slot(session, now,
                                               settings.reconcile_interval_seconds):
        return summary
    summary['claimed'] = True

    client = k8s_client or k8s.default_client(settings)
    succeeded = 0
    failed = 0

    with job_run(RECONCILE_JOB_NAME) as outcome:
        try:
            summary['slots_released'] = release_orphan_slots(session, now=now)
        except Exception:
            session.rollback()
            summary['errors'] += 1
            logger.error('Manual scan sweep: orphan slot release failed', exc_info=True)

        try:
            results = dispatch_pending_jobs(session, settings=settings,
                                            k8s_client=client, base_url=base_url,
                                            now=now, owner=owner)
            summary['dispatched'] = sum(1 for r in results if r.get('dispatched'))
        except Exception:
            session.rollback()
            summary['errors'] += 1
            failed += 1
            logger.error('Manual scan sweep: dispatch pass failed', exc_info=True)

        # RUNNER-01: in `runner` mode the parked jobs waiting for a runner (nothing in `direct` mode).
        try:
            reconcile_parked_runner_jobs(session, settings=settings, now=now)
        except Exception:
            session.rollback()
            summary['errors'] += 1
            logger.error('Manual scan sweep: parked runner job pass failed', exc_info=True)

        try:
            active_jobs = (session.query(ManualScanJob)
                           .filter(ManualScanJob.status.in_(ms.IN_FLIGHT_STATUSES))
                           .order_by(ManualScanJob.id.asc())
                           .limit(RECONCILE_BATCH_SIZE)
                           .all())
        except Exception as exc:
            session.rollback()
            logger.error('Manual scan sweep: could not list active jobs: %s', exc)
            active_jobs = []

        for job in active_jobs:
            try:
                reconcile_job(session, job, settings=settings, client=client, now=now)
                summary['reconciled'] += 1
                succeeded += 1
                if job.is_terminal:
                    summary['secrets_cleaned'] += len(
                        cleanup_job_resources(session, job, client=client,
                                              settings=settings))
            except Exception as exc:
                session.rollback()
                summary['errors'] += 1
                failed += 1
                logger.error('Manual scan job %s: reconcile failed: %s', job.id, exc,
                             exc_info=True)

        try:
            summary['logs_captured'] = capture_terminal_job_logs(
                session, settings=settings, client=client, now=now)
        except Exception:
            session.rollback()
            summary['errors'] += 1
            logger.error('Manual scan sweep: log capture pass failed', exc_info=True)

        try:
            summary['secrets_cleaned'] += cleanup_expired_terminal_secrets(
                session, settings=settings, client=client, now=now)
            summary['receipts_pruned'] = prune_report_receipts(session, settings=settings,
                                                               now=now)
        except Exception:
            session.rollback()
            summary['errors'] += 1
            failed += 1
            logger.error('Manual scan sweep: cleanup pass failed', exc_info=True)

        outcome.report(succeeded=succeeded, failed=failed,
                       processed=summary['reconciled'])

    return summary
