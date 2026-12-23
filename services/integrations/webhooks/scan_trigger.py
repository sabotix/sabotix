"""INTG-09 part E: a push or tag webhook starts a manual scan (plan §3.7; K39 a, K32 a).

**Gates, all needed.** The installation switch `INTEGRATION_WEBHOOKS_ENABLED`, the connection's own webhook switch (and
the connection itself), the connection's scan switch `webhook_scan_trigger`, and `MANUAL_SCAN_ENABLED`. Each is read
again when the queued hint is dispatched: a switch turned off after the delivery was queued still stops the scan.
With any of them off the hint is delivered as ignored and nothing is asked of the source code host.

**The event selects; it never names what is fetched.** A hint carries the repository's identifiers (path, numeric or
UUID id) and the refs that moved, never an address. The Environments are the candidates: an active Environment
whose `source_code_management_uri` resolves (`manual_scan_service.resolve_scm_target`, the same rule a manual run
uses, with the providers' `canonical_path`) to *this* connection and whose path, or stored `scm_repository_id`,
equals one of the hint's identifiers. The scan then clones the Environment's own address, as a manual run does.

**Which Environments, with which ref (K39 a).** A branch push scans the Environments whose newest successful import
was on that branch, by name (`scan_schedule_service.latest_environment_refs`; `refs/heads/` stripped on both sides).
A tag push scans the Environments whose newest import was on a tag (`refs/tags/...`, `v` and a digit, or a dotted
number), with the new tag. A deleted ref, an Environment never scanned, and GitHub's `create` event (its `push`
event carries the same ref, with the commit) start nothing.

**Limits.** One active job per Environment (`prepare_and_enqueue` -> the active slot); an Environment that already
has one is skipped before anything is asked of the host. The same commit on the same Environment within
WEBHOOK_SAME_SHA_SECONDS is skipped. At most WEBHOOK_SCANS_PER_HOUR scans per connection per clock hour, claimed with
one atomic UPDATE on the connection row (`webhook_hour_scans`, `webhook_hour_started_at`) before the scan is queued
and given back when the scan is refused, so two dispatchers on two pods never pass the cap together.

**Audit.** The job's requester and the audit actor are the webhook: a system actor named `Webhook <connection>`,
never a person (`webhook_scan_enqueued`, written in the job's transaction by `enqueue_manual_scan`).
"""
import logging
import re
from dataclasses import dataclass
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlparse

from sqlalchemy import case, or_

logger = logging.getLogger(__name__)

#: Plan §3.9: code constants, not settings.
WEBHOOK_SCANS_PER_HOUR = 20
WEBHOOK_SAME_SHA_SECONDS = 600
AUDIT_ACTION = 'webhook_scan_enqueued'
ACTOR_EMAIL = 'webhook@secops.local'
#: A ref that looks like a release tag when it is stored without `refs/tags/` (K39 a; plan §3.7).
TAG_LIKE = re.compile(r'^(?:v\d|\d+\.\d+)', re.IGNORECASE)
BRANCH, TAG = 'branch', 'tag'


@dataclass(frozen=True)
class RefChange:
    kind: str           # 'branch' or 'tag'
    name: str           # without refs/heads/ or refs/tags/
    after: str | None   # the new commit, when the event says
    deleted: bool


def _is_zero_sha(value):
    text = str(value or '').strip()
    return bool(text) and not text.strip('0')


def ref_changes(hint):
    """The refs a push hint names, as RefChange. A ref outside `refs/heads/` and `refs/tags/` is dropped; a zero
    commit or a `deleted` flag marks a deletion. GitHub's `create` is left to its `push` event (no commit, and the
    push event names the same ref)."""
    if (hint or {}).get('event') == 'create':
        return []
    raw = hint.get('changes')
    if not isinstance(raw, list):
        raw = [{'ref': hint.get('ref'), 'after': hint.get('after'), 'deleted': False}]
    changes = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ref = str(item.get('ref') or '').strip()
        if ref.startswith('refs/heads/'):
            kind, name = BRANCH, ref[len('refs/heads/'):]
        elif ref.startswith('refs/tags/'):
            kind, name = TAG, ref[len('refs/tags/'):]
        else:
            continue
        if not name:
            continue
        after = str(item.get('after') or '').strip() or None
        deleted = bool(item.get('deleted')) or _is_zero_sha(after)
        changes.append(RefChange(kind, name, None if deleted else after, deleted))
    return changes


def _branch_name(ref):
    ref = str(ref or '').strip()
    return ref[len('refs/heads/'):] if ref.startswith('refs/heads/') else ref


def looks_like_tag(ref):
    """Whether an Environment's last scanned ref was a tag (K39 a)."""
    ref = str(ref or '').strip()
    return ref.startswith('refs/tags/') or bool(TAG_LIKE.match(ref))


# -- the repository -> the Environments -------------------------------------------------------------------------------

def _repository_keys(connection, hint):
    """(paths, ids) the hint names, lower-cased: an identifier with a slash is a repository path, one without is an
    id. Azure DevOps names its project and repository apart; they become the connection's canonical path."""
    paths, ids = set(), set()
    for ref in hint.get('repository_refs') or []:
        text = str(ref or '').strip().strip('/')
        if not text:
            continue
        (paths if '/' in text else ids).add(text.lower())
    project = str(hint.get('repository_project') or '').strip()
    if connection.provider == 'azure_devops' and project:
        from services.integrations.scm.azure_devops import canonical_of
        for name in [r for r in (hint.get('repository_refs') or []) if r and '/' not in str(r)]:
            try:
                paths.add(canonical_of(connection, project, str(name)).lower())
            except Exception:
                logger.debug("Webhook scan: no canonical path for an Azure DevOps repository.", exc_info=True)
    return paths, ids


def _repository_names(paths):
    """The repository names the hint's paths end in (unquoted, lower case): a cheap first sieve over the stored
    addresses, before each candidate is resolved."""
    from urllib.parse import unquote
    return {unquote(path.rsplit('/', 1)[-1]).lower() for path in paths if path}


def _could_name(path, names):
    """Whether an address path has one of `names` among its segments (`.git` dropped). A superset of what
    `resolve_scm_target` accepts, so it only spares the resolution of addresses that cannot match."""
    from urllib.parse import unquote
    for segment in str(path or '').split('/'):
        segment = unquote(segment).lower()
        if segment.endswith('.git'):
            segment = segment[:-4]
        if segment and segment in names:
            return True
    return False


def _connection_hosts(connection):
    from services.integrations import providers
    from services.integrations.urls import normalise_host
    hosts = {normalise_host(connection.host)} if connection.host else set()
    hosts.update(normalise_host(alias) for alias in providers.host_aliases_for(connection))
    return {host for host in hosts if host}


def matching_environments(session, connection, hint, settings):
    """[(environment, target)] for the active Environments of this connection that name the hint's repository.

    Only the Environments' stored addresses are read and resolved; the hint's identifiers only compare."""
    from models.native import NativeEnvironment
    from services import manual_scan_service as ms
    from services.integrations.urls import normalise_host
    paths, ids = _repository_keys(connection, hint)
    if not paths and not ids:
        return []
    hosts = _connection_hosts(connection)
    names = _repository_names(paths)
    rows = (session.query(NativeEnvironment)
            .filter(NativeEnvironment.status == 'active',
                    NativeEnvironment.source_code_management_uri.isnot(None),
                    NativeEnvironment.source_code_management_uri != '')
            .order_by(NativeEnvironment.id).all())
    matched = []
    for environment in rows:
        try:
            parsed = urlparse(environment.source_code_management_uri.strip())
            host = normalise_host(parsed.hostname)
        except ValueError:
            continue
        stored_id = str(environment.scm_repository_id or '').strip().lower()
        if host not in hosts or not ((stored_id and stored_id in ids) or _could_name(parsed.path, names)):
            continue
        try:
            target = ms.resolve_scm_target(environment, settings=settings)
        except ms.ManualScanError:
            continue
        if target.get('connection_id') != connection.id:
            continue
        if str(target.get('project_path') or '').lower() in paths or (stored_id and stored_id in ids):
            matched.append((environment, target))
    return matched


# -- the hourly cap ---------------------------------------------------------------------------------------------------

def _hour_start(now):
    return now.replace(minute=0, second=0, microsecond=0)


def claim_hourly_scan(session, connection_id, now, limit=WEBHOOK_SCANS_PER_HOUR):
    """Take one of the connection's scans for this clock hour: True when taken. One UPDATE whose WHERE holds the cap
    (a new hour starts from one), committed at once; PostgreSQL re-checks the WHERE on a row another dispatcher just
    updated, so two dispatchers never pass the cap together."""
    from sqlalchemy import update
    from models.native import NativeIntegrationConnection as C
    hour = _hour_start(now)
    new_hour = or_(C.webhook_hour_started_at.is_(None), C.webhook_hour_started_at < hour)
    result = session.execute(
        update(C).where(C.id == connection_id, or_(new_hour, C.webhook_hour_scans < limit))
        .values(webhook_hour_scans=case((new_hour, 1), else_=C.webhook_hour_scans + 1),
                webhook_hour_started_at=case((new_hour, hour), else_=C.webhook_hour_started_at))
        .execution_options(synchronize_session=False))
    session.commit()
    return result.rowcount == 1


def release_hourly_scan(session, connection_id, now):
    """Give back a scan taken this hour that was not queued (refused, or failed)."""
    from sqlalchemy import update
    from models.native import NativeIntegrationConnection as C
    session.execute(
        update(C).where(C.id == connection_id, C.webhook_hour_started_at == _hour_start(now),
                           C.webhook_hour_scans > 0)
        .values(webhook_hour_scans=C.webhook_hour_scans - 1).execution_options(synchronize_session=False))
    session.commit()


def hour_scans(connection, now):
    """The connection's scans this clock hour (0 when its counter is from an earlier hour)."""
    started = connection.webhook_hour_started_at
    return int(connection.webhook_hour_scans or 0) if started is not None and started >= _hour_start(now) else 0


# -- the actor --------------------------------------------------------------------------------------------------------

def actor_name(connection):
    return f'Webhook {connection.name}'[:255]


def requester(connection):
    """The job's requester: the webhook of this connection, a system actor."""
    return SimpleNamespace(id=f'webhook:{connection.id}', email=ACTOR_EMAIL, name=actor_name(connection),
                           role='system', actor_type='system', api_token_id=None, api_token_prefix=None)


def audit_actor(connection):
    from utils.audit import system_actor
    return system_actor(actor_name(connection), email=ACTOR_EMAIL)


def last_scan(session, connection):
    """The newest scan a webhook of this connection queued, or None (the Webhooks card's line)."""
    from models.manual_scan import ManualScanJob
    return (session.query(ManualScanJob).filter(ManualScanJob.requested_by_id == f'webhook:{connection.id}')
            .order_by(ManualScanJob.queued_at.desc(), ManualScanJob.id.desc()).first())


# -- the handler ------------------------------------------------------------------------------------------------------

@dataclass
class PushResult:
    started: int = 0
    skipped: int = 0
    failed: int = 0
    gate: str | None = None          # why nothing was even looked at
    reasons: dict | None = None

    def skip(self, reason):
        self.skipped += 1
        self.reasons = self.reasons or {}
        self.reasons[reason] = self.reasons.get(reason, 0) + 1


def gate_closed(connection, settings, app_settings=None):
    """Which switch stops a scan from this connection now, or None when every one is on."""
    from services.integrations.webhooks import service as webhooks
    if not webhooks.inbound_enabled(app_settings):
        return 'webhooks are off for this installation'
    if not webhooks.accepts(connection):
        return 'webhooks are off for this connection'
    if not connection.webhook_scan_trigger:
        return 'the scan switch is off'
    if not settings.enabled:
        return 'manual scans are off (MANUAL_SCAN_ENABLED)'
    return None


def _recent_same_commit(session, environment_id, sha, now):
    from models.manual_scan import ManualScanJob
    if not sha:
        return False
    since = now - timedelta(seconds=WEBHOOK_SAME_SHA_SECONDS)
    return session.query(ManualScanJob.id).filter(
        ManualScanJob.environment_id == environment_id, ManualScanJob.commit_sha == sha.lower(),
        ManualScanJob.queued_at >= since).first() is not None


def _selected(session, environments, changes):
    """[(environment, target, change)] by K39 a: a branch change takes the Environments whose last ref is that branch;
    a tag change those whose last ref was a tag. One scan per Environment per event (its first matching change)."""
    from services.scan_schedule_service import latest_environment_refs
    live = [c for c in changes if not c.deleted]
    if not live or not environments:
        return []
    last = latest_environment_refs(session, [env.id for env, _target in environments])
    chosen = []
    for environment, target in environments:
        ref = last.get(environment.id)
        if not ref:
            continue
        for change in live:
            if change.kind == BRANCH and _branch_name(ref) == change.name:
                chosen.append((environment, target, change))
                break
            if change.kind == TAG and looks_like_tag(ref):
                chosen.append((environment, target, change))
                break
    return chosen


def start_scans(session, connection, hint, *, settings, now, scm_client=None, app_settings=None):
    """Queue the scans a push hint asks for; a PushResult. The caller marks the outbox row and records the delivery."""
    from services import manual_scan_service as ms
    from services import manual_scan_scm_service as scm
    from services.project_policy_service import ProjectExcludedError
    result = PushResult()
    gate = gate_closed(connection, settings, app_settings)
    if gate:
        result.gate = gate
        return result
    changes = ref_changes(hint)
    environments = matching_environments(session, connection, hint, settings) if changes else []
    for environment, _target, change in _selected(session, environments, changes):
        if _recent_same_commit(session, environment.id, change.after, now):
            result.skip('same commit')
            continue
        if ms.active_slot_for(session, environment.id) is not None:
            result.skip('busy')
            continue
        if not claim_hourly_scan(session, connection.id, now):
            result.skip('hourly limit')
            continue
        kind = 'tag' if change.kind == TAG else 'push'
        try:
            scm.prepare_and_enqueue(
                session, environment, ref=change.name, requested_by=requester(connection),
                gitlab_service=scm_client, settings=settings, now=now,
                audit_action=AUDIT_ACTION, audit_actor=audit_actor(connection),
                audit_detail=(f'Scan queued for environment {environment.id} by a {connection.provider} {kind} '
                              f'to {change.name} (webhook of connection {connection.id}, {connection.name})')[:1000])
            result.started += 1
        except (ms.ManualScanError, ProjectExcludedError) as exc:
            session.rollback()
            release_hourly_scan(session, connection.id, now)
            reason = 'busy' if isinstance(exc, ms.ManualScanConflict) else 'refused'
            result.skip(reason)
            logger.info("Webhook scan: environment %s of connection %s skipped (%s): %s", environment.id,
                        connection.id, reason, exc)
        except Exception as exc:
            from utils.errors import log_internal_error
            session.rollback()
            release_hourly_scan(session, connection.id, now)
            result.failed += 1
            log_internal_error(f'WEBHOOK_SCAN connection={connection.id} environment={environment.id}', exc)
    return result


def describe(result, hint):
    """The connection row's one line for this delivery (English, as part D's details)."""
    changes = ref_changes(hint)
    label = ', '.join(f'{c.kind} {c.name}{" (deleted)" if c.deleted else ""}' for c in changes[:3]) or 'push'
    if result.gate:
        return f'{label}: skipped, {result.gate}'
    if not (result.started or result.skipped or result.failed):
        return f'{label}: no Environment of this repository is on that ref'
    parts = [f"{result.started} scan{'s' if result.started != 1 else ''} started"]
    if result.skipped:
        why = ', '.join(f'{n} {reason}' for reason, n in sorted((result.reasons or {}).items()))
        parts.append(f'{result.skipped} skipped ({why})')
    if result.failed:
        parts.append(f'{result.failed} failed')
    return f"{label}: {', '.join(parts)}"
