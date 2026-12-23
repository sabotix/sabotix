"""Project-level recurring scan scheduling and atomic due-slot claims."""

import logging
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import false

from models.manual_scan import ScanDefinition, ScanSchedule
from models.native import NativeEnvironment, NativeTest, NativeTestImport
from services import manual_scan_service as ms
from services import manual_scan_scm_service as scm
from services import scan_definition_service as sds


from utils.errors import AdminInputError, LocalizedError, log_internal_error, N_

logger = logging.getLogger(__name__)
WEEKDAYS = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')


def latest_environment_ref_info(session, environment_ids):
    """``{environment_id: (branch, imported_at)}`` of each Environment's newest successful import that recorded a branch.

    One indexed query. It reads `NativeTest.branch_tag` through `NativeTestImport`, so it covers a CI upload and a
    manual scan alike (the callback imports a manual scan with ``branch_tag=job.ref``).
    """
    environment_ids = list({int(value) for value in environment_ids})
    if not environment_ids:
        return {}
    rows = (session.query(NativeTest.environment_id, NativeTest.branch_tag, NativeTestImport.created)
           .join(NativeTestImport, NativeTestImport.test_id == NativeTest.id)
           .filter(NativeTest.environment_id.in_(environment_ids),
                   NativeTestImport.status.in_(('ok', 'legacy')),
                   NativeTest.branch_tag.isnot(None),
                   NativeTest.branch_tag != '')
           .order_by(NativeTest.environment_id,
                     NativeTestImport.created.desc(), NativeTestImport.id.desc())
           .distinct(NativeTest.environment_id).all())
    return {environment_id: (branch.strip(), created)
            for environment_id, branch, created in rows if branch and branch.strip()}


def latest_environment_refs(session, environment_ids):
    """Newest successfully imported branch/ref for each Environment."""
    return {environment_id: branch
            for environment_id, (branch, _created) in latest_environment_ref_info(session, environment_ids).items()}


_COMMIT_LIKE = re.compile(r'^[0-9a-fA-F]{7,64}$')


def bare_branch_name(ref):
    """The branch a ref names, without a ``refs/heads/`` prefix; '' for a blank ref."""
    value = (ref or '').strip()
    return value[len('refs/heads/'):] if value.startswith('refs/heads/') else value


def names_a_branch(ref):
    """False for a blank ref, a ``refs/tags/`` ref and a hex commit id; the form cannot tell a plain tag name from a branch."""
    value = bare_branch_name(ref)
    return bool(value) and not value.startswith('refs/') and not _COMMIT_LIKE.match(value)


def branch_differs_from_last_scan(ref, last_branch):
    """True when scanning `ref` into an Environment last scanned on `last_branch` puts two branches in one stream.

    No warning without an earlier branch, for equal bare names, or when either side is a tag or a commit.
    """
    return (names_a_branch(ref) and names_a_branch(last_branch)
            and bare_branch_name(ref) != bare_branch_name(last_branch))


def latest_environment_ref(session, environment_id):
    """Branch/ref carried by one Environment's newest successful import."""
    return latest_environment_refs(session, [environment_id]).get(environment_id)


def _naive_utc(value):
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def next_run_at(*, cadence, weekday, local_time, timezone_name, after=None):
    """Return the first UTC slot strictly after ``after``.

    Its refusals are `AdminInputError` (a `ValueError`): written for the person saving the schedule, so the route
    flashes them, and only them (SEC-10).
    """
    after = after or datetime.now(timezone.utc)
    try:
        zone = ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError as exc:
        raise AdminInputError(N_('Unknown timezone: %(timezone_name)s'), timezone_name=timezone_name) from exc
    try:
        hour, minute = (int(part) for part in local_time.split(':', 1))
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError
    except (AttributeError, TypeError, ValueError) as exc:
        raise AdminInputError(N_('Time must use HH:MM in 24-hour format.')) from exc

    local_after = after.astimezone(zone)
    candidate = local_after.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if cadence == 'daily':
        if candidate <= local_after:
            candidate += timedelta(days=1)
    elif cadence == 'weekly':
        if weekday is None or not 0 <= int(weekday) <= 6:
            raise AdminInputError(N_('Weekly schedules require a weekday.'))
        days_ahead = (int(weekday) - local_after.weekday()) % 7
        candidate += timedelta(days=days_ahead)
        if candidate <= local_after:
            candidate += timedelta(days=7)
    else:
        raise AdminInputError(N_('Cadence must be daily or weekly.'))
    return _naive_utc(candidate.astimezone(timezone.utc))


def run_due_schedules(app, *, session, now=None):
    """Claim and enqueue every due schedule once across competing workers."""
    now = now or datetime.now(timezone.utc)
    now_naive = _naive_utc(now)
    due_ids = [row[0] for row in (
        session.query(ScanSchedule.id)
        .filter(ScanSchedule.enabled.is_(True),
                ScanSchedule.next_run_at.isnot(None),
                ScanSchedule.next_run_at <= now_naive)
        .order_by(ScanSchedule.next_run_at.asc())
        .limit(100).all())]
    summary = {'due': len(due_ids), 'claimed': 0, 'queued': 0, 'skipped': 0, 'failed': 0}
    settings = ms.get_settings(app)

    for schedule_id in due_ids:
        schedule = session.get(ScanSchedule, schedule_id)
        if schedule is None or not schedule.enabled or schedule.next_run_at is None:
            continue
        claimed_slot = schedule.next_run_at
        following_slot = next_run_at(
            cadence=schedule.cadence, weekday=schedule.weekday,
            local_time=schedule.local_time, timezone_name=schedule.timezone,
            after=claimed_slot.replace(tzinfo=timezone.utc))
        claimed = (session.query(ScanSchedule)
                   .filter(ScanSchedule.id == schedule.id,
                           ScanSchedule.enabled.is_(True),
                           ScanSchedule.next_run_at == claimed_slot)
                   .update({ScanSchedule.last_run_at: now_naive,
                            ScanSchedule.next_run_at: following_slot},
                           synchronize_session=False))
        session.commit()
        if claimed != 1:
            continue
        summary['claimed'] += 1

        # SCANCFG-01 phase 2: a schedule that names a saved scan definition runs its current version. A deleted
        # definition turns the schedule off with a fixed sentence (organizer decision 2026-10-23); one that is turned
        # off skips this run and leaves the schedule on. Recorded here, after this run's claim: no claim of its own.
        # SCANCFG-02 K4: the schedule's definition is named again in its Project at run time (`resolve_for_schedule`:
        # the Project's own row of that name first, then its Product's template), so an override or an opt-out added
        # later applies to the schedule too. When the stored row was deleted but its name still resolves, the schedule
        # runs the row it resolves to and is pointed at it (audited, same commit); nothing resolving is "deleted".
        definition = None
        if schedule.definition_id is not None:
            named = session.get(ScanDefinition, schedule.definition_id)
            definition = sds.resolve_for_schedule(session, schedule.project_id, named)
            refusal = None
            audit_detail = None
            if definition is None:
                refusal = LocalizedError(sds.SCHEDULE_DEFINITION_DELETED,
                                         name=getattr(named, 'name', None) or f'#{schedule.definition_id}')
                schedule.enabled = False
                audit_detail = (f'Schedule turned off by the schedule job: its scan definition '
                                f'#{schedule.definition_id} was deleted')
            else:
                if definition.id != schedule.definition_id and (named is None or named.deleted_at is not None):
                    audit_detail = (f'Schedule now runs scan definition #{definition.id} ({definition.name}, '
                                    f'source={sds.definition_source(definition)}): its scan definition '
                                    f'#{schedule.definition_id} was deleted and the name still resolves')
                    schedule.definition_id = definition.id
                if not definition.enabled:
                    refusal = LocalizedError(sds.SCHEDULE_DEFINITION_DISABLED, name=definition.name)
            if refusal is not None or audit_detail is not None:
                if refusal is not None:
                    schedule.last_error, schedule.last_error_i18n = str(refusal), [refusal.i18n]
                audit_entry = None
                if audit_detail is not None:
                    # Turning the schedule off or pointing it at another row is a state change: its audit row
                    # commits with it.
                    from utils.audit import log_action, system_actor
                    audit_entry = log_action(
                        'scan_schedule_updated', target_type='scan_schedule', target_id=str(schedule.id),
                        detail=audit_detail, session=session, commit=False,
                        actor=system_actor(f'Scan schedule #{schedule.id}'))
                session.commit()
                if audit_entry is not None:
                    from utils.audit import forward_audit
                    forward_audit(audit_entry)
            if refusal is not None:
                summary['skipped'] += 1
                logger.info('Scan schedule #%s skipped: %s', schedule_id, refusal)
                continue

        from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
        verdict = ProjectPolicyService.evaluate_project_id(session, schedule.project_id)
        if verdict.is_excluded:
            skip_reason = LocalizedError(N_("Project '%(project)s' is excluded by policy (%(reason)s)"),
                                         project=verdict.project_name, reason=verdict.reason_code)
            schedule = session.get(ScanSchedule, schedule_id)
            if schedule is not None:
                schedule.last_error, schedule.last_error_i18n = str(skip_reason), [skip_reason.i18n]
                session.commit()
            summary['skipped'] += 1
            logger.info('Scan schedule #%s skipped: %s', schedule_id, skip_reason)
            continue

        actor = SimpleNamespace(
            id=f'schedule:{schedule.id}', email=None, name='Scheduled scan',
            role='system', actor_type='system',
            api_token_id=None, api_token_prefix=None,
        )
        # DAST-20-C: a ZAP definition scans a web address, not a repository. It runs in its own Environment, which needs
        # no SCM address and has no ref; `prepare_and_enqueue_dast` asks the host allow-list and the host's in-flight
        # limit at this enqueue, and the dispatch asks the allow-list again.
        dast_run = definition is not None and definition.scanner in sds.DEFINITION_ONLY_SCANNERS
        environment_query = (session.query(NativeEnvironment)
                             .filter(NativeEnvironment.product_id == schedule.project_id,
                                     NativeEnvironment.status == 'active'))
        if not dast_run:
            environment_query = environment_query.filter(NativeEnvironment.source_code_management_uri.isnot(None))
        if definition is not None and definition.environment_id is not None:
            # A definition bound to one Environment runs there only.
            environment_query = environment_query.filter(NativeEnvironment.id == definition.environment_id)
        elif dast_run:
            environment_query = environment_query.filter(false())     # a ZAP definition without one has nowhere to run
        environments = environment_query.order_by(NativeEnvironment.id.asc()).all()
        definition_id = definition.id if definition is not None else None
        refs = {} if dast_run else latest_environment_refs(session, [env.id for env in environments])
        errors = []     # (English, {msgid, params}) per target, I18N-09
        queued = 0
        if dast_run and not environments:
            summary['skipped'] += 1
            message = LocalizedError(N_('The DAST scan definition %(name)s has no active environment to run in; no '
                                        'scan was queued.'), name=definition.name)
            errors.append((str(message), message.i18n))
        for environment in environments:
            ref = refs.get(environment.id)
            if not ref and not dast_run:
                summary['skipped'] += 1
                message = LocalizedError(N_('%(environment)s: no previous scan ref is available'),
                                         environment=environment.name)
                errors.append((str(message), message.i18n))
                continue
            try:
                from utils.audit import system_actor
                if dast_run:
                    run_options = {'definition': definition_id, 'dast': {'override_url': None}}
                elif definition_id is not None:
                    # The definition is the one source of scanner and scope (K7); its current version is read now.
                    run_options = {'definition': definition_id}
                else:
                    run_options = {'scope_paths': schedule.scope_paths, 'scanners': schedule.scanners or None}
                scm.prepare_and_enqueue(
                    session, environment, ref=ref, **run_options,
                    requested_by=actor, settings=settings,
                    audit_action='scheduled_scan_enqueued',
                    audit_actor=system_actor(f'Scan schedule #{schedule.id}'),
                    audit_detail=(f'Scheduled scan queued for environment {environment.id} '
                                  f'by schedule #{schedule.id}'))
                queued += 1
                summary['queued'] += 1
            except (ms.ManualScanConflict, sds.ScanDefinitionError, sds.ScanDefinitionNotFound,
                    ProjectExcludedError) as exc:
                summary['skipped'] += 1
                errors.append((f'{environment.name}: {exc}',
                               {'msgid': N_('%(environment)s: %(reason)s'),
                                'params': {'environment': environment.name, 'reason': exc.i18n}}))
            except Exception as exc:
                session.rollback()
                summary['failed'] += 1
                # SEC-10: last_error is shown on the schedules page; the exception stays in the log.
                reference = log_internal_error(
                    f'SCAN_SCHEDULE_RUN schedule={schedule_id} environment={environment.id}', exc)
                message = LocalizedError(N_('%(environment)s: could not queue the scan (reference %(reference)s)'),
                                         environment=environment.name, reference=reference)
                errors.append((str(message), message.i18n))

        schedule = session.get(ScanSchedule, schedule_id)
        schedule.last_success_at = now_naive if queued else schedule.last_success_at
        schedule.last_error = '; '.join(text for text, _ in errors)[:4000] if errors else None
        schedule.last_error_i18n = [i18n for _, i18n in errors] if errors else None
        session.commit()
    return summary
