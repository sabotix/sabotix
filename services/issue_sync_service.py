import logging
from datetime import datetime, date, timezone
from models import db, IssueLink
from flask import current_app

logger = logging.getLogger(__name__)


def _is_permanently_risk_accepted(finding_id):
    """True when EVERY acceptance still holding this finding is permanent.

    A permanent acceptance ("Forever" in the UI) has no re-review coming, so its
    linked issue closes normally; a time-bound one is a deferral and the issue
    stays open with a due date.

    This used to take `.first()` off an unordered query, so with more than one
    approved acceptance the answer depended on whichever row the database
    happened to return — a coin flip deciding whether a tracker issue closed.
    With several acceptances the question is not "is one of them permanent?" but
    "is any of them time-bound?", because a single pending re-review is enough
    to make closing the issue wrong.

    Expired rows are excluded: an acceptance whose date has passed is not
    holding anything, whatever its status column still says.
    """
    from datetime import date as _date
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
    acceptances = (
        db.session.query(NativeRiskAcceptance)
        .join(NativeRiskAcceptanceFinding,
              NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
        .filter(NativeRiskAcceptanceFinding.finding_id == finding_id,
                NativeRiskAcceptance.status == 'approved')
        .all()
    )
    today = _date.today()
    live = [ra for ra in acceptances
            if ra.expiration_date is None or ra.expiration_date >= today]
    if not live:
        return False
    return all(ra.expiration_date is None for ra in live)


#: What `sync_single_finding` did with one link (INTG-01, H12). The sweep counts them for Job Health: the first
#: four are a link that is in the state it should be in once the sync returns, SKIPPED a link with nothing to sync
#: (no link, no finding), FAILED a change the tracker refused, a link that cannot be addressed, or an exception.
SYNC_UNCHANGED = 'unchanged'
SYNC_CLOSED = 'closed'
SYNC_REOPENED = 'reopened'
SYNC_DEFERRED = 'deferred'       # a time-bound risk acceptance: the issue stays open on purpose
SYNC_SKIPPED = 'skipped'
SYNC_FAILED = 'failed'
#: INTG-02 part C (R5). Both settle the work: retrying cannot help, so the delivery does not retry.
SYNC_ORPHANED = 'orphaned'       # the tracker answered 404 for the issue (or its target): the link is orphaned now
SYNC_UNSUPPORTED = 'unsupported'  # the tracker cannot make this change (reopen on Jira or Azure DevOps): recorded,
#                                    not retried. GitHub reopens since INTG-05 part B.

_SUCCEEDED = (SYNC_UNCHANGED, SYNC_CLOSED, SYNC_REOPENED, SYNC_DEFERRED)


def _wrap_failure(prefix, error):
    """`prefix: error`, keeping the error's class, Retry-After and `settled` mark (a plain f-string would drop
    them)."""
    from services.issue_tracker.errors import TrackerFailure, error_class_of, retry_after_of
    return TrackerFailure(f"{prefix}: {error}", status=getattr(error, 'status', None),
                          error_class=error_class_of(error), retry_after=retry_after_of(error),
                          settled=bool(getattr(error, 'settled', False)))


def _via(tracker):
    """' (via A, B)': the statuses a several-step Jira close passed through (INTG-06, K20), for the audit row."""
    steps = getattr(tracker, 'last_steps', None)
    if isinstance(steps, tuple) and steps:
        return f" (via {', '.join(str(step) for step in steps)})"
    return ''


def close_reason_of(finding):
    """Why a finding's issue closes, for a tracker that says so (INTG-05 part B, D5): `mitigated`, `risk_accepted`,
    `false_p`, `duplicate` or `out_of_scope` from the finding's flags, in that order (the sync's own close reasons),
    else None."""
    if finding.get('mitigated_date'):
        return 'mitigated'
    for flag in ('risk_accepted', 'false_p', 'duplicate', 'out_of_scope'):
        if finding.get(flag):
            return flag
    return None


def _close(tracker, project_ref, issue_number, reason):
    """`tracker.close_issue`, with `reason=` only for a tracker whose capabilities name `close_reason` (GitHub): an
    adapter without it, a test's fake included, is called as it always was."""
    capabilities = getattr(tracker, 'capabilities', None)
    if isinstance(capabilities, (frozenset, set)) and 'close_reason' in capabilities:
        return tracker.close_issue(project_ref, issue_number, reason=reason)
    return tracker.close_issue(project_ref, issue_number)


def _settle_refusal(link_id, tracker, project_ref, error, prefix, failed):
    """What a refused close or reopen means (R5): an orphaned link or an unsupported change settle the work, every
    other class is a failure the delivery retries (its class decides how). The link records it either way."""
    from services.issue_link_health_service import settle_failure
    from services.issue_tracker import errors as tracker_errors
    settled = settle_failure(link_id, tracker, project_ref, error)
    if settled in tracker_errors.ORPHANING:
        return SYNC_ORPHANED
    if settled == tracker_errors.UNSUPPORTED:
        return SYNC_UNSUPPORTED
    return failed(_wrap_failure(prefix, error))


def sync_issue_status(app, outcome=None):
    """
    The issue sync sweep (every 20 minutes and at startup): it finds differences, it does not write to a tracker
    (INTG-02 part C; `services/issue_drift_service.py`), and since INTG-09 part A1 it does not read one either.

    In order: the stale creation claims are settled (part A); every linked issue whose applied state differs from
    its finding's gets an `issue_sync` obligation, which the minute delivery job carries out at the tracker's pace
    (R4; this sweep used to make the tracker calls itself). The tracker's own state of each issue (K8 a: shown,
    never applied to the finding; where a deleted issue is noticed) is read by the 10-minute tracker poll
    (`services/tracker_poll_service.py`, `tracker_poll_job`), per connection and within its budget; the sweep used to
    read it too, one GET per link, and the two jobs would have read the same links twice.

    Returns how many linked issues it checked. A sweep that fails as a whole is logged and raised, so the scheduled
    job's health record shows the failure.

    `outcome` (the scheduled job's `JobOutcome`) gets one count per link: every linked issue succeeded (in step or
    queued), every orphaned link is skipped. `processed` is the number of links walked. Before INTG-01 (H12) only the
    count was reported, so a sweep in which every tracker call was refused was a green run on Job Health; the reads
    that could fail here now fail on the poll's own record.
    """
    with app.app_context():
        logger.info("Starting the issue sync sweep...")

        dojo_service = app.config.get('DOJO_SERVICE')
        gitlab_service = app.config.get('GITLAB_SERVICE')

        if not dojo_service or not gitlab_service:
            logger.error("Services not available for Issue Sync.")
            return 0

        try:
            # A claim a crashed creation left behind is settled first (INTG-02, part A): the issue it may have
            # created is found by its marker and linked, or the claim is released. A `creating` row is not a
            # linked issue, so the checks below do not see it.
            from models.dashboard import LINK_LINKED, LINK_ORPHANED
            from services import issue_drift_service as drift
            from services.issue_creation_service import recover_stale_claims
            recover_stale_claims(outcome=outcome)

            linked = db.session.query(IssueLink.id).filter(IssueLink.link_state == LINK_LINKED).count()
            orphaned = db.session.query(IssueLink.id).filter(IssueLink.link_state == LINK_ORPHANED).count()
            staged = drift.stage_drifted(db.session)
            # INTG-12 part D: the SCA groups' issues follow their members the same way.
            staged += drift.stage_drifted_groups(db.session)

            logger.info("Issue sync sweep: %s linked issue(s), %s orphaned, %s sync(s) queued (the trackers' own "
                        "states are read by the tracker poll).", linked, orphaned, len(staged))
            if outcome is not None:
                # An orphaned link is skipped (nothing is written to it); every linked one is in step or queued.
                outcome.report(processed=linked + orphaned, succeeded=linked, skipped=orphaned)
            return linked

        except Exception as e:
            logger.error(f"Issue Sync Job Failed: {e}")
            raise


def _claim_status_change(link_id, expected, new):
    """Move the link from `expected` to `new` status if it is still `expected`; True for the one caller that did.

    Closing or reopening the issue on the tracker is idempotent, so any number of syncs of one finding may do it. The
    audit comment is not: two syncs that overlap (the scheduled sweep, the startup sweep, the threads
    `trigger_finding_sync` starts in any worker of any pod) both read the old status, and both commented. This claim
    decides who comments. It is a conditional UPDATE whose rowcount is the answer, the pattern of the scheduled-job
    claims: concurrent callers queue on the row, the first one changes it, every later one
    matches nothing.

    The commit is right here, so the row lock is gone before the caller's next HTTP call.
    """
    result = db.session.execute(
        db.update(IssueLink)
        .where(IssueLink.id == link_id, IssueLink.status == expected)
        .values(status=new, closed_at=datetime.now(timezone.utc) if new == 'closed' else None)
        .execution_options(synchronize_session=False)
    )
    won = result.rowcount == 1
    db.session.commit()
    return won


def _queue_comment_retry(*, finding_id, link_id, tracker_type, project_ref, issue_number, body, failure):
    """The comment the winner of the claim could not post is owed from the delivery queue (INTG-02 part B, R3):
    retried with backoff, a dead letter when it keeps failing. It used to be lost: the claim that keeps the
    comment single had been won, so no later sync would post it. Staged on its own transaction (the claim is
    committed) and never raises: the issue is in the right state whatever happens to the comment."""
    try:
        from services.issue_delivery_service import stage_issue_comment
        stage_issue_comment(finding_id=finding_id, link_id=link_id, tracker_type=tracker_type,
                            project_ref=project_ref, issue_number=issue_number, body=body,
                            reason=f"retry: {str(failure)[:200]}")
    except Exception as exc:
        logger.error("Finding #%s: the comment on %s issue #%s could not be queued for retry: %s",
                     finding_id, tracker_type, issue_number, exc)


def sync_single_finding(app, finding_id, *, tracker_factory=None, errors=None):
    """
    Syncs a single finding's status to its linked tracker issue — closes the
    issue when the finding becomes inactive (mitigated/risk-accepted/false
    positive), and reopens it if the finding becomes active again afterwards
    (e.g. an expired Risk Acceptance or an AI-review revert). GitLab and
    GitHub reopen (GitHub since INTG-05 part B); Jira's and Azure DevOps'
    reopen_issue() returns a clear "not supported" error instead of silently
    doing nothing, which settles the work as SYNC_UNSUPPORTED.

    A tracker with the `close_reason` capability (GitHub) is told why the
    finding closed (`close_issue(..., reason=)`, D5: `mitigated` is GitHub's
    `completed`; a false positive, a duplicate, an out-of-scope and a
    risk-accepted finding are `not_planned`).

    One status change is one comment, however many syncs see it: the tracker is
    changed first, then the link's status is claimed (`_claim_status_change`),
    and only the sync that won the claim posts "Auto-closed"/"Auto-reopened".
    A change the tracker refused posts nothing and is retried by the next sync.

    Returns one of the SYNC_* outcomes (INTG-01, H12); the sweep counts them.
    A comment that fails after a successful change does not change the outcome:
    the issue is in the right state, and the comment is owed from the delivery
    queue instead (`_queue_comment_retry`, INTG-02 part B).

    `tracker_factory` (connection key -> adapter: `registry.connection_key`, the
    tracker type for a link without a saved connection) replaces the registry's
    `get_tracker` for the caller that paces its writes (the delivery job);
    `errors`, a list, collects the reason of a FAILED outcome (the tracker's
    sentence, or a reference) for the caller that records it.
    """
    def failed(message):
        if errors is not None:
            # A TrackerFailure stays one (its class decides the delivery's retry); anything else is a sentence.
            errors.append(message if hasattr(message, 'error_class') else str(message))
        return SYNC_FAILED

    with app.app_context():
        dojo_service = app.config.get('DOJO_SERVICE')
        gitlab_service = app.config.get('GITLAB_SERVICE')

        if not dojo_service or not gitlab_service:
            logger.error(f"Sync failed for Finding #{finding_id}: Services not available.")
            return failed('the findings or tracker service is not available')

        try:
            link = IssueLink.query.filter_by(finding_id=finding_id).first()
            if not link or not link.is_linked:
                return SYNC_SKIPPED  # No linked issue to sync (a `creating` row has no issue yet)

            finding = dojo_service.get_finding_by_id(finding_id)
            if not finding:
                logger.warning(f"Finding #{finding_id} not found. Skipping sync.")
                return SYNC_SKIPPED

            # The issue's target state is the robust-active rule (ISSUE-EVENTS-01 part B), the one every count and the
            # rule engine's creation gate use (`FindingsService.is_robust_active`: active, not mitigated, not a false
            # positive, duplicate, out of scope or risk accepted). The sync used to read `compute_effective_finding_state`
            # (a live approved acceptance row and the flags, never `active`, never the `risk_accepted` flag), which
            # differs on inconsistent flags: an issue could be closed for a finding the dashboard still counts as open,
            # and reopened for one it does not. `get_finding_by_id`'s `active` is the same rule applied to the row, so
            # it is the fallback for a finding row that cannot be loaded here.
            robust_active = finding.get('active')
            try:
                from models.native import NativeFinding
                from services.findings_service import FindingsService
                row = db.session.get(NativeFinding, finding_id)
                if row is not None:
                    robust_active = FindingsService.is_robust_active(row)
            except Exception:
                logger.warning("Issue sync could not read the robust-active state of finding #%s; "
                               "falling back to the stored flag.", finding_id, exc_info=True)

            logger.debug(f"Sync Check: Finding #{finding_id} | Robust active: {robust_active} | Mitigated: {finding.get('mitigated')} | FP: {finding.get('false_p')} | RA: {finding.get('risk_accepted')} | Link status: {link.status}")

            needs_close = not robust_active and link.status == 'opened'
            needs_reopen = robust_active and link.status == 'closed'

            if not needs_close and not needs_reopen:
                logger.debug(f"Finding #{finding_id}: no state change needed.")
                if link.last_error_class == 'unsupported':
                    # The change the tracker could not make is no longer wanted (the finding closed again).
                    from services.issue_link_health_service import clear_link_error
                    clear_link_error(link.id)
                return SYNC_UNCHANGED

            reason = None
            if needs_close:
                if finding.get('mitigated_date'): reason = "Mitigated"
                elif finding.get('risk_accepted'): reason = "Risk Accepted"
                elif finding.get('false_p'): reason = "False Positive"
                else: reason = "Inactive"

                if reason == "Risk Accepted" and not _is_permanently_risk_accepted(finding_id):
                    # A time-bound risk acceptance is a deferral, not a
                    # resolution — closing the issue would read as "fixed"
                    # while the vulnerability is still present in the code.
                    # sync_risk_acceptance_issue_comment() (called from
                    # approve_request() / RA expiry) posts its own comment
                    # and due-date update instead — see there. A *permanent*
                    # (no expiration date) acceptance has no future
                    # re-review coming, so it falls through and closes like
                    # any other resolved finding.
                    logger.debug(f"Finding #{finding_id}: time-bound Risk Accepted — leaving issue open, no close.")
                    return SYNC_DEFERRED
                elif reason == "Risk Accepted":
                    reason = "Permanently Risk Accepted"

            tracker_type = getattr(link, 'tracker_type', 'gitlab') or 'gitlab'
            issue_number = getattr(link, 'issue_number', None) or (
                str(link.gitlab_issue_iid) if link.gitlab_issue_iid else None
            )
            project_ref = getattr(link, 'tracker_project_ref', None) or (
                str(link.gitlab_project_id) if link.gitlab_project_id else None
            )
            if not issue_number or not project_ref:
                logger.error(f"Cannot sync finding {finding_id}: missing issue_number or project_ref on IssueLink #{link.id}")
                return failed(f"the link (#{link.id}) has no issue number or project reference")

            try:
                from services.issue_tracker import registry
                connection_id = registry.link_connection_id(link)
                if tracker_factory is not None:
                    # INTG-03 part C2: the key of the link's connection (the tracker type when it names none).
                    tracker = tracker_factory(registry.connection_key(tracker_type, connection_id))
                else:
                    tracker = registry.build_tracker(registry.get_tracker, tracker_type, connection_id)
            except Exception as te:
                logger.error(f"Cannot get tracker '{tracker_type}' for sync: {te}")
                from utils.errors import log_internal_error
                return failed(f"the {tracker_type} tracker is not available: {type(te).__name__} "
                              f"(reference {log_internal_error('ISSUE_SYNC', te)})")

            # SEC-082b L10: a Jira workflow policy and Azure Boards state names are read from the link's own Project's
            # binding, never from another Project's binding of the same connection and key.
            scope = getattr(tracker, 'scope_to_project', None)
            if callable(scope) and tracker_type in ('jira', 'azure_devops'):
                from services.issue_target_service import project_id_of_finding
                scope(project_id_of_finding(finding_id))

            # Order matters, and it is the same for both directions: the tracker first, then the claim on the link's
            # status, then the comment — and only the sync that won the claim comments.
            #  * Closing/reopening an issue that is already in that state is a no-op on the tracker, so two
            #    overlapping syncs may both do it; only the comment must happen once (see _claim_status_change).
            #  * A change the tracker refused is not recorded and not announced; the link keeps its status and the
            #    next sync retries. (The comment used to go out first, so a refused close or reopen — every reopen
            #    on a tracker without reopen support — was announced again on every sweep.)
            #  * A crash between the tracker and the claim loses nothing: the next sync repeats the no-op and then
            #    wins the claim. A crash between the claim and the comment loses the comment, never doubles it.
            if needs_close:
                logger.info(f"Closing {tracker_type} issue #{issue_number} for Finding #{finding_id} ({reason})")

                link_id = link.id
                ok, err = _close(tracker, project_ref, issue_number, close_reason_of(finding))
                if not ok:
                    logger.error(f"Failed to close {tracker_type} issue #{issue_number}: {err}")
                    return _settle_refusal(link_id, tracker, project_ref, err, 'close refused', failed)

                if not _claim_status_change(link_id, 'opened', 'closed'):
                    logger.info(f"Finding #{finding_id}: its link is no longer 'opened' (another sync closed it, "
                                f"or the link is gone); not posting a second comment on {tracker_type} issue "
                                f"#{issue_number}.")
                    return SYNC_CLOSED
                logger.info(f"Successfully closed {tracker_type} issue #{issue_number}.")
                # The claim's winner is the one sync that changed the status: it clears the error and audits (R6).
                from services.issue_link_health_service import audit, clear_link_error
                clear_link_error(link_id)
                audit('issue_auto_closed', finding_id,
                      f"Closed {tracker_type} issue #{issue_number} in {project_ref}: the finding is {reason}"
                      f"{_via(tracker)}")

                comment = f"**Auto-closed**: Finding #{finding_id} has been marked as **{reason}**."
                comment_ok, comment_err = tracker.add_comment(project_ref, issue_number, comment)
                if not comment_ok:
                    logger.warning(f"Failed to add auto-close comment to issue #{issue_number}: {comment_err}; "
                                   f"queued for retry")
                    _queue_comment_retry(finding_id=finding_id, link_id=link_id, tracker_type=tracker_type,
                                         project_ref=project_ref, issue_number=issue_number, body=comment,
                                         failure=comment_err)
                return SYNC_CLOSED

            else:
                logger.info(f"Reopening {tracker_type} issue #{issue_number} for Finding #{finding_id} (active again)")

                link_id = link.id
                ok, err = tracker.reopen_issue(project_ref, issue_number)
                if not ok:
                    logger.error(f"Failed to reopen {tracker_type} issue #{issue_number}: {err}")
                    return _settle_refusal(link_id, tracker, project_ref, err, 'reopen refused', failed)

                if not _claim_status_change(link_id, 'closed', 'opened'):
                    logger.info(f"Finding #{finding_id}: its link is no longer 'closed' (another sync reopened it, "
                                f"or the link is gone); not posting a second comment on {tracker_type} issue "
                                f"#{issue_number}.")
                    return SYNC_REOPENED
                logger.info(f"Successfully reopened {tracker_type} issue #{issue_number}.")
                from services.issue_link_health_service import audit, clear_link_error
                clear_link_error(link_id)
                audit('issue_auto_reopened', finding_id,
                      f"Reopened {tracker_type} issue #{issue_number} in {project_ref}: the finding is active again")

                comment = f"**Auto-reopened**: Finding #{finding_id} is active again."
                comment_ok, comment_err = tracker.add_comment(project_ref, issue_number, comment)
                if not comment_ok:
                    logger.warning(f"Failed to add auto-reopen comment to issue #{issue_number}: {comment_err}; "
                                   f"queued for retry")
                    _queue_comment_retry(finding_id=finding_id, link_id=link_id, tracker_type=tracker_type,
                                         project_ref=project_ref, issue_number=issue_number, body=comment,
                                         failure=comment_err)
                return SYNC_REOPENED

        except Exception as e:
            logger.error(f"Error syncing finding {finding_id}: {e}")
            db.session.rollback()
            from utils.errors import log_internal_error
            return failed(f"{type(e).__name__} (reference {log_internal_error('ISSUE_SYNC', e)})")


def sync_risk_acceptance_issue_comment(finding_id, message, due_date=None):
    """Queue a comment (and, with `due_date`, a due-date write) on a finding's
    linked tracker issue, if one exists and is currently open — the
    mechanism for Risk Acceptance lifecycle events (approved / expired),
    since sync_single_finding() deliberately never closes an issue for a
    risk-accepted finding (see its "Risk Accepted" branch). No-ops quietly
    if there's no linked issue; the due date is owed only on a tracker that
    can take one (only GitLab today), the comment on every tracker, so the
    acceptance is at least visible.

    INTG-02 part B (R3): nothing is posted here. The two obligations go to the
    delivery queue (`issue_delivery_service.stage_issue_comment`), so the
    approval request no longer waits for the tracker, and a refused comment
    is retried with backoff instead of being logged once and lost. Each is an
    obligation of its own: a comment that went out is not posted again because
    the due date was refused.

    :param finding_id: NativeFinding id
    :param message: Comment body (markdown)
    :param due_date: 'YYYY-MM-DD' string/date, or None to leave the due date alone
    :return: the number of obligations staged (0, 1 or 2)
    """
    link = IssueLink.query.filter_by(finding_id=finding_id, status='opened').first()
    if not link or not link.is_linked or not link.issue_number or not link.tracker_project_ref:
        return 0

    try:
        from services.issue_delivery_service import stage_issue_comment
        return stage_issue_comment(finding_id=finding_id, link_id=link.id, tracker_type=link.tracker_type,
                                   project_ref=link.tracker_project_ref, issue_number=link.issue_number,
                                   body=message, due_date=str(due_date) if due_date else None,
                                   reason='risk acceptance')
    except Exception as e:
        logger.error(f"The Risk Acceptance comment on finding #{finding_id}'s issue could not be queued: {e}")
        return 0


def bulk_create_issues(app, finding_ids, project_path, tracker_type, dashboard_url, actor=None):
    """
    Creates tracker issues for a batch of findings, one after the other, in the calling thread. Each finding is
    isolated — one failure does not abort the rest of the batch (same isolation pattern as sync_single_finding).

    Since INTG-02 part B the bulk action does not call this: it stages one `issue_create` obligation per finding
    (`issue_delivery_service.stage_issue_creations`) and the minute job delivers them, paced and retried, through
    the same `create_issue_for_finding`. This synchronous batch stays for scripts and tests.

    Every finding goes through `issue_creation_service.create_issue_for_finding`, the same function as the
    single form (INTG-02, part A): the claim on the finding is taken before the tracker is called, so a finding
    another request linked -- or is linking right now -- since the route's synchronous pre-filter is skipped
    without a tracker call, and no second issue is opened. The link and its audit row commit together
    (AUDIT-09).

    `actor` is the `utils.audit.human_actor` snapshot the route takes BEFORE this runs in a
    background thread, where flask_login.current_user is not available. It used to be three
    plain strings rebuilt into a hand-made AuditLog with no user id, which the audit table
    classified as 'anonymous' (AUDIT-09). A caller that names nobody gets a named system actor.
    """
    from utils.audit import system_actor
    from services import issue_creation_service as creation
    actor = actor or system_actor('Bulk issue creation')
    with app.app_context():
        dojo_service = app.config.get('DOJO_SERVICE')
        if not dojo_service:
            logger.error("Bulk Issue Create: DOJO_SERVICE not available.")
            return

        from services.issue_target_service import creation_decision, project_id_of_finding
        from services.issue_tracker import registry
        # One adapter per connection: each finding's Project decides it (its binding's connection, else the target's
        # own; INTG-05 part A with INTG-03 part C2). A refused finding gets none; the creation itself refuses it.
        trackers = {}

        def tracker_for(fid):
            decision = creation_decision(project_id_of_finding(fid), tracker_type, project_path)
            if not decision.allowed:
                return None
            key = registry.connection_key(tracker_type, decision.connection_id)
            if key not in trackers:
                trackers[key] = registry.build_tracker(registry.get_tracker, tracker_type, decision.connection_id)
            return trackers[key]

        success, failed, skipped = 0, 0, 0
        logger.info(f"Bulk Issue Create: starting for {len(finding_ids)} finding(s) -> {project_path}")

        for fid in finding_ids:
            try:
                tracker = tracker_for(fid)
                outcome = creation.create_issue_for_finding(
                    fid, project_path, tracker_type, actor=actor, dashboard_url=dashboard_url,
                    tracker=tracker, detail_suffix=' (bulk, async)')
            except Exception as e:
                logger.error(f"Bulk Issue Create: error for finding {fid}: {e}")
                db.session.rollback()
                failed += 1
                continue
            if outcome.status in (creation.CREATED, creation.RECOVERED):
                success += 1
            elif outcome.status in (creation.ALREADY_LINKED, creation.IN_PROGRESS, creation.UNVERIFIED,
                                    creation.FINDING_CLOSED, creation.COVERED_BY_GROUP):
                skipped += 1
            else:
                failed += 1
                logger.error(f"Bulk Issue Create: failed for finding {fid}: {outcome.status} "
                             f"{outcome.error or outcome.reference or ''}".rstrip())

        logger.info(
            f"Bulk Issue Create finished: {success} created, {failed} failed, "
            f"{skipped} skipped (already linked, being created, or closed)."
        )
