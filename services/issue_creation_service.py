"""
services/issue_creation_service.py -- one tracker issue per finding: claim, then create, then complete.

INTG-02, part A (R1, R12). The single "Create issue" form and the bulk action both come through
`create_issue_for_finding`, and the order inside it is what keeps "one finding, one issue" true in the tracker,
not only in the table:

1. **Claim.** An `issue_link` row is inserted in `link_state='creating'`, under the unique index on `finding_id`,
   and committed at once. Two requests for one finding -- a double click, a single and a bulk creation at the
   same moment, two pods -- both try; the index lets one in, the other reads the row the first one left and
   answers "being created" (or "already linked" once it is complete). Before this the order was check, call the
   tracker, insert: both checks passed, both issues were opened, and the second insert was an unhandled
   `IntegrityError` (a 500) on the single path (H9).
2. **Tracker.** The issue is created with a stable marker in its body (`secops-finding:<id>`, `finding_marker`),
   so the issue can be found again from the finding alone.
3. **Complete.** The row moves to `linked` with the number, URL and the tracker's own stable id (R12), in the
   transaction that also holds the audit row. A refusal or an exception from the tracker releases the claim (the
   row is deleted) so the person can try again; nothing was created.

A crash between 2 and 3 -- a killed pod, a lost worker, a timeout in the request -- leaves a `creating` row with an
issue behind it that the table does not know. `recover_claim` settles such a row once it is older than
`CLAIM_TIMEOUT`: the tracker is searched for the marker, and the issue found is linked (never a second one opened);
when nothing carries the marker the row is released. The 20-minute issue sync sweep runs this over every stale claim
(`recover_stale_claims`), and the single form runs it at once when the person's click meets a stale claim, so nobody
waits for the sweep.

The claim is deliberately not the delivery queue: part B (the outbox, `services/issue_delivery_service.py`) hands
each bulk creation to this function as an obligation, and it is the claim that makes a second delivery of the same
obligation safe (ALREADY_LINKED, IN_PROGRESS and UNVERIFIED are answers, not second issues).
"""
import logging
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from flask import current_app
from sqlalchemy.exc import IntegrityError

from models import db
from models.dashboard import IssueLink, LINK_CREATING, LINK_LINKED, LINK_ORPHANED
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

#: How long a `creating` row is trusted to belong to a creation still in flight. A creation is one assignee lookup
#: and one create call, each under a 10 s HTTP timeout (the GitLab lookup 15 s), so a claim older than this was left
#: behind by a crash and is recovered or released. A claim that outlives it while its creation is still running
#: (the tracker answering after minutes) is handled too: the completion finds its row gone and adopts the issue
#: under a fresh row.
CLAIM_TIMEOUT = timedelta(minutes=10)

#: The marker's prefix; `finding_marker(41)` is `secops-finding:41`. It goes into the issue body (an HTML comment on
#: the Markdown trackers, a last line on Jira) and is what a recovery searches for. Stable across renames of the
#: instance and of the project, since it names only the finding.
MARKER_PREFIX = 'secops-finding:'

#: Outcomes of `create_issue_for_finding`.
CREATED = 'created'                    # the issue was created and the link completed
RECOVERED = 'recovered'                # a stale claim met on the way was recovered: the issue existed, now linked
ALREADY_LINKED = 'already_linked'      # the finding has a linked issue
IN_PROGRESS = 'in_progress'            # another request holds a fresh claim on the finding
UNVERIFIED = 'unverified'              # a stale claim could not be settled (the tracker could not be asked)
FINDING_CLOSED = 'finding_closed'      # no issue for a closed finding
FINDING_NOT_FOUND = 'finding_not_found'
FAILED = 'failed'                      # the tracker refused or the call raised; the claim was released
ORPHANED = 'orphaned'                  # the issue exists but the finding got another link meanwhile (see below)
COVERED_BY_GROUP = 'covered_by_group'  # INTG-12 part C, K55 a: the finding is in an SCA group, whose issue tracks it

#: Outcomes of `recover_claim`.
CLAIM_RECOVERED = 'recovered'
CLAIM_RELEASED = 'released'
CLAIM_UNVERIFIED = 'unverified'

_LOG_TAG = 'ISSUE_TRACKER_CREATE'
_LOOKUP_LOG_TAG = 'ISSUE_TRACKER_LOOKUP'


@dataclass
class CreateOutcome:
    """What `create_issue_for_finding` did. `link` is the finding's link where one exists after the call (created,
    recovered, already linked, in progress); `error` a sentence the caller may show (the adapter's, SEC-10 already
    applied); `reference` the correlation id of an exception, for a flash with no text of its own; `result` the
    tracker's answer when the issue exists but is not linked (ORPHANED)."""
    status: str
    link: Optional[IssueLink] = None
    error: Optional[str] = None
    reference: Optional[str] = None
    result: Optional[dict] = None

    @property
    def issue_number(self):
        if self.link is not None:
            return self.link.display_issue_number
        return (self.result or {}).get('number')

    @property
    def issue_url(self):
        if self.link is not None:
            return self.link.display_issue_url
        return (self.result or {}).get('url')


def finding_marker(finding_id):
    """The stable marker of `finding_id`'s issue: what its body carries, and what a recovery looks for."""
    return f"{MARKER_PREFIX}{int(finding_id)}"


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive_utc(value):
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def claim_is_stale(link, now=None):
    """Whether `link` is a `creating` row older than CLAIM_TIMEOUT. A claim with no time counts as stale."""
    if link is None or link.link_state != LINK_CREATING:
        return False
    created = _naive_utc(link.created_at)
    if created is None:
        return True
    return created < (now or _now()) - CLAIM_TIMEOUT


def _fmt_date(val):
    if not val:
        return None
    if isinstance(val, (datetime, date)):
        return val.strftime('%Y-%m-%d')
    return str(val)[:10]


def default_description(finding, finding_id, dashboard_url=''):
    """The issue body when the caller gives none: the bulk action's report, with the finding's page at its end.

    INTG-05 part E: `IssueBody` rendered with `to_markdown` (GitLab and GitHub take it as it is; Jira and Azure Boards
    render the same `IssueBody` themselves, `issue_fields_for`). The title and severity are read as this function always
    read them (`finding['title']`, `finding['severity']`: a missing key raises, None reads "None"), so the GitLab body
    stays byte for byte what it was (`tests/test_intg_05_rendering.py` keeps a frozen copy of the old writer), except
    that an `@` in the scanner's text is written `(at)` since INTG-12 (`render.fold_mentions`)."""
    from services.issue_tracker.render import IssueBody, fold_mentions
    body = IssueBody.from_finding(finding, finding_id, dashboard_url)
    return replace(body, title=fold_mentions(f"{finding['title']}"), severity=f"{finding['severity']}").to_markdown()


def _embed_marker(tracker, description, marker):
    """The body with the marker, the way this tracker wants it. A tracker object without `embed_marker` (a test's
    recording fake) gets the base rule: an HTML comment."""
    embed = getattr(tracker, 'embed_marker', None)
    if embed is None:
        from services.issue_tracker.base import BaseIssueTrackerService
        embed = BaseIssueTrackerService.embed_marker
    return embed(description, marker)


def _link_values(tracker_type, project_ref, result):
    """The link's columns from a tracker's create/lookup result. The legacy GitLab columns are filled for GitLab
    (`gitlab_project_id` from the issue itself now: the adapter's result never carried the key the single route
    read it from, so it was only ever set when the target was typed as a number)."""
    number = result.get('number')
    url = result.get('url')
    issue_id = result.get('issue_id')
    values = {
        'issue_number': str(number) if number is not None else None,
        'issue_url': url,
        'tracker_issue_id': str(issue_id) if issue_id not in (None, '') else None,
    }
    if tracker_type == 'gitlab':
        values['gitlab_issue_url'] = url
        values['gitlab_issue_iid'] = int(number) if str(number or '').isdigit() else None
        project_id = result.get('project_id')
        if project_id in (None, '') and str(project_ref).isdigit():
            project_id = int(project_ref)
        try:
            values['gitlab_project_id'] = int(project_id) if project_id not in (None, '') else None
        except (TypeError, ValueError):
            values['gitlab_project_id'] = None
    return values


def _existing(finding_id):
    return db.session.query(IssueLink).filter_by(finding_id=finding_id).first()


def _takes_labels(tracker):
    """Whether labels may be sent to `tracker`: its capabilities name `labels` (all four trackers do), or it states none
    (a test's recording fake), which is today's call."""
    capabilities = getattr(tracker, 'capabilities', None)
    if isinstance(capabilities, (set, frozenset)):
        return 'labels' in capabilities
    return True


def _takes_issue_fields(tracker):
    """Whether the adapter takes the binding's and the finding's fields (`issue_fields=`): a tracker whose capabilities
    name `issue_type` (Jira since INTG-05 part C). A test's fake, and every other tracker, gets today's call."""
    capabilities = getattr(tracker, 'capabilities', None)
    return isinstance(capabilities, (set, frozenset)) and 'issue_type' in capabilities


def issue_fields_for(binding, finding, finding_id, project_id, dashboard_url='', *, body=None):
    """What a Jira issue or an Azure Boards work item takes beyond the common call (INTG-05 parts C and D): the
    binding's issue type (Jira's id, Azure Boards' type name), Jira's security level and the priority its map gives the
    finding's severity, Azure Boards' area and iteration paths and whether the type takes a priority (none of them
    without a binding: a legacy target keeps `Bug` and the project's own defaults), and the finding's page, title,
    severity and Project for the body, the remote link and the hyperlink. `body` is the `IssueBody` when the issue has
    the default body (scanner text then stays text in ADF and is escaped in HTML)."""
    from services.issue_tracker.jira import priority_for
    fields = {
        'finding_id': int(finding_id),
        'finding_url': f"{dashboard_url or ''}/finding/{finding_id}",
        'finding_title': finding.get('title'),
        'severity': finding.get('severity'),
        'dashboard_url': dashboard_url or '',
        'body': body,
        'issue_type_id': None,
        'security_level_id': None,
        'priority': None,
        'issue_type': None,
        'area_path': None,
        'iteration_path': None,
        'send_priority': True,
    }
    if project_id:
        from models.native import NativeProject
        project = db.session.get(NativeProject, project_id)
        fields['project_name'] = project.name if project is not None else None
    try:
        from services.branding_service import BrandingService
        fields['site_name'] = BrandingService.get_branding_context().get('site_name')
    except Exception:
        fields['site_name'] = None
    if binding is not None:
        fields['issue_type_id'] = binding.issue_type_id or None
        fields['security_level_id'] = binding.security_level_id or None
        fields['priority'] = priority_for(finding.get('severity'), binding.priority_map)
        # INTG-05 part D: Azure Boards' fields (only an Azure DevOps binding fills them).
        fields['issue_type'] = binding.issue_type or None
        fields['area_path'] = binding.area_path or None
        fields['iteration_path'] = binding.iteration_path or None
        state = binding.state_names.get('azure_devops') if isinstance(binding.state_names, dict) else None
        if isinstance(state, dict) and state.get('priority') is False:
            fields['send_priority'] = False
    return fields


def _connection_id_of(tracker):
    """The saved connection the adapter writes through (`issue_link.connection_id`, INTG-03 part C2), or None: the
    legacy connection (a link without a saved one) or a test's adapter."""
    value = getattr(tracker, 'connection_id', None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def refusal_of(decision):
    """The failure a creation the Project's binding refuses answers with (`issue_target_service.creation_decision`):
    `target_refused`, so a queued creation is settled at once, not retried (a person requeues it once the binding
    offers the target again)."""
    from services.issue_target_service import PROBLEM_MSGID, REFUSED_DISABLED
    from services.issue_tracker.errors import TARGET_REFUSED, TrackerFailure
    if decision.reason == REFUSED_DISABLED:
        message = ("The project's issue tracker binding is disabled, or its connection is disabled or does not "
                   "handle issues (Integrations › Connections).")
    elif decision.problem in PROBLEM_MSGID:
        # ISSUE-AUTOBIND-01: the project has no target, and why (fixed text, never a tracker's words).
        message = f"The project has no issue tracker target. {PROBLEM_MSGID[decision.problem]}"
    else:
        message = "The target is not the one bound to the finding's project."
    return TrackerFailure(message, error_class=TARGET_REFUSED)


#: What `_claim` answers for a finding that is in an SCA group (INTG-12 part C): no claim, and none to read.
_IN_GROUP = object()


def binding_only(decision):
    """`decision` for work an issue rule staged (INTG-12): allowed only through a resolved target (the Project's
    binding, a default, or the automatic target: ISSUE-AUTOBIND-01). The bridge's legacy rule (`ALLOWED_LEGACY` and
    `ALLOWED_BOUND`, a Project without a target) is refused as unbound, with the resolution's problem, so `refusal_of`
    answers `target_refused`; a person's own creation keeps the decision as it is."""
    from services.issue_target_service import ALLOWED_BINDING, ALLOWED_RESOLVED, REFUSED_UNBOUND, TargetDecision
    if decision.allowed and decision.reason not in (ALLOWED_BINDING, ALLOWED_RESOLVED):
        return TargetDecision(False, REFUSED_UNBOUND, decision.bound, problem=decision.problem)
    return decision


def _claim(finding_id, tracker_type, project_ref, connection_id=None):
    """Insert the `creating` row for `finding_id` and commit it; the row's id, or None when the finding has one, or
    `_IN_GROUP` when the finding is in an SCA group (K55 a: the group's issue tracks it).

    The unique index on `finding_id` is the arbiter: the INSERT that violates it fails, inside a SAVEPOINT so
    nothing else the session holds is lost. Only that violation (SQLSTATE 23505 on `issue_link_finding_id_key`) means
    "the finding has a row"; any other IntegrityError is rolled back and raised (ISSUE-CLAIM-HOTFIX). On PostgreSQL the second of two concurrent INSERTs of one key waits for
    the first transaction to end, then fails (it committed) or goes through (it rolled back); the claim is committed
    here, before any tracker call, so that wait is short and the row is visible to every worker of every pod.

    INTG-12 part C: the claim first takes the finding's transaction lock (`issue_group_service.lock_finding`), which
    the rule engine also takes before it adds a finding to a group, and then looks for a membership. Whichever of the
    two commits first, the other sees it: a finding is never both in a group and claimed for an issue of its own.
    The lock ends with this transaction (committed here on every path).

    The id, not the object: the commit expires the object, and reading it after the tracker call would reload a
    row that a recovery on another pod may have released by then (ObjectDeletedError).
    """
    from services import issue_group_service as groups
    groups.lock_finding(db.session, finding_id)
    if groups.group_of_finding(db.session, finding_id) is not None:
        db.session.commit()
        return _IN_GROUP
    link = IssueLink(finding_id=finding_id, tracker_type=tracker_type, tracker_project_ref=project_ref,
                     connection_id=connection_id, link_state=LINK_CREATING, status='opened', created_at=_now())
    try:
        with db.session.begin_nested():
            db.session.add(link)
            db.session.flush()
            claim_id = link.id
    except IntegrityError as exc:
        if not groups._is_unique_violation(exc, groups.FINDING_CLAIM_KEY):
            # ISSUE-CLAIM-HOTFIX: not the finding's claim (a NOT NULL the schema holds, a CHECK, another key). Read as
            # "claimed", it answered IN_PROGRESS for a finding nobody was creating, forever. Raised, after the
            # rollback that ends the transaction and the finding's lock; the caller answers FAILED with a reference.
            db.session.rollback()
            raise
        db.session.commit()     # nothing to commit: this ends the transaction, and with it the finding's lock
        return None
    db.session.commit()
    return claim_id


def _release(link_id):
    """Delete the claim `link_id` if it is still a claim; True when this call did. A completed row is never
    deleted here: the condition on `link_state` is the guard against a creator that finished meanwhile."""
    deleted = db.session.execute(
        db.delete(IssueLink)
        .where(IssueLink.id == link_id, IssueLink.link_state == LINK_CREATING)
        .execution_options(synchronize_session=False)
    )
    db.session.commit()
    return deleted.rowcount == 1


def _complete(link_id, finding_id, tracker_type, project_ref, result, *, actor, action, detail):
    """Move the claim to `linked` with the tracker's answer, the audit row in the same transaction; the refreshed
    row, or None when the row is no longer a claim (released by a recovery, or completed by another recovery)."""
    from utils.audit import forward_audit, log_action
    updated = db.session.execute(
        db.update(IssueLink)
        .where(IssueLink.id == link_id, IssueLink.link_state == LINK_CREATING)
        .values(link_state=LINK_LINKED, **_link_values(tracker_type, project_ref, result))
        .execution_options(synchronize_session=False)
    )
    if updated.rowcount != 1:
        db.session.rollback()
        return None
    entry = log_action(action, target_type='finding', target_id=finding_id, detail=detail,
                       actor=actor, session=db.session, commit=False)
    db.session.commit()
    forward_audit(entry)
    link = db.session.get(IssueLink, link_id)
    db.session.refresh(link)
    return link


def _adopt(finding_id, tracker_type, project_ref, result, *, actor, action, detail, connection_id=None):
    """A fresh `linked` row for an issue that exists in the tracker while the finding has no row (the claim was
    released under a creation that outlived CLAIM_TIMEOUT, or under a concurrent recovery); the row, None when the
    finding got a row meanwhile, or `_IN_GROUP` when it joined an SCA group meanwhile (R12C-03, K55 a: the group's
    issue tracks it, and it gets no issue of its own).

    The finding's transaction lock (`issue_group_service.lock_finding`) is taken first, as the claim and the rule
    engine take it, so the look at the group and the INSERT cannot interleave with the engine adding the finding to
    a group."""
    from services import issue_group_service as groups
    from utils.audit import forward_audit, log_action
    groups.lock_finding(db.session, finding_id)
    if groups.group_of_finding(db.session, finding_id) is not None:
        db.session.commit()     # nothing to commit: this ends the transaction, and with it the finding's lock
        return _IN_GROUP
    link = IssueLink(finding_id=finding_id, tracker_type=tracker_type, tracker_project_ref=project_ref,
                     connection_id=connection_id, link_state=LINK_LINKED, status='opened', created_at=_now(),
                     **_link_values(tracker_type, project_ref, result))
    try:
        with db.session.begin_nested():
            db.session.add(link)
            db.session.flush()
    except IntegrityError as exc:
        if not groups._is_unique_violation(exc, groups.FINDING_CLAIM_KEY):
            db.session.rollback()
            raise
        db.session.rollback()
        return None
    entry = log_action(action, target_type='finding', target_id=finding_id, detail=detail,
                       actor=actor, session=db.session, commit=False)
    db.session.commit()
    forward_audit(entry)
    return link


def _finding_is_open(finding_id, finding):
    """The single form's and the bulk action's rule: the finding is open (`FindingsService.is_robust_active`; a
    finding that is `active` but accepted, a false positive, a duplicate or out of scope needs no ticket). The finding
    dict's own `active` (the robust one) is the fallback for a service that returns no row (a test's mocked service)."""
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    row = db.session.get(NativeFinding, finding_id)
    if row is not None:
        return FindingsService.is_robust_active(row)
    return bool(finding.get('active', True))


def create_issue_for_finding(finding_id, project_ref, tracker_type, *, actor=None, dashboard_url='',
                             title=None, description=None, tracker=None, detail_suffix='', added_labels=(),
                             binding_required=False):
    """Create `finding_id`'s tracker issue in `project_ref` on `tracker_type`: claim, tracker, complete.

    The one function behind the single form and the bulk action (INTG-02, part A). Returns a `CreateOutcome`; see
    the module docstring for the order and the outcomes. `actor` is the audit actor (the person, snapshotted by
    the route; a system actor by default); `title` and `description` override the finding's title and the default
    body; `tracker` is a ready adapter (the delivery builds one per connection); `detail_suffix` ends the audit
    detail (the bulk action's "(bulk, async)"); `added_labels` are labels added after the fixed four and the
    binding's (INTG-12 part A: the issue rules' `secops-auto`), for a tracker that takes labels. `binding_required`
    (the issue rules' creations) refuses everything but the Project's binding (`binding_only`): no legacy target.

    Where the issue goes is read on the server here (`issue_target_service.creation_decision`): a Project with a
    binding gets its target only, through the binding's connection, and a binding that offers nothing refuses with
    `target_refused` (`refusal_of`); without a binding the target's own connection (C2's rule). A ready `tracker`
    must be the one that decision names (the delivery and `bulk_create_issues` build it from the same decision).
    The link's `connection_id` is the adapter's saved connection (`_connection_id_of`).

    A finding that is not open gets no claim and no issue, as before. The claim is released when the tracker
    refuses or the call raises, so the finding is free again at once; only a crash leaves a claim behind, and
    `recover_claim` settles it.
    """
    from utils.audit import log_action, system_actor
    actor = actor or system_actor('Issue creation')
    tracker_type = tracker_type or 'gitlab'

    dojo_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config.get('DOJO_SERVICE')
    if dojo_service is None:
        logger.error("Issue creation for finding #%s: the findings service is not available.", finding_id)
        return CreateOutcome(FAILED)

    finding = dojo_service.get_finding_by_id(finding_id)
    if not finding:
        return CreateOutcome(FINDING_NOT_FOUND)
    if not _finding_is_open(finding_id, finding):
        return CreateOutcome(FINDING_CLOSED)

    # Where the issue goes, read on the server now (INTG-05 part A with INTG-03 part C2): the resolved target and its
    # connection (the Project's binding, or the automatic target of ISSUE-AUTOBIND-01), else the bridge's target on
    # the connection of its repository's host (or the legacy rule). A target without a row (the automatic one) has no
    # `binding`: `issue_fields_for` and the labels take the model's defaults.
    try:
        from services.issue_target_service import (ALLOWED_BINDING, ALLOWED_RESOLVED, creation_decision,
                                                   project_id_of_finding)
        finding_project_id = project_id_of_finding(finding_id)
        decision = creation_decision(finding_project_id, tracker_type, project_ref)
        if binding_required:
            decision = binding_only(decision)
        extra_labels = []
        binding = None
        if decision.allowed and decision.reason in (ALLOWED_BINDING, ALLOWED_RESOLVED):
            # INTG-05 part B: the binding's extra labels go with the fixed four (GitHub's, Jira's and Azure DevOps'
            # binding forms offer them); part C: Jira also takes the binding's issue type, security level and
            # priorities; part D: Azure Boards its work item type and area and iteration paths. The row is the one that
            # answered: the Project's own, or a Product's or the installation's default (ISSUE-AUTOBIND-01 part C);
            # the automatic target has none and takes the model's defaults.
            from services import issue_binding_service as bindings
            binding = decision.row
            extra_labels = bindings.extra_labels(binding)
    except Exception as e:
        return CreateOutcome(FAILED, reference=log_internal_error(_LOG_TAG, e))
    if not decision.allowed:
        logger.warning("Issue creation for finding #%s in %s (%s) was refused: the project's binding (%s).",
                       finding_id, project_ref, tracker_type, decision.reason)
        return CreateOutcome(FAILED, error=refusal_of(decision))

    if tracker is None:
        try:
            from services.issue_tracker import registry
            tracker = registry.build_tracker(registry.get_tracker, tracker_type, decision.connection_id)
        except Exception as e:
            # A tracker client's exception can carry the API response and URL: the log gets it, the caller a reference.
            return CreateOutcome(FAILED, reference=log_internal_error(_LOG_TAG, e))
    connection_id = _connection_id_of(tracker)

    # 1. The claim. A collision is read, not raised: the row that exists says what to answer, and a stale one is
    #    settled right here so the person does not wait for the sweep.
    claim_id = None
    for _attempt in range(3):
        try:
            claim_id = _claim(finding_id, tracker_type, project_ref, connection_id)
        except IntegrityError as e:
            # Not the finding's claim key (ISSUE-CLAIM-HOTFIX): a failure with a reference, never "in progress".
            return CreateOutcome(FAILED, reference=log_internal_error(_LOG_TAG, e))
        if claim_id is _IN_GROUP:
            return CreateOutcome(COVERED_BY_GROUP, link=_group_link_of_finding(finding_id))
        if claim_id is not None:
            break
        existing = _existing(finding_id)
        if existing is None:
            continue    # released between the failed INSERT and this read: claim again
        if existing.is_linked:
            return CreateOutcome(ALREADY_LINKED, link=existing)
        if existing.is_orphaned:
            # The tracker no longer has the old issue (INTG-02 part C): the new one replaces the link.
            _replace_orphaned(existing, actor)
            continue
        if not claim_is_stale(existing):
            return CreateOutcome(IN_PROGRESS, link=existing)
        same_tracker = existing.tracker_type == tracker_type and existing.connection_id == connection_id
        settled = recover_claim(existing, tracker=tracker if same_tracker else None, actor=actor)
        if settled == CLAIM_RECOVERED:
            return CreateOutcome(RECOVERED, link=_existing(finding_id))
        if settled != CLAIM_RELEASED:
            return CreateOutcome(UNVERIFIED, link=existing)
        # released: the finding is free, claim it
    if claim_id is None:
        return CreateOutcome(IN_PROGRESS, link=_existing(finding_id))

    # 2. The tracker. ISSUE-ASSIGN-01: the assignee and the people the issue names are the Project's, from Access.
    from services import issue_people
    people = issue_people.resolve_issue_people_safely(finding_project_id, f"finding #{finding_id}")
    labels = ['Vulnerability', 'Security', finding['severity'], 'Status: Open']
    labels += [label for label in extra_labels if label.casefold() not in {str(x).casefold() for x in labels}]
    wanted = [str(label) for label in (added_labels or ()) if str(label).strip()]
    if wanted and _takes_labels(tracker):
        labels += [label for label in wanted if label.casefold() not in {str(x).casefold() for x in labels}]
    issue_title = (title or '').strip() or finding['title']
    edited = (description or '').strip()
    if edited and _takes_issue_fields(tracker):
        # SEC-082b M4: a tracker that renders the Markdown (Jira, Azure Boards) gets at most the render limit; it
        # could not keep more, and the renderer then cuts to its own limit before parsing.
        from services.issue_tracker.render import cap_source
        edited = cap_source(edited)
    body = edited or default_description(finding, finding_id, dashboard_url)
    body = _embed_marker(tracker, body, finding_marker(finding_id))
    extra = {}
    try:
        if _takes_issue_fields(tracker):
            from services.issue_tracker.render import IssueBody
            model = None if edited else IssueBody.from_finding(finding, finding_id, dashboard_url,
                                                               marker=finding_marker(finding_id))
            extra['issue_fields'] = issue_fields_for(binding, finding, finding_id, finding_project_id, dashboard_url,
                                                     body=model)
        ok, result = tracker.create_issue(project_ref, issue_title, body, labels=labels,
                                          assignee_email=people.assignee_email,
                                          start_date=_fmt_date(finding.get('date')),
                                          due_date=_fmt_date(finding.get('sla_expiration_date')), **extra)
    except Exception as e:
        reference = log_internal_error(_LOG_TAG, e)
        _release(claim_id)
        return CreateOutcome(FAILED, reference=reference)
    if not ok:
        error = result.get('error') if isinstance(result, dict) else str(result)
        logger.error("Issue creation for finding #%s in %s (%s) was refused: %s",
                     finding_id, project_ref, tracker_type, error)
        _release(claim_id)
        return CreateOutcome(FAILED, error=error)

    # 3. Complete. AUDIT-11 part B: the detail names the finding, its Project and Environment, the rule (in the
    #    suffix) and the issue's address, from the finding dict read above (no further query).
    from services.issue_audit_detail import finding_phrase, url_tail
    about = finding_phrase(finding_id, finding)
    detail = (f"Created {tracker_type} issue #{result.get('number')} in {project_ref} for {about}{detail_suffix}"
              f"{url_tail(result.get('url'))}")
    completed = _complete(claim_id, finding_id, tracker_type, project_ref, result, actor=actor,
                          action='issue_create', detail=detail)
    if completed is not None:
        issue_people.announce(tracker, tracker_type, project_ref, result, people, f"finding #{finding_id}")
        return CreateOutcome(CREATED, link=completed)

    # The claim was released while the tracker call ran: the creation outlived CLAIM_TIMEOUT and a sweep, or a
    # person's retry, found no issue yet and released it. The issue exists now; adopt it if the finding is still free.
    adopted = _adopt(finding_id, tracker_type, project_ref, result, actor=actor, action='issue_create',
                     detail=f"{detail}; linked after its claim had been released", connection_id=connection_id)
    if adopted is _IN_GROUP:
        # The finding joined an SCA group while the tracker call ran (R12C-03): the group's issue tracks it, so the
        # issue created here is not linked; it is recorded with its address for a person to close.
        logger.error("Issue creation for finding #%s: %s issue #%s (%s) was created but the finding joined an issue "
                     "group meanwhile; it is not linked.", finding_id, tracker_type, result.get('number'),
                     result.get('url'))
        log_action('issue_orphaned', target_type='finding', target_id=finding_id, actor=actor,
                   detail=f"{tracker_type} issue #{result.get('number')} at {result.get('url')} in {project_ref} was "
                          f"created for {about}{detail_suffix} but could not be linked: the finding joined an issue "
                          f"group meanwhile, whose issue tracks it")
        return CreateOutcome(ORPHANED, result=result)
    if adopted is not None:
        issue_people.announce(tracker, tracker_type, project_ref, result, people, f"finding #{finding_id}")
        return CreateOutcome(CREATED, link=adopted)
    # The finding got another link meanwhile (a retry claimed it, and may be opening a second issue): the issue
    # created here is recorded in the audit trail with its URL, so a person can close one of the two.
    logger.error("Issue creation for finding #%s: %s issue #%s (%s) was created but the finding was linked to "
                 "another issue meanwhile; it is not linked.",
                 finding_id, tracker_type, result.get('number'), result.get('url'))
    log_action('issue_orphaned', target_type='finding', target_id=finding_id, actor=actor,
               detail=f"{tracker_type} issue #{result.get('number')} at {result.get('url')} in {project_ref} was "
                      f"created for {about}{detail_suffix} but could not be linked: the finding was linked to "
                      f"another issue meanwhile")
    return CreateOutcome(ORPHANED, result=result)


def _group_link_of_finding(finding_id):
    """The issue row of the SCA group `finding_id` is in, or None (INTG-12 part C)."""
    from services import issue_group_service as groups
    group_id = groups.group_of_finding(db.session, finding_id)
    return groups.group_link(db.session, group_id) if group_id is not None else None


def _replace_orphaned(link, actor):
    """Delete the orphaned link `link` with its audit row (the old issue's URL kept there), so the finding can be
    claimed for a new issue; True when this call did. Guarded by `link_state = 'orphaned'`: a link restored by the
    drift sweep meanwhile is not touched, and the caller then reads it as linked."""
    from utils.audit import forward_audit, log_action
    link_id, finding_id = link.id, link.finding_id
    detail = (f"Replaced the orphaned link to {link.tracker_type or 'gitlab'} issue #{link.display_issue_number} at "
              f"{link.display_issue_url} in {link.tracker_project_ref} ({link.last_error_class or 'orphaned'}) "
              f"with a new issue")
    entry = log_action('issue_link_replaced', target_type='finding', target_id=finding_id, detail=detail,
                       actor=actor, session=db.session, commit=False)
    deleted = db.session.execute(
        db.delete(IssueLink)
        .where(IssueLink.id == link_id, IssueLink.link_state == LINK_ORPHANED)
        .execution_options(synchronize_session=False)
    )
    if deleted.rowcount != 1:
        db.session.rollback()
        return False
    db.session.commit()
    forward_audit(entry)
    return True


def recover_claim(link, tracker=None, actor=None):
    """Settle the stale claim `link`: CLAIM_RECOVERED, CLAIM_RELEASED or CLAIM_UNVERIFIED.

    The tracker is searched for the finding's marker (`find_issues_by_marker`, bounded by the claim's time). An
    issue that carries it is linked, and the row completed (`issue_link_recovered` in the audit trail; when more
    than one carries it the oldest is linked and the others are logged, since which one to close is a person's
    decision). When none carries it the claim is released: the creation never reached the tracker, and the finding
    is free again (`issue_claim_released`). A tracker that cannot be searched for a marker (only GitLab can today)
    also releases, with the possibility of an issue noted in the audit detail; the alternative, a finding that can
    never get an issue again, is worse. When the tracker could not be asked (no answer, a refusal) the row stays as
    it is for the next sweep or the next click: CLAIM_UNVERIFIED.

    `tracker` is a ready adapter of the claim's tracker type; None builds one. The caller decides the row is stale
    (`claim_is_stale`); a row that stopped being a claim meanwhile is left alone: every write here is guarded by
    `link_state = 'creating'`.

    INTG-12 part C: an SCA group's claim (`group_id` set, no finding) is settled the same way from the group's marker
    (`issue_group_service.recover_group_claim`).
    """
    from utils.audit import system_actor
    if getattr(link, 'group_id', None) is not None:
        from services import issue_group_service
        return issue_group_service.recover_group_claim(link, tracker=tracker, actor=actor)
    actor = actor or system_actor('Issue creation recovery')
    # Everything the row says is read now: a commit below expires the object, and the row may be gone by then.
    link_id = link.id
    tracker_type = link.tracker_type or 'gitlab'
    connection_id = link.connection_id
    project_ref = link.tracker_project_ref
    finding_id = link.finding_id
    created = _naive_utc(link.created_at)
    marker = finding_marker(finding_id)

    if tracker is None:
        try:
            from services.issue_tracker import registry
            tracker = registry.build_tracker(registry.get_tracker, tracker_type, connection_id)
        except Exception as e:
            log_internal_error(_LOOKUP_LOG_TAG, e)
            return CLAIM_UNVERIFIED

    lookup = getattr(tracker, 'find_issues_by_marker', None)
    if lookup is None or not getattr(tracker, 'SUPPORTS_MARKER_LOOKUP', False):
        logger.warning("Stale issue claim for finding #%s: %s cannot be searched for %s; releasing the claim. "
                       "An issue may exist in %s.", finding_id, tracker_type, marker, project_ref)
        return _release_claim(link_id, finding_id, actor,
                              f"Released the stale issue claim on {tracker_type} {project_ref} without a tracker "
                              f"lookup ({tracker_type} cannot be searched for the marker); an issue carrying "
                              f"{marker} may exist there")

    created_after = created - timedelta(minutes=1) if created is not None else None
    try:
        ok, found = lookup(project_ref, marker, created_after=created_after)
    except Exception as e:
        log_internal_error(_LOOKUP_LOG_TAG, e)
        return CLAIM_UNVERIFIED
    if not ok:
        logger.warning("Stale issue claim for finding #%s: %s could not be searched for %s (%s); the claim stays "
                       "for the next attempt.", finding_id, tracker_type, marker, found)
        return CLAIM_UNVERIFIED

    found = issues_carrying(found, marker, f'finding #{finding_id}')
    if not found:
        return _release_claim(link_id, finding_id, actor,
                              f"Released the stale issue claim on {tracker_type} {project_ref}: no issue there "
                              f"carries {marker}")

    result = found[0]
    if len(found) > 1:
        logger.warning("Finding #%s: %s issues in %s carry %s (%s); linking #%s, the oldest. The others are "
                       "duplicates a person should close.", finding_id, len(found), project_ref, marker,
                       ', '.join(f"#{issue.get('number')}" for issue in found), result.get('number'))
    detail = (f"Linked {tracker_type} issue #{result.get('number')} in {project_ref}: it carried {marker} but "
              f"its creation was never recorded (recovered from a stale claim)")
    completed = _complete(link_id, finding_id, tracker_type, project_ref, result, actor=actor,
                          action='issue_link_recovered', detail=detail)
    if completed is not None:
        return CLAIM_RECOVERED
    # The row stopped being a claim under us: completed by its creator (the issue is linked) or released by a
    # concurrent recovery. In the second case the finding has no row and the issue exists: adopt it, or leave it
    # to whoever holds the finding now.
    adopted = _adopt(finding_id, tracker_type, project_ref, result, actor=actor,
                     action='issue_link_recovered', detail=detail, connection_id=connection_id)
    if adopted is _IN_GROUP:
        logger.warning("Finding #%s: %s issue #%s in %s carries %s, but the finding is in an issue group now; the "
                       "issue is not linked.", finding_id, tracker_type, result.get('number'), project_ref, marker)
        return CLAIM_RELEASED
    return CLAIM_RECOVERED if adopted is not None else CLAIM_RELEASED


#: `_description_of` when a lookup result carries no description to check.
_NO_DESCRIPTION = object()


def _description_of(result):
    """The description a marker lookup result carries: the result's own `description`, or the tracker's document in
    `raw` (GitLab's `description`, GitHub's `body`, Jira's `fields.description` as ADF or wiki text, Azure Boards'
    `fields['System.Description']`); `_NO_DESCRIPTION` when there is none."""
    if not isinstance(result, dict):
        return _NO_DESCRIPTION
    if 'description' in result:
        return result['description']
    raw = result.get('raw')
    if isinstance(raw, dict):
        for key in ('description', 'body'):
            if key in raw:
                return raw[key]
        fields = raw.get('fields')
        if isinstance(fields, dict):
            for key in ('description', 'System.Description'):
                if key in fields:
                    return fields[key]
    return _NO_DESCRIPTION


def issues_carrying(found, marker, what):
    """The lookup results whose description ends with `marker` as its last line (`render.marker_is_last`, R12C-09).

    Every tracker's search matches the marker anywhere in a description, so an issue that only names another
    finding's or group's marker in its text (a scanner's description, a person's edit) would be linked to the wrong
    claim. The body our adapters write always ends with the marker (`embed_marker`), so the check costs nothing on our
    own issues. A result without a description to read (a tracker whose adapter checks its own answer) is kept."""
    from services.issue_tracker.render import marker_is_last
    kept = []
    for result in found or []:
        description = _description_of(result)
        if description is _NO_DESCRIPTION or marker_is_last(description, marker):
            kept.append(result)
    if len(kept) != len(found or []):
        logger.warning("Stale issue claim for %s: %s issue(s) name %s without ending with it; they are not linked.",
                       what, len(found) - len(kept), marker)
    return kept


def _release_claim(link_id, finding_id, actor, detail):
    """Delete the claim with its audit row in one transaction; CLAIM_RELEASED either way (a row that is no longer a
    claim was settled by someone else, and the caller re-reads the finding's row)."""
    from utils.audit import forward_audit, log_action
    entry = log_action('issue_claim_released', target_type='finding', target_id=finding_id, detail=detail,
                       actor=actor, session=db.session, commit=False)
    deleted = db.session.execute(
        db.delete(IssueLink)
        .where(IssueLink.id == link_id, IssueLink.link_state == LINK_CREATING)
        .execution_options(synchronize_session=False)
    )
    if deleted.rowcount != 1:
        db.session.rollback()
        return CLAIM_RELEASED
    db.session.commit()
    forward_audit(entry)
    return CLAIM_RELEASED


def stale_claims(now=None):
    """The `creating` rows older than CLAIM_TIMEOUT, oldest first."""
    threshold = (now or _now()) - CLAIM_TIMEOUT
    return (db.session.query(IssueLink)
            .filter(IssueLink.link_state == LINK_CREATING, IssueLink.created_at < threshold)
            .order_by(IssueLink.id).all())


def recover_stale_claims(outcome=None, now=None):
    """Settle every stale claim (the sweep's step, run inside the issue sync's window); the counts by result.

    Reported to `outcome` (Job Health) only when there was a stale claim: recovered and released are the sweep's
    job done, an unverified claim is a failure it will retry. One adapter per connection for the run (the tracker
    type for a claim without a saved connection, `registry.connection_key`)."""
    from services.issue_tracker import registry
    counts = {CLAIM_RECOVERED: 0, CLAIM_RELEASED: 0, CLAIM_UNVERIFIED: 0}
    trackers = {}
    claims = stale_claims(now=now)
    for link in claims:
        tracker_type = link.tracker_type or 'gitlab'
        key = registry.connection_key(tracker_type, link.connection_id)
        if key not in trackers:
            try:
                trackers[key] = registry.build_tracker(registry.get_tracker, tracker_type, link.connection_id)
            except Exception as e:
                log_internal_error(_LOOKUP_LOG_TAG, e)
                trackers[key] = None
        try:
            settled = recover_claim(link, tracker=trackers[key]) if trackers[key] is not None \
                else CLAIM_UNVERIFIED
        except Exception as e:
            log_internal_error(_LOOKUP_LOG_TAG, e)
            db.session.rollback()
            settled = CLAIM_UNVERIFIED
        counts[settled] += 1
    if claims:
        logger.info("Stale issue claims: %s recovered, %s released, %s unverified.",
                    counts[CLAIM_RECOVERED], counts[CLAIM_RELEASED], counts[CLAIM_UNVERIFIED])
        if outcome is not None:
            outcome.report(processed=len(claims), succeeded=counts[CLAIM_RECOVERED] + counts[CLAIM_RELEASED],
                           failed=counts[CLAIM_UNVERIFIED])
    return counts
