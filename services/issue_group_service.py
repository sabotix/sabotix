"""services/issue_group_service.py -- one tracker issue per component and version (INTG-12 part C; K7 a, K54 a).

A rule written with `grouping='component_version'` (`issue_rule_service`) does not open one issue per finding of a
software component (SCA): the findings of one component and version in one Project become one group
(`models.native.NativeIssueGroup`, its findings `NativeIssueGroupMember`), and the group gets one issue ("log4j-core
2.14.1: 7 vulnerabilities (Critical 2, High 5)") that lists them. This module holds what a group is and how its issue
is opened; the rule engine decides which findings join which group, and the issue delivery queue opens the issue.

- **The key** (`group_identity`, `group_key`): the component's package name and version as the No-Fix reading names
  them (`no_fix_auto_ra_service.resolve_ecosystem_and_package`: a shaded jar's real artifact, a `<name>-<ver>.jar`
  file name, an npm scope, a pip extra), else the scanner's component name; compared case-insensitively. Every
  environment of the Project shares the group (K54 a); the body names each finding's environment. A finding without
  a version, or one that is not a package or an OS package (`GROUPABLE_CATEGORIES`), is never grouped.
- **One open group per (Project, key)** (`uq_issue_group_open_key`). A closed group takes no member (K60 a); part D
  closes and reopens groups, and opens a new one for the next finding of a closed group's component.
- **A finding is in one group at most** (`n_issue_group_member.finding_id` UNIQUE), and a group member gets no issue
  of its own (K55 a): `issue_creation_service._claim` refuses it. The rule engine and the claim both take the
  finding's transaction lock (`lock_finding`) before they look, so a person's click and the engine adding the finding
  to a group cannot both win: whichever commits first, the other sees it.
- **The issue is an `issue_link` row** with `group_id` set and `finding_id` NULL (migration 229). Its claim is the
  finding's claim with the group's unique index (`uq_issue_link_group`): `creating` first, committed, then the
  tracker, then `linked` with the audit row. The body carries `secops-group:<id>` (`group_marker`), and a crash
  between the tracker and the completion is recovered from it (`recover_group_claim`, called by
  `issue_creation_service.recover_claim` for a group's row). Polling, read-back, `orphaned` and pacing read the row as
  they read any other.
- **The body** is `render.IssueBody` (`group_body`), rendered by the tracker's own writer (Markdown, ADF, wiki,
  HTML); no new render path. The finding list, "Fixed in" (the highest first patched version our advisory table
  names for the members' CVEs; no line when unknown or when two versions cannot be ordered) and the scanners are text;
  the only addresses are the dashboard's (each finding's page, and the Project's page as the Dashboard line) and,
  for a component and version whose earlier group was closed, that group's own issue (`previous_issue_url`, K60 a).
  No scanner description, mitigation or reference text of a member goes into the body or the audit trail.
- **A member that joins later** is announced by one comment (`member_comment`; plan §3.2), owed through the delivery
  queue like any comment. `announced_at` records which members the issue already names, so a member listed in the
  body when the issue was created is not commented on again; a recovered issue names the members that had joined
  when its claim began (R12C-02).
- **A group without an issue takes no member** (R12C-01). A group is usable while it has an `issue_link` row or a
  creation still owed (`issue_owed_or_present`). The delivery that settles a creation without an issue (no open
  finding, a refusal for good, a dead letter) closes the group and lets its findings go (`dissolve_group`); the rule
  engine does the same with an open group it finds unusable, and a member joins only under the group's row lock
  (`lock_open_group`), so it cannot join a group closed meanwhile.
- **Names are plain text** (`_plain`): no markup character, no marker text (R12C-09), no `@` and no `www.` address
  (R12C-10); a recovery links an issue only when the marker is its description's last line
  (`issue_creation_service.issues_carrying`).
"""
import hashlib
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from models import db
from models.dashboard import IssueLink, LINK_CREATING, LINK_LINKED, LINK_ORPHANED
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

#: The group issue's marker prefix; `group_marker(5)` is `secops-group:5`. What the body carries and a recovery seeks.
GROUP_MARKER_PREFIX = 'secops-group:'
#: The source types (`finding_classification.source_type`) that are grouped: software packages and OS packages.
GROUPABLE_CATEGORIES = ('package', 'os')
STATE_OPEN = 'open'
STATE_CLOSED = 'closed'
#: The audit target of everything about a group.
AUDIT_TARGET = 'issue_group'
#: `pg_advisory_xact_lock(class, finding id)`: a finding's single-issue claim and its joining a group take it, so the
#: two cannot both happen (K55 a). 'isgr'.
FINDING_LOCK_CLASS = 0x69736772
#: The longest list the body carries; the rest is "and N more on the dashboard". A code constant: nobody tunes it.
BODY_MEMBER_LIMIT = 200
#: A title longer than this is cut (GitLab and GitHub take 255 characters): the one limit of `fold_title`, which
#: every tracker's title also passes through.
from services.issue_tracker.base import TITLE_MAX_LEN  # noqa: E402

#: Outcomes of `create_issue_for_group` beyond `issue_creation_service`'s (whose names it reuses).
GROUP_NOT_FOUND = 'group_not_found'
GROUP_CLOSED = 'group_closed'          # the group is closed, or none of its members is open: no issue

SEVERITY_ORDER = ('Critical', 'High', 'Medium', 'Low', 'Info')
_CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$', re.IGNORECASE)
_GHSA = re.compile(r'^GHSA(?:-[0-9a-z]{4}){3}$', re.IGNORECASE)
#: Characters a component, environment or scanner name loses in the body: Markdown's link, image, code and HTML
#: syntax. The trackers that render the body themselves escape everything anyway (ADF, wiki, HTML); this keeps the
#: Markdown body of GitLab and GitHub free of a link or a tag that a name could carry.
_MARKUP = re.compile(r'[\[\]()<>`\\|]')
#: A marker's text in a name (R12C-09): `secops-group:9` or `secops-finding:41` in a component name would put a second
#: marker into the body, and a recovery looking for that marker would find this issue. The colon goes, so no form of
#: the body (Markdown, ADF, HTML, wiki) carries a marker but its own.
_MARKER_TEXT = re.compile(r'(secops-(?:group|finding))\s*:', re.IGNORECASE)
#: What GitHub and GitLab turn into a link or a notification in a plain line (R12C-10): a `www.` address (the
#: extended autolink) and `@` (an e-mail address's autolink, a mention of a person, a team or `@all`).
_AUTOLINK_WWW = re.compile(r'www\.', re.IGNORECASE)

_LOG_TAG = 'ISSUE_GROUP_CREATE'
_LOOKUP_LOG_TAG = 'ISSUE_GROUP_LOOKUP'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def group_marker(group_id):
    """The stable marker of group `group_id`'s issue: what its body carries, and what a recovery looks for."""
    return f"{GROUP_MARKER_PREFIX}{int(group_id)}"


def _plain(value, limit=120):
    """A name as one line of text with no markup character (`_MARKUP`), at most `limit` characters. A marker's text
    loses its colon (`secops-group 9`), `@` reads `(at)` and `www.` reads `www .`, so a scanner's name neither forges
    a marker nor makes a link, an e-mail link or a mention on the tracker (R12C-09, R12C-10)."""
    folded = ' '.join(_MARKUP.sub(' ', str(value or '')).replace('://', ' ').split())
    folded = _MARKER_TEXT.sub(lambda match: f'{match.group(1)} ', folded)
    from services.issue_tracker.render import fold_mentions
    folded = _AUTOLINK_WWW.sub(lambda match: f'{match.group(0)[:3]} .', fold_mentions(folded))
    return ' '.join(folded.split())[:limit].rstrip()


# -- the key --------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class GroupIdentity:
    """A groupable finding's component: `name` and `version` as the issue shows them, `ecosystem` when the package
    reading named one (for "Fixed in"), and `key`, the group key."""
    name: str
    version: str
    ecosystem: str | None
    key: str


def group_key(name, version):
    """The group key of a component: SHA-256 of its name and version, compared case-insensitively."""
    material = f"{' '.join(str(name).split()).casefold()}\n{str(version).strip().casefold()}"
    return hashlib.sha256(material.encode('utf-8')).hexdigest()


def group_identity(finding):
    """The `GroupIdentity` of a finding (a `NativeFinding`), or None when it has no component name or no version.

    The package name and version are No-Fix's reading (`resolve_ecosystem_and_package`), so a shaded jar groups under
    the artifact it shades, `swagger-ui-5.32.2.jar` under `swagger-ui` 5.32.2, and `@babel/core` stays one name; a
    component that reading cannot name keeps the scanner's name. There is no second name rule here."""
    raw_name = ' '.join(str(getattr(finding, 'component_name', None) or '').split())
    raw_version = str(getattr(finding, 'component_version', None) or '').strip()
    if not raw_name:
        return None
    try:
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        ecosystem, package, version_override = resolve_ecosystem_and_package(finding)
    except Exception:
        logger.debug("Issue groups: finding #%s's package could not be read; its component name is used.",
                     getattr(finding, 'id', None), exc_info=True)
        ecosystem, package, version_override = None, None, None
    if package:
        name = ' '.join(str(package).split())
    else:
        # The reading names no ecosystem; its `<name>-<version>.jar` rule (the same expression) still gives the
        # artifact's name, so `swagger-ui-5.32.2.jar` and `swagger-ui` 5.32.2 are one component.
        from services.no_fix_auto_ra_service import _JAR_NAME_VERSION_RE
        jar = _JAR_NAME_VERSION_RE.match(raw_name)
        name = jar.group(1) if jar else raw_name
        if jar and not version_override and not (raw_version and raw_version[0].isdigit()):
            version_override = jar.group(2)
    version = str(version_override or raw_version).strip()
    if not name or not version:
        return None
    return GroupIdentity(name=name[:200], version=version[:100], ecosystem=ecosystem if package else None,
                         key=group_key(name, version))


def identities_of(session, finding_ids):
    """{finding id: GroupIdentity or None} for `finding_ids`, read in one query."""
    from models.native import NativeFinding
    if not finding_ids:
        return {}
    rows = session.query(NativeFinding).filter(NativeFinding.id.in_(list(finding_ids))).all()
    return {row.id: group_identity(row) for row in rows}


# -- groups and members (the rule engine's writes, in its transaction) ------------------------------------------------

def lock_finding(session, finding_id):
    """Take the finding's transaction lock (`FINDING_LOCK_CLASS`); held until the session's transaction ends."""
    session.execute(text('SELECT pg_advisory_xact_lock(:lock_class, :finding)'),
                    {'lock_class': FINDING_LOCK_CLASS, 'finding': int(finding_id)})


def group_of_finding(session, finding_id):
    """The id of the group `finding_id` is a member of, or None."""
    from models.native import NativeIssueGroupMember as Member
    row = (session.query(Member.group_id)
           .filter(Member.finding_id == int(finding_id), Member.removed_at.is_(None)).first())
    return row[0] if row else None


def finding_is_free(session, finding_id):
    """Under the finding's lock: whether it has neither an `issue_link` row (any state) nor a group. The engine asks
    this before it adds a finding to a group; the lock makes the answer hold until its transaction commits."""
    lock_finding(session, finding_id)
    if session.query(IssueLink.id).filter(IssueLink.finding_id == int(finding_id)).first() is not None:
        return False
    return group_of_finding(session, finding_id) is None


def open_group(session, project_id, key):
    """The open group of (Project, key), or None."""
    from models.native import NativeIssueGroup
    return (session.query(NativeIssueGroup)
            .filter(NativeIssueGroup.project_id == int(project_id), NativeIssueGroup.group_key == key,
                    NativeIssueGroup.state == STATE_OPEN).first())


def lock_open_group(session, group_id):
    """Lock group `group_id`'s row for the caller's transaction while it is open; False when it is closed or gone.

    A rule adds a member only under this lock (`issue_rule_service._GroupRun.join`), and `dissolve_group` updates the
    same row, so a finding cannot join a group that a delivery closed meanwhile: whichever commits first, the other
    sees it."""
    from models.native import NativeIssueGroup
    row = session.execute(db.select(NativeIssueGroup.id)
                          .where(NativeIssueGroup.id == int(group_id), NativeIssueGroup.state == STATE_OPEN)
                          .with_for_update()).first()
    return row is not None


def _creation_owed_clause(group_id_expr):
    """The SQL condition "the group's issue creation is still to be delivered": its `issue_group_create:<id>` row (or
    a replacement's, `issue_group_create:<id>:replace:...`) is pending, being delivered, or failed and waiting for its
    retry."""
    from models.native import NativeLifecycleOutbox as Outbox
    from services.issue_delivery_service import DESTINATION, EVENT_GROUP_CREATE
    key = db.func.concat(f'{EVENT_GROUP_CREATE}:', db.cast(group_id_expr, db.String))
    # `issue_group_create:<id>:replace:...` is the sweep's replacement of an orphaned issue (final review F1).
    return db.exists().where(
        Outbox.destination == DESTINATION,
        db.or_(Outbox.event_key == key, Outbox.event_key.like(db.func.concat(key, ':%'))),
        Outbox.status.in_((Outbox.STATUS_PENDING, Outbox.STATUS_PROCESSING, Outbox.STATUS_FAILED)))


def issue_owed_or_present(session, group_id):
    """Whether group `group_id` has an issue or one is owed (R12C-01): an `issue_link` row of any state (`linked`, a
    `creating` claim, or `orphaned`, which a person restores or replaces, as a finding's own orphaned link keeps that
    finding out of the rules) or a creation still to be delivered. An open group with neither takes no member: the
    next finding of its component would be recorded as tracked by an issue that is never going to exist."""
    if session.query(IssueLink.id).filter(IssueLink.group_id == int(group_id)).first() is not None:
        return True
    return bool(session.execute(db.select(_creation_owed_clause(db.literal(int(group_id))))).scalar())


#: `dissolve_group`: whose rule decisions go with the group.
FREE_ALL = 'all'                # every member is looked at again by the rules
FREE_CLOSED = 'closed'          # only members that are not open; an open member keeps its decision


def dissolve_group(session, group_id, *, why, actor, free=FREE_CLOSED, creation_settled=False):
    """Close open group `group_id`, which has no issue and none owed, and let its findings go (R12C-01).

    The group becomes `closed` without an issue, its member rows are deleted (a membership that no issue ever named
    tracks nothing, and the finding can then get an issue again: by a person, by another rule, or by the same rule),
    and the rules' `staged` decisions of the members `free` names are deleted, so the rules look at those findings
    again: a member that is closed now is a candidate again when it reopens (part D's open question), and with
    `FREE_ALL` an open member is regrouped at the next run. The audit row (`issue_group_closed`) is staged with it. In
    `session`'s transaction, nothing committed; the audit entry when this call closed the group, else None.

    `creation_settled`: the caller is the delivery that has just settled the group's creation (no issue, refused, or
    a dead letter), so that outbox row does not count as owed. The group is never closed while it has an
    `issue_link` row: the condition is part of the UPDATE, so a creation that claimed first wins, and a member added
    under `lock_open_group` first is let go with the others."""
    from models.native import (NativeFinding, NativeIssueGroup, NativeIssueGroupMember as Member,
                               NativeIssueRuleDecision as Decision)
    from services.findings_service import FindingsService
    from utils.audit import log_action
    gid = int(group_id)
    conditions = [NativeIssueGroup.id == gid, NativeIssueGroup.state == STATE_OPEN,
                  ~db.exists().where(IssueLink.group_id == NativeIssueGroup.id)]
    if not creation_settled:
        conditions.append(~_creation_owed_clause(NativeIssueGroup.id))
    closed = session.execute(db.update(NativeIssueGroup).where(*conditions)
                             .values(state=STATE_CLOSED, closed_at=_now(), member_count=0)
                             .execution_options(synchronize_session=False))
    if closed.rowcount != 1:
        return None
    freed = db.select(Member.finding_id).where(Member.group_id == gid)
    if free != FREE_ALL:
        freed = freed.where(~db.exists().where(NativeFinding.id == Member.finding_id,
                                               FindingsService._robust_active_filter()))
    released = session.execute(db.delete(Decision)
                               .where(Decision.group_id == gid, Decision.outcome == 'staged',
                                      Decision.finding_id.in_(freed))
                               .execution_options(synchronize_session=False)).rowcount or 0
    count = session.execute(db.delete(Member).where(Member.group_id == gid)
                            .execution_options(synchronize_session=False)).rowcount or 0
    return log_action(
        'issue_group_closed', target_type=AUDIT_TARGET, target_id=gid, actor=actor, session=session, commit=False,
        detail=(f"Closed issue group #{gid} without an issue: {why}. Its {count} finding(s) left the group; the "
                f"issue rules look at {released} of them again"))


def release_members(session, group_id, reasons, *, actor):
    """Take the members `reasons` names ({finding id: reason code}) out of group `group_id` before its issue is created
    (part C with review F1: a person's exclusion or a pending risk acceptance): their member rows go, `member_count`
    follows, and the rules' `staged` decisions about them in this group become `skipped` with the reason. In
    `session`'s transaction, nothing committed; the audit entry, or None when nobody was released."""
    from models.native import (NativeIssueGroup, NativeIssueGroupMember as Member,
                               NativeIssueRuleDecision as Decision)
    from utils.audit import log_action
    gid = int(group_id)
    released = []
    for finding_id, reason in sorted(reasons.items()):
        lock_finding(session, finding_id)
        gone = session.execute(db.delete(Member).where(Member.group_id == gid, Member.finding_id == int(finding_id))
                               .execution_options(synchronize_session=False)).rowcount
        if not gone:
            continue
        session.execute(db.update(Decision)
                        .where(Decision.group_id == gid, Decision.finding_id == int(finding_id),
                               Decision.outcome == 'staged')
                        .values(outcome='skipped', reason=reason).execution_options(synchronize_session=False))
        released.append(int(finding_id))
    if not released:
        return None
    session.execute(db.update(NativeIssueGroup).where(NativeIssueGroup.id == gid)
                    .values(member_count=db.func.greatest(NativeIssueGroup.member_count - len(released), 0))
                    .execution_options(synchronize_session=False))
    return log_action('issue_group_members_released', target_type=AUDIT_TARGET, target_id=gid, actor=actor,
                      session=session, commit=False,
                      detail=(f"Took {len(released)} finding(s) out of issue group #{gid} before its issue was "
                              f"created (a person turned automatic issues off for them, or a risk acceptance "
                              f"request waits): " + ', '.join(f'#{fid}' for fid in released)))


#: The two claims on `issue_link` (ISSUE-CLAIM-HOTFIX): the finding's UNIQUE constraint (PostgreSQL's default name for
#: `finding_id`'s `unique=True`) and the group's partial unique index (migration 229). A duplicate key on anything else
#: (the primary key behind a stale sequence, say) is not a lost race.
FINDING_CLAIM_KEY = 'issue_link_finding_id_key'
GROUP_CLAIM_KEY = 'uq_issue_link_group'


def _is_unique_violation(error, constraint=None):
    """True when this IntegrityError is a duplicate key (SQLSTATE 23505), not another constraint. With `constraint`,
    only a duplicate on that constraint or unique index counts (psycopg2's `diag.constraint_name`): a NOT NULL, a CHECK
    or another key's violation is not the race the caller reads, and the caller raises it."""
    original = getattr(error, 'orig', None)
    pgcode = getattr(original, 'pgcode', None)
    if pgcode is not None:
        unique = pgcode == '23505'
    else:
        unique = type(original).__name__ == 'UniqueViolation'
    if not unique or constraint is None:
        return unique
    return getattr(getattr(original, 'diag', None), 'constraint_name', None) == constraint


def create_group(session, *, rule_id, project_id, identity, now=None):
    """(group, True) for a new open group of `identity` in the Project, or (the open group another writer made
    meanwhile, False). In the caller's transaction, nothing committed; the insert runs in a savepoint, and only a
    unique violation on the open key is read as "made meanwhile" (anything else is raised)."""
    from models.native import NativeIssueGroup
    group = NativeIssueGroup(rule_id=rule_id, project_id=int(project_id), group_key=identity.key,
                             component_name=identity.name, component_version=identity.version, state=STATE_OPEN,
                             opened_at=now or _now(), member_count=0)
    try:
        with session.begin_nested():
            session.add(group)
            session.flush()
    except IntegrityError as exc:
        if not _is_unique_violation(exc):
            raise
        existing = open_group(session, project_id, identity.key)
        if existing is None:
            raise
        return existing, False
    return group, True


def add_member(session, group_id, finding_id, now=None):
    """Add `finding_id` to the group; True when this call did. The caller holds the finding's lock
    (`finding_is_free`). `member_count` follows in the same statement's transaction."""
    from models.native import NativeIssueGroup, NativeIssueGroupMember
    result = session.execute(
        pg_insert(NativeIssueGroupMember)
        .values(group_id=int(group_id), finding_id=int(finding_id), added_at=now or _now())
        .on_conflict_do_nothing(index_elements=['finding_id']))
    if not result.rowcount:
        return False
    session.execute(db.update(NativeIssueGroup).where(NativeIssueGroup.id == int(group_id))
                    .values(member_count=NativeIssueGroup.member_count + 1)
                    .execution_options(synchronize_session=False))
    return True


# -- what the issue says ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class MemberLine:
    """One finding of a group as the issue lists it."""
    finding_id: int
    identifier: str          # CVE, GHSA or "Finding <id>" (no `#`: GitLab and GitHub would link issue <id>)
    severity: str
    environment: str
    scanner: str
    cve: str | None
    advisory_id: str | None


def _identifier(finding_id, cve, resolved_cve, advisory_id):
    for value in (cve, resolved_cve):
        value = str(value or '').strip()
        if _CVE.match(value):
            return value.upper()
    value = str(advisory_id or '').strip()
    if _GHSA.match(value):
        return 'GHSA' + value[4:].lower()
    return f'Finding {int(finding_id)}'


def _severity(value):
    value = str(value or '').strip().capitalize()
    return value if value in SEVERITY_ORDER else 'Unknown'


def _rank(severity):
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def member_lines(session, group_id, *, open_only=True, finding_ids=None):
    """The group's members as `MemberLine`s, most severe first: the open ones (robust-active,
    `FindingsService._robust_active_filter`) unless `open_only` is False, or only `finding_ids`."""
    from models.native import (NativeEnvironment, NativeFinding, NativeIssueGroupMember as Member, NativeScanTool,
                               NativeTest)
    from services.findings_service import FindingsService
    query = (session.query(NativeFinding.id, NativeFinding.cve, NativeFinding.resolved_cve, NativeFinding.advisory_id,
                           NativeFinding.severity, NativeEnvironment.name, NativeScanTool.name)
             .select_from(Member)
             .join(NativeFinding, NativeFinding.id == Member.finding_id)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
             .filter(Member.group_id == int(group_id), Member.removed_at.is_(None)))
    if open_only:
        query = query.filter(FindingsService._robust_active_filter())
    if finding_ids is not None:
        query = query.filter(NativeFinding.id.in_(list(finding_ids)))
    lines = []
    for finding_id, cve, resolved_cve, advisory_id, severity, environment, scanner in query.all():
        effective = cve if str(cve or '').strip() else resolved_cve
        lines.append(MemberLine(
            finding_id=finding_id, identifier=_identifier(finding_id, cve, resolved_cve, advisory_id),
            severity=_severity(severity), environment=_plain(environment, 80) or 'unknown',
            scanner=_plain(scanner, 80), cve=(str(effective).strip().upper() or None) if effective else None,
            advisory_id=str(advisory_id).strip() or None if advisory_id else None))
    lines.sort(key=lambda line: (_rank(line.severity), line.identifier, line.finding_id))
    return lines


def fixed_in(session, group, lines):
    """The version that fixes every member: the highest `first_patched_version` our advisory table
    (`n_advisory_intel`) gives for the members' CVEs and GHSA ids on this package. None when the package's ecosystem
    is unknown, nothing is listed, or two versions cannot be ordered (`no_fix_outcome.compare_versions`): a wrong
    "Fixed in" is worse than none. The advisory read is `fix_version_source.advisory_fix_versions` (feed rows only),
    the one source the upgrade plan shares (UPG-01)."""
    from services.advisory_ecosystems import canonical_ecosystem
    from services.fix_version_source import advisory_fix_versions
    from services.no_fix_outcome import compare_versions
    ecosystem = canonical_ecosystem(getattr(group, 'ecosystem', None))
    if not ecosystem:
        return None
    cves = sorted({line.cve for line in lines if line.cve})
    ghsas = sorted({line.advisory_id for line in lines if line.advisory_id})
    if not cves and not ghsas:
        return None
    found = advisory_fix_versions(session, ecosystem=ecosystem, package=group.component_name, cves=cves,
                                  advisory_ids=ghsas)
    best = None
    for version in sorted({version for versions in found.values() for version in versions}):
        if best is None:
            best = version
            continue
        order = compare_versions(version, best, ecosystem)
        if order is None:
            return None
        if order > 0:
            best = version
    return _plain(best, 100) or None if best else None


def _counts(lines):
    counts = {}
    for line in lines:
        counts[line.severity] = counts.get(line.severity, 0) + 1
    return ', '.join(f'{severity} {counts[severity]}' for severity in SEVERITY_ORDER + ('Unknown',)
                     if counts.get(severity))


def group_title(name, version, lines):
    """`<component> <version>: N vulnerabilities (Critical a, High b)`. English: an issue is written once, for every
    reader (render.py's rule)."""
    count = len(lines)
    noun = 'vulnerability' if count == 1 else 'vulnerabilities'
    title = f"{_plain(name, 200)} {_plain(version, 100)}: {count} {noun} ({_counts(lines)})"
    return title[:TITLE_MAX_LEN]


def project_url(dashboard_url, project_id):
    return f"{dashboard_url or ''}/project/{int(project_id)}"


def finding_url(dashboard_url, finding_id):
    return f"{dashboard_url or ''}/finding/{int(finding_id)}"


def _member_text(line, dashboard_url):
    return (f"{line.identifier} ({line.severity}, environment {line.environment}): "
            f"{finding_url(dashboard_url, line.finding_id)}")


@dataclass(frozen=True)
class _GroupView:
    """What the body reads of a group (a row, or a test's stand-in)."""
    id: int
    project_id: int
    component_name: str
    component_version: str
    ecosystem: str | None = None
    group_key: str | None = None


_ISSUE_NUMBER = re.compile(r'^(?:[0-9]{1,18}|[A-Za-z][A-Za-z0-9_]{0,49}-[0-9]{1,18})$')


def _issue_address(connection, link):
    """The web address of `link`'s issue, built from the connection's own `web_url` and the issue's number (R12D-04):
    never the address the tracker once answered with, which is data from outside. Every piece that comes from the link
    is percent-encoded, so no character of it is Markdown or HTML. None when the connection is gone, its address is
    not http(s), the number is not a number or key, or the tracker is one this does not know."""
    from urllib.parse import quote
    from utils.safe_links import http_repository_url
    base = str(getattr(connection, 'web_url', '') or '').strip().rstrip('/')
    number = str(link.display_issue_number or '').strip()
    ref = str(link.tracker_project_ref or '').strip().strip('/')
    if not base or not _ISSUE_NUMBER.match(number):
        return None
    tracker = link.tracker_type or 'gitlab'
    if tracker == 'jira':
        path = f'browse/{number}'
    elif tracker == 'azure_devops':
        organization, _, project = ref.partition('/')
        if not project:
            organization, project = '', ref
        if organization and getattr(connection, 'legacy', False):
            base = f'{base}/{quote(organization, safe="")}'
        if not project or not number.isdigit():
            return None
        path = f'{quote(project, safe="")}/_workitems/edit/{number}'
    elif tracker in ('gitlab', 'github') and ref:
        path = (f'{quote(ref, safe="/")}/-/issues/{number}' if tracker == 'gitlab'
                else f'{quote(ref, safe="/")}/issues/{number}')
    else:
        return None
    url, _warning = http_repository_url(f'{base}/{path}', field='issue_url')
    return url


def _connection_of(session, link):
    """The connection `link` names (usable or not: a closed issue's address is still its address), else the one the
    legacy rule gives its tracker type; None when there is none."""
    from models.native import NativeIntegrationConnection
    from services.integrations import connections
    from services.issue_tracker.registry import link_connection_id
    connection_id = link_connection_id(link)
    if connection_id is not None:
        return session.get(NativeIntegrationConnection, connection_id)
    connection, _reason = connections.select(link.tracker_type or 'gitlab', 'issues')
    return connection


def previous_issue_url(session, group):
    """The address of the issue of the latest closed group of this group's component and version in its Project (K60
    a: a closed group takes no new finding, the next one opens a new group whose issue points back at the old), or
    None. It is built from the issue link's connection and number (`_issue_address`), not copied from the stored
    address; an orphaned issue counts; no connection, no line."""
    from models.native import NativeIssueGroup
    group_id = getattr(group, 'id', None)
    query = (session.query(IssueLink)
             .join(NativeIssueGroup, NativeIssueGroup.id == IssueLink.group_id)
             .filter(NativeIssueGroup.project_id == int(group.project_id),
                     NativeIssueGroup.group_key == getattr(group, 'group_key', None),
                     NativeIssueGroup.state == STATE_CLOSED,
                     IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED))))
    if group_id is not None:
        query = query.filter(NativeIssueGroup.id < int(group_id))
    link = query.order_by(NativeIssueGroup.id.desc()).first()
    if link is None:
        return None
    return _issue_address(_connection_of(session, link), link)


def group_body(group, lines, dashboard_url='', *, fixed=None, marker=None, previous=None):
    """The group issue's `render.IssueBody`: the title, the highest severity, the component as Source, extra lines
    (the number of findings, "Fixed in" when known, the scanners), the finding list as the description (identifier,
    severity, environment, the finding's page), an upgrade sentence as the mitigation, the Project's page as the
    Dashboard line and the group's marker. Every value is text the renderer escapes; no scanner description is in it."""
    from services.issue_tracker.render import IssueBody
    name, version = _plain(group.component_name, 200), _plain(group.component_version, 100)
    severity = min((line.severity for line in lines), key=_rank, default='Unknown')
    extra = [('Findings', str(len(lines)))]
    if fixed:
        extra.append(('Fixed in', fixed))
    scanners = sorted({line.scanner for line in lines if line.scanner})
    if scanners:
        extra.append(('Scanner', ', '.join(scanners)))
    if previous:
        extra.append(('Previous issue', previous))
    listed = [f"- {_member_text(line, dashboard_url)}" for line in lines[:BODY_MEMBER_LIMIT]]
    if len(lines) > BODY_MEMBER_LIMIT:
        listed.append(f"- … and {len(lines) - BODY_MEMBER_LIMIT} more on the dashboard")
    if fixed:
        mitigation = f"Upgrade {name} from {version} to {fixed} or later."
    else:
        mitigation = f"Upgrade {name} from {version} to a version that fixes these vulnerabilities."
    return IssueBody(
        title=group_title(group.component_name, group.component_version, lines),
        severity=severity,
        source=f"{name} {version}",
        description='\n'.join(listed),
        mitigation=mitigation,
        references=None,
        finding_url=project_url(dashboard_url, group.project_id),
        marker=marker,
        extra_fields=tuple(extra),
    )


def member_comment(line, dashboard_url=''):
    """The comment a member that joined after the issue was opened is announced with (plan §3.2). Markdown the
    trackers' comment writers read (the dashboard the only link)."""
    return f"Added to this issue: {_member_text(line, dashboard_url)}"


# -- the issue ------------------------------------------------------------------------------------------------------

def group_link(session, group_id):
    """The group's `issue_link` row, or None."""
    return session.query(IssueLink).filter(IssueLink.group_id == int(group_id)).first()


def creation_decision_for(group_id, tracker_type, project_ref):
    """Where the group's issue goes, read now: the Project's binding only (INTG-05 part A; the bridge's legacy targets
    are not offered to rules, plan §0.2). A `TargetDecision`; None when the group is gone."""
    from models.native import NativeIssueGroup
    from services.issue_creation_service import binding_only
    from services.issue_target_service import creation_decision
    group = db.session.get(NativeIssueGroup, int(group_id))
    if group is None:
        return None
    return binding_only(creation_decision(group.project_id, tracker_type, project_ref))


def _claim(group_id, tracker_type, project_ref, connection_id=None):
    """Insert the group's `creating` row and commit it; its id, or None when the group has a row. The partial unique
    index `uq_issue_link_group` is the arbiter (inside a savepoint); a violation of anything else (a NOT NULL, a CHECK,
    another key) is rolled back and raised, never read as "the group has a row" (ISSUE-CLAIM-HOTFIX)."""
    link = IssueLink(finding_id=None, group_id=int(group_id), tracker_type=tracker_type,
                     tracker_project_ref=project_ref, connection_id=connection_id, link_state=LINK_CREATING,
                     status='opened', created_at=_now())
    try:
        with db.session.begin_nested():
            db.session.add(link)
            db.session.flush()
            claim_id = link.id
    except IntegrityError as exc:
        if not _is_unique_violation(exc, GROUP_CLAIM_KEY):
            db.session.rollback()
            raise
        db.session.commit()
        return None
    db.session.commit()
    return claim_id


def _release(link_id):
    deleted = db.session.execute(
        db.delete(IssueLink).where(IssueLink.id == link_id, IssueLink.link_state == LINK_CREATING)
        .execution_options(synchronize_session=False))
    db.session.commit()
    return deleted.rowcount == 1


def _settle_members(group_id, link_id, listed, now):
    """In the completion's transaction: the members the issue names are announced, and the rules' decisions that
    staged the group become `created` with the link."""
    from models.native import NativeIssueGroupMember as Member, NativeIssueRuleDecision as Decision
    if listed:
        db.session.execute(db.update(Member)
                           .where(Member.group_id == int(group_id), Member.finding_id.in_(list(listed)),
                                  Member.announced_at.is_(None))
                           .values(announced_at=now).execution_options(synchronize_session=False))
    db.session.execute(db.update(Decision)
                       .where(Decision.group_id == int(group_id), Decision.outcome == 'staged')
                       .values(outcome='created', issue_link_id=link_id)
                       .execution_options(synchronize_session=False))


def _complete(link_id, group_id, tracker_type, project_ref, result, *, actor, action, detail, listed):
    """Move the claim to `linked` with the tracker's answer, the members' and decisions' bookkeeping and the audit
    row in one transaction; the refreshed row, or None when the row is no longer a claim."""
    from services.issue_creation_service import _link_values
    from utils.audit import forward_audit, log_action
    now = _now()
    updated = db.session.execute(
        db.update(IssueLink).where(IssueLink.id == link_id, IssueLink.link_state == LINK_CREATING)
        .values(link_state=LINK_LINKED, **_link_values(tracker_type, project_ref, result))
        .execution_options(synchronize_session=False))
    if updated.rowcount != 1:
        db.session.rollback()
        return None
    _settle_members(group_id, link_id, listed, now)
    entry = log_action(action, target_type=AUDIT_TARGET, target_id=group_id, detail=detail, actor=actor,
                       session=db.session, commit=False)
    db.session.commit()
    forward_audit(entry)
    link = db.session.get(IssueLink, link_id)
    db.session.refresh(link)
    return link


def _adopt(group_id, tracker_type, project_ref, result, *, actor, action, detail, listed, connection_id=None):
    """A fresh `linked` row for an issue the tracker has while the group has no row; the row, or None when the group
    got a row meanwhile."""
    from services.issue_creation_service import _link_values
    from utils.audit import forward_audit, log_action
    link = IssueLink(finding_id=None, group_id=int(group_id), tracker_type=tracker_type,
                     tracker_project_ref=project_ref, connection_id=connection_id, link_state=LINK_LINKED,
                     status='opened', created_at=_now(), **_link_values(tracker_type, project_ref, result))
    try:
        with db.session.begin_nested():
            db.session.add(link)
            db.session.flush()
    except IntegrityError as exc:
        if not _is_unique_violation(exc, GROUP_CLAIM_KEY):
            db.session.rollback()
            raise
        db.session.rollback()
        return None
    _settle_members(group_id, link.id, listed, _now())
    entry = log_action(action, target_type=AUDIT_TARGET, target_id=group_id, detail=detail, actor=actor,
                       session=db.session, commit=False)
    db.session.commit()
    forward_audit(entry)
    return link


def _replace_orphaned(link, actor):
    """Delete the group's orphaned row with its audit row, so the group can be claimed for a new issue (INTG-02 part
    C's replace, for a group)."""
    from utils.audit import forward_audit, log_action
    link_id, group_id = link.id, link.group_id
    detail = (f"Replaced the orphaned link to {link.tracker_type or 'gitlab'} issue #{link.display_issue_number} at "
              f"{link.display_issue_url} in {link.tracker_project_ref} ({link.last_error_class or 'orphaned'}) "
              f"with a new issue")
    entry = log_action('issue_link_replaced', target_type=AUDIT_TARGET, target_id=group_id, detail=detail,
                       actor=actor, session=db.session, commit=False)
    deleted = db.session.execute(
        db.delete(IssueLink).where(IssueLink.id == link_id, IssueLink.link_state == LINK_ORPHANED)
        .execution_options(synchronize_session=False))
    if deleted.rowcount != 1:
        db.session.rollback()
        return False
    db.session.commit()
    forward_audit(entry)
    return True


def create_issue_for_group(group_id, project_ref, tracker_type, *, actor=None, dashboard_url='', tracker=None,
                           detail_suffix='', added_labels=()):
    """Open group `group_id`'s tracker issue in `project_ref` on `tracker_type`: claim, tracker, complete, as
    `issue_creation_service.create_issue_for_finding` does for a finding (and with its outcomes, plus
    `GROUP_NOT_FOUND` and `GROUP_CLOSED`). The issue goes only where the Project's binding says
    (`creation_decision_for`); a refused target answers `FAILED` with `target_refused`. Its body lists the group's
    open members at the time of the call; those are recorded as announced, and the rules' decisions become
    `created`. `tracker` is a ready adapter (the delivery's, paced); `added_labels` follow the fixed four and the
    binding's on a tracker that takes labels."""
    from models.native import NativeIssueGroup
    from services import issue_creation_service as creation
    from services.issue_creation_service import CreateOutcome
    from utils.audit import log_action, system_actor
    actor = actor or system_actor('Issue rules')
    tracker_type = tracker_type or 'gitlab'

    group = db.session.get(NativeIssueGroup, int(group_id))
    if group is None:
        return CreateOutcome(GROUP_NOT_FOUND)
    if group.state != STATE_OPEN:
        return CreateOutcome(GROUP_CLOSED)
    project_id = group.project_id
    try:
        decision = creation_decision_for(group_id, tracker_type, project_ref)
        binding = None
        extra_labels = []
        if decision is not None and decision.allowed:
            from services import issue_binding_service as bindings
            binding = decision.row     # the row that answered (own or default; None for the automatic target)
            extra_labels = bindings.extra_labels(binding)
    except Exception as e:
        return CreateOutcome(creation.FAILED, reference=log_internal_error(_LOG_TAG, e))
    if decision is None:
        return CreateOutcome(GROUP_NOT_FOUND)
    if not decision.allowed:
        logger.warning("Issue creation for group #%s in %s (%s) was refused: the project's binding (%s).",
                       group_id, project_ref, tracker_type, decision.reason)
        return CreateOutcome(creation.FAILED, error=creation.refusal_of(decision))
    if not member_lines(db.session, group_id):
        return CreateOutcome(GROUP_CLOSED)

    if tracker is None:
        try:
            from services.issue_tracker import registry
            tracker = registry.build_tracker(registry.get_tracker, tracker_type, decision.connection_id)
        except Exception as e:
            return CreateOutcome(creation.FAILED, reference=log_internal_error(_LOG_TAG, e))
    connection_id = creation._connection_id_of(tracker)

    # 1. The claim.
    claim_id = None
    for _attempt in range(3):
        try:
            claim_id = _claim(group_id, tracker_type, project_ref, connection_id)
        except IntegrityError as e:
            # Not the group's claim key (ISSUE-CLAIM-HOTFIX): a failure with a reference, never "in progress".
            return CreateOutcome(creation.FAILED, reference=log_internal_error(_LOG_TAG, e))
        if claim_id is not None:
            break
        existing = group_link(db.session, group_id)
        if existing is None:
            continue
        if existing.is_linked:
            return CreateOutcome(creation.ALREADY_LINKED, link=existing)
        if existing.is_orphaned:
            _replace_orphaned(existing, actor)
            continue
        if not creation.claim_is_stale(existing):
            return CreateOutcome(creation.IN_PROGRESS, link=existing)
        same_tracker = existing.tracker_type == tracker_type and existing.connection_id == connection_id
        settled = recover_group_claim(existing, tracker=tracker if same_tracker else None, actor=actor)
        if settled == creation.CLAIM_RECOVERED:
            return CreateOutcome(creation.RECOVERED, link=group_link(db.session, group_id))
        if settled != creation.CLAIM_RELEASED:
            return CreateOutcome(creation.UNVERIFIED, link=existing)
    if claim_id is None:
        return CreateOutcome(creation.IN_PROGRESS, link=group_link(db.session, group_id))

    # 2. The tracker. The members are read after the claim committed: a member added from now on is announced by
    #    its comment (it is not in `listed`).
    marker = group_marker(group_id)
    try:
        group = db.session.get(NativeIssueGroup, int(group_id))
        lines = member_lines(db.session, group_id)
        if group is None or not lines:
            _release(claim_id)
            return CreateOutcome(GROUP_CLOSED)
        identity = identities_of(db.session, [lines[0].finding_id]).get(lines[0].finding_id)
        view = _GroupView(group.id, group.project_id, group.component_name, group.component_version,
                          identity.ecosystem if identity is not None else None, group.group_key)
        body = group_body(view, lines, dashboard_url, fixed=fixed_in(db.session, view, lines[:BODY_MEMBER_LIMIT]),
                          marker=marker, previous=previous_issue_url(db.session, view))
        listed = [line.finding_id for line in lines[:BODY_MEMBER_LIMIT]]
    except Exception as e:
        reference = log_internal_error(_LOG_TAG, e)
        db.session.rollback()
        _release(claim_id)
        return CreateOutcome(creation.FAILED, reference=reference)
    labels = ['Vulnerability', 'Security', body.severity, 'Status: Open']
    labels += [label for label in extra_labels if label.casefold() not in {str(x).casefold() for x in labels}]
    wanted = [str(label) for label in (added_labels or ()) if str(label).strip()]
    if wanted and creation._takes_labels(tracker):
        labels += [label for label in wanted if label.casefold() not in {str(x).casefold() for x in labels}]
    description = creation._embed_marker(tracker, body.to_markdown(), marker)
    # ISSUE-ASSIGN-01: the group's issue is for the Project's people, as a finding's issue is.
    from services import issue_people
    people = issue_people.resolve_issue_people_safely(project_id, f"group #{group_id}")
    extra = {}
    try:
        if creation._takes_issue_fields(tracker):
            fields = creation.issue_fields_for(binding, {'title': body.title, 'severity': body.severity}, group_id,
                                               project_id, dashboard_url, body=body)
            # The remote link and the hyperlink point at the Project's page and name the group, not a finding.
            fields.update(finding_id=f'group-{int(group_id)}', finding_url=body.finding_url,
                          finding_title=body.title)
            extra['issue_fields'] = fields
        ok, result = tracker.create_issue(project_ref, body.title, description, labels=labels,
                                          assignee_email=people.assignee_email, start_date=None, due_date=None,
                                          **extra)
    except Exception as e:
        reference = log_internal_error(_LOG_TAG, e)
        _release(claim_id)
        return CreateOutcome(creation.FAILED, reference=reference)
    if not ok:
        error = result.get('error') if isinstance(result, dict) else str(result)
        logger.error("Issue creation for group #%s in %s (%s) was refused: %s", group_id, project_ref, tracker_type,
                     error)
        _release(claim_id)
        return CreateOutcome(creation.FAILED, error=error)

    # 3. Complete. AUDIT-11 part B: the detail names the group's component, its size and severity, the Project (one
    #    query per creation), the rule (in the suffix) and the issue's address.
    from models.native import NativeProject
    from services.issue_audit_detail import group_phrase, url_tail
    project_name = db.session.query(NativeProject.name).filter(NativeProject.id == project_id).scalar()
    about = group_phrase(group_id, component=view.component_name, version=view.component_version,
                         members=len(lines), severity=body.severity, project_name=project_name)
    detail = (f"Created {tracker_type} issue #{result.get('number')} in {project_ref} for {about}{detail_suffix}"
              f"{url_tail(result.get('url'))}")
    completed = _complete(claim_id, group_id, tracker_type, project_ref, result, actor=actor, action='issue_create',
                          detail=detail, listed=listed)
    if completed is not None:
        issue_people.announce(tracker, tracker_type, project_ref, result, people, f"group #{group_id}")
        return CreateOutcome(creation.CREATED, link=completed)
    adopted = _adopt(group_id, tracker_type, project_ref, result, actor=actor, action='issue_create',
                     detail=f"{detail}; linked after its claim had been released", listed=listed,
                     connection_id=connection_id)
    if adopted is not None:
        issue_people.announce(tracker, tracker_type, project_ref, result, people, f"group #{group_id}")
        return CreateOutcome(creation.CREATED, link=adopted)
    logger.error("Issue creation for group #%s: %s issue #%s (%s) was created but the group was linked to another "
                 "issue meanwhile; it is not linked.", group_id, tracker_type, result.get('number'), result.get('url'))
    log_action('issue_orphaned', target_type=AUDIT_TARGET, target_id=group_id, actor=actor,
               detail=f"{tracker_type} issue #{result.get('number')} at {result.get('url')} in {project_ref} was "
                      f"created for {about}{detail_suffix} but could not be linked: the group was linked to "
                      f"another issue meanwhile")
    return CreateOutcome(creation.ORPHANED, result=result)


def recover_group_claim(link, tracker=None, actor=None):
    """`issue_creation_service.recover_claim` for a group's stale claim: the tracker is searched for the group's
    marker; an issue that carries it as the last line of its description (`issue_creation_service.carries_marker`,
    R12C-09) is linked, none releases the claim, a tracker that could not be asked leaves it (CLAIM_UNVERIFIED). A
    tracker that cannot be searched releases, with the possibility of an issue in the audit detail (INTG-02 part A's
    rule).

    The recovered issue's body is not read back, so the members it names are taken to be those that were in the group
    when the claim began (`added_at` not later than the claim's `created_at`, R12C-02): they read as announced, and a
    member that joined later keeps the comment it is owed."""
    from datetime import timedelta
    from services import issue_creation_service as creation
    from utils.audit import system_actor
    actor = actor or system_actor('Issue creation recovery')
    link_id = link.id
    tracker_type = link.tracker_type or 'gitlab'
    connection_id = link.connection_id
    project_ref = link.tracker_project_ref
    group_id = link.group_id
    created = creation._naive_utc(link.created_at)
    marker = group_marker(group_id)

    if tracker is None:
        try:
            from services.issue_tracker import registry
            tracker = registry.build_tracker(registry.get_tracker, tracker_type, connection_id)
        except Exception as e:
            log_internal_error(_LOOKUP_LOG_TAG, e)
            return creation.CLAIM_UNVERIFIED

    lookup = getattr(tracker, 'find_issues_by_marker', None)
    if lookup is None or not getattr(tracker, 'SUPPORTS_MARKER_LOOKUP', False):
        logger.warning("Stale issue claim for group #%s: %s cannot be searched for %s; releasing the claim. An "
                       "issue may exist in %s.", group_id, tracker_type, marker, project_ref)
        return _release_claim(link_id, group_id, actor,
                              f"Released the stale issue claim on {tracker_type} {project_ref} without a tracker "
                              f"lookup ({tracker_type} cannot be searched for the marker); an issue carrying "
                              f"{marker} may exist there")
    created_after = created - timedelta(minutes=1) if created is not None else None
    try:
        ok, found = lookup(project_ref, marker, created_after=created_after)
    except Exception as e:
        log_internal_error(_LOOKUP_LOG_TAG, e)
        return creation.CLAIM_UNVERIFIED
    if not ok:
        logger.warning("Stale issue claim for group #%s: %s could not be searched for %s (%s); the claim stays for "
                       "the next attempt.", group_id, tracker_type, marker, found)
        return creation.CLAIM_UNVERIFIED
    found = creation.issues_carrying(found, marker, f'group #{group_id}')
    if not found:
        return _release_claim(link_id, group_id, actor,
                              f"Released the stale issue claim on {tracker_type} {project_ref}: no issue there "
                              f"carries {marker}")
    result = found[0]
    if len(found) > 1:
        logger.warning("Group #%s: %s issues in %s carry %s; linking #%s, the oldest. The others are duplicates a "
                       "person should close.", group_id, len(found), project_ref, marker, result.get('number'))
    listed = _members_at(group_id, created)
    detail = (f"Linked {tracker_type} issue #{result.get('number')} in {project_ref}: it carried {marker} but its "
              f"creation was never recorded (recovered from a stale claim)")
    completed = _complete(link_id, group_id, tracker_type, project_ref, result, actor=actor,
                          action='issue_link_recovered', detail=detail, listed=listed)
    if completed is not None:
        return creation.CLAIM_RECOVERED
    adopted = _adopt(group_id, tracker_type, project_ref, result, actor=actor, action='issue_link_recovered',
                     detail=detail, listed=listed, connection_id=connection_id)
    return creation.CLAIM_RECOVERED if adopted is not None else creation.CLAIM_RELEASED


def _members_at(group_id, moment):
    """The ids of the group's members that had joined by `moment` (every member when `moment` is None)."""
    from models.native import NativeIssueGroupMember as Member
    query = db.session.query(Member.finding_id).filter(Member.group_id == int(group_id), Member.removed_at.is_(None))
    if moment is not None:
        query = query.filter(Member.added_at <= moment)
    return [row[0] for row in query.order_by(Member.finding_id).all()]


def _release_claim(link_id, group_id, actor, detail):
    from services import issue_creation_service as creation
    from utils.audit import forward_audit, log_action
    entry = log_action('issue_claim_released', target_type=AUDIT_TARGET, target_id=group_id, detail=detail,
                       actor=actor, session=db.session, commit=False)
    deleted = db.session.execute(
        db.delete(IssueLink).where(IssueLink.id == link_id, IssueLink.link_state == LINK_CREATING)
        .execution_options(synchronize_session=False))
    if deleted.rowcount != 1:
        db.session.rollback()
        return creation.CLAIM_RELEASED
    db.session.commit()
    forward_audit(entry)
    return creation.CLAIM_RELEASED


# -- a member that joins an issue already opened ------------------------------------------------------------------------

#: What the delivery does with a member's comment (`comment_target`).
COMMENT_POST = 'post'          # the issue exists and does not name the member yet
COMMENT_SKIP = 'skip'          # nothing to post: the member is announced or gone, or the issue is not there
COMMENT_WAIT = 'wait'          # the issue is being created: try again later


def comment_target(group_id, finding_id):
    """(what to do, the group's link) for the comment that announces `finding_id` in group `group_id`. No link yet:
    the creation still to come will list the member, so nothing is posted (`skip`); a `creating` row: `wait`; an
    orphaned one: `skip` (a person restores or replaces it)."""
    from models.native import NativeIssueGroupMember as Member
    member = (db.session.query(Member)
              .filter(Member.group_id == int(group_id), Member.finding_id == int(finding_id),
                      Member.removed_at.is_(None)).first())
    if member is None or member.announced_at is not None:
        return COMMENT_SKIP, None
    link = group_link(db.session, group_id)
    if link is None or link.is_orphaned:
        return COMMENT_SKIP, None
    if link.link_state == LINK_CREATING:
        return COMMENT_WAIT, link
    if not link.issue_number or not link.tracker_project_ref:
        return COMMENT_SKIP, None
    return COMMENT_POST, link


def note_member_announced(group_id, finding_id, link_id):
    """The comment that announced `finding_id` went out: the member is announced and the rules' decision about it
    names the group's issue. Idempotent; commits."""
    from models.native import NativeIssueGroupMember as Member, NativeIssueRuleDecision as Decision
    now = _now()
    db.session.execute(db.update(Member)
                       .where(Member.group_id == int(group_id), Member.finding_id == int(finding_id),
                              Member.announced_at.is_(None))
                       .values(announced_at=now).execution_options(synchronize_session=False))
    db.session.execute(db.update(Decision)
                       .where(Decision.group_id == int(group_id), Decision.finding_id == int(finding_id),
                              Decision.outcome == 'staged')
                       .values(outcome='created', issue_link_id=int(link_id))
                       .execution_options(synchronize_session=False))
    db.session.commit()
