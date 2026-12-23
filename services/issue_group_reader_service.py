"""services/issue_group_reader_service.py -- where an SCA group's issue is shown (INTG-12 part D; plan §3.8).

The readers that join `issue_link` on `finding_id` do not see a group's row (its `finding_id` is NULL); the four that
need to are served from here, all reads:

- `group_card(session, finding_id)`: the finding page's card for a member (the group's issue, its component and
  version, how many findings are open, what the tracker last said about the issue).
- `links_by_finding(session, finding_ids)`: the workbench's page of findings, own links and group links alike, in
  the one query the page already spends on links (`routes/dashboard`).
- `group_issue_rows(session, ...)`: the groups' issues for the Project page's Linked Issues and `/reports/issues`,
  one row per group issue with the highest severity of its open members.
- `member_exists_clause(finding)`: SQL for "this finding is a member of a group whose issue is linked", for the
  workbench's `issue=` filter.

K8 a: nothing here writes. What the tracker said about a group's issue (`tracker_state`, written by the poll or by
Check now on the group's row) is shown next to its members as a difference; no finding changes because of it.
"""
from dataclasses import dataclass

from sqlalchemy import and_, case, exists, or_

from models.dashboard import IssueLink, LINK_LINKED, LINK_ORPHANED

SEVERITY_ORDER = ('Critical', 'High', 'Medium', 'Low', 'Info')


@dataclass(frozen=True)
class GroupCard:
    """A member finding's group, for its page."""
    group_id: int
    project_id: int
    state: str
    component_name: str
    component_version: str
    member_count: int
    open_count: int
    link: IssueLink | None

    @property
    def tracker_closed_by_hand(self):
        """True when the tracker last said the issue is closed while members are still open here (K8 a: shown)."""
        return bool(self.link is not None and self.link.tracker_drift == 'closed' and self.open_count)


def _open_expression():
    from services.findings_service import FindingsService
    return case((FindingsService._robust_active_filter(), 1), else_=0)


def group_card(session, finding_id):
    """The `GroupCard` of the group `finding_id` is a member of, or None. Two small queries."""
    from models.native import NativeFinding as F, NativeIssueGroup as G, NativeIssueGroupMember as M
    from sqlalchemy import func
    row = (session.query(G, IssueLink)
           .join(M, M.group_id == G.id)
           .outerjoin(IssueLink, IssueLink.group_id == G.id)
           .filter(M.finding_id == int(finding_id), M.removed_at.is_(None)).first())
    if row is None:
        return None
    group, link = row
    total, open_count = (session.query(func.count(F.id), func.coalesce(func.sum(_open_expression()), 0))
                         .select_from(M).join(F, F.id == M.finding_id)
                         .filter(M.group_id == group.id, M.removed_at.is_(None)).one())
    if link is not None and link.link_state not in (LINK_LINKED, LINK_ORPHANED, 'creating'):
        link = None
    return GroupCard(group_id=group.id, project_id=group.project_id, state=group.state,
                     component_name=group.component_name, component_version=group.component_version,
                     member_count=int(total), open_count=int(open_count), link=link)


def link_of_member(session, finding_id):
    """The group issue's `IssueLink` row for a member finding, or None (a finding that is no member, a group whose
    issue is not created yet)."""
    from models.native import NativeIssueGroupMember as M
    return (session.query(IssueLink).join(M, M.group_id == IssueLink.group_id)
            .filter(M.finding_id == int(finding_id), M.removed_at.is_(None)).first())


def links_by_finding(session, finding_ids):
    """{finding id: IssueLink} for `finding_ids` (a page of the workbench): each finding's own linked or orphaned
    link, else the link of the group it is a member of. One query, whatever the ids (an empty list asks too, so the
    count is the same on every page)."""
    from models.native import NativeIssueGroupMember as M
    ids = [int(i) for i in finding_ids]
    rows = (session.query(IssueLink, M.finding_id)
            .outerjoin(M, and_(M.group_id == IssueLink.group_id, M.removed_at.is_(None), M.finding_id.in_(ids)))
            .filter(IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED)),
                    or_(IssueLink.finding_id.in_(ids), M.finding_id.isnot(None))).all())
    result = {}
    for link, member_finding_id in rows:
        if link.finding_id is not None:
            result[link.finding_id] = link
        elif member_finding_id is not None:
            result.setdefault(member_finding_id, link)
    return result


def member_link_exists(finding, *, drift=False):
    """SQL for "`finding` (a `NativeFinding` column set) is a member of a group whose issue is linked" (with
    `drift`: and the tracker last read it as a state other than the one applied). For the `issue=` filter."""
    from sqlalchemy import func
    from models.native import NativeIssueGroupMember as M
    clause = and_(M.finding_id == finding.id, M.removed_at.is_(None), M.group_id == IssueLink.group_id,
                  IssueLink.link_state == LINK_LINKED)
    if drift:
        clause = and_(clause, IssueLink.tracker_state.in_(('opened', 'closed')),
                      IssueLink.tracker_state != func.coalesce(IssueLink.status, 'opened'))
    return exists().where(clause)


@dataclass(frozen=True)
class GroupIssueRow:
    """One SCA group's issue as a list row."""
    link: IssueLink
    group: object
    project: object
    severity: str
    member_count: int
    open_count: int

    @property
    def title(self):
        return f"{self.group.component_name} {self.group.component_version}"


def group_issue_rows(session, *, scope=None, project_id=None, environment_id=None, status=None):
    """The groups' issues (linked or orphaned), newest first.

    `scope`: None lists every Project, a list only those, an empty list nothing (without a query), as the reports'
    own scope. `project_id` / `environment_id` narrow the Project page (a group is listed for an environment when one
    of its members is in it). `status`: `opened` or `closed` narrows by the issue's applied state."""
    from models.native import (NativeEnvironment, NativeFinding as F, NativeIssueGroup as G,
                               NativeIssueGroupMember as M, NativeProject, NativeTest)
    if scope is not None and not scope:
        return []
    query = (session.query(IssueLink, G, NativeProject)
             .join(G, G.id == IssueLink.group_id)
             .join(NativeProject, NativeProject.id == G.project_id)
             .filter(IssueLink.link_state.in_((LINK_LINKED, LINK_ORPHANED))))
    if scope is not None:
        query = query.filter(NativeProject.id.in_(scope))
    if project_id is not None:
        query = query.filter(G.project_id == int(project_id))
    if status in ('opened', 'closed'):
        query = query.filter(IssueLink.status == status)
    if environment_id is not None:
        in_environment = (session.query(M.id).join(F, F.id == M.finding_id)
                          .join(NativeTest, NativeTest.id == F.test_id)
                          .filter(M.group_id == G.id, M.removed_at.is_(None),
                                  NativeTest.environment_id == int(environment_id)))
        query = query.filter(in_environment.exists())
    found = query.order_by(IssueLink.created_at.desc(), IssueLink.id.desc()).all()
    if not found:
        return []
    group_ids = [group.id for _link, group, _project in found]
    members = {}
    for group_id, severity, is_open in (session.query(M.group_id, F.severity, _open_expression())
                                        .select_from(M).join(F, F.id == M.finding_id)
                                        .filter(M.group_id.in_(group_ids), M.removed_at.is_(None)).all()):
        members.setdefault(group_id, []).append((str(severity or '').strip().capitalize(), bool(is_open)))
    rows = []
    for link, group, project in found:
        listed = members.get(group.id, [])
        open_ones = [severity for severity, is_open in listed if is_open]
        pool = open_ones or [severity for severity, _is_open in listed]
        severity = min(pool, key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else len(SEVERITY_ORDER),
                       default='Unknown')
        rows.append(GroupIssueRow(link=link, group=group, project=project,
                                  severity=severity if severity in SEVERITY_ORDER else 'Unknown',
                                  member_count=len(listed), open_count=len(open_ones)))
    return rows
