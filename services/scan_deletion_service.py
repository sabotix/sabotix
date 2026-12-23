"""DAST-06: delete one scan (a `NativeTest`: an upload, its imports and the findings first reported in it).

The answer to "a report was uploaded to the wrong place" for every scanner, not only DAST. A scan is one upload: a
finding stays in the upload that created it, and a later import of the same stream only updates it
(`FindingsService._active_by_stream`), so deleting a scan deletes the findings that scan first reported, including
ones a later scan of the stream saw again. The preview says so in numbers before anything is written.

What the deletion does is `finding_deletion_service.delete_tests`, the statements an Environment delete runs for its
tests: issue links removed (the tracker issue itself is left open and its address goes into the audit row), risk
acceptance links removed (a bundle keeps its other findings; an automatic awaiting-fix acceptance left with none is
rejected), review cases, notes, decisions, observations and SCA group memberships removed, DAST-02 move records kept
with the test id cleared (an undo is refused, as after any scan deletion). This module decides who may, what the
person is told first, what they must confirm, takes the stream lock, and writes the audit row in the same transaction.
"""
from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import and_, exists, func, or_, select

from models.dashboard import IssueLink
from models.native import (NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeScanTool,
                           NativeTest, NativeTestImport)

#: How many findings the page names under each warning; the rest are counted ("and N more").
LIST_LIMIT = 20

AUDIT_ACTION = 'delete_test'


class ScanDeletionRefused(Exception):
    """The deletion was not made. `code` is one of `confirm`, `confirm_linked`, `changed`; the route says it."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass
class ScanDeletionPreview:
    test_id: int
    project_id: int
    project_name: str
    environment_id: int
    environment_name: str
    tool_name: str
    title: str
    service: str
    branch_tag: str
    imports: int = 0
    first_import_at: object = None
    last_import_at: object = None
    findings_total: int = 0
    findings_open: int = 0
    #: Findings with an issue link of any state, and with one that is not closed.
    with_issue: int = 0
    with_open_issue: int = 0
    #: Findings under a risk acceptance in force (pending or approved, not expired), or flagged accepted.
    accepted: int = 0
    #: Risk acceptances that would be left covering no finding at all.
    acceptances_emptied: int = 0
    issue_rows: list = field(default_factory=list)
    accepted_rows: list = field(default_factory=list)
    #: Other scans of the same stream (same Environment, tool, title and service), and what the stream shows after.
    other_scans: int = 0
    was_latest: bool = False
    next_latest_at: object = None

    @property
    def needs_confirmation(self) -> bool:
        """An open issue link or an acceptance in force: the person confirms those by name (the plan's refusal)."""
        return bool(self.with_open_issue or self.accepted)

    @property
    def issue_more(self) -> int:
        return max(0, self.with_open_issue - len(self.issue_rows))

    @property
    def accepted_more(self) -> int:
        return max(0, self.accepted - len(self.accepted_rows))


def load_scan(session, project_id, test_id):
    """The scan `test_id` of Project `project_id`, or None: not found, in another Project, or not a scan upload.
    A test with no scan import is not offered: a DAST-02 move's twin (its findings belong to the move, and its undo
    removes it) and the "Manual Assessment" test that holds hand-made findings."""
    test = session.get(NativeTest, test_id)
    if test is None or test.environment is None or test.environment.product_id != project_id:
        return None
    has_scan = session.query(NativeTestImport.id).filter(
        NativeTestImport.test_id == test.id, NativeTestImport.is_scan()).first()
    return test if has_scan else None


def _active_acceptance():
    """SQL: an acceptance in force or awaiting its decision, and not past its expiry."""
    return and_(NativeRiskAcceptance.status.in_(('pending', 'approved')),
                or_(NativeRiskAcceptance.expiration_date.is_(None),
                    NativeRiskAcceptance.expiration_date >= date.today()))


def _open_link():
    return func.coalesce(IssueLink.status, 'opened') != 'closed'


def preview(session, test) -> ScanDeletionPreview:
    """What deleting `test` would do, read now. Writes nothing."""
    from services.findings_service import FindingsService

    env = test.environment
    tool = session.get(NativeScanTool, test.scan_tool_id) if test.scan_tool_id else None
    p = ScanDeletionPreview(
        test_id=test.id, project_id=env.product_id, project_name=env.product.name if env.product else '',
        environment_id=env.id, environment_name=env.name or '', tool_name=tool.name if tool else '',
        title=test.title or '', service=test.service or '', branch_tag=test.branch_tag or '')

    imports = session.query(func.count(NativeTestImport.id), func.min(NativeTestImport.created),
                            func.max(NativeTestImport.created)).filter(
        NativeTestImport.test_id == test.id, NativeTestImport.is_scan()).one()
    p.imports, p.first_import_at, p.last_import_at = imports[0] or 0, imports[1], imports[2]

    in_test = NativeFinding.test_id == test.id
    p.findings_total = session.query(func.count(NativeFinding.id)).filter(in_test).scalar() or 0
    p.findings_open = (session.query(func.count(NativeFinding.id))
                       .filter(in_test, FindingsService._robust_active_filter()).scalar() or 0)

    link_finding = IssueLink.finding_id == NativeFinding.id
    p.with_issue = (session.query(func.count(func.distinct(NativeFinding.id)))
                    .join(IssueLink, link_finding).filter(in_test).scalar() or 0)
    p.with_open_issue = (session.query(func.count(func.distinct(NativeFinding.id)))
                         .join(IssueLink, link_finding).filter(in_test, _open_link()).scalar() or 0)
    p.issue_rows = [
        {'finding_id': row.id, 'title': row.title, 'url': row.issue_url or row.gitlab_issue_url or None,
         'tracker': row.tracker_type, 'number': row.issue_number}
        for row in (session.query(NativeFinding.id, NativeFinding.title, IssueLink.issue_url,
                                  IssueLink.gitlab_issue_url, IssueLink.tracker_type, IssueLink.issue_number)
                    .join(IssueLink, link_finding).filter(in_test, _open_link())
                    .order_by(NativeFinding.id).limit(LIST_LIMIT).all())]

    ra_link = NativeRiskAcceptanceFinding.finding_id == NativeFinding.id
    in_force = exists().where(NativeRiskAcceptanceFinding.finding_id == NativeFinding.id,
                              NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
                              _active_acceptance()).correlate(NativeFinding)
    accepted = or_(NativeFinding.risk_accepted.is_(True), in_force)
    p.accepted = session.query(func.count(NativeFinding.id)).filter(in_test, accepted).scalar() or 0
    p.accepted_rows = [
        {'finding_id': row.id, 'title': row.title, 'acceptance_id': row.ra_id, 'acceptance': row.ra_name,
         'status': row.ra_status}
        for row in (session.query(NativeFinding.id, NativeFinding.title,
                                  func.min(NativeRiskAcceptance.id).label('ra_id'),
                                  func.min(NativeRiskAcceptance.name).label('ra_name'),
                                  func.min(NativeRiskAcceptance.status).label('ra_status'))
                    .select_from(NativeFinding)
                    .outerjoin(NativeRiskAcceptanceFinding, ra_link)
                    .outerjoin(NativeRiskAcceptance,
                               and_(NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id,
                                    _active_acceptance()))
                    .filter(in_test, accepted).group_by(NativeFinding.id, NativeFinding.title)
                    .order_by(NativeFinding.id).limit(LIST_LIMIT).all())]

    # Acceptances this deletion leaves with no finding: linked to a finding of this scan, to none elsewhere.
    in_scan_ra = (select(NativeRiskAcceptanceFinding.risk_acceptance_id)
                  .join(NativeFinding, NativeFinding.id == NativeRiskAcceptanceFinding.finding_id)
                  .where(in_test).distinct())
    outside = exists().where(NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
                             NativeRiskAcceptanceFinding.finding_id.in_(
                                 select(NativeFinding.id).where(NativeFinding.test_id != test.id))
                             ).correlate(NativeRiskAcceptance)
    p.acceptances_emptied = (session.query(func.count(NativeRiskAcceptance.id))
                             .filter(NativeRiskAcceptance.id.in_(in_scan_ra), _active_acceptance(),
                                     ~outside).scalar() or 0)

    # The stream afterwards: the other scans of it (same Environment, tool, title and service, the key
    # `DedupService.scan_stream_filters` names) and which one becomes its latest.
    from services.dedup_service import DedupService
    stream = DedupService.scan_stream_filters(env.id, test.scan_tool_id, test.title, test.service)
    others = (session.query(func.count(func.distinct(NativeTest.id)), func.max(NativeTestImport.created))
              .join(NativeTestImport, NativeTestImport.test_id == NativeTest.id)
              .filter(*stream, NativeTest.id != test.id, NativeTestImport.is_scan()).one())
    p.other_scans, p.next_latest_at = others[0] or 0, others[1]
    p.was_latest = p.other_scans == 0 or (p.last_import_at is not None and p.next_latest_at is not None
                                          and p.last_import_at >= p.next_latest_at)
    return p


def audit_detail(p: ScanDeletionPreview, detached) -> str:
    return (f"Deleted scan #{p.test_id} '{p.title or '(untitled)'}' ({p.tool_name or 'no tool'}"
            f"{', ' + p.service if p.service else ''}) of environment {p.environment_name} in project "
            f"{p.project_name}: {p.imports} import(s), {p.findings_total} finding(s) ({p.findings_open} open), "
            f"{p.with_issue} with an issue link ({p.with_open_issue} open), {p.accepted} under a risk acceptance, "
            f"{p.acceptances_emptied} acceptance(s) left with no finding — {detached.audit_detail()}")


def delete_scan(session, test, *, actor, confirmed, confirmed_linked, expected_findings=None):
    """Delete `test` and write its audit row in one transaction; returns the preview it acted on.

    Refused (`ScanDeletionRefused`, nothing written, the caller rolls back) when the plain confirmation is missing,
    when the scan has an open issue link or an acceptance in force and those were not confirmed by name, or when its
    finding count is not the one the person was shown (`expected_findings`, a scan that was imported into, moved or
    deleted from since). Read again under the stream's lock, which an import of the same stream takes too.
    """
    from services.finding_deletion_service import delete_tests
    from services.scan_stream_service import hold_stream_locks, stream_key_of
    from utils.audit import commit_audited_transaction

    test_id = test.id
    with hold_stream_locks(session, stream_key_of(test)):
        current = preview(session, test)
        if not confirmed:
            raise ScanDeletionRefused('confirm')
        if current.needs_confirmation and not confirmed_linked:
            raise ScanDeletionRefused('confirm_linked')
        if expected_findings is not None and expected_findings != current.findings_total:
            raise ScanDeletionRefused('changed')
        detached = delete_tests(session, [test_id])
        session.expunge(test)
        commit_audited_transaction(AUDIT_ACTION, target_type='test', target_id=test_id,
                                   detail=audit_detail(current, detached), session=session, actor=actor)
    return current
