"""Deleting a finding, an environment or a whole product — completely, and in
one pass per table rather than one pass per row.

There are two separate problems here, and they need separate answers.

**1. What the ORM cascade misses.** Two classes of reference sit outside it,
and neither is handled by deleting harder:

* **`n_finding.duplicate_of_id`** is a foreign key with no `ondelete` and no
  reverse collection, so nothing clears an incoming pointer. On PostgreSQL the
  delete raises and — since the routes commit in one transaction — nothing is
  deleted at all; on SQLite, where foreign keys are not enforced, the pointer is
  simply left dangling. Clearing only the pointer would be worse than either: a
  row still flagged `duplicate` but with no original is excluded from the robust
  active set, which is a finding disappearing from the risk picture rather than
  being resolved. So the survivor is promoted back to an ordinary finding.

* **Tables that reference a finding or a product by a plain integer**, not a
  foreign key: `finding_classification`, `issue_link`, `ai_review`,
  `ai_review_job` on the finding side, and `scan_notification`,
  `sla_digest_notification`, `stale_notification`, `product_snapshot`, `product_snapshot_weekly_rollup`,
  `n_product_prioritization_engine` on the product side. Nothing stops the
  delete and nothing cleans up after it. Several are `unique` on their id
  column, so once an id is reused — and this project has needed
  `016_fix_native_sequences` and `033_fix_dashboard_sequences` before — an
  orphan attaches itself to an unrelated new row.

**2. What the ORM cascade costs.** `cascade='all, delete-orphan'` is correct and
thorough, but it works one object at a time: SQLAlchemy loads every child into
the session and emits one `DELETE` per row. Measured on the dev database
2026-09-11, product 120 (`portal-backend`) holds 17.376 findings, 1.736 notes,
88 tests and 3 environments — tens of thousands of individual statements inside
a single request, which does not finish before the worker or the gateway gives
up. The delete never reports an error; it just never completes, and the product
stays. Any product large enough hits this, not just that one.

So the subtree is deleted here instead, in dependency order, one bulk statement
per table. Nothing is loaded into the session to be deleted, and the parent row
is removed last, by which point its collections are already empty.

The scope is passed as a SELECT rather than a list of ids throughout: deleting a
product can mean tens of thousands of findings, and none of this work needs them
in Python.

`_COVERED_REFERENCES` at the bottom records every reference this module takes
responsibility for — the ones it clears, and the ones it keeps on purpose (a
retro run's history of a deleted finding), each with its reason.
`tests/test_lifecycle_23_bulk_cascade_delete.py` walks the mapper metadata and
fails if a model gains a reference into the hierarchy that is not listed there —
a new table that nothing clears is exactly the defect above, and it should be a
red test rather than a production foreign-key error.
"""
from dataclasses import dataclass, field

from sqlalchemy import func, select

from services.no_fix_repair_service import reject_acceptances_left_empty

from models.dashboard import (AIReview, AIReviewJob, ApiTokenScope, FindingClassification,
                              IssueLink, ProductSnapshot, ProductSnapshotWeeklyRollup,
                              ScanNotification,
                              SlaDigestNotification, StaleNotification,
                              UploadRejection)
from models.manual_scan import (ManualScanActiveSlot, ManualScanCredential,
                                ManualScanJob, ManualScanReport, ManualScanTask,
                                ScanDefinition, ScanDefinitionRevision, ScanSchedule)
from models.native import (NativeDastRoute, NativeDastRouteMove, NativeDastRouteMoveItem, NativeDastRouteSource,
                           NativeIssueGroup, NativeIssueGroupMember,
                           NativeIssueRule, NativeIssueRuleDecision, NativeIssueRuleExclusion,
                           NativeIssueTrackerBinding,
                           NativeEngagement, NativeEngagementNameHistory,
                           NativeEnvironment, NativeEnvironmentNameHistory,
                           NativeFalsePositiveFinding, NativeFinding,
                           NativeFindingAdvisoryVerdict,
                           NativeFindingLifecycleEvent, NativeFindingObservation,
                           NativeNoFixAutoRA, NativeNote,
                           NativeNotificationConfig, NativePackageRegistryRoute,
                           NativePendingNotification,
                           NativePendingNotificationDelivery,
                           NativePendingNotificationImport, NativeProject,
                           NativeProjectMember, NativeProjectNameHistory,
                           NativeProjectPrioritizationEngine, NativeProjectTeam,
                           NativeReviewCase, NativeRiskAcceptanceFinding,
                           NativeScanReport, NativeScanReportSchedule, NativeSlaOutcome,
                           NativeRiskApprovalConfig, NativeScanArtifactContent, NativeScanComponent,
                           NativeScannerSuppression,
                           NativeTest, NativeTestImport, NativeUserNotificationPref,
                           SLAProjectConfig)

#: Tables that point at a finding without a foreign key to enforce it.
_UNLINKED_DEPENDENTS = (
    ('finding_classification', FindingClassification),
    ('issue_link', IssueLink),
    ('ai_review', AIReview),
    ('ai_review_job', AIReviewJob),
)

#: The same hazard one level up: tables that name a product by plain integer.
#: `product_snapshot` alone holds 109 rows for product 120 on the dev database.
_UNLINKED_PRODUCT_DEPENDENTS = (
    ('scan_notification', ScanNotification),
    ('sla_digest_notification', SlaDigestNotification),
    ('stale_notification', StaleNotification),
    ('product_snapshot', ProductSnapshot),
    # PERF-2c: the closed-week rollup is derived from `product_snapshot` rows; it goes with them.
    ('product_snapshot_weekly_rollup', ProductSnapshotWeeklyRollup),
    ('n_product_prioritization_engine', NativeProjectPrioritizationEngine),
)


@dataclass
class DetachResult:
    duplicates_promoted: int = 0
    #: Automatic acceptances rejected because their last finding went (NOFIX-REV-01-F15); not rows deleted.
    acceptances_rejected: int = 0
    rows_deleted: dict = field(default_factory=dict)
    issue_links: list = field(default_factory=list)

    @property
    def total_rows_deleted(self) -> int:
        return sum(self.rows_deleted.values())

    def _record(self, table: str, count: int) -> None:
        self.rows_deleted[table] = self.rows_deleted.get(table, 0) + (count or 0)

    def audit_detail(self) -> str:
        """What was severed, in a form worth reading back later."""
        parts = []
        if self.duplicates_promoted:
            parts.append(f"{self.duplicates_promoted} duplicate(s) promoted to standalone findings")
        if self.acceptances_rejected:
            parts.append(f"{self.acceptances_rejected} awaiting-fix acceptance(s) rejected (their last finding was deleted)")
        for table, count in sorted(self.rows_deleted.items()):
            if count:
                parts.append(f"{count} {table} row(s) removed")
        if self.issue_links:
            # The tracker issue itself is untouched — deleting a finding here is
            # not a statement about someone else's issue — so the URLs are kept
            # in the record rather than lost with the link row.
            parts.append("tracker issues left open: " + ", ".join(self.issue_links))
        return "; ".join(parts) if parts else "no dependent rows"


def finding_scope_for_environments(environment_ids):
    """Findings under these environments, as a SELECT."""
    return (
        select(NativeFinding.id)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .where(NativeTest.environment_id.in_(environment_ids))
    )


def finding_scope_for_tests(test_ids):
    """Findings first reported in these tests (`n_finding.test_id`), as a SELECT. A finding stays in the upload that
    created it, and a later import of the same stream only updates it (DAST-06); a DAST-02 move re-homes the finding
    in its twin test, so a moved finding is in the twin's scope, not the source's."""
    return select(NativeFinding.id).where(NativeFinding.test_id.in_(test_ids))


def finding_scope_for_ids(finding_ids):
    return select(NativeFinding.id).where(NativeFinding.id.in_(finding_ids))


def finding_scope_for_product(product_id):
    """`NativeEnvironment.product_id` is the canonical set for a product — every
    environment carries it, including the pre-merge ones backfilled by migration
    061 (see `NativeProject.environments`)."""
    return finding_scope_for_environments(environment_scope_for_product(product_id))


def environment_scope_for_product(product_id):
    """Every environment a product owns, as a SELECT.

    Both routes into `n_environment` are taken. `product_id` is the canonical
    one (migration 061 backfilled it; measured on the dev database: 0 of 172
    environments lack it). `project_id` is the legacy engagement FK, included so
    that an environment which somehow carries only the engagement link is still
    deleted rather than left behind holding a foreign key to a deleted row.
    """
    return select(NativeEnvironment.id).where(
        (NativeEnvironment.product_id == product_id)
        | (NativeEnvironment.project_id.in_(
            select(NativeEngagement.id).where(NativeEngagement.product_id == product_id)))
    )


# There was a `finding_scope_for_engagement()` here, scoping by
# `NativeEnvironment.project_id`. Its only caller was the Engagement delete
# action in `config_projects`, which hierarchy-04 removed along with the
# management layer it belonged to. A product delete already reaches those same
# findings through `finding_scope_for_product`, since every environment carries
# `product_id`.


def detach_finding_dependents(session, scope, result: DetachResult = None) -> DetachResult:
    """Sever every reference to the findings in `scope` that the cascade misses.

    Runs in the caller's transaction and commits nothing: the cleanup and the
    delete it precedes have to succeed or fail together, or a failed delete
    leaves findings stripped of their classifications and AI history.

    `result` accumulates when a larger delete is already counting rows; a fresh
    one is made when this is called on its own.
    """
    result = DetachResult() if result is None else result

    # A duplicate whose original is being deleted becomes a finding in its own
    # right. Rows inside the scope are excluded — they are being deleted anyway,
    # and updating them first would only make more work for the cascade.
    result.duplicates_promoted += (
        session.query(NativeFinding)
        .filter(NativeFinding.duplicate_of_id.in_(scope), NativeFinding.id.not_in(scope))
        .update(
            {NativeFinding.duplicate_of_id: None,
             NativeFinding.duplicate: False,
             NativeFinding.duplicate_algorithm: None,
             NativeFinding.duplicate_detected_at: None},
            synchronize_session=False,
        )
    )

    for table_name, model in _UNLINKED_DEPENDENTS:
        if model is IssueLink:
            result.issue_links.extend(
                link.issue_url or link.gitlab_issue_url or f"issue_link:{link.id}"
                for link in session.query(IssueLink)
                .filter(IssueLink.finding_id.in_(scope)).all()
            )
        result._record(table_name, (
            session.query(model)
            .filter(model.finding_id.in_(scope))
            .delete(synchronize_session=False)
        ))

    return result


def _bulk_delete(session, result: DetachResult, model, condition) -> None:
    """One statement, whatever the row count, and never through the session's
    identity map — `synchronize_session=False` is what keeps this O(1) in
    statements instead of O(rows)."""
    count = session.query(model).filter(condition).delete(synchronize_session=False)
    result._record(model.__tablename__, count)


def _detach_group_members(session, result: DetachResult, scope) -> None:
    """Delete the SCA group memberships of the findings in `scope`; fix the member counts of the groups they were in
    and stage one `issue_group_sync` for each (INTG-12 part D). In the caller's transaction, commits nothing."""
    affected = [row[0] for row in session.query(NativeIssueGroupMember.group_id)
                .filter(NativeIssueGroupMember.finding_id.in_(scope)).distinct().all()]
    _bulk_delete(session, result, NativeIssueGroupMember,
                 NativeIssueGroupMember.finding_id.in_(scope))
    if not affected:
        return
    remaining = (select(func.count(NativeIssueGroupMember.id))
                 .where(NativeIssueGroupMember.group_id == NativeIssueGroup.id,
                        NativeIssueGroupMember.removed_at.is_(None)).scalar_subquery())
    session.query(NativeIssueGroup).filter(NativeIssueGroup.id.in_(affected)).update(
        {NativeIssueGroup.member_count: remaining}, synchronize_session=False)
    from services.issue_delivery_service import stage_issue_group_sync_in
    stage_issue_group_sync_in(session, affected, reason='member findings deleted')


def delete_findings_in_scope(session, scope, result: DetachResult = None) -> DetachResult:
    """Delete the findings in `scope` and everything that hangs off them.

    Commits nothing. Ordered children-first so that no statement leaves a
    foreign key pointing at a row that has already gone: PostgreSQL enforces
    these, and enforcing them is the point — an order that happens to work on
    SQLite (which does not check) and fails in production is not an order.
    """
    result = detach_finding_dependents(session, scope, result)

    # NOFIX-REV-01-F15: an automatic acceptance whose findings all go would stay `approved` over nothing once its link
    # and tracking row are deleted below (48 on production, 2026-10-24). The link is how it is found, so this runs first.
    result.acceptances_rejected += reject_acceptances_left_empty(session, scope)

    _bulk_delete(session, result, NativeFindingObservation,
                 NativeFindingObservation.finding_id.in_(scope))
    _bulk_delete(session, result, NativeReviewCase,
                 NativeReviewCase.finding_id.in_(scope))
    _bulk_delete(session, result, NativeNote,
                 NativeNote.finding_id.in_(scope))
    _bulk_delete(session, result, NativeFalsePositiveFinding,
                 NativeFalsePositiveFinding.finding_id.in_(scope))
    _bulk_delete(session, result, NativeFindingLifecycleEvent,
                 NativeFindingLifecycleEvent.finding_id.in_(scope))
    _bulk_delete(session, result, NativeNoFixAutoRA,
                 NativeNoFixAutoRA.finding_id.in_(scope))
    # The FK cascades too, but a bulk delete that relies on it is invisible
    # here and in the result counts; the advisory verdict is derived data.
    _bulk_delete(session, result, NativeFindingAdvisoryVerdict,
                 NativeFindingAdvisoryVerdict.finding_id.in_(scope))
    # Frozen SLA outcomes (MTQ-06). Same reasoning: the FK cascades, but the
    # rows would go uncounted. Their project_id/environment_id are the finding's
    # own at freeze time, so clearing by finding covers those columns too.
    _bulk_delete(session, result, NativeSlaOutcome,
                 NativeSlaOutcome.finding_id.in_(scope))
    # A many-to-many association row. The ORM would delete these as a side
    # effect of loading `NativeFinding.risk_acceptances`; nothing else does.
    _bulk_delete(session, result, NativeRiskAcceptanceFinding,
                 NativeRiskAcceptanceFinding.finding_id.in_(scope))
    # DAST-02: a moved finding's undo record. The move row stays; undo then has fewer findings to return.
    _bulk_delete(session, result, NativeDastRouteMoveItem,
                 NativeDastRouteMoveItem.finding_id.in_(scope))
    # INTG-12 part A: what the issue rules decided about a finding, and a person's exclusion of it. Both FKs cascade;
    # deleting here keeps the count (and the rows out of the cascade's way).
    _bulk_delete(session, result, NativeIssueRuleDecision,
                 NativeIssueRuleDecision.finding_id.in_(scope))
    _bulk_delete(session, result, NativeIssueRuleExclusion,
                 NativeIssueRuleExclusion.finding_id.in_(scope))
    # INTG-12 part C: a finding's membership of an SCA group. The FK cascades; deleting here keeps the count. The
    # group and its issue stay (its other members still need it). Part D: the groups that lost a member get their
    # count corrected and an `issue_group_sync` staged in this transaction, so a group left without members closes
    # (its issue with it) and one with members left is brought to their state.
    _detach_group_members(session, result, scope)
    # PARSE-08: the scanner suppression a finding was imported with. The FK cascades; deleting here keeps the count.
    _bulk_delete(session, result, NativeScannerSuppression,
                 NativeScannerSuppression.finding_id.in_(scope))

    # `duplicate_of_id` points inside this same set for duplicates whose
    # original is also being deleted. The constraint is NO ACTION rather than
    # RESTRICT, so PostgreSQL defers the check to the end of the statement and
    # one bulk DELETE covering both rows is legal — proven against a real
    # PostgreSQL in test_lifecycle_23_postgresql.py rather than assumed.
    _bulk_delete(session, result, NativeFinding, NativeFinding.id.in_(scope))
    return result


def _delete_test_rows(session, result: DetachResult, test_ids, import_ids) -> None:
    """Everything that hangs off these tests and their imports, then the imports themselves, in the order
    `delete_environments` always took. The findings are already gone (`delete_findings_in_scope`); the tests are
    deleted by the caller. Commits nothing."""
    # Observations by their import and by their test (a row whose finding was deleted elsewhere cannot strand them).
    _bulk_delete(session, result, NativeFindingObservation,
                 NativeFindingObservation.test_import_id.in_(import_ids))
    _bulk_delete(session, result, NativeFindingObservation,
                 NativeFindingObservation.test_id.in_(test_ids))

    # DAST-06: a manual scan report names the import it produced (no ON DELETE). Its job stays: only the pointer to an
    # import that is going is cleared. (`delete_environments` has deleted these reports with their job by now, so there
    # it clears nothing.) A scan report (RPT-01) is evidence: it keeps its frozen content and loses the pointer, which
    # the database sets to NULL too (ON DELETE SET NULL); cleared here so the count says so.
    for model, column in ((ManualScanReport, ManualScanReport.result_test_import_id),
                          (NativeScanReport, NativeScanReport.test_import_id),
                          (NativeScanReport, NativeScanReport.baseline_test_import_id)):
        cleared = (session.query(model).filter(column.in_(import_ids))
                   .update({column: None}, synchronize_session=False))
        if cleared:
            result.rows_deleted[f'{model.__tablename__} ({column.key} cleared)'] = cleared

    # Reachable from the ORM only through its pending-notification parent, which
    # may belong to a product that is not being deleted.
    _bulk_delete(session, result, NativePendingNotificationImport,
                 NativePendingNotificationImport.test_import_id.in_(import_ids))

    # DAST-01: a routed part names the request's import as its parent. The part lives in another Environment and
    # stays; only its pointer to an import that is going is cleared.
    cleared = (session.query(NativeTestImport)
               .filter(NativeTestImport.parent_import_id.in_(import_ids))
               .update({NativeTestImport.parent_import_id: None}, synchronize_session=False))
    if cleared:
        result.rows_deleted['n_test_import (parent_import_id cleared)'] = cleared
    # DAST-02: a move's record of the test a finding left or went to. Cleared, not deleted: undo reads the NULL and
    # refuses (there is nowhere to return the finding to), instead of silently leaving it out.
    for column in (NativeDastRouteMoveItem.source_test_id, NativeDastRouteMoveItem.twin_test_id):
        cleared = (session.query(NativeDastRouteMoveItem).filter(column.in_(test_ids))
                   .update({column: None}, synchronize_session=False))
        if cleared:
            result.rows_deleted[f'n_dast_route_move_item ({column.key} cleared)'] = cleared
    # ADV-15 (c): a scan upload's content index is its test's. The FK cascades; deleting here keeps the count.
    _bulk_delete(session, result, NativeScanArtifactContent,
                 NativeScanArtifactContent.test_id.in_(test_ids))
    # MAL-01: a test's component inventory is its test's too, cleared the same way.
    _bulk_delete(session, result, NativeScanComponent,
                 NativeScanComponent.test_id.in_(test_ids))
    _bulk_delete(session, result, NativeTestImport,
                 NativeTestImport.test_id.in_(test_ids))


def delete_tests(session, test_ids, result: DetachResult = None) -> DetachResult:
    """DAST-06: delete these tests (scan uploads) with their imports and the findings first reported in them. Commits
    nothing, takes no lock and checks no one's right: the caller (`scan_deletion_service.delete_scan`) does.

    The same statements, in the same order, as an Environment delete does for its tests: the findings (and
    everything `detach_finding_dependents` and `delete_findings_in_scope` clear), then the tests' own rows, then the
    tests. What an Environment delete also does and this does not: the Environment, its manual scan jobs and its scan
    reports stay. A DAST-02 move's record of these tests keeps its row and loses the test id, so an undo is refused
    with its existing sentence.
    """
    result = DetachResult() if result is None else result
    test_ids = list(test_ids)
    if not test_ids:
        return result
    tests = select(NativeTest.id).where(NativeTest.id.in_(test_ids))
    imports = select(NativeTestImport.id).where(NativeTestImport.test_id.in_(test_ids))

    delete_findings_in_scope(session, finding_scope_for_tests(test_ids), result)
    _delete_test_rows(session, result, tests, imports)
    _bulk_delete(session, result, NativeTest, NativeTest.id.in_(test_ids))
    return result


def delete_environments(session, environment_ids, result: DetachResult = None) -> DetachResult:
    """Delete these environments and their whole subtree. Commits nothing."""
    result = DetachResult() if result is None else result

    test_ids = select(NativeTest.id).where(NativeTest.environment_id.in_(environment_ids))
    import_ids = select(NativeTestImport.id).where(NativeTestImport.test_id.in_(test_ids))

    delete_findings_in_scope(session, finding_scope_for_environments(environment_ids), result)

    # A manual scan job belongs to exactly one Environment. Its tasks/reports/
    # credentials are cleared before `NativeTestImport` below — a report's
    # `result_test_import_id` points at one of those imports, and PostgreSQL
    # checks that foreign key per statement. The active-slot row (its own
    # primary key is `environment_id`) goes with it rather than being left to
    # point at a deleted Environment.
    job_ids = select(ManualScanJob.id).where(ManualScanJob.environment_id.in_(environment_ids))
    _bulk_delete(session, result, ManualScanReport, ManualScanReport.job_id.in_(job_ids))
    _bulk_delete(session, result, ManualScanCredential, ManualScanCredential.job_id.in_(job_ids))
    _bulk_delete(session, result, ManualScanTask, ManualScanTask.job_id.in_(job_ids))
    _bulk_delete(session, result, ManualScanActiveSlot,
                 ManualScanActiveSlot.environment_id.in_(environment_ids))
    _bulk_delete(session, result, ManualScanJob,
                 ManualScanJob.environment_id.in_(environment_ids))
    # SCANCFG-01: a scan definition bound to one of these environments is deleted softly, not widened: clearing the
    # column alone would make it run on every environment of its project, a wider scope than anyone saved. A definition
    # already deleted only loses the pointer. Its revisions keep the environment id as history (a plain integer).
    cleared = (session.query(ScanDefinition)
               .filter(ScanDefinition.environment_id.in_(environment_ids))
               .update({ScanDefinition.environment_id: None, ScanDefinition.enabled: False,
                        ScanDefinition.deleted_at: func.coalesce(ScanDefinition.deleted_at, func.now())},
                       synchronize_session=False))
    if cleared:
        result.rows_deleted['scan_definition (environment deleted, definition archived)'] = cleared

    # RPT-04: a report schedule belongs to one Environment (`environment_id`, no ON DELETE); it goes first, so a
    # report it names is not left pointing at it.
    _bulk_delete(session, result, NativeScanReportSchedule,
                 NativeScanReportSchedule.environment_id.in_(environment_ids))
    # RPT-01: a scan report belongs to one Environment (`environment_id`, no ON DELETE); it goes with it.
    _bulk_delete(session, result, NativeScanReport, NativeScanReport.environment_id.in_(environment_ids))

    # An observation carries four foreign keys into this subtree and the pass
    # above only cleared it by finding. The other three are cleared here, before
    # the rows they point at go, so a row whose finding was already deleted
    # elsewhere cannot strand the import or the test behind it.
    _bulk_delete(session, result, NativeFindingObservation,
                 NativeFindingObservation.environment_id.in_(environment_ids))

    _delete_test_rows(session, result, test_ids, import_ids)
    _bulk_delete(session, result, NativeTest,
                 NativeTest.environment_id.in_(environment_ids))
    _bulk_delete(session, result, NativeEnvironmentNameHistory,
                 NativeEnvironmentNameHistory.environment_id.in_(environment_ids))
    _clear_upload_rejections(session, result, UploadRejection.environment_id.in_(environment_ids),
                             UploadRejection.environment_id, 'environment_id')
    _bulk_delete(session, result, NativeEnvironment,
                 NativeEnvironment.id.in_(environment_ids))
    return result


def _clear_upload_rejections(session, result: DetachResult, condition, column, label) -> None:
    """A refused upload (SCANS-10) outlives what it resolved to: only the resolved id is cleared.

    The row keeps the names the CI job sent, so it moves to the Operations page's "project could not
    be resolved" group until its retention runs out, rather than vanishing with the project.
    """
    count = session.query(UploadRejection).filter(condition).update(
        {column: None}, synchronize_session=False)
    if count:
        key = f'n_upload_rejection ({label} cleared)'
        result.rows_deleted[key] = result.rows_deleted.get(key, 0) + count


def delete_portfolio_reports(session, product_type_id, result: DetachResult = None) -> DetachResult:
    """RPT-08: delete the portfolio reports of one portfolio (`n_scan_report.product_type_id`, a plain foreign key to
    `n_product_type`). Commits nothing.

    No path deletes a portfolio (`NativeProduct`, table `n_product_type`) today; whichever one is added calls this
    first, in the same transaction, or the foreign key refuses the delete. A project's own deletion does not call it:
    a portfolio report that covered the project stays as evidence (its frozen `scope_json` names the project).
    """
    result = result if result is not None else DetachResult()
    _bulk_delete(session, result, NativeScanReport, NativeScanReport.product_type_id == product_type_id)
    return result


def delete_product(session, product_id) -> DetachResult:
    """Delete a product and everything beneath and beside it. Commits nothing.

    The caller keeps the transaction: this and whatever audit record describes
    it have to land together.
    """
    result = DetachResult()

    engagement_ids = select(NativeEngagement.id).where(
        NativeEngagement.product_id == product_id)
    notification_ids = select(NativePendingNotification.id).where(
        NativePendingNotification.product_id == product_id)

    delete_environments(session, environment_scope_for_product(product_id), result)
    # RPT-04, RPT-01: `project_id` is a second foreign key (no ON DELETE); a schedule or report whose environment
    # moved elsewhere still names this project.
    _bulk_delete(session, result, NativeScanReportSchedule, NativeScanReportSchedule.project_id == product_id)
    _bulk_delete(session, result, NativeScanReport, NativeScanReport.project_id == product_id)

    _bulk_delete(session, result, NativeEngagementNameHistory,
                 NativeEngagementNameHistory.project_id.in_(engagement_ids))
    _bulk_delete(session, result, NativeEngagement,
                 NativeEngagement.product_id == product_id)

    _bulk_delete(session, result, NativePendingNotificationDelivery,
                 NativePendingNotificationDelivery.pending_notification_id.in_(notification_ids))
    _bulk_delete(session, result, NativePendingNotificationImport,
                 NativePendingNotificationImport.pending_notification_id.in_(notification_ids))
    _bulk_delete(session, result, NativePendingNotification,
                 NativePendingNotification.product_id == product_id)

    _bulk_delete(session, result, NativeNotificationConfig,
                 NativeNotificationConfig.product_id == product_id)
    _bulk_delete(session, result, NativeRiskApprovalConfig,
                 NativeRiskApprovalConfig.product_id == product_id)
    _bulk_delete(session, result, NativeProjectMember,
                 NativeProjectMember.product_id == product_id)
    _bulk_delete(session, result, NativeProjectTeam,
                 NativeProjectTeam.product_id == product_id)
    _bulk_delete(session, result, NativeUserNotificationPref,
                 NativeUserNotificationPref.product_id == product_id)
    _bulk_delete(session, result, SLAProjectConfig,
                 SLAProjectConfig.product_id == product_id)
    _bulk_delete(session, result, NativeProjectNameHistory,
                 NativeProjectNameHistory.product_id == product_id)
    _bulk_delete(session, result, ScanSchedule,
                 ScanSchedule.project_id == product_id)
    # SCANCFG-01: the project's scan definitions and their history, after the jobs (delete_environments) and the
    # schedule that may name them.
    definition_ids = select(ScanDefinition.id).where(ScanDefinition.project_id == product_id)
    _bulk_delete(session, result, ScanDefinitionRevision,
                 ScanDefinitionRevision.definition_id.in_(definition_ids))
    _bulk_delete(session, result, ScanDefinition,
                 ScanDefinition.project_id == product_id)

    # A route scoped to this product is meaningless without it. Nulling the
    # column instead would silently promote a product-scoped registry route to a
    # global one, which is a wider scope than anyone asked for.
    _bulk_delete(session, result, NativePackageRegistryRoute,
                 NativePackageRegistryRoute.project_id == product_id)
    # MS-07C-SEL: an image registry login's binding to this Project (its foreign key cascades too). The profile keeps
    # `bound_only`, so a login left with no binding is usable by no Project, never by every one.
    from models.native import NativePackageRegistryBinding
    _bulk_delete(session, result, NativePackageRegistryBinding,
                 NativePackageRegistryBinding.project_id == product_id)
    # DAST-01: a routing rule whose target is this Project routes nowhere once it is gone.
    _bulk_delete(session, result, NativeDastRoute,
                 NativeDastRoute.target_project_id == product_id)
    # TOK-01: a token's row for this Project grants nothing once it is gone. A token left with no rows reaches no
    # project (fail closed), never every project.
    _bulk_delete(session, result, ApiTokenScope,
                 ApiTokenScope.project_id == product_id)
    # INTG-05 part A: the Project's issue tracker binding names nothing once it is gone. The FK cascades; deleting
    # here keeps the count.
    _bulk_delete(session, result, NativeIssueTrackerBinding,
                 NativeIssueTrackerBinding.project_id == product_id)
    # INTG-12 part C: the Project's SCA groups, their issue rows first (`issue_link.group_id` is ON DELETE SET NULL, and
    # the row's CHECK wants a finding or a group, so the database refuses to leave it with neither), then their
    # members and the groups (the FK to the Project cascades; deleting here keeps the count). The issues' addresses
    # are reported, as a deleted finding's are.
    project_groups = select(NativeIssueGroup.id).where(NativeIssueGroup.project_id == product_id)
    result.issue_links.extend(
        link.issue_url or link.gitlab_issue_url or f"issue_link:{link.id}"
        for link in session.query(IssueLink).filter(IssueLink.group_id.in_(project_groups)).all())
    _bulk_delete(session, result, IssueLink, IssueLink.group_id.in_(project_groups))
    _bulk_delete(session, result, NativeIssueGroupMember, NativeIssueGroupMember.group_id.in_(project_groups))
    _bulk_delete(session, result, NativeIssueGroup, NativeIssueGroup.project_id == product_id)
    # INTG-12 part A: a rule scoped to this Project (`scope_id` points at one of two tables, so no foreign key does
    # this) matches nothing once it is gone; its decisions go first (the FK cascades; deleting keeps the count).
    # Portfolio rules are not touched: no path deletes a portfolio today.
    project_rules = select(NativeIssueRule.id).where(NativeIssueRule.scope_type == 'project',
                                                     NativeIssueRule.scope_id == product_id)
    _bulk_delete(session, result, NativeIssueRuleDecision, NativeIssueRuleDecision.rule_id.in_(project_rules))
    _bulk_delete(session, result, NativeIssueRule,
                 (NativeIssueRule.scope_type == 'project') & (NativeIssueRule.scope_id == product_id))
    # DAST-02: a move into this Project cannot be undone once it is gone; its record goes with it.
    moves = select(NativeDastRouteMove.id).where(NativeDastRouteMove.target_project_id == product_id)
    _bulk_delete(session, result, NativeDastRouteMoveItem, NativeDastRouteMoveItem.move_id.in_(moves))
    _bulk_delete(session, result, NativeDastRouteMove, NativeDastRouteMove.target_project_id == product_id)
    # DAST-04: a suggestion source read from this Project's repository stays as evidence of the Product; it only
    # loses the Project it came from (ON DELETE SET NULL in the database; cleared here so the count says so).
    detached_sources = (
        session.query(NativeDastRouteSource)
        .filter(NativeDastRouteSource.project_id == product_id)
        .update({NativeDastRouteSource.project_id: None}, synchronize_session=False)
    )
    if detached_sources:
        result.rows_deleted['n_dast_route_source (project_id cleared)'] = detached_sources

    # `n_review_case.product_id` is a denormalised pointer beside the real
    # `finding_id` link. Cases for findings in this product are already gone;
    # anything still naming it belongs to a finding elsewhere, so the pointer is
    # cleared rather than the case destroyed.
    stragglers = (
        session.query(NativeReviewCase)
        .filter(NativeReviewCase.product_id == product_id)
        .update({NativeReviewCase.product_id: None}, synchronize_session=False)
    )
    if stragglers:
        result.rows_deleted['n_review_case (product_id cleared)'] = stragglers

    _clear_upload_rejections(session, result, UploadRejection.project_id == product_id,
                             UploadRejection.project_id, 'project_id')

    for table_name, model in _UNLINKED_PRODUCT_DEPENDENTS:
        count = (session.query(model)
                 .filter(model.product_id == product_id)
                 .delete(synchronize_session=False))
        result._record(table_name, count)

    _bulk_delete(session, result, NativeProject, NativeProject.id == product_id)
    return result


#: Every reference into the deletable hierarchy that this module takes
#: responsibility for, as (table, column): the ones it clears, and the ones it
#: keeps on purpose (each says so beside its entry). The metadata test in
#: tests/test_lifecycle_23_bulk_cascade_delete.py fails when a model gains one
#: that is not here — see this module's docstring.
_COVERED_REFERENCES = frozenset({
    # finding-level, by foreign key
    ('n_finding_observation', 'finding_id'),
    ('n_review_case', 'finding_id'),
    ('n_note', 'finding_id'),
    ('n_false_positive_finding', 'finding_id'),
    ('n_finding_lifecycle_event', 'finding_id'),
    ('n_no_fix_auto_ra', 'finding_id'),
    ('n_finding_advisory_verdict', 'finding_id'),
    ('n_risk_acceptance_finding', 'finding_id'),
    ('n_sla_outcome', 'finding_id'),
    # copies of the finding's hierarchy, cleared with the finding (above)
    ('n_sla_outcome', 'project_id'),
    ('n_sla_outcome', 'environment_id'),
    ('n_finding', 'duplicate_of_id'),
    ('n_finding', 'test_id'),
    # finding-level, by plain integer
    ('finding_classification', 'finding_id'),
    ('issue_link', 'finding_id'),
    ('ai_review', 'finding_id'),
    ('ai_review_job', 'finding_id'),
    # test / import / environment level
    ('n_finding_observation', 'test_id'),
    ('n_finding_observation', 'test_import_id'),
    ('n_finding_observation', 'environment_id'),
    ('n_pending_notification_import', 'test_import_id'),
    ('n_test_import', 'test_id'),
    ('n_test_import', 'parent_import_id'),
    ('n_test', 'environment_id'),
    ('n_environment_name_history', 'environment_id'),
    ('n_environment', 'product_id'),
    ('n_environment', 'project_id'),
    # manual scan tables, cleared by delete_environments() before the test
    # imports they can reference are removed
    ('manual_scan_job', 'environment_id'),
    ('manual_scan_job', 'project_id'),
    ('manual_scan_active_slot', 'environment_id'),
    ('manual_scan_report', 'result_test_import_id'),
    # RPT-01 scan reports: deleted with their environment (delete_environments) and by project (delete_product);
    # `test_import_id` is ON DELETE SET NULL besides
    ('n_scan_report', 'environment_id'),
    ('n_scan_report', 'project_id'),
    ('n_scan_report', 'test_import_id'),
    # RPT-04 scan report schedules: deleted with their environment (delete_environments) and by project
    # (delete_product), before the reports they point at
    ('n_scan_report_schedule', 'environment_id'),
    ('n_scan_report_schedule', 'project_id'),
    # RPT-06: a comparison's baseline; both are ON DELETE SET NULL, and a baseline lives in the same environment
    ('n_scan_report', 'baseline_report_id'),
    ('n_scan_report', 'baseline_test_import_id'),
    # RPT-08: a portfolio report names its portfolio (`n_product_type`); deleted by `delete_portfolio_reports`
    ('n_scan_report', 'product_type_id'),
    ('scan_schedule', 'project_id'),
    ('scan_schedule', 'product_id'),
    # SCANCFG-01 scan definitions: deleted with their project (delete_product), archived when their environment goes
    # (delete_environments); a revision's environment id is history, a plain integer deleted with its project
    ('scan_definition', 'project_id'),
    ('scan_definition', 'environment_id'),
    ('scan_definition_revision', 'environment_id'),
    # engagement level
    ('n_project_name_history', 'project_id'),
    ('n_project', 'product_id'),
    # product level, by foreign key
    ('n_pending_notification', 'product_id'),
    ('n_notification_config', 'product_id'),
    ('n_risk_approval_config', 'product_id'),
    ('n_product_member', 'product_id'),
    ('n_product_team', 'product_id'),
    ('n_user_notification_pref', 'product_id'),
    ('sla_product_config', 'product_id'),
    ('n_product_name_history', 'product_id'),
    ('n_package_registry_route', 'project_id'),
    # MS-07C-SEL: deleted by `delete_product` (and ON DELETE CASCADE).
    ('n_package_registry_binding', 'project_id'),
    ('n_dast_route', 'target_project_id'),
    ('api_token_scope', 'project_id'),
    ('n_issue_tracker_binding', 'project_id'),
    ('n_dast_route_move', 'target_project_id'),
    # DAST-04: the Project a suggestion source was read from; cleared, the source stays with its Product.
    ('n_dast_route_source', 'project_id'),
    ('n_dast_route_move_item', 'finding_id'),
    ('n_scanner_suppression', 'finding_id'),
    # INTG-12 part A: rule decisions and exclusions of a finding; a Project's rules are deleted by `delete_product`
    # (their `scope_id` has no foreign key).
    ('n_issue_rule_decision', 'finding_id'),
    ('n_issue_rule_exclusion', 'finding_id'),
    # INTG-12 part C: a finding's SCA group membership (with the finding), and a Project's groups (by `delete_product`,
    # after their issue rows).
    ('n_issue_group_member', 'finding_id'),
    ('n_issue_group', 'project_id'),
    # PARSE-08: the import that applied the suppression, by plain integer with no foreign key (history only). The row
    # goes with its finding (above); an import deleted on its own, while the finding lives on in another test (a
    # DAST-02 move), leaves the number behind as history, as retro_run_item keeps a deleted finding's id.
    ('n_scanner_suppression', 'test_import_id'),
    ('n_dast_route_move_item', 'source_test_id'),
    ('n_dast_route_move_item', 'twin_test_id'),
    # ADV-15 (c): a scan upload's content index goes with its test, before the tests go (delete_environments). Its
    # import is named by plain integer with no foreign key, and the row is gone with the test before that import is.
    ('n_scan_artifact_content', 'test_id'),
    ('n_scan_artifact_content', 'test_import_id'),
    # MAL-01: the component inventory, the same shape (cleared with its test; its import by plain integer).
    ('n_scan_component', 'test_id'),
    ('n_scan_component', 'test_import_id'),
    ('n_review_case', 'product_id'),
    # product level, by plain integer
    ('scan_notification', 'product_id'),
    ('sla_digest_notification', 'product_id'),
    ('stale_notification', 'product_id'),
    ('product_snapshot', 'product_id'),
    # PERF-2c: derived from `product_snapshot`; cleared by `delete_product` beside it.
    ('product_snapshot_weekly_rollup', 'product_id'),
    ('n_product_prioritization_engine', 'product_id'),
    # refused uploads (SCANS-10): the resolved ids are cleared; the row and the names it was sent stay
    ('n_upload_rejection', 'project_id'),
    ('n_upload_rejection', 'environment_id'),
    # RETRO-01: KEPT on purpose, not cleared. A retro run's item names a finding by plain integer with no foreign key
    # (migration 176), so that a deleted finding does not take the run's history with it. The run reads an item whose
    # finding is gone as skipped (`gone`) on apply and as undo-skipped on undo (services/retro_service.py). Nothing in
    # this module deletes or nulls these rows; test_a_retro_run_keeps_its_history_of_a_deleted_finding pins that.
    ('retro_run_item', 'finding_id'),
    # PROD-05: KEPT on purpose, not cleared. The licence's Project ledger names a Project by plain integer with no
    # foreign key (migration 230): a slot outlives its deleted Project, so the licence counts the Projects ever
    # created under it and a delete-and-recreate does not free a slot.
    ('n_licence_project_slot', 'project_id'),
})
