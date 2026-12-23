"""Durable records for manually triggered scans (Kubernetes runner).

Five tables, and the split between them is the contract:

* :class:`ManualScanJob` — one person pressing "Run Scan" on one Environment.
  It carries the *snapshot* of what was asked for (immutable commit SHA,
  scope, scanner configuration) so a moving branch or a later settings change
  cannot alter what a job in flight is doing.
* :class:`ManualScanTask` — one scanner inside that job. A job succeeds only
  when every expected task's report has been delivered and imported; one
  scanner crashing must not withhold another scanner's report.
* :class:`ManualScanReport` — one received artifact, i.e. the receipt. It is
  the idempotency boundary of the callback: the same report delivered twice is
  the same receipt and the same import.
* :class:`ManualScanCredential` — the job-scoped, expiring callback credential.
  Deliberately NOT an ``ApiToken``: those are long-lived and can carry a broad
  ``import`` scope, which would let a runner upload an arbitrary report to an
  arbitrary environment. This one is bound to a single job.
* :class:`ManualScanActiveSlot` — the per-Environment single-active-job guard.
  ``environment_id`` is the primary key, so the reservation is an INSERT and
  the database enforces uniqueness on both SQLite and PostgreSQL. Enqueue never
  does check-then-insert.

SCANCFG-01 adds :class:`ScanDefinition` (a Project's named, saved scan
configuration) and its append-only history :class:`ScanDefinitionRevision`; a
job and a schedule may name the definition they ran from.
"""

from datetime import datetime, timezone

from . import db


def _now():
    return datetime.now(timezone.utc)


class ManualScanJob(db.Model):
    """One manual scan request against one Environment (`NativeEnvironment`)."""

    __tablename__ = 'manual_scan_job'
    __table_args__ = (
        db.Index('idx_manual_scan_job_env_status', 'environment_id', 'status'),
        db.Index('idx_manual_scan_job_dispatch', 'status', 'lease_expires_at'),
        # SCANCFG-01 (migration 250): the jobs that ran from a saved scan definition.
        db.Index('idx_manual_scan_job_definition', 'definition_id',
                 postgresql_where=db.text('definition_id IS NOT NULL')),
        # DAST-20-A (migration 265): the in-flight DAST jobs of one host (part B's per-host limit reads it).
        db.Index('idx_manual_scan_job_dast_host', 'target_host',
                 postgresql_where=db.text("status IN ('queued', 'dispatching', 'running', 'importing')")),
        # RUNNER-01 (migration 274): the in-flight jobs one runner holds (its running count, the delete screen's count).
        db.Index('idx_manual_scan_job_runner', 'runner_id',
                 postgresql_where=db.text("status IN ('dispatching', 'running', 'importing')")),
    )

    #: Accepted, waiting for a runner slot.
    STATUS_QUEUED = 'queued'
    #: A Kubernetes Job has been (or is being) submitted for it.
    STATUS_DISPATCHING = 'dispatching'
    #: The runner is scanning.
    STATUS_RUNNING = 'running'
    #: Reports are arriving / being imported.
    STATUS_IMPORTING = 'importing'
    #: Every expected task's report was delivered and imported.
    STATUS_SUCCEEDED = 'succeeded'
    #: Some tasks delivered, at least one did not.
    STATUS_PARTIAL_SUCCESS = 'partial_success'
    #: Parked after a failure; may still be retried while the budget lasts.
    STATUS_FAILED = 'failed'
    #: Deadline passed.
    STATUS_TIMED_OUT = 'timed_out'
    #: A person cancelled it.
    STATUS_CANCELLED = 'cancelled'
    #: Out of retries. Needs a human.
    STATUS_DEAD_LETTER = 'dead_letter'

    #: A job in one of these states still owns its Environment's active slot.
    ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_DISPATCHING, STATUS_RUNNING,
                       STATUS_IMPORTING)
    #: Reached, never left. `failed` is deliberately not here: it is a parked
    #: state that a budgeted retry can resume from.
    TERMINAL_STATUSES = (STATUS_SUCCEEDED, STATUS_PARTIAL_SUCCESS, STATUS_TIMED_OUT,
                         STATUS_CANCELLED, STATUS_DEAD_LETTER)
    ALL_STATUSES = ACTIVE_STATUSES + (STATUS_SUCCEEDED, STATUS_PARTIAL_SUCCESS,
                                      STATUS_FAILED, STATUS_TIMED_OUT,
                                      STATUS_CANCELLED, STATUS_DEAD_LETTER)

    id = db.Column(db.Integer, primary_key=True)
    # No index=True here: `idx_manual_scan_job_env_status` leads with it (migration 237).
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'),
                               nullable=False)
    #: `NativeProject` (table n_product) resolved via `environment.product_id`
    #: at enqueue time and frozen here. Never re-resolved through the legacy
    #: `environment.engagement` chain -- the legacy engagement chain is a known trap.
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True, index=True)

    requested_by_id = db.Column(db.String(100), nullable=True)
    requested_by_email = db.Column(db.String(255), nullable=True)
    requested_by_name = db.Column(db.String(255), nullable=True)
    requested_by_role = db.Column(db.String(20), nullable=True)
    requested_by_actor_type = db.Column(db.String(20), nullable=True)
    requested_by_token_id = db.Column(db.Integer, nullable=True)
    requested_by_token_prefix = db.Column(db.String(12), nullable=True)

    # --- SCM snapshot -----------------------------------------------------
    #: Validated GitLab project path (namespace/project), never a user-supplied
    #: arbitrary URL.
    scm_project_path = db.Column(db.String(500), nullable=True)
    scm_host = db.Column(db.String(255), nullable=True)
    scm_uri = db.Column(db.String(500), nullable=True)

    #: The ref the requester picked, and the immutable commit it resolved to.
    #: DAST-20-A (migration 265): both are NULL for a DAST job (`kind` 'dast'), which has no repository and no commit.
    #: Every repository job still writes both.
    ref = db.Column(db.String(255), nullable=True)
    commit_sha = db.Column(db.String(64), nullable=True)

    #: DAST-20-A (migration 265): 'repository' (every job so far) or 'dast' (part B). `target_url` / `target_host` are
    #: the effective target of a DAST job (normalised) and stay NULL for a repository job; `target_host` carries the
    #: per-host in-flight index. Nothing here runs a job yet.
    kind = db.Column(db.String(16), nullable=False, default='repository', server_default='repository')
    target_url = db.Column(db.String(2048), nullable=True)
    target_host = db.Column(db.String(255), nullable=True)

    #: Normalized in-repo scope (subdirectories). Empty list = repository root.
    scope_paths = db.Column(db.JSON, nullable=False, default=list)
    #: Environment/scanner/scope snapshot taken when the job was enqueued.
    config_snapshot = db.Column(db.JSON, nullable=False, default=dict)
    #: Manifest detection result at `commit_sha` plus what was refused.
    scope_snapshot = db.Column(db.JSON, nullable=False, default=dict)
    #: SCANCFG-01: the saved scan definition this job ran from, and its version at enqueue time (NULL: no
    #: definition, the job is what it always was). The options themselves are frozen into `config_snapshot`, so a later
    #: edit of the definition never changes what a job ran with.
    definition_id = db.Column(db.Integer, db.ForeignKey('scan_definition.id', ondelete='SET NULL'), nullable=True)
    definition_version = db.Column(db.Integer, nullable=True)

    # No index=True: `idx_manual_scan_job_dispatch` leads with `status` (migration 237).
    status = db.Column(db.String(20), nullable=False, default=STATUS_QUEUED)
    #: Bumped every time the job is (re)dispatched. A callback or reconcile
    #: result tagged with an older generation must not write to it.
    generation = db.Column(db.Integer, nullable=False, default=0)
    attempt = db.Column(db.Integer, nullable=False, default=0)
    #: Bounded retry budget (settings-derived at enqueue time).
    max_attempts = db.Column(db.Integer, nullable=False, default=2)

    #: Which worker/dispatcher owns the current generation. Fencing: only the
    #: holder of the lease may advance or retry the job.
    lease_owner = db.Column(db.String(100), nullable=True)
    lease_expires_at = db.Column(db.DateTime, nullable=True)

    #: Deterministic Kubernetes Job name derived from job id + attempt.
    k8s_namespace = db.Column(db.String(253), nullable=True)
    k8s_job_name = db.Column(db.String(253), nullable=True)
    k8s_submitted_at = db.Column(db.DateTime, nullable=True)

    #: RUNNER-01 (migration 274), all nullable, written by the lease protocol of a later part. `runner_id` is the
    #: runner that holds the current attempt (NULL: the direct path, or not leased yet).
    runner_id = db.Column(db.Integer, db.ForeignKey('scan_runner.id', ondelete='SET NULL'), nullable=True)
    #: The leasing process's own identity.
    runner_system_id = db.Column(db.String(64), nullable=True)
    #: The moment the job was handed to the runner (the direct path's `k8s_submitted_at`).
    runner_leased_at = db.Column(db.DateTime, nullable=True)
    #: What the runner last said: leased, running, success, failed or cancelled.
    runner_state = db.Column(db.String(16), nullable=True)
    #: A fixed vocabulary, never free text.
    runner_failure_reason = db.Column(db.String(40), nullable=True)

    deadline_at = db.Column(db.DateTime, nullable=True)
    queued_at = db.Column(db.DateTime, nullable=False, default=_now)
    started_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)

    cancel_requested_at = db.Column(db.DateTime, nullable=True)
    cancelled_by_email = db.Column(db.String(255), nullable=True)
    cancel_reason = db.Column(db.Text, nullable=True)

    error = db.Column(db.Text, nullable=True)
    #: I18N-09: `error` as {msgid, params}, so a page can show it in the viewer's language; `error` stays the
    #: English text the API and the log read (utils/stored_text.i18n_text).
    error_i18n = db.Column(db.JSON, nullable=True)
    #: SCAN-DETAIL-01 (migration 256): {container: {started_at, finished_at, exit_code, reason}} as the current
    #: attempt's pod showed them, written by the reconcile sweep while the pod exists and by the terminal log capture, so
    #: a stage rail can show checkout and upload timing after the pod is gone. NULL until a pod was observed.
    stage_timeline = db.Column(db.JSON(none_as_null=True), nullable=True)
    #: DAST-20-E (migration 268): the OpenAPI document of a DAST API scan read from the Project's repository when the job
    #: was queued (UTF-8 text, at most `dast_api_spec.DOCUMENT_MAX_BYTES`), which the dispatcher writes into the
    #: attempt's ConfigMap. NULL for every other job. Deferred: a list of jobs never loads it.
    dast_api_document = db.deferred(db.Column(db.Text, nullable=True))
    #: Set only after the attempt's Kubernetes Secrets were confirmed deleted.
    #: Keeps cleanup idempotent without relying on a narrow scheduler window.
    resources_cleaned_at = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True, onupdate=_now)

    tasks = db.relationship('ManualScanTask', back_populates='job',
                            cascade='all, delete-orphan')
    reports = db.relationship('ManualScanReport', back_populates='job',
                              cascade='all, delete-orphan')
    credentials = db.relationship('ManualScanCredential', back_populates='job',
                                  cascade='all, delete-orphan')

    @property
    def is_active(self) -> bool:
        return self.status in self.ACTIVE_STATUSES

    @property
    def is_terminal(self) -> bool:
        return self.status in self.TERMINAL_STATUSES

    @property
    def k8s_job(self) -> str:
        """The deterministic K8s Job name for the current attempt."""
        return f"mscan-{self.id}-{self.attempt}"

    def __repr__(self):  # pragma: no cover - diagnostics only
        return f'<ManualScanJob {self.id} env={self.environment_id} {self.status}>'


class ScanSchedule(db.Model):
    """A recurring project-level scan definition.

    The Product id is stored as well as the Project id so administration and
    audit screens retain the hierarchy the operator selected. Execution uses
    every active, SCM-configured Environment directly linked to the Project.
    """

    __tablename__ = 'scan_schedule'
    __table_args__ = (
        db.UniqueConstraint('project_id', name='uq_scan_schedule_project'),
        db.Index('idx_scan_schedule_due', 'enabled', 'next_run_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id'), nullable=False, index=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=False, index=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    cadence = db.Column(db.String(20), nullable=False, default='daily')
    weekday = db.Column(db.Integer, nullable=True)
    local_time = db.Column(db.String(5), nullable=False, default='02:00')
    timezone = db.Column(db.String(64), nullable=False, default='Europe/Istanbul')
    scope_paths = db.Column(db.JSON, nullable=False, default=list)
    scanners = db.Column(db.JSON, nullable=False, default=list)
    #: SCANCFG-01: the saved scan definition this schedule runs (NULL: `scanners` and `scope_paths` as before).
    definition_id = db.Column(db.Integer, db.ForeignKey('scan_definition.id', ondelete='SET NULL'), nullable=True)
    next_run_at = db.Column(db.DateTime, nullable=True, index=True)
    last_run_at = db.Column(db.DateTime, nullable=True)
    last_success_at = db.Column(db.DateTime, nullable=True)
    last_error = db.Column(db.Text, nullable=True)
    #: I18N-09: each message in `last_error` as {msgid, params}, so the schedules page can show it in the
    #: viewer's language; `last_error` stays the English text (utils/stored_text.i18n_text).
    last_error_i18n = db.Column(db.JSON, nullable=True)
    created_by_email = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True, onupdate=_now)

    product = db.relationship('NativeProduct')
    project = db.relationship('NativeProject')


class ScanDefinition(db.Model):
    """SCANCFG-01: a named, saved scan configuration of one Project (`NativeProject`, table n_product).

    One scanner, its typed options (`services.scan_definition_service.SCANNER_OPTION_CATALOG`), an argv token list of
    extra arguments and an in-repo scope. `environment_id` NULL means every runnable Environment of the Project (the
    person running it picks one). Every change bumps `version` and writes one `ScanDefinitionRevision`; deleting is
    soft (`deleted_at`), so the jobs and schedules that name a definition keep pointing at a real row. Written only
    through `services/scan_definition_service.py`.

    SCANCFG-02 (migration 252): a row is owned by exactly one of a Project (`project_id`) or a Product
    (`product_type_id`, table n_product_type): a Product's row is a template every Project of that Product inherits by
    name, unless the Project has a live row of the same name (its override, or, turned off, its opt-out). A template
    is never bound to an Environment. `scan_definition_service.resolve_by_name` is the one resolution rule.
    """

    __tablename__ = 'scan_definition'
    __table_args__ = (
        db.CheckConstraint('(project_id IS NULL) <> (product_type_id IS NULL)', name='ck_scan_definition_owner'),
        db.CheckConstraint('product_type_id IS NULL OR environment_id IS NULL',
                           name='ck_scan_definition_template_no_env'),
    )

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True, index=True)
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=True)
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'), nullable=True, index=True)
    name = db.Column(db.String(80), nullable=False)
    scanner = db.Column(db.String(50), nullable=False)
    options = db.Column(db.JSON, nullable=False, default=dict)
    extra_args = db.Column(db.JSON, nullable=False, default=list)
    scope_paths = db.Column(db.JSON, nullable=False, default=list)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    version = db.Column(db.Integer, nullable=False, default=1)
    created_by_email = db.Column(db.String(255), nullable=True)
    updated_by_email = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True)
    deleted_at = db.Column(db.DateTime, nullable=True)

    project = db.relationship('NativeProject')
    product_type = db.relationship('NativeProduct')
    environment = db.relationship('NativeEnvironment')
    revisions = db.relationship('ScanDefinitionRevision', back_populates='definition',
                                order_by='ScanDefinitionRevision.version',
                                cascade='all, delete-orphan', passive_deletes=True)

    def __repr__(self):  # pragma: no cover - diagnostics only
        return (f'<ScanDefinition {self.id} project={self.project_id} product={self.product_type_id} {self.name!r} '
                f'v{self.version}>')


# A name is unique per Project among the live definitions, case-insensitively; a deleted definition's name may be
# reused. Declared beside the class, as `uq_dashboard_user_email_lower` is, because it indexes an expression.
db.Index('uq_scan_definition_project_name', ScanDefinition.project_id, db.func.lower(ScanDefinition.name),
         unique=True, postgresql_where=ScanDefinition.deleted_at.is_(None))
# SCANCFG-02: the same rule for a Product's templates (a template and a Project row may share a name: that is an
# override), and the plain index the foreign key's ON DELETE CASCADE reads.
db.Index('uq_scan_definition_product_name', ScanDefinition.product_type_id, db.func.lower(ScanDefinition.name),
         unique=True, postgresql_where=ScanDefinition.deleted_at.is_(None))
db.Index('idx_scan_definition_product_type', ScanDefinition.product_type_id)


class ScanDefinitionRevision(db.Model):
    """SCANCFG-01: one version of a `ScanDefinition`, append-only (written once, never updated)."""

    __tablename__ = 'scan_definition_revision'
    __table_args__ = (
        db.UniqueConstraint('definition_id', 'version', name='uq_scan_definition_revision_version'),
    )

    id = db.Column(db.Integer, primary_key=True)
    definition_id = db.Column(db.Integer, db.ForeignKey('scan_definition.id', ondelete='CASCADE'), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    #: created, updated, disabled, enabled or deleted.
    action = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(80), nullable=False)
    environment_id = db.Column(db.Integer, nullable=True)
    enabled = db.Column(db.Boolean, nullable=False)
    options = db.Column(db.JSON, nullable=False, default=dict)
    extra_args = db.Column(db.JSON, nullable=False, default=list)
    scope_paths = db.Column(db.JSON, nullable=False, default=list)
    actor_email = db.Column(db.String(255), nullable=True)
    actor_type = db.Column(db.String(20), nullable=False)
    at = db.Column(db.DateTime, nullable=False, default=_now)
    #: What changed, generated ("exclude +docs -vendor; severity_min WARNING -> ERROR").
    change_summary = db.Column(db.Text, nullable=True)

    definition = db.relationship('ScanDefinition', back_populates='revisions')


class ManualScanTask(db.Model):
    """One scanner within a job, with its own delivery state."""

    __tablename__ = 'manual_scan_task'
    __table_args__ = (
        # One task per scanner per job: a retry advances `attempt` on the same
        # row rather than creating a second task that the job status would then
        # have to disambiguate.
        db.UniqueConstraint('job_id', 'scanner', name='uq_manual_scan_task_job_scanner'),
    )

    STATUS_PENDING = 'pending'
    STATUS_RUNNING = 'running'
    STATUS_IMPORTING = 'importing'
    STATUS_SUCCEEDED = 'succeeded'
    STATUS_FAILED = 'failed'
    STATUS_TIMED_OUT = 'timed_out'
    STATUS_SKIPPED = 'skipped'
    STATUS_CANCELLED = 'cancelled'

    #: Delivered a report and its import is recorded.
    SUCCESS_STATUSES = (STATUS_SUCCEEDED,)
    #: Finished badly. `partial_success` is derived from these.
    FAILURE_STATUSES = (STATUS_FAILED, STATUS_TIMED_OUT, STATUS_CANCELLED,
                        STATUS_SKIPPED)

    id = db.Column(db.Integer, primary_key=True)
    # No index=True: `uq_manual_scan_task_job_scanner` leads with `job_id` (migration 237).
    job_id = db.Column(db.Integer, db.ForeignKey('manual_scan_job.id'),
                       nullable=False)
    scanner = db.Column(db.String(50), nullable=False)
    #: Scanner image, pinned by digest where the deployment supplies one.
    image = db.Column(db.String(500), nullable=True)
    image_digest = db.Column(db.String(200), nullable=True)
    #: Provenance of the report that was accepted (from the callback).
    scanner_version = db.Column(db.String(100), nullable=True)
    ruleset_version = db.Column(db.String(100), nullable=True)
    db_version = db.Column(db.String(100), nullable=True)

    scope_paths = db.Column(db.JSON, nullable=False, default=list)
    #: Report kinds this task is expected to deliver.
    expected_report_kinds = db.Column(db.JSON, nullable=False, default=list)

    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING)
    attempt = db.Column(db.Integer, nullable=False, default=0)
    exit_code = db.Column(db.Integer, nullable=True)
    error = db.Column(db.Text, nullable=True)
    #: I18N-09: `error` as {msgid, params}, so a page can show it in the viewer's language; `error` stays the
    #: English text the API and the log read (utils/stored_text.i18n_text).
    error_i18n = db.Column(db.JSON, nullable=True)
    #: INT-09-MVN-SEEDS (migration 239): the parent POMs and BOMs an incomplete feed-mode Trivy scan declared and the
    #: Maven repository lacked, `{"coordinates": ["g:a:v", ...], "total": n}` (at most 20 labels, each of which passed
    #: the plain-coordinate check at the callback), or NULL. Set only with the "Incomplete scan" note, cleared on retry.
    maven_missing_parents = db.Column(db.JSON(none_as_null=True), nullable=True)
    #: DAST-20-D (migration 267): what the runner reported about the scan login of a ZAP task (`yes`, `not_checked`,
    #: `grant_refused`, `grant_failed`, `target_refused`, `login_missing`; `dast_login_service.AUTH_STATES`), or NULL for a
    #: scan without a login. A fixed word, never a token or a response. Cleared on retry.
    dast_auth = db.Column(db.String(24), nullable=True)

    started_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True, onupdate=_now)

    job = db.relationship('ManualScanJob', back_populates='tasks')
    reports = db.relationship('ManualScanReport', back_populates='task',
                              cascade='all, delete-orphan')

    @property
    def is_required(self) -> bool:
        """Every task of a job is required: the job's success is derived from
        all of them, which is what makes `partial_success` meaningful."""
        return True

    def __repr__(self):  # pragma: no cover - diagnostics only
        return f'<ManualScanTask {self.id} {self.scanner} {self.status}>'


class ManualScanReport(db.Model):
    """A received artifact: the callback's idempotency boundary."""

    __tablename__ = 'manual_scan_report'
    __table_args__ = (
        # One delivery per (task, attempt, report kind). A retry of the SAME
        # report therefore cannot create a second receipt -- it either matches
        # the stored checksum (idempotent replay) or is refused as a conflict.
        db.UniqueConstraint('task_id', 'attempt', 'report_kind',
                            name='uq_manual_scan_report_delivery'),
    )

    STATUS_RECEIVED = 'received'
    STATUS_IMPORTED = 'imported'
    #: The artifact was stored but its import was refused (bad format, etc.).
    STATUS_REJECTED = 'rejected'
    STATUS_FAILED = 'failed'
    #: Manual scan 07-2: an artifact-only report (`ARTIFACT_ONLY_REPORT_KINDS`), kept and never imported.
    STATUS_STORED = 'stored'

    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey('manual_scan_job.id'),
                       nullable=False, index=True)
    # No index=True: `uq_manual_scan_report_delivery` leads with `task_id` (migration 237).
    task_id = db.Column(db.Integer, db.ForeignKey('manual_scan_task.id'),
                        nullable=False)
    attempt = db.Column(db.Integer, nullable=False, default=0)
    report_kind = db.Column(db.String(50), nullable=False)

    filename = db.Column(db.String(500), nullable=True)
    checksum_sha256 = db.Column(db.String(64), nullable=False, index=True)
    size_bytes = db.Column(db.Integer, nullable=True)
    artifact_data = db.Column(db.Text, nullable=True)

    status = db.Column(db.String(20), nullable=False, default=STATUS_RECEIVED)
    #: `NativeTestImport.id` once the import committed. The link the status page
    #: shows; never guessed from `created_at`.
    result_test_import_id = db.Column(db.Integer,
                                      db.ForeignKey('n_test_import.id'), nullable=True,
                                      index=True)
    findings_new = db.Column(db.Integer, nullable=True)
    findings_closed = db.Column(db.Integer, nullable=True)
    findings_reactivated = db.Column(db.Integer, nullable=True)
    scan_status = db.Column(db.String(20), nullable=True)
    error = db.Column(db.Text, nullable=True)
    #: I18N-09: `error` as {msgid, params}, so a page can show it in the viewer's language; `error` stays the
    #: English text the API and the log read (utils/stored_text.i18n_text).
    error_i18n = db.Column(db.JSON, nullable=True)

    received_at = db.Column(db.DateTime, nullable=False, default=_now)
    imported_at = db.Column(db.DateTime, nullable=True)

    job = db.relationship('ManualScanJob', back_populates='reports')
    task = db.relationship('ManualScanTask', back_populates='reports')

    def __repr__(self):  # pragma: no cover - diagnostics only
        return f'<ManualScanReport {self.id} {self.report_kind} {self.status}>'


class ManualScanCredential(db.Model):
    """A job-scoped, expiring callback credential.

    Not an `ApiToken`. This row authorizes exactly one job's expected reports
    for a bounded time; it can never be used to import a scan into an arbitrary
    environment, which is precisely what the general `import` scope allows.
    """

    __tablename__ = 'manual_scan_credential'

    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey('manual_scan_job.id'),
                       nullable=False, index=True)
    token_hash = db.Column(db.String(64), nullable=False, unique=True, index=True)
    token_prefix = db.Column(db.String(12), nullable=False)
    #: Null = valid for whatever attempt the job is currently on.
    attempt = db.Column(db.Integer, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    revoked_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    last_used_at = db.Column(db.DateTime, nullable=True)

    job = db.relationship('ManualScanJob', back_populates='credentials')

    def is_usable(self, now=None) -> bool:
        now = now or datetime.now(timezone.utc)
        if self.revoked_at is not None:
            return False
        expires_at = self.expires_at
        if expires_at is not None and expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        return expires_at is not None and expires_at > now


class ManualScanActiveSlot(db.Model):
    """The single-active-job-per-Environment reservation.

    `environment_id` is the primary key, so reserving is an INSERT and the
    UNIQUE guarantee comes from the database in both dialects -- there is no
    read-then-write window for two workers to both pass through. Released when
    the job reaches a terminal state; the reconcile sweep releases slots whose
    job no longer exists or is no longer active.
    """

    __tablename__ = 'manual_scan_active_slot'

    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'),
                               primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey('manual_scan_job.id'), nullable=True)
    generation = db.Column(db.Integer, nullable=False, default=0)
    acquired_at = db.Column(db.DateTime, nullable=False, default=_now)


class ManualScanLogArchive(db.Model):
    """Masked runner output retained after Kubernetes removes a pod."""

    __tablename__ = 'manual_scan_log_archive'
    __table_args__ = (
        db.UniqueConstraint('job_id', 'attempt', 'container_name', 'pod_uid',
                            name='uq_manual_scan_log_archive_identity'),
    )

    id = db.Column(db.Integer, primary_key=True)
    # No index=True and no (job_id, attempt) index: `uq_manual_scan_log_archive_identity` leads with both (migration 237).
    job_id = db.Column(db.Integer, db.ForeignKey('manual_scan_job.id'),
                       nullable=False)
    attempt = db.Column(db.Integer, nullable=False)
    pod_name = db.Column(db.String(253), nullable=True)
    pod_uid = db.Column(db.String(128), nullable=False)
    container_name = db.Column(db.String(253), nullable=False)
    text = db.Column(db.Text, nullable=False, default='')
    checksum_sha256 = db.Column(db.String(64), nullable=False)
    truncated = db.Column(db.Boolean, nullable=False, default=False)
    source = db.Column(db.String(30), nullable=False, default='kubernetes')
    captured_at = db.Column(db.DateTime, nullable=False, default=_now)
    expires_at = db.Column(db.DateTime, nullable=True)
    #: RUNNER-01 (migration 274): the total bytes a runner sent for this stage; `text` is cut at 256 KiB, so the
    #: offset a runner resumes from is kept apart.
    received_bytes = db.Column(db.BigInteger, nullable=True)

    job = db.relationship('ManualScanJob', backref=db.backref('log_archives', lazy='dynamic'))


class ScanRunner(db.Model):
    """RUNNER-01: one runner of this installation (an instance runner; there is no Project or Product runner).

    Deliberately no scope column and no foreign key to a Product or a Project: every runner belongs to the
    installation, so deleting a Project never touches one. The token is stored as its SHA-256 only, like an
    `ApiToken`, and is not an `ApiToken`: the two have different prefixes, tables and resolvers. The status is not
    stored; `services/scan_runner_registry.runner_status` computes it from `last_contact_at`.
    Datetimes are naive UTC, as in the rest of this module.
    """

    __tablename__ = 'scan_runner'
    __table_args__ = (
        db.Index('uq_scan_runner_token_hash', 'token_hash', unique=True),
    )

    id = db.Column(db.Integer, primary_key=True)
    #: The displayed name; it need not be unique.
    name = db.Column(db.String(100), nullable=False)
    token_hash = db.Column(db.String(64), nullable=False)
    #: The part of the token shown in the UI and the audit trail.
    token_prefix = db.Column(db.String(12), nullable=False)
    token_rotated_at = db.Column(db.DateTime, nullable=True)
    #: At most 20 tags, each `^[a-z0-9][a-z0-9_-]{0,31}$`.
    tag_list = db.Column(db.JSON, nullable=False, default=list, server_default=db.text("'[]'"))
    run_untagged = db.Column(db.Boolean, nullable=False, default=True, server_default=db.true())
    paused = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    #: What the runner last reported: executor ('in-process', 'kubernetes'), version, revision, contract, info.
    executor = db.Column(db.String(20), nullable=True)
    version = db.Column(db.String(40), nullable=True)
    revision = db.Column(db.String(40), nullable=True)
    contract = db.Column(db.Integer, nullable=True)
    info = db.Column(db.JSON, nullable=True)
    #: Written at most every 20 seconds.
    last_contact_at = db.Column(db.DateTime, nullable=True)
    #: `request.remote_addr` and no other source.
    last_contact_addr = db.Column(db.String(64), nullable=True)
    created_by_user_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                                   nullable=True)
    created_by_email = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    #: Soft delete: a job's history still names the runner, and a deleted runner's token is refused.
    deleted_at = db.Column(db.DateTime, nullable=True)

    def __repr__(self):  # pragma: no cover - diagnostics only
        return f'<ScanRunner {self.id} {self.name!r}>'
