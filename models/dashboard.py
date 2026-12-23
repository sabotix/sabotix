from flask_login import UserMixin
import logging
from datetime import datetime, timezone
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import synonym
from . import db

class User(UserMixin, db.Model):
    __tablename__ = 'dashboard_user'
    id = db.Column(db.String(100), primary_key=True)
    name = db.Column(db.String(255))
    email = db.Column(db.String(255), unique=True)
    role = db.Column(db.String(20), default='user')
    # Set by an actual sign-in (routes/auth.py) and nothing else. It used to
    # default to "now" at row creation, which meant a Keycloak account synced
    # in the background looked like it had just signed in -- and the manager
    # report counted people who have never opened the dashboard as active.
    # NULL is the honest value for "never signed in".
    last_login = db.Column(db.DateTime, nullable=True)
    # Interface language the user picked (services/locale_service.SUPPORTED_LOCALES).
    # NULL means "no choice made": the admin's DEFAULT_LOCALE applies, and follows
    # it when the admin changes it.
    locale = db.Column(db.String(10), nullable=True)
    # WN-01: the release whose what's-new window the user dismissed; NULL = never (migration 160).
    whats_new_dismissed_version = db.Column(db.String(32), nullable=True)
    # WN-06 hint preferences (migration 161). NULL means "no choice made": hints on, the admin's
    # HINTS_DEFAULT_FREQUENCY, every kind. See services/hints.py.
    hints_enabled = db.Column(db.Boolean, nullable=True)
    hints_frequency = db.Column(db.String(16), nullable=True)
    hints_kinds = db.Column(db.String(64), nullable=True)      # comma-separated services.hints.KINDS
    hints_last_shown_at = db.Column(db.DateTime, nullable=True)  # naive UTC
    # LOGIN-06 (migration 213): the Keycloak subject this row is linked to when it is not `id`. `id` is the local key
    # and never changes; a Keycloak account re-created with the same e-mail is recorded here instead. NULL = `id`.
    keycloak_subject = db.Column(db.String(100), nullable=True)

    def __init__(self, id, name, email):
        self.id = id
        self.name = name
        self.email = email

    @property
    def keycloak_id(self):
        """The Keycloak subject this row is linked to, for the admin API (services/user_identity.py)."""
        return self.keycloak_subject or self.id


# LOGIN-07-F2: one row per e-mail whatever its case; the sign-in and the sync match ignoring case. Created by
# migration 219 (skipped there, with an ERROR, on a database that still holds a case-only duplicate).
db.Index('uq_dashboard_user_email_lower', db.func.lower(User.email), unique=True)

class UserHint(db.Model):
    """WN-06: a hint a user has been shown, or asked never to see again (migration 161)."""
    __tablename__ = 'dashboard_user_hint'
    user_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='CASCADE'), primary_key=True)
    hint_key = db.Column(db.String(64), primary_key=True)
    shown_at = db.Column(db.DateTime, nullable=False)          # naive UTC
    dismissed = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())


class SyncSnapshot(db.Model):
    """Stores historical snapshots of global and per-product stats"""
    __tablename__ = 'sync_snapshot'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    
    # Global Stats
    total_findings = db.Column(db.Integer)
    mitigated_findings = db.Column(db.Integer)
    active_findings = db.Column(db.Integer)
    critical_findings = db.Column(db.Integer)
    high_findings = db.Column(db.Integer)
    sla_breaches = db.Column(db.Integer)

class ProductSnapshot(db.Model):
    """Historical data per product"""
    __tablename__ = 'product_snapshot'
    id = db.Column(db.Integer, primary_key=True)
    snapshot_id = db.Column(db.Integer, db.ForeignKey('sync_snapshot.id'))
    product_id = db.Column(db.Integer) # Maps to Dojo Product ID
    name = db.Column(db.String(255))
    
    total = db.Column(db.Integer)
    active = db.Column(db.Integer)
    mitigated = db.Column(db.Integer)
    critical = db.Column(db.Integer)
    high = db.Column(db.Integer)
    score = db.Column(db.Float)
    sla_breaches = db.Column(db.Integer, nullable=True)


class ProductSnapshotWeeklyRollup(db.Model):
    """One compact row for a project's snapshots in one closed ISO week (migration 235).

    The two sparkline readers chart the arithmetic mean of every ``active`` sample in an ISO week.  The project
    history reader charts arithmetic means of the same samples by calendar day.  ``active_sum`` / ``active_count``
    make full-week reads cheap; ``samples`` preserves the four source values and timestamp so the first partial week
    and the daily reader reproduce the old query exactly without reading ``product_snapshot`` again.
    """
    __tablename__ = 'product_snapshot_weekly_rollup'
    product_id = db.Column(db.Integer, primary_key=True)
    week_start = db.Column(db.Date, primary_key=True)
    active_sum = db.Column(db.BigInteger, nullable=False)
    active_count = db.Column(db.Integer, nullable=False)
    samples = db.Column(JSONB(none_as_null=True), nullable=False)


db.Index('ix_product_snapshot_weekly_rollup_week_start', ProductSnapshotWeeklyRollup.week_start)

class FindingClassification(db.Model):
    """Locally stored classification for findings (OS, Package, SAST, DAST, Secret, License)"""
    __tablename__ = 'finding_classification'
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, unique=True, nullable=False) # Corresponds to NativeFinding.id
    source_type = db.Column(db.String(50), nullable=False) # 'os', 'package', 'sast', 'dast', 'secret', or 'license'
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class ProjectMapping(db.Model):
    """Overrides for Product Name -> Issue Tracker Project Reference"""
    __tablename__ = 'project_mapping'
    id = db.Column(db.Integer, primary_key=True)
    product_name = db.Column(db.String(255), unique=True, nullable=False)
    gitlab_path = db.Column(db.String(255), nullable=False)  # kept for backward compat
    tracker_type = db.Column(db.String(20), nullable=False, default='gitlab')
    project_ref = db.Column(db.String(255), nullable=True)  # generic: path/key/org-project
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    dojo_name = synonym('product_name')

    @property
    def effective_project_ref(self):
        return self.project_ref or self.gitlab_path

class StaleNotification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, nullable=False, unique=True) # One record per product
    last_warned_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

class SlaDigestNotification(db.Model):
    """Tracks the last calendar day the SLA breach digest was sent for a
    product — the digest job has no natural dedup key of its own (unlike scan
    imports or stale-check's time window), so without this it can only be
    guarded by an atomic claim against this table."""
    __tablename__ = 'sla_digest_notification'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, nullable=False, unique=True) # One record per product
    last_sent_date = db.Column(db.Date)
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class ScheduledJobClaim(db.Model):
    """Generic one-row-per-job atomic claim, for daily cron jobs that (unlike
    the per-product tables above) only ever run once globally, not once per
    product — e.g. vuln_intel_fetch_job. Gunicorn's --workers each start
    their own APScheduler; the Valkey/Redis distributed lock in app.py only
    decides which worker's scheduler gets *registered* at pod boot, a
    one-time check, not a per-execution one — a startup race between workers
    can let more than one believe it holds the lock, and every job on that
    "impossible" second scheduler then double-fires forever after."""
    __tablename__ = 'scheduled_job_claim'
    job_name = db.Column(db.String(100), primary_key=True)
    last_run_date = db.Column(db.Date)
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


class ScheduledJobRun(db.Model):
    """Tracks execution history, duration, status, and outcome of scheduled background jobs."""
    __tablename__ = 'scheduled_job_run'
    __table_args__ = (
        # PERF-02 (migration 190); the only index that starts with job_name since migration 237 dropped the single-column
        # one it made redundant.
        db.Index('ix_scheduled_job_run_job_started', 'job_name', db.text('started_at DESC')),
    )
    id = db.Column(db.Integer, primary_key=True)
    job_name = db.Column(db.String(100), nullable=False)  # indexed through ix_scheduled_job_run_job_started
    started_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    finished_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), nullable=False, default='running')  # running, success, failed, partial, idle
    #: What the run has to say. For a failed or partial run it is the error; for a `success` run it is the job's own
    #: note (`JobOutcome.note`), information and never an error. The status decides which, so a reader that wants
    #: the error reads `failure_text`, one that wants the note reads `info_note`, and none tests `error` alone.
    error = db.Column(db.Text, nullable=True)
    items_processed = db.Column(db.Integer, nullable=True)
    #: OPS-03 (migration 200): '<host>:<pid>' of the process that ran the job; NULL for runs recorded before it.
    host = db.Column(db.String(255), nullable=True)

    #: The statuses of a run that did what it had to (`job_health_service.SUCCESS_STATUSES`; kept here because a model
    #: does not import a service).
    _OK_STATUSES = ('success', 'idle')

    @property
    def failure_text(self):
        """The error of a failed, partial or stale run; None for a run that succeeded (its text is `info_note`)."""
        return None if self.status in self._OK_STATUSES else (self.error or None)

    @property
    def info_note(self):
        """The note a successful run left for Job Health (for instance reads a registry refused); None otherwise."""
        return (self.error or None) if self.status in self._OK_STATUSES else None

class Migration(db.Model):
    """Tracks applied database migrations"""
    __tablename__ = 'migration_history'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), unique=True, nullable=False)
    applied_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

#: `IssueLink.link_state` (INTG-02, part A). A row is inserted as `creating` BEFORE the tracker is called -- the
#: claim on the finding, under the unique index on `finding_id` -- and becomes `linked` once the tracker answered.
#: A `creating` row carries no issue number or URL yet; every reader of linked issues filters on `linked`.
LINK_CREATING = 'creating'
LINK_LINKED = 'linked'
#: INTG-02 part C: the tracker no longer has the issue, or no longer has (or shows) its project. Nothing is written
#: to an orphaned link; the drift sweep keeps reading it and restores it to `linked` when the issue answers again,
#: and a new issue for the finding replaces it (`issue_link_replaced` in the audit trail, with the old URL).
LINK_ORPHANED = 'orphaned'


class IssueLink(db.Model):
    """Links a finding to an issue in any supported tracker (GitLab, GitHub, Jira, Azure DevOps).

    One finding, one issue: `finding_id` is unique. Since INTG-02 (part A) the row is also the claim that makes
    that true in the tracker: `services/issue_creation_service.py` inserts it as `creating` first, calls the
    tracker second and completes the row third, so two requests for one finding (a double click, a single and a
    bulk creation at once, two pods) open one issue. A row a crash left in `creating` is recovered from the marker
    the issue body carries, or released, once it is older than `CLAIM_TIMEOUT` there.

    INTG-12 part C (migration 229): a row is either a finding's issue (`finding_id`) or an SCA group's issue
    (`group_id`, `n_issue_group`: one issue for every finding of one component and version in a Project), never both
    and never neither (`ck_issue_link_finding_or_group`). `finding_id` is nullable since; its UNIQUE does not compare
    NULLs, and `uq_issue_link_group` (partial, `group_id IS NOT NULL`) is the group's claim, as `finding_id`'s is the
    finding's. A pod of an earlier release writes `finding_id` only, which the CHECK takes. Readers that join on
    `finding_id` do not see a group's row (plan §3.8; part D teaches the four that need it).
    """
    __tablename__ = 'issue_link'
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, unique=True, nullable=True)
    # Legacy GitLab-specific columns (kept for backward compat, populated from generic cols going forward)
    gitlab_issue_iid = db.Column(db.Integer, nullable=True)
    gitlab_project_id = db.Column(db.Integer, nullable=True)
    gitlab_issue_url = db.Column(db.String(511), nullable=True)
    # Generic multi-tracker columns
    tracker_type = db.Column(db.String(20), nullable=False, default='gitlab')
    issue_number = db.Column(db.String(50), nullable=True)          # iid for GL, number for GH, key for Jira
    tracker_project_ref = db.Column(db.String(500), nullable=True)  # path/key/org-project
    issue_url = db.Column(db.String(511), nullable=True)
    status = db.Column(db.String(50), default='opened')             # 'opened' or 'closed'
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    closed_at = db.Column(db.DateTime)
    # INTG-02 part A (migration 187). `link_state`: 'creating' (the claim; the tracker has not answered) or
    # 'linked'; rows from before the migration read as linked. `tracker_issue_id`: the tracker's own stable id of
    # the issue (R12: GitLab's global issue id -- `iid` is per project, and a moved project keeps neither its path
    # nor, across a transfer, its ids stable -- GitHub's issue id, Jira's issue id next to the key, Azure DevOps'
    # work item id).
    link_state = db.Column(db.String(20), nullable=False, default=LINK_LINKED, server_default=LINK_LINKED)
    tracker_issue_id = db.Column(db.String(50), nullable=True)
    # INTG-02 part C (migration 201). `tracker_state` / `tracker_state_at`: the issue's state as the tracker had it
    # at the drift sweep's last read ('opened' or 'closed'; K8 a: read and shown, the finding never changes because
    # of it). `status` stays what the application last applied, so the two differ when a person closed or reopened
    # the issue on the tracker. `last_error_class` (services/issue_tracker/errors.py), `last_error` (the adapter's
    # SEC-10 sentence with its reference) and `last_error_at`: the last failed call about this link, cleared by the
    # next one that works.
    tracker_state = db.Column(db.String(20), nullable=True)
    tracker_state_at = db.Column(db.DateTime, nullable=True)
    last_error_class = db.Column(db.String(30), nullable=True)
    last_error = db.Column(db.String(500), nullable=True)
    last_error_at = db.Column(db.DateTime, nullable=True)
    # INTG-03 (migration 203): the integration connection the issue was opened through. NULL: the legacy rule (the
    # tracker type's single connection, real or virtual). Nothing writes it before part C2. ON DELETE SET NULL, but
    # Settings > Integrations refuses to delete a connection that links still name ("disable it instead").
    connection_id = db.Column(db.Integer, db.ForeignKey('n_integration_connection.id', ondelete='SET NULL',
                                                        name='fk_issue_link_connection'), nullable=True)
    # INTG-09 part A1 (migration 211), next to `tracker_state`: the provider's own word for the state
    # (`tracker_state_detail`: GitHub's `state_reason`, later Jira's status name and Azure's `System.State`; GitLab has
    # none; provider text, never translated), the tracker's own time of the change (`tracker_state_changed_at`:
    # `closed_at` or `updated_at`) and which read wrote it (`tracker_state_source`: `poll`, `webhook`, `manual`, or
    # `sweep` for a row from before the poll). The index `idx_issue_link_connection_state (connection_id, link_state)`
    # gathers a connection's links for the poll.
    tracker_state_detail = db.Column(db.String(100), nullable=True)
    tracker_state_changed_at = db.Column(db.DateTime, nullable=True)
    tracker_state_source = db.Column(db.String(20), nullable=True)

    # INTG-12 part C (migration 229): the SCA group this row is the issue of (a finding's row leaves it NULL). ON
    # DELETE SET NULL as the plan has it; with the CHECK below that refuses deleting a group that still has its issue
    # row, so `finding_deletion_service.delete_product` deletes the row first.
    group_id = db.Column(db.Integer, db.ForeignKey('n_issue_group.id', ondelete='SET NULL', name='fk_issue_link_group'),
                         nullable=True)

    __table_args__ = (
        db.Index('idx_issue_link_connection_state', 'connection_id', 'link_state'),
        db.CheckConstraint('(finding_id IS NULL) <> (group_id IS NULL)', name='ck_issue_link_finding_or_group'),
        db.Index('uq_issue_link_group', 'group_id', unique=True, postgresql_where=db.text('group_id IS NOT NULL')),
    )

    @property
    def is_linked(self):
        return (self.link_state or LINK_LINKED) == LINK_LINKED

    @property
    def is_orphaned(self):
        return self.link_state == LINK_ORPHANED

    @property
    def tracker_drift(self):
        """'closed' when a person closed the issue on the tracker while the application has it open, 'opened' for
        the reverse, None when the last read agrees (or there was none)."""
        if not self.is_linked or self.tracker_state not in ('opened', 'closed'):
            return None
        return self.tracker_state if self.tracker_state != (self.status or 'opened') else None

    @property
    def tracker_health(self):
        """How the last read of the tracker stands against the link, for a chip: `gone` (orphaned), `stale` (the last
        call about the link failed and no read since), `drift` (a person closed or reopened the issue on the tracker),
        `agree` (the last read matches), None (never read). `unsupported` (a reopen the adapter cannot send, INTG-05)
        is not a tracker that does not answer: the finding page says "reopen it by hand" for it."""
        if self.is_orphaned:
            return 'gone'
        if self.last_error_class and self.last_error_class != 'unsupported' and (self.tracker_state_at is None or
                                      (self.last_error_at and self.last_error_at >= self.tracker_state_at)):
            return 'stale'
        if self.tracker_state not in ('opened', 'closed'):
            return None
        return 'drift' if self.tracker_drift else 'agree'

    @property
    def tracker_state_label(self):
        """The tracker's state as text for a chip: the provider's own detail when it has one (`not_planned`,
        `Done (Fixed)`), else `opened` / `closed`. Provider text: not translated, and escaped where it is shown."""
        if self.tracker_state not in ('opened', 'closed'):
            return None
        detail = (self.tracker_state_detail or '').strip()
        return f'{self.tracker_state} ({detail})' if detail else self.tracker_state

    @property
    def display_issue_url(self):
        return self.issue_url or self.gitlab_issue_url

    @property
    def tracker_icon(self):
        # Lucide sprite names (static/icons/lucide.svg). Lucide has no Jira
        # or Microsoft glyph — those use neutral marks.
        icons = {
            'gitlab': 'gitlab',
            'github': 'github',
            'jira': 'circle-dot',
            'azure_devops': 'cloud',
        }
        return icons.get(self.tracker_type, 'bug')

    @property
    def display_issue_number(self):
        return self.issue_number or (str(self.gitlab_issue_iid) if self.gitlab_issue_iid else '?')

    @property
    def tracker_label(self):
        """The tracker's product name, for sentences (not translated: a product name)."""
        return {'gitlab': 'GitLab', 'github': 'GitHub', 'jira': 'Jira',
                'azure_devops': 'Azure DevOps'}.get(self.tracker_type or 'gitlab', self.tracker_type or 'GitLab')

class ScanNotification(db.Model):
    """Tracks the last time an email notification was sent for a product scan"""
    __tablename__ = 'scan_notification'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, unique=True, nullable=False) # Maps to Dojo Product ID
    last_notified_scan_date = db.Column(db.DateTime)
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class SystemSetting(db.Model):
    """Stores application-level configurations that can be updated live"""
    __tablename__ = 'system_setting'
    key = db.Column(db.String(100), primary_key=True)
    value = db.Column(db.Text)
    description = db.Column(db.String(255))
    is_secret = db.Column(db.Boolean, default=False)
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

def _default_audit_actor_type(context):
    """Classify legacy direct AuditLog writes from their stored fields.

    New code should use ``utils.audit``. A few background services still build
    rows directly; keeping this compatibility default prevents a system row
    from being mislabeled anonymous while those writers are migrated.
    """
    values = context.get_current_parameters()
    role = values.get('user_role')
    if role == 'api_token':
        return 'api_token'
    if role == 'system':
        return 'system'
    if values.get('user_id'):
        return 'human'
    return 'anonymous'


class AuditLog(db.Model):
    """Immutable record of every user action for admin review."""
    __tablename__ = 'audit_log'
    id = db.Column(db.Integer, primary_key=True)
    # Who
    user_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'), nullable=True)
    user_name = db.Column(db.String(255), nullable=False)
    user_email = db.Column(db.String(255), nullable=False)
    user_role = db.Column(db.String(20), nullable=False)
    # What kind of principal performed the action. This is deliberately
    # separate from user_role: "admin" is a human authorization role, while
    # "api_token" and "system" describe non-human principals.
    actor_type = db.Column(db.String(20), nullable=False, default=_default_audit_actor_type)
    # API-token identity is snapshotted on the event. `api_token_id` is kept as
    # a value rather than a foreign key so a historical event remains readable
    # if token-retention policy ever removes the credential row. The prefix is
    # the already-public masked prefix, never the hash or raw credential.
    api_token_id = db.Column(db.Integer, nullable=True)
    api_token_prefix = db.Column(db.String(12), nullable=True)
    # What
    action = db.Column(db.String(100), nullable=False)   # e.g. 'role_change', 'bulk_action'
    target_type = db.Column(db.String(100), nullable=True)  # e.g. 'user', 'finding', 'note'
    target_id = db.Column(db.String(255), nullable=True)
    detail = db.Column(db.Text, nullable=True)           # human-readable description
    # Where / When
    ip_address = db.Column(db.String(45), nullable=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Query indexes (timestamp DESC/id DESC, token, target) are created by
    # migration 123, which is their single definition.


@db.event.listens_for(AuditLog, 'after_insert')
def _on_audit_log_after_insert(mapper, connection, target):
    """Stage the SIEM delivery obligation in the audit row's own transaction.

    Only while SIEM forwarding runs in this process: with SIEM off nothing
    would ever consume the row, and staging anyway grew n_lifecycle_outbox by
    one row per audit event with no reader. A staging failure is not silent: it
    is recorded as audit-write-failure telemetry, which Job Health shows.
    """
    from services.siem_service import get_siem
    if get_siem() is None:
        return
    try:
        from services.outbox_service import enqueue_audit_outbox
        with connection.begin_nested():
            enqueue_audit_outbox(connection, target)
    except Exception as exc:
        from utils.audit import _record_write_failure
        logging.getLogger(__name__).warning(
            "SIEM outbox obligation not staged for audit #%s: %s",
            getattr(target, 'id', None), type(exc).__name__)
        _record_write_failure(f"siem_stage:{target.action or ''}", target.target_type,
                              target.target_id, target.actor_type, exc)


class AuditWriteFailure(db.Model):
    """Operational evidence that a best-effort audit event was lost."""
    __tablename__ = 'audit_write_failure'
    id = db.Column(db.Integer, primary_key=True)
    occurred_at = db.Column(
        db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    action = db.Column(db.String(100), nullable=False)
    target_type = db.Column(db.String(100), nullable=True)
    target_id = db.Column(db.String(255), nullable=True)
    actor_type = db.Column(db.String(20), nullable=False, default='anonymous')
    error = db.Column(db.Text, nullable=False)

class AIReview(db.Model):
    """Stores interactive and automatic AI vulnerability-review results."""
    __tablename__ = 'ai_review'
    __table_args__ = (
        # PERF-04 (migration 221): the one-minute watchdog asks for old rows that are still 'pending'; without this
        # it read the whole table every tick. Partial, so it holds only the handful of rows waiting for an answer.
        db.Index('idx_ai_review_pending_created', 'created_at', postgresql_where=db.text("verdict = 'pending'")),
        # Latency report fix 9 (migration 234): the risk-acceptance precheck lookup (`status_type = ... AND
        # decision_ref IN (...)`) and the `created_at` orderings and ranges (/brief preview, AI review stats).
        db.Index('ix_ai_review_status_decision', 'status_type', 'decision_ref'),
        db.Index('ix_ai_review_created_at', 'created_at'),
        # PERF-02-F4 (migration 240): the /brief "needs validation" list and count: flagged, not reverted, not yet
        # assessed by a person, newest first. Partial, so it holds only those rows (about 3 % of the table).
        db.Index('ix_ai_review_flagged_pending', db.text('created_at DESC'),
                 postgresql_where=db.text("verdict = 'flagged' AND reverted = false AND human_assessment IS NULL")),
    )
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, nullable=False, index=True)
    status_type = db.Column(db.String(40), nullable=False)  # false_p, risk_accepted(_precheck), AUTO_TRIAGE
    user_email = db.Column(db.String(255), nullable=False)
    user_name = db.Column(db.String(255), nullable=True)
    verdict = db.Column(db.String(20), nullable=False)  # 'confirmed', 'flagged', 'pending'
    reasoning = db.Column(db.Text, nullable=True)
    reverted = db.Column(db.Boolean, default=False)
    model_used = db.Column(db.String(100), nullable=True)
    # Structured assessment fields. ``verdict`` remains for backwards
    # compatibility, but its meaning depends on status_type; ``assessment``
    # always names the conclusion explicitly.
    assessment = db.Column(db.String(40), nullable=True)
    confidence = db.Column(db.Float, nullable=True)
    evidence_quality = db.Column(db.String(20), nullable=True)
    reason_code = db.Column(db.String(60), nullable=True)
    evidence_json = db.Column(db.Text, nullable=True)
    missing_evidence_json = db.Column(db.Text, nullable=True)
    prompt_version = db.Column(db.String(30), nullable=True)
    parse_mode = db.Column(db.String(30), nullable=True)
    machine_verified = db.Column(db.Boolean, default=False, nullable=False)
    auto_applied = db.Column(db.Boolean, default=False, nullable=False)
    # Which authorization decision this review was dispatched for, e.g.
    # 'ra_revision:42'. A review triggered by an approval belongs to the exact
    # revision that was approved — not to the bundle, whose terms can move on to
    # a later revision — so a later verdict can never be read as commentary on a
    # decision it never saw.
    decision_ref = db.Column(db.String(60), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    # Human Assessment / Feedback Loop
    human_assessment = db.Column(db.String(20), nullable=True)  # 'correct' or 'incorrect'
    assessed_by_email = db.Column(db.String(255), nullable=True)
    assessed_at = db.Column(db.DateTime, nullable=True)
    assessment_note = db.Column(db.Text, nullable=True)


class AIReviewJob(db.Model):
    """A durable unit of AI-review work.

    An interactive review used to exist only as a daemon thread plus a row
    stuck at verdict='pending'. A pod restart took the thread with it and left
    the row orphaned forever: nothing knew the work had been promised, so
    nothing retried it and nothing reported it missing.

    The job also carries the CONTEXT OF THE DECISION IT WAS ASKED ABOUT — the
    analyst's own note, who made the call, and whether they were exempt from
    auto-revert. The catch-up sweep replayed reviews with an empty note and
    `is_sec_admin=False` because none of it was stored, so a retry silently
    judged a different decision than the one a human actually made.
    """

    __tablename__ = 'ai_review_job'
    __table_args__ = (
        # The job's identity. A retry of the same question is the same job; a
        # NEW decision on the same finding is a different one.
        db.UniqueConstraint('finding_id', 'flow', 'decision_ref', 'evidence_fingerprint',
                            name='uq_ai_review_job_identity'),
        db.Index('idx_ai_review_job_ready', 'status', 'next_attempt_at'),
        db.Index('idx_ai_review_job_lease', 'status', 'lease_expires_at'),
    )

    STATUS_QUEUED = 'queued'
    STATUS_RUNNING = 'running'
    STATUS_SUCCEEDED = 'succeeded'
    STATUS_FAILED = 'failed'            # retryable, waiting out its backoff
    STATUS_DEAD_LETTER = 'dead_letter'  # gave up; needs a human
    STATUS_SUPERSEDED = 'superseded'    # a newer decision replaced the question
    STATUS_MANUAL_REVIEW = 'manual_review'  # terminal by result, not by failure

    id = db.Column(db.Integer, primary_key=True)
    # No index=True: `uq_ai_review_job_identity` leads with finding_id (migration 237).
    finding_id = db.Column(db.Integer, nullable=False)
    flow = db.Column(db.String(40), nullable=False)  # review flow, including risk_accepted_precheck
    # Which decision this job is about. '' rather than NULL so the unique
    # constraint actually constrains — NULLs do not compare equal.
    decision_ref = db.Column(db.String(100), nullable=False, default='')
    evidence_fingerprint = db.Column(db.String(64), nullable=False, default='')

    # The AIReview row this job owns. Set at enqueue time, never rediscovered.
    review_id = db.Column(db.Integer, nullable=True)

    # The decision's own context, captured when it was made.
    user_email = db.Column(db.String(255), nullable=True)
    user_name = db.Column(db.String(255), nullable=True)
    user_note = db.Column(db.Text, nullable=True)
    # Whether the person who made the decision was exempt from auto-revert.
    # Replaying without this quietly re-evaluated a sec_admin's call as if
    # anyone had made it.
    is_sec_admin = db.Column(db.Boolean, nullable=False, default=False)
    prompt_version = db.Column(db.String(30), nullable=True)
    model_hint = db.Column(db.String(100), nullable=True)

    status = db.Column(db.String(20), nullable=False, default=STATUS_QUEUED)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    next_attempt_at = db.Column(db.DateTime, nullable=True)
    lease_owner = db.Column(db.String(100), nullable=True)
    lease_expires_at = db.Column(db.DateTime, nullable=True)
    last_error = db.Column(db.Text, nullable=True)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)


class AutoRiskAcceptanceRule(db.Model):
    """Defines automated rules for accepting vulnerability findings."""
    __tablename__ = 'auto_risk_acceptance_rule'
    id = db.Column(db.Integer, primary_key=True)
    rule_name = db.Column(db.String(255), nullable=False)
    target_type = db.Column(db.String(50), default='global', nullable=False) # 'global' or 'product'
    target_id = db.Column(db.Integer, nullable=True) # Legacy target
    target_ids = db.Column(db.String(500), nullable=True) # Comma-separated list of targeted Product/Project IDs
    cve = db.Column(db.String(50), nullable=True)
    component_name = db.Column(db.String(200), nullable=True)
    max_severity = db.Column(db.String(20), nullable=True) # e.g. 'Medium', accepts Medium and below
    max_risk_level = db.Column(db.String(20), nullable=True)  # 'low'|'medium'|'needs_action' — accepts this and below. 'urgent' is never selectable; it's an unconditional hard floor enforced in the scheduler regardless of this field.
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    created_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'), nullable=True)
    created_by_name = db.Column(db.String(255), nullable=True)
    created_by_email = db.Column(db.String(255), nullable=True)


class ApiToken(db.Model):
    """Stores per-client API tokens for external API authentication."""
    __tablename__ = 'api_token'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    token_hash = db.Column(db.String(64), nullable=False, index=True)
    token_prefix = db.Column(db.String(12), nullable=False)
    scopes = db.Column(db.String(200), default='read,import,gate', nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    last_used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    created_by_email = db.Column(db.String(200), nullable=True)
    revoked_at = db.Column(db.DateTime, nullable=True)
    #: TOK-01: the token reads, imports and gates every project. Explicit and shown on the token page; scanning
    #: (`scan`, `scan_logs`) still needs an `ApiTokenScope` row (services/api_token_service.PROJECT_SCOPED_ONLY).
    all_projects = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    #: TOK-SELF-01 (migration 262): the moment the token stops (naive UTC); NULL never. A self-service token always
    #: has one (at most 365 days); an administrator's may. `resolve_api_token` refuses an expired token like a revoked one.
    expires_at = db.Column(db.DateTime, nullable=True)
    #: TOK-SELF-01: made by a po or a Project developer on their own (services/self_service_token_service.py). Such a
    #: token is accepted only while its creator still holds the access it was made with (checked on every use).
    self_service = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    #: TOK-SELF-01: the account that made the token (`created_by_email` stays the display text). NULL for tokens made
    #: before migration 262; a self-service token whose creator is deleted (SET NULL) is refused.
    created_by_user_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                                   nullable=True)
    #: TOK-SELF-01: the smallest "days before expiry" notice already sent to the creator (14, then 1); NULL none. The
    #: daily job sets it by a conditional UPDATE before it sends, so a rerun or a second worker never sends twice.
    expiry_notice_days = db.Column(db.SmallInteger, nullable=True)
    scope_rows = db.relationship('ApiTokenScope', backref='api_token', cascade='all, delete-orphan',
                                 passive_deletes=True, lazy='select')


class ApiTokenScope(db.Model):
    """TOK-01: one project, or one portfolio (every project in it, new ones included), a token may act on.

    Two real foreign keys rather than one "target" column: the database checks both, and on the multitenancy branch
    each gets a composite (organization_id, id) key, so a token can never be scoped to another organization's project
    (internal plan, "MT uyumu"). Migration 174.
    """
    __tablename__ = 'api_token_scope'
    __table_args__ = (
        db.CheckConstraint('(project_id IS NULL) <> (portfolio_id IS NULL)', name='ck_api_token_scope_one_target'),
        db.UniqueConstraint('api_token_id', 'project_id', name='uq_api_token_scope_project'),
        db.UniqueConstraint('api_token_id', 'portfolio_id', name='uq_api_token_scope_portfolio'),
    )

    id = db.Column(db.Integer, primary_key=True)
    # No index=True: `uq_api_token_scope_project` and `uq_api_token_scope_portfolio` lead with it (migration 237).
    api_token_id = db.Column(db.Integer, db.ForeignKey('api_token.id', ondelete='CASCADE'), nullable=False)
    #: NativeProject (table n_product).
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='CASCADE'), nullable=True, index=True)
    #: NativeProduct, the portfolio (table n_product_type).
    portfolio_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=True,
                             index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    created_by_email = db.Column(db.String(200), nullable=True)


class UploadRejection(db.Model):
    """SCANS-10: import and preflight calls the API refused (4xx/5xx), one row per hour and fingerprint.

    A retry storm or a 401 flood is one row with `occurrences`, not one row per request. Fields are
    stored as sent (cleaned and length-capped by `upload_rejection_service`); `project_id` and
    `environment_id` are a read-only name lookup at record time, with no FK so neither a deleted
    project nor a revoked token takes the row with it. Never stored: the file, the token or any part
    of an invalid one, the Authorization header, the client address. Migration 164.

    CIH-01 K2 b: an accepted (2xx) call that carried a warning is a row too, `http_status=200` and
    `error_code='warning:<kind>'`, with no `detail`; every reader of refusals filters `http_status >= 400`.
    """
    __tablename__ = 'n_upload_rejection'
    __table_args__ = (
        db.UniqueConstraint('bucket_start', 'fingerprint', name='uq_n_upload_rejection_bucket_fp'),
        db.Index('ix_n_upload_rejection_project_last', 'project_id', 'last_at'),
        db.Index('ix_n_upload_rejection_token_last', 'api_token_id', 'last_at'),
        db.Index('ix_n_upload_rejection_last', 'last_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    bucket_start = db.Column(db.DateTime, nullable=False)       # naive UTC, on the hour
    fingerprint = db.Column(db.String(64), nullable=False)      # sha256 hex of the identifying fields
    first_at = db.Column(db.DateTime, nullable=False)
    last_at = db.Column(db.DateTime, nullable=False)
    occurrences = db.Column(db.Integer, nullable=False, default=1)
    api_version = db.Column(db.String(4), nullable=False)       # v2 / v3
    endpoint = db.Column(db.String(20), nullable=False)         # import / reimport / preflight
    http_status = db.Column(db.SmallInteger, nullable=False)
    error_code = db.Column(db.String(64), nullable=False)
    detail = db.Column(db.String(500), nullable=True)           # the response's detail; the latest wins
    correlation_id = db.Column(db.String(16), nullable=True)
    api_token_id = db.Column(db.Integer, nullable=True)
    api_token_prefix = db.Column(db.String(16), nullable=True)  # the resolved token's stored prefix only
    auth_presented = db.Column(db.Boolean, nullable=False, default=False)
    product_name = db.Column(db.String(255), nullable=True)
    project_name = db.Column(db.String(255), nullable=True)
    environment = db.Column(db.String(255), nullable=True)
    test_title = db.Column(db.String(255), nullable=True)
    service = db.Column(db.String(255), nullable=True)
    scan_type = db.Column(db.String(100), nullable=True)
    project_id = db.Column(db.Integer, nullable=True)
    environment_id = db.Column(db.Integer, nullable=True)
