from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import deferred, synonym, validates

from utils.safe_links import strip_url_userinfo

from . import db

# HISTORICAL, no longer true: these models were once on a separate 'native' bind
# (NATIVE_DATABASE_URL → secops_native). `app.py` now sets SQLALCHEMY_BINDS = {},
# so there is ONE database and one session — nothing here declares __bind_key__.
# Left as a warning rather than deleted: the old wording was read as a live
# constraint and used to argue that a job row and a finding could not share a
# transaction, which is not the case.
# References to User.id (in the same database) are plain String columns — no
# DB-level FK, because they carry Keycloak subjects rather than local user ids.


# ---------------------------------------------------------------------------
# Risk acceptance join table
# ---------------------------------------------------------------------------
class NativeRiskAcceptanceFinding(db.Model):

    __tablename__ = 'n_risk_acceptance_finding'
    risk_acceptance_id = db.Column(db.Integer, db.ForeignKey('n_risk_acceptance.id'), primary_key=True)
    # Second in the composite primary key, so the PK index does not serve
    # lookups by finding. Every foreign key into n_finding is ON DELETE NO
    # ACTION: without this index PostgreSQL answers each deleted finding's
    # referential check with a sequential scan of this table. See migration 094.
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id'), primary_key=True, index=True)


def _now():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Hierarchy: Product (portfolio) → Project (service/repo) → Engagement → Environment → Test → Finding
# ---------------------------------------------------------------------------

class NativeProduct(db.Model):
    """Top-level Product Portfolio (e.g. 'contoso'). Mapped to n_product_type table."""

    __tablename__ = 'n_product_type'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False, unique=True)
    description = db.Column(db.Text)
    created = db.Column(db.DateTime, default=_now)
    ai_review_enabled = db.Column(db.Boolean, nullable=True, default=None)

    # Risk Context for Prioritization (inherited by child projects when enabled)
    criticality = db.Column(db.String(50), default=None, nullable=True)
    data_classification = db.Column(db.String(50), default=None, nullable=True)
    compliance_scope = db.Column(db.JSON, nullable=True, default=list)  # e.g. ["pci", "hipaa"]
    has_auth = db.Column(db.Boolean, default=None, nullable=True)
    external_audience = db.Column(db.Boolean, default=None, nullable=True)
    internet_accessible = db.Column(db.Boolean, default=None, nullable=True)

    projects = db.relationship('NativeProject', back_populates='product')
    direct_members = db.relationship('NativeProductMember', back_populates='product', cascade='all, delete-orphan')
    team_links = db.relationship('NativeProductTeam', back_populates='product', cascade='all, delete-orphan')

    @property
    def products(self):
        """Backward-compatibility alias for templates/routes expecting product.products."""
        return self.projects


# PRODUCT-NAME-CI-01 (migration 263): a Product's name is unique regardless of letter case. Declared beside the class,
# as `uq_dashboard_user_email_lower` is, because it indexes an expression. `name`'s own case-sensitive unique constraint
# (`n_product_type_name_key`) stays.
db.Index('uq_n_product_type_name_lower', db.func.lower(NativeProduct.name), unique=True)


class NativeAppUser(db.Model):

    __tablename__ = 'n_app_user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), nullable=False)
    first_name = db.Column(db.String(150))
    last_name = db.Column(db.String(150))
    email = db.Column(db.String(254), nullable=False)


class NativeProject(db.Model):
    """Project / Component level (e.g. 'contoso-anomaly-engine'). Mapped to n_product table."""

    __tablename__ = 'n_product'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False, unique=True)
    description = db.Column(db.Text)
    created = db.Column(db.DateTime, default=_now)
    prod_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id'))
    product_manager_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    technical_contact_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)

    # Business context & Prioritization
    # A project belongs to a product portfolio, so the safe/default behaviour
    # is to follow that portfolio's context. Existing projects created before
    # this default are selectively backfilled by migration 096; projects with
    # non-default local context remain explicit overrides.
    inherit_risk_context = db.Column(db.Boolean, default=True, nullable=False)
    criticality = db.Column(db.String(50), default='none', nullable=True)
    user_records = db.Column(db.Integer, nullable=True)       # kept for compat, not exposed in UI
    revenue = db.Column(db.Float, nullable=True)              # kept for compat, not exposed in UI
    external_audience = db.Column(db.Boolean, default=False, nullable=False)
    internet_accessible = db.Column(db.Boolean, default=False, nullable=False)
    data_classification = db.Column(db.String(50), nullable=True, default='internal')
    compliance_scope = db.Column(db.JSON, nullable=True, default=list)  # e.g. ["pci", "hipaa"]
    has_auth = db.Column(db.Boolean, default=False, nullable=False)
    grading_enabled = db.Column(db.Boolean, default=True, nullable=False)

    # Parked project: keeps its page, its cards, its findings and its scans, and
    # stays in every list -- it just stops counting towards org-wide metrics,
    # scores, rankings, the weekly manager report and the alert emails. Set from
    # the project settings modal; clearing it restores every number with no
    # backfill, since they are all recomputed from live counts.
    out_of_development = db.Column(db.Boolean, default=False, nullable=False)

    # Deduplication settings. Enabled by default: the first time a
    # vulnerability shows up in an environment it opens a finding; a second
    # scan stream reporting the same vulnerability in that same environment
    # (a different branch_tag, most commonly) is supposed to recognize it as
    # the same finding, not open a second one next to it. Existing products
    # keep whatever they already have stored -- this default only reaches a
    # product through NativeProject(...) construction with no explicit value,
    # i.e. a brand new product (manual create form, or auto-provisioned on
    # first CI/API import in import_service.py / discovery in config.py).
    dedup_enabled = db.Column(db.Boolean, default=True, nullable=False)
    # detection scope only — never controls close_old_findings lifecycle
    dedup_scope = db.Column(db.String(20), default='environment', nullable=False)  # 'environment'|'product'
    dedup_delete_enabled = db.Column(db.Boolean, default=False, nullable=False)
    dedup_max_duplicates = db.Column(db.Integer, default=0, nullable=False)  # 0 = unlimited
    ai_review_enabled = db.Column(db.Boolean, nullable=True, default=None)

    product = db.relationship('NativeProduct', back_populates='projects')
    product_manager = db.relationship('NativeAppUser', foreign_keys=[product_manager_id])
    technical_contact = db.relationship('NativeAppUser', foreign_keys=[technical_contact_id])
    engagements = db.relationship('NativeEngagement', back_populates='project', cascade='all, delete-orphan')
    # Direct environments (post-merge -- every environment created after
    # migration 061 is linked here via NativeEnvironment.product_id with no
    # intermediate NativeEngagement row; pre-merge environments were
    # backfilled onto this FK too, so this is the complete, canonical set).
    environments = db.relationship(
        'NativeEnvironment', back_populates='product',
        foreign_keys='NativeEnvironment.product_id', cascade='all, delete-orphan'
    )
    notification_config = db.relationship('NativeNotificationConfig', back_populates='project', uselist=False, cascade='all, delete-orphan')
    risk_approval_config = db.relationship('NativeRiskApprovalConfig', back_populates='project', uselist=False, cascade='all, delete-orphan')
    direct_members = db.relationship('NativeProjectMember', back_populates='project', cascade='all, delete-orphan')
    team_links = db.relationship('NativeProjectTeam', back_populates='project', cascade='all, delete-orphan')
    pending_notifications = db.relationship('NativePendingNotification', back_populates='project', cascade='all, delete-orphan')
    user_notification_prefs = db.relationship('NativeUserNotificationPref', back_populates='project', cascade='all, delete-orphan')
    sla_configs = db.relationship('SLAProjectConfig', cascade='all, delete-orphan')
    name_history = db.relationship('NativeProjectNameHistory', back_populates='project', cascade='all, delete-orphan')

    def _inherited(self, field):
        """The parent portfolio's value for one risk-context field, or None when
        inheritance is off or the portfolio has nothing to say about it.

        Inheritance is **per field**, not all-or-nothing. Every risk-context
        column on `NativeProduct` is nullable with no default, so a portfolio
        created before migration 095 — which is all of them — has six NULLs. An
        all-or-nothing rule would read those NULLs as 'none'/'internal'/[]/False
        and silently overwrite a child's real context: measured on a project
        carrying very_high/secret/pci/internet-facing, turning the toggle on
        dropped a Critical finding from 726 (`urgent`) to 285 (`medium`). A
        portfolio that never specified a field has not overridden it.

        An empty list and an empty string are "not specified" here; `False` is a
        genuine choice and inherits, which is why this tests `is None` for the
        booleans rather than truthiness.
        """
        if not self.inherit_risk_context or not self.product:
            return None
        value = getattr(self.product, field, None)
        if value is None or value == '' or value == []:
            return None
        return value

    def get_effective_risk_context(self):
        """The risk context the prioritization engine scores against.

        The single source of truth: the `effective_*` properties below read from
        this, so a caller cannot get one answer from the dict and a different one
        from a property.
        """
        inherited = {field: self._inherited(field) for field in (
            'criticality', 'data_classification', 'compliance_scope',
            'has_auth', 'external_audience', 'internet_accessible')}

        def pick(field, own, default):
            value = inherited[field]
            if value is None:
                value = own
            return default if value is None or value == '' else value

        return {
            'criticality': pick('criticality', self.criticality, 'none'),
            'data_classification': pick('data_classification', self.data_classification, 'internal'),
            'compliance_scope': pick('compliance_scope', self.compliance_scope, []) or [],
            'has_auth': bool(pick('has_auth', self.has_auth, False)),
            'external_audience': bool(pick('external_audience', self.external_audience, False)),
            'internet_accessible': bool(pick('internet_accessible', self.internet_accessible, False)),
        }

    def risk_context_inherited_fields(self):
        """Which fields are actually coming from the portfolio right now — for
        the UI, so "Inherited from X" can be honest about a partially filled
        portfolio instead of claiming all six."""
        return {field for field in (
            'criticality', 'data_classification', 'compliance_scope',
            'has_auth', 'external_audience', 'internet_accessible')
            if self._inherited(field) is not None}

    @property
    def effective_criticality(self):
        return self.get_effective_risk_context()['criticality']

    @property
    def effective_data_classification(self):
        return self.get_effective_risk_context()['data_classification']

    @property
    def effective_compliance_scope(self):
        return self.get_effective_risk_context()['compliance_scope']

    @property
    def effective_has_auth(self):
        return self.get_effective_risk_context()['has_auth']

    @property
    def effective_external_audience(self):
        return self.get_effective_risk_context()['external_audience']

    @property
    def effective_internet_accessible(self):
        return self.get_effective_risk_context()['internet_accessible']

    @property
    def product_type(self):
        """Backward-compatibility alias for project.product_type."""
        return self.product

    @property
    def projects(self):
        """Backward-compatibility alias for project.projects (child engagements)."""
        return self.engagements


class NativeProjectNameHistory(db.Model):
    """Every name a NativeProject has previously answered to. Lets API scan
    imports still resolve to the right project after a UI rename -- name is
    cosmetic/display, but old CI-sent product_name values must keep working
    without any operator action on the CI side."""

    __tablename__ = 'n_product_name_history'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=False, index=True)
    old_name = db.Column(db.String(255), nullable=False, index=True)
    changed_at = db.Column(db.DateTime, default=_now)

    project = db.relationship('NativeProject', back_populates='name_history')

    @property
    def product(self):
        return self.project


class NativeEngagement(db.Model):
    """Engagement / Asset level (e.g. 'Tag Release'). Mapped to n_project table.
    Will merge with NativeEnvironment in Phase 3."""

    __tablename__ = 'n_project'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=False, index=True)
    name = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    source_code_management_uri = db.Column(db.String(500))
    created = db.Column(db.DateTime, default=_now)
    ai_review_enabled = db.Column(db.Boolean, nullable=True, default=None)

    project = db.relationship('NativeProject', back_populates='engagements')

    @validates('source_code_management_uri')
    def _address_without_credentials(self, _key, value):
        """SEC-14b: no writer stores credentials inside a repository address (`utils/safe_links.py`)."""
        return strip_url_userinfo(value)
    environments = db.relationship('NativeEnvironment', back_populates='engagement', cascade='all, delete-orphan')
    name_history = db.relationship('NativeEngagementNameHistory', back_populates='engagement', cascade='all, delete-orphan')

    @property
    def product(self):
        """Backward-compatibility alias."""
        return self.project


class NativeEngagementNameHistory(db.Model):
    """Lets API scan imports resolve to the right engagement after rename."""

    __tablename__ = 'n_project_name_history'
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_project.id'), nullable=False, index=True)
    old_name = db.Column(db.String(255), nullable=False, index=True)
    changed_at = db.Column(db.DateTime, default=_now)

    engagement = db.relationship('NativeEngagement', back_populates='name_history')

    @property
    def project(self):
        return self.engagement


#: One environment per name in a Project (migration 183). A unique index, not a constraint, so a fresh schema
#: (`create_all`) and an upgraded one (the migration's CREATE UNIQUE INDEX) hold the same object. Writers create
#: environments through `scan_stream_service.get_or_create_environment`, which also reads this name to tell a lost
#: race from another integrity error.
ENVIRONMENT_NAME_INDEX = 'uq_n_environment_product_name'


class NativeEnvironment(db.Model):

    __tablename__ = 'n_environment'
    __table_args__ = (
        db.Index(ENVIRONMENT_NAME_INDEX, 'product_id', 'name', unique=True),
    )
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_project.id'), nullable=True, index=True)
    # No index=True on product_id: `uq_n_environment_product_name` leads with it (migration 237).
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True)
    name = db.Column(db.String(255), nullable=False)
    type = db.Column(db.String(20), nullable=False, default='ci_cd')  # 'ci_cd'|'pentest'
    status = db.Column(db.String(20), default='active', nullable=False)  # 'active'|'completed'|'archived'
    ai_review_enabled = db.Column(db.Boolean, default=None, nullable=True)
    source_code_management_uri = db.Column(db.String(500), nullable=True)
    # INTG-03 (migration 203, D11): the source code host's own id of the repository (GitLab's numeric project id,
    # GitHub's repository id), which survives a rename. Discovery writes it (GitLab since INTG-03 C2, GitHub since
    # INTG-04 B) and matches on it first (INTG-04 D13, `scm_discovery_service.imported_status`).
    scm_repository_id = db.Column(db.String(100), nullable=True)
    # INTG-04 (migration 205, D10): whether the repository is private (`private`/`internal` -> True, `public` ->
    # False, unknown -> NULL), written by GitLab and GitHub discovery from part B on. A hint for the issue side,
    # never its decision (INTG-02's live read is).
    scm_repository_private = db.Column(db.Boolean, nullable=True)
    # SEC-14 (migration 207): a CI upload never changes an existing, different repository address; it leaves the
    # address it sent here as a proposal for the Project's owner, an admin or a sec_admin to accept or dismiss on the
    # project page (`services/repository_address_service.py`). Only the latest is kept. No reader of the address (the
    # issue bridge, the scan clone, AI review) reads these.
    proposed_scm_uri = db.Column(db.String(500), nullable=True)
    proposed_scm_uri_at = db.Column(db.DateTime, nullable=True)
    #: Who sent it, as the audit trail names a principal (`utils.audit.principal_label`).
    proposed_scm_uri_source = db.Column(db.String(255), nullable=True)
    # Pentest-only fields (null for ci_cd)
    start_date = db.Column(db.Date, nullable=True)
    end_date = db.Column(db.Date, nullable=True)
    description = db.Column(db.Text)
    created = db.Column(db.DateTime, default=_now)

    engagement = db.relationship('NativeEngagement', back_populates='environments')
    # Direct product/project link (post-merge) -- see NativeProject.environments.
    # Prefer this over environment.engagement.project for new code: it's
    # populated for every environment (old and new), while .engagement is
    # None for anything created after migration 061.
    product = db.relationship('NativeProject', back_populates='environments', foreign_keys=[product_id])
    tests = db.relationship('NativeTest', back_populates='environment', cascade='all, delete-orphan')
    name_history = db.relationship('NativeEnvironmentNameHistory', back_populates='environment', cascade='all, delete-orphan')

    @validates('source_code_management_uri', 'proposed_scm_uri')
    def _address_without_credentials(self, _key, value):
        """SEC-14b: no writer stores credentials inside a repository address, whether it is the address or a CI
        upload's proposal for it (`utils/safe_links.py`; the writers call the full rule, this is the backstop)."""
        return strip_url_userinfo(value)

    @property
    def project(self):
        """Backward-compatibility alias for environment.project."""
        return self.engagement


class NativeEnvironmentNameHistory(db.Model):
    """Lets API scan imports resolve to the right environment after rename."""

    __tablename__ = 'n_environment_name_history'
    id = db.Column(db.Integer, primary_key=True)
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'), nullable=False, index=True)
    old_name = db.Column(db.String(255), nullable=False, index=True)
    changed_at = db.Column(db.DateTime, default=_now)

    environment = db.relationship('NativeEnvironment', back_populates='name_history')


class NativeScanTool(db.Model):

    __tablename__ = 'n_scan_tool'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False, unique=True)
    static_tool = db.Column(db.Boolean, default=False)
    dynamic_tool = db.Column(db.Boolean, default=False)

    # Scanner catalog (IAV-01, migration 131). The v3 import accepts only rows
    # with import_enabled, resolves every spelling to one of them and never
    # creates a row; v2 still creates rows and leaves these columns unset. A row
    # is "configured" once it names a parser: a built-in `parser_key` (a key of
    # services/parsers._predefined_parsers) or a custom `parser_definition_id`.
    import_enabled = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    parser_key = db.Column(db.String(100), nullable=True)
    parser_definition_id = db.Column(db.Integer, db.ForeignKey('n_parser_definition.id'), nullable=True)
    category = db.Column(db.String(20), nullable=True)  # sca|sast|dast|secret|license|iac
    aliases = db.Column(db.JSON, nullable=False, default=list, server_default=db.text("'[]'::json"))
    sarif_drivers = db.Column(db.JSON, nullable=False, default=list, server_default=db.text("'[]'::json"))
    is_default = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())

    tests = db.relationship('NativeTest', back_populates='scan_tool')
    parser_definition = db.relationship('NativeParserDefinition')


class NativeTest(db.Model):

    __tablename__ = 'n_test'
    id = db.Column(db.Integer, primary_key=True)
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'), nullable=False, index=True)
    scan_tool_id = db.Column(db.Integer, db.ForeignKey('n_scan_tool.id'), nullable=True)
    title = db.Column(db.String(500))
    version = db.Column(db.String(100))
    service = db.Column(db.String(200))
    branch_tag = db.Column(db.String(150))
    commit_hash = db.Column(db.String(150))
    build_id = db.Column(db.String(150))
    scan_date = db.Column(db.Date)
    tags = db.Column(db.JSON, default=list)
    created = db.Column(db.DateTime, default=_now)

    environment = db.relationship('NativeEnvironment', back_populates='tests')
    scan_tool = db.relationship('NativeScanTool', back_populates='tests')
    findings = db.relationship('NativeFinding', back_populates='test', cascade='all, delete-orphan')
    imports = db.relationship('NativeTestImport', back_populates='test', cascade='all, delete-orphan')


class NativeTestImport(db.Model):

    __tablename__ = 'n_test_import'
    id = db.Column(db.Integer, primary_key=True)
    test_id = db.Column(db.Integer, db.ForeignKey('n_test.id'), nullable=False, index=True)
    created = db.Column(db.DateTime, default=_now)
    findings_new = db.Column(db.Integer, default=0)
    findings_closed = db.Column(db.Integer, default=0)
    findings_reactivated = db.Column(db.Integer, default=0)
    findings_untouched = db.Column(db.Integer, default=0)
    # How much this report could be trusted: 'ok' (well-formed and complete),
    # 'format_invalid' (not this scanner's format), 'incomplete' (the run did not
    # finish) or 'unknown' (the parser cannot vouch for either). Anything but
    # 'ok' had no authority to close findings it did not report — a failed scan
    # must never read as a clean one in history or over the API.
    # 'ok' | 'format_invalid' | 'incomplete' | 'unknown' | 'legacy'.
    # 'ok' means this import was validated under the scan-completeness contract
    # and the report described a finished run. 'legacy' means the import
    # predates that contract: it succeeded, and nothing ever established
    # whether the scan it carried was complete. Downstream gates must not read
    # 'legacy' as proof of a clean scan.
    status = db.Column(db.String(20), default='ok', nullable=False)
    #: Why this import closed nothing, when it did not (IAV-02, migration 132):
    #: 'not_reimport: …', 'not_requested: …', 'report_format_invalid',
    #: 'report_incomplete: …', 'run_<status>: …' or 'no_scan_class: …'. NULL when
    #: close-old ran (even if it found nothing to close).
    close_skip_reason = db.Column(db.String(500), nullable=True)
    #: Human-readable notes about this import. Only ever what a person would
    #: want to read: a clean import has none. It used to double as storage for
    #: the idempotency inputs below, space-encoded into the same text — which
    #: made every clean import carry a diagnostic it did not have, and would
    #: have broken the moment a real diagnostic message contained a token that
    #: looked like the encoding.
    diagnostics = db.Column(db.Text, nullable=True)
    #: Digest of the uploaded report. Retrying the same artifact must return the
    #: same import rather than re-running it. This was being assigned to the ORM
    #: object with no column behind it, so it never survived the request.
    artifact_hash = db.Column(db.String(64), nullable=True, index=True)
    #: The semantic options this import ran under (minimum severity, close-old,
    #: …). Part of the idempotency identity: the same artifact imported under a
    #: DIFFERENT policy is a different import, not a retry of the old one.
    import_options = db.Column(db.String(200), nullable=True)
    # Immutable import provenance. Older rows stay NULL/unknown; no migration
    # guesses which credential or person performed a historical import.
    import_channel = db.Column(db.String(40), nullable=True)
    initiator_type = db.Column(db.String(20), nullable=True)
    initiator_user_id = db.Column(db.String(100), nullable=True)
    initiator_name = db.Column(db.String(255), nullable=True)
    initiator_email = db.Column(db.String(255), nullable=True)
    api_token_id = db.Column(db.Integer, nullable=True)
    api_token_prefix = db.Column(db.String(12), nullable=True)
    executor_name = db.Column(db.String(100), nullable=True)
    #: PARSE-06 (migration 165). Severity words this import's parse read without a mapping: NULL when
    #: the parser reads no severity words (nothing was counted), 0 when it counted none. The words
    #: themselves are the ten most frequent, {"moderate": 12}, cleaned to one line of 40 characters.
    severity_unrecognised = db.Column(db.Integer, nullable=True)
    severity_unrecognised_words = db.Column(db.JSON, nullable=True)
    #: How many findings the parser returned, before the minimum-severity filter and dedup. Against the
    #: stored counts it shows distinct issues collapsing into one finding (BUG-06). Observed, no alarm.
    findings_parsed = db.Column(db.Integer, nullable=True)
    #: DAST-01 (migration 173). On the import a request made: where its DAST findings were routed, returned again on
    #: an idempotent retry. NULL when the Product has no routing rule. Each routed part is its own import, pointing
    #: back here through `parent_import_id`.
    routing = db.Column(db.JSON, nullable=True)
    parent_import_id = db.Column(db.Integer, db.ForeignKey('n_test_import.id', ondelete='SET NULL'), nullable=True)
    #: RPT-01 part 1 (migration 215). What the report says about the scan run itself: scanner version, rule packs,
    #: files and lines of code, scan time and duration, scan policy, host (never a user name). The parser's
    #: `coverage['scan_meta']`, capped at 64 KB (`services/parsers/scan_meta.py` lists the keys). NULL when the parser
    #: reads none, and for every import made before 215: the raw report is not kept, so nothing is backfilled.
    #: Evidence for the scan report only; no status, dedup or close decision reads it.
    scan_metadata = db.Column(db.JSON, nullable=True)

    test = db.relationship('NativeTest', back_populates='imports')
    observations = db.relationship('NativeFindingObservation', back_populates='test_import', cascade='all, delete-orphan')

    #: DAST-02: the `routing` key of the row a move writes for each twin test (`{'dast_route_move': <move id>}`).
    MOVE_TWIN_KEY = 'dast_route_move'

    @classmethod
    def is_scan(cls):
        """SQL: this row records a scan. False for a DAST-02 move's twin row: bookkeeping that carries the moved run's
        position for run ordering (`ImportService._is_authoritative_run` reads it on purpose), not a scan. Readers of
        scan events (coverage, cadence, scan history, "last scan") filter with it (DAST-02 review)."""
        return cls.routing[cls.MOVE_TWIN_KEY].is_(None)

    @classmethod
    def is_move_twin_test(cls, test_id):
        """SQL: the test `test_id` (a column) is a DAST-02 move's twin; its only import row is the move's. For readers
        that count a test without an import row as a run. Its own alias of n_test_import, so it never correlates with
        a query that already reads that table."""
        from sqlalchemy import exists
        from sqlalchemy.orm import aliased
        row = aliased(cls)
        return exists().where(row.test_id == test_id, row.routing[cls.MOVE_TWIN_KEY].isnot(None))


class NativeFindingObservation(db.Model):
    """Immutable per-scan-import observation record of a finding."""

    __tablename__ = 'n_finding_observation'
    __table_args__ = (
        db.UniqueConstraint('test_import_id', 'finding_id', name='uq_finding_observation_import_finding'),
        db.Index('idx_finding_obs_finding', 'finding_id'),
        # No (test_import_id) index: `uq_finding_observation_import_finding` leads with it (migration 237).
        db.Index('idx_finding_obs_stream', 'environment_id', 'scan_tool_id', 'test_title', 'service'),
        # The fourth foreign key out of this table. Deleting a test made
        # PostgreSQL scan every observation row to answer its NO ACTION
        # referential check. See migration 094.
        db.Index('ix_n_finding_observation_test_id', 'test_id'),
    )

    id = db.Column(db.Integer, primary_key=True)
    test_import_id = db.Column(db.Integer, db.ForeignKey('n_test_import.id'), nullable=False)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id'), nullable=False)
    test_id = db.Column(db.Integer, db.ForeignKey('n_test.id'), nullable=False)

    # Immutable scan stream identity fields
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'), nullable=False)
    scan_tool_id = db.Column(db.Integer, db.ForeignKey('n_scan_tool.id'), nullable=True)
    test_title = db.Column(db.String(500), nullable=True)
    service = db.Column(db.String(200), nullable=True)

    # Outcome of this observation in this import:
    # 'new' | 'seen_unchanged' | 'seen_updated' | 'reactivated' | 'closed'
    outcome = db.Column(db.String(30), nullable=False)
    evidence_fingerprint = db.Column(db.String(64), nullable=True)  # SHA-256 hex of current evidence
    scan_date = db.Column(db.Date, nullable=True)
    commit_hash = db.Column(db.String(150), nullable=True)
    build_id = db.Column(db.String(150), nullable=True)
    observed_at = db.Column(db.DateTime, default=_now, nullable=False)

    # The import's own run-admissibility verdict for the run that produced this
    # observation, frozen at write time:
    #   'authoritative' — provably the newest run in its stream.
    #   'unordered'     — nothing in the stream declares a run position, so
    #                     arrival is the only order there is.
    #   'unknown'       — a same-day peer declares a position that cannot be
    #                     compared with this one. Historical evidence only.
    #   'superseded'    — a strictly newer run already completed. Historical
    #                     evidence only.
    # Import and provenance used to answer "which run is current?" separately,
    # so the import could reject a run as older while the resolver read that
    # same rejected run as the finding's current source. This column is the one
    # answer both of them read. NULL means "recorded before the verdict was
    # persisted" and is read as authoritative (migration 087 backfills).
    run_authority = db.Column(db.String(20), nullable=True)

    test_import = db.relationship('NativeTestImport', back_populates='observations')
    finding = db.relationship('NativeFinding', back_populates='observations')
    test = db.relationship('NativeTest')
    scan_tool = db.relationship('NativeScanTool')



class NativeFinding(db.Model):

    __tablename__ = 'n_finding'
    __table_args__ = (
        db.Index('idx_finding_robust_status', 'test_id', 'active', 'false_p', 'duplicate', 'risk_accepted'),
        db.Index('idx_finding_sla_exp', 'sla_expiration_date'),
        db.Index('idx_finding_severity', 'severity'),
        db.Index('idx_finding_date', 'date'),
        # FDI-11: "this CVE is also open in N other projects". Partial, so it
        # holds only the rows that count as open risk (the same predicate as
        # FindingsService._robust_active_filter). Created by migration 130.
        db.Index('ix_n_finding_cve_open', 'cve',
                 postgresql_where=db.text(
                     "cve IS NOT NULL AND cve <> '' AND active AND mitigated IS NULL "
                     "AND NOT false_p AND NOT duplicate AND NOT out_of_scope AND NOT risk_accepted")),
        # CVP-01: the CVE page reads a CVE's own content from all of its
        # findings, closed ones included. Created by migration 134.
        db.Index('ix_n_finding_cve', 'cve'),
        # CVP-09: the CWE page's and `/findings?cwe=`'s open-finding reads (`_cwe_filter` plus the robust-active
        # filter). Partial on the same predicate as ix_n_finding_cve_open. Created by migration 233.
        db.Index('ix_n_finding_cwe_open', 'cwe',
                 postgresql_where=db.text(
                     "cwe IS NOT NULL AND cwe <> '' AND active AND mitigated IS NULL "
                     "AND NOT false_p AND NOT duplicate AND NOT out_of_scope AND NOT risk_accepted")),
        # Latency report fix 5: the workbench page order (`priority DESC NULLS LAST, date DESC`), over the same
        # robust-active predicate as the default workbench query. Created by migration 234.
        db.Index('ix_n_finding_open_priority_date', db.text('priority DESC NULLS LAST'), db.text('date DESC'),
                 postgresql_where=db.text(
                     "active AND mitigated IS NULL AND NOT false_p AND NOT duplicate AND NOT out_of_scope "
                     "AND NOT risk_accepted")),
        # ADV-14 phase 5: one derived finding per uid in its environment's
        # derived test, whichever path creates it. Created by migration 199.
        db.Index('uq_n_finding_derived_uid', 'test_id', 'unique_id_from_tool', unique=True,
                 postgresql_where=db.text('derived_kind IS NOT NULL')),
    )

    id = db.Column(db.Integer, primary_key=True)
    test_id = db.Column(db.Integer, db.ForeignKey('n_test.id'), nullable=False, index=True)

    # Core fields
    title = db.Column(db.String(511), nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # Critical/High/Medium/Low/Info
    description = db.Column(db.Text)
    mitigation = db.Column(db.Text)
    steps_to_reproduce = db.Column(db.Text)
    refs = db.Column(db.Text)

    # Status
    active = db.Column(db.Boolean, nullable=False, default=True)
    #: Bumped by every lifecycle transition, and the transition's own
    #: precondition. Centralising the transitions in one service made them
    #: consistent, not concurrent: two requests could both read `active=True`,
    #: both conclude their transition was valid, and both write — the loser's
    #: decision silently replacing the winner's. The transition now reads this
    #: value up front and commits with `WHERE state_version = <what I read>`,
    #: so a decision made against a state that has since moved is refused
    #: instead of applied. Works on SQLite as well as PostgreSQL, unlike a row
    #: lock, and does not require the caller to declare what it expected.
    state_version = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    mitigated = db.Column(db.DateTime, nullable=True)
    verified = db.Column(db.Boolean, nullable=False, default=False)
    # Provenance for `verified`. The flag alone says a finding was verified but
    # not by whom, against what, or when — so a CI pipeline's automated
    # confirmation, an analyst's manual triage and a legacy import all looked
    # identical, and nothing could tell a verification that still describes the
    # current code from one made against evidence that has since been replaced.
    # `verified_source` is one of verification_service.VERIFIED_SOURCES; an AI
    # verdict is deliberately not among them (see that module).
    # `verified_evidence` is the evidence fingerprint at the moment of
    # verification; when it stops matching the finding's current fingerprint the
    # verification is stale, not wrong. NULL provenance on an already-verified
    # row reads as legacy: unknown, therefore not fresh.
    verified_source = db.Column(db.String(20), nullable=True)
    verified_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    verified_at = db.Column(db.DateTime, nullable=True)
    verified_evidence = db.Column(db.String(64), nullable=True)
    false_p = db.Column(db.Boolean, nullable=False, default=False)
    out_of_scope = db.Column(db.Boolean, nullable=False, default=False)
    risk_accepted = db.Column(db.Boolean, nullable=False, default=False)

    # Dates
    date = db.Column(db.Date)
    created = db.Column(db.DateTime, default=_now)
    sla_expiration_date = db.Column(db.Date, nullable=True)
    # Explicit RA restart anchor; NULL retains the original first-seen date.
    sla_start_date = db.Column(db.Date, nullable=True)

    # Component / location
    component_name = db.Column(db.String(200))
    component_version = db.Column(db.String(100))
    file_path = db.Column(db.Text)
    line = db.Column(db.Integer, nullable=True)

    # Vulnerability identifiers
    cve = db.Column(db.String(50))
    cwe = db.Column(db.String(50))
    cvssv3_score = db.Column(db.Float, nullable=True)
    unique_id_from_tool = db.Column(db.String(500))
    # ADV-12 (migration 162). `advisory_id`: the scanner's GitHub advisory id (`GHSA-…`), when it reported one.
    # `resolved_cve`: DERIVED, never the scanner's value -- the one CVE our n_advisory_intel lists for that advisory,
    # set only while `cve` is blank. `cve` stays exactly what the scanner said (user decision b). Read "the CVE this
    # finding is about" through services.advisory_identity.effective_cve(), never by coalescing these by hand.
    advisory_id = db.Column(db.String(50), nullable=True)
    resolved_cve = db.Column(db.String(50), nullable=True)

    # Deduplication
    hash_code = db.Column(db.String(64), nullable=True, index=True)  # SHA-256 hex
    # Which identity computation produced hash_code. NULL/1 means the original
    # rule; a row is only comparable to a hash computed the same way, so this
    # is what lets a parser fix recognise its own older rows instead of
    # duplicating every finding already imported.
    hash_algorithm = db.Column(db.Integer, nullable=True)
    # SAST-05: line-independent identity of a SAST finding (rule + path + the flagged line's normalized text, +
    # the enclosing function where the scanner names it), sha256 hex. NULL for other scanners and for a report
    # without the line's text. Only the hash is stored, never the source line (migration 169).
    sast_identity = db.Column(db.String(64), nullable=True, index=True)
    # SAST-05 part 2: a person said "not the same finding" to an import's move of this finding. Holds the identity
    # that move was made under; an import never carries a decision to this finding under it again (migration 170).
    sast_relocation_blocked = db.Column(db.String(64), nullable=True)
    duplicate = db.Column(db.Boolean, nullable=False, default=False)
    # Self-referencing and unindexed until migration 094: deleting a finding
    # made PostgreSQL scan all of n_finding to prove nothing pointed at it, so
    # a product-sized delete cost one full scan per deleted row.
    duplicate_of_id = db.Column(db.Integer, db.ForeignKey('n_finding.id'), nullable=True, index=True)
    duplicate_detected_at = db.Column(db.DateTime, nullable=True)
    duplicate_algorithm = db.Column(db.String(20), nullable=True)  # 'hash'|'unique_id'

    # Prioritization
    priority = db.Column(db.Integer, nullable=True)
    risk_level = db.Column(db.String(50), nullable=True)
    # Import-time snapshot of the scanner's own threat intel. These go stale as
    # soon as CISA/FIRST publish again — NativeVulnIntel is the live source, and
    # services/threat_intel_service.resolve_intel() is the only place the two are
    # allowed to be combined. Never read these two columns directly to make a
    # decision.
    epss_score = db.Column(db.Float, nullable=True)
    kev_listed = db.Column(db.Boolean, default=False, nullable=False)
    # When priority/risk_level were last computed against threat intel. Compared
    # against NativeVulnIntel.updated_at to tell a score that has seen the current
    # EPSS/KEV from one that predates it; a stale (or absent, e.g. after a failed
    # rescore) stamp blocks every automatic close/accept path. See
    # threat_intel_service.auto_action_blocker().
    intel_scored_at = db.Column(db.DateTime, nullable=True)
    impact = db.Column(db.Text, nullable=True)
    severity_justification = db.Column(db.Text, nullable=True)
    is_manual = db.Column(db.Boolean, default=False, nullable=False)
    under_review = db.Column(db.Boolean, default=False, nullable=False)
    # ADV-14 (migration 198): a finding the application opened itself, not a scanner or a person. `derived_kind` says
    # why ('advisory_relocation': the scanner put the CVE on another package of the same scan, and the package the
    # advisory names is there at an affected version; services/derived_finding_service.py; 'advisory_absent_package'
    # (ADV-28): ADV-13 closed a finding because the advisory's package is in no scan of the project, and the package is
    # tracked here; each kind has a `..._withdrawn` twin for a withdrawn row). NULL for every scanner,
    # manual and API finding. `derived_from_finding_ids`: the scanner findings it was derived from (a JSON list of
    # ids), its provenance; NULL when not derived.
    derived_kind = db.Column(db.String(40), nullable=True)
    derived_from_finding_ids = db.Column(db.JSON, nullable=True)

    # License obligations (Trivy `--scanners license`, FDI-08). A licence finding
    # is not a vulnerability (FDI-00 Decision 7): it carries no CVE, no EPSS/KEV
    # and no AI review. What it does carry is the licence's own category —
    # Trivy's `Category` (forbidden/restricted/reciprocal/notice/permissive/
    # unencumbered/unknown) — and how confident the detector was. Stored rather
    # than re-derived from the licence name in a template, which guessed.
    license_category = db.Column(db.String(20), nullable=True)
    license_confidence = db.Column(db.Float, nullable=True)
    # LIC-01 (migration 249): the licence's name as Trivy writes it ("GPL-3.0-only"), what the organisation's licence
    # policy (n_oss_licence_policy) is matched against. Filled by the Trivy parser from now on; an older row reads the
    # name from its title (services/oss_licence_policy_service.licence_name_of). Never part of the finding's identity.
    license_name = db.Column(db.String(200), nullable=True)

    # ADV-23 (migration 197): what the scanner says about an OS package (services/os_identity.py). `os_family` is
    # Trivy's family name (`debian`, `alpine`, `redhat`...), `os_release` the release as the scanner wrote it
    # (`12.4`); both NULL for a library and for a report that does not say. `vendor_fix_status` is the distribution's
    # own word on the vulnerability (Trivy `Status`, one of `os_identity.VENDOR_FIX_STATUSES`; Grype's fix state in
    # the same words). An import rewrites them whenever the report states them. Shown, never scored (ADV-23 K6).
    os_family = db.Column(db.String(40), nullable=True)
    os_release = db.Column(db.String(60), nullable=True)
    vendor_fix_status = db.Column(db.String(30), nullable=True)

    # Structured DAST request evidence (FDI-05): uri, method, parameter and
    # bounded ZAP attack/evidence/otherinfo excerpts. Jinja renders the values
    # as plain escaped text; this column never stores a response body.
    dast_evidence = db.Column(db.JSON, nullable=True)
    #: DAST-01 (migration 173): 'routed' (a rule of the Product sent it here, `dast_route_id`), 'unrouted' (the Product
    #: has rules and none took it, `dast_unrouted_reason` says why), NULL (no rule, or not a DAST finding).
    #: Rewritten by every import that sees the finding.
    dast_route_state = db.Column(db.String(20), nullable=True)
    dast_route_id = db.Column(db.Integer, db.ForeignKey('n_dast_route.id', ondelete='SET NULL'), nullable=True)
    dast_unrouted_reason = db.Column(db.String(40), nullable=True)
    #: CPE-02 (migration 191): how the scanner matched this finding (Dependency-Check: its CPEs and their confidence,
    #: the NVD entries it flagged as the match, the vulnerability's source, an OSS Index claim, file digests;
    #: `services/parsers/owasp_dep_check.finding_evidence`, version `v`). Written by the import on creation and by a
    #: reimport whose report carries evidence; a report without any keeps it. Never part of the evidence fingerprint,
    #: dedup or tags. Deferred: no list or page query loads it; read it on purpose (`undefer`) where it is used.
    scanner_evidence = deferred(db.Column(JSONB(none_as_null=True), nullable=True))

    tags = db.Column(db.JSON, default=list)

    test = db.relationship('NativeTest', back_populates='findings')
    observations = db.relationship('NativeFindingObservation', back_populates='finding', cascade='all, delete-orphan')
    duplicate_of = db.relationship('NativeFinding', remote_side='NativeFinding.id', foreign_keys=[duplicate_of_id])
    verified_by = db.relationship('NativeAppUser', foreign_keys=[verified_by_id])
    review_cases = db.relationship('NativeReviewCase', back_populates='finding', cascade='all, delete-orphan')
    notes = db.relationship('NativeNote', back_populates='finding', cascade='all, delete-orphan')
    risk_acceptances = db.relationship('NativeRiskAcceptance', secondary=NativeRiskAcceptanceFinding.__table__, back_populates='findings')
    false_positives = db.relationship('NativeFalsePositiveFinding', back_populates='finding', cascade='all, delete-orphan')
    lifecycle_events = db.relationship('NativeFindingLifecycleEvent', back_populates='finding', cascade='all, delete-orphan')
    no_fix_auto_ra = db.relationship('NativeNoFixAutoRA', back_populates='finding', uselist=False, cascade='all, delete-orphan')


class NativeLifecycleOutbox(db.Model):
    """One delivery obligation, written in the same transaction as the change.

    A notification that is decided on *after* the transaction commits can be
    lost by anything between the two: a crash, a rollback of the surrounding
    request, a worker dying mid-dispatch. Recording the obligation alongside
    the state change is what makes "the database says this happened" and
    "somebody was told" the same commit.

    One row per (event, destination): a failing chat webhook must not cause the
    email that already went out to be sent again.
    """

    __tablename__ = 'n_lifecycle_outbox'
    __table_args__ = (
        # The idempotency contract. A retry of the same logical event produces
        # the same key, so re-running a producer cannot duplicate deliveries.
        db.UniqueConstraint('event_key', 'destination', name='uq_outbox_event_destination'),
        db.Index('idx_outbox_ready', 'status', 'next_attempt_at'),
        db.Index('idx_outbox_lease', 'status', 'lease_expires_at'),
        # A consumer claims its own destination's due rows (`claim_batch(destination=...)`). Without the
        # destination in the index the claim walked every pending row of every destination in time order until it
        # found its own: with the never-consumed `email`/`chat` rows ahead of them, that was the whole backlog on
        # every tick. Migration 189 (INTG-02 part B).
        db.Index('idx_outbox_destination_ready', 'destination', 'status', 'next_attempt_at'),
    )

    # Lifecycle of one obligation.
    STATUS_PENDING = 'pending'
    STATUS_PROCESSING = 'processing'
    STATUS_DELIVERED = 'delivered'
    STATUS_FAILED = 'failed'          # will be retried
    STATUS_DEAD_LETTER = 'dead_letter'  # gave up; needs a human to requeue

    id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(60), nullable=False)
    # Stable identity of the logical event this delivery belongs to.
    event_key = db.Column(db.String(200), nullable=False)
    destination = db.Column(db.String(40), nullable=False)  # 'email' | 'chat' | 'issue' | ...
    aggregate_type = db.Column(db.String(40), nullable=True)  # 'finding' | 'product' | ...
    aggregate_id = db.Column(db.Integer, nullable=True)

    # The consumer contract. Versioned so a consumer can refuse a shape it does
    # not understand instead of guessing at it.
    payload_json = db.Column(db.Text, nullable=True)
    payload_version = db.Column(db.Integer, nullable=False, default=1)

    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    # Incremented by the CLAIM, not by the outcome. `attempts` only counted
    # reported failures, so a worker that crashed after claiming and before
    # finishing left the row claimable forever with attempts still at zero —
    # an unbounded crash/reclaim loop no cap could see.
    claim_count = db.Column(db.Integer, nullable=False, default=0)
    next_attempt_at = db.Column(db.DateTime, nullable=True)

    # Who is working on it and until when. A worker that dies leaves an expired
    # lease, which the next claim reclaims — without this, a crash between
    # claiming and delivering strands the obligation forever.
    lease_owner = db.Column(db.String(100), nullable=True)
    lease_expires_at = db.Column(db.DateTime, nullable=True)

    last_error = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True)
    delivered_at = db.Column(db.DateTime, nullable=True)


class NativePendingNotificationImport(db.Model):
    """One test import inside a pending notification's batching window.

    Replaces the JSON list this used to keep on the notification row. Two
    concurrent imports both read that list, both appended their own id and both
    wrote it back — last write won and the other import silently vanished from
    the notification. Rows do not lose each other.
    """

    __tablename__ = 'n_pending_notification_import'
    __table_args__ = (
        db.UniqueConstraint('pending_notification_id', 'test_import_id',
                            name='uq_pending_notification_import'),
        # The unique constraint's index leads with the notification, so it does
        # not serve a lookup by import. See migration 094.
        db.Index('ix_n_pending_notification_import_test_import_id', 'test_import_id'),
    )

    id = db.Column(db.Integer, primary_key=True)
    pending_notification_id = db.Column(
        db.Integer, db.ForeignKey('n_pending_notification.id', ondelete='CASCADE'), nullable=False)
    test_import_id = db.Column(db.Integer, db.ForeignKey('n_test_import.id'), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)


class NativePendingNotificationDelivery(db.Model):
    """One destination's delivery state for one pending notification.

    A single `sent` flag covered every channel at once, so the two ways it can
    be wrong were both live: email delivered + chat failed set `sent=True` and
    the chat retry was lost, while email failed + chat delivered replayed the
    chat message on the next tick. The chat sender's own False return was never
    recorded at all.

    Delivery is per destination, bounded (attempts + backoff, then dead-letter),
    and terminal states are distinguished: `delivered` (it went out), `skipped`
    (there was nothing to send, and retrying would never change that) and
    `dead_letter` (it kept failing and needs a person).
    """

    __tablename__ = 'n_pending_notification_delivery'
    __table_args__ = (
        db.UniqueConstraint('pending_notification_id', 'channel',
                            name='uq_pending_notification_delivery'),
        db.Index('idx_pending_delivery_status', 'status', 'next_attempt_at'),
    )

    STATUS_PENDING = 'pending'
    STATUS_DELIVERED = 'delivered'
    STATUS_SKIPPED = 'skipped'
    STATUS_FAILED = 'failed'
    STATUS_DEAD_LETTER = 'dead_letter'
    #: Nothing further will be attempted for these.
    SETTLED_STATUSES = (STATUS_DELIVERED, STATUS_SKIPPED, STATUS_DEAD_LETTER)

    id = db.Column(db.Integer, primary_key=True)
    pending_notification_id = db.Column(
        db.Integer, db.ForeignKey('n_pending_notification.id', ondelete='CASCADE'), nullable=False)
    #: 'email' | 'slack' | 'teams'
    channel = db.Column(db.String(30), nullable=False)
    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    next_attempt_at = db.Column(db.DateTime, nullable=True)
    delivered_at = db.Column(db.DateTime, nullable=True)
    last_error = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True)

    @property
    def is_settled(self):
        return self.status in self.SETTLED_STATUSES


class NativeFindingLifecycleEvent(db.Model):
    """Immutable audit & lifecycle event record for every state change of a finding.

    Serves as the durable provenance trail and transactional outbox source (Task 11).
    """

    __tablename__ = 'n_finding_lifecycle_event'
    __table_args__ = (
        db.Index('idx_f_lifecycle_event_finding', 'finding_id'),
        db.Index('idx_f_lifecycle_event_type', 'event_type'),
        db.Index('idx_f_lifecycle_event_created', 'created_at'),
    )

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), nullable=False)
    event_type = db.Column(db.String(50), nullable=False)
    old_state = db.Column(db.String(50), nullable=True)
    new_state = db.Column(db.String(50), nullable=True)
    actor_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    actor_email = db.Column(db.String(255), nullable=True)
    actor_name = db.Column(db.String(255), nullable=True)
    decision_ref = db.Column(db.String(100), nullable=True)
    reason = db.Column(db.Text, nullable=True)
    payload_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=_now, nullable=False)

    finding = db.relationship('NativeFinding', back_populates='lifecycle_events')
    actor = db.relationship('NativeAppUser', foreign_keys=[actor_id])


class NativeNote(db.Model):

    __tablename__ = 'n_note'
    id = db.Column(db.Integer, primary_key=True)
    # 78k rows and no index until migration 094 — one sequential scan of them
    # per finding deleted, from the NO ACTION referential check.
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id'), nullable=False, index=True)
    entry = db.Column(db.Text, nullable=False)
    date = db.Column(db.DateTime, default=_now)
    author_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    private = db.Column(db.Boolean, default=False)

    finding = db.relationship('NativeFinding', back_populates='notes')
    author = db.relationship('NativeAppUser')


class NativeRiskAcceptance(db.Model):

    __tablename__ = 'n_risk_acceptance'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    security_recommendation = db.Column(db.Text)
    proof = db.Column(db.Text)
    expiration_date = db.Column(db.Date, nullable=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=_now)
    notes = db.Column(db.Text)
    reactivate_expired = db.Column(db.Boolean, default=True, nullable=False)
    restart_sla_expired = db.Column(db.Boolean, default=False, nullable=False)

    # Who made this decision: a person, or which automation. Written by the
    # creator, never derived from `name` — the name is user-editable free text,
    # so deriving origin from it let anyone grant (or revoke) machine authority
    # over their own acceptance by choosing a title. NULL means a legacy row
    # whose origin was never recorded; automation treats that as "unknown", and
    # unknown is not authority to revoke.
    origin = db.Column(db.String(30), nullable=True)  # 'human' | 'auto_rule' | 'no_fix'

    # Approval / dual-control workflow
    status = db.Column(db.String(20), default='pending', nullable=False)  # 'pending' | 'approved' | 'rejected'
    approved_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    approved_at = db.Column(db.DateTime, nullable=True)
    rejection_reason = db.Column(db.Text, nullable=True)

    owner = db.relationship('NativeAppUser', foreign_keys=[owner_id])
    created_by = db.relationship('NativeAppUser', foreign_keys=[created_by_id])
    approved_by = db.relationship('NativeAppUser', foreign_keys=[approved_by_id])
    findings = db.relationship('NativeFinding', secondary=NativeRiskAcceptanceFinding.__table__, back_populates='risk_acceptances')

    @property
    def is_expired(self):
        if not self.expiration_date:
            return False
        from datetime import date
        return self.expiration_date < date.today()


class NativeRiskAcceptanceRevision(db.Model):
    """One immutable decision round on a Risk Acceptance bundle.

    The NativeRiskAcceptance row keeps the *currently effective* terms, so every
    existing reader (list pages, expiry job, issue sync) is unchanged. This table
    is the append-only decision history and the place a not-yet-approved change
    waits: editing an approved bundle never rewrites the approved terms, it opens
    a new pending revision. The previously approved revision stays in force with
    its own scope and expiration until the new one is approved — and if the new
    one is rejected, the old decision simply continues.
    """

    __tablename__ = 'n_risk_acceptance_revision'
    __table_args__ = (
        db.UniqueConstraint('risk_acceptance_id', 'revision_no', name='uq_ra_revision_no'),
    )

    id = db.Column(db.Integer, primary_key=True)
    # No index=True: `uq_ra_revision_no` leads with risk_acceptance_id (migration 237).
    risk_acceptance_id = db.Column(db.Integer, db.ForeignKey('n_risk_acceptance.id'), nullable=False)
    revision_no = db.Column(db.Integer, nullable=False)
    # 'pending' | 'approved' | 'rejected' | 'superseded'
    status = db.Column(db.String(20), nullable=False, default='pending')

    # Snapshot of the decision terms this revision asks to have approved.
    name = db.Column(db.String(200), nullable=True)
    proof = db.Column(db.Text)
    security_recommendation = db.Column(db.Text)
    expiration_date = db.Column(db.Date, nullable=True)
    reactivate_expired = db.Column(db.Boolean, default=True, nullable=False)
    restart_sla_expired = db.Column(db.Boolean, default=False, nullable=False)
    # JSON array of finding ids — the scope this revision covers. Stored as TEXT
    # rather than a junction table because a revision is a frozen historical
    # record, not a live membership set.
    finding_ids_json = db.Column(db.Text, nullable=True)

    requested_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    requested_at = db.Column(db.DateTime, default=_now)
    decided_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    decided_at = db.Column(db.DateTime, nullable=True)
    decision_reason = db.Column(db.Text, nullable=True)

    risk_acceptance = db.relationship('NativeRiskAcceptance', backref=db.backref(
        'revisions', order_by='NativeRiskAcceptanceRevision.revision_no', cascade='all, delete-orphan'))
    requested_by = db.relationship('NativeAppUser', foreign_keys=[requested_by_id])
    decided_by = db.relationship('NativeAppUser', foreign_keys=[decided_by_id])

    @property
    def finding_ids(self):
        import json
        if not self.finding_ids_json:
            return []
        try:
            return [int(x) for x in json.loads(self.finding_ids_json)]
        except (ValueError, TypeError):
            return []

    def set_finding_ids(self, ids):
        import json
        self.finding_ids_json = json.dumps(sorted({int(i) for i in ids}))


class NativeFalsePositiveFinding(db.Model):
    __tablename__ = 'n_false_positive_finding'

    false_positive_id = db.Column(db.Integer, db.ForeignKey('n_false_positive.id'), primary_key=True)
    # Second in the composite primary key; indexed on its own for the NO ACTION
    # referential check a finding delete runs. See migration 094.
    finding_id        = db.Column(db.Integer, db.ForeignKey('n_finding.id'),         primary_key=True, index=True)
    false_positive    = db.relationship('NativeFalsePositive', back_populates='findings')
    finding           = db.relationship('NativeFinding',       back_populates='false_positives')

class NativeFalsePositive(db.Model):
    __tablename__ = 'n_false_positive'

    id             = db.Column(db.Integer, primary_key=True)
    name           = db.Column(db.String(200), nullable=False)
    justification  = db.Column(db.Text, nullable=False)
    review_date    = db.Column(db.Date, nullable=True)   # optional re-review reminder
    owner_id       = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    created_by_id  = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    created_at     = db.Column(db.DateTime, default=_now)
    owner          = db.relationship('NativeAppUser', foreign_keys=[owner_id])
    created_by     = db.relationship('NativeAppUser', foreign_keys=[created_by_id])
    findings       = db.relationship('NativeFalsePositiveFinding', back_populates='false_positive',
                                     cascade='all, delete-orphan')
    #: When this decision was withdrawn, by whom and why. Removing a bundle used
    #: to DELETE the container and its junction rows, which destroyed the record
    #: of who decided what and on what grounds — the audit line said a bundle was
    #: deleted, not what it had said. A withdrawn decision is retired, not erased:
    #: the row and its links stay, and every resolver ignores a retired bundle.
    retired_at     = db.Column(db.DateTime, nullable=True)
    retired_by_id  = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    retired_reason = db.Column(db.Text, nullable=True)
    retired_by     = db.relationship('NativeAppUser', foreign_keys=[retired_by_id])

    @property
    def is_retired(self):
        return self.retired_at is not None

    @property
    def is_under_review(self):
        from datetime import date
        return bool(self.review_date and self.review_date >= date.today())


# ---------------------------------------------------------------------------
# Manual review queue
# ---------------------------------------------------------------------------

class NativeReviewCase(db.Model):
    """One piece of triage work that needs a person, with an owner and a due date.

    Before this table the work existed only as scattered implicit state: an AI
    review that came back `needs_review` was written to a row nobody listed, an
    AI job that exhausted its retries sat in `manual_review` with no queue in
    front of it, and a false positive's `review_date` was a reminder that never
    reminded anyone. `NativeFinding.under_review` was a boolean no code path
    ever set to True, so the "needs triage" filter that read it matched nothing.

    A case is addressed by `case_key`, which makes opening one idempotent: the
    same condition detected on ten sweeps is one case, and a genuinely new
    condition (a new review date, a new evidence fingerprint) is a new key and
    therefore a new case.

    `product_id` is denormalized on purpose — the queue is scope-filtered per
    request and resolving the project through test → environment for every row
    would be a join per case.
    """

    __tablename__ = 'n_review_case'

    # A model returned needs_review, or a reversal was downgraded to one.
    TYPE_NEEDS_REVIEW = 'ai_needs_review'
    # An AI review job exhausted its retries or was dead-lettered.
    TYPE_AI_FAILED = 'ai_failed'
    # A false positive's re-review date has arrived.
    TYPE_FP_REVIEW_DUE = 'fp_review_due'
    # A verification no longer describes the evidence it was made against.
    TYPE_STALE_VERIFICATION = 'stale_verification'
    # A source-backed finding was assessed without its source.
    TYPE_MISSING_SOURCE = 'missing_source'

    STATUS_OPEN = 'open'
    STATUS_RESOLVED = 'resolved'
    STATUS_DISMISSED = 'dismissed'
    OPEN_STATUSES = (STATUS_OPEN,)

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id'), nullable=False)
    # Denormalised beside `finding_id`; a product delete both clears it and has
    # to prove nothing still names the product. See migration 094.
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True, index=True)
    case_type = db.Column(db.String(40), nullable=False)
    case_key = db.Column(db.String(200), nullable=False, unique=True)
    reason = db.Column(db.Text, nullable=False, default='')
    detail = db.Column(db.Text, nullable=True)
    source_ref = db.Column(db.String(120), nullable=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    due_date = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(20), nullable=False, default=STATUS_OPEN)
    resolution = db.Column(db.Text, nullable=True)
    resolved_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=_now, nullable=False)
    updated_at = db.Column(db.DateTime, nullable=True)

    finding = db.relationship('NativeFinding', back_populates='review_cases')
    owner = db.relationship('NativeAppUser', foreign_keys=[owner_id])
    resolved_by = db.relationship('NativeAppUser', foreign_keys=[resolved_by_id])

    @property
    def is_open(self):
        return self.status in self.OPEN_STATUSES

    @property
    def is_overdue(self):
        from datetime import date
        return bool(self.is_open and self.due_date and self.due_date < date.today())


# ---------------------------------------------------------------------------
# Notification system
# ---------------------------------------------------------------------------

class NativeNotificationConfig(db.Model):

    __tablename__ = 'n_notification_config'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), unique=True, nullable=False)
    scan_notifications_enabled = db.Column(db.Boolean, default=True, nullable=False)
    stale_alerts_enabled = db.Column(db.Boolean, default=True, nullable=False)
    threshold_severity = db.Column(db.String(20), default='info', nullable=False)
    stale_threshold_days = db.Column(db.Integer, default=14, nullable=False)
    dev_reports_enabled = db.Column(db.Boolean, default=True, nullable=False)
    manager_reports_enabled = db.Column(db.Boolean, default=True, nullable=False)
    extra_recipients = db.Column(db.JSON, default=list)
    slack_webhook_url = db.Column(db.String(500), nullable=True)
    teams_webhook_url = db.Column(db.String(500), nullable=True)
    channels_enabled = db.Column(db.Boolean, default=False, nullable=False)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)

    project = db.relationship('NativeProject', back_populates='notification_config')

    @property
    def product(self):
        return self.project


class NativeRiskApprovalConfig(db.Model):

    __tablename__ = 'n_risk_approval_config'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), unique=True, nullable=False)
    min_approver_level = db.Column(db.String(20), default='maintainer', nullable=False)  # 'maintainer'|'owner'|'sec_admin_only'
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)

    project = db.relationship('NativeProject', back_populates='risk_approval_config')

    @property
    def product(self):
        return self.project


class NativePendingNotification(db.Model):

    __tablename__ = 'n_pending_notification'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=False, index=True)
    # Legacy JSON list. Kept so pre-migration rows still read, but no longer
    # written: two concurrent imports both read it, both appended their own id
    # and both wrote it back, and the loser's import vanished from the
    # notification. New members go into n_pending_notification_import.
    test_import_ids_json = db.Column('test_import_ids', db.JSON, default=list)
    first_import_at = db.Column(db.DateTime, nullable=False, default=_now)
    scheduled_send_at = db.Column(db.DateTime, nullable=False)

    # `sent` means DELIVERED. It used to be set by the claim, before anything
    # was sent, so a crash or a failed send left the row marked sent forever
    # and the notification was simply lost. Claiming now takes a lease instead.
    sent = db.Column(db.Boolean, default=False, nullable=False)
    sent_at = db.Column(db.DateTime, nullable=True)
    claim_owner = db.Column(db.String(100), nullable=True)
    claim_expires_at = db.Column(db.DateTime, nullable=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    last_error = db.Column(db.Text, nullable=True)
    # Bumped by every producer that joins this window and by every claim. It is
    # what freezes batch membership: an import that arrives after a worker has
    # taken the batch cannot join it, because the version it wrote against is no
    # longer current. Without that, an import scheduled while a delivery was in
    # flight was attached to the row the worker had already snapshotted — and
    # the delivery's success then marked it sent although it was never in
    # anything that was sent.
    batch_version = db.Column(db.Integer, nullable=False, default=0)
    # When a worker first took this window. Membership freezes here and stays
    # frozen: releasing the lease so an outstanding CHANNEL can be retried must
    # not reopen the batch to new imports. A partially delivered batch whose
    # email already went out would otherwise absorb a later import that the
    # email will now never mention, while the chat retry sends a different,
    # larger snapshot than the email did.
    first_claimed_at = db.Column(db.DateTime, nullable=True)

    project = db.relationship('NativeProject', back_populates='pending_notifications')
    deliveries = db.relationship('NativePendingNotificationDelivery',
                                 cascade='all, delete-orphan',
                                 primaryjoin='NativePendingNotification.id == '
                                             'foreign(NativePendingNotificationDelivery.pending_notification_id)')
    import_links = db.relationship('NativePendingNotificationImport',
                                   cascade='all, delete-orphan',
                                   primaryjoin='NativePendingNotification.id == '
                                               'foreign(NativePendingNotificationImport.pending_notification_id)')

    @property
    def test_import_ids(self):
        """Every import in this batching window, rows first, JSON as fallback.

        Reading both keeps rows written before the relation existed working;
        writing only ever goes to the relation.
        """
        linked = [link.test_import_id for link in (self.import_links or [])]
        if linked:
            return linked
        return list(self.test_import_ids_json or [])

    @property
    def product(self):
        return self.project


# ---------------------------------------------------------------------------
# Team & access management
# ---------------------------------------------------------------------------

class NativeTeam(db.Model):

    __tablename__ = 'n_team'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), unique=True, nullable=False)
    description = db.Column(db.String(500))
    # created_by references User.id in secops DB — no DB-level FK (cross-database)
    created_by = db.Column(db.String(100), nullable=True)
    created_at = db.Column(db.DateTime, default=_now)

    members = db.relationship('NativeTeamMember', back_populates='team', cascade='all, delete-orphan')
    product_links = db.relationship('NativeProductTeam', back_populates='team', cascade='all, delete-orphan')
    project_links = db.relationship('NativeProjectTeam', back_populates='team', cascade='all, delete-orphan')

    @property
    def product_type_links(self):
        """Backward-compatibility alias for team.product_type_links."""
        return self.product_links


class NativeTeamMember(db.Model):

    __tablename__ = 'n_team_member'
    team_id = db.Column(db.Integer, db.ForeignKey('n_team.id'), primary_key=True)
    # user_id is Keycloak subject ID — no DB-level FK (cross-database reference to secops.dashboard_user)
    user_id = db.Column(db.String(100), primary_key=True)
    role = db.Column(db.String(20), nullable=False, default='member')  # 'owner'|'member'
    joined_at = db.Column(db.DateTime, default=_now)

    team = db.relationship('NativeTeam', back_populates='members')


class NativeProductMember(db.Model):
    """Direct user → product portfolio access grant. Mapped to n_product_type_member table."""

    __tablename__ = 'n_product_type_member'
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id'), primary_key=True)
    user_id = db.Column(db.String(100), primary_key=True)
    access_level = db.Column(db.String(20), nullable=False)
    granted_by = db.Column(db.String(100), nullable=True)
    granted_at = db.Column(db.DateTime, default=_now)

    product = db.relationship('NativeProduct', back_populates='direct_members')

    @property
    def product_type(self):
        return self.product

    @property
    def product_id(self):
        return self.product_type_id


class NativeProductTeam(db.Model):
    """Team → product portfolio access grant. Mapped to n_product_type_team table."""

    __tablename__ = 'n_product_type_team'
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id'), primary_key=True)
    team_id = db.Column(db.Integer, db.ForeignKey('n_team.id'), primary_key=True)
    access_level = db.Column(db.String(20), nullable=False)
    granted_by = db.Column(db.String(100), nullable=True)
    granted_at = db.Column(db.DateTime, default=_now)

    product = db.relationship('NativeProduct', back_populates='team_links')
    team = db.relationship('NativeTeam', back_populates='product_links')

    @property
    def product_type(self):
        return self.product

    @property
    def product_id(self):
        return self.product_type_id


class NativeProjectMember(db.Model):
    """Direct user → project access grant. Mapped to n_product_member table."""

    __tablename__ = 'n_product_member'
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), primary_key=True)
    user_id = db.Column(db.String(100), primary_key=True)  # Keycloak subject
    access_level = db.Column(db.String(20), nullable=False)  # viewer|developer|maintainer|owner
    granted_by = db.Column(db.String(100), nullable=True)   # Keycloak subject of granter
    granted_at = db.Column(db.DateTime, default=_now)

    project = db.relationship('NativeProject', back_populates='direct_members')

    @property
    def product(self):
        return self.project


class NativeProjectTeam(db.Model):
    """Team → project access grant. Mapped to n_product_team table."""

    __tablename__ = 'n_product_team'
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), primary_key=True)
    team_id = db.Column(db.Integer, db.ForeignKey('n_team.id'), primary_key=True)
    access_level = db.Column(db.String(20), nullable=False)
    default_notification_level = db.Column(db.String(20), default='watch', nullable=False)
    granted_by = db.Column(db.String(100), nullable=True)
    granted_at = db.Column(db.DateTime, default=_now)

    project = db.relationship('NativeProject', back_populates='team_links')
    team = db.relationship('NativeTeam', back_populates='project_links')

    @property
    def product(self):
        return self.project


class NativeUserNotificationPref(db.Model):
    """A person's e-mail setting for one project; product_id NULL is their general one. Read and written only through
    services/notification_pref_service.py."""

    __tablename__ = 'n_user_notification_pref'
    id = db.Column(db.Integer, primary_key=True)
    # Keycloak subject ID — no DB-level FK (cross-database)
    user_id = db.Column(db.String(100), nullable=False, index=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True, index=True)
    level = db.Column(db.String(20), nullable=False, default='global')  # global|watch|custom|disabled
    # Used only when level='custom'
    custom_scan = db.Column(db.Boolean, default=True, nullable=False)
    custom_stale = db.Column(db.Boolean, default=True, nullable=False)
    # Migration 275. The server default covers an INSERT by a pod of the previous release.
    custom_sla = db.Column(db.Boolean, default=True, server_default=db.text('true'), nullable=False)
    custom_reports = db.Column(db.Boolean, default=True, nullable=False)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)

    project = db.relationship('NativeProject', back_populates='user_notification_prefs')

    @property
    def product(self):
        return self.project


# ---------------------------------------------------------------------------
# Universal Parser definition (Migration 013 — created with Migration 010)
# ---------------------------------------------------------------------------

class NativeParserDefinition(db.Model):
    """User-defined parser config for Tier 2 Universal Parser."""

    __tablename__ = 'n_parser_definition'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), unique=True, nullable=False)
    file_format = db.Column(db.String(10), nullable=False)  # 'json'|'csv'|'xml'
    findings_path = db.Column(db.String(500))    # JSONPath or XPath to findings array
    field_mappings = db.Column(db.JSON)          # {output_field: path_expression}
    severity_mapping = db.Column(db.JSON)        # {raw_value: normalized_severity}
    dedup_fields = db.Column(db.JSON, default=list)  # list of field names for hash computation
    created_by = db.Column(db.String(200))       # email of creator
    created_at = db.Column(db.DateTime, default=_now)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    # PARSE-14 (migration 214). `schema_version` 1 reads the columns above as the v1 Universal Parser always did;
    # 2 reads `definition`, a document of `services/parser_definition_schema.py` (sections, ancestors, a closed
    # transform vocabulary). `revision` counts the saved versions (`NativeParserDefinitionRevision` keeps each one);
    # `origin` says where the current document came from (`manual`, `ai`, `ai_edited`). Multi-tenancy: an
    # installation-level table today; on that branch it gains the organisation column and `name` becomes unique per
    # organisation.
    schema_version = db.Column(db.Integer, nullable=False, default=1, server_default=db.text('1'))
    definition = db.Column(db.JSON, nullable=True)
    revision = db.Column(db.Integer, nullable=False, default=1, server_default=db.text('1'))
    origin = db.Column(db.String(20), nullable=True)
    updated_at = db.Column(db.DateTime, nullable=True)
    updated_by = db.Column(db.String(200), nullable=True)

    revisions = db.relationship('NativeParserDefinitionRevision', back_populates='definition',
                                cascade='all, delete-orphan', order_by='NativeParserDefinitionRevision.revision')


class NativeParserDefinitionRevision(db.Model):
    """One saved version of a custom parser definition (PARSE-14, migration 214).

    `snapshot` is the whole document as saved (a v2 document; a v1 row that is migrated to v2 gets its first row
    then). `identity_fields` is `parser_definition_schema.identity_fields(snapshot)`: what decides the stored
    `hash_code`, so a later revision can be compared with it before activation (decision K5: an identity change while
    active findings exist is blocked). A rollback activates an earlier snapshot as a new revision; nothing here is
    rewritten. Deleting the definition deletes its revisions.
    """

    __tablename__ = 'n_parser_definition_revision'
    id = db.Column(db.Integer, primary_key=True)
    # No index=True: `uq_n_parser_definition_revision` leads with definition_id (migration 237).
    definition_id = db.Column(db.Integer, db.ForeignKey('n_parser_definition.id', ondelete='CASCADE'),
                              nullable=False)
    revision = db.Column(db.Integer, nullable=False)
    snapshot = db.Column(db.JSON, nullable=False)
    identity_fields = db.Column(db.JSON, nullable=False)
    origin_model = db.Column(db.String(200), nullable=True)   # the model that proposed it, when one did
    note = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=_now, nullable=False)
    created_by = db.Column(db.String(200), nullable=True)

    definition = db.relationship('NativeParserDefinition', back_populates='revisions')

    __table_args__ = (db.UniqueConstraint('definition_id', 'revision', name='uq_n_parser_definition_revision'),)


class NativeScanReport(db.Model):
    """One generated scan report: a customer-facing PDF for an Environment (RPT-01, migration 215).

    The PDF is kept as bytes in the row (`pdf_data`): two pods share no volume, so a file on disk would exist on one
    of them. The same row is the work queue (decision K3): a request writes it `queued`, a sweep claims it by an
    atomic `UPDATE ... WHERE` (status and lease), renders, and writes the result back guarded by `lease_owner`.

        queued -> running -> ready | failed
        running with an expired `lease_expires_at` -> queued again (`attempts` grows) or failed

    `report_no` is `SR-<year>-<n>` with `n` from the database sequence `n_scan_report_no_seq` (`next_report_no`), so
    four workers never draw the same number. `revision` counts the reports of one environment and scanner stream
    (regenerating with the same options is a new revision, never an overwrite). `snapshot_sha256` is the canonical
    hash of the data the PDF was drawn from, `pdf_sha256` the hash of the file (the verify page compares it).
    Nothing deletes a row in v1 (decision K2).

    `environment_id` and `project_id` are plain foreign keys: a report is evidence and outlives neither silently. The
    project is stored too (`NativeEnvironment.product_id` at the time) so the access check and the owner-scoped list
    need no join. `scan_tool_id`, `test_import_id` and `requested_by_id` become NULL when their row goes.
    """

    __tablename__ = 'n_scan_report'
    __table_args__ = (
        db.Index('ix_n_scan_report_env_created', 'environment_id', db.text('created DESC')),
        # The sweep reads only the unfinished rows, oldest request first; the set stays small.
        db.Index('ix_n_scan_report_unfinished', 'requested_at',
                 postgresql_where=db.text("status IN ('queued', 'running')")),
        # RPT-02 (migration 222): the ready reports whose file is still held, oldest first (the retention job's read).
        db.Index('ix_n_scan_report_retention', 'generated_at',
                 postgresql_where=db.text("status = 'ready' AND pruned_at IS NULL")),
    )

    STATUS_QUEUED = 'queued'
    STATUS_RUNNING = 'running'
    STATUS_READY = 'ready'
    STATUS_FAILED = 'failed'
    #: RPT-04: a scheduled report whose data snapshot equals the schedule's last ready report; no PDF is drawn.
    STATUS_UNCHANGED = 'unchanged'
    STATUSES = (STATUS_QUEUED, STATUS_RUNNING, STATUS_READY, STATUS_FAILED, STATUS_UNCHANGED)
    ORIGIN_MANUAL = 'manual'
    ORIGIN_SCHEDULED = 'scheduled'
    ORIGINS = (ORIGIN_MANUAL, ORIGIN_SCHEDULED)
    UNFINISHED_STATUSES = (STATUS_QUEUED, STATUS_RUNNING)
    #: Migration 215 creates it, `create_all` creates it from this declaration.
    REPORT_NO_SEQUENCE = db.Sequence('n_scan_report_no_seq', metadata=db.metadata)
    #: RPT-02 (migration 222): the kind of file the row holds. Every row before 222 is a PDF.
    FORMAT_PDF = 'pdf'
    FORMAT_DOCX = 'docx'
    FORMAT_CSV = 'csv'
    FORMATS = (FORMAT_PDF, FORMAT_DOCX, FORMAT_CSV)

    id = db.Column(db.Integer, primary_key=True)
    report_no = db.Column(db.String(32), nullable=False, unique=True)
    revision = db.Column(db.Integer, nullable=False, default=1, server_default=db.text('1'))
    # RPT-08 (migration 218): `environment_id` is NULL on a project or portfolio report and `project_id` on a portfolio
    # report. Anything reading them tests for NULL and fails closed (no access, no link, no render).
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'), nullable=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True, index=True)
    # RPT-06 and RPT-08 (migrations 217 and 218 both add `kind`; whichever runs first creates it): `environment`
    # (RPT-01, every row before 217), `delta` (RPT-06, a comparison), `project` and `portfolio` (RPT-08).
    KIND_ENVIRONMENT = 'environment'
    KIND_DELTA = 'delta'
    KIND_PROJECT = 'project'
    KIND_PORTFOLIO = 'portfolio'
    KINDS = (KIND_ENVIRONMENT, KIND_DELTA, KIND_PROJECT, KIND_PORTFOLIO)
    #: AUD-01 part 5 (no migration: `kind` and `format` are plain strings): the audit evidence pack, a zip made from the
    #: scope and period frozen in `scope_json` (`services/audit_evidence_pack.py`). Deliberately not in `KINDS` or
    #: `FORMATS`: those are what the request forms of a report offer, and a pack has its own form (part 6).
    KIND_EVIDENCE_PACK = 'evidence_pack'
    FORMAT_ZIP = 'zip'
    kind = db.Column(db.String(20), nullable=False, default=KIND_ENVIRONMENT, server_default=KIND_ENVIRONMENT)
    #: The portfolio (`n_product_type`) a portfolio report was asked for; NULL for every other kind.
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id'), nullable=True, index=True)
    #: The scope a portfolio or project report froze when it was requested (project ids and names, options).
    scope_json = db.Column(db.JSON, nullable=True)
    scan_tool_id = db.Column(db.Integer, db.ForeignKey('n_scan_tool.id', ondelete='SET NULL'), nullable=True)
    test_import_id = db.Column(db.Integer, db.ForeignKey('n_test_import.id', ondelete='SET NULL'), nullable=True,
                               index=True)  # LIFECYCLE-24: a deleted import looks its reports up by this column
    language = db.Column(db.String(2), nullable=False, default='en', server_default='en')
    classification = db.Column(db.String(120), nullable=True)
    prepared_for = db.Column(db.String(200), nullable=True)
    title = db.Column(db.String(300), nullable=True)
    #: The form's choices (scanner stream, run, states, minimum severity, detail section, appendix switches).
    options = db.Column(db.JSON, nullable=True)
    snapshot_sha256 = db.Column(db.String(64), nullable=True)
    pdf_sha256 = db.Column(db.String(64), nullable=True)
    size_bytes = db.Column(db.Integer, nullable=True)
    #: The report file: a PDF, or (RPT-02) a Word or CSV file, whatever `format` says. The column keeps its
    #: pre-RPT-02 name; `file_data` and `file_sha256` are the names new code uses. Deferred: a list or status read
    #: must not pull up to 25 MB per row.
    pdf_data = deferred(db.Column(db.LargeBinary, nullable=True))
    #: RPT-02 (migration 222): `pdf`, `docx` or `csv`. The format is the row's, not the data's: it never enters the
    #: data snapshot or its hash.
    format = db.Column(db.String(8), nullable=False, default=FORMAT_PDF, server_default=FORMAT_PDF)
    #: RPT-02 (migration 222): when the retention job removed the file's bytes (RPT-02 part 3); NULL while held.
    pruned_at = db.Column(db.DateTime, nullable=True)
    #: RPT-03 (migration 223): the electronic seal of the PDF (`scan_report_signing.sign`: level, signer, certificate
    #: fingerprint and serial, time stamp result). NULL for a report that was not sealed (made before signing was
    #: set up, or a Word or CSV file). Never the key; it outlives the file's bytes (RPT-02 retention keeps it).
    signature_info = db.Column(db.JSON, nullable=True)
    #: Severity x state counts as rendered, for the list and the document control table.
    counts = db.Column(db.JSON, nullable=True)

    status = db.Column(db.String(20), nullable=False, default=STATUS_QUEUED, server_default=STATUS_QUEUED)
    error = db.Column(db.Text, nullable=True)
    #: The failure as `{'key': ..., 'params': {...}}` for translation at display time (I18N-09's shape).
    error_i18n = db.Column(db.JSON, nullable=True)
    attempts = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))
    lease_owner = db.Column(db.String(120), nullable=True)      # '<hostname>:<pid>' of the claiming worker
    lease_expires_at = db.Column(db.DateTime, nullable=True)
    claimed_at = db.Column(db.DateTime, nullable=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    #: The ready/failed e-mail to the requester: when it went, how often it was tried, why it did not.
    notified_at = db.Column(db.DateTime, nullable=True)
    notify_attempts = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))
    notify_error = db.Column(db.Text, nullable=True)
    #: RPT-01-F1 (migration 220): when the current e-mail attempt was claimed. A claim older than
    #: `scan_report_jobs.SCAN_REPORT_NOTIFY_CLAIM_SECONDS` without `notified_at` or `notify_error` is a worker that died
    #: mid-send, and the e-mail is due again (within `SCAN_REPORT_NOTIFY_MAX_ATTEMPTS`).
    notify_claimed_at = db.Column(db.DateTime, nullable=True)

    # RPT-06 (migration 217): the baseline a comparison used, and the data snapshot. `kind` and its values are in the
    # RPT-08 block above (217 and 218 both add the column; one definition here).
    #: The baseline of a comparison: a report (same environment) or a scan run. A deleted one becomes NULL.
    baseline_report_id = db.Column(db.Integer, db.ForeignKey('n_scan_report.id', ondelete='SET NULL'),
                                   nullable=True, index=True)
    baseline_test_import_id = db.Column(db.Integer, db.ForeignKey('n_test_import.id', ondelete='SET NULL'),
                                        nullable=True, index=True)
    #: The `collect` data the PDF and `snapshot_sha256` were made from: gzip of the canonical JSON, `document` section
    #: included (`scan_report_service.canonical_snapshot`, read by `load_snapshot`). Deferred like the PDF. NULL on
    #: reports made before 217 and on one whose snapshot was over `SCAN_REPORT_MAX_SNAPSHOT_BYTES`.
    snapshot_data = deferred(db.Column(db.LargeBinary, nullable=True))
    #: `SNAPSHOT_SCHEMA` of that data; a reader skips a layout it does not know.
    snapshot_schema = db.Column(db.SmallInteger, nullable=True)

    requested_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                                nullable=True, index=True)
    requested_at = db.Column(db.DateTime, nullable=False, default=_now)
    generated_at = db.Column(db.DateTime, nullable=True)
    created = db.Column(db.DateTime, default=_now)

    # RPT-04 (migration 216). The schedule that asked for this report (NULL for a manual one; SET NULL when the
    # schedule goes, `origin` still says where the report came from) and the addresses its ready e-mail went to.
    # `use_alter`: the schedule row names its last report back, so the two tables are created first and joined after.
    schedule_id = db.Column(db.Integer, db.ForeignKey('n_scan_report_schedule.id', ondelete='SET NULL',
                                                      use_alter=True, name='fk_n_scan_report_schedule_id'),
                            nullable=True, index=True)
    origin = db.Column(db.String(12), nullable=False, default=ORIGIN_MANUAL, server_default=ORIGIN_MANUAL)
    recipients = db.Column(db.JSON, nullable=True)

    #: RPT-02: the names that say what the column holds (the file of any format, and its SHA-256).
    file_data = synonym('pdf_data')
    file_sha256 = synonym('pdf_sha256')

    environment = db.relationship('NativeEnvironment')
    project = db.relationship('NativeProject')
    #: RPT-08: `NativeProduct` is the portfolio (`n_product_type`).
    portfolio = db.relationship('NativeProduct', foreign_keys=[product_type_id])
    scan_tool = db.relationship('NativeScanTool')
    #: `foreign_keys`: since RPT-06 the table has a second foreign key to `n_test_import` (`baseline_test_import_id`).
    test_import = db.relationship('NativeTestImport', foreign_keys=[test_import_id])
    requested_by = db.relationship('User')

    @classmethod
    def next_report_no(cls, session, when=None):
        """`SR-<year>-<n>`: the next number from the sequence, six digits at least. Burns a number on a rolled-back
        request, which is fine: report numbers are unique, not gapless."""
        number = session.execute(db.select(cls.REPORT_NO_SEQUENCE.next_value())).scalar_one()
        return f'SR-{(when or _now()).year}-{number:06d}'


class NativeScanReportSchedule(db.Model):
    """A recurring scan report for one Environment (RPT-04, migration 216): weekly or monthly, at the time the
    timetable gives `scan_report_schedule_job` (07:45 Turkey time). The schedule picks only the day.

    Each due slot becomes a normal `NativeScanReport` row (`origin='scheduled'`, `schedule_id` set) in the existing
    queue. `last_report_id` is the latest *ready* report: the next one is compared with it, and an identical data
    snapshot is recorded as `unchanged` instead of drawing a second PDF.

    `options` is `scan_report_service.normalize_options` output (`run` is `latest` or `current`, never `import`: a
    run is a point in time, a schedule is not). `project_id` is `NativeEnvironment.product_id` at the time, as on the
    report row, so the access check and the owner-scoped list need no join. `next_run_at` is naive UTC.
    Weekday 0 is Monday; `day_of_month` stops at 28 so February needs no rule.
    """

    __tablename__ = 'n_scan_report_schedule'
    __table_args__ = (
        # One weekly and one monthly schedule per environment and scanner stream (NULL stream = all scanners).
        db.Index('uq_n_scan_report_schedule_stream', 'environment_id', db.text('COALESCE(scan_tool_id, 0)'),
                 'cadence', unique=True),
        # The dispatch reads only the enabled rows that are due.
        db.Index('ix_n_scan_report_schedule_due', 'next_run_at', postgresql_where=db.text('enabled')),
    )

    CADENCE_WEEKLY = 'weekly'
    CADENCE_MONTHLY = 'monthly'
    CADENCES = (CADENCE_WEEKLY, CADENCE_MONTHLY)

    id = db.Column(db.Integer, primary_key=True)
    # `environment_id` leads the unique index above, which is the index the delete looks it up by.
    environment_id = db.Column(db.Integer, db.ForeignKey('n_environment.id'), nullable=False)
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=False, index=True)
    scan_tool_id = db.Column(db.Integer, db.ForeignKey('n_scan_tool.id', ondelete='SET NULL'), nullable=True,
                             index=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    cadence = db.Column(db.String(10), nullable=False)
    weekday = db.Column(db.Integer, nullable=True)
    day_of_month = db.Column(db.Integer, nullable=True)
    options = db.Column(db.JSON, nullable=False)
    next_run_at = db.Column(db.DateTime, nullable=True)
    last_run_at = db.Column(db.DateTime, nullable=True)
    last_report_id = db.Column(db.Integer, db.ForeignKey('n_scan_report.id', ondelete='SET NULL', use_alter=True,
                                                         name='fk_n_scan_report_schedule_last_report'),
                               nullable=True, index=True)
    last_error = db.Column(db.Text, nullable=True)
    #: The failure as `{'msgid': ..., 'params': {...}}` for translation at display time (I18N-09's shape).
    last_error_i18n = db.Column(db.JSON, nullable=True)
    created_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                              nullable=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True, onupdate=_now)
    updated_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                              nullable=True, index=True)

    environment = db.relationship('NativeEnvironment')
    project = db.relationship('NativeProject')
    scan_tool = db.relationship('NativeScanTool')
    last_report = db.relationship('NativeScanReport', foreign_keys=[last_report_id], post_update=True)
    created_by = db.relationship('User', foreign_keys=[created_by_id])
    updated_by = db.relationship('User', foreign_keys=[updated_by_id])


# ---------------------------------------------------------------------------
# SLA configuration (Migration 011)
# ---------------------------------------------------------------------------

class SLAInstanceConfig(db.Model):
    """Instance-level SLA defaults."""

    __tablename__ = 'sla_instance_config'
    id = db.Column(db.Integer, primary_key=True)
    severity = db.Column(db.String(20), nullable=False, unique=True)
    days = db.Column(db.Integer, nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)


class SLAProductConfig(db.Model):
    """Product-level (portfolio) SLA overrides. Mapped to sla_product_type_config table."""

    __tablename__ = 'sla_product_type_config'
    id = db.Column(db.Integer, primary_key=True)
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id'), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    days = db.Column(db.Integer, nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)

    __table_args__ = (db.UniqueConstraint('product_type_id', 'severity'),)

    @property
    def product_id(self):
        return self.product_type_id


class SLAProjectConfig(db.Model):
    """Project-level SLA overrides (highest priority). Mapped to sla_product_config table."""

    __tablename__ = 'sla_product_config'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    days = db.Column(db.Integer, nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)

    __table_args__ = (db.UniqueConstraint('product_id', 'severity'),)


# ---------------------------------------------------------------------------
# Prioritization Engine (Phase 6e)
# ---------------------------------------------------------------------------

class NativePrioritizationEngine(db.Model):

    __tablename__ = 'n_prioritization_engine'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False, unique=True)
    description = db.Column(db.Text)
    is_default = db.Column(db.Boolean, default=False, nullable=False)
    weights = db.Column(db.JSON)           # e.g. {"severity": 35, "exploitability": 25, ...}
    risk_thresholds = db.Column(db.JSON)   # e.g. {"urgent": 800, "needs_action": 500, "medium": 200}
    created_at = db.Column(db.DateTime, default=_now)


class NativeProductPrioritizationEngine(db.Model):
    """Product-level (portfolio) engine mapping. Mapped to n_product_type_prioritization_engine."""

    __tablename__ = 'n_product_type_prioritization_engine'
    product_type_id = db.Column(db.Integer, primary_key=True)
    engine_id = db.Column(db.Integer, db.ForeignKey('n_prioritization_engine.id', ondelete='CASCADE'), nullable=False)

    @property
    def product_id(self):
        return self.product_type_id


class NativeProjectPrioritizationEngine(db.Model):
    """Project-level engine mapping. Mapped to n_product_prioritization_engine."""

    __tablename__ = 'n_product_prioritization_engine'
    product_id = db.Column(db.Integer, primary_key=True)
    engine_id = db.Column(db.Integer, db.ForeignKey('n_prioritization_engine.id', ondelete='CASCADE'), nullable=False)




class SLARiskConfig(db.Model):
    """Risk-based SLA configurations."""

    __tablename__ = 'sla_risk_config'
    id = db.Column(db.Integer, primary_key=True)
    engine_id = db.Column(db.Integer, db.ForeignKey('n_prioritization_engine.id', ondelete='CASCADE'), nullable=True)
    risk_level = db.Column(db.String(50), nullable=False)
    days = db.Column(db.Integer, nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)


# ---------------------------------------------------------------------------
# Vulnerability intelligence (EPSS / CISA KEV) — pluggable enrichment.
# Kept as a small, separate CVE-keyed lookup table rather than writing into
# every NativeFinding row: EPSS refreshes daily for the whole CVE universe,
# but a deployment only ever cares about the handful of CVEs it actually has
# findings for, so scoring joins against this table live instead of fanning
# out writes to NativeFinding on every ingest.
# ---------------------------------------------------------------------------

class NativeVulnIntel(db.Model):

    __tablename__ = 'n_vuln_intel'
    cve = db.Column(db.String(50), primary_key=True)
    epss_score = db.Column(db.Float, nullable=True)
    kev_listed = db.Column(db.Boolean, default=False, nullable=False)
    kev_date_added = db.Column(db.Date, nullable=True)
    # CISA's federal remediation deadline for this CVE, and whether it's
    # known to have been used in ransomware campaigns ("Known"/"Unknown" —
    # kept as CISA's own raw string rather than coerced to bool, since it's
    # a tri-state-ish field, not strictly boolean). Both come straight from
    # the KEV catalog JSON but were previously parsed-and-discarded by
    # ingest_kev_file(). See migration 048.
    kev_due_date = db.Column(db.Date, nullable=True)
    kev_ransomware_use = db.Column(db.String(20), nullable=True)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)

    # Migration 238: `max(updated_at)` (the posture page's "intel data as of") reads the end of this btree
    # instead of scanning the table.
    __table_args__ = (
        db.Index('ix_n_vuln_intel_updated_at', 'updated_at'),
    )


class NativeVulnIntelIngestLog(db.Model):

    __tablename__ = 'n_vuln_intel_ingest_log'
    id = db.Column(db.Integer, primary_key=True)
    source = db.Column(db.String(20), nullable=False)  # 'epss' | 'kev' | 'advisory'
    mode = db.Column(db.String(20), nullable=False)     # 'auto' | 'manual'
    uploaded_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id'), nullable=True)
    record_count = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=_now)

    uploaded_by = db.relationship('NativeAppUser')


class NativeAdvisoryIntel(db.Model):
    """Authoritative package vulnerability & advisory evidence (OSV / GitHub Advisory).

    Populated via bulk sync or manual upload. Used by SCA AI review and threat
    intelligence for deterministic, zero-network-overhead package matching.
    """

    __tablename__ = 'n_advisory_intel'
    id = db.Column(db.Integer, primary_key=True)
    # advisory_id and cve carry no index=True of their own (migration 237): `uq_advisory_cve_package_range` leads with
    # advisory_id and `ix_advisory_cve_eco_pkg` leads with cve, so each lookup already has an index.
    advisory_id = db.Column(db.String(50), nullable=False)   # e.g. GHSA-xxxx-yyyy-zzzz
    cve = db.Column(db.String(50), nullable=True)           # e.g. CVE-2024-38286
    ecosystem = db.Column(db.String(50), nullable=False, index=True)     # e.g. npm, pypi, maven, nuget, go
    package_name = db.Column(db.String(255), nullable=False, index=True) # normalized package name
    vulnerable_version_range = db.Column(db.String(255), nullable=True)
    first_patched_version = db.Column(db.String(100), nullable=True)
    summary = db.Column(db.Text, nullable=True)
    advisory_url = db.Column(db.String(500), nullable=True)
    source = db.Column(db.String(30), nullable=False, default='osv')    # 'osv' | 'github_advisory'
    created_at = db.Column(db.DateTime, default=_now)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)
    # SBOM-01 phase 2 (migration 245): OSV's `published`, written by the advisory sync. The advisory's first-known time
    # is COALESCE(published_at, created_at): `created_at` alone is when this installation first stored the row.
    published_at = db.Column(db.DateTime, nullable=True)
    # SBOM-01-F2 (migration 253): OSV's `affected[].versions` of an entry with no usable range, a JSON list of version
    # strings (bounded by `vuln_intel_service.OSV_AFFECTED_VERSIONS_MAX`), on that entry's range-less row. Read only by
    # the component-inventory matchers (Inventory Watch and MAL-01, `inventory_match_common.version_affected`): such a
    # row affects exactly these versions. Every other reader sees the range-less row it always saw.
    affected_versions = db.Column(db.JSON(none_as_null=True), nullable=True)

    __table_args__ = (
        # One row per vulnerable interval (migration 137): a package vulnerable
        # on several release lines has one row per line, each with its own
        # first patched version. NULLS NOT DISTINCT keeps a range-less row unique.
        db.UniqueConstraint('advisory_id', 'cve', 'ecosystem', 'package_name', 'vulnerable_version_range',
                            name='uq_advisory_cve_package_range', postgresql_nulls_not_distinct=True),
        db.Index('ix_advisory_cve_eco_pkg', 'cve', 'ecosystem', 'package_name'),
    )


class NativeAdvisoryDetail(db.Model):
    """CVP-12-F1 (migration 244): what an OSV record says that `n_advisory_intel` does not keep, one row per advisory id.

    `aliases`: the record's own `aliases` (other ids of the same vulnerability: CVE, GHSA, PYSEC, ...), a JSON list of
    strings, bounded by `vuln_intel_service.OSV_ALIASES_MAX`. `details`: the record's `details` (Markdown), only for an
    advisory that names no CVE (one that does has it in `n_cve_source_record`, source `advisory:<id>`), cut at a
    boundary to `OSV_DETAILS_MAX_CHARS`. Written only by the advisory ingest, from the same record as the package rows;
    deleted with them when the advisory is withdrawn. Read only by the advisory page (`/cve/<advisory id>`); no
    scoring, verdict or lifecycle decision reads it. No foreign key: the package rows come and go per range.
    """

    __tablename__ = 'n_advisory_detail'
    advisory_id = db.Column(db.String(50), primary_key=True)
    details = db.Column(db.Text, nullable=True)
    aliases = db.Column(db.JSON, nullable=True)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)


class NativeInternalAdvisory(db.Model):
    """INV-03 (migration 247): an advisory the security team writes itself, for a vulnerability no feed carries yet.

    `advisory_id` is `INT-<id>` (no feed id starts with `INT-`), written in the transaction that creates the row.
    `status`: `draft` (affects nothing) -> `published` (its rows are copied into `n_advisory_intel` with
    `source='internal'`, where Inventory Watch matches them like feed rows) -> `withdrawn` (those rows deleted, the
    reason kept). This table is the source; `n_advisory_intel` is the matching view of it, written only by
    `services/internal_advisory_service.py`. `cve` is optional (owner decision K5): an advisory without one keys its
    Inventory Watch targets by `INT-<id>`. `severity` / `cvss_*` are read by `inventory_match_service.severity_for`
    after the CVE's merged CVSS (K3). `references_json`: a JSON list of http(s) addresses. The people are
    `dashboard_user` ids (the signed-in user), kept when the user goes (SET NULL).
    """

    __tablename__ = 'n_internal_advisory'
    id = db.Column(db.Integer, primary_key=True)
    advisory_id = db.Column(db.String(50), nullable=True, unique=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    cve = db.Column(db.String(50), nullable=True, index=True)
    severity = db.Column(db.String(20), nullable=True)
    cvss_score = db.Column(db.Numeric(3, 1), nullable=True)
    cvss_vector = db.Column(db.String(120), nullable=True)
    references_json = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), nullable=False, default='draft', server_default='draft', index=True)
    created_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True, default=_now, onupdate=_now)
    published_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                                nullable=True)
    published_at = db.Column(db.DateTime, nullable=True)
    withdrawn_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'),
                                nullable=True)
    withdrawn_at = db.Column(db.DateTime, nullable=True)
    withdraw_reason = db.Column(db.Text, nullable=True)

    affected = db.relationship('NativeInternalAdvisoryAffected', back_populates='advisory',
                               cascade='all, delete-orphan', passive_deletes=True,
                               order_by='NativeInternalAdvisoryAffected.id')


class NativeInternalAdvisoryAffected(db.Model):
    """INV-03 (migration 247): one affected package range of an internal advisory, the shape of an `n_advisory_intel`
    row. `package_name` is the comparison key (`scan_component_service.component_key`), `name_as_typed` what the
    person wrote. A NULL range with a NULL fixed version is every version (SBOM-01 K4)."""

    __tablename__ = 'n_internal_advisory_affected'
    id = db.Column(db.Integer, primary_key=True)
    advisory_id = db.Column(db.Integer, db.ForeignKey('n_internal_advisory.id', ondelete='CASCADE'), nullable=False,
                            index=True)
    ecosystem = db.Column(db.String(50), nullable=False)
    package_name = db.Column(db.String(300), nullable=False)
    name_as_typed = db.Column(db.String(300), nullable=True)
    vulnerable_version_range = db.Column(db.String(255), nullable=True)
    first_patched_version = db.Column(db.String(100), nullable=True)

    advisory = db.relationship('NativeInternalAdvisory', back_populates='affected')

    __table_args__ = (
        db.UniqueConstraint('advisory_id', 'ecosystem', 'package_name', 'vulnerable_version_range',
                            name='uq_internal_advisory_affected_range', postgresql_nulls_not_distinct=True),
    )


class NativeOssLicencePolicy(db.Model):
    """LIC-01 (migration 249): the organisation's decision on an open-source licence, one row per licence.

    Not the product licence (PROD-05, `services/licence_*`): this is "GPL-3.0-only is not allowed in our products,
    LGPL-2.1-only is reviewed, MIT is free". `licence_id` is an SPDX id or the name Trivy writes
    (`n_finding.license_name`), matched case-insensitively and whole (K5; `GPL-3.0` and `GPL-3.0-only` are two rows),
    unique on `lower(licence_id)`. `verdict` is `allow`, `review` or `deny` (K4). An empty table is no policy: no page
    says anything. The verdict is a view over the findings; it changes no finding's status, severity or SLA (K2).
    Written only by `services/oss_licence_policy_service.py`, with its audit row in the same transaction.
    `created_by` is the person who last wrote the row (the audit log has the history).
    """

    __tablename__ = 'n_oss_licence_policy'
    id = db.Column(db.Integer, primary_key=True)
    licence_id = db.Column(db.String(100), nullable=False)
    verdict = db.Column(db.String(10), nullable=False)
    note = db.Column(db.String(500), nullable=True)
    created_by = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=True, default=_now, onupdate=_now)

    __table_args__ = (
        db.Index('uq_oss_licence_policy_lower', db.func.lower(licence_id), unique=True),
    )


class NativeAdvisoryEnrichment(db.Model):
    """FEED-ENRICH-01 part 3 (migration 232): one fact about an advisory, a CVE or a package that the advisory records
    themselves do not carry: an NVD CPE product and its bridge to a registry package (`cpe_product`, `cpe_package`),
    another registry name of the same project (`alias`), a fix version derived for a record that gives only its last
    affected version (`fixed_version_derived`), and the other kinds of `advisory_enrichment_service.KINDS`.

    Written only by `advisory_enrichment_service.apply_rows`, from the intel feed's `advisory-enrichment` section or
    from an import of the same rows on an installation without the feed. A row a model derived (`derived_by='llm'`)
    is written only when people reviewed it (`reviewed`). Read only through the reader functions of
    `advisory_enrichment_service`, and only in the conservative direction (FEED-ENRICH-01 rule 4): a row may keep a
    finding open, mark it affected or block a closure; it never closes, suppresses or suggests a false positive.

    `row_key`: SHA-256 of the fact's identity (ids, package, kind, value, source, derived_by), the upsert key.
    `origin`: who wrote it last, `feed:<sequence>` or `import:<label>`; `run_id` the apply that wrote it (a full
    feed section drops the feed rows its apply did not write). `provenance`: the rest of the row's record (the review,
    the batch request, the source page's digest, the CPE product of a model answer).
    """

    __tablename__ = 'n_advisory_enrichment'
    id = db.Column(db.Integer, primary_key=True)
    row_key = db.Column(db.String(64), nullable=False)
    advisory_id = db.Column(db.String(50), nullable=True)
    cve = db.Column(db.String(50), nullable=True)
    ecosystem = db.Column(db.String(50), nullable=True)
    package_name = db.Column(db.String(255), nullable=True)
    kind = db.Column(db.String(40), nullable=False)
    value = db.Column(JSONB(none_as_null=True), nullable=False)
    source = db.Column(db.String(40), nullable=False)
    source_url = db.Column(db.String(1000), nullable=True)
    evidence = db.Column(JSONB(none_as_null=True), nullable=True)
    derived_by = db.Column(db.String(20), nullable=False)
    model = db.Column(db.String(100), nullable=True)
    derived_at = db.Column(db.DateTime, nullable=True)
    confidence = db.Column(db.String(20), nullable=True)
    reviewed = db.Column(db.Boolean, nullable=False, default=False, server_default='false')
    reviewed_by = db.Column(db.String(255), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    provenance = db.Column(JSONB(none_as_null=True), nullable=True)
    origin = db.Column(db.String(120), nullable=False)
    run_id = db.Column(db.String(32), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)

    __table_args__ = (
        db.UniqueConstraint('row_key', name='uq_n_advisory_enrichment_row_key'),
        db.Index('ix_n_advisory_enrichment_cve', 'cve'),
        db.Index('ix_n_advisory_enrichment_advisory_id', 'advisory_id'),
        db.Index('ix_n_advisory_enrichment_package', 'ecosystem', 'package_name'),
        db.Index('ix_n_advisory_enrichment_origin_run', 'origin', 'run_id'),
    )


class NativeNvdCve(db.Model):
    """CPE-02 part 4 (migration 192): what NVD says a CVE applies to, one row per CVE, replaced on every write.

    The CPE check reads only this table and never calls NVD while it decides (plan §2). `source` says where the row
    came from: `api` (the per-CVE NVD API 2.0 sync), `upload` (an official NVD JSON 2.0 file loaded on the Advisory
    tab), `feed:<seq>` (the signed intel feed, part 13), or `scanner:dependency-check` (the NVD entries a
    Dependency-Check report states for the CVE: no status and no AND/negate structure, so shown and evaluated but
    never a basis for automation). A row from NVD is never replaced by a scanner row; a scanner row is replaced by an
    NVD row or a newer scanner row (`nvd_cve_service.write_rows`).

    `app_matches`: the vulnerable part-`a` cpeMatch entries (parsed CPE, the four bounds, configuration and node index,
    node operator, negate), at most 200, `truncated` when there were more; `app_products` the distinct
    vendor:product, at most 50, with `app_product_count`. `patch_repos`: repositories of the Patch-tagged commit, pull
    and advisory references, `[{repo, url}]`; `ref_repos` the repositories of the other references. `cna_packages`:
    the CNA's `affected[]` packages, which the NVD API does not carry (the feed will). `checked_at` is when the row
    was last known to be NVD's current record; `error` a fixed code for the last failed read, never response text.
    """

    __tablename__ = 'n_nvd_cve'
    cve = db.Column(db.String(50), primary_key=True)
    source = db.Column(db.String(60), nullable=False)
    vuln_status = db.Column(db.String(40), nullable=True)
    published_at = db.Column(db.DateTime, nullable=True)
    last_modified_at = db.Column(db.DateTime, nullable=True, index=True)
    app_matches = db.Column(JSONB(none_as_null=True), nullable=True)
    truncated = db.Column(db.Boolean, nullable=False, default=False, server_default='false')
    app_products = db.Column(JSONB(none_as_null=True), nullable=True)
    app_product_count = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    has_non_app_cpe = db.Column(db.Boolean, nullable=True)
    patch_repos = db.Column(JSONB(none_as_null=True), nullable=True)
    ref_repos = db.Column(JSONB(none_as_null=True), nullable=True)
    cna_packages = db.Column(JSONB(none_as_null=True), nullable=True)
    record_sha256 = db.Column(db.String(64), nullable=True)
    fetched_at = db.Column(db.DateTime, nullable=False, default=_now)
    checked_at = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    error = db.Column(db.String(60), nullable=True)


class NativeNvdProductCve(db.Model):
    """CPE-02-F4 part 1 (migration 226): which CVEs NVD ties to which application product, one row per (product, cve).

    The product map the history signal (`cpe_product_history`) reads. It is built from the NVD records the application
    already reads and used to throw away: the intel feed's `nvd-cve` lines (every CVE, not only `feed_scope`) and an
    NVD JSON 2.0 upload. The per-CVE API sync and the scanner fallback never write it. `product` is the lower case
    `vendor:product` (`cpe_check_service._product_of`'s form), `cve` the canonical upper case id.
    `app_product_count` is the number of application products NVD names for the CVE, untruncated (a CVE naming many
    products is a hub the signal leaves out). `cna_ecosystems` the ecosystems the CNA's `collectionURL`s name (at most
    5), NULL when the line carried no CNA block. `source` is `feed:<sequence>` or `upload`; `as_of` the feed section's
    or the file's date. Not keyed to a finding.
    """

    __tablename__ = 'n_nvd_product_cve'
    product = db.Column(db.String(255), primary_key=True)
    cve = db.Column(db.String(50), primary_key=True)
    vuln_status = db.Column(db.String(40), nullable=True)
    last_modified_at = db.Column(db.DateTime, nullable=True)
    app_product_count = db.Column(db.Integer, nullable=False)
    cna_ecosystems = db.Column(JSONB(none_as_null=True), nullable=True)
    source = db.Column(db.String(60), nullable=False)
    as_of = db.Column(db.DateTime, nullable=False)

    __table_args__ = (
        db.Index('ix_n_nvd_product_cve_cve', 'cve'),
    )


class NativeNvdContentState(db.Model):
    """CVP-11 C (migration 242): where the NVD content sync (`services/nvd_content_service.py`) stands. One row, id 1.

    The first fill reads the CVEs NVD published in the 12 months before the first run, by `published` window, from
    `backfill_from` to `backfill_until` (the first run's time); `backfill_cursor` is how far it got (the end of the last
    complete window; equal to `backfill_until` when the fill is done). After it, NVD's changes are read by
    `lastModified` window from `cursor_at` (set to `backfill_until` by the first run, so nothing changed during the
    fill is missed); `cursor_at` is the end of the last complete change window. `window_kind` (`published` |
    `modified`), `window_start`/`window_end`/`window_index`/`window_total`: the window being read and how far, so a run
    that spends its budget mid-window goes on from there the next night. `caught_up_at`: when the change walk first
    reached the run's time. `missing`: `{cve: 'YYYY-MM-DD'}` for the KEV and finding-linked CVEs NVD did not return by
    id, asked again after a week. `pruned_at`: the last retention pass. `last_stats`: the last run's counts, for the
    plan's backfill watch and the log. Not keyed to a finding.
    """

    __tablename__ = 'n_nvd_content_state'
    id = db.Column(db.Integer, primary_key=True)
    backfill_from = db.Column(db.DateTime, nullable=True)
    backfill_until = db.Column(db.DateTime, nullable=True)
    backfill_cursor = db.Column(db.DateTime, nullable=True)
    cursor_at = db.Column(db.DateTime, nullable=True)
    window_kind = db.Column(db.String(10), nullable=True)
    window_start = db.Column(db.DateTime, nullable=True)
    window_end = db.Column(db.DateTime, nullable=True)
    window_index = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    window_total = db.Column(db.Integer, nullable=True)
    caught_up_at = db.Column(db.DateTime, nullable=True)
    missing = db.Column(JSONB(none_as_null=True), nullable=True)
    pruned_at = db.Column(db.DateTime, nullable=True)
    last_run_at = db.Column(db.DateTime, nullable=True)
    last_stats = db.Column(JSONB(none_as_null=True), nullable=True)
    # CNA-PKG-01: resumable product discovery, separate from the published/modified walk.
    cna_discovery = db.Column(JSONB(none_as_null=True), nullable=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)


class NativeCveSourceRecord(db.Model):
    """CVP-03: what one source says about one CVE. One row per (cve, source).

    The CVE page merges these rows on read (`services/cve_record_service.merge`)
    and labels every field with the source it came from. `n_vuln_intel` stays
    the scoring table (EPSS/KEV flags); this one holds descriptive data.

    The page shows these rows without viewer scope, so only scanner reports
    and feeds may write them (see `services/cve_record_service.py`): never a
    manual finding, `edit_finding`, the universal parser or a backfill from
    finding rows, whose text is user-written.

    `source`: 'trivy' | 'dependency_check' | 'osv:<advisory_id>' | 'kev'.
    Created by migration 136.
    """

    __tablename__ = 'n_cve_source_record'
    id = db.Column(db.Integer, primary_key=True)
    cve = db.Column(db.String(50), nullable=False)
    source = db.Column(db.String(100), nullable=False)
    title = db.Column(db.Text, nullable=True)
    description = db.Column(db.Text, nullable=True)
    published_at = db.Column(db.DateTime, nullable=True)
    modified_at = db.Column(db.DateTime, nullable=True)
    # none_as_null: Python None is SQL NULL, not JSON 'null'. The upsert's
    # COALESCE treats JSON 'null' as a value, so without it an empty report
    # would erase what an earlier one stored.
    # [{version, score, severity, vector, provider}]
    cvss = db.Column(JSONB(none_as_null=True), nullable=True)
    # ["CWE-287", ...]
    cwe_ids = db.Column(JSONB(none_as_null=True), nullable=True)
    # [{url, type, tags}]; "references" is a reserved word in SQL.
    reference_links = db.Column(JSONB(none_as_null=True), nullable=True)
    # Source-specific data (KEV required action, description provider, ...).
    extra = db.Column(JSONB(none_as_null=True), nullable=True)
    seen_at = db.Column(db.DateTime, default=_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now, nullable=False)

    __table_args__ = (
        db.UniqueConstraint('cve', 'source', name='uq_cve_source_record'),
    )


class NativeFindingAdvisoryVerdict(db.Model):
    """Deterministic (non-LLM) package identity verdict derived from advisory intel.

    Records package match/mismatch/undecided status for each finding with CVE and package.
    Does NOT alter finding status or grant false-positive status by itself.
    """

    __tablename__ = 'n_finding_advisory_verdict'

    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), primary_key=True)
    ecosystem = db.Column(db.String(50), nullable=True, index=True)
    package_name = db.Column(db.String(255), nullable=True)
    cve = db.Column(db.String(50), nullable=True, index=True)
    verdict = db.Column(db.String(50), nullable=False, index=True)  # 'match' | 'mismatch' | 'undecided' | 'no_local_advisory' | 'no_advisory_source' (ADV-23: OS package) | 'insufficient_identity'
    advisory_ids = db.Column(db.JSON, nullable=True)
    advisory_packages = db.Column(db.JSON, nullable=True)
    relocated_to_finding_ids = db.Column(db.JSON, nullable=True)  # same test, advisory's package, same CVE, open (ADV-09)
    # ADV-09: {state, cve, packages[{name, version, affected, fixed_in, finding_ids}], finding_ids} for a mismatch.
    # ADV-19: on a `no_local_advisory` verdict whose advisories name other ecosystems only, the same shape plus
    # reason='cross_ecosystem', ecosystems[] and an `ecosystem` per package (services/advisory_verdict_service.py,
    # `cross_ecosystem_candidate`). FEED-ENRICH-01-F1: on a `match` or `undecided` verdict the advisory enrichment kept
    # off `mismatch`, {enrichment: {from, names[], via[{name, kind}]}} (`stored_named_package_status`); display only.
    # NULL for every other verdict.
    named_package_status = db.Column(db.JSON, nullable=True)
    advisory_data_as_of = db.Column(db.DateTime, nullable=True)
    computed_at = db.Column(db.DateTime, default=_now, nullable=False)
    human_action = db.Column(db.String(50), nullable=True)
    human_action_by_id = db.Column(db.String(100), nullable=True)
    human_action_at = db.Column(db.DateTime, nullable=True)
    human_action_notes = db.Column(db.Text, nullable=True)
    # ADV-13: does the finding's artifact carry the advisory package's code? Read from the artifacts'
    # contents (services/advisory_content_service.py), apart from the name verdict above, which it never changes.
    # 'carries_code' | 'partial' | 'absent' | 'undecided'; NULL until checked.
    content_result = db.Column(db.String(20), nullable=True)
    content_evidence = db.Column(db.JSON, nullable=True)   # per advisory package: outcome, versions, counts, sample
    content_checked_at = db.Column(db.DateTime, nullable=True)
    content_advisory_as_of = db.Column(db.DateTime, nullable=True)  # the advisory data the check was made against
    # What the check compared against: a hash of the comparable advisory packages, ranges and ids. The advisory
    # sync rewrites every row's updated_at daily, so a timestamp cannot tell a real change from a sync (organizer,
    # 2026-09-29); the check runs again only when this changes.
    content_advisory_fingerprint = db.Column(db.String(64), nullable=True)
    # What automation did about it, kept apart from human_action so it never counts toward ADV-06 precision.
    # 'dismissed_fp' | 'reopened' (the content check no longer holds) | 'human_reopened' (a person undid it)
    auto_action = db.Column(db.String(30), nullable=True)
    auto_action_at = db.Column(db.DateTime, nullable=True)
    auto_action_detail = db.Column(db.Text, nullable=True)
    # CPE-02 part 7 (migration 194): the CPE check, a result apart from the name verdict above, for a Dependency-Check
    # finding whose verdict is `no_local_advisory` (services/cpe_check_service.py). It writes only these columns, and
    # nothing that reads the name verdict, ADV-13 or the AI gate reads them. Deferred as one group: a pod whose
    # migration 194 has not run yet still loads verdict rows; readers use `undefer_group(CPE_COLUMN_GROUP)`.
    # cpe_result: 'refuted' | 'likely_refuted' | 'suspect' | 'supported' | 'unknown' | 'blind'; NULL = not checked.
    cpe_result = deferred(db.Column(db.String(20), nullable=True), group='cpe_check')
    cpe_basis = deferred(db.Column(JSONB(none_as_null=True), nullable=True), group='cpe_check')
    cpe_evidence = deferred(db.Column(JSONB(none_as_null=True), nullable=True), group='cpe_check')
    cpe_checked_at = deferred(db.Column(db.DateTime, nullable=True), group='cpe_check')
    cpe_inputs_fingerprint = deferred(db.Column(db.String(64), nullable=True), group='cpe_check')
    cpe_nvd_as_of = deferred(db.Column(db.DateTime, nullable=True), group='cpe_check')
    # A person's answer to the CPE result (part 8): 'agree_fp' | 'agree_keep_open' | 'disagree'.
    cpe_human_action = deferred(db.Column(db.String(30), nullable=True), group='cpe_check')
    cpe_human_action_by_id = deferred(db.Column(db.String(100), nullable=True), group='cpe_check')
    cpe_human_action_at = deferred(db.Column(db.DateTime, nullable=True), group='cpe_check')
    cpe_human_action_notes = deferred(db.Column(db.Text, nullable=True), group='cpe_check')
    # What the CPE check's automation did (part 12, not built): 'dismissed_fp' | 'reopened' | 'human_reopened'.
    cpe_auto_action = deferred(db.Column(db.String(30), nullable=True), group='cpe_check')
    cpe_auto_action_at = deferred(db.Column(db.DateTime, nullable=True), group='cpe_check')
    cpe_auto_action_detail = deferred(db.Column(db.Text, nullable=True), group='cpe_check')

    finding = db.relationship('NativeFinding', backref=db.backref('advisory_verdict', uselist=False, cascade='all, delete-orphan'))

    __table_args__ = (
        # cve, verdict and ecosystem carry `index=True` (ix_n_finding_advisory_verdict_<column>); migration 124's
        # ix_finding_adv_verdict_{cve,verdict,eco} were a second copy of each and are dropped by migration 236.
        db.Index('ix_finding_adv_verdict_cpe_result', 'cpe_result'),
    )


class NativeArtifactContentIndex(db.Model):
    """ADV-13: the code paths one published artifact version contains.

    Maven: `.class` paths (`META-INF/versions/N/` folded; module-info, package-info and META-INF left out).
    PyPI: module files of the wheel, else the sdist. npm: every path in the tarball.
    The artifact itself is never stored, only its sorted path list, gzipped. A published version does not change,
    so an `ok` row is kept for good; `not_found`, `too_large` and `error` are retried after a while.
    ADV-16: `aggregate` (Maven jar 404, POM `packaging=pom`: a coordinate without code) is kept for good too, and so
    is `resources` (a Maven jar with no class but with webjar resources or `.js` files; no list is kept).
    """

    __tablename__ = 'n_artifact_content_index'

    id = db.Column(db.Integer, primary_key=True)
    ecosystem = db.Column(db.String(20), nullable=False)    # 'maven' | 'pypi' | 'npm'
    artifact = db.Column(db.String(300), nullable=False)    # maven 'group:artifact', else the package name
    version = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(20), nullable=False)       # 'ok' | 'aggregate' | 'resources' | 'not_found' | ...
    entry_count = db.Column(db.Integer, nullable=True)
    paths_gz = db.Column(db.LargeBinary, nullable=True)
    source = db.Column(db.String(160), nullable=True)       # 'public', a registry profile's name, or 'feed:<snapshot>'
    error = db.Column(db.Text, nullable=True)
    fetched_at = db.Column(db.DateTime, default=_now, nullable=False)
    sha256 = db.Column(db.String(64), nullable=True)        # ADV-15: the published artifact's digest, when the feed says

    __table_args__ = (
        db.UniqueConstraint('ecosystem', 'artifact', 'version', name='uq_artifact_content_index'),
    )


class NativeArtifactReleaseDigest(db.Model):
    """CPE-02 part 5 (migration 193): what one published release of a package holds, entry by entry, for the CPE check.

    The check's question is whether an artifact changed at the release that fixed a CVE (`cpe_fix_boundary`), so a row
    keeps every entry of the release, never the bytes: `entries_gz` is a gzipped JSON list of `{p, k, h, s, m, v}`
    (path, kind `code`/`manifest`/`record`/`other`, CRC32 or sha256, size, unix mode, and for a non-code entry the
    sha256 of its content after the release's own version string was replaced, so two releases compare equal when
    only that string differs). `manifest` holds the `MANIFEST.MF` attributes as written; `dependencies` the declared
    dependencies (`pom`, `module` for a Gradle `.module`, `requires_dist` for a wheel); `deps_observable` False with
    `deps_reason` when they are not all explicit (a `<parent>`, `${…}`, a versionless dependency, a BOM import, a
    `.module` that cannot be read or disagrees with the POM). `source_repos` is the repository the registry metadata
    declares (`[{repo, basis}]`), `payload` what the release carries besides its own code (native libraries, embedded
    archives, bundled scripts, a wheel's tags). `artifact_sha1`/`artifact_sha256` are the release file's digests,
    which the check compares with the digests Dependency-Check reported for the scanned file.

    `status`: `ok`, `not_found`, `too_large`, `error`, or for PyPI `multiple_distributions` (a platform wheel, or more
    than one wheel) and `no_wheel` (sdist only); those two keep `distributions` and the metadata but no entries. A
    Maven `ok` row is kept for good (a published artifact does not change); any other row, and every PyPI and npm row
    (files are added to a release later), is read again after `cpe_artifact_service.RETRY_AFTER`.

    The row with `version` '' (`cpe_artifact_service.VERSION_LIST`) holds the package's published versions in
    `versions`, as the registry listed them at `fetched_at`.
    """

    __tablename__ = 'n_artifact_release_digest'

    id = db.Column(db.Integer, primary_key=True)
    ecosystem = db.Column(db.String(20), nullable=False)    # 'maven' | 'pypi' | 'npm'
    artifact = db.Column(db.String(300), nullable=False)    # maven 'group:artifact', else the package name
    version = db.Column(db.String(100), nullable=False)     # '' for the published version list
    status = db.Column(db.String(30), nullable=False)
    source = db.Column(db.String(160), nullable=True)       # 'public' or a registry profile's name
    error = db.Column(db.Text, nullable=True)               # fixed text, never a response body
    fetched_at = db.Column(db.DateTime, default=_now, nullable=False)
    artifact_sha1 = db.Column(db.String(40), nullable=True)
    artifact_sha256 = db.Column(db.String(64), nullable=True)
    entry_count = db.Column(db.Integer, nullable=True)
    entries_gz = db.Column(db.LargeBinary, nullable=True)
    manifest = db.Column(JSONB(none_as_null=True), nullable=True)
    dependencies = db.Column(JSONB(none_as_null=True), nullable=True)
    deps_observable = db.Column(db.Boolean, nullable=True)
    deps_reason = db.Column(db.String(60), nullable=True)
    source_repos = db.Column(JSONB(none_as_null=True), nullable=True)
    payload = db.Column(JSONB(none_as_null=True), nullable=True)
    distributions = db.Column(JSONB(none_as_null=True), nullable=True)
    versions = db.Column(JSONB(none_as_null=True), nullable=True)

    __table_args__ = (
        db.UniqueConstraint('ecosystem', 'artifact', 'version', name='uq_artifact_release_digest'),
    )


class NativeCpePackageMapping(db.Model):
    """CPE-02 part 14 (migration 195, K3 = a): "this package is that CPE product", approved by an administrator.

    A row says that the package(s) `package_pattern` in `ecosystem` are the product `cpe_vendor:cpe_product` (the
    vendor and product as an NVD CPE writes them, lower case). `package_pattern` is a Maven `groupId:artifactId`, a
    Maven group `groupId:*`, or an exact PyPI/npm package name (`services/cpe_mapping_service.py` validates it).
    `evidence_url` (http or https) is where the administrator saw the claim, and is required. The CPE check
    (`cpe_check_service`) reads the active rows: a mapping whose product NVD names for the CVE is a package-level claim
    for the match (and its package a candidate for the positive control); a mapping whose product NVD does not name is
    the B1 refutation, which never closes anything on its own. The table is not keyed to findings or users (the
    actors are stored as text, as the audit log does), so deleting a finding or a user touches nothing here.
    """

    __tablename__ = 'n_cpe_package_mapping'

    id = db.Column(db.Integer, primary_key=True)
    ecosystem = db.Column(db.String(20), nullable=False)          # 'maven' | 'pypi' | 'npm'
    package_pattern = db.Column(db.String(300), nullable=False)   # 'group:artifact', 'group:*' or a package name
    cpe_vendor = db.Column(db.String(100), nullable=False)
    cpe_product = db.Column(db.String(100), nullable=False)
    evidence_url = db.Column(db.String(1000), nullable=False)
    note = db.Column(db.Text, nullable=True)
    active = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    created_by = db.Column(db.String(100), nullable=False)        # the administrator's email
    created_at = db.Column(db.DateTime, default=_now, server_default=db.text('now()'), nullable=False)
    reviewed_by = db.Column(db.String(100), nullable=False)       # who last approved it (every change re-approves)
    reviewed_at = db.Column(db.DateTime, default=_now, server_default=db.text('now()'), nullable=False)

    __table_args__ = (
        db.UniqueConstraint('ecosystem', 'package_pattern', 'cpe_vendor', 'cpe_product',
                            name='uq_cpe_package_mapping'),
    )


class NativePackageVersions(db.Model):
    """ADV-15: a package's published versions, from the content index package, so the content check can choose the
    advisory version to compare without asking a registry (`advisory_content_service.available_versions`)."""

    __tablename__ = 'n_package_versions'

    id = db.Column(db.Integer, primary_key=True)
    ecosystem = db.Column(db.String(20), nullable=False)    # 'maven' | 'pypi' | 'npm'
    package = db.Column(db.String(300), nullable=False)     # maven 'group:artifact', else the package name
    versions = db.Column(db.JSON, nullable=False)           # the published versions, as the registry lists them
    source = db.Column(db.String(160), nullable=False)      # 'feed:<snapshot>'
    as_of = db.Column(db.DateTime, nullable=True)           # when the feed read the registry
    updated_at = db.Column(db.DateTime, default=_now, nullable=False)

    __table_args__ = (
        db.UniqueConstraint('ecosystem', 'package', name='uq_package_versions'),
    )


class NativeScanArtifactContent(db.Model):
    """ADV-15 step (c): the code paths of one artifact version as a scan upload listed them (API v3 `content_index`).

    Test-scoped (K3 = A): the content check reads a row only for the findings the test's own import reported
    (`scan_content_index_service.scan_index_for`), never for another test's, and it is never copied into
    `n_artifact_content_index`. The server normalized the paths the way that index normalizes a downloaded artifact
    (`advisory_content_service.maven_paths` and the others), so the two compare as they are. A row goes with its test
    (ON DELETE CASCADE, migration 186), or when a later upload of the stream that may close replaces the earlier runs'
    lists (Q1 = A, `ImportService._earlier_scan_list_tests`).
    """

    __tablename__ = 'n_scan_artifact_content'

    id = db.Column(db.Integer, primary_key=True)
    test_id = db.Column(db.Integer, db.ForeignKey('n_test.id', ondelete='CASCADE'), nullable=False)
    # The import that carried the list, by plain integer: the evidence names it (`scan:<import id>`). History only.
    test_import_id = db.Column(db.Integer, nullable=False)
    ecosystem = db.Column(db.String(20), nullable=False)    # 'maven' | 'pypi' | 'npm'
    package = db.Column(db.String(300), nullable=False)     # maven 'group:artifact'; pypi PEP 503-normalized; npm name
    version = db.Column(db.String(100), nullable=False)
    sha256 = db.Column(db.String(64), nullable=True)        # the artifact's digest, when the collector read an archive
    entry_count = db.Column(db.Integer, nullable=False)     # normalized paths; 0 is a list with no code
    paths_gz = db.Column(db.LargeBinary, nullable=False)

    __table_args__ = (
        # Leads with test_id: the cascade from n_test and a lookup within one test are index scans (LIFECYCLE-24).
        db.UniqueConstraint('test_id', 'ecosystem', 'package', 'version', name='uq_scan_artifact_content'),
    )


class NativeScanComponent(db.Model):
    """MAL-01 (migration 243): one package a scan report listed, vulnerable or not: the component inventory of that
    test. Written at import from the reports that list every package they examined (Dependency-Check's `dependencies`,
    a CycloneDX BOM's top-level `components`, Trivy's `Packages` when it ran with `--list-all-pkgs`), only from a
    report read without problems (`ScanParseResult.components`, `services/scan_component_service.py`).

    Test-scoped, like `n_scan_artifact_content`: a row goes with its test (ON DELETE CASCADE), or when a later
    authoritative run of the same stream replaces the earlier runs' lists (`ImportService._earlier_scan_list_tests`).
    The reader takes the newest list of each stream (`scan_component_service.current_list_tests`).

    `package` is the comparison key (`scan_component_service.component_key`: PEP 503 for PyPI, `@scope/name` for npm,
    `group:artifact` for Maven, lower case); `name` is the package as the report wrote it, for display.
    """

    __tablename__ = 'n_scan_component'

    id = db.Column(db.Integer, primary_key=True)
    test_id = db.Column(db.Integer, db.ForeignKey('n_test.id', ondelete='CASCADE'), nullable=False)
    # The import that carried the list, by plain integer. History only.
    test_import_id = db.Column(db.Integer, nullable=False)
    ecosystem = db.Column(db.String(50), nullable=False)    # canonical (advisory_ecosystems.canonical_ecosystem)
    package = db.Column(db.String(300), nullable=False)     # the comparison key
    name = db.Column(db.String(300), nullable=False)        # as the report wrote it
    version = db.Column(db.String(100), nullable=False)

    __table_args__ = (
        # Leads with test_id: the cascade from n_test and a lookup within one test are index scans (LIFECYCLE-24).
        db.UniqueConstraint('test_id', 'ecosystem', 'package', 'version', name='uq_scan_component'),
        # The malicious package match joins advisory rows on (ecosystem, package).
        db.Index('ix_scan_component_eco_pkg', 'ecosystem', 'package'),
    )


class NativeIntelFeedApply(db.Model):
    """INT-02: one attempt to apply an intel feed package (services/intel_feed_service.py, migration 181).

    `created_at` and `not_after` are the manifest's, not the row's; the row's own times are `started_at` and
    `finished_at`. The applied state is the newest `success`/`partial` row, and a section's last applied version the
    newest row whose `sections[<name>].status` is `applied` (`feed_status`). A `failed` row with no sequence is a
    package refused before its manifest could be trusted. `error` is English; `error_i18n` keeps its msgid and
    values so a page can show it in the viewer's language.
    """

    __tablename__ = 'n_intel_feed_apply'

    id = db.Column(db.Integer, primary_key=True)
    sequence = db.Column(db.Integer, nullable=True, index=True)
    kind = db.Column(db.String(20), nullable=True)            # 'snapshot' | 'delta'
    base_sequence = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, nullable=True)        # the manifest's created_at (UTC)
    not_after = db.Column(db.DateTime, nullable=True)         # the manifest's not_after (UTC)
    key_id = db.Column(db.String(16), nullable=True)          # minisign key id, 16 hex digits
    source = db.Column(db.String(20), nullable=False)         # 'upload' | 'download'
    forced = db.Column(db.Boolean, nullable=False, default=False)
    started_at = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), nullable=False)         # 'running' | 'success' | 'partial' | 'failed'
    sections = db.Column(db.JSON, nullable=True)              # {section: {status, sequence, source_version, ...}}
    manifest = db.Column(db.JSON, nullable=True)              # the verified manifest, as signed
    attribution = db.Column(db.JSON, nullable=True)           # the package's attribution.json
    uploaded_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id', ondelete='SET NULL'), nullable=True,
                               index=True)
    error = db.Column(db.Text, nullable=True)
    error_i18n = db.Column(db.JSON, nullable=True)

    uploaded_by = db.relationship('NativeAppUser')


class NativeIntelFeedFetch(db.Model):
    """INT-03 part 4: one download run of the intel feed client (`services/intel_feed_client.py: _run_fetch`,
    migration 185): the scheduled morning run or an admin's "Check now".

    The run's own record, apart from the applies it made (`n_intel_feed_apply` rows, linked through `applies`): a
    run that found the installation up to date, or that the licence, the key, the address or the network stopped,
    makes no apply row. `status`: `running`, `up_to_date`, `applied`, `partial`, `failed`, `licence_inactive`,
    `skipped`; `reason` a fixed code (`intel_feed_client.REASONS`) the card turns into a sentence. `http_status` is
    the last answer the feed service gave; `service_verdict` a 402's `{reason, since}`, known codes and a date only.
    `licence_id` and `customer_id` name the licence installed when the run ended. `error` is English and
    `error_i18n` keeps its msgid and values. Installation level: no organisation column, as `n_intel_feed_apply`.
    """

    __tablename__ = 'n_intel_feed_fetch'

    id = db.Column(db.Integer, primary_key=True)
    trigger = db.Column(db.String(20), nullable=False)        # 'schedule' | 'manual'
    started_at = db.Column(db.DateTime, nullable=False, default=_now, index=True)
    finished_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), nullable=False)
    reason = db.Column(db.String(40), nullable=True)
    http_status = db.Column(db.Integer, nullable=True)
    latest_sequence = db.Column(db.Integer, nullable=True)    # the verified latest/ package
    applies = db.Column(db.JSON, nullable=True)               # [{apply_id, sequence, kind, status}]
    bytes_downloaded = db.Column(db.BigInteger, nullable=True)
    licence_id = db.Column(db.String(64), nullable=True)
    customer_id = db.Column(db.String(64), nullable=True)
    service_verdict = db.Column(db.JSON, nullable=True)       # {reason, since} of a 402 answer
    requested_by_id = db.Column(db.Integer, db.ForeignKey('n_app_user.id', ondelete='SET NULL'), nullable=True,
                                index=True)
    error = db.Column(db.Text, nullable=True)
    error_i18n = db.Column(db.JSON, nullable=True)

    requested_by = db.relationship('NativeAppUser')


class NativeScannerSuppression(db.Model):
    """PARSE-08: a finding the import made a false positive because the scanner reported it suppressed (a SARIF
    `suppressions` entry, accepted or without status; Gosec, Semgrep JSON and Checkov say the same in their own
    fields, part 2), and what became of that (`services/scanner_suppression_service.py`).

    Kept apart from the FP bundle so the origin is read from a column, not from the bundle's name or actor e-mail.
    `state`: 'applied' (the import made it a false positive), 'removed' (the suppression left the report and the
    import reopened it), 'human_reopened' (someone else took it out of the false positive; never closed again).
    """

    __tablename__ = 'n_scanner_suppression'

    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), primary_key=True)
    state = db.Column(db.String(20), nullable=False, index=True)
    kinds = db.Column(db.JSON, nullable=True)            # SARIF suppression kinds: 'inSource' / 'external'
    statuses = db.Column(db.JSON, nullable=True)         # SARIF suppression statuses as reported; 'none' = absent
    justification = db.Column(db.Text, nullable=True)    # the developer's text: one line, <= 1000 chars, data only
    guid = db.Column(db.String(100), nullable=True)
    false_positive_id = db.Column(db.Integer, db.ForeignKey('n_false_positive.id', ondelete='SET NULL'),
                                  nullable=True)
    test_import_id = db.Column(db.Integer, nullable=True)   # the import that applied it (no FK: history only)
    applied_at = db.Column(db.DateTime, default=_now, nullable=False)
    reopened_at = db.Column(db.DateTime, nullable=True)
    human_reopened_at = db.Column(db.DateTime, nullable=True)


class NativeAdvisoryContentRun(db.Model):
    """ADV-13: what closing on the content check would do, computed at the end of a sweep (or on request) and kept,
    so a page shows it without running thousands of queries on load."""

    __tablename__ = 'n_advisory_content_run'

    id = db.Column(db.Integer, primary_key=True)
    computed_at = db.Column(db.DateTime, default=_now, nullable=False)
    trigger = db.Column(db.String(20), nullable=False, default='sweep')   # 'sweep' | 'manual'
    summary = db.Column(db.JSON, nullable=False)


class NativePackageRegistry(db.Model):
    """Vendor-neutral package registry endpoint used by No-Fix checks."""

    __tablename__ = 'n_package_registry'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False, unique=True)
    ecosystem = db.Column(db.String(20), nullable=False, index=True)
    protocol = db.Column(db.String(30), nullable=False)
    base_url = db.Column(db.String(1000), nullable=False)
    auth_type = db.Column(db.String(20), nullable=False, default='none')
    auth_header = db.Column(db.String(100), nullable=True)
    username = db.Column(db.String(255), nullable=True)
    secret_setting_key = db.Column(db.String(160), nullable=True, unique=True)
    # Since REG-CA-01 a save always stores true; false survives only on a profile saved before, until it is saved again.
    verify_tls = db.Column(db.Boolean, nullable=False, default=True)
    # The profile's own corporate CA, PEM text (not a secret: a certificate is public). Migration 248.
    ca_bundle_pem = db.Column(db.Text, nullable=True)
    timeout_seconds = db.Column(db.Integer, nullable=False, default=10)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    # MS-07C-SEL (migration 257), container image registry (`oci`) profiles only: true = only the Products and Projects
    # in `bindings` may use the login (none left: no Project may); false = every Project may. Stored, never derived from
    # "has bindings", so deleting the last bound Project never opens the login to every Project.
    bound_only = db.Column(db.Boolean, nullable=False, default=False, server_default=db.text('false'))
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)

    routes = db.relationship(
        'NativePackageRegistryRoute',
        back_populates='registry',
        cascade='all, delete-orphan',
    )
    # MS-07C-SEL: the Products and Projects a container image registry (`oci`) profile is open to while `bound_only`.
    bindings = db.relationship(
        'NativePackageRegistryBinding',
        back_populates='registry',
        cascade='all, delete-orphan',
        passive_deletes=True,
    )


class NativePackageRegistryBinding(db.Model):
    """MS-07C-SEL (migration 257): one Product or one Project a container image registry (`oci`) profile may be used
    by while the profile's `bound_only` is true: the Projects named and the Projects of the Products named. With
    `bound_only` false the rows are not read (every Project may use it). Exactly one of `product_id` / `project_id` is
    set, and a pair is held once. Every foreign key cascades, so deleting a profile, a Product or a Project removes its
    rows; a `bound_only` profile left with none is usable by no Project, never by every one. Not a routing rule: `n_package_registry_route` maps package names to a profile for the
    No-Fix catalog and has no Product."""

    __tablename__ = 'n_package_registry_binding'
    id = db.Column(db.Integer, primary_key=True)
    registry_id = db.Column(db.Integer, db.ForeignKey('n_package_registry.id', ondelete='CASCADE'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='CASCADE'), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)

    __table_args__ = (
        db.CheckConstraint('(product_id IS NULL) <> (project_id IS NULL)', name='ck_package_registry_binding_one'),
        db.Index('uq_package_registry_binding_product', 'registry_id', 'product_id', unique=True,
                 postgresql_where=db.text('product_id IS NOT NULL')),
        db.Index('uq_package_registry_binding_project', 'registry_id', 'project_id', unique=True,
                 postgresql_where=db.text('project_id IS NOT NULL')),
        db.Index('idx_package_registry_binding_product', 'product_id'),
        db.Index('idx_package_registry_binding_project', 'project_id'),
    )

    registry = db.relationship('NativePackageRegistry', back_populates='bindings')


class NativePackageRegistryRoute(db.Model):
    """Maps package names/namespaces to a registry profile."""

    __tablename__ = 'n_package_registry_route'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(160), nullable=False)
    registry_id = db.Column(
        db.Integer,
        db.ForeignKey('n_package_registry.id', ondelete='CASCADE'),
        nullable=False,
        index=True,
    )
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id'), nullable=True, index=True)
    ecosystem = db.Column(db.String(20), nullable=False, index=True)
    match_type = db.Column(db.String(20), nullable=False, default='exact')
    pattern = db.Column(db.String(500), nullable=False, default='')
    priority = db.Column(db.Integer, nullable=False, default=100)
    fallback_policy = db.Column(db.String(20), nullable=False, default='authoritative')
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)

    registry = db.relationship('NativePackageRegistry', back_populates='routes')
    project = db.relationship('NativeProject')


class NativeIntegrationConnection(db.Model):
    """INTG-03 part B: one connection to a source code host or an issue tracker (migration 202).

    Which instance, which address, which credential: the answer that used to be the `GITLAB_URL` +
    `GITLAB_API_TOKEN` pair. A repository address finds its connection by `host` (D5: one connection per host).
    The credential is not a column: it is the write-only `system_setting` row `secret_setting_key` names
    (`INTEGRATION_CONNECTION_<id>_SECRET`), set and cleared on Settings > Integrations only. `api_url` NULL means
    the provider's own rule (`services.integrations.providers.api_url`, GitLab: `<web_url>/api/v4`).

    Until part C2 nothing but the page's test button calls through a connection: the GitLab paths keep reading the
    legacy settings, which `services/integrations/connections.py` also shows as a virtual connection (O6).
    Multi-tenancy (plan §3.10): a tenant table; its uniques become per organisation on that branch.
    """

    __tablename__ = 'n_integration_connection'
    id = db.Column(db.Integer, primary_key=True)
    provider = db.Column(db.String(20), nullable=False)
    edition = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(120), nullable=False, unique=True)
    web_url = db.Column(db.String(500), nullable=False)
    api_url = db.Column(db.String(500), nullable=True)
    host = db.Column(db.String(255), nullable=False, unique=True)
    auth_kind = db.Column(db.String(30), nullable=False)
    username = db.Column(db.String(255), nullable=True)
    secret_setting_key = db.Column(db.String(160), nullable=True, unique=True)
    ca_bundle_pem = db.Column(db.Text, nullable=True)
    scm_enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    issues_enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    # Health, written by the test button (D12): the last success, the last failure with its class and sentence.
    last_ok_at = db.Column(db.DateTime, nullable=True)
    last_error_at = db.Column(db.DateTime, nullable=True)
    last_error_class = db.Column(db.String(30), nullable=True)
    last_error = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)
    # INTG-04 part A (migration 205): a GitHub App connection's App ID or Client ID (D7: one text column for both;
    # the JWT's `iss`) and its Installation ID. INTG-07 (D7): an Azure DevOps Microsoft Entra connection's
    # application (client) ID, the client assertion's `iss` and the token request's `client_id`. NULL for every other
    # credential kind. Neither is a secret.
    app_id = db.Column(db.String(100), nullable=True)
    installation_id = db.Column(db.BigInteger, nullable=True)
    # INTG-07 part A (migration 208): an Azure DevOps Entra connection's directory (tenant ID: a GUID or a domain name;
    # the token endpoint's path), and an Azure DevOps Server connection's REST `api-version` (`7.1`, `7.0`, `6.0`: the
    # server's version, K20 a). NULL for every other connection (Services always names `7.1`). Neither is a secret.
    tenant_id = db.Column(db.String(100), nullable=True)
    api_version = db.Column(db.String(20), nullable=True)
    # INTG-09 part A1 (migration 211): the tracker poll (`services/tracker_poll_service.py`). `poll_enabled` (D3: on
    # by default; every link is read today); `poll_cursor_at` GitHub's `since` cursor (NULL elsewhere); the last
    # poll's summary (`poll_last_*`: `ok` / `partial` / `failed` / `skipped`, the failure's class and SEC-10 sentence,
    # how many links and requests); `poll_paused_until` after a 401 (the end of the hour window) or a 429
    # (`Retry-After`); the hourly request window (`poll_hour_started_at`, `poll_hour_requests`, added atomically).
    # Nothing here is a credential.
    poll_enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    poll_cursor_at = db.Column(db.DateTime, nullable=True)
    poll_last_at = db.Column(db.DateTime, nullable=True)
    poll_last_status = db.Column(db.String(20), nullable=True)
    poll_last_error_class = db.Column(db.String(30), nullable=True)
    poll_last_error = db.Column(db.String(500), nullable=True)
    poll_last_links = db.Column(db.Integer, nullable=True)
    poll_last_requests = db.Column(db.Integer, nullable=True)
    poll_paused_until = db.Column(db.DateTime, nullable=True)
    poll_hour_started_at = db.Column(db.DateTime, nullable=True)
    poll_hour_requests = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))
    # INTG-09 part D (migration 212): the inbound webhook of this connection (`services/integrations/webhooks/`).
    # `webhook_enabled` is the connection's own switch (the installation switch INTEGRATION_WEBHOOKS_ENABLED must be on
    # too; D6); `webhook_public_id` is the random id in the URL (16 bytes, hex; never the row's number);
    # `webhook_secret_setting_key` names the write-only `system_setting` row INTEGRATION_CONNECTION_<id>_WEBHOOK_SECRET;
    # `webhook_scan_trigger` is part E's push/tag -> scan switch. The last delivery (`webhook_last_*`: `queued` /
    # `processed` / `ignored`), the last rejection (`webhook_rejected_*`: a counter and a reason, never a row per
    # rejection, so a caller cannot grow a table; D8), the UTC day's counters and part E's hourly scan window.
    # Nothing here is a credential.
    webhook_enabled = db.Column(db.Boolean, nullable=False, default=False, server_default=db.text('false'))
    webhook_public_id = db.Column(db.String(32), nullable=True)
    webhook_secret_setting_key = db.Column(db.String(160), nullable=True)
    webhook_secret_rotated_at = db.Column(db.DateTime, nullable=True)
    webhook_scan_trigger = db.Column(db.Boolean, nullable=False, default=False, server_default=db.text('false'))
    webhook_last_at = db.Column(db.DateTime, nullable=True)
    webhook_last_event = db.Column(db.String(60), nullable=True)
    webhook_last_outcome = db.Column(db.String(20), nullable=True)
    webhook_last_detail = db.Column(db.String(300), nullable=True)
    webhook_rejected_at = db.Column(db.DateTime, nullable=True)
    webhook_rejected_reason = db.Column(db.String(100), nullable=True)
    webhook_day_started_at = db.Column(db.DateTime, nullable=True)
    webhook_day_processed = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))
    webhook_day_ignored = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))
    webhook_day_rejected = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))
    webhook_hour_started_at = db.Column(db.DateTime, nullable=True)
    webhook_hour_scans = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))

    # The unique indexes carry migration 212's names, so a fresh schema (create_all) and a migrated one agree and the
    # migration's CREATE UNIQUE INDEX ... IF NOT EXISTS finds them.
    __table_args__ = (
        db.Index('uq_n_integration_connection_webhook_public_id', 'webhook_public_id', unique=True),
        db.Index('uq_n_integration_connection_webhook_secret_key', 'webhook_secret_setting_key', unique=True),
    )

    #: A saved connection; the bridge's virtual ones say True (services/integrations/connections.py).
    legacy = False
    #: INTG-TBS-F1: set only on the unsaved row of an add form's test before save (`transient_connection`):
    #: `unsaved:<provider>:<random>`, its pacing and cache key. Never a column, never set on a saved row.
    unsaved_key = None

    @property
    def key(self):
        """The connection's key for pacing and caches (plan §3.3 `connection_key`); an add form's unsaved test has
        its own (`unsaved_key`), so it never takes the `None` of an id it does not have."""
        if self.id is None and self.unsaved_key:
            return self.unsaved_key
        return str(self.id)

    @property
    def hosts(self):
        """The host and the hosts it answers for too (`www.github.com`; INTG-07: an Azure DevOps Services
        organization's `{org}.visualstudio.com`)."""
        from services.integrations import providers
        return (self.host,) + providers.host_aliases_for(self)

    @property
    def effective_api_url(self):
        if self.api_url:
            return self.api_url
        from services.integrations import providers
        return providers.api_url(self.provider, self.edition, self.web_url)

    def __repr__(self):
        return f'<NativeIntegrationConnection {self.id} {self.provider} {self.host}>'


class NativeIssueTrackerBinding(db.Model):
    """INTG-05 part A: where the issues of one Project are opened (migration 206; plan §3.1, D1).

    One binding per Project (`project_id` UNIQUE): a saved connection (`connection_id`, never a virtual one: D17) and
    the target on it (`target_ref`: a GitLab `group/project`, a GitHub `owner/repo`, a Jira project key, an Azure
    DevOps project). The provider is the connection's, so there is no tracker type column. Admin, `sec_admin` and the
    Project's owners write it in the Project Settings window (`services/issue_binding_service.py`); every write is
    audited. The issue form offers this target and no other (K16 a); existing issue links never read it (D19).

    The provider fields (`issue_type`, `security_level_id`, `area_path`, `priority_map`, `state_names`, ...) are
    filled by the parts that open those providers (INTG-05 B/C/D); part A writes the connection, the target, the
    validation outcome and `enabled`. No secret is stored here: the credential is the connection's.
    Multi-tenancy (plan §3.9): a tenant table; its unique becomes per organisation on that branch.

    ISSUE-AUTOBIND-01 part C (migration 260): the same row is also a **default**. `scope_type` says whose it is:
    `project` (the Project's own, `project_id` set: everything above), `product` (a Product's default,
    `product_type_id` set: the Projects of that Product without a row of their own send their issues here) or
    `installation` (the one row every Project without a row or a Product default falls back to). Exactly one of
    `project_id` and `product_type_id` is set for the first two and neither for the third (`ck_issue_tracker_binding_scope`);
    at most one Product row per Product and one installation row exist (the two partial unique indexes). A reader that
    means "this Project's own row" filters `scope_type = 'project'` (`issue_binding_service.binding_for`).
    """

    __tablename__ = 'n_issue_tracker_binding'
    __table_args__ = (
        db.CheckConstraint(
            "(scope_type = 'project' AND project_id IS NOT NULL AND product_type_id IS NULL) "
            "OR (scope_type = 'product' AND product_type_id IS NOT NULL AND project_id IS NULL) "
            "OR (scope_type = 'installation' AND project_id IS NULL AND product_type_id IS NULL)",
            name='ck_issue_tracker_binding_scope'),
        db.Index('uq_issue_tracker_binding_product', 'product_type_id', unique=True,
                 postgresql_where=db.text("scope_type = 'product'")),
        # A constant expression: at most one installation row.
        db.Index('uq_issue_tracker_binding_installation', db.text('(1)'), unique=True,
                 postgresql_where=db.text("scope_type = 'installation'")),
    )
    id = db.Column(db.Integer, primary_key=True)
    scope_type = db.Column(db.String(20), nullable=False, default='project', server_default='project')
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='CASCADE'), nullable=True,
                           unique=True)
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=True)
    # RESTRICT: a connection a binding uses is not deleted under it.
    connection_id = db.Column(db.Integer, db.ForeignKey('n_integration_connection.id', ondelete='RESTRICT'),
                              nullable=False, index=True)
    target_ref = db.Column(db.String(500), nullable=False)
    # Written by validation: the tracker's own id of the target (survives a rename) and its display name.
    target_external_id = db.Column(db.String(100), nullable=True)
    target_name = db.Column(db.String(255), nullable=True)
    issue_type = db.Column(db.String(100), nullable=True)
    issue_type_id = db.Column(db.String(50), nullable=True)
    labels = db.Column(db.String(500), nullable=True)
    confidential = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    security_level_id = db.Column(db.String(50), nullable=True)
    area_path = db.Column(db.String(500), nullable=True)
    iteration_path = db.Column(db.String(500), nullable=True)
    priority_map = db.Column(JSONB, nullable=True)
    state_names = db.Column(JSONB, nullable=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    last_validated_at = db.Column(db.DateTime, nullable=True)
    last_validation_error_class = db.Column(db.String(30), nullable=True)
    last_validation_error = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)

    connection = db.relationship('NativeIntegrationConnection', lazy='joined')

    def __repr__(self):
        return (f'<NativeIssueTrackerBinding {self.id} {self.scope_type} project={self.project_id} '
                f'product={self.product_type_id} connection={self.connection_id}>')


class NativeIssueTargetApproval(db.Model):
    """ISSUE-AUTOBIND-01 part D (migration 261): one entry of the approved target list.

    A Project's owner who is neither admin nor sec_admin chooses the Project's issue target from this list (and the
    Project's own repository, which is implicitly approved); admin and sec_admin write the list
    (`services/issue_target_approval_service.py`, Settings > Connected features > Automatic issues). An entry names a
    saved connection and a target on it, `target_ref` cleaned by `clean_target_ref(provider, ref)`; `(connection_id,
    lower(target_ref))` is unique. `target_name` is the tracker's own name for it, read when the entry was validated;
    `note` is the sentence the owner sees beside it.

    The list only decides what an owner may *choose*. `creation_decision` never reads it, so a binding whose target is
    not (or no longer) on the list keeps working and is marked "Not on the approved list"; removing an entry changes no
    binding and no issue link. Deleting a connection removes its entries (ON DELETE CASCADE). Multi-tenancy (plan
    INTG-05 section 3.9): a tenant table next to the binding table.
    """

    __tablename__ = 'n_issue_target_approval'
    __table_args__ = (
        db.Index('uq_issue_target_approval_ref', 'connection_id', db.text('lower(target_ref)'), unique=True),
    )
    id = db.Column(db.Integer, primary_key=True)
    connection_id = db.Column(db.Integer, db.ForeignKey('n_integration_connection.id', ondelete='CASCADE'),
                              nullable=False)
    target_ref = db.Column(db.String(500), nullable=False)
    target_name = db.Column(db.String(255), nullable=True)
    note = db.Column(db.String(200), nullable=True)
    created_by_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)

    connection = db.relationship('NativeIntegrationConnection', lazy='joined')
    created_by = db.relationship('User', foreign_keys=[created_by_id], lazy='select')

    def __repr__(self):
        return f'<NativeIssueTargetApproval {self.id} connection={self.connection_id} {self.target_ref}>'


class NativeIssueRule(db.Model):
    """INTG-12 part A: a rule that opens tracker issues for the findings it matches (migration 228; plan §3.1).

    The rule engine (`services/issue_rule_service.py`, the `issue_rules` job) never calls a tracker: for a live rule
    it stages one `issue_create` obligation per finding in the transactional outbox, and the issue delivery queue does
    the rest through the Project's binding. A new rule is born in `dry_run` (K57 a) and only writes `would_create`
    decisions; the installation switch ISSUE_RULES_ENABLED is off until the user turns it on.

    `scope_type` is `project` (`scope_id` is an `n_product` id, `NativeProject`), `portfolio` (an `n_product_type`
    id, `NativeProduct`) or, since migration 258 (ISSUE-RULES-02), `installation` (`scope_id` NULL: every Project; a
    CHECK ties the two columns together); the id has no foreign key because it points at one of two tables, so
    `finding_deletion_service` deletes a Project's rules itself. `epss_min` is a fraction from 0 to 1 (the form shows
    percent); `cves` is a JSONB list of `CVE-YYYY-NNNN` ids like `cwes`. The criteria columns are JSONB lists (NULL or empty = everything); they are
    validated as a whole when saved and again when the rule runs (`issue_rule_service.read_rule`).
    Multi-tenancy (plan §3.9): a tenant table.
    """

    __tablename__ = 'n_issue_rule'
    __table_args__ = (
        db.Index('idx_issue_rule_scope', 'scope_type', 'scope_id'),
        db.CheckConstraint(
            "scope_type IN ('project', 'portfolio', 'installation') "
            "AND ((scope_type = 'installation') = (scope_id IS NULL))", name='ck_issue_rule_scope_type'),
        db.CheckConstraint("mode IN ('dry_run', 'live')", name='ck_issue_rule_mode'),
        db.CheckConstraint("grouping IN ('none', 'component_version')", name='ck_issue_rule_grouping'),
    )
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    scope_type = db.Column(db.String(20), nullable=False)
    scope_id = db.Column(db.Integer, nullable=True)
    severities = db.Column(JSONB, nullable=True)
    risk_levels = db.Column(JSONB, nullable=True)
    kev_only = db.Column(db.Boolean, nullable=False, default=False, server_default=db.text('false'))
    epss_min = db.Column(db.Float, nullable=True)
    scanners = db.Column(JSONB, nullable=True)
    categories = db.Column(JSONB, nullable=True)
    cwes = db.Column(JSONB, nullable=True)
    cves = db.Column(JSONB, nullable=True)
    component_pattern = db.Column(db.String(200), nullable=True)
    environments = db.Column(JSONB, nullable=True)
    min_age_days = db.Column(db.Integer, nullable=False, default=1, server_default=db.text('1'))
    grouping = db.Column(db.String(30), nullable=False, default='none', server_default='none')
    mode = db.Column(db.String(20), nullable=False, default='dry_run', server_default='dry_run')
    daily_cap = db.Column(db.Integer, nullable=False, default=20, server_default=db.text('20'))
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default=db.text('true'))
    created_by = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)
    last_run_at = db.Column(db.DateTime, nullable=True)
    last_run_summary = db.Column(JSONB, nullable=True)

    decisions = db.relationship('NativeIssueRuleDecision', backref='rule', passive_deletes=True)

    def __repr__(self):
        return f'<NativeIssueRule {self.id} {self.scope_type}={self.scope_id} {self.mode}>'


class NativeIssueRuleDecision(db.Model):
    """INTG-12 part A: what one rule decided about one finding, at most once (UNIQUE (rule_id, finding_id); plan §3.3).

    `outcome` is `would_create` (a dry-run rule), `staged` (the creation is owed in the outbox), `created` (the
    delivery made the issue; `issue_link_id` names it) or `skipped` (with `reason`, a fixed code). A row is the
    rule's memory: a finding with a row is not evaluated by that rule again, until a person resets the rule's
    decisions or the rule goes live (its `would_create` rows are deleted). `issue_link_id` and `group_id` are plain
    integers on purpose: the link may be replaced or deleted, and the group table is part C's.
    """

    __tablename__ = 'n_issue_rule_decision'
    __table_args__ = (
        db.UniqueConstraint('rule_id', 'finding_id', name='uq_issue_rule_decision_rule_finding'),
        db.Index('idx_issue_rule_decision_finding', 'finding_id'),
        db.Index('idx_issue_rule_decision_rule_time', 'rule_id', 'decided_at'),
    )
    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.Integer, db.ForeignKey('n_issue_rule.id', ondelete='CASCADE'), nullable=False)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), nullable=False)
    outcome = db.Column(db.String(40), nullable=False)
    reason = db.Column(db.String(40), nullable=True)
    issue_link_id = db.Column(db.Integer, nullable=True)
    group_id = db.Column(db.Integer, nullable=True)
    decided_at = db.Column(db.DateTime, nullable=False, default=_now)

    def __repr__(self):
        return f'<NativeIssueRuleDecision rule={self.rule_id} finding={self.finding_id} {self.outcome}>'


class NativeIssueRuleExclusion(db.Model):
    """INTG-12 part A: a person said "do not open issues for this finding automatically" (plan §3.5). Every rule
    leaves the finding alone while this row exists; removing it (also a person's act) lets the rules look again."""

    __tablename__ = 'n_issue_rule_exclusion'
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), nullable=False,
                           unique=True)
    # The local user (`dashboard_user.id`, a string); SET NULL so the exclusion outlives the person.
    user_id = db.Column(db.String(100), db.ForeignKey('dashboard_user.id', ondelete='SET NULL'), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)

    def __repr__(self):
        return f'<NativeIssueRuleExclusion finding={self.finding_id}>'


class NativeIssueGroup(db.Model):
    """INTG-12 part C: the findings of one component and version in one Project, opened as one tracker issue (K7 a,
    K54 a; plan §3.2; migration 229). `services/issue_group_service.py` writes it.

    `group_key` is the SHA-256 of the normalised component name and version (`issue_group_service.group_identity`,
    the No-Fix package reading); `component_name` / `component_version` are what the issue shows. One `open` group per
    (Project, key) (`uq_issue_group_open_key`, partial): a closed group takes no new member (K60 a), the next finding
    of that component opens a new group. The group's issue is the `issue_link` row whose `group_id` is this id.
    `rule_id` names the rule that opened it (SET NULL: the group outlives its rule). `member_count` is kept by the
    writer of the members. Multi-tenancy (plan §3.9): a tenant table.
    """

    __tablename__ = 'n_issue_group'
    __table_args__ = (
        db.CheckConstraint("state IN ('open', 'closed')", name='ck_issue_group_state'),
        db.Index('uq_issue_group_open_key', 'project_id', 'group_key', unique=True,
                 postgresql_where=db.text("state = 'open'")),
        db.Index('idx_issue_group_project', 'project_id'),
    )
    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.Integer, db.ForeignKey('n_issue_rule.id', ondelete='SET NULL'), nullable=True)
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='CASCADE'), nullable=False)
    group_key = db.Column(db.String(64), nullable=False)
    component_name = db.Column(db.String(200), nullable=False)
    component_version = db.Column(db.String(100), nullable=False)
    state = db.Column(db.String(20), nullable=False, default='open', server_default='open')
    opened_at = db.Column(db.DateTime, nullable=False, default=_now)
    closed_at = db.Column(db.DateTime, nullable=True)
    member_count = db.Column(db.Integer, nullable=False, default=0, server_default=db.text('0'))

    def __repr__(self):
        return f'<NativeIssueGroup {self.id} project={self.project_id} {self.state} members={self.member_count}>'


class NativeIssueGroupMember(db.Model):
    """INTG-12 part C: a finding in an SCA group (`n_issue_group`). A finding is in one group at most (`finding_id`
    UNIQUE): the rules leave a member alone, and a person's single issue for it is refused (K55 a).

    `announced_at` is when the member reached the group's issue: listed in its body when the issue was created, or in
    the comment that added it later; a member without it is still owed that comment. `removed_at` is part D's."""

    __tablename__ = 'n_issue_group_member'
    __table_args__ = (
        db.Index('idx_issue_group_member_group', 'group_id'),
    )
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey('n_issue_group.id', ondelete='CASCADE'), nullable=False)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), nullable=False,
                           unique=True)
    added_at = db.Column(db.DateTime, nullable=False, default=_now)
    removed_at = db.Column(db.DateTime, nullable=True)
    announced_at = db.Column(db.DateTime, nullable=True)

    def __repr__(self):
        return f'<NativeIssueGroupMember group={self.group_id} finding={self.finding_id}>'


class NativeDastRoute(db.Model):
    """DAST-01: a Product's rule sending the DAST findings under `host` + `path_prefix` to `target_project_id`.

    One URL can front several services (a gateway): a scan of it is uploaded to one Project, and these rules send each
    finding to the Project that owns the path. The longest matching prefix wins; a prefix covers only its own subtree
    (`/api/billing` is not `/api/billingx`). `path_prefix` '' covers the whole host. Values are stored normalised
    (services.dast_route_service). The target is a Project of the same Product.
    """

    __tablename__ = 'n_dast_route'
    __table_args__ = (
        db.UniqueConstraint('product_id', 'host', 'path_prefix', name='uq_n_dast_route_product_host_prefix'),
    )
    id = db.Column(db.Integer, primary_key=True)
    # No index=True on product_id: `uq_n_dast_route_product_host_prefix` leads with it (migration 237).
    product_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=False)
    host = db.Column(db.String(255), nullable=False)
    path_prefix = db.Column(db.String(1024), nullable=False, default='')
    target_project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='CASCADE'), nullable=False,
                                  index=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    created_by = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=_now, onupdate=_now)

    target_project = db.relationship('NativeProject')


class NativeDastRouteMove(db.Model):
    """DAST-02: one "move the findings this rule covers now" (K3a), kept so it can be undone (K6a, migration 179).

    The findings moved into twin tests of the target Project (`NativeDastRouteMoveItem`). Undo returns them and is
    refused once the target stream has had an import since. `rule_label` and `created_by` are text so the record
    reads the same after the rule or the person is gone.
    """

    __tablename__ = 'n_dast_route_move'
    id = db.Column(db.Integer, primary_key=True)
    product_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=False,
                           index=True)
    route_id = db.Column(db.Integer, db.ForeignKey('n_dast_route.id', ondelete='SET NULL'), nullable=True, index=True)
    rule_label = db.Column(db.String(1300), nullable=False)
    target_project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='CASCADE'), nullable=False,
                                  index=True)
    finding_count = db.Column(db.Integer, nullable=False, default=0)
    collisions = db.Column(db.Integer, nullable=False, default=0)
    created_by = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    undone_at = db.Column(db.DateTime, nullable=True)
    undone_by = db.Column(db.String(255), nullable=True)
    #: DAST-07 (migration 264): 'rule' (a routing rule's move, DAST-02) or 'scan' (a whole scan moved by hand, no rule,
    #: `route_id` NULL). A fixed word, not a setting.
    kind = db.Column(db.String(16), nullable=False, default='rule', server_default='rule')

    target_project = db.relationship('NativeProject')
    items = db.relationship('NativeDastRouteMoveItem', back_populates='move', cascade='all, delete-orphan')


class NativeDastRouteMoveItem(db.Model):
    """One finding of a DAST-02 move: the test it left, the twin it went to, and the marks it had."""

    __tablename__ = 'n_dast_route_move_item'
    id = db.Column(db.Integer, primary_key=True)
    move_id = db.Column(db.Integer, db.ForeignKey('n_dast_route_move.id', ondelete='CASCADE'), nullable=False,
                        index=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), nullable=False, index=True)
    #: SET NULL when the test is deleted; undo is then refused (there is nowhere to return the finding to).
    source_test_id = db.Column(db.Integer, db.ForeignKey('n_test.id', ondelete='SET NULL'), nullable=True, index=True)
    twin_test_id = db.Column(db.Integer, db.ForeignKey('n_test.id', ondelete='SET NULL'), nullable=True, index=True)
    prev_state = db.Column(db.String(20), nullable=True)
    #: Plain integer: the rule may be deleted since; undo then restores NULL.
    prev_route_id = db.Column(db.Integer, nullable=True)
    prev_reason = db.Column(db.String(40), nullable=True)

    move = db.relationship('NativeDastRouteMove', back_populates='items')


class NativeDastRouteSource(db.Model):
    """DAST-04: the rows extracted from one source of routing suggestions (migration 209): an uploaded Kubernetes
    Ingress or HTTPRoute list, an OpenAPI document, a CI submission or a document read from a Project's repository.

    The file itself is never kept; `entries` holds the extracted host, path, path type, backend service, namespace,
    resource and note per row (each string length-limited and free of control characters). The latest row per
    (`product_id`, `kind`, `label`) is current; an earlier one keeps its date in `superseded_at` (K11 a).
    `project_id` is the Project the document came from (a repository read), which makes its suggestions high
    confidence; ON DELETE SET NULL, since the rows are evidence, not the Project's. Written from part 2 on; part 1
    creates the table only.
    """

    __tablename__ = 'n_dast_route_source'
    __table_args__ = (
        db.Index('ix_n_dast_route_source_product_kind_label', 'product_id', 'kind', 'label'),
    )
    id = db.Column(db.Integer, primary_key=True)
    # No index=True on product_id: `ix_n_dast_route_source_product_kind_label` leads with it (migration 237).
    product_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=False)
    kind = db.Column(db.String(20), nullable=False)        # 'ingress' | 'httproute' | 'openapi'
    origin = db.Column(db.String(20), nullable=False)      # 'upload' | 'gitlab' | 'ci'
    label = db.Column(db.String(255), nullable=False)      # file name, or group/project:path@ref
    project_id = db.Column(db.Integer, db.ForeignKey('n_product.id', ondelete='SET NULL'), nullable=True, index=True)
    fingerprint = db.Column(db.String(64), nullable=False)  # SHA-256 of the content, for "already loaded"
    entries = db.Column(JSONB, nullable=False, default=list)
    entry_count = db.Column(db.Integer, nullable=False, default=0)
    warnings = db.Column(JSONB, nullable=True)
    created_by = db.Column(db.String(255), nullable=True)
    created = db.Column(db.DateTime, nullable=False, default=_now)
    superseded_at = db.Column(db.DateTime, nullable=True)

    project = db.relationship('NativeProject')


class NativeDastRouteSuggestionDismissal(db.Model):
    """DAST-04: a routing suggestion a person dismissed, per (host, path prefix) of a Product, whatever its target or
    source (K6 a, migration 209). It stays until restored; a new source naming the same host and prefix stays hidden.
    Values are stored normalised (services.dast_route_service). `dismissed_by` is text for the card; the audit row
    keeps the person."""

    __tablename__ = 'n_dast_route_suggestion_dismissal'
    __table_args__ = (
        db.UniqueConstraint('product_id', 'host', 'path_prefix', name='uq_n_dast_route_suggestion_dismissal'),
    )
    id = db.Column(db.Integer, primary_key=True)
    # No index=True on product_id: `uq_n_dast_route_suggestion_dismissal` leads with it (migration 237).
    product_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=False)
    host = db.Column(db.String(255), nullable=False)
    path_prefix = db.Column(db.String(1024), nullable=False, default='')
    dismissed_by = db.Column(db.String(255), nullable=True)
    dismissed_at = db.Column(db.DateTime, nullable=False, default=_now)
    note = db.Column(db.String(500), nullable=True)


class NativeDastScanHost(db.Model):
    """DAST-20-A (migration 265): one entry of the DAST host allow-list, the control on which hosts the platform may
    scan (internal plan DAST-20, 1.2).

    `product_type_id` set: a Product's row, an exact DNS name, written by the Product's owner, an admin or a sec_admin.
    `product_type_id` NULL: an installation-wide row, written by an admin only; only these may be a suffix row
    (`*.example.com`, which covers every name below `example.com` and not `example.com` itself). `port` NULL means the
    scheme's default port (80 or 443), a number means that port only. `schemes` is `https` or `http,https` (plain
    http is an explicit choice). `active_allowed` is the separate permission for an active scan. `disabled_at` set: the
    row is kept and does not count. The application never resolves the host. Written only through
    `services/dast_scan_host_service.py`, which audits every change.
    """

    __tablename__ = 'n_dast_scan_host'

    id = db.Column(db.Integer, primary_key=True)
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=True)
    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.Integer, nullable=True)
    schemes = db.Column(db.String(16), nullable=False, default='https', server_default='https')
    active_allowed = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    note = db.Column(db.String(500), nullable=True)
    created_by_email = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    disabled_at = db.Column(db.DateTime, nullable=True)

    product_type = db.relationship('NativeProduct')

    @property
    def is_suffix(self) -> bool:
        return self.host.startswith('*.')

    @property
    def scheme_list(self) -> list:
        return [part for part in (self.schemes or '').split(',') if part]


# One row per (Product or installation, host, port): NULL product and NULL port count as a value (a NULLS NOT DISTINCT
# unique, written as an expression index so it also builds on PostgreSQL older than 15). Declared beside the class
# because it indexes expressions; the plain index is the one the foreign key's ON DELETE CASCADE reads.
db.Index('uq_n_dast_scan_host_scope', db.func.coalesce(NativeDastScanHost.product_type_id, 0), NativeDastScanHost.host,
         db.func.coalesce(NativeDastScanHost.port, 0), unique=True)
db.Index('idx_n_dast_scan_host_product_type', NativeDastScanHost.product_type_id)


class NativeDastLogin(db.Model):
    """DAST-20-D (migration 267): a scan login of a Product, the credential an authenticated DAST scan gets its bearer
    token with (internal plan DAST-20, section 3, option A; owner decision Q4 a).

    `host` is the one exact DNS name the login may be sent to (it must be on the Product's or the installation's DAST
    host list when the row is written): a definition keeps a login only for a target on that host, and the runner's
    replacer rule sends the token only to the target's own origin. `kind` is `client_credentials` (a scan client) or
    `password` (a scan user, resource-owner password grant through a public client). `token_url` is the https token
    endpoint (an allow-listed host or the installation's Keycloak host). The secret (the client secret or the user's
    password) is never in this row: it is the `system_setting` row `DAST_LOGIN_<id>_SECRET` (`is_secret`), named in
    `secret_setting_key`, read only at dispatch into the attempt's Kubernetes Secret. Written only through
    `services/dast_login_service.py`, which audits every change; pages show name, host, kind and client id only.
    """

    __tablename__ = 'n_dast_login'

    id = db.Column(db.Integer, primary_key=True)
    product_type_id = db.Column(db.Integer, db.ForeignKey('n_product_type.id', ondelete='CASCADE'), nullable=False)
    name = db.Column(db.String(64), nullable=False)
    host = db.Column(db.String(255), nullable=False)
    kind = db.Column(db.String(24), nullable=False)
    token_url = db.Column(db.String(2048), nullable=False)
    client_id = db.Column(db.String(255), nullable=False)
    username = db.Column(db.String(255), nullable=True)
    scope = db.Column(db.String(500), nullable=True)
    secret_setting_key = db.Column(db.String(160), nullable=True, unique=True)
    created_by_email = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_now)
    disabled_at = db.Column(db.DateTime, nullable=True)

    product_type = db.relationship('NativeProduct')


# One name per Product, whatever its letter case; the plain index is the one the ON DELETE CASCADE reads.
db.Index('uq_n_dast_login_name', NativeDastLogin.product_type_id, db.func.lower(NativeDastLogin.name), unique=True)
db.Index('idx_n_dast_login_product_type', NativeDastLogin.product_type_id)


class NativeNoFixAutoRA(db.Model):
    """Tracks findings eligible for automatic risk acceptance due to no fixed
    version being available in the package's registry (PyPI/npm/Maven/NuGet).
    One row per finding — lifecycle includes pending/checking, active,
    fix_available, ineligible/closed/superseded, check_failed and reopened."""

    __tablename__ = 'n_no_fix_auto_ra'
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id'), nullable=False, unique=True, index=True)
    risk_acceptance_id = db.Column(db.Integer, db.ForeignKey('n_risk_acceptance.id'), nullable=True, index=True)
    registry_profile_id = db.Column(db.Integer, db.ForeignKey('n_package_registry.id'), nullable=True, index=True)
    ecosystem = db.Column(db.String(20), nullable=False)          # 'pypi'|'npm'|'maven'|'nuget'
    package_name = db.Column(db.String(300), nullable=False)      # 'name' or maven 'group:artifact'
    installed_version = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(20), nullable=False, default='pending')
        # 'pending' | 'checking' | 'active' | 'fix_available' | 'ineligible' |
        # 'closed' | 'superseded' | 'check_failed' | 'no_ecosystem_match' |
        # 'reopened'
    first_checked_at = db.Column(db.DateTime, default=_now, nullable=False)
    last_checked_at = db.Column(db.DateTime, default=_now, nullable=False)
    last_check_error = db.Column(db.Text, nullable=True)
    reopened_at = db.Column(db.DateTime, nullable=True)
    reopened_version = db.Column(db.String(100), nullable=True)

    # What the last check actually ESTABLISHED, which is a different question
    # from "does the registry have something newer". See
    # services/no_fix_outcome.py: 'confirmed_no_fix' | 'confirmed_fix_available'
    # | 'newer_release_needs_review' | 'unknown' | 'check_failed'. NULL means
    # the row was decided before this distinction existed — legacy evidence,
    # never treated as a confirmed no-fix.
    outcome = db.Column(db.String(40), nullable=True)
    outcome_reason = db.Column(db.Text, nullable=True)
    # The advisory/registry provenance the decision rested on, as JSON.
    outcome_evidence = db.Column(db.Text, nullable=True)
    # How many bounded revalidation passes this legacy (NULL-outcome) row has
    # been through. Without a counter the backlog would be re-queried forever;
    # with one, a row that cannot be settled becomes a person's job instead.
    revalidation_passes = db.Column(db.Integer, nullable=False, default=0)

    # Lifecycle-15: attempt vs evidence separation. `last_checked_at` is the
    # last ATTEMPT (also advanced by failures); `last_success_at` is the last
    # time a check actually ESTABLISHED authoritative evidence. Evidence age —
    # the validity of an active acceptance — is judged against last_success_at,
    # never against the attempt time, or a registry outage would keep refreshing
    # a row whose acceptance rests on ever-staler evidence.
    last_success_at = db.Column(db.DateTime, nullable=True)
    # Scheduled due time for the next recheck. NULL means "due immediately"
    # (legacy rows and rows created before this column existed), which keeps
    # every pre-existing selector working unchanged.
    next_check_at = db.Column(db.DateTime, nullable=True, index=True)
    # Consecutive checks that did NOT establish evidence (unknown / failed).
    # Drives the configurable exponential retry backoff; reset by any
    # evidence-establishing check.
    failure_streak = db.Column(db.Integer, nullable=False, default=0)
    # Why a row was skipped as ineligible. Recorded so the decision is
    # inspectable and re-evaluable — a terminal-looking status here is a
    # decision made against then-current data, never an unchangeable verdict.
    skip_reason = db.Column(db.Text, nullable=True)
    # Bumped every time the package identity this row tracks is re-resolved
    # from the finding (name, ecosystem or installed version changed). A check
    # reads the identity, then spends seconds or minutes talking to a registry;
    # if the finding moves from 1.0 to 2.0 in that window, the answer coming
    # back is about a package nobody is asking about any more. The check
    # captures this value when it claims the row and re-asserts it in the write
    # that records its decision, so a verdict reached against superseded inputs
    # is discarded rather than applied.
    identity_version = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    # A digest of everything the last decision actually RESTED ON: the package
    # triple, the finding facts that decide eligibility (mitigation,
    # classification, the suppression flags, the CVE) and the registry source
    # that answered. Round 2 of review caught the narrower version of this —
    # comparing only the package triple answers "did the package change?", not
    # "do the inputs this decision was made against still stand?". A mitigation
    # edit flips eligibility without touching the triple, and a route change
    # moves the authority that answered while the name stays identical.
    decision_inputs = db.Column(db.Text, nullable=True)
    # NOFIX-REV-01-F1: the acceptance this row last had and no longer has (migration 255). `risk_acceptance_id` means
    # "the acceptance in force" and is cleared when the acceptance is retired; this keeps which one it was.
    retired_risk_acceptance_id = db.Column(db.Integer, db.ForeignKey('n_risk_acceptance.id'), nullable=True)
    # Set only when a person ended that acceptance (it is `expired`): the digest of the component (name and version)
    # it covered. While the finding still carries the same component the robot does not accept it again. NULL when
    # the robot retired it, which a later confirmed no-fix may replace.
    retired_component_digest = db.Column(db.String(16), nullable=True)

    finding = db.relationship('NativeFinding', back_populates='no_fix_auto_ra', uselist=False)
    risk_acceptance = db.relationship('NativeRiskAcceptance', foreign_keys=[risk_acceptance_id])
    registry_profile = db.relationship('NativePackageRegistry')


# ---------------------------------------------------------------------------
# Backward Compatibility Aliases (Phase 1 Hierarchy Rename)
# ---------------------------------------------------------------------------
NativeProductType = NativeProduct
class NativeAITokenBudget(db.Model):
    """One budget period for one scope, and what it has actually spent.

    A budget is a RESERVATION ledger, not a counter. A counter is read, compared
    in Python and then incremented — three steps two workers can interleave, so
    both see room and both spend it. Here the capacity test lives in the WHERE
    clause of the UPDATE that takes the capacity, so exactly one of them gets it.

    `reserved_tokens` is capacity taken but not yet accounted for; `spent_tokens`
    is what the provider actually reported. A call reserves an estimate, then
    reconciles to the real usage and hands back the difference. A call that
    fails hands the whole reservation back — otherwise the budget leaks on every
    error and locks itself out mid-day without anything having been spent.

    The counters that are not budget (`calls`, `cache_hits`, `cache_misses`,
    `needs_review`, `latency_ms_total`) live here too, on purpose: the metrics
    and the spend describe the same events, and keeping them in one row means
    they cannot disagree about how many calls there were.
    """

    __tablename__ = 'n_ai_token_budget'
    __table_args__ = (
        db.UniqueConstraint('scope', 'period', name='uq_ai_budget_scope_period'),
    )

    id = db.Column(db.Integer, primary_key=True)
    #: 'global' or 'project:<id>'. Both apply; a call must fit in each.
    scope = db.Column(db.String(60), nullable=False)
    #: The day this budget covers, in UTC.
    period = db.Column(db.Date, nullable=False)
    reserved_tokens = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    spent_tokens = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    calls = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    cache_hits = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    cache_misses = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    needs_review = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    latency_ms_total = db.Column(db.BigInteger, nullable=False, default=0, server_default='0')
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)


class NativeAIReviewCache(db.Model):
    """A cached provider answer, and the single-flight lease that produced it.

    The key must carry every dimension that can change the answer — the same
    lesson the registry routing generation taught in lifecycle 15. Model,
    prompt version, provider configuration and the exact evidence are obvious;
    the tenant/project scope is the one that matters most, because without it
    one project's evidence feeds another project's verdict.

    The lease columns make this row the single-flight lock as well as the
    cache: the first worker to claim the key calls the provider, and the others
    wait for it instead of making the same paid call. A leader that FAILS
    stores no answer — an error must not be cached and then replayed for the
    whole TTL, which would turn one provider hiccup into a TTL-long outage.
    """

    __tablename__ = 'n_ai_review_cache'

    id = db.Column(db.Integer, primary_key=True)
    cache_key = db.Column(db.String(64), nullable=False, unique=True, index=True)
    #: NULL while a leader is still working, or after a failed attempt.
    response_json = db.Column(db.Text, nullable=True)
    model_used = db.Column(db.String(200), nullable=True)
    scope = db.Column(db.String(60), nullable=True)
    created_at = db.Column(db.DateTime, default=_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=True, index=True)
    hit_count = db.Column(db.Integer, nullable=False, default=0, server_default='0')
    claim_owner = db.Column(db.String(80), nullable=True)
    claim_expires_at = db.Column(db.DateTime, nullable=True)


NativeProductTypeMember = NativeProductMember
NativeProductTypeTeam = NativeProductTeam
SLAProductTypeConfig = SLAProductConfig
NativeProductTypePrioritizationEngine = NativeProductPrioritizationEngine
NativeProductNameHistory = NativeProjectNameHistory


class NativeTaxonomy(db.Model):
    """Security standards and weakness taxonomies (OWASP Top 10, CWE, etc.).

    Stores reference metadata including standard, version, code, category name,
    contextual description, and official reference URLs.
    Accessed via TaxonomyService using in-memory caching for instant resolution.
    """

    __tablename__ = 'n_taxonomy'

    id = db.Column(db.Integer, primary_key=True)
    # No index=True on standard: `uq_taxonomy_std_ver_code` leads with it (migration 237).
    standard = db.Column(db.String(50), nullable=False)      # 'OWASP', 'CWE'
    version = db.Column(db.String(50), nullable=True, index=True)        # '2025', '2021', '2017'
    code = db.Column(db.String(50), nullable=False, index=True)          # 'A01', 'CWE-79', 'OWASP-A01:2025'
    name = db.Column(db.String(255), nullable=False)                     # 'Broken Access Control'
    description = db.Column(db.Text, nullable=True)                      # Contextual explanation / risk description
    reference_url = db.Column(db.String(500), nullable=True)             # Official documentation link
    created_at = db.Column(db.DateTime, default=_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now, nullable=False)

    __table_args__ = (
        db.UniqueConstraint('standard', 'version', 'code', name='uq_taxonomy_std_ver_code'),
    )


class NativeSlaOutcome(db.Model):
    """One SLA deadline's outcome, frozen the day after the deadline (MTQ-06).

    Computing a past period from today's finding fields let a later severity
    edit, SLA recalculation or false-positive decision rewrite a closed period.
    Once a deadline has passed its outcome is settled, so it is recorded once
    and past periods read it from here. ``source`` is ``reconstructed`` for
    deadlines that passed before freezing started: those were recorded from
    the finding's state on the first run, not on the deadline day.
    """
    __tablename__ = 'n_sla_outcome'
    __table_args__ = (db.UniqueConstraint('finding_id', 'deadline', name='uq_sla_outcome_finding_deadline'),)

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey('n_finding.id', ondelete='CASCADE'), nullable=False)
    deadline = db.Column(db.Date, nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False)
    project_id = db.Column(db.Integer, nullable=False, index=True)
    environment_id = db.Column(db.Integer, nullable=False)
    met = db.Column(db.Boolean, nullable=False)
    source = db.Column(db.String(20), nullable=False, default='frozen')
    frozen_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class NativeSlaOutcomeWatermark(db.Model):
    """Through which deadline day SLA outcomes are frozen. A single row.

    It advances in the same transaction as the rows it covers, so a failed run
    never makes a day look frozen. ``first_frozen_on`` is the first run's date:
    outcomes with earlier deadlines are ``reconstructed``.
    """
    __tablename__ = 'n_sla_outcome_watermark'

    id = db.Column(db.Integer, primary_key=True)
    frozen_through = db.Column(db.Date, nullable=False)
    first_frozen_on = db.Column(db.Date, nullable=False)
    updated_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc),
                           onupdate=lambda: datetime.now(timezone.utc))
