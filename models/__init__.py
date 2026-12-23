from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

from .dashboard import User, UserHint, SyncSnapshot, ProductSnapshot, ProductSnapshotWeeklyRollup, FindingClassification, ProjectMapping, Migration, ScanNotification, StaleNotification, SlaDigestNotification, ScheduledJobClaim, ScheduledJobRun, IssueLink, SystemSetting, AuditLog, AuditWriteFailure, AIReview, AIReviewJob, AutoRiskAcceptanceRule, ApiToken, ApiTokenScope, UploadRejection

from .native import (
    NativeProduct, NativeProject, NativeEngagement, NativeAppUser, NativeEnvironment,
    NativeScanTool, NativeTest, NativeTestImport, NativeFinding, NativeFindingObservation, NativeNote,
    NativeLifecycleOutbox, NativePendingNotificationImport,
    NativePendingNotificationDelivery,
    NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeRiskAcceptanceRevision,
    NativeFalsePositive, NativeFalsePositiveFinding,
    NativeReviewCase,
    NativeNotificationConfig, NativePendingNotification,
    NativeProjectNameHistory, NativeEngagementNameHistory, NativeEnvironmentNameHistory,
    NativeTeam, NativeTeamMember, NativeProductMember, NativeProjectMember,
    NativeProjectTeam, NativeProductTeam, NativeUserNotificationPref,
    NativeParserDefinition, NativeParserDefinitionRevision, NativeScanReport,
    NativeScanReportSchedule,
    NativePrioritizationEngine, NativeProductPrioritizationEngine, NativeProjectPrioritizationEngine,
    SLAInstanceConfig, SLAProductConfig, SLAProjectConfig, SLARiskConfig,
    NativeVulnIntel, NativeVulnIntelIngestLog, NativeAdvisoryIntel, NativeCveSourceRecord,
    NativeNoFixAutoRA, NativePackageRegistry, NativePackageRegistryBinding, NativePackageRegistryRoute,
    NativeIntegrationConnection, NativeDastRoute,
    NativeDastRouteMove, NativeDastRouteMoveItem, NativeIssueTrackerBinding
)

from .manual_scan import (
    ManualScanJob, ManualScanTask, ManualScanReport,
    ManualScanCredential, ManualScanActiveSlot, ManualScanLogArchive,
    ScanSchedule, ScanRunner,
)

from .retro import RetroRun, RetroRunItem

from .licence import LicenceProjectSlot, LicenceUsage

# Backwards compatibility aliases
NativeProductType = NativeProduct
NativeProductTypeMember = NativeProductMember
NativeProductTypeTeam = NativeProductTeam
NativeProductTypePrioritizationEngine = NativeProductPrioritizationEngine
NativeProductNameHistory = NativeProjectNameHistory
SLAProductTypeConfig = SLAProductConfig
