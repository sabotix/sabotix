"""Interface language: which locale a request renders in, and locale-aware formatting.

The selection chain (internal plan) is, in order:

1. The machine APIs (``API_BLUEPRINTS``/``API_ENDPOINTS``) always answer in English.
   A token call has no user, and a client must not see a response change language
   because an admin changed the default.
2. The signed-in user's own choice (``dashboard_user.locale``).
3. The admin's ``DEFAULT_LOCALE`` setting.
4. English.

``Accept-Language`` and cookies are deliberately not consulted: most browsers here
are set to English, so reading them would make the admin's default a no-op.

The one place the browser's language is read is the first-sign-in dialog (I18N-11,
``routes/locale_prompt.py``): ``suggest_locale()`` only *preselects* a language in a dialog
the user confirms, and nothing is stored until they press Save. It never takes part in
``select_locale()``, so a user who has not chosen still reads in the admin's default.
"""
import logging

from flask_babel import lazy_gettext, lazy_pgettext

logger = logging.getLogger(__name__)

SUPPORTED_LOCALES = ('en', 'tr')
FALLBACK_LOCALE = 'en'

# Endonyms: each language is named in itself, so they are never translated.
LOCALE_NAMES = {'en': 'English', 'tr': 'Türkçe'}

API_BLUEPRINTS = frozenset({'api', 'api_v2', 'api_v3'})
API_ENDPOINTS = frozenset({'manual_scans.submit_report'})


class ShownText:
    """Text with a value in it, translated each time it is turned into text (I18N-09): pass a function that calls
    `gettext('... %(x)s', x=...)`, so the msgid is extracted where it is written.

    Not a flask_babel lazy string: that one has `__html__`, so Jinja would print it unescaped (docs/i18n.md, "No
    parameters in a lazy string"). This one has none, so Jinja escapes its `str()` like any other text. The settings
    registry's labels with a value use it (`setting_registry._ShownLabel`), and so does text that says when a
    scheduled job runs (OPS-02 R15: the time comes from services/schedule.py).
    """

    __slots__ = ('_render',)

    def __init__(self, render):
        self._render = render

    def __str__(self):
        return self._render()

    def __repr__(self):
        return f'ShownText({self._render()!r})'


def normalize_locale(value) -> str | None:
    """'tr', 'TR', 'tr_TR', 'tr-TR' -> 'tr'. Anything unsupported or empty -> None."""
    if not value or not isinstance(value, str):
        return None
    code = value.strip().lower().replace('-', '_').split('_', 1)[0]
    return code if code in SUPPORTED_LOCALES else None


def suggest_locale(accept_languages) -> str | None:
    """The supported language the browser asks for first, or None (I18N-11). Used only to preselect the
    first-sign-in dialog, never by ``select_locale()``.

    `accept_languages` is ``request.accept_languages``: pairs of (tag, quality), best first. 'tr-TR' counts as 'tr';
    q=0 ("not acceptable") and '*' count for nothing, so 'de-DE' alone gives None.
    """
    try:
        for tag, quality in accept_languages or ():
            if quality and quality > 0:
                code = normalize_locale(tag)
                if code:
                    return code
    except Exception:
        logger.warning('suggest_locale: could not read Accept-Language', exc_info=True)
    return None


def default_locale() -> str:
    """The admin's DEFAULT_LOCALE, read from the per-request branding context.

    That dict is already cached and already invalidated by every settings save, so
    this costs no query. A cache entry written before this key existed (rolling
    deploy) has no 'default_locale', hence ``.get()``.
    """
    # Imported here: branding_service imports this module.
    from services.branding_service import BrandingService
    try:
        value = BrandingService.get_branding_context().get('default_locale')
    except Exception:
        logger.warning('default_locale: branding context unavailable, using %s', FALLBACK_LOCALE,
                       exc_info=True)
        return FALLBACK_LOCALE
    return normalize_locale(value) or FALLBACK_LOCALE


def group_emails_by_locale(emails) -> dict:
    """Recipients by the language each reads in: {locale: [email, …]} (I18N-07).

    One query: ``dashboard_user.email`` compared case-insensitively. An address with no
    user row, or a user with no ``locale``, reads in the admin's default. Groups come in
    the order their first recipient appears, and each keeps its recipients' order; empty
    and blank addresses are dropped, so an empty list gives ``{}``. A failed lookup puts
    everyone in the default group: a notification in the default language is better than
    none.
    """
    emails = [e.strip() for e in (emails or []) if isinstance(e, str) and e.strip()]
    if not emails:
        return {}
    chosen = {}
    try:
        from sqlalchemy import func
        from models import db
        from models.dashboard import User
        rows = (db.session.query(func.lower(User.email), User.locale)
                .filter(func.lower(User.email).in_({e.lower() for e in emails})).all())
        for email, locale in rows:
            normalized = normalize_locale(locale)
            if normalized and email not in chosen:
                chosen[email] = normalized
    except Exception:
        logger.warning('group_emails_by_locale: user languages unavailable, using the default for all',
                       exc_info=True)
        try:
            from models import db
            db.session.rollback()
        except Exception:
            pass
    fallback = default_locale()
    groups = {}
    for email in emails:
        groups.setdefault(chosen.get(email.lower(), fallback), []).append(email)
    return groups


def select_locale() -> str:
    """Flask-Babel ``locale_selector``. Never raises: a failure falls back to the default."""
    try:
        from flask import has_request_context, request
        if has_request_context():
            if request.blueprint in API_BLUEPRINTS or request.endpoint in API_ENDPOINTS:
                return FALLBACK_LOCALE
            from flask_login import current_user
            if current_user and getattr(current_user, 'is_authenticated', False):
                chosen = normalize_locale(getattr(current_user, 'locale', None))
                from services import demo_mode
                if demo_mode.is_shared_account(current_user):
                    from flask import session
                    chosen = normalize_locale(session.get(demo_mode.LOCALE_SESSION_KEY))
                if chosen:
                    return chosen
    except Exception:
        logger.warning('select_locale: could not read the user choice, using the default',
                       exc_info=True)
    return default_locale()


def _active_locale() -> str:
    try:
        from flask_babel import get_locale
        loc = get_locale()
        return str(loc) if loc else FALLBACK_LOCALE
    except Exception:
        return FALLBACK_LOCALE


def format_ldate(value, skeleton: str = 'yMMMd') -> str:
    """A date/datetime with month or day names, in the active locale.

    No ``tzinfo`` is passed on purpose: a naive value prints as the UTC wall clock
    it holds and an aware value keeps its own offset, exactly as ``strftime`` did.
    Flask-Babel's ``datetimeformat`` would convert to BABEL_DEFAULT_TIMEZONE and
    shift times already converted by ``|utc_to_ist``.
    """
    if value is None or value == '':
        return ''
    if isinstance(value, str):
        return value
    from datetime import date, datetime
    from babel import Locale
    from babel.dates import format_skeleton, match_skeleton
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime.combine(value, datetime.min.time())
    locale = Locale.parse(_active_locale())
    skeletons = locale.datetime_skeletons
    if skeleton in skeletons or match_skeleton(skeleton, skeletons):
        return format_skeleton(skeleton, value, locale=locale)
    # CLDR has no combined date+time skeletons ('yMMMdHm' is not one), so format
    # the two halves separately and join them with the locale's own pattern
    # (en "{1}, {0}" -> "Sep 27, 2026, 21:30", tr "{1} {0}" -> "27 Eyl 2026 21:30").
    date_part = ''.join(ch for ch in skeleton if ch not in _TIME_FIELDS)
    time_part = ''.join(ch for ch in skeleton if ch in _TIME_FIELDS)
    if not date_part or not time_part:
        raise ValueError(f'No CLDR skeleton matches {skeleton!r} for locale {locale}')
    joiner = locale.datetime_formats['medium']
    return (str(joiner)
            .replace('{1}', format_ldate(value, date_part))
            .replace('{0}', format_ldate(value, time_part)))


_TIME_FIELDS = frozenset('HhKkmsaBbjJ')


def upper_locale(text) -> str:
    """Upper-case with Turkish dotted/dotless i rules when the active locale is 'tr'."""
    if text is None:
        return ''
    text = str(text)
    if _active_locale() == 'tr':
        text = text.replace('i', 'İ').replace('ı', 'I')
    return text.upper()


# Display labels for values stored in the database. The key is the raw stored
# value, which stays untouched in value=, URLs, data-* and CSS classes; only the
# visible text goes through here (docs/i18n.md, "Stored values"). The English
# msgids match what the pages printed before, so the English view is unchanged.
ENUM_LABELS = {
    'issue_rule_mode': {'dry_run': lazy_gettext('Dry run'), 'live': lazy_gettext('Live')},
    'severity': {
        'Critical': lazy_gettext('Critical'),
        'High': lazy_gettext('High'),
        'Medium': lazy_gettext('Medium'),
        'Low': lazy_gettext('Low'),
        'Info': lazy_gettext('Info'),
    },
    'role': {
        'admin': lazy_gettext('Admin'),
        'sec_admin': lazy_gettext('Sec admin'),
        'po': lazy_gettext('PO'),
        'manager': lazy_gettext('Manager'),
        'user': lazy_gettext('User'),
        'deactivated': lazy_gettext('Deactivated'),
    },
    # Same English as routes/dashboard.RISK_LEVEL_LABELS; I18N-06 points that dict here.
    'risk_level': {
        'urgent': lazy_gettext('Urgent'),
        'needs_action': lazy_gettext('Needs Action'),
        'medium': lazy_gettext('Medium'),
        'low': lazy_gettext('Low'),
        'none': lazy_gettext('None'),
    },
    # License policy categories (n_finding.license_category; partials/components.html
    # assessment_summary). 'unknown' is what get_license_category returns for anything else.
    'license_category': {
        'forbidden': lazy_gettext('Forbidden'),
        'restricted': lazy_gettext('Restricted'),
        'reciprocal': lazy_gettext('Reciprocal'),
        'notice': lazy_gettext('Notice'),
        'permissive': lazy_gettext('Permissive'),
        'unencumbered': lazy_gettext('Unencumbered'),
        'unknown': lazy_gettext('Unknown'),
    },
    # LIC-01: the organisation's verdict on an open-source licence (n_oss_licence_policy.verdict). Not the product licence.
    'oss_licence_verdict': {
        'allow': lazy_pgettext('open-source licence verdict', 'Allow'),
        'review': lazy_pgettext('open-source licence verdict', 'Review'),
        'deny': lazy_pgettext('open-source licence verdict', 'Deny'),
    },
    # AIReview.verdict (secadmin_brief.html flagged reviews).
    'ai_verdict': {
        'confirmed': lazy_gettext('Confirmed'),
        'agree': lazy_gettext('Agree'),
        'flagged': lazy_gettext('Flagged'),
        'disagree': lazy_gettext('Disagree'),
        'pending': lazy_gettext('Pending'),
        'needs_review': lazy_gettext('Needs review'),
        'failed': lazy_gettext('Failed'),
    },
    # Scan coverage status (coverage_service; metrics_operations/metrics_posture).
    'coverage_status': {
        'current': lazy_gettext('Current'),
        'stale': lazy_gettext('Stale'),
        'partial': lazy_gettext('Partial'),
        'unverified': lazy_gettext('Unverified'),
        'failed': lazy_gettext('Failed'),
        'missing': lazy_gettext('Missing'),
        'not_applicable': lazy_gettext('Not applicable'),
    },
    # NativeReviewCase.status (review_queue.html).
    'review_case_status': {
        'open': lazy_gettext('Open'),
        'resolved': lazy_gettext('Resolved'),
        'dismissed': lazy_gettext('Dismissed'),
    },
    # Project/product access levels (partials/components.html access_level_badge).
    'access_level': {
        'viewer': lazy_gettext('Viewer'),
        'developer': lazy_gettext('Developer'),
        'maintainer': lazy_gettext('Maintainer'),
        'owner': lazy_gettext('Owner'),
    },
    # finding_state_service.describe_finding_state() keys (finding page state chip).
    'finding_state': {
        'false_positive': lazy_gettext('False positive'),
        'risk_accepted': lazy_gettext('Risk accepted'),
        'duplicate': lazy_gettext('Duplicate'),
        'out_of_scope': lazy_gettext('Out of scope'),
        # 'Fixed' is "Düzeltilen" as a metrics filter; as a finding's state it reads "Giderildi".
        'fixed': lazy_pgettext('finding state', 'Fixed'),
        'open': lazy_gettext('Open'),
        'closed': lazy_gettext('Closed'),
    },
    # ai_review_service.describe_ai_assessment() labels. The label itself is the
    # key: it also goes to the findings JSON export, which stays English.
    'ai_assessment': {
        'Manual review required': lazy_gettext('Manual review required'),
        'Confirmed valid': lazy_gettext('Confirmed valid'),
        'Likely false positive': lazy_gettext('Likely false positive'),
        'False positive confirmed': lazy_gettext('False positive confirmed'),
        'Not a false positive': lazy_gettext('Not a false positive'),
        'Not a false positive (kept)': lazy_gettext('Not a false positive (kept)'),
        'Risk acceptance upheld': lazy_gettext('Risk acceptance upheld'),
        'Risk acceptance rejected': lazy_gettext('Risk acceptance rejected'),
        'Risk acceptance disputed (kept)': lazy_gettext('Risk acceptance disputed (kept)'),
        'Justification supported': lazy_gettext('Justification supported'),
        'Justification disputed': lazy_gettext('Justification disputed'),
    },
    # AIReview.reason_code, the codes the review prompt allows
    # (ai_review_service, "Allowed reason codes"). The English is what the page
    # printed before: the code with '_' as spaces, title-cased.
    'ai_reason_code': {
        'tainted_flow_confirmed': lazy_gettext('Tainted Flow Confirmed'),
        'dangerous_construct_confirmed': lazy_gettext('Dangerous Construct Confirmed'),
        'effective_sanitizer': lazy_gettext('Effective Sanitizer'),
        'trusted_constant': lazy_gettext('Trusted Constant'),
        'framework_control_present': lazy_gettext('Framework Control Present'),
        'test_or_non_runtime_code': lazy_gettext('Test Or Non Runtime Code'),
        'runtime_unreachable': lazy_gettext('Runtime Unreachable'),
        'scanner_misattribution': lazy_gettext('Scanner Misattribution'),
        'insufficient_code_context': lazy_gettext('Insufficient Code Context'),
        'advisory_package_mismatch': lazy_gettext('Advisory Package Mismatch'),
        # CPE-02 part 9: offered only in a prompt that carries the CPE check's evidence.
        'cpe_match_refuted': lazy_gettext('CPE Match Refuted'),
        'version_not_affected': lazy_gettext('Version Not Affected'),
        'valid_affected_component': lazy_gettext('Valid Affected Component'),
        'insufficient_evidence': lazy_gettext('Insufficient Evidence'),
        'other': lazy_gettext('Other'),
    },
    # NativeProject.criticality (project settings; priority_service.CRITICALITY_SCORES). The English
    # is what the project pages printed: the value with '_' as spaces, title-cased.
    'criticality': {
        'none': lazy_gettext('None'),
        'very_low': lazy_gettext('Very Low'),
        'low': lazy_gettext('Low'),
        'medium': lazy_gettext('Medium'),
        'high': lazy_gettext('High'),
        'very_high': lazy_gettext('Very High'),
    },
    # NativeProject.data_classification. The regulated codes printed upper-case, the rest title-cased.
    'data_classification': {
        'public': lazy_gettext('Public'),
        'internal': lazy_gettext('Internal'),
        'confidential': lazy_gettext('Confidential'),
        # Its own context: the finding type 'Secret' is a leaked credential, not a classification level.
        'secret': lazy_pgettext('data classification', 'Secret'),
        'pii': 'PII',
        'phi': 'PHI',
        'pci': 'PCI',
        'pci_dss': 'PCI DSS',
    },
    # NativeEnvironment.status, printed raw before; the English stays the raw value. Short lower-case words get a
    # context, so they do not share one translation with the same word elsewhere.
    'environment_status': {
        'active': lazy_pgettext('environment status', 'active'),
        'completed': lazy_pgettext('environment status', 'completed'),
        'archived': lazy_pgettext('environment status', 'archived'),
    },
    # NativeTestImport.status (scan-completeness contract), printed raw before; 'format_invalid' reads as words.
    'import_status': {
        'ok': lazy_pgettext('import status', 'ok'),
        'format_invalid': lazy_pgettext('import status', 'invalid format'),
        'incomplete': lazy_pgettext('import status', 'incomplete'),
        'unknown': lazy_pgettext('import status', 'unknown'),
        # CIH-01: an `unknown` import of a BOM with no vulnerabilities array (see `import_status_key`).
        'inventory_only': lazy_pgettext('import status', 'inventory only'),
        'legacy': lazy_pgettext('import status', 'legacy'),
        # MS-RECEIPT-STATUS: the words a manual scan receipt's `scan_status` has besides `ok` and `incomplete`
        # (`manual_scan_callback_service.receipt_scan_status`): a stored SBOM, a status nobody could vouch for, and a
        # refused upload.
        'inventory': lazy_pgettext('import status', 'inventory only'),
        'unverified': lazy_pgettext('import status', 'unverified'),
        'rejected': lazy_pgettext('import status', 'rejected'),
    },
    # NativeTestImport.initiator_type other than a token, printed with '_' as spaces before.
    'initiator_type': {
        'human': lazy_pgettext('import initiator', 'human'),
        'system': lazy_pgettext('import initiator', 'system'),
        'anonymous': lazy_pgettext('import initiator', 'anonymous'),
    },
    # manual_scan_service job view 'trigger_source' (who started the scan).
    'scan_trigger': {
        'API': 'API',
        'Schedule': lazy_pgettext('scan trigger', 'Schedule'),
        'UI': 'UI',
    },
    # ManualScanTask.status on the scan detail page, printed with '_' as spaces before.
    'scan_task_status': {
        'pending': lazy_pgettext('scan task status', 'pending'),
        'running': lazy_pgettext('scan task status', 'running'),
        'importing': lazy_pgettext('scan task status', 'importing'),
        'succeeded': lazy_pgettext('scan task status', 'succeeded'),
        'failed': lazy_pgettext('scan task status', 'failed'),
        'timed_out': lazy_pgettext('scan task status', 'timed out'),
        'skipped': lazy_pgettext('scan task status', 'skipped'),
        'cancelled': lazy_pgettext('scan task status', 'cancelled'),
    },
    # ManualScanReport.status (a delivered report's intake), printed raw before.
    'scan_report_status': {
        'received': lazy_pgettext('scan report status', 'received'),
        'imported': lazy_pgettext('scan report status', 'imported'),
        'rejected': lazy_pgettext('scan report status', 'rejected'),
        'failed': lazy_pgettext('scan report status', 'failed'),
        # Manual scan 07-2: kept as an artifact, never imported (the build sandbox's account of its modules).
        'stored': lazy_pgettext('scan report status', 'stored'),
    },
    # Manual scan 07-2: a module's status in the build sandbox's `resolve.json` (scan_diagnostics_service).
    'build_module_status': {
        'resolved': lazy_pgettext('build module status', 'resolved'),
        'failed': lazy_pgettext('build module status', 'failed'),
        'timed_out': lazy_pgettext('build module status', 'timed out'),
        'refused': lazy_pgettext('build module status', 'refused'),
    },
    # NativeScanReport.status (RPT-01): a generated PDF report in the queue. Not the group above, which is a delivered
    # manual-scan result.
    'generated_report_status': {
        'queued': lazy_pgettext('generated report status', 'Queued'),
        'running': lazy_pgettext('generated report status', 'Generating'),
        'ready': lazy_pgettext('generated report status', 'Ready'),
        'failed': lazy_pgettext('generated report status', 'Failed'),
        # RPT-04: a scheduled report whose data did not change since the previous one; no PDF was drawn.
        'unchanged': lazy_pgettext('generated report status', 'Unchanged'),
    },
    # NativeScanReport.format (RPT-02): the kind of file a generated report is.
    'generated_report_format': {
        'pdf': lazy_pgettext('generated report format', 'PDF'),
        'docx': lazy_pgettext('generated report format', 'Word (DOCX)'),
        'csv': lazy_pgettext('generated report format', 'CSV (finding list)'),
        'zip': lazy_pgettext('generated report format', 'ZIP (evidence pack)'),
    },
    # NativeTeamMember.role, printed capitalized before.
    'team_role': {
        'member': lazy_gettext('Member'),
        'owner': lazy_gettext('Owner'),
    },
    # The 'role' of an e-mail recipient (notification_service/analytics recipient lists). The key is the raw value
    # the services build and compare; the e-mail shows it through this kind, in the recipient's language.
    'recipient_role': {
        'Product Manager': lazy_pgettext('email recipient role', 'Product Manager'),
        'Technical Contact': lazy_pgettext('email recipient role', 'Technical Contact'),
        'Product Manager & Technical Contact': lazy_pgettext('email recipient role',
                                                             'Product Manager & Technical Contact'),
        'Extra Recipient': lazy_pgettext('email recipient role', 'Extra Recipient'),
        'Product Owner': lazy_pgettext('email recipient role', 'Product Owner'),
        'Product Maintainer': lazy_pgettext('email recipient role', 'Product Maintainer'),
        'Product Developer': lazy_pgettext('email recipient role', 'Product Developer'),
        'Product Viewer': lazy_pgettext('email recipient role', 'Product Viewer'),
    },
    # ScanSchedule.cadence.
    'scan_cadence': {
        'daily': lazy_gettext('Daily'),
        'weekly': lazy_gettext('Weekly'),
    },
    # NativeScanReportSchedule.cadence (RPT-04).
    'report_cadence': {
        'weekly': lazy_gettext('Weekly'),
        'monthly': lazy_gettext('Monthly'),
    },
    # NativeFinding.verified_source (verification_service.SOURCE_*). The English
    # is the raw value, as "Verified (import)" printed it.
    'verification_source': {
        'human': lazy_gettext('human'),
        'ci': lazy_gettext('ci'),
        'import': lazy_gettext('import'),
        'legacy': lazy_gettext('legacy'),
        'scanner': lazy_gettext('scanner'),
    },
    # NativeProject.dedup_scope (config/products.html), printed raw before; the stored value 'product' reads "project" (the UI term).
    'dedup_scope': {
        'environment': lazy_gettext('environment'),
        'product': lazy_gettext('project'),
    },
    # AutoRiskAcceptanceRule.target_type (config/rules.html), printed capitalized before.
    'auto_ra_scope': {
        'global': lazy_gettext('Global'),
        'product': lazy_gettext('Product'),
        'project': lazy_gettext('Project'),
    },
    # AuditLog.actor_type and NativeTestImport.initiator_type on the audit page (utils/audit ACTOR_*), printed with
    # '_' as a space before. I18N-04's 'initiator_type' has no api_token; this kind keeps the audit page's own set.
    'audit_actor_type': {
        'human': lazy_gettext('human'),
        'api_token': lazy_gettext('api token'),
        'system': lazy_gettext('system'),
        'anonymous': lazy_gettext('anonymous'),
    },
    # FindingsService.SOURCE_TYPES, the finding's classification. 'OS' and 'Package' are the project page filter's
    # words; the short nouns that mean something else elsewhere get a context (I18N-09).
    'source_type': {
        'os': lazy_gettext('OS'),
        'package': lazy_gettext('Package'),
        'sast': 'SAST',
        'dast': 'DAST',
        'secret': lazy_pgettext('finding source type', 'Secret'),
        'license': lazy_pgettext('finding source type', 'License'),
    },
    # CIGEN-03, the integration wizard and its documentation pages. `scanner_category` is n_scan_tool.category, plus
    # 'other' for SARIF and the scanners an admin added; `scanner_closing` is scanner_catalog_service.closing_capability;
    # `ci_mode` is ci_recipes.FULL / UPLOAD as a scanner list shows it; `ci_status` is ci_targets.CiTarget.status.
    'scanner_category': {
        'sca': lazy_gettext('Dependencies and images'),
        'sast': lazy_gettext('Code'),
        'dast': lazy_gettext('Running applications'),
        'secret': lazy_gettext('Secrets'),
        'iac': lazy_gettext('Infrastructure as code'),
        'license': lazy_gettext('Licenses'),
        'other': lazy_gettext('Other'),
    },
    'scanner_closing': {
        'closes': lazy_gettext('Closes findings'),
        'closes_unless_empty': lazy_gettext('Closes only with findings'),
        'never': lazy_gettext('Never closes findings'),
    },
    'ci_mode': {
        'full': lazy_gettext('Runs the scanner'),
        'upload': lazy_gettext('Upload only'),
    },
    'ci_status': {
        'recommended': lazy_gettext('Recommended'),
        'verified': lazy_gettext('Verified in a real CI'),
        'untried': lazy_gettext('Not tried in a real CI yet'),
    },
}


def enum_label(value, kind: str, default=None):
    """The translated label for a stored value.

    Matching is case-insensitive ('critical' and 'Critical' are the same severity).
    An unknown kind or value returns ``default`` when one is given, else the value
    unchanged, so a new stored value shows up raw rather than disappearing.
    """
    if value is None:
        return '' if default is None else default
    labels = ENUM_LABELS.get(kind) or {}
    label = labels.get(value)
    if label is None and isinstance(value, str):
        folded = value.strip().lower()
        label = next((v for k, v in labels.items() if k.lower() == folded), None)
    if label is not None:
        return str(label)
    return value if default is None else default


def import_status_key(status, scan_metadata=None):
    """The `import_status` label key to print for an import: `inventory_only` for an `unknown` import whose stored scan
    metadata carries the parser's marker (a BOM with no `vulnerabilities` array), else the status itself. Display only:
    the stored status stays `unknown` and no rule reads the marker."""
    from services.parsers.scan_meta import INVENTORY_ONLY
    if status == 'unknown' and isinstance(scan_metadata, dict) and scan_metadata.get(INVENTORY_ONLY) is True:
        return INVENTORY_ONLY
    return status


def verification_label(verification) -> str:
    """The finding page's verification text, from `verification_service.verification_state()`.

    That dict's own 'label' stays English: the API returns the same dict. This
    rebuilds the same sentence in the active locale from its raw fields.
    """
    from flask_babel import gettext
    from services.verification_service import FRESH, NOT_VERIFIED, STALE, UNKNOWN
    if not verification:
        return ''
    state = verification.get('freshness')
    source = verification.get('source')
    shown = enum_label(str(source), 'verification_source')
    if state == NOT_VERIFIED:
        return gettext('Not verified')
    if state == UNKNOWN:
        return gettext('Verified — provenance unknown')
    if state == STALE:
        return gettext('Verified (%(source)s) — evidence has changed since', source=shown)
    if state == FRESH:
        return gettext('Verified (%(source)s)', source=shown)
    return verification.get('label') or ''


_SLA_DAYS_RE = None


def sla_label(text) -> str:
    """Display text for an SLA status string built in English by the server.

    `utils.helpers.calculate_sla_status()` and `FindingsService` write the
    status as English text ("56d overdue", "Expiring today"), and templates
    test that text ('overdue' in status). The text stays as it is; only what
    the reader sees is translated here. Anything unrecognised is shown as is.
    """
    global _SLA_DAYS_RE
    import re
    from flask_babel import gettext, ngettext
    if text is None:
        return ''
    raw = str(text)
    if _SLA_DAYS_RE is None:
        _SLA_DAYS_RE = re.compile(r'^(\d+)d (overdue|left)$')
    m = _SLA_DAYS_RE.match(raw)
    if m:
        days = int(m.group(1))
        if m.group(2) == 'overdue':
            return ngettext('%(num)sd overdue', '%(num)sd overdue', days)
        return ngettext('%(num)sd left', '%(num)sd left', days)
    fixed = {
        'Expiring today': gettext('Expiring today'),
        'SLA disabled': gettext('SLA disabled'),
        'SLA unknown': gettext('SLA unknown'),
        'No SLA deadline': gettext('No SLA deadline'),
        'Compliant': gettext('Compliant'),
        'Breached': gettext('Breached'),
        'N/A': gettext('N/A'),
    }
    return fixed.get(raw, raw)


def js_messages() -> dict:
    """The messages static/js/secops.js and charts.js show, in the active locale: key -> text (I18N-06).

    Called per request from base.html (`#i18nMessages`), never at import time, so each page carries its viewer's
    language. The texts are left unformatted: `%(name)s` placeholders are filled in the browser by SecOps.t, which
    also picks `key_one`/`key_other` by count. The translations object is used directly because Flask-Babel's
    ngettext always %-formats, and these placeholders are the browser's.
    """
    from flask_babel import get_translations
    t = get_translations()
    return {
        'severity.critical': t.gettext('Critical'),
        'severity.high': t.gettext('High'),
        'severity.medium': t.gettext('Medium'),
        'severity.low': t.gettext('Low'),
        'search.finding': t.gettext('Finding'),
        'theme.to_dark': t.gettext('Switch to dark theme'),
        'theme.to_light': t.gettext('Switch to light theme'),
        'search.no_results': t.gettext('No results found.'),
        'search.start_typing': t.gettext('Start typing to search…'),
        'search.searching': t.gettext('Searching…'),
        'search.failed': t.gettext('Search failed. Please try again.'),
        'search.badge_cve_page': t.gettext('CVE page'),
        'search.quick_navigation': t.gettext('Quick Navigation'),
        'search.metrics_posture': t.gettext('Metrics: Security posture'),
        'search.badge_page': t.gettext('Page'),
        'search.products': t.gettext('Products'),
        'search.badge_product': t.gettext('Product'),
        'search.projects': t.gettext('Projects'),
        'search.badge_project': t.gettext('Project'),
        'search.people': t.gettext('People'),
        'search.badge_developer': t.gettext('Developer'),
        'search.findings': t.gettext('Findings'),
        'search.vulnerability': t.gettext('Vulnerability'),
        'search.packages': t.gettext('Packages'),
        'search.runtimes': t.gettext('Runtimes'),
        'search.environments_one': t.ngettext('%(n)s environment', '%(n)s environments', 1),
        'search.environments_other': t.ngettext('%(n)s environment', '%(n)s environments', 2),
        'search.components_for': t.gettext('Search components for %(q)s'),
        'severity.info': t.gettext('Info'),
        'activity.no_breaches': t.gettext('No active SLA breaches!'),
        'activity.no_approvals': t.gettext('No pending risk acceptance approvals.'),
        'activity.pending_approval': t.gettext('Pending Approval'),
        'activity.by': t.gettext('By: %(name)s'),
        'activity.user': t.gettext('User'),
        'activity.no_scans': t.gettext('No recent scan activity recorded.'),
        'activity.total': t.gettext('Total:'),
        'activity.new': t.gettext('New:'),
        'bulk.mark_fp': t.gettext('Mark as False Positive'),
        'bulk.request_ra': t.gettext('Request Risk Acceptance'),
        'bulk.need_note': t.gettext('Please provide a justification note.'),
        'bulk.need_expiry': t.gettext('Please pick an Expiration Date, or check Permanent to accept this risk indefinitely.'),
        'bulk.need_project_path': t.gettext('Please provide a Project Path.'),
        'bulk.confirm_issues_in_one': t.ngettext("Are you sure you want to create %(n)s issue in '%(path)s'?", "Are you sure you want to create %(n)s issues in '%(path)s'?", 1),
        'bulk.confirm_issues_in_other': t.ngettext("Are you sure you want to create %(n)s issue in '%(path)s'?", "Are you sure you want to create %(n)s issues in '%(path)s'?", 2),
        'bulk.confirm_issues_one': t.ngettext('Create a GitLab issue for %(n)s finding?', 'Create GitLab issues for %(n)s findings?', 1),
        'bulk.confirm_issues_other': t.ngettext('Create a GitLab issue for %(n)s finding?', 'Create GitLab issues for %(n)s findings?', 2),
        'bulk.confirm_apply_one': t.ngettext("Apply '%(action)s' to %(n)s finding?", "Apply '%(action)s' to %(n)s findings?", 1),
        'bulk.confirm_apply_other': t.ngettext("Apply '%(action)s' to %(n)s finding?", "Apply '%(action)s' to %(n)s findings?", 2),
        'bulk.submit_error': t.gettext('Error submitting bulk action: %(error)s'),
        'picker.selected_one': t.ngettext('%(n)s selected', '%(n)s selected', 1),
        'picker.selected_other': t.ngettext('%(n)s selected', '%(n)s selected', 2),
        'expand.show_less': t.gettext('Show less'),
        'expand.show_all': t.gettext('Show all'),
        'expand.show_more': t.gettext('Show more'),
        'expand.notes_expanded': t.gettext('Scrolls inside the card — the rest of the page stays put'),
        'expand.notes_collapsed': t.gettext('Collapsed so Notes & Activity stays in reach'),
        'expand.description_expanded': t.gettext('Full description displayed'),
        'expand.description_collapsed': t.gettext('Collapsed so technical context & remediation stay in reach'),
        'changelog.load_failed': t.gettext('Failed to load changelog.'),
        'changelog.open_page': t.gettext('Open Changelog Page'),
        'panel.load_failed': t.gettext('Could not load this panel.'),
        'panel.open_full_page': t.gettext('Open the full page instead.'),
        # SCAN-DETAIL-01: static/js/scan_detail.js (the scan page's rail, stream and header). Durations and times are
        # formatted in the browser from numbers; the stage names and the status label come from the server.
        'scan.live.state_queued': t.gettext('Waiting'),
        'scan.live.state_running': t.gettext('Running'),
        'scan.live.state_succeeded': t.gettext('Succeeded'),
        'scan.live.state_failed': t.gettext('Failed'),
        'scan.live.state_stopped': t.gettext('Stopped'),
        'scan.live.state_skipped': t.gettext('Skipped'),
        'scan.live.rail_label': t.gettext('%(stage)s: %(state)s'),
        'scan.live.started_at': t.gettext('Started %(time)s'),
        'scan.live.stopped_by': t.gettext('Stopped at %(time)s by %(who)s'),
        'scan.live.stopped_at': t.gettext('Stopped at %(time)s'),
        'scan.live.timed_out_at': t.gettext('Timed out at %(time)s'),
        'scan.live.delivered': t.gettext('Delivered'),
        'scan.live.new_closed': t.gettext('%(new)s new, %(closed)s closed'),
        'scan.live.inventory_only': t.pgettext('import status', 'inventory only'),
        'scan.live.import_link': t.gettext('Import #%(id)s'),
        'scan.live.exit_code': t.gettext('exit %(code)s'),
        'scan.live.finished_in': t.gettext('finished in %(time)s'),
        'scan.live.duration_h': t.gettext('%(h)s h %(m)s m'),
        'scan.live.duration_m': t.gettext('%(m)s m %(s)s s'),
        'scan.live.duration_s': t.gettext('%(s)s s'),
        'scan.live.only_stage': t.gettext('Only this stage'),
        'scan.live.only_stage_for': t.gettext('Show only %(stage)s'),
        'scan.live.stopped_reason': t.gettext('%(text)s (%(reason)s)'),
        'scan.live.all_stages': t.gettext('All stages'),
        'scan.live.showing_only': t.gettext('Showing %(stage)s only'),
        'scan.live.new_lines_one': t.ngettext('%(n)s new line', '%(n)s new lines', 1),
        'scan.live.new_lines_other': t.ngettext('%(n)s new line', '%(n)s new lines', 2),
        'scan.live.stage_started_follow': t.gettext('%(stage)s started: follow it'),
        'scan.live.paused': t.gettext('Paused'),
        'scan.live.copied_one': t.ngettext('Copied %(n)s line.', 'Copied %(n)s lines.', 1),
        'scan.live.copied_other': t.ngettext('Copied %(n)s line.', 'Copied %(n)s lines.', 2),
        'scan.live.copy_failed': t.gettext('Copy is not available in this browser.'),
        'scan.live.matches_one': t.ngettext('%(n)s matching line', '%(n)s matching lines', 1),
        'scan.live.matches_other': t.ngettext('%(n)s matching line', '%(n)s matching lines', 2),
        'scan.live.no_match': t.gettext('No match'),
        'scan.live.updates_every': t.gettext('Updates every %(s)s s while this page is visible.'),
        'scan.live.updates_stopped': t.gettext('Updates have stopped.'),
        'scan.live.session_required': t.gettext('Your session has ended. Sign in again, then reload this page.'),
        'scan.live.update_failed': t.gettext('Could not refresh. Trying again shortly.'),
        'scan.live.earlier_in_download': t.gettext('Earlier lines of this stage are in Download.'),
        'scan.live.no_lines': t.gettext('No log lines yet.'),
        'scan.live.loading': t.gettext('Loading runner log…'),
        'scan.live.outcome_delivered': t.gettext('Delivered: %(scanners)s'),
        'scan.live.outcome_nothing': t.gettext('Nothing delivered yet'),
        'scan.live.outcome_findings_one': t.ngettext('%(n)s new finding', '%(n)s new findings', 1),
        'scan.live.outcome_findings_other': t.ngettext('%(n)s new finding', '%(n)s new findings', 2),
        'scan.live.outcome_failed': t.gettext('Failed: %(scanners)s'),
        'scan.live.outcome_running': t.gettext('%(stage)s running'),
        'scan.live.outcome_elapsed': t.gettext('Running for %(time)s'),
        'scan.live.outcome_took': t.gettext('Took %(time)s'),
        'scan.live.announce_done': t.gettext('%(stage)s finished in %(time)s.'),
        'scan.live.announce_started': t.gettext('%(stage)s started.'),
        'scan.live.announce_failed': t.gettext('%(stage)s failed: %(reason)s'),
        'scan.live.announce_failed_plain': t.gettext('%(stage)s failed.'),
        'scan.live.announce_stopped': t.gettext('%(stage)s was stopped.'),
        'scan.live.announce_ended': t.gettext('Scan ended: %(status)s.'),
        'scan.live.announce_cancelled': t.gettext('Scan cancelled by %(who)s.'),
        'settings.unsaved_one': t.ngettext('%(n)s unsaved change', '%(n)s unsaved changes', 1),
        'settings.unsaved_other': t.ngettext('%(n)s unsaved change', '%(n)s unsaved changes', 2),
        'settings.unsaved_in': t.gettext('In: %(tabs)s'),
        'settings.testing': t.gettext('Testing...'),
        'settings.connecting': t.gettext('Connecting...'),
        'settings.connected': t.gettext('Connected.'),
        'settings.error': t.gettext('Error'),
        'settings.connectivity_error': t.gettext('Connectivity Error'),
        'picker.remove': t.gettext('Remove'),
        'integration.copied': t.gettext('Copied.'),
        'integration.copy_unavailable': t.gettext('Copy is not available here; the text is selected.'),
        'flow.new': t.pgettext('flow chart', 'New'),
        'flow.reopened': t.pgettext('flow chart', 'Reopened'),
        'flow.onboarding': t.pgettext('flow chart', 'Onboarding'),
        'flow.technical_fixes': t.pgettext('flow chart', 'Technical fixes'),
        'flow.risk_accepted': t.pgettext('flow chart', 'Risk accepted'),
        'flow.false_positive': t.pgettext('flow chart', 'False positive'),
        'flow.retired_streams': t.pgettext('flow chart', 'Retired streams'),
    }
