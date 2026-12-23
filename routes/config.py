from flask import Blueprint, render_template, request, flash, redirect, url_for, jsonify, current_app, abort, make_response
from flask_login import login_required, current_user
from flask_babel import gettext, lazy_gettext, ngettext
from models import db, ProjectMapping, User, NativeAppUser
from models.dashboard import AuditLog
from functools import wraps
from urllib.parse import urlparse
from utils.audit import log_action, human_actor, commit_audited_transaction
from utils.content_disposition import content_disposition
from utils.safe_redirect import safe_local_path, safe_referrer
from utils.helpers import ascii_int, finite_float, parse_form_date
from utils.safe_links import repository_address
from utils.errors import AdminInputError, describe_connection_failure, internal_error_flash, log_internal_error, N_
from utils.roles import ADMIN, is_read_only, reads_everything, role_of
from services.access_service import is_deactivated
from services.environment_values import ENVIRONMENT_STATUSES, ENVIRONMENT_TYPES, checked_type_and_status
from services.report_service import ReportService
from services import demo_mode, product_identity, product_service
import logging
import re
import uuid
from services.settings_service import (SECRET_UNREADABLE, carries_sealed_marker, parse_bool, sealed_marker_message,
                                       secret_unreadable_message, stored_state)
from services.last_owner_guard import product_would_lose_last_owner, project_would_lose_last_owner
from services.outbound_registry import network_notes
from services.advisory_intel_sources import feed_only

config_bp = Blueprint('config', __name__)
logger = logging.getLogger(__name__)


def _commit_decision_audit(action, **details):
    """Persist this form's decision and audit row, rolling both back on failure."""
    return commit_audited_transaction(
        action, session=db.session, stage=log_action, actor=human_actor(current_user), **details)


def _commit_deletion_audit(action, **details):
    """Deletion and its last reference to removed records must commit together."""
    from utils.audit import commit_audited_transaction
    # Pass the module's imported stage function explicitly. Besides keeping the
    # transaction boundary obvious, this preserves the route-level fault
    # injection seam used by deletion rollback tests.
    return commit_audited_transaction(
        action, session=db.session, stage=log_action, **details)

def _is_safe_url(url):
    """Validate URL to prevent SSRF attacks. Only allows http/https to non-internal hosts."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return False
        hostname = (parsed.hostname or '').lower().rstrip('.')
        if not hostname:
            return False
        # Block common internal/metadata endpoints
        blocked = ['169.254.169.254', 'metadata.google.internal', '127.0.0.1', 
                   'localhost', '0.0.0.0', '[::1]', '::1']
        if hostname in blocked:
            return False
        # Block private IP ranges (basic check)
        if hostname.startswith('10.') or hostname.startswith('192.168.'):
            return False
        parts = hostname.split('.')
        if len(parts) == 4 and parts[0] == '172':
            try:
                second = int(parts[1])
                if 16 <= second <= 31:
                    return False
            except ValueError:
                pass
        return True
    except Exception:
        return False


_EMAIL_RE = re.compile(r'^[^@\s,]+@[^@\s,]+\.[^@\s,]+$')


def _validated_notification_form(form):
    """Validate notification settings before mutating the ORM object."""
    threshold = form.get('threshold_severity', 'info').strip().lower()
    if threshold not in {'info', 'low', 'medium', 'high', 'critical'}:
        return None, gettext('Invalid minimum severity.')

    extras_raw = form.get('extra_recipients', '').strip()
    extras = [item.strip() for item in extras_raw.split(',') if item.strip()]
    if len(extras) > 50 or any(len(item) > 254 or not _EMAIL_RE.fullmatch(item) for item in extras):
        return None, gettext('Extra recipients must be a comma-separated list of valid email addresses (maximum 50).')

    from services.chat_notification_service import webhook_address_refusal
    webhooks = {}
    for field, label in (
        ('slack_webhook_url', lazy_gettext('Slack webhook URL')),
        ('teams_webhook_url', lazy_gettext('Teams webhook URL')),
    ):
        value = form.get(field, '').strip()
        # CHAT-WEBHOOK-SSRF: a maintainer sets these; the old literal checks stay, and the host check (any IP form,
        # what the name resolves to) runs as well. The post checks the address again and follows no redirect.
        if value and (len(value) > 500 or not value.startswith('https://') or not _is_safe_url(value)
                      or webhook_address_refusal(value)):
            return None, gettext('%(label)s must be a valid public HTTPS URL.', label=label)
        webhooks[field] = value or None

    return {
        'scan_notifications_enabled': form.get('scan_notifications_enabled') == '1',
        'stale_alerts_enabled': form.get('stale_scan_notifications_enabled') == '1',
        'threshold_severity': threshold,
        'extra_recipients': extras,
        'slack_webhook_url': webhooks['slack_webhook_url'],
        'teams_webhook_url': webhooks['teams_webhook_url'],
        'channels_enabled': form.get('channels_enabled') == '1',
    }, None

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash(gettext('You do not have permission to access this page.'), "danger")
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated_function

def config_viewer_required(f):
    """Allow access for admin/sec_admin -- global config pages (Users,
    Settings, Parsers, SLA defaults, Audit Log), not scoped to any single
    product. See ownership()/update_ownership() for the product-scoped
    'owner of that specific product' variant, which doesn't use this."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role not in ('admin', 'sec_admin'):
            flash(gettext('You do not have permission to access this page.'), "danger")
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated_function

def settings_reader_required(f):
    """KC-03 (user decision S1 c): the settings pages open for admin, sec_admin and the read-only manager role. A
    manager sees them as sec_admin sees a category it may not change: every field read-only, secrets masked. Every
    write stays where it was (`admin_required`, `security_config_required`, the per-key checks of the saves), and the
    central guard (services/read_only_guard.py) refuses a manager's POST before any of them."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not reads_everything(current_user):
            flash(gettext('You do not have permission to access this page.'), "danger")
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated_function

def security_config_required(f):
    """Security-governance configuration: prioritization engine, vuln intel,
    parsers, SLA policy, asset discovery. sec_admin owns this territory just
    as much as admin does — unlike system/identity administration (mail,
    Keycloak, user role grants), which stays admin_required."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role not in ('admin', 'sec_admin'):
            flash(gettext('You do not have permission to access this page.'), "danger")
            return redirect(url_for('dashboard.index'))
        return f(*args, **kwargs)
    return decorated_function

# Settings categories that are security-tooling configuration (AI review
# validation, SIEM forwarding, issue-tracker credentials used for vuln
# remediation workflows) rather than core system/identity administration
# (auth provider secrets, SMTP credentials, general app behavior). sec_admin
# may view and save within these; everything else stays admin-only.
SEC_ADMIN_SETTINGS_CATEGORIES = {'ai-review', 'siem', 'scans', 'advisory'}

#: Sections whose settings moved elsewhere: (category, section) -> (target category, note). The old place says where.
SETTINGS_MOVED_NOTES = {
    ('ai-review', 'False Positive Automation'): (
        'advisory', lazy_gettext('The advisory content check and its automatic false positives are on the '
                                 'Advisory tab.')),
}

# (Key, Description, Category, Sub-Category) — the full settings registry.
# Extracted to module level so both the settings page and the save/reveal
# endpoints below can look up which category a key belongs to, which is what
# makes the sec_admin category restriction on save/reveal actually enforceable
# server-side (the form only shows one category's fields, but nothing stops a
# crafted POST from including keys from other categories).
SETTINGS_META = [
    # Authentication
    ('KEYCLOAK_URL', lazy_gettext('Keycloak Server URL'), 'authentication', 'Keycloak'),
    ('KEYCLOAK_REALM', lazy_gettext('Keycloak Realm Name'), 'authentication', 'Keycloak'),
    ('KEYCLOAK_CLIENT_ID', lazy_gettext('Keycloak Client ID'), 'authentication', 'Keycloak'),
    ('KEYCLOAK_CLIENT_SECRET', lazy_gettext('Keycloak Client Secret'), 'authentication', 'Keycloak'),

    # The legacy GitLab, GitHub, Jira and Azure DevOps credentials left this list with the SCM Integration tab
    # (INTG-SCM-TAB-RETIRE-01 part D): they are read and cleared on Integrations > Connections, Legacy settings.

    # Mail
    ('MAIL_SERVER', lazy_gettext('SMTP Server'), 'mail', 'Server Settings'),
    ('MAIL_PORT', lazy_gettext('SMTP Port'), 'mail', 'Server Settings'),
    ('MAIL_USERNAME', lazy_gettext('SMTP Username'), 'mail', 'Server Settings'),
    ('MAIL_PASSWORD', lazy_gettext('SMTP Password'), 'mail', 'Server Settings'),
    ('MAIL_USE_TLS', lazy_gettext('Use TLS (true/false)'), 'mail', 'Server Settings'),

    ('MANAGER_REPORT_RECIPIENTS', lazy_gettext('Weekly Report Recipients (Comma-separated emails)'), 'mail', 'Weekly Reports'),
    ('ENABLE_DEV_REPORTS', lazy_gettext('Enable Weekly Developer Reports'), 'mail', 'Weekly Reports'),

    # Application
    ('DASHBOARD_URL', lazy_gettext('Public Application URL (e.g. https://secops.example.com)'), 'application', 'General'),
    ('EXCLUDED_TYPES', lazy_gettext('Excluded Products (Comma-separated — also disables scan intake)'), 'application', 'Filters'),
    ('INCLUDED_PROJECTS', lazy_gettext('Included Project Exceptions (Comma-separated — overrides product exclusion for views & scans)'), 'application', 'Filters'),
    ('APP_MODE', lazy_gettext('Application Mode (production/development)'), 'application', 'General'),
    ('DEFAULT_LOCALE', lazy_gettext('Default interface language for users who have not chosen one'), 'application', 'General'),
    ('HINTS_ENABLED', lazy_gettext('Show page hints to users (off hides them for everyone, whatever each user chose)'),
     'application', 'Hints'),
    ('HINTS_DEFAULT_FREQUENCY', lazy_gettext('How often a user who has not chosen sees a hint'), 'application', 'Hints'),

    ('MANUAL_SCAN_ENABLED',
     lazy_gettext('Enable UI/API scan enqueue and dispatch (disabled by default)'),
     'scans', 'General'),
    ('MANUAL_SCAN_CALLBACK_BASE_URL',
     lazy_gettext('Dashboard base URL reachable by runner pods (required)'),
     'scans', 'General'),
    ('MANUAL_SCAN_NAMESPACE',
     lazy_gettext('Kubernetes namespace used for scan Jobs and their scoped Secrets'),
     'scans', 'Runner'),
    ('MANUAL_SCAN_SCANNERS',
     lazy_gettext('Enabled scanners (comma-separated)'),
     'scans', 'Scanner selection'),
    ('MANUAL_SCAN_IMAGE_SCAN_ENABLED',
     lazy_gettext('Enable immutable-digest container image scans (true/false)'),
     'scans', 'Scanner selection'),
    ('MANUAL_SCAN_BUILD_SCA_ENABLED',
     lazy_gettext('Enable build-required SCA only after its sandbox is deployed (true/false)'),
     'scans', 'Scanner selection'),
    ('MANUAL_SCAN_TRIVY_DB_REPOSITORY',
     lazy_gettext('Approved OCI mirror for the Trivy databases: <registry>/<path>/trivy-db; the Java database is read '
                  'from trivy-java-db:1 beside it'),
     'scans', 'Scanner selection'),
    ('MANUAL_SCAN_SEMGREP_RULESET',
     lazy_gettext('Comma-separated Semgrep rule sets frozen into newly queued jobs. Empty: the open rules bundled in '
                  'the scan runner image; a Semgrep Registry pack such as p/default runs only when Semgrep Registry '
                  'rules is on'),
     'scans', 'Scanner selection'),
    ('MANUAL_SCAN_SEMGREP_EXCLUDE',
     lazy_gettext('Comma-separated Semgrep exclusion patterns'),
     'scans', 'Scanner selection'),
    ('MANUAL_SCAN_SEMGREP_EXCLUDE_RULES',
     lazy_gettext('Comma-separated exact Semgrep rule IDs suppressed after review'),
     'scans', 'Scanner selection'),

    # SCANS-10: refused CI uploads (n_upload_rejection).
    ('UPLOAD_REJECTION_RETENTION_DAYS',
     lazy_gettext('Days a refused import/preflight is kept on the Operations page (default: 30)'),
     'scans', 'Upload health'),
    ('UPLOAD_REJECTION_ANON_ROWS_PER_HOUR',
     lazy_gettext('Distinct rows unauthenticated refusals may open per hour; the rest are only counted (default: 200)'),
     'scans', 'Upload health'),
    ('UPLOAD_HEALTH_DIGEST_ENABLED',
     lazy_gettext('Email the daily upload health digest: late streams and new refused uploads (true/false)'),
     'scans', 'Upload health'),
    ('UPLOAD_HEALTH_DIGEST_RECIPIENTS',
     lazy_gettext('Digest recipients (comma-separated emails; empty: every admin and security admin with an email)'),
     'scans', 'Upload health'),
    ('STREAM_LATE_ENABLED',
     lazy_gettext('Flag regular scan streams that missed their rhythm as late (true/false)'),
     'scans', 'Late streams'),
    ('STREAM_LATE_HISTORY_RUNS',
     lazy_gettext('Intervals a stream needs before it is judged (default: 8)'),
     'scans', 'Late streams'),
    ('STREAM_LATE_K',
     lazy_gettext('Late after this many usual intervals without an import (default: 3)'),
     'scans', 'Late streams'),
    ('STREAM_LATE_FLOOR_HOURS',
     lazy_gettext('Never late before this many hours without an import (default: 48)'),
     'scans', 'Late streams'),

    ('GRADING_ENABLED', lazy_gettext('Enable Security Health Grade calculation (True/False)'), 'application', 'Grading'),
    ('GRADE_CAP_CRITICAL', lazy_gettext('Max score when any Critical finding is present (default 40)'), 'application', 'Grading'),
    ('GRADE_CAP_HIGH', lazy_gettext('Max score when any High finding is present (default 60)'), 'application', 'Grading'),
    ('GRADE_CAP_MEDIUM', lazy_gettext('Max score when any Medium finding is present (default 80)'), 'application', 'Grading'),
    ('GRADE_CAP_LOW', lazy_gettext('Max score when any Low finding is present (default 95)'), 'application', 'Grading'),
    ('GRADE_PENALTY_CRITICAL', lazy_gettext('Points deducted per Critical finding (default 5)'), 'application', 'Grading'),
    ('GRADE_PENALTY_HIGH', lazy_gettext('Points deducted per High finding (default 3)'), 'application', 'Grading'),
    ('GRADE_PENALTY_MEDIUM', lazy_gettext('Points deducted per Medium finding (default 2)'), 'application', 'Grading'),
    ('GRADE_PENALTY_LOW', lazy_gettext('Points deducted per Low finding (default 1)'), 'application', 'Grading'),
    ('GRADE_PENALTY_BREACH', lazy_gettext('Additional points deducted per SLA breach (default 3)'), 'application', 'Grading'),
    ('GRADE_THRESHOLD_A', lazy_gettext('Minimum score for A grade (default 90)'), 'application', 'Grading'),
    ('GRADE_THRESHOLD_B', lazy_gettext('Minimum score for B grade (default 75)'), 'application', 'Grading'),
    ('GRADE_THRESHOLD_C', lazy_gettext('Minimum score for C grade (default 60)'), 'application', 'Grading'),
    ('GRADE_THRESHOLD_D', lazy_gettext('Minimum score for D grade (default 40)'), 'application', 'Grading'),

    ('AI_REVIEW_ENABLED', lazy_gettext('Global AI Review Enabled (1 for True, 0 for False)'), 'ai-review', 'General'),
    ('OPENROUTER_ENABLED', lazy_gettext('Enable OpenRouter Provider (1 for True, 0 for False)'), 'ai-review', 'OpenRouter'),
    ('OPENAI_API_KEY', lazy_gettext('OpenRouter API Key for AI-powered vulnerability validation'), 'ai-review', 'OpenRouter'),
    ('AI_REVIEW_MODEL_TRIAGE', lazy_gettext('OpenRouter model for automated import verification & triage (default: z-ai/glm-5.3-flash:floor)'), 'ai-review', 'OpenRouter'),
    ('AI_REVIEW_MODEL_DECISION', lazy_gettext('OpenRouter model for FP / Risk Acceptance human decision review (default: google/gemini-3.8-flash:floor)'), 'ai-review', 'OpenRouter'),
    ('OPENROUTER_MAX_TOKENS', lazy_gettext('Maximum output tokens requested from OpenRouter (default: 6000; allowed: 256-65536)'), 'ai-review', 'OpenRouter'),
    ('AI_REVIEW_MAX_CONCURRENT_JOBS', lazy_gettext('Maximum concurrent AI review jobs running across the deployment (default: 6; allowed: 1-16)'), 'ai-review', 'OpenRouter'),
    ('AI_REVIEW_MODEL', lazy_gettext('Legacy/Fallback OpenRouter AI Model name (default: google/gemini-3.8-flash:floor)'), 'ai-review', 'OpenRouter'),
    ('OPENROUTER_PROVIDER_ORDER', lazy_gettext('OpenRouter Provider Order (comma-separated provider names, e.g. Together, Fireworks)'), 'ai-review', 'OpenRouter Routing'),
    ('OPENROUTER_PROVIDER_SORT', lazy_gettext('OpenRouter Provider Sort (price, throughput, latency)'), 'ai-review', 'OpenRouter Routing'),
    ('OPENROUTER_PROVIDER_ALLOW_FALLBACKS', lazy_gettext('OpenRouter Allow Fallbacks (1 for True, 0 for False)'), 'ai-review', 'OpenRouter Routing'),
    ('OPENROUTER_PROVIDER_IGNORE', lazy_gettext('OpenRouter Ignore Providers (comma-separated list of providers to skip)'), 'ai-review', 'OpenRouter Routing'),
    ('GOOGLE_AI_STUDIO_API_KEY', lazy_gettext('Google AI Studio API Key (direct Gemini failover/primary)'), 'ai-review', 'Google AI Studio'),
    ('GOOGLE_AI_STUDIO_MODEL_TRIAGE', lazy_gettext('Google AI Studio model for automated verify & triage (default: gemini-3.1-flash-lite)'), 'ai-review', 'Google AI Studio'),
    ('GOOGLE_AI_STUDIO_MODEL_DECISION', lazy_gettext('Google AI Studio model for FP / Risk Acceptance human decision review (default: gemini-3.8-flash)'), 'ai-review', 'Google AI Studio'),
    ('GOOGLE_AI_STUDIO_MODEL', lazy_gettext('Legacy/Fallback Google AI Studio Model name (default: gemini-3.8-flash)'), 'ai-review', 'Google AI Studio'),
    ('CUSTOM_OPENAI_ENABLED', lazy_gettext('Enable custom OpenAI-compatible provider (1 for True, 0 for False)'), 'ai-review', 'Custom OpenAI-Compatible'),
    ('CUSTOM_OPENAI_ENDPOINT', lazy_gettext('Custom chat-completions endpoint URL (for example https://api.example.com/v1/chat/completions)'), 'ai-review', 'Custom OpenAI-Compatible'),
    ('CUSTOM_OPENAI_API_KEY', lazy_gettext('Custom provider Bearer API key'), 'ai-review', 'Custom OpenAI-Compatible'),
    ('CUSTOM_OPENAI_MODEL', lazy_gettext('Custom provider model name (for example gemma-4-31B-it)'), 'ai-review', 'Custom OpenAI-Compatible'),
    ('CUSTOM_OPENAI_MAX_TOKENS', lazy_gettext('Maximum output tokens requested from the custom provider (default: 6000; allowed: 256-65536)'), 'ai-review', 'Custom OpenAI-Compatible'),
    ('CUSTOM_OPENAI_PRIORITY', lazy_gettext('Custom provider priority (lower number runs first)'), 'ai-review', 'Provider Priority'),
    ('OPENROUTER_PRIORITY', lazy_gettext('OpenRouter priority (lower number runs first)'), 'ai-review', 'Provider Priority'),
    ('GOOGLE_AI_STUDIO_PRIORITY', lazy_gettext('Google AI Studio priority (lower number runs first)'), 'ai-review', 'Provider Priority'),
    ('AI_FP_AUTO_APPLY_ENABLED', lazy_gettext('Automatically apply only machine-verified high-confidence AI false positives (1 for True, 0 for False)'), 'ai-review', 'False Positive Automation'),
    ('AI_REVIEW_REQUIRE_SCANNED_COMMIT', lazy_gettext('Require the immutable commit a scan observed before an AI verdict may overturn a human decision. Turn off only if your scanners do not record commit hashes (1 for True, 0 for False)'), 'ai-review', 'False Positive Automation'),
    ('AI_FP_CONFIDENCE_THRESHOLD', lazy_gettext('Minimum model confidence for consequential FP actions: automatic application or AI reversal of a human FP (default: 0.95)'), 'ai-review', 'False Positive Automation'),
    ('AI_FP_MIN_ASSESSED_SAMPLES', lazy_gettext('Minimum explicitly human-assessed AI FP suggestions before automation is allowed (default: 50)'), 'ai-review', 'False Positive Automation'),
    ('AI_FP_MIN_PRECISION', lazy_gettext('Minimum Wilson lower-bound precision for automatic FP application (default: 0.99)'), 'ai-review', 'False Positive Automation'),

    # SIEM
    ('SIEM_ENABLED', lazy_gettext('Enable SIEM forwarding'), 'siem', 'Connection'),
    ('SIEM_HOST', lazy_gettext('SIEM / QRadar syslog host (IP or hostname)'), 'siem', 'Connection'),
    ('SIEM_PORT', lazy_gettext('SIEM syslog port (default: 514)'), 'siem', 'Connection'),
    ('SIEM_PROTOCOL', lazy_gettext('Transport protocol: udp (default) or tcp'), 'siem', 'Connection'),
    ('SIEM_FORMAT', lazy_gettext('Message format: leef (QRadar), cef (ArcSight/Splunk), json'), 'siem', 'Format'),
    ('SIEM_MIN_SEVERITY', lazy_gettext('Minimum finding severity to forward: Critical, High, Medium, Low (empty = all)'), 'siem', 'Format'),
    ('SIEM_OUTBOX_RETENTION_HOURS', lazy_gettext('Hours a SIEM delivery obligation is kept (default: 72). Delivered ones are deleted after it; while SIEM is off, undelivered ones are retired, so re-enabling SIEM replays at most this window'), 'siem', 'Outbox'),

    # API Access
    ('API_KEY', lazy_gettext('One key with full access to /api/v1 and /api/v2 (X-API-Key or "Token <key>"). Give each client its own token under API Tokens instead; this key will be removed.'), 'application', 'General'),

    # Instance Branding
    ('SITE_NAME', lazy_gettext('Site Name (displayed in title, navbar, and footer)'), 'branding', 'General'),
    ('HEADER_TEXT', lazy_gettext('Header Broadcast Banner Markdown (displayed across top of all pages)'), 'branding', 'Broadcast Banners'),
    ('FOOTER_TEXT', lazy_gettext('Footer Text / Markdown (displayed at bottom of all pages)'), 'branding', 'Broadcast Banners'),
]
#: I18N-08 (F6): what the settings page calls each SETTINGS_META key. The key itself is shown under the label in small
#: monospace, since admins map it to an environment variable; the long text in SETTINGS_META stays the description
#: below the field. Every key has one (tests/test_i18n_08_settings_labels.py). The Scans tab's labels used to live in
#: templates/settings.html as scan_labels; their English is unchanged.
SETTINGS_LABELS = {
    'KEYCLOAK_URL': lazy_gettext('Keycloak URL'),
    'KEYCLOAK_REALM': lazy_gettext('Keycloak realm'),
    'KEYCLOAK_CLIENT_ID': lazy_gettext('Keycloak client ID'),
    'KEYCLOAK_CLIENT_SECRET': lazy_gettext('Keycloak client secret'),
    'MAIL_SERVER': lazy_gettext('SMTP server'),
    'MAIL_PORT': lazy_gettext('SMTP port'),
    'MAIL_USERNAME': lazy_gettext('SMTP username'),
    'MAIL_PASSWORD': lazy_gettext('SMTP password'),
    'MAIL_USE_TLS': lazy_gettext('TLS'),
    'MANAGER_REPORT_RECIPIENTS': lazy_gettext('Weekly report recipients'),
    'ENABLE_DEV_REPORTS': lazy_gettext('Weekly developer reports'),
    'DASHBOARD_URL': lazy_gettext('Dashboard URL'),
    'EXCLUDED_TYPES': lazy_gettext('Excluded products'),
    'INCLUDED_PROJECTS': lazy_gettext('Included project exceptions'),
    'APP_MODE': lazy_gettext('Application mode'),
    'DEFAULT_LOCALE': lazy_gettext('Default language'),
    'HINTS_ENABLED': lazy_gettext('Page hints'),
    'HINTS_DEFAULT_FREQUENCY': lazy_gettext('Default hint frequency'),
    'MANUAL_SCAN_ENABLED': lazy_gettext('Enable Scans'),
    'MANUAL_SCAN_CALLBACK_BASE_URL': lazy_gettext('Runner callback URL'),
    'MANUAL_SCAN_NAMESPACE': lazy_gettext('Kubernetes namespace'),
    'MANUAL_SCAN_SCANNERS': lazy_gettext('Enabled scanners'),
    'MANUAL_SCAN_IMAGE_SCAN_ENABLED': lazy_gettext('Enable container image scans'),
    'MANUAL_SCAN_BUILD_SCA_ENABLED': lazy_gettext('Enable build SCA'),
    'MANUAL_SCAN_TRIVY_DB_REPOSITORY': lazy_gettext('Trivy database mirror'),
    'MANUAL_SCAN_SEMGREP_RULESET': lazy_gettext('Semgrep security rulesets'),
    'MANUAL_SCAN_SEMGREP_EXCLUDE': lazy_gettext('Semgrep path exclusions'),
    'MANUAL_SCAN_SEMGREP_EXCLUDE_RULES': lazy_gettext('Suppressed Semgrep rule IDs'),
    'UPLOAD_REJECTION_RETENTION_DAYS': lazy_gettext('Refused upload retention (days)'),
    'UPLOAD_REJECTION_ANON_ROWS_PER_HOUR': lazy_gettext('Anonymous refusal rows per hour'),
    'UPLOAD_HEALTH_DIGEST_ENABLED': lazy_gettext('Upload health digest'),
    'UPLOAD_HEALTH_DIGEST_RECIPIENTS': lazy_gettext('Digest recipients'),
    'STREAM_LATE_ENABLED': lazy_gettext('Late stream detection'),
    'STREAM_LATE_HISTORY_RUNS': lazy_gettext('Intervals before judging'),
    'STREAM_LATE_K': lazy_gettext('Late after (intervals)'),
    'STREAM_LATE_FLOOR_HOURS': lazy_gettext('Late floor (hours)'),
    'GRADING_ENABLED': lazy_gettext('Security grade'),
    'GRADE_CAP_CRITICAL': lazy_gettext('Score cap with a critical finding'),
    'GRADE_CAP_HIGH': lazy_gettext('Score cap with a high finding'),
    'GRADE_CAP_MEDIUM': lazy_gettext('Score cap with a medium finding'),
    'GRADE_CAP_LOW': lazy_gettext('Score cap with a low finding'),
    'GRADE_PENALTY_CRITICAL': lazy_gettext('Penalty per critical finding'),
    'GRADE_PENALTY_HIGH': lazy_gettext('Penalty per high finding'),
    'GRADE_PENALTY_MEDIUM': lazy_gettext('Penalty per medium finding'),
    'GRADE_PENALTY_LOW': lazy_gettext('Penalty per low finding'),
    'GRADE_PENALTY_BREACH': lazy_gettext('Penalty per SLA breach'),
    'GRADE_THRESHOLD_A': lazy_gettext('Grade A threshold'),
    'GRADE_THRESHOLD_B': lazy_gettext('Grade B threshold'),
    'GRADE_THRESHOLD_C': lazy_gettext('Grade C threshold'),
    'GRADE_THRESHOLD_D': lazy_gettext('Grade D threshold'),
    'AI_REVIEW_ENABLED': lazy_gettext('AI review'),
    'OPENROUTER_ENABLED': lazy_gettext('OpenRouter provider'),
    'OPENAI_API_KEY': lazy_gettext('OpenRouter API key'),
    'AI_REVIEW_MODEL_TRIAGE': lazy_gettext('Triage model'),
    'AI_REVIEW_MODEL_DECISION': lazy_gettext('Decision review model'),
    'OPENROUTER_MAX_TOKENS': lazy_gettext('Maximum output tokens'),
    'AI_REVIEW_MAX_CONCURRENT_JOBS': lazy_gettext('Concurrent review jobs'),
    'AI_REVIEW_MODEL': lazy_gettext('Fallback model'),
    'OPENROUTER_PROVIDER_ORDER': lazy_gettext('Provider order'),
    'OPENROUTER_PROVIDER_SORT': lazy_gettext('Provider sort'),
    'OPENROUTER_PROVIDER_ALLOW_FALLBACKS': lazy_gettext('Allow fallbacks'),
    'OPENROUTER_PROVIDER_IGNORE': lazy_gettext('Ignored providers'),
    'GOOGLE_AI_STUDIO_API_KEY': lazy_gettext('Google AI Studio API key'),
    'GOOGLE_AI_STUDIO_MODEL_TRIAGE': lazy_gettext('Triage model'),
    'GOOGLE_AI_STUDIO_MODEL_DECISION': lazy_gettext('Decision review model'),
    'GOOGLE_AI_STUDIO_MODEL': lazy_gettext('Fallback model'),
    'CUSTOM_OPENAI_ENABLED': lazy_gettext('Custom provider'),
    'CUSTOM_OPENAI_ENDPOINT': lazy_gettext('Chat-completions endpoint'),
    'CUSTOM_OPENAI_API_KEY': lazy_gettext('Custom provider API key'),
    'CUSTOM_OPENAI_MODEL': lazy_gettext('Custom provider model'),
    'CUSTOM_OPENAI_MAX_TOKENS': lazy_gettext('Maximum output tokens'),
    'CUSTOM_OPENAI_PRIORITY': lazy_gettext('Custom provider priority'),
    'OPENROUTER_PRIORITY': lazy_gettext('OpenRouter priority'),
    'GOOGLE_AI_STUDIO_PRIORITY': lazy_gettext('Google AI Studio priority'),
    'AI_FP_AUTO_APPLY_ENABLED': lazy_gettext('Automatic false positives'),
    'AI_REVIEW_REQUIRE_SCANNED_COMMIT': lazy_gettext('Require the scanned commit'),
    'AI_FP_CONFIDENCE_THRESHOLD': lazy_gettext('Confidence threshold'),
    'AI_FP_MIN_ASSESSED_SAMPLES': lazy_gettext('Minimum assessed suggestions'),
    'AI_FP_MIN_PRECISION': lazy_gettext('Minimum precision'),
    'SIEM_ENABLED': lazy_gettext('SIEM forwarding'),
    'SIEM_HOST': lazy_gettext('Syslog host'),
    'SIEM_PORT': lazy_gettext('Syslog port'),
    'SIEM_PROTOCOL': lazy_gettext('Transport protocol'),
    'SIEM_FORMAT': lazy_gettext('Message format'),
    'SIEM_MIN_SEVERITY': lazy_gettext('Minimum severity'),
    'SIEM_OUTBOX_RETENTION_HOURS': lazy_gettext('Outbox retention (hours)'),
    'API_KEY': lazy_gettext('API key'),
    'SITE_NAME': lazy_gettext('Site name'),
    'HEADER_TEXT': lazy_gettext('Header banner'),
    'FOOTER_TEXT': lazy_gettext('Footer text'),
}
SETTINGS_KEY_CATEGORY = {k[0]: k[2] for k in SETTINGS_META}


def _settings_form_owns(key):
    """Whether the generic settings form (update_settings) may write `key` (security review L1).

    Only this page's own keys (SETTINGS_META), the same set reveal_setting answers for. Never a key that has its own
    editor (the installed licence, a package registry profile's credential, the branding images, a clone token) or
    that stays in the environment (`services/setting_key_policy.py` OWN_EDITOR and ENV_ONLY), even if one were added
    to SETTINGS_META by mistake: written from here it would skip its editor's checks, audit trail and cache drop. The
    page posts no other key, so one that arrives came from a crafted request."""
    from services.setting_key_policy import ENV_ONLY, OWN_EDITOR, listed_in
    return key in SETTINGS_KEY_CATEGORY and not listed_in(key, OWN_EDITOR, ENV_ONLY)

# The settings page's secrets, named (SET-05). They were guessed from the key:
# anything containing PASSWORD/TOKEN/SECRET/KEY was masked, which hid
# KEYCLOAK_URL, KEYCLOAK_REALM, KEYCLOAK_CLIENT_ID and the two *_MAX_TOKENS
# limits. The page masks these and nothing else, and a save writes the row's
# is_secret from this set, which corrects rows the guess once flagged.
SECRET_SETTING_KEYS = frozenset({
    'API_KEY', 'AZURE_DEVOPS_TOKEN', 'CUSTOM_OPENAI_API_KEY', 'GITHUB_API_TOKEN', 'GITLAB_API_TOKEN',
    'GOOGLE_AI_STUDIO_API_KEY', 'JIRA_API_TOKEN', 'KEYCLOAK_CLIENT_SECRET', 'MAIL_PASSWORD', 'OPENAI_API_KEY',
})

# SET-06: what the settings page shows for a key, so a save writes only what the admin changed. The template reads
# these same tables for its on/off controls and for the value it shows when a key is empty, so what a field shows and
# what a save compares it with cannot drift apart.
#: On/off keys shown as an Enabled/Disabled select (posts 1/0), and whether an empty value shows as on.
SETTINGS_SELECT_TOGGLES = {
    'AI_REVIEW_ENABLED': False, 'GRADING_ENABLED': True, 'OPENROUTER_ENABLED': True,
    'OPENROUTER_PROVIDER_ALLOW_FALLBACKS': True, 'CUSTOM_OPENAI_ENABLED': False,
    'AI_FP_AUTO_APPLY_ENABLED': False, 'HINTS_ENABLED': True,
    # Read as parse_bool(..., True): an empty value is on, and shows as on (it was drawn as an empty text box).
    'AI_REVIEW_REQUIRE_SCANNED_COMMIT': True,
}
#: On/off keys shown as a switch (a checkbox posting true, then a hidden false), and whether an empty value shows as on.
SETTINGS_SWITCHES = {
    'MAIL_USE_TLS': True, 'MANUAL_SCAN_ENABLED': False, 'MANUAL_SCAN_IMAGE_SCAN_ENABLED': False,
    'MANUAL_SCAN_BUILD_SCA_ENABLED': False,
    # SET-02-F2: both read as off when empty (parse_bool(..., False)), like every stored value that is not on.
    'ENABLE_DEV_REPORTS': False, 'SIEM_ENABLED': False,
    'UPLOAD_HEALTH_DIGEST_ENABLED': True, 'STREAM_LATE_ENABLED': True,
}
#: The value a control shows when the key is empty.
SETTINGS_SHOWN_DEFAULTS = {
    'HINTS_DEFAULT_FREQUENCY': 'daily', 'DEFAULT_LOCALE': 'en', 'CUSTOM_OPENAI_MAX_TOKENS': '6000',
    'OPENROUTER_MAX_TOKENS': '6000', 'AI_REVIEW_MAX_CONCURRENT_JOBS': '6',
    # PROD-02-F2-4: what an empty rule set means with the Registry switch off (manual_scan_service.SEMGREP_BUNDLED_RULES_PATH).
    'MANUAL_SCAN_SEMGREP_RULESET': '/opt/scan-runner/rules/bundled',
    'MANUAL_SCAN_SCANNERS': 'Trivy', 'UPLOAD_REJECTION_RETENTION_DAYS': '30',
    'UPLOAD_REJECTION_ANON_ROWS_PER_HOUR': '200', 'STREAM_LATE_HISTORY_RUNS': '8', 'STREAM_LATE_K': '3',
    'STREAM_LATE_FLOOR_HOURS': '48',
}
#: Comma-separated lists compared as lists: the recipients chips rewrite the separator on load, and the scanner
#: checkboxes post in their own fixed order (True: order does not matter).
SETTINGS_LIST_KEYS = {'MANAGER_REPORT_RECIPIENTS': False, 'MANUAL_SCAN_SCANNERS': True,
                      'UPLOAD_HEALTH_DIGEST_RECIPIENTS': True}
#: The scanner boxes of Settings, Scans (`templates/settings.html`): the repository scanners, and ZAP on its own line
#: (RUNNER-01 F10; DAST scans a web address from a saved ZAP definition, never a repository). The page posts the
#: checked ones as `MANUAL_SCAN_SCANNERS`; `_scanner_names_kept` keeps every stored name this page does not render.
SETTINGS_REPOSITORY_SCANNERS = ('Trivy', 'Semgrep', 'OSV-Scanner', 'Syft', 'Dependency-Check', 'Trivy Image',
                                'Gitleaks', 'Grype')
SETTINGS_DAST_SCANNER = 'ZAP'
#: The sections with a real connection test, and the endpoint that runs it. Every other section had a button that
#: only answered "No test available."
SETTINGS_TEST_ENDPOINTS = {
    ('mail', 'Server Settings'): 'config.test_smtp',
    ('authentication', 'Keycloak'): 'config.test_keycloak',
    ('ai-review', 'OpenRouter'): 'config.test_ai_review',
    ('ai-review', 'Google AI Studio'): 'config.test_ai_review',
    ('ai-review', 'Custom OpenAI-Compatible'): 'config.test_ai_review',
}
#: Sections that render their own body rather than setting rows, so they keep a tab without keys.
SETTINGS_CUSTOM_BODY_SECTIONS = frozenset({'Visual Assets'})
#: I18N-05: what a settings section (SETTINGS_META k[3]) is called on the page. The key stays the raw English name:
#: sub_group_order, tab ids, SETTINGS_TEST_ENDPOINTS and SETTINGS_MOVED_NOTES match on it. Product names (Keycloak,
#: GitLab, OpenRouter …) are not listed and show as they are.
SETTINGS_GROUP_LABELS = {
    'Server Settings': lazy_gettext('Server Settings'),
    'Weekly Reports': lazy_gettext('Weekly Reports'),
    'General': lazy_gettext('General'),
    'Filters': lazy_gettext('Filters'),
    'Hints': lazy_gettext('Hints'),
    'Runner': lazy_gettext('Runner'),
    'Scanner selection': lazy_gettext('Scanner selection'),
    'Upload health': lazy_gettext('Upload health'),
    'Late streams': lazy_gettext('Late streams'),
    'Grading': lazy_gettext('Grading'),
    'OpenRouter Routing': lazy_gettext('OpenRouter Routing'),
    'Custom OpenAI-Compatible': lazy_gettext('Custom OpenAI-Compatible'),
    'Provider Priority': lazy_gettext('Provider Priority'),
    'False Positive Automation': lazy_gettext('False Positive Automation'),
    'Connection': lazy_gettext('Connection'),
    'Format': lazy_gettext('Format'),
    'Outbox': lazy_gettext('Outbox'),
    'Broadcast Banners': lazy_gettext('Broadcast Banners'),
    'Visual Assets': lazy_gettext('Visual Assets'),
}
_GRADE_THRESHOLDS = ('GRADE_THRESHOLD_A', 'GRADE_THRESHOLD_B', 'GRADE_THRESHOLD_C', 'GRADE_THRESHOLD_D')


def _feed_mode_on():
    """Whether the intel feed is on (INT-09), as the manual scan settings read it."""
    from services import manual_scan_service
    return manual_scan_service.get_settings(current_app).feed_mode


def _shown_defaults():
    """SETTINGS_SHOWN_DEFAULTS as this installation shows them. An empty Semgrep rule set means the bundled open rules
    (PROD-02-F2-4, and with the intel feed on INT-09 K3), or p/default once an administrator turned the Registry rules
    on (`ManualScanSettings.semgrep_default_ruleset`), so that is what the field shows; the save compares against the
    same value, so showing it never writes it."""
    defaults = dict(SETTINGS_SHOWN_DEFAULTS)
    from services import manual_scan_service
    defaults['MANUAL_SCAN_SEMGREP_RULESET'] = manual_scan_service.get_settings(current_app).semgrep_default_ruleset
    return defaults


def _semgrep_registry_ignored():
    """The Registry packs the Semgrep rule set setting names while the Registry switch is off (they run nowhere)."""
    from services import manual_scan_service
    return manual_scan_service.get_settings(current_app).semgrep_registry_ignored


def _page_value(key, value):
    """SEC-24: a stored value as this page handles it. A secret's (SECRET_SETTING_KEYS) stays as stored: the page only
    asks whether it is set and never prints it, and a save compares a typed value with it. Any other key's sealed value
    (a row whose `is_secret` column was set by an old guess) is opened, and is '' when it cannot be read: the page
    never prints sealed text."""
    if key in SECRET_SETTING_KEYS or value is None:
        return value
    from services.secret_seal import SecretUnreadable
    from services.settings_service import open_stored
    try:
        return open_stored(key, value)
    except SecretUnreadable:
        return ''


def _plain_row_unreadable(key, rows):
    """SEC-24: whether the row of `key`, a setting this page prints (not a SECRET_SETTING_KEYS one), holds a value that
    starts with the sealed marker and does not open: text somebody typed before the form refused it, or a row an older
    guess flagged and a hand sealed. Every reader takes it for "not set" and the page shows it empty (`_page_value`),
    so "what the page showed" equals an empty field and a save would never write over it."""
    if key in SECRET_SETTING_KEYS or key not in rows:
        return False
    stored = rows[key].value
    return stored is not None and stored_state(key, stored) == SECRET_UNREADABLE


def _stored_secret_unreadable(settings_service, key):
    """SEC-24: whether `key` is stored and cannot be opened with this installation's settings encryption key
    (`SettingsService.secret_state`; the read logs the row's name and the reason). For a Test button that found no
    credential to send: it answers `secret_unreadable_message()` instead of "not set"."""
    return settings_service.secret_state(key) == SECRET_UNREADABLE


def _displayed_setting_value(key, rows):
    """The value the settings page shows for `key`: its database row, else the app config, else the environment."""
    if key in rows:
        value = _page_value(key, rows[key].value)
        return '' if value is None else value
    value = current_app.config.get(key)
    if value is None:
        import os
        value = os.environ.get(key, '')
    if isinstance(value, list):
        return ", ".join(value)
    return '' if value is None else str(value)


def _setting_form_value(key, value):
    """`value` as the settings form carries it, so what the page showed and what came back compare equal."""
    text = '' if value is None else str(value)
    if key in SETTINGS_SELECT_TOGGLES:
        return '1' if parse_bool(text, SETTINGS_SELECT_TOGGLES[key], key=key) else '0'
    if key in SETTINGS_SWITCHES:
        return 'true' if parse_bool(text, SETTINGS_SWITCHES[key], key=key) else 'false'
    if not text.strip() and key in SETTINGS_SHOWN_DEFAULTS:
        text = _shown_defaults()[key] if key == 'MANUAL_SCAN_SEMGREP_RULESET' else SETTINGS_SHOWN_DEFAULTS[key]
    if key in SETTINGS_LIST_KEYS:
        items = [item.strip() for item in text.split(',') if item.strip()]
        return ','.join(sorted(items) if SETTINGS_LIST_KEYS[key] else items)
    return text.replace('\r\n', '\n').strip()


def _scanner_names_kept(stored):
    """The names in the stored `MANUAL_SCAN_SCANNERS` that the page has no box for, in their stored order.

    A box that is not drawn cannot be unchecked, so a save keeps what it never showed (a name the application added in
    another way, such as `flask scan-runner create --add-scans`, or one a later version learns) and writes only the
    names of the boxes it did draw. Without this a save wrote the list from the checked boxes alone."""
    drawn = {*SETTINGS_REPOSITORY_SCANNERS, SETTINGS_DAST_SCANNER}
    kept = []
    for name in str(stored or '').split(','):
        name = name.strip()
        if name and name not in drawn and name not in kept:
            kept.append(name)
    return kept


def _setting_label(key):
    """The name the settings page gives a key (it shows the key with spaces)."""
    return key.replace('_', ' ')


def _grade_value_problem(key, value):
    """Why a GRADE_* value cannot be saved, or None. `FindingsService.get_grading_settings()` reads them with int()."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        number = None
    if key.startswith('GRADE_PENALTY_'):
        if number is None or number < 0:
            return gettext('%(label)s must be a whole number of points, 0 or more.', label=_setting_label(key))
    elif number is None or not 0 <= number <= 100:
        return gettext('%(label)s must be a whole number from 0 to 100.', label=_setting_label(key))
    return None


def _grade_thresholds_out_of_order(form, rows):
    """True when the thresholds this save would leave are not A > B > C > D (only checked when one of them changes)."""
    if not any(key in form for key in _GRADE_THRESHOLDS):
        return False
    values = []
    for key in _GRADE_THRESHOLDS:
        raw = form.get(key) if key in form else _displayed_setting_value(key, rows)
        try:
            values.append(int(str(raw).strip()))
        except (TypeError, ValueError):
            return False  # the value itself is refused on its own
    return not all(higher > lower for higher, lower in zip(values, values[1:]))


def _audit_value(value):
    text = '' if value is None else str(value)
    if not text:
        return '(empty)'
    return text if len(text) <= 200 else text[:200] + '…'

@config_bp.route('/config')
@login_required
@config_viewer_required
def index():
    from flask import current_app
    mappings = ProjectMapping.query.order_by(ProjectMapping.created_at.desc()).all()
    
    # Get product names
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config.get('DOJO_SERVICE')
    product_names = []
    if findings_service:
        try:
            from routes.dashboard import _product_link_gitlab_url
            products = findings_service.get_all_products(
                gitlab_url=_product_link_gitlab_url(current_app.config.get('SETTINGS_SERVICE'))
            )
            product_names = sorted([p['info']['name'] for p in products])
        except Exception as e:
            logger.error(f"Failed to fetch products: {e}")
    
    # Get GitLab project paths from API
    gitlab_paths = []
    gitlab_service = current_app.config.get('GITLAB_SERVICE')
    if gitlab_service:
        token = gitlab_service.get_app_token()
        if token:
            try:
                gitlab_paths = gitlab_service.list_projects(token)
            except Exception as e:
                logger.error(f"Failed to fetch GitLab projects: {e}")
    
    # Exclude already-mapped product names
    mapped_names = {m.product_name for m in mappings}
    available_products = [n for n in product_names if n not in mapped_names]
    
    # INTG-05 part A (D2, D20): each mapping's "Convert to binding" state. A mapping is kept after it is converted.
    from services.issue_binding_service import CANDIDATE_TEXT, mapping_candidate
    mapping_candidates = {m.id: mapping_candidate(m) for m in mappings}

    return render_template('config.html', mappings=mappings, 
                           product_names=available_products, gitlab_paths=gitlab_paths,
                           mapping_candidates=mapping_candidates, candidate_text=CANDIDATE_TEXT)

@config_bp.route('/config/mapping', methods=['POST'])
@login_required
@admin_required
def add_mapping():
    product_name = request.form.get('product_name') or request.form.get('dojo_name')
    gitlab_path = request.form.get('gitlab_path')

    if not product_name or not gitlab_path:
        flash(gettext('Both fields are required.'), "danger")
        return redirect(url_for('config.index'))

    # Check for duplicate
    existing = ProjectMapping.query.filter_by(product_name=product_name).first()
    if existing:
        flash(gettext("Mapping for '%(product_name)s' already exists.", product_name=product_name), "warning")
        return redirect(url_for('config.index'))

    new_mapping = ProjectMapping(product_name=product_name, gitlab_path=gitlab_path)
    db.session.add(new_mapping)
    try:
        db.session.commit()
        flash(gettext("Mapping for '%(product_name)s' added.", product_name=product_name), "success")
        log_action('mapping_add', target_type='project_mapping',
                   detail=f"Mapped '{product_name}' → '{gitlab_path}'")
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error adding mapping: {e}")
        flash(gettext('Database error.'), "danger")

    return redirect(url_for('config.index'))

@config_bp.route('/config/mapping/<int:mid>/delete', methods=['POST'])
@login_required
@admin_required
def delete_mapping(mid):
    mapping = ProjectMapping.query.get_or_404(mid)
    label = f"'{mapping.product_name}' → '{mapping.gitlab_path}'"
    db.session.delete(mapping)
    try:
        db.session.commit()
        flash(gettext('Mapping deleted.'), "success")
        log_action('mapping_delete', target_type='project_mapping', target_id=mid,
                   detail=f"Deleted mapping {label}")
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error deleting mapping: {e}")
        flash(gettext('Database error.'), "danger")

    return redirect(url_for('config.index'))

def _binding_refusal_text(validation):
    from services.issue_binding_service import REASON_TEXT
    return str(REASON_TEXT.get(validation.reason, REASON_TEXT['unknown']))


@config_bp.route('/config/mapping/<int:mid>/convert', methods=['POST'])
@login_required
@admin_required
def convert_mapping(mid):
    """INTG-05 part A (D2): the mapping's project gets a binding with its path, validated first; the row stays."""
    from services import issue_binding_service as bindings
    from utils.audit import human_actor
    mapping = ProjectMapping.query.get_or_404(mid)
    try:
        _binding, validation, _created = bindings.convert_mapping(mapping, actor=human_actor(current_user))
    except bindings.BindingInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except bindings.BindingRefused as exc:
        db.session.rollback()
        flash(gettext('Not converted: %(reason)s', reason=_binding_refusal_text(exc.validation)), 'danger')
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('MAPPING_CONVERT', exc, gettext('The mapping could not be converted.'))
    else:
        if validation.ok:
            flash(gettext("'%(name)s' is bound to %(target)s.", name=mapping.product_name, target=mapping.project_ref
                          or mapping.gitlab_path), 'success')
        else:
            flash(gettext("'%(name)s' is bound to %(target)s, but it was not validated: %(reason)s",
                          name=mapping.product_name, target=mapping.project_ref or mapping.gitlab_path,
                          reason=_binding_refusal_text(validation)), 'warning')
    return redirect(url_for('config.index'))


@config_bp.route('/config/mapping/convert-all', methods=['POST'])
@login_required
@admin_required
def convert_all_mappings():
    """INTG-05 part A (D2): every mapping that can be converted, a batch per click (each one is validated)."""
    from services import issue_binding_service as bindings
    from utils.audit import human_actor
    try:
        summary = bindings.convert_all_mappings(actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('MAPPING_CONVERT_ALL', exc, gettext('The mappings could not be converted.'))
        return redirect(url_for('config.index'))
    flash(gettext('Converted %(converted)s mapping(s) (%(warned)s not validated); %(refused)s refused by the '
                  'tracker; %(skipped)s cannot be converted; %(left)s left for the next click.', **summary),
          'success' if not summary['refused'] else 'warning')
    return redirect(url_for('config.index'))


@config_bp.route('/config/users')
@login_required
@config_viewer_required
def users():
    # Keycloak sync runs on a periodic background job (app.py) now, not
    # inline on every page load -- this route just reads the local table.
    users = User.query.order_by(User.last_login.desc()).all()
    return render_template('users.html', users=users, **_deactivated_creator_tokens_context())


def _deactivated_creator_tokens_context():
    """The Users page's warning: active API tokens created by deactivated people (nothing is revoked by listing them)."""
    from services.api_token_service import active_tokens_of_deactivated_creators, token_scope_summaries
    groups = active_tokens_of_deactivated_creators()
    tokens = [t for _owner, rows in groups for t in rows]
    return {'deactivated_token_groups': groups, 'token_scopes': token_scope_summaries(tokens) if tokens else {}}


def _flash_keycloak_sync_note():
    """KC-NEST: after a role change that went to Keycloak, say that the periodic sync sets roles from the groups."""
    from services.schedule import cadence
    flash(gettext('The Keycloak sync every %(minutes)s minutes sets the roles here from the Keycloak groups.',
                  minutes=max(1, cadence('keycloak_sync_job') // 60)), 'info')


@config_bp.route('/config/users/<string:uid>/revoke-tokens', methods=['POST'])
@login_required
@security_config_required
def revoke_deactivated_creator_tokens(uid):
    """Revokes the active API tokens a deactivated person created. Only on this click: deactivating a person revokes
    nothing. Whoever may manage API tokens (admin, sec_admin) may use it."""
    from services.api_token_service import revoke_tokens_of_deactivated_creator
    from utils.audit import human_actor
    user = User.query.get_or_404(uid)
    if user.role != 'deactivated':
        flash(gettext('Only the tokens of a deactivated user can be revoked here.'), 'warning')
        return redirect(url_for('config.users'))
    try:
        revoked = revoke_tokens_of_deactivated_creator(user, human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('API_TOKEN_REVOKE_CREATOR', exc, gettext('The API tokens could not be revoked.'))
        return redirect(url_for('config.users'))
    if revoked:
        flash(ngettext('Revoked %(num)s API token created by %(name)s.',
                       'Revoked %(num)s API tokens created by %(name)s.', revoked, name=user.name or user.email), 'success')
    else:
        flash(gettext('%(name)s has no active API tokens.', name=user.name or user.email), 'info')
    return redirect(url_for('config.users'))


@config_bp.route('/config/users/<string:uid>/role', methods=['POST'])
@login_required
@admin_required
def update_role(uid):
    from flask import current_app
    user = User.query.get_or_404(uid)
    new_role = request.form.get('role')
    old_role = user.role
    
    if new_role not in ['admin', 'sec_admin', 'manager', 'po', 'user', 'deactivated']:
        flash(gettext('Invalid role.'), "danger")
        return redirect(url_for('config.users'))
    
    # Sync to Keycloak first — pass email so legacy numeric IDs can be resolved
    synced = False
    if new_role != 'deactivated':
        kc_service = current_app.config.get('KEYCLOAK_SERVICE')
        if kc_service:
            from utils.audit import human_actor
            # KC-NEST: the sync job sets roles here from the Keycloak groups, so the admin is told it follows them.
            synced = True
            # KC-NEST round 2: a change Keycloak does not confirm is a failure; the local role stays as it was.
            success, message = kc_service.set_user_role(user.keycloak_id, new_role, user_email=user.email,
                                                        actor=human_actor(current_user))
            if not success:
                flash(gettext('Keycloak sync failed: %(message)s', message=message), "danger")
                _flash_keycloak_sync_note()
                return redirect(url_for('config.users'))
    
    try:
        user.role = new_role
        # The role and its audit row commit together; a failed audit insert rolls the role change back. The user is
        # named by the local id (LOGIN-06), never the e-mail, and the acting admin by a human actor.
        from utils.audit import human_actor, commit_audited_transaction
        # A person without a name is shown by e-mail, then by id: the same fallback as the team routes.
        shown_name = user.name or user.email or user.id
        commit_audited_transaction(
            'role_change', target_type='user', target_id=str(user.id),
            detail=f"Changed {shown_name} ({user.email}) from '{old_role}' to '{new_role}'",
            session=db.session, stage=log_action, actor=human_actor(current_user))
        role_label = {'admin': gettext('Admin'), 'sec_admin': gettext('Security Admin'), 'po': gettext('Product Owner'),
                      'manager': gettext('Manager'), 'user': gettext('User'), 'deactivated': gettext('Deactivated')}
        label = role_label.get(new_role, new_role)
        flash(gettext('Updated role for %(name)s to %(label)s', name=shown_name, label=label), "success")
        if new_role == 'deactivated':
            # Their API tokens keep working until someone revokes them; the Users page lists them with the buttons.
            from services.api_token_service import active_tokens_of_deactivated_creator
            open_tokens = len(active_tokens_of_deactivated_creator(user))
            if open_tokens:
                flash(ngettext('%(name)s created %(num)s active API token, which still works. Review it below and '
                               'revoke it if it should stop.',
                               '%(name)s created %(num)s active API tokens, which still work. Review them below and '
                               'revoke them if they should stop.', open_tokens, name=shown_name), "warning")
        if synced:
            _flash_keycloak_sync_note()
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error updating role: {e}")
        flash(gettext('Failed to update role.'), "danger")

    return redirect(url_for('config.users'))


def _one_time_password_response(credential):
    """KC-01: the users page with a temporary password shown once.

    The password is rendered into this response only. It is never flashed or put into the session (a signed
    cookie when Redis is not configured, a Redis entry when it is), the cache, a log or the audit row, so there is
    nothing to read it back from: the next request, a reload included, renders the page without it. `no-store`
    keeps it out of the browser's and any proxy's cache, and the page swaps its history entry for GET /config/users
    (static/js/secops.js) so a reload does not resubmit the form.
    """
    from flask import make_response
    from utils.cache_headers import no_store
    users = User.query.order_by(User.last_login.desc()).all()
    return no_store(make_response(render_template('users.html', users=users, one_time_credential=credential,
                                                  **_deactivated_creator_tokens_context())))


@config_bp.route('/config/users/new', methods=['POST'])
@login_required
@admin_required
def create_user():
    """KC-01: create a user in Keycloak and here, with a role and a temporary password shown once."""
    from services.keycloak_service import KeycloakProvisioningError
    kc_service = current_app.config.get('KEYCLOAK_SERVICE')
    role = request.form.get('role', 'user')
    require_otp = request.form.get('require_otp') == '1'
    try:
        from utils.audit import human_actor
        result = kc_service.create_user(request.form.get('email'), request.form.get('name'), role,
                                        require_otp=require_otp, actor=human_actor(current_user))
    except (AdminInputError, KeycloakProvisioningError) as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return redirect(url_for('config.users'))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('KEYCLOAK_USER_CREATE', exc, gettext('The user could not be created.'))
        return redirect(url_for('config.users'))

    if result.onboarded:
        flash(gettext('%(email)s already had a Keycloak account. It is now a user here with the role you chose; '
                      'its password was not changed.', email=result.email), 'success')
        return redirect(url_for('config.users'))
    # LOGIN-04 (P2-3): when Continue goes straight to an identity provider, a password account's way in is the other
    # button. Said here, where the admin reads the password out to the person.
    from services.login_idp_hint import resolve_idp_hint
    if resolve_idp_hint():
        flash(gettext('Continue on the sign-in page goes straight to the organisation\'s sign-in provider. This '
                      'person signs in with the password through "Other sign-in options" under Continue.'), 'info')
    return _one_time_password_response({
        'kind': 'created', 'name': result.name, 'email': result.email,
        'password': result.temporary_password, 'require_otp': result.require_otp,
    })


@config_bp.route('/config/users/<string:uid>/reset-password', methods=['POST'])
@login_required
@admin_required
def reset_user_password(uid):
    """KC-01: give a user a new temporary password in Keycloak, shown once."""
    from services.keycloak_service import KeycloakProvisioningError
    user = db.get_or_404(User, uid)
    require_otp = request.form.get('require_otp') == '1'
    kc_service = current_app.config.get('KEYCLOAK_SERVICE')
    try:
        password = kc_service.reset_user_password(user.keycloak_id, require_otp=require_otp, user_email=user.email)
    except KeycloakProvisioningError as exc:
        flash(exc.user_message(), 'danger')
        return redirect(url_for('config.users'))
    except Exception as exc:
        internal_error_flash('KEYCLOAK_PASSWORD_RESET', exc, gettext('The password could not be reset.'))
        return redirect(url_for('config.users'))

    log_action('user_password_reset', target_type='user', target_id=user.email,
               detail=(f"Reset the Keycloak password of {user.name} ({user.email}) to a temporary one; "
                       f"OTP setup required={'yes' if require_otp else 'no'}"))
    return _one_time_password_response({
        'kind': 'reset', 'name': user.name, 'email': user.email,
        'password': password, 'require_otp': require_otp,
    })

@config_bp.route('/config/ownership')
@login_required
def ownership():
    """Deprecated page - redirect to Product Management."""
    return redirect(url_for('config.config_products'), 302)


@config_bp.route('/config/ownership/update', methods=['POST'])
@login_required
def update_ownership():
    """Deprecated update endpoint - redirect to Product Management."""
    return redirect(url_for('config.config_products'), 302)


def _audit_test_email(action, product_id, detail):
    """The test email's audit row: best-effort, written once the outcome is known (not in `test_email`, which holds
    translated flash text; audit detail stays English)."""
    from utils.audit import human_actor
    log_action(action, target_type='product', target_id=product_id, detail=detail, actor=human_actor(current_user))


@config_bp.route('/config/ownership/test-email', methods=['POST'])
@config_bp.route('/config/products/test-email', methods=['POST'])
@login_required
@admin_required
def test_email():
    from flask import current_app
    from services.email_service import send_scan_notification
    
    product_id = request.form.get('product_id')
    if not product_id:
        flash(gettext('Project ID missing.'), "danger")
        return redirect(url_for('config.config_products'))
        
    # The audit row is written once the outcome is known, and says what happened: a test mail that nobody could
    # receive, or whose send failed, must not read as "sent". Detail carries the project name and a count, never
    # an address or an exception's text (SEC-10).
    audit_name = product_id
    mail_handed_over = False
    try:
        findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config.get('DOJO_SERVICE')
        product = findings_service.get_product_by_id(product_id)
        if not product:
            flash(gettext('Project not found.'), "danger")
            return redirect(url_for('config.config_products'))
        audit_name = product.name

        # Get users
        users = []
        from services.access_service import get_all_grantees_for_product, _rank
        from models.dashboard import User
        min_rank = _rank('developer')
        seen_emails = set()
        for user_id, level in get_all_grantees_for_product(product.id):
            if _rank(level) >= min_rank:
                u = db.session.get(User, user_id)
                if u and u.email and u.email not in seen_emails and not is_deactivated(u):
                    seen_emails.add(u.email)
                    users.append({'name': u.name or u.email.split('@')[0], 'email': u.email, 'role': f"Product {level.capitalize()}"})
        if getattr(product, 'product_manager', None) and product.product_manager.email and product.product_manager.email not in seen_emails:
            seen_emails.add(product.product_manager.email)
            users.append({'name': f"{product.product_manager.first_name or ''} {product.product_manager.last_name or ''}".strip(), 'email': product.product_manager.email, 'role': 'Product Manager'})
        if getattr(product, 'technical_contact', None) and product.technical_contact.email and product.technical_contact.email not in seen_emails:
            seen_emails.add(product.technical_contact.email)
            users.append({'name': f"{product.technical_contact.first_name or ''} {product.technical_contact.last_name or ''}".strip(), 'email': product.technical_contact.email, 'role': 'Technical Contact'})
             
        if not users:
            flash(gettext('No owners assigned to this project. Assign someone first.'), "warning")
            _audit_test_email('test_email_not_sent', product_id,
                              f"No test notification email sent for project: {audit_name} (no owners assigned)")
            return redirect(url_for('config.config_products'))
            
        # Get latest details
        details = findings_service.get_latest_scan_details(product.id)
        if details:
            scan_info, stats, new_findings, closed_findings = details
        else:
            # Mock if no scan exists
            from datetime import datetime, timezone
            scan_info = {'date': datetime.now(timezone.utc), 'tool': 'Test Tool (Mock)', 'import_id': 0}
            stats = {'total': 10, 'critical': 1, 'high': 2, 'new': 3, 'closed': 1}
            new_findings = [{'title': 'Test Critical Finding', 'severity': 'Critical'}, {'title': 'Test High Finding', 'severity': 'High'}]
            closed_findings = [{'title': 'Test Closed Finding', 'severity': 'High'}]
            
        sent = send_scan_notification(users, product.id, product.name, [{'scan_info': scan_info, 'stats': stats, 'findings': new_findings, 'closed_findings': closed_findings}])
        mail_handed_over = bool(sent)

        if sent:
            # Count what the sender really mailed: it drops read-only (manager) and deactivated addresses, whatever
            # put them on the list (a Product contact is not a grantee), and counts an all-dropped list as sent.
            from services.user_identity import drop_unmailable_role_emails
            mailed = {e.strip().lower() for e in drop_unmailable_role_emails([u['email'] for u in users])
                      if isinstance(e, str) and e.strip()}
            if mailed:
                flash(ngettext('Test email sent to %(num)s recipient.',
                               'Test email sent to %(num)s recipients.',
                               len(mailed)), "success")
                _audit_test_email('test_email', product_id,
                                  f"Sent test notification email for project: {audit_name} ({len(mailed)} recipient(s))")
            else:
                flash(gettext('No test email was sent: none of the recipients can receive it.'), "warning")
                _audit_test_email('test_email_not_sent', product_id,
                                  f"No test notification email sent for project: {audit_name} (no recipient can receive it)")
        else:
            flash(gettext('Failed to send email. Check logs.'), "danger")
            _audit_test_email('test_email_failed', product_id,
                              f"Test notification email could not be sent for project: {audit_name}")

    except Exception as e:
        reference = internal_error_flash('TEST_EMAIL', e, gettext('Test email failed.'))
        # A failure after the sender returned True (counting recipients) leaves the mail sent: say which.
        what = ("Test notification email was sent, then the request failed" if mail_handed_over
                else "Test notification email failed")
        _audit_test_email('test_email_failed', product_id,
                          f"{what} for project: {audit_name} (reference {reference})")

    return redirect(url_for('config.config_products'))

@config_bp.route('/config/connected-features')
@login_required
@settings_reader_required
def connected_features():
    """AIR-01: every way the application or its scan runner reaches another host, whether it is on, where it goes,
    and the page of the setting that turns it on or off. The paths are read-only: each switch stays on its own page,
    except the three integration switches (dependency updates, inbound webhooks, automatic issues), which are the
    registry sections at the top of this page (INTG-SCM-TAB-RETIRE-01 part A; saved by `save_registry_settings`)."""
    from services.outbound_registry import GROUPS, ON, evaluate, feed_summary, in_feed_mode
    from services.setting_registry import DEPENDENCY_UPDATES_PAGE, INTEGRATIONS_INBOUND_PAGE, ISSUE_RULES_PAGE
    settings = current_app.config.get('SETTINGS_SERVICE')
    rows = evaluate(settings)
    # ONBOARD-01 S5: the Intel feed row links to the card on Vuln Intelligence, so it follows the card's own rule.
    from services import intel_feed_card_service
    if not intel_feed_card_service.card_shown(db.session, settings):
        rows = [row for row in rows if row['key'] != 'intel_feed']
    for row in rows:
        endpoint, kwargs = row['settings_link']
        row['href'] = url_for(endpoint, **kwargs)
        # Integrations > Connections is admin only (INTG-03 U4 a): the other two roles that read this page see the
        # row without a link that would only bounce them to the dashboard (INTG-SCM-TAB-RETIRE-01 part D).
        row['linkable'] = current_user.role == 'admin' or not endpoint.startswith('integration_connections.')
    by_group = [(key, title, [r for r in rows if r['group'] == key]) for key, title in GROUPS]
    # INTG-09 part D: the one inbound path (plan §3.6 "Connected features"): not an outbound row, its own box.
    from services.integrations.webhooks.service import inbound_summary
    # (section, title, template, anchor): the anchors are the ones the links to each switch use. The section's own
    # id (`registry.anchor_of`) stays inside the wrapper: a save returns to it.
    registry_sections = [
        (_registry_section(DEPENDENCY_UPDATES_PAGE), lazy_gettext('Dependency updates'),
         'config/partials/registry_section.html', 'dependency-updates'),
        (_registry_section(INTEGRATIONS_INBOUND_PAGE), lazy_gettext('Inbound webhooks'),
         'config/partials/registry_section.html', 'inbound-webhooks'),
        (_registry_section(ISSUE_RULES_PAGE), lazy_gettext('Automatic issues'),
         'config/partials/registry_section.html', 'automatic-issues')]
    # ISSUE-AUTOBIND-01 parts C and D: the installation default issue target card and the approved targets card, for
    # administrators and the security team.
    from routes.issue_target_approvals import approved_card
    from routes.issue_target_defaults import installation_card
    return render_template('config/connected_features.html', groups=by_group,
                           installation_default=installation_card(current_user),
                           approved_targets=approved_card(current_user),
                           on_count=sum(1 for r in rows if r['state'] == ON), total=len(rows),
                           feed_mode=in_feed_mode(settings), feed_counts=feed_summary(rows),
                           inbound=inbound_summary(current_app.config.get('SETTINGS_SERVICE')),
                           registry_sections=registry_sections,
                           network_notes=network_notes(settings))


#: The settings category that no longer exists: its old address answers a redirect (see `settings`).
RETIRED_SCM_CATEGORY = 'scm-integration'


@config_bp.route('/config/settings/<category>')
@login_required
@settings_reader_required
def settings(category):
    if category == RETIRED_SCM_CATEGORY:
        # INTG-SCM-TAB-RETIRE-01 part D: the SCM Integration tab is gone; its switches are on Connected features and
        # the legacy credentials on Integrations > Connections. The target is fixed (`url_for`), never a user value,
        # so there is nothing for utils/safe_redirect.py to check; the query string is dropped on purpose.
        flash(gettext('The SCM Integration tab was retired: its switches are here; the legacy credentials are on '
                      'Integrations › Connections.'), 'info')
        return redirect(url_for('config.connected_features', _anchor='integration-switches'), code=301)

    if category == 'ai-review' and not reads_everything(current_user):
        # Was admin-only; widened to include sec_admin (AI review governs
        # security triage decisions — that's sec_admin's territory). po stays
        # blocked, unchanged from before.
        from flask import abort
        abort(403)

    if category == 'branding' and current_user.role != 'admin':
        from flask import abort
        abort(403)

    from flask import current_app
    settings_service = current_app.config.get('SETTINGS_SERVICE')
    settings = settings_service.get_all()
    
    # Map category to display name and icon
    category_meta = {
        'authentication': {'title': lazy_gettext('Authentication & SSO'), 'icon': 'shield'},
        'mail': {'title': lazy_gettext('Mail Configuration'), 'icon': 'send'},
        'application': {'title': lazy_gettext('Application Settings'), 'icon': 'sliders-horizontal'},
        'scans': {'title': lazy_gettext('Scans'), 'icon': 'flask-conical'},
        'ai-review': {'title': lazy_gettext('AI Review'), 'icon': 'bot'},
        'advisory': {'title': lazy_gettext('Advisory'), 'icon': 'shield-check'},
        'siem': {'title': lazy_gettext('SIEM Forwarding'), 'icon': 'network'},
        'branding': {'title': lazy_gettext('Instance Branding'), 'icon': 'id-card'},
    }
    
    meta = category_meta.get(category, category_meta['application'])
    
    # Filter keys by selected category (registry defined at module level as
    # SETTINGS_META, shared with update_settings()/reveal_setting() below).
    category_keys = [k for k in SETTINGS_META if k[2] == category]
    
    # Group by sub-category (maintain order)
    grouped_sub = {}
    
    # Define sub-group order for some categories
    sub_group_order = {
        'authentication': ['Keycloak'],
        'application': ['General', 'Filters', 'Grading'],
        'scans': ['General', 'Runner', 'Scanner selection'],
        'ai-review': ['General', 'OpenRouter', 'OpenRouter Routing', 'Google AI Studio', 'Custom OpenAI-Compatible', 'Provider Priority', 'False Positive Automation'],
        'branding': ['General', 'Broadcast Banners', 'Visual Assets'],
    }
    
    # Pre-populate sub-groups to ensure order
    if category in sub_group_order:
        for sub in sub_group_order[category]:
            grouped_sub[sub] = []
    
    existing_settings = {s.key: s for s in settings}
    # I18N-05: the description the page shows is always the (translated) SETTINGS_META one, passed on its own. The
    # row copies below keep the stored description, and nothing here writes a description to the database.
    display_descriptions = {key: desc for key, desc, cat, sub in category_keys}

    for key, desc, cat, sub in category_keys:
        if sub not in grouped_sub:
            grouped_sub[sub] = []
            
        from models import SystemSetting
        is_secret = key in SECRET_SETTING_KEYS
        if key in existing_settings:
            # A detached copy for display: changing the row itself on a GET
            # (as this did) gets flushed with the next query in the request.
            row = existing_settings[key]
            grouped_sub[sub].append(SystemSetting(key=key, value=_page_value(key, row.value),
                                                  description=row.description, is_secret=is_secret))
        else:
            mock = SystemSetting(key=key, value=_displayed_setting_value(key, existing_settings),
                                 description=None, is_secret=is_secret)
            grouped_sub[sub].append(mock)
    # SET-06: a section with no settings and no body of its own gets no tab (Application's "Scans" was one: its
    # settings moved to the Scans page and only a Test Connection button was left).
    grouped_sub = {sub: rows for sub, rows in grouped_sub.items()
                   if rows or sub in SETTINGS_CUSTOM_BODY_SECTIONS}
    # Determine active auth provider for UI badges
    auth_provider = 'gitlab'
    if 'General' in grouped_sub:
        for s in grouped_sub['General']:
            if s.key == 'AUTH_PROVIDER':
                auth_provider = (s.value or 'gitlab').lower()
                break

    # sec_admin can edit ai-review/siem/scans/advisory settings server-side
    # (see update_settings()/reveal_setting() below) — the page must render
    # those categories as editable for sec_admin too, not just full admin.
    is_readonly = (current_user.role != 'admin' and category not in SEC_ADMIN_SETTINGS_CATEGORIES) \
        or is_read_only(current_user)   # KC-03: a manager reads every category it opens, never edits

    # Get next report schedule and last report audit log if in mail category
    next_report_time = None
    next_dev_report_time = None
    last_report_log = None
    if category == 'mail':
        try:
            # OPS-02 S4: from the Mail settings. The scheduler's own job was read before, and only the one worker that
            # runs the scheduler has it, so on the other workers the line was missing.
            from services.locale_service import format_ldate
            from services.report_service import next_weekly_report
            settings_service = current_app.config['SETTINGS_SERVICE']

            def shown(when):
                return f"{format_ldate(when, 'MMMEdHm')} {when.strftime('%Z')}".strip()
            next_report_time = shown(next_weekly_report(settings_service, 'weekly_manager_report'))
            if parse_bool(settings_service.get('ENABLE_DEV_REPORTS'), False, key='ENABLE_DEV_REPORTS'):
                next_dev_report_time = shown(next_weekly_report(settings_service, 'weekly_developer_report'))
        except Exception as e:
            current_app.logger.warning(f"Could not get next report time: {e}")

        try:
            last_report_log = (AuditLog.query
                               .filter(AuditLog.action.in_([
                                   'weekly_report_sent',
                                   'weekly_report_sent_manual',
                                   'weekly_report_failed'
                               ]))
                               .order_by(AuditLog.timestamp.desc())
                               .first())
        except Exception as e:
            current_app.logger.warning(f"Could not get last report audit log: {e}")

    # SET-05: why automatic FP application is or is not acting.
    fp_gate = None
    # INT-03 part 6 (K3 = 1): whether the licence leaves AI review out (the page says so; see _ai_review_licence_note).
    ai_review_licence = None
    ai_review_limit = None
    # INT-06-H: the administrator's "Included AI service" card (services/ai_gateway_card.py: None for every other role).
    ai_gateway = None
    # ONBOARD-01 part E: installation-level AI review display state, computed once per request with no outbound call.
    ai_state = None
    if category == 'ai-review':
        try:
            from services.ai_review_service import get_auto_fp_gate_overview
            fp_gate = get_auto_fp_gate_overview(current_app.config.get('SETTINGS_SERVICE'))
        except Exception:
            logger.warning("Could not build the automatic FP gate overview", exc_info=True)
            db.session.rollback()
        ai_review_licence = _ai_review_licence_note()
        ai_review_limit = _ai_review_limit_note()
        ai_gateway = _ai_gateway_card(settings_service)
        from services.ai_review_state import state as get_ai_review_state
        ai_state = get_ai_review_state(settings_service)

    test_endpoints = {sub: url_for(endpoint) for (cat, sub), endpoint in SETTINGS_TEST_ENDPOINTS.items()
                      if cat == category}

    # SET-02: the category's registry section, validated and saved on its own (group C on Scans).
    # (section, title, template) for each registry group on this tab.
    registry_sections = []
    advisory_status = None
    signing_status = None
    if category == 'scans':
        from services.setting_registry import (CI_RECIPES_PAGE, COVERAGE_PAGE, RESOURCES_PAGE, RUNNER_PAGE,
                                               SCANS_IMPORT_PAGE)
        registry_sections = [
            (_registry_section(SCANS_IMPORT_PAGE), lazy_gettext('Import and scan stream identity'),
             'config/partials/registry_section.html'),
            (_registry_section(COVERAGE_PAGE), lazy_gettext('Coverage policy'), 'config/partials/registry_section.html'),
            (_registry_section(RUNNER_PAGE), lazy_gettext('Scan runner'), 'config/partials/registry_section.html'),
            (_registry_section(RESOURCES_PAGE), lazy_gettext('Scanner container resources'),
             'config/partials/registry_resources.html'),
            (_registry_section(CI_RECIPES_PAGE), lazy_gettext('CI recipes'), 'config/partials/registry_section.html'),
        ]
    elif category == 'advisory':
        from services.setting_registry import ADVISORY_CONTENT_PAGE, ADVISORY_CPE_PAGE, ADVISORY_DATA_PAGE
        registry_sections = [
            (_registry_section(ADVISORY_DATA_PAGE), lazy_gettext('Advisory data'), 'config/partials/advisory_data.html'),
            (_registry_section(ADVISORY_CONTENT_PAGE), lazy_gettext('Package matching and content check'),
             'config/partials/advisory_content.html'),
            # CPE-02 part 4: the CPE check's switches, the NVD key and the NVD file upload.
            (_registry_section(ADVISORY_CPE_PAGE), lazy_gettext('CPE check'), 'config/partials/advisory_cpe.html'),
            # CPE-02 part 14: the administrator-approved package -> CPE product mappings (no registry keys).
            (None, lazy_gettext('CPE package mappings'), 'config/partials/advisory_cpe_mappings.html'),
        ]
        advisory_status = _advisory_status()
        advisory_status['cpe_mappings'] = _cpe_mappings_for_page()
    elif category == 'ai-review':
        from services.setting_registry import AI_LIMITS_PAGE
        registry_sections = [(_registry_section(AI_LIMITS_PAGE), lazy_gettext('Budgets, prompt size and caching'),
                              'config/partials/registry_section.html')]
    elif category == 'mail':
        from services.setting_registry import REPORT_SCHEDULE_PAGE, SCAN_REPORTS_PAGE
        registry_sections = [(_registry_section(REPORT_SCHEDULE_PAGE), lazy_gettext('Weekly report schedule'),
                              'config/partials/registry_section.html'),
                             # RPT-02 part 3: how long a scan report's file is kept (admin only, confirmed).
                             (_registry_section(SCAN_REPORTS_PAGE), lazy_gettext('Scan reports'),
                              'config/partials/registry_section.html'),
                             # RPT-03: the electronic seal's signing key (its own upload; no registry keys).
                             (None, lazy_gettext('Electronic seal'), 'config/partials/_scan_report_signing.html')]
        signing_status = _scan_report_signing_status()
    elif category == 'branding':
        # The addresses of the footer's "Source code" link (SOURCE_CODE_URL, OSS-01 R-02) and of the website link
        # (WEBSITE_URL); the tab is admin-only.
        from services.setting_registry import LINKS_PAGE
        registry_sections = [(_registry_section(LINKS_PAGE), lazy_gettext('Links'),
                              'config/partials/registry_section.html')]
    elif category == 'authentication':
        # LOGIN-02 hotfix (0.8.3): where "Continue" on the sign-in page goes (KEYCLOAK_IDP_HINT).
        from services.setting_registry import SIGN_IN_PAGE
        registry_sections = [(_registry_section(SIGN_IN_PAGE), lazy_gettext('Sign-in page'),
                              'config/partials/registry_section.html')]

    return render_template('settings.html', 
                           category_meta=meta, 
                           current_category=category,
                           registry_sections=registry_sections, advisory_status=advisory_status,
                           signing_status=signing_status,
                           moved_notes=SETTINGS_MOVED_NOTES,
                           test_endpoints=test_endpoints,
                           select_toggles=SETTINGS_SELECT_TOGGLES,
                           switches=SETTINGS_SWITCHES,
                           shown_defaults=_shown_defaults(),
                           repository_scanners=SETTINGS_REPOSITORY_SCANNERS, dast_scanner=SETTINGS_DAST_SCANNER,
                           feed_mode=_feed_mode_on(),
                           # PROD-02-F2-4: Registry packs written in the rule set setting that no scan uses (switch off)
                           semgrep_registry_ignored=_semgrep_registry_ignored(),
                           active_auth_provider=auth_provider,
                           grouped_settings=grouped_sub,
                           group_labels=SETTINGS_GROUP_LABELS,
                           display_descriptions=display_descriptions,
                           setting_labels=SETTINGS_LABELS,
                           next_report_time=next_report_time,
                           next_dev_report_time=next_dev_report_time,
                           last_report_log=last_report_log,
                           is_readonly=is_readonly,
                           fp_gate=fp_gate,
                           ai_review_licence=ai_review_licence,
                           ai_review_limit=ai_review_limit,
                           ai_gateway=ai_gateway,
                           ai_state=ai_state,
                           network_notes=network_notes(current_app.config.get('SETTINGS_SERVICE')))


def _scan_report_signing_status():
    """RPT-03: the electronic seal card's state (`scan_report_signing.certificate_status`): the certificate summary
    and where the key comes from, never the key. A failure to read leaves the page without the card's state."""
    from services import scan_report_signing
    try:
        return scan_report_signing.certificate_status()
    except Exception as exc:
        db.session.rollback()
        log_internal_error('SCAN_REPORT_SIGNING_STATUS', exc)
        return None


def _ai_review_licence_note():
    """What the AI Review settings page says about the licence (INT-03 part 6, plan section 3): `{'href': ...}` (the
    licence on Vuln Intelligence) when a licence is in force and active but does not grant AI review, which keeps AI
    review off whatever this page sets; None otherwise. A licence that is not active is the band's to say, above every
    page. A licence that cannot be read leaves the page without the note, never without the page."""
    from services import licence_service
    try:
        state = licence_service.licence_status()
    except Exception:
        logger.warning("AI Review settings: the licence could not be read", exc_info=True)
        db.session.rollback()
        return None
    if not licence_service.not_granted(licence_service.RIGHT_AI_REVIEW, state):
        return None
    return {'href': url_for('config.config_vuln_intel', _anchor='intel-licence')}


def _ai_review_limit_note():
    """PROD-05-E: the licence's AI review limit and its use for the AI Review settings page
    (`licence_usage_service.ai_review_usage`), with the link to the licence page; None without
    SECOPS_LICENCE_REQUIRED (answered before anything is read), without an active licence, or with a licence that
    names no AI review limit. A count that cannot be read leaves the page without the note, never without the page."""
    from services import licence_usage_service
    try:
        usage = licence_usage_service.ai_review_usage(db.session)
    except Exception:
        logger.warning("AI Review settings: the AI review count could not be read", exc_info=True)
        db.session.rollback()
        return None
    if usage is None:
        return None
    from services.ai_review_service import own_provider_usable
    # The limit stops only the included AI service; with an own provider usable the band says reviews continue.
    return dict(usage, href=url_for('licence.page'), own_provider=own_provider_usable(
        current_app.config.get('SETTINGS_SERVICE')))


def _ai_gateway_card(settings_service):
    """INT-06-H: the "Included AI service" card of the AI Review tab (`ai_gateway_card.card_view`): None unless the
    user is an administrator. A failure to build it leaves the page without the card, never without the page."""
    from services import ai_gateway_card
    try:
        return ai_gateway_card.card_view(settings_service, current_user)
    except Exception:
        logger.warning("AI Review settings: the included AI service card could not be built", exc_info=True)
        db.session.rollback()
        return None


@config_bp.route('/config/settings/update', methods=['POST'])
@login_required
@security_config_required
def update_settings():
    from flask import current_app
    settings_service = current_app.config.get('SETTINGS_SERVICE')
    is_full_admin = current_user.role == 'admin'

    # SET-06: the page posts every field; only a value that differs from what the page showed is written. A save
    # used to write all of them (one change reported "Successfully updated 21 settings"), which also froze a value
    # shown from the environment into the database.
    from models import SystemSetting
    rows = {row.key: row for row in db.session.query(SystemSetting).all()}
    thresholds_refused = _grade_thresholds_out_of_order(request.form, rows)
    if thresholds_refused:
        flash(gettext('Grade thresholds must be in order A > B > C > D; the thresholds were not saved.'), "warning")
    changes = []
    skipped_out_of_scope = 0
    # SET-02: a key the setting registry owns is saved only through its own validated form
    # (save_registry_settings). Written from here it would skip its type, bounds and confirmation.
    from services.setting_registry import spec_for as registry_spec
    skipped_registry = 0
    ignored = []
    # A secret's field is posted empty (the page never carries the stored value). Empty keeps the stored secret; the
    # only way to clear one is its "Clear" box, `clear_secret__<KEY>`.
    clear_prefix = 'clear_secret__'
    cleared_secrets = {k[len(clear_prefix):] for k in request.form if k.startswith(clear_prefix)}
    marker_refused = []
    try:
        for key in request.form:
            if key.startswith(clear_prefix):
                continue
            values = request.form.getlist(key)
            if key == 'MANUAL_SCAN_SCANNERS':
                checked = [v.strip() for v in values if v.strip()]
                kept = _scanner_names_kept(_displayed_setting_value(key, rows))
                value = ','.join(checked + [name for name in kept if name not in checked])
            else:
                value = values[0]
            if key in ('csrf_token', 'active_category', 'active_section') or value == '********' or value == '*********':
                continue

            if registry_spec(key) is not None:
                skipped_registry += 1
                continue

            # Security review L1: a key this page does not own is ignored, for an admin too (INTEL_LICENCE was written
            # from here past install_licence). Logged after the loop; no error page, as for the registry's keys.
            if not _settings_form_owns(key):
                ignored.append(key)
                continue

            # sec_admin may only write keys belonging to security-tooling
            # categories (ai-review/siem/scans/advisory) — the submitted form
            # only shows one category's fields, but nothing in the request itself
            # stops a crafted POST from including keys from other categories
            # (e.g. MAIL_PASSWORD, KEYCLOAK_CLIENT_SECRET), so this has to be
            # enforced server-side per key, not just via which page rendered it.
            if not is_full_admin and SETTINGS_KEY_CATEGORY.get(key) not in SEC_ADMIN_SETTINGS_CATEGORIES:
                skipped_out_of_scope += 1
                continue

            if key in SECRET_SETTING_KEYS:
                if key in cleared_secrets:
                    value = ''
                elif not value.strip():
                    continue  # blank keeps the stored secret

            # SEC-24: a typed value that starts with the sealed marker would be unreadable the moment it is stored
            # (every reader takes the marker for an encrypted value). It is not saved; one sentence says so below.
            if carries_sealed_marker(value):
                marker_refused.append(key)
                continue

            shown = _displayed_setting_value(key, rows)
            # SEC-24: a row this page prints that holds unreadable sealed-marker text shows as empty, so an unchanged
            # field would compare equal and the row could never be corrected from here. The save writes what the page
            # showed (the posted value) over it; its audit line says "changed" (there is no old value to quote).
            repaired = _plain_row_unreadable(key, rows)
            if not repaired and _setting_form_value(key, value) == _setting_form_value(key, shown):
                continue
            if thresholds_refused and key in _GRADE_THRESHOLDS:
                continue

            is_secret = key in SECRET_SETTING_KEYS

            if key in ('MANAGER_REPORT_RECIPIENTS', 'UPLOAD_HEALTH_DIGEST_RECIPIENTS'):
                email_pattern = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')
                raw_emails = [e.strip() for e in str(value).split(',') if e.strip()]
                valid_emails = []
                invalid_emails = []
                for e in raw_emails:
                    if email_pattern.match(e):
                        valid_emails.append(e)
                    else:
                        invalid_emails.append(e)
                value = ', '.join(valid_emails)
                if invalid_emails:
                    flash(gettext('Ignored invalid email address(es): %(value)s', value=', '.join(invalid_emails)), "warning")

            if key in ('AI_FP_CONFIDENCE_THRESHOLD', 'AI_FP_MIN_PRECISION'):
                try:
                    numeric_value = float(value)
                    if not 0 <= numeric_value <= 1:
                        raise ValueError
                    value = str(numeric_value)
                except (TypeError, ValueError):
                    flash(gettext('%(value)s must be between 0 and 1.', value=key.replace('_', ' ').title()), "warning")
                    continue
            elif key == 'AI_FP_MIN_ASSESSED_SAMPLES':
                try:
                    numeric_value = int(value)
                    if numeric_value < 0:
                        raise ValueError
                    value = str(numeric_value)
                except (TypeError, ValueError):
                    flash(gettext('AI FP minimum assessed samples must be zero or greater.'), "warning")
                    continue
            elif key in ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_IMAGE_SCAN_ENABLED',
                         'MANUAL_SCAN_BUILD_SCA_ENABLED'):
                normalised = str(value).strip().lower()
                if normalised not in ('true', 'false', '1', '0'):
                    flash(gettext('%(key)s must be true or false.', key=key), 'warning')
                    continue
                value = 'true' if normalised in ('true', '1') else 'false'
                if key == 'MANUAL_SCAN_BUILD_SCA_ENABLED' and value == 'true':
                    # INT-09 part 9: while the feed is on, Dependency-Check reads only the database the updater builds on
                    # the scanner database volume, and a build resolves only through the installation's own Maven
                    # registry (K7). Without either it is not switched on, with a sentence; switching the feed on later
                    # does not undo it (the gate refuses the scan when it is queued and when its Job is built), and the
                    # switch can still be turned off.
                    if _feed_mode_on():
                        from services import manual_scan_service
                        scan_settings = manual_scan_service.get_settings(current_app)
                        if not scan_settings.scanner_db_volume:
                            flash(gettext('Build-required SCA cannot be switched on while the intel feed is on and no '
                                          'scanner database volume is set: Dependency-Check would download its NVD data '
                                          'from the internet. Set MANUAL_SCAN_SCANNER_DB_VOLUME first.'), 'warning')
                            continue
                        if not scan_settings.build_registry_profile:
                            flash(gettext('Build-required SCA cannot be switched on while the intel feed is on and no '
                                          'Maven registry profile of your own is enabled: the build would resolve its '
                                          'dependencies from public Maven Central. Add your Maven repository under '
                                          'Package Registries first.'), 'warning')
                            continue
                    # Manual scan 07-2: the build sandbox runs only from its own pinned image; without it there is no
                    # sandbox to switch on.
                    from services import manual_scan_service as _manual_scans
                    if not _manual_scans.build_image_pinned(_manual_scans.get_settings(current_app).build_image):
                        flash(gettext('Build-required SCA cannot be switched on while the build sandbox image is not set: '
                                      'set MANUAL_SCAN_BUILD_IMAGE (Settings > Scans > Runner) to an immutable reference '
                                      '(<image>@sha256:...) first.'), 'warning')
                        continue
            elif key == 'HINTS_DEFAULT_FREQUENCY':
                from services.hints import FREQUENCIES
                if value not in FREQUENCIES:
                    flash(gettext('Hint frequency must be one of: %(value)s.', value=', '.join(FREQUENCIES)), "warning")
                    continue
            elif key == 'DEFAULT_LOCALE':
                from services.locale_service import SUPPORTED_LOCALES, normalize_locale
                locale_code = normalize_locale(value)
                if locale_code is None:
                    flash(gettext('Default language must be one of: %(value)s.', value=', '.join(SUPPORTED_LOCALES)), "warning")
                    continue
                value = locale_code
            elif key in ('CUSTOM_OPENAI_MAX_TOKENS', 'OPENROUTER_MAX_TOKENS'):
                try:
                    numeric_value = int(value)
                    if not 256 <= numeric_value <= 65536:
                        raise ValueError
                    value = str(numeric_value)
                except (TypeError, ValueError):
                    label = "OpenRouter max tokens" if key == 'OPENROUTER_MAX_TOKENS' else "Custom OpenAI max tokens"
                    flash(gettext('%(label)s must be between 256 and 65536.', label=label), "warning")
                    continue
            elif key == 'AI_REVIEW_MAX_CONCURRENT_JOBS':
                try:
                    numeric_value = int(value)
                    if not 1 <= numeric_value <= 16:
                        raise ValueError
                    value = str(numeric_value)
                except (TypeError, ValueError):
                    flash(gettext('AI Review max concurrent jobs must be between 1 and 16.'), "warning")
                    continue
            elif key.startswith('GRADE_') and key != 'GRADING_ENABLED':
                problem = _grade_value_problem(key, value)
                if problem:
                    flash(problem, "warning")
                    continue
                value = str(int(str(value).strip()))

            hidden = is_secret or repaired or bool(getattr(rows.get(key), 'is_secret', False))
            settings_service.stage(key, value, is_secret=is_secret)
            changes.append((key, shown, value, hidden))

        if ignored:
            # Names only, never a value; repr() keeps a crafted name on one line, and the list is bounded.
            logger.warning("Settings save by %r ignored %d field(s) this page does not own: %s",
                           getattr(current_user, 'id', None), len(ignored),
                           ', '.join(repr(key[:80]) for key in ignored[:20]) + (' ...' if len(ignored) > 20 else ''))

        active_category = request.form.get('active_category', 'application')

        if changes:
            from services.branding_service import BrandingService
            # Only the changed keys, old -> new; a secret's values never enter the audit log (or the SIEM).
            detail = '; '.join(f"{key}: changed" if hidden else f"{key}: {_audit_value(old)} → {_audit_value(new)}"
                               for key, old, new, hidden in changes)
            _commit_decision_audit('settings_update', target_type='system_setting',
                detail=f"Changed {len(changes)} setting(s) in {active_category}: {detail}")
            BrandingService.invalidate_cache()
            labels = [_setting_label(key) for key, _old, _new, _hidden in changes]
            if len(changes) == 1:
                flash(gettext('Saved: %(value)s.', value=labels[0]), "success")
            else:
                flash(ngettext('Saved %(num)s change: %(value)s.',
                               'Saved %(num)s changes: %(value)s.',
                               len(changes), value=', '.join(labels)), "success")
        elif not marker_refused:
            flash(gettext('No changes to save.'), "info")
        if marker_refused:
            flash(sealed_marker_message(), "warning")
        if skipped_out_of_scope > 0:
            flash(ngettext('%(num)s setting was outside your permitted categories and was not saved.',
                           '%(num)s settings were outside your permitted categories and were not saved.',
                           skipped_out_of_scope), "warning")
        if skipped_registry:
            flash(ngettext('%(num)s setting has its own section with validation and was not saved here.',
                           '%(num)s settings have their own section with validation and were not saved here.',
                           skipped_registry),
                  "warning")

        # Back to the tab that was open (SET-06): the form carries it, the page opens the fragment.
        section = request.form.get('active_section', '')
        anchor = f"section-{section}" if re.fullmatch(r'[A-Za-z0-9-]{1,60}', section or '') else None
        return redirect(url_for('config.settings', category=active_category, _anchor=anchor))

    except Exception:
        db.session.rollback()
        raise

@config_bp.route('/config/settings/reveal', methods=['POST'])
@login_required
@security_config_required
def reveal_setting():
    from flask import current_app
    settings_service = current_app.config.get('SETTINGS_SERVICE')

    data = request.get_json() or {}
    key = data.get('key')

    if not key:
        return jsonify({"success": False, "message": gettext('Key is required')}), 400

    # Only this page's own keys (SETTINGS_META) are shown. A registry secret (setting_registry.SECRET_KEYS, INT-03
    # part 2) is write-only, and no other stored value (a product's clone token, the installed licence) is a setting
    # of this page: none of them reaches an answer from here.
    from services.setting_registry import SECRET_KEYS as write_only_keys
    if not isinstance(key, str) or key not in SETTINGS_KEY_CATEGORY or key in write_only_keys:
        return jsonify({"success": False, "message": gettext('Setting not found')}), 404

    if current_user.role != 'admin' and SETTINGS_KEY_CATEGORY.get(key) not in SEC_ADMIN_SETTINGS_CATEGORIES:
        return jsonify({"success": False, "message": gettext('You do not have permission to reveal this setting')}), 403

    val = settings_service.get(key)
    if val is None and _stored_secret_unreadable(settings_service, key):
        # SEC-24: stored, and it does not open with this installation's key (the read logged its name and reason).
        return jsonify({"success": False, "message": secret_unreadable_message()}), 409
    if val is None:
        return jsonify({"success": False, "message": gettext('Setting not found')}), 404

    log_action('secret_reveal', detail=f"Revealed secret value for setting: {key}")
    from utils.cache_headers import no_store
    return no_store(jsonify({"success": True, "value": val}))
        
@config_bp.route('/config/test/smtp', methods=['POST'])
@login_required
@admin_required
def test_smtp():
    from flask_mail import Message, Mail
    from flask import current_app
    
    data = request.get_json() or {}
    settings_service = current_app.config.get('SETTINGS_SERVICE')
    
    server = data.get('MAIL_SERVER') or settings_service.get('MAIL_SERVER')
    port = data.get('MAIL_PORT') or settings_service.get('MAIL_PORT', 587)
    use_tls = data.get('MAIL_USE_TLS') or settings_service.get('MAIL_USE_TLS', 'true')
    user = data.get('MAIL_USERNAME') or settings_service.get('MAIL_USERNAME')
    password = data.get('MAIL_PASSWORD') or settings_service.get('MAIL_PASSWORD')
    
    if password in ('********', '*********'):
        password = settings_service.get('MAIL_PASSWORD')
    if not password and _stored_secret_unreadable(settings_service, 'MAIL_PASSWORD'):
        # SEC-24: the stored password does not open; nothing is sent, and the sentence says why.
        return jsonify({"success": False, "message": secret_unreadable_message()})

    from flask import Flask
    temp_app = Flask(__name__)
    temp_app.config.update(
        MAIL_SERVER=server,
        MAIL_PORT=ascii_int(str(port or ''), minimum=1, maximum=65535) or 587,
        MAIL_USE_TLS=parse_bool(use_tls, True, key='MAIL_USE_TLS'),
        MAIL_USERNAME=user,
        MAIL_PASSWORD=password
    )
    from services.email_service import send_with_timeout  # Flask-Mail has no timeout of its own
    temp_mail = Mail(temp_app)
    
    recipient_email = current_user.email
    sender_email = user or "secops@example.com"
    
    try:
        with temp_app.app_context():
            msg = Message("Sabotix Connection Test",
                          sender=sender_email,
                          recipients=[recipient_email])
            msg.body = "This is a test email to verify your Sabotix SMTP configuration. Successfully connected!"
            send_with_timeout(temp_mail, msg, timeout=10)
        log_action('smtp_test', detail="Sent test email via SMTP configuration")
        return jsonify({"success": True, "message": gettext('Connection successful. Test email sent to %(email)s', email=current_user.email)})
    except Exception as e:
        # The JSON diagnostic is the point of a connection test (SEC-07 b). The audit row goes to the audit log and
        # the SIEM, so it names the exception class and a reference only (SEC-10).
        reference = log_internal_error('SMTP_TEST', e)
        log_action('smtp_test', detail=f"Failed SMTP test: {type(e).__name__} (reference {reference})")
        # SEC-11: the kind of failure and the reference; the text stays in the log (Fortify CWE-201).
        return jsonify({"success": False, "message": describe_connection_failure('SMTP_TEST', e, 'the SMTP server')})

@config_bp.route('/config/mail/test-manager-report')
@login_required
@admin_required
def test_manager_report():
    """Generates the weekly manager report and streams it back to the browser for previewing"""
    from flask import make_response, current_app
    
    report_service = ReportService(app=current_app)
    pdf_bytes = report_service.generate_pdf_report()
    
    if not pdf_bytes:
        flash(gettext('Failed to generate PDF report.'), "danger")
        return redirect(url_for('config.settings', category='mail'))
        
    response = make_response(pdf_bytes)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = content_disposition('Weekly_Security_Report_Preview.pdf', 'inline')
    return response

@config_bp.route('/config/mail/send-manager-report-now', methods=['POST'])
@login_required
@admin_required
def send_manager_report_now():
    """Manually triggers sending the weekly manager report email immediately."""
    from flask import current_app
    
    report_service = ReportService(app=current_app)
    success, message, count = report_service.send_weekly_report(return_details=True)
    
    if success:
        log_action('weekly_report_sent_manual', detail=f"Manually sent weekly manager report to {count} recipient(s)")
        flash(message, "success")
    else:
        log_action('weekly_report_failed', detail=f"Failed manual manager report send: {message}")
        flash(message, "danger")
        
    return redirect(url_for('config.settings', category='mail'))

@config_bp.route('/config/test/keycloak', methods=['POST'])
@login_required
@admin_required
def test_keycloak():
    import requests
    from flask import current_app
    
    data = request.get_json() or {}
    settings_service = current_app.config.get('SETTINGS_SERVICE')
    
    url = (data.get('KEYCLOAK_URL') or settings_service.get('KEYCLOAK_URL', 'http://localhost:8080')).rstrip('/')
    realm = data.get('KEYCLOAK_REALM') or settings_service.get('KEYCLOAK_REALM', 'master')
    
    if not _is_safe_url(url):
        return jsonify({"success": False, "message": gettext('URL is not allowed (internal/private addresses blocked).')})
    
    metadata_url = f"{url}/realms/{realm}/.well-known/openid-configuration"
    try:
        resp = requests.get(metadata_url, timeout=10)
        if resp.status_code == 200:
            log_action('keycloak_test', detail=f"Successful Keycloak connection test to realm '{realm}'")
            return jsonify({"success": True, "message": gettext("Successfully fetched Keycloak metadata for realm '%(realm)s'", realm=realm)})
        else:
            return jsonify({"success": False, "message": gettext('Keycloak Error: %(status_code)s', status_code=resp.status_code)})
    except Exception as e:
        return jsonify({"success": False,
                        "message": describe_connection_failure('KEYCLOAK_TEST', e, 'Keycloak')})


@config_bp.route('/config/test/ai-review', methods=['POST'])
@login_required
@security_config_required
def test_ai_review():
    from flask import current_app
    import requests
    import json
    
    data = request.get_json() or {}
    settings_service = current_app.config.get('SETTINGS_SERVICE')
    
    is_google = 'GOOGLE_AI_STUDIO_API_KEY' in data or 'GOOGLE_AI_STUDIO_MODEL' in data or data.get('provider') == 'google'
    is_custom = data.get('provider') == 'custom' or any(k in data for k in ('CUSTOM_OPENAI_ENDPOINT', 'CUSTOM_OPENAI_API_KEY', 'CUSTOM_OPENAI_MODEL'))
    
    if is_google:
        api_key = data.get('GOOGLE_AI_STUDIO_API_KEY') or settings_service.get('GOOGLE_AI_STUDIO_API_KEY')
        if api_key in ('********', '*********'):
            api_key = settings_service.get('GOOGLE_AI_STUDIO_API_KEY')
        model = (data.get('GOOGLE_AI_STUDIO_MODEL_TRIAGE')
                 or data.get('GOOGLE_AI_STUDIO_MODEL_DECISION')
                 or data.get('GOOGLE_AI_STUDIO_MODEL')
                 or (settings_service.get('GOOGLE_AI_STUDIO_MODEL_TRIAGE') if settings_service else None)
                 or (settings_service.get('GOOGLE_AI_STUDIO_MODEL_DECISION') if settings_service else None)
                 or (settings_service.get('GOOGLE_AI_STUDIO_MODEL') if settings_service else None)
                 or 'gemini-3.1-flash-lite')
        
        if not api_key and _stored_secret_unreadable(settings_service, 'GOOGLE_AI_STUDIO_API_KEY'):
            return jsonify({"success": False, "message": secret_unreadable_message()})      # SEC-24
        if not api_key:
            return jsonify({"success": False, "message": gettext('Missing Google AI Studio API Key')})
            
        # GOOGLE-KEY-LOG: the key travels in Google's `x-goog-api-key` header, never in the URL a requests error names.
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        headers = {'Content-Type': 'application/json', 'x-goog-api-key': api_key}
        # GEMINI4-01: the same generationConfig as the review call, so a thinking model has room to answer.
        from services.ai_review_service import _google_generation_config, google_reply_text
        payload = {
            'contents': [{'parts': [{'text': 'Say "Connection Successful" if you can hear me. Respond in JSON: {"status": "ok"}'}]}],
            'generationConfig': _google_generation_config(model, 50)
        }
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=60)
            if resp.status_code == 200:
                resp_json = resp.json()
                candidates = resp_json.get('candidates', [])
                parts = candidates[0].get('content', {}).get('parts', []) if candidates else []
                content = google_reply_text(parts)
                if not content:
                    return jsonify({"success": False, "message": gettext('Google AI Studio returned HTTP 200 but empty response content.')})
                log_action('ai_test', detail=f"Successful Google AI Studio connection test with model {model}")
                return jsonify({"success": True, "message": gettext('Google AI Studio API Connection Successful!')})
            else:
                try:
                    error_data = resp.json() if resp.content else {}
                    error_msg = error_data.get('error', {}).get('message', gettext('Status code %(code)s', code=resp.status_code))
                except Exception:
                    error_msg = gettext('Status code %(code)s', code=resp.status_code)
                return jsonify({"success": False, "message": gettext('Google AI Studio Error: %(error_msg)s', error_msg=error_msg)})
        except Exception as e:
            # SEC-11, GOOGLE-KEY-LOG: a requests error names the URL. The key is no longer in it, and the log keeps
            # the exception's class only, so no later change to the URL can bring the key back into the log.
            return jsonify({"success": False,
                            "message": describe_connection_failure('AI_TEST_GOOGLE', e, 'Google AI Studio',
                                                                   log_text=False)})

    if is_custom:
        api_key = data.get('CUSTOM_OPENAI_API_KEY') or settings_service.get('CUSTOM_OPENAI_API_KEY')
        endpoint = data.get('CUSTOM_OPENAI_ENDPOINT') or settings_service.get('CUSTOM_OPENAI_ENDPOINT')
        model = data.get('CUSTOM_OPENAI_MODEL') or settings_service.get('CUSTOM_OPENAI_MODEL')
        if api_key in ('********', '*********'):
            api_key = settings_service.get('CUSTOM_OPENAI_API_KEY')
        if not api_key and _stored_secret_unreadable(settings_service, 'CUSTOM_OPENAI_API_KEY'):
            return jsonify({"success": False, "message": secret_unreadable_message()})      # SEC-24
        if not api_key or not endpoint or not model:
            return jsonify({"success": False, "message": gettext('Missing custom endpoint, model, or API key')})
        try:
            resp = requests.post(endpoint.rstrip('/'), headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json'}, json={'model': model, 'messages': [{'role': 'user', 'content': 'Say "Connection Successful" if you can hear me. Respond in JSON: {"status": "ok"}'}], 'max_tokens': 50}, timeout=60)
            if resp.status_code == 200:
                content = (resp.json().get('choices') or [{}])[0].get('message', {}).get('content', '')
                if not content:
                    return jsonify({"success": False, "message": gettext('Custom endpoint returned HTTP 200 but empty response content.')})
                log_action('ai_test', detail=f"Successful custom OpenAI-compatible connection test with model {model}")
                return jsonify({"success": True, "message": gettext('Custom OpenAI-compatible API Connection Successful!')})
            return jsonify({"success": False, "message": gettext('Custom endpoint Error: %(status_code)s', status_code=resp.status_code)})
        except Exception as e:
            # GOOGLE-KEY-LOG: an administrator's endpoint may carry a token in its query, which a requests error names.
            return jsonify({"success": False,
                            "message": describe_connection_failure('AI_TEST_CUSTOM', e, 'the custom endpoint',
                                                                   log_text=False)})

    # SEC-24: the stored pair has one reader; it does not fall back to the older name when the stored key cannot be read.
    from services.ai_review_service import openrouter_api_key
    api_key = data.get('OPENAI_API_KEY') or data.get('OPENROUTER_API_KEY') or openrouter_api_key(settings_service)
    model = (
        data.get('AI_REVIEW_MODEL')
        or data.get('AI_REVIEW_MODEL_DECISION')
        or data.get('AI_REVIEW_MODEL_TRIAGE')
        or settings_service.get('AI_REVIEW_MODEL_DECISION')
        or settings_service.get('AI_REVIEW_MODEL_TRIAGE')
        or settings_service.get('AI_REVIEW_MODEL')
        or 'google/gemini-3.8-flash:floor'
    )
    
    if api_key in ('********', '*********'):
        api_key = openrouter_api_key(settings_service)

    if not api_key and (_stored_secret_unreadable(settings_service, 'OPENAI_API_KEY')
                        or _stored_secret_unreadable(settings_service, 'OPENROUTER_API_KEY')):
        return jsonify({"success": False, "message": secret_unreadable_message()})          # SEC-24
    if not api_key:
        return jsonify({"success": False, "message": gettext('Missing OpenAI / OpenRouter API Key')})

    url = 'https://openrouter.ai/api/v1/chat/completions'
    headers = {
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json',
        'HTTP-Referer': product_identity.OPENROUTER_REFERER,
        'X-Title': product_identity.OPENROUTER_TITLE_CONNECTION_TEST
    }

    payload = {
        'model': model,
        'messages': [
            {'role': 'user', 'content': 'Say "Connection Successful" if you can hear me. Respond in JSON: {"status": "ok"}'}
        ],
        'max_tokens': 50,
    }

    try:
        # Matches the 60s timeout the real review pipeline uses
        # (services/ai_review_service.py _call_openrouter) — reasoning-heavy
        # models can legitimately take longer than the old 15s cutoff,
        # which was reporting false "Connection Failed" for working models.
        resp = requests.post(url, headers=headers, json=payload, timeout=60)
        if resp.status_code == 200:
            content = (resp.json().get('choices') or [{}])[0].get('message', {}).get('content', '')
            if not content:
                return jsonify({"success": False, "message": gettext('OpenRouter returned HTTP 200 but an empty response body — the model may be unavailable or misconfigured.')})
            log_action('ai_test', detail=f"Successful OpenRouter connection test with model {model}")
            return jsonify({"success": True, "message": gettext('OpenRouter API Connection Successful!')})
        else:
            try:
                error_data = resp.json() if resp.content else {}
                error_msg = error_data.get('error', {}).get('message', gettext('Status code %(code)s', code=resp.status_code))
            except:
                error_msg = gettext('Status code %(code)s', code=resp.status_code)
            return jsonify({"success": False, "message": gettext('OpenRouter Error: %(error_msg)s', error_msg=error_msg)})
    except Exception as e:
        return jsonify({"success": False, "message": describe_connection_failure('AI_TEST_OPENROUTER', e, 'OpenRouter')})

@config_bp.route('/config/audit')
@login_required
@config_viewer_required
def audit_log():
    """Admin-only view of the audit log with filtering and pagination."""
    from services.audit_log_service import (
        read_audit_filters, build_audit_query, build_detail_contexts
    )
    from sqlalchemy import false as sa_false
    page = request.args.get('page', 1, type=int)
    per_page = 100

    filters, filter_errors = read_audit_filters(request.args)
    query = build_audit_query(db.session, filters)
    if filter_errors:
        # Show nothing rather than a result that ignores part of the question.
        for message in filter_errors:
            flash(message, 'danger')
        query = query.filter(sa_false())

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    logs = pagination.items
    audit_contexts = build_detail_contexts(db.session, logs)
    # AUDIT-11: each row's target page and its detail with the ids as links, for the list and the detail window.
    from services.audit_links import build_target_links, detail_html
    target_links = build_target_links(db.session, logs, audit_contexts)
    detail_links = {log.id: detail_html(log.detail, log.action) for log in logs}

    # Distinct action types for filter dropdown
    action_types = [r[0] for r in db.session.query(AuditLog.action).distinct().order_by(AuditLog.action)]
    # A3: Target Type is a select of the types the log holds. A value from an old link stays selectable even when no
    # row carries it, so the select shows what the link filters on.
    target_types = [r[0] for r in db.session.query(AuditLog.target_type).filter(AuditLog.target_type.isnot(None))
                    .distinct().order_by(AuditLog.target_type)]
    if filters.get('target_type') and filters['target_type'] not in target_types:
        target_types.append(filters['target_type'])
    # The filters that are set, each with the address that drops just that one (the empty state shows them).
    active_filter_chips = []
    for key, value in filters.items():
        remaining = {k: v for k, v in filters.items() if k != key}
        active_filter_chips.append({'key': key, 'value': value, 'remove_url': url_for('config.audit_log', **remaining)})

    return render_template('audit.html',
                           logs=logs,
                           pagination=pagination,
                           filters=filters,
                           filter_user=filters.get('user', ''),
                           filter_action=filters.get('action', ''),
                           filter_actor_type=filters.get('actor_type', ''),
                           filter_token_query=filters.get('token_query', ''),
                           filter_target_type=filters.get('target_type', ''),
                           filter_target_id=filters.get('target_id', ''),
                           filter_q=filters.get('q', ''),
                           filter_date_from=filters.get('date_from', ''),
                           filter_date_to=filters.get('date_to', ''),
                           filter_project=filters.get('project', ''),
                           filter_environment_id=filters.get('environment_id', ''),
                           filter_errors=filter_errors,
                           ai_review_agree_note=(filters.get('action') == 'ai_review_agree'),
                           action_types=action_types,
                           target_types=target_types,
                           active_filter_chips=active_filter_chips,
                           audit_contexts=audit_contexts,
                           target_links=target_links,
                           detail_links=detail_links)


# Newest rows an audit CSV export carries; a larger result is cut and labelled.
AUDIT_EXPORT_MAX_ROWS = 50000


@config_bp.route('/config/audit/export')
@login_required
@config_viewer_required
def export_audit_log():
    """Export filtered audit log as a CSV with formula injection defense and bounded limits."""
    import csv
    import io
    from datetime import datetime, timezone
    from flask import Response, stream_with_context
    from services.audit_log_service import read_audit_filters, build_audit_query
    from utils.audit import log_action, human_actor

    filters, filter_errors = read_audit_filters(request.args)
    if filter_errors:
        return Response(gettext('Audit export refused: %(errors)s', errors=' '.join(filter_errors)) + '\n',
                        status=400, mimetype='text/plain')
    query = build_audit_query(db.session, filters)
    # The export's own audit row is written before the body streams, and other requests keep writing rows. The file
    # is the log as it stood now: nothing newer than the newest row at this point is counted or streamed.
    newest_id = db.session.query(db.func.max(AuditLog.id)).scalar() or 0
    query = query.filter(AuditLog.id <= newest_id)

    # Count first, so the label and the audit row are known before the first byte goes out. The count runs on the
    # query that has no LIMIT (a count over a LIMITed query counts the cap, not the matches) and no ORDER BY.
    matching = query.order_by(None).count()
    truncated = matching > AUDIT_EXPORT_MAX_ROWS
    count = min(matching, AUDIT_EXPORT_MAX_ROWS)

    from utils.csv_safe import safe_cell as _sanitize      # RPT-02: the one formula defence, shared with the reports

    header = [
        'Event ID',
        'Timestamp (UTC)',
        'Actor Type',
        'Actor Name',
        'Actor Email',
        'Actor Role',
        'API Token ID',
        'API Token Prefix',
        'Action',
        'Target Type',
        'Target ID',
        'IP Address',
        'Detail',
    ]
    # Columns, not entities: a Row is a tuple, so a streamed batch leaves no objects in the identity map. The body
    # carries exactly `count` rows, the number the header and the audit row state.
    stream_query = (query.with_entities(
        AuditLog.id, AuditLog.timestamp, AuditLog.actor_type, AuditLog.user_name, AuditLog.user_email,
        AuditLog.user_role, AuditLog.api_token_id, AuditLog.api_token_prefix, AuditLog.action,
        AuditLog.target_type, AuditLog.target_id, AuditLog.ip_address, AuditLog.detail)
        .limit(count).yield_per(1000))

    def csv_lines():
        """The header line, then one line per row, each written by a one-row writer on a reused buffer."""
        buffer = io.StringIO()
        writer = csv.writer(buffer)

        def line(cells):
            buffer.seek(0)
            buffer.truncate(0)
            writer.writerow(cells)
            return buffer.getvalue()

        yield line(header)
        for row in stream_query:
            yield line([
                row.id,
                row.timestamp.isoformat() if row.timestamp else '',
                _sanitize(row.actor_type),
                _sanitize(row.user_name),
                _sanitize(row.user_email),
                _sanitize(row.user_role),
                row.api_token_id or '',
                _sanitize(row.api_token_prefix),
                _sanitize(row.action),
                _sanitize(row.target_type),
                _sanitize(row.target_id),
                _sanitize(row.ip_address),
                _sanitize(row.detail),
            ])

    filter_summary = ', '.join(f"{k}={v}" for k, v in sorted(filters.items())) or 'none'
    truncated_note = f" TRUNCATED at the {AUDIT_EXPORT_MAX_ROWS} newest rows" if truncated else ''
    log_action('audit_export', target_type='audit_log',
               detail=f"Exported {count} audit records{truncated_note} (filters: {filter_summary})",
               actor=human_actor(current_user))

    # A cut-off export must not pass for a complete one: the file name, a
    # header and the audit row all say so.
    suffix = '_TRUNCATED' if truncated else ''
    filename = f"audit_log_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}{suffix}.csv"
    return Response(
        stream_with_context(csv_lines()),
        mimetype='text/csv',
        headers={'Content-Disposition': content_disposition(filename),
                 'X-Audit-Export-Truncated': 'true' if truncated else 'false',
                 'X-Audit-Export-Rows': str(count)}
    )


@config_bp.route('/config/exclusion-inventory', methods=['GET'])
@login_required
@config_viewer_required
def exclusion_inventory():
    """Returns read-only diagnostic inventory of all projects affected by policy exclusion."""
    from services.project_policy_service import ProjectPolicyService
    inventory = ProjectPolicyService.get_exclusion_transition_inventory(db.session)
    return jsonify(inventory)


# ---------------------------------------------------------------------------
# Phase 5 — Universal Parser Management UI
# ---------------------------------------------------------------------------

@config_bp.route('/config/parsers')
@login_required
@config_viewer_required
def list_parsers():
    from models.native import NativeParserDefinition
    custom_parsers = db.session.query(NativeParserDefinition).filter_by(is_active=True).order_by(NativeParserDefinition.name).all()
    
    predefined = [
        {
            "name": "Trivy Scan", 
            "format": "JSON",
            "findings_path": "$.Results[*].Vulnerabilities",
            "mappings": {"title": "VulnerabilityID", "severity": "Severity", "description": "Description", "mitigation": "FixedVersion", "component_name": "PkgName", "component_version": "InstalledVersion", "cve": "VulnerabilityID"}
        },
        {
            "name": "Snyk Scan", 
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "title", "severity": "severity", "description": "description", "mitigation": "fixedIn", "component_name": "package", "component_version": "version", "cve": "identifiers.CVE[0]"}
        },
        {
            "name": "SARIF", 
            "format": "JSON",
            "findings_path": "$.runs[*].results",
            "mappings": {"title": "ruleId", "severity": "level", "description": "message.text", "mitigation": "None", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "ZAP Scan", 
            "format": "XML",
            "findings_path": ".//alertitem",
            "mappings": {"title": "alert", "severity": "riskdesc", "description": "desc", "mitigation": "solution", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Fortify Scan", 
            "format": "ZIP+FVDL",
            "findings_path": ".//vulnerability",
            "mappings": {"title": "ClassInfo/Type", "severity": "Fortify Priority Order: Rule Impact, Accuracy, Probability + InstanceInfo/Confidence (fallback InstanceInfo/InstanceSeverity)", "description": "ClassInfo/Description", "mitigation": "None", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Dependency Check Scan", 
            "format": "XML/JSON",
            "findings_path": ".//dependencies/dependency/vulnerabilities/vulnerability",
            "mappings": {"title": "name", "severity": "severity", "description": "description", "mitigation": "None", "component_name": "../fileName", "component_version": "None", "cve": "name"}
        },
        {
            "name": "CycloneDX SBOM", 
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "id", "severity": "ratings[0].severity", "description": "description", "mitigation": "recommendation", "component_name": "affects[0].ref", "component_version": "None", "cve": "id"}
        },
        {
            "name": "Gitleaks Scan", 
            "format": "JSON",
            "findings_path": "$[*]",
            "mappings": {"title": "RuleID", "severity": "Critical", "description": "Description", "mitigation": "Rotate credentials", "component_name": "File", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Trufflehog Scan", 
            "format": "JSONL",
            "findings_path": "lines",
            "mappings": {"title": "DetectorName", "severity": "Verified (Critical/High)", "description": "DetectorName", "mitigation": "Rotate credentials", "component_name": "SourceMetadata.Data.Filesystem.file", "component_version": "None", "cve": "None"}
        },
        # PARSE-01
        {
            "name": "Semgrep JSON Report",
            "format": "JSON",
            "findings_path": "$.results",
            "mappings": {"title": "extra.metadata.cwe / check_id", "severity": "extra.severity", "description": "extra.message", "mitigation": "extra.fix", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Bandit Scan",
            "format": "JSON",
            "findings_path": "$.results",
            "mappings": {"title": "test_id: issue_text", "severity": "issue_severity", "description": "issue_text + code", "mitigation": "None", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Gosec Scanner",
            "format": "JSON",
            "findings_path": "$.Issues",
            "mappings": {"title": "rule_id: details", "severity": "severity", "description": "details + code", "mitigation": "None", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "SonarQube Scan",
            "format": "JSON (Web API export or sonar-report)",
            "findings_path": "$.issues (VULNERABILITY) + $.hotspots",
            "mappings": {"title": "rule: message", "severity": "severity / impacts / vulnerabilityProbability", "description": "message + rule", "mitigation": "None", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        # PARSE-02
        {
            "name": "Anchore Grype",
            "format": "JSON",
            "findings_path": "$.matches",
            "mappings": {"title": "artifact.name - vulnerability.id", "severity": "vulnerability.severity", "description": "vulnerability.description", "mitigation": "vulnerability.fix.versions", "component_name": "artifact.name", "component_version": "artifact.version", "cve": "vulnerability.id or relatedVulnerabilities[CVE-*]"}
        },
        {
            "name": "NPM Audit v7+ Scan",
            "format": "JSON",
            "findings_path": "$.vulnerabilities.*.via[advisory objects]",
            "mappings": {"title": "via.title", "severity": "via.severity (moderate = Medium)", "description": "via.title, range, nodes, effects", "mitigation": "fixAvailable", "component_name": "via.name", "component_version": "None", "cve": "None"}
        },
        {
            "name": "pip-audit Scan",
            "format": "JSON",
            "findings_path": "$.dependencies[*].vulns",
            "mappings": {"title": "name - id", "severity": "Medium (pip-audit states none)", "description": "description", "mitigation": "fix_versions", "component_name": "name", "component_version": "version", "cve": "id or aliases[CVE-*]"}
        },
        {
            "name": "GitLab SAST Report",
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "name (message before schema 15)", "severity": "severity", "description": "description", "mitigation": "solution", "component_name": "None", "component_version": "None", "cve": "None", "cwe": "identifiers[type=cwe]", "file_path": "location.file", "line": "location.start_line"}
        },
        {
            "name": "GitLab Dependency Scanning Report",
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "name (message before schema 15)", "severity": "severity", "description": "description", "mitigation": "solution", "component_name": "location.dependency.package.name", "component_version": "location.dependency.version", "cve": "identifiers[type=cve]"}
        },
        {
            "name": "GitLab Container Scan",
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "name (message before schema 15)", "severity": "severity", "description": "description", "mitigation": "solution", "component_name": "location.dependency.package.name", "component_version": "location.dependency.version", "cve": "identifiers[type=cve]"}
        },
        {
            "name": "GitLab Secret Detection Report",
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "name (message before schema 15)", "severity": "severity", "description": "description (secret masked)", "mitigation": "solution or rotate credentials", "component_name": "None", "component_version": "None", "cve": "None", "file_path": "location.file", "line": "location.start_line"}
        },
        {
            "name": "GitLab DAST Report",
            "format": "JSON",
            "findings_path": "$.vulnerabilities",
            "mappings": {"title": "name (message before schema 15)", "severity": "severity", "description": "description", "mitigation": "solution", "component_name": "None", "component_version": "None", "cve": "None", "cwe": "identifiers[type=cwe]", "file_path": "location.hostname + location.path"}
        },
        # PARSE-03
        {
            "name": "Checkov Scan",
            "format": "JSON",
            "findings_path": "$.results.failed_checks (one report, or a list per framework)",
            "mappings": {"title": "check_name", "severity": "severity (null reads as Medium)", "description": "check_id, resource, file_line_range", "mitigation": "None", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "KICS Scan",
            "format": "JSON",
            "findings_path": "$.queries[*].files[*]",
            "mappings": {"title": "query_name", "severity": "severity", "description": "description, actual_value", "mitigation": "remediation or expected_value", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Nuclei Scan",
            "format": "JSONL/JSON",
            "findings_path": "lines, or $[*]",
            "mappings": {"title": "info.name", "severity": "info.severity", "description": "info.description, matched-at", "mitigation": "info.remediation", "component_name": "None", "component_version": "None", "cve": "info.classification.cve-id[0]"}
        },
        {
            "name": "Burp Scan",
            "format": "XML",
            "findings_path": "/issues/issue",
            "mappings": {"title": "name", "severity": "severity", "description": "issueDetail, issueBackground", "mitigation": "remediationDetail, remediationBackground", "component_name": "None", "component_version": "None", "cve": "None"}
        },
        {
            "name": "Tenable Scan",
            "format": ".nessus XML",
            "findings_path": "//ReportHost/ReportItem",
            "mappings": {"title": "@pluginName", "severity": "@severity (0-4)", "description": "synopsis, description, plugin_output", "mitigation": "solution", "component_name": "None", "component_version": "None", "cve": "cve[0]"}
        },
        {
            "name": "OpenVAS Parser",
            "format": "XML",
            "findings_path": "//report/results/result",
            "mappings": {"title": "nvt/name", "severity": "severity (CVSS score), else threat", "description": "nvt/tags, description", "mitigation": "nvt/solution", "component_name": "None", "component_version": "None", "cve": "nvt/refs/ref[@type='cve'][0]"}
        },
        # PARSE-13
        {
            "name": "Snyk Code Scan",
            "format": "SARIF JSON (snyk code test --sarif)",
            "findings_path": "$.runs[*].results",
            "mappings": {"title": "rule shortDescription (CWE first)", "severity": "level (error High, warning Medium, note Low)", "description": "message.text, properties.priorityScore", "mitigation": "rule help: best practices", "component_name": "None", "component_version": "None", "cve": "None", "cwe": "rule properties.cwe[0]", "file_path": "locations[0] artifactLocation.uri", "line": "locations[0] region.startLine"}
        }
    ]
    
    from services import scanner_catalog_service as catalog
    from services.parsers import predefined_parser_keys
    scanners = [
        {
            'tool': t,
            'parser': catalog.parser_label(t),
            'closing': catalog.closing_capability(t),
            'parser_choice': (f"custom:{t.parser_definition_id}" if t.parser_definition_id is not None
                              else f"builtin:{t.parser_key}"),
        }
        for t in catalog.list_catalog(db.session)
    ]
    # list_catalog() writes the built-in defaults on first view; keep them.
    db.session.commit()
    # PARSE-06: the daily snapshot; "unavailable" (None) if it cannot be read, never "all healthy".
    try:
        from services.parser_health_service import health
        parser_health = health(db.session)
    except Exception:
        db.session.rollback()
        parser_health = None
    return render_template(
        'config/parsers.html', predefined=predefined, custom_parsers=custom_parsers,
        scanners=scanners, scanner_categories=catalog.CATEGORIES,
        builtin_parser_keys=predefined_parser_keys(),
        can_edit_scanners=current_user.role in ('admin', 'sec_admin'),
        parser_health=parser_health,
    )


def _scanner_form_values(form):
    """Catalog fields from a submitted form. The parser arrives as `builtin:<key>` or `custom:<id>`."""
    def split(value):
        return [part.strip() for part in re.split(r'[,\n]', value or '') if part.strip()]
    parser_key = parser_definition_id = None
    choice = (form.get('parser') or '').strip()
    if choice.startswith('builtin:'):
        parser_key = choice[len('builtin:'):] or None
    elif choice.startswith('custom:'):
        try:
            parser_definition_id = int(choice[len('custom:'):])
        except ValueError:
            parser_definition_id = -1  # fails validation as "does not exist"
    return {
        'parser_key': parser_key,
        'parser_definition_id': parser_definition_id,
        'category': (form.get('category') or '').strip() or None,
        'aliases': split(form.get('aliases')),
        'sarif_drivers': split(form.get('sarif_drivers')),
    }


def _describe_scanner(tool):
    from services import scanner_catalog_service as catalog
    return (f"{tool.name}: parser={catalog.parser_label(tool)}, category={tool.category or '-'}, "
            f"aliases={tool.aliases or []}, sarif_drivers={tool.sarif_drivers or []}, "
            f"import_enabled={tool.import_enabled}")


@config_bp.route('/config/parsers/scanners', methods=['POST'])
@login_required
@security_config_required
def create_scanner():
    from services import scanner_catalog_service as catalog
    values = _scanner_form_values(request.form)
    tool, errors = catalog.create_entry(db.session, name=request.form.get('name'), **values)
    if errors:
        db.session.rollback()
        for error in errors:
            flash(error, 'danger')
        return redirect(url_for('config.list_parsers'))
    _commit_decision_audit('scanner_catalog_create', target_type='scan_tool', target_id=tool.id,
        detail=_describe_scanner(tool))
    flash(gettext("Scanner '%(name)s' added to the catalog.", name=tool.name), 'success')
    return redirect(url_for('config.list_parsers'))


@config_bp.route('/config/parsers/scanners/<int:tid>', methods=['POST'])
@login_required
@security_config_required
def update_scanner(tid):
    from models.native import NativeScanTool
    from services import scanner_catalog_service as catalog
    tool = db.session.get(NativeScanTool, tid)
    if tool is None or (tool.parser_key is None and tool.parser_definition_id is None):
        abort(404)
    before = _describe_scanner(tool)
    errors = catalog.update_entry(db.session, tool, **_scanner_form_values(request.form))
    if errors:
        db.session.rollback()
        for error in errors:
            flash(error, 'danger')
        return redirect(url_for('config.list_parsers'))
    _commit_decision_audit('scanner_catalog_update', target_type='scan_tool', target_id=tool.id,
        detail=f"{before} -> {_describe_scanner(tool)}")
    flash(gettext("Scanner '%(name)s' updated.", name=tool.name), 'success')
    return redirect(url_for('config.list_parsers'))


@config_bp.route('/config/parsers/scanners/<int:tid>/enabled', methods=['POST'])
@login_required
@security_config_required
def set_scanner_enabled(tid):
    from models.native import NativeScanTool
    from services import scanner_catalog_service as catalog
    tool = db.session.get(NativeScanTool, tid)
    if tool is None or (tool.parser_key is None and tool.parser_definition_id is None):
        abort(404)
    enabled = (request.form.get('enabled') or '').strip().lower() == 'true'
    errors = catalog.set_enabled(db.session, tool, enabled)
    if errors:
        db.session.rollback()
        for error in errors:
            flash(error, 'danger')
        return redirect(url_for('config.list_parsers'))
    _commit_decision_audit('scanner_catalog_enable' if enabled else 'scanner_catalog_disable',
        target_type='scan_tool', target_id=tool.id, detail=_describe_scanner(tool))
    flash(gettext("Scanner '%(name)s' enabled for imports.", name=tool.name) if enabled
          else gettext("Scanner '%(name)s' disabled for imports.", name=tool.name), 'success')
    return redirect(url_for('config.list_parsers'))

@config_bp.route('/config/parsers/new', methods=['GET', 'POST'])
@login_required
@security_config_required
def new_parser():
    from models.native import NativeParserDefinition
    from services.dedup_service import DedupService
    
    if request.method == 'POST':
        name = request.form.get('name')
        file_format = request.form.get('file_format')
        findings_path = request.form.get('findings_path')
        
        field_mappings = {
            "title": request.form.get('map_title'),
            "severity": request.form.get('map_severity'),
            "description": request.form.get('map_description'),
            "mitigation": request.form.get('map_mitigation'),
            "component_name": request.form.get('map_component_name'),
            "component_version": request.form.get('map_component_version'),
            "file_path": request.form.get('map_file_path'),
            "line": request.form.get('map_line'),
            "cve": request.form.get('map_cve'),
            "cwe": request.form.get('map_cwe'),
            "unique_id": request.form.get('map_unique_id')
        }
        
        severity_mapping = {}
        for i in range(1, 6):
            k = request.form.get(f'sev_key_{i}')
            v = request.form.get(f'sev_val_{i}')
            if k and v:
                severity_mapping[k] = v
                
        dedup_fields = request.form.getlist('dedup_fields')
        if not dedup_fields:
            dedup_fields, _ = DedupService.auto_detect_dedup_fields(field_mappings)
            
        parser_def = NativeParserDefinition(
            name=name,
            file_format=file_format,
            findings_path=findings_path,
            field_mappings=field_mappings,
            severity_mapping=severity_mapping,
            dedup_fields=dedup_fields,
            created_by=current_user.email
        )
        
        db.session.add(parser_def)
        try:
            db.session.flush()
            _commit_decision_audit('parser_create', target_type='parser_definition', target_id=parser_def.id,
                detail=f"Created custom parser {name}")
            flash(gettext("Custom parser '%(name)s' created successfully.", name=name), "success")

            return redirect(url_for('config.list_parsers'))
        except Exception as e:
            db.session.rollback()
            logger.error(f"Error creating custom parser: {e}")
            flash(gettext('Database insertion failed. Duplicate name?'), "danger")
            
    return render_template('config/parser_form.html', parser=None)

@config_bp.route('/config/parsers/<int:pid>/edit', methods=['GET', 'POST'])
@login_required
@security_config_required
def edit_parser(pid):
    from models.native import NativeParserDefinition
    parser_def = db.session.query(NativeParserDefinition).filter_by(id=pid, is_active=True).first_or_404()
    
    if request.method == 'POST':
        parser_def.name = request.form.get('name')
        parser_def.file_format = request.form.get('file_format')
        parser_def.findings_path = request.form.get('findings_path')
        
        field_mappings = {
            "title": request.form.get('map_title'),
            "severity": request.form.get('map_severity'),
            "description": request.form.get('map_description'),
            "mitigation": request.form.get('map_mitigation'),
            "component_name": request.form.get('map_component_name'),
            "component_version": request.form.get('map_component_version'),
            "file_path": request.form.get('map_file_path'),
            "line": request.form.get('map_line'),
            "cve": request.form.get('map_cve'),
            "cwe": request.form.get('map_cwe'),
            "unique_id": request.form.get('map_unique_id')
        }
        parser_def.field_mappings = field_mappings
        
        severity_mapping = {}
        for i in range(1, 6):
            k = request.form.get(f'sev_key_{i}')
            v = request.form.get(f'sev_val_{i}')
            if k and v:
                severity_mapping[k] = v
        parser_def.severity_mapping = severity_mapping
        
        dedup_fields = request.form.getlist('dedup_fields')
        if dedup_fields:
            parser_def.dedup_fields = dedup_fields
            
        try:
            _commit_decision_audit('parser_update', target_type='parser_definition', target_id=pid,
                detail=f"Updated custom parser {parser_def.name}")
            flash(gettext("Custom parser '%(name)s' updated successfully.", name=parser_def.name), "success")

            return redirect(url_for('config.list_parsers'))
        except Exception as e:
            db.session.rollback()
            logger.error(f"Error updating custom parser: {e}")
            flash(gettext('Failed to update custom parser.'), "danger")
            
    return render_template('config/parser_form.html', parser=parser_def)

@config_bp.route('/config/parsers/<int:pid>/test', methods=['POST'])
@login_required
@security_config_required
def test_parser(pid):
    from models.native import NativeParserDefinition
    from services.parsers import ParseError
    from services.parsers.universal import UniversalParser
    import io
    
    parser_def = db.session.query(NativeParserDefinition).filter_by(id=pid, is_active=True).first_or_404()
    file = request.files.get('sample_file')
    
    if not file or file.filename == '':
        return jsonify({"success": False, "error": gettext('No sample file uploaded.')}), 400
        
    try:
        u_parser = UniversalParser(parser_def)
        content = file.read()
        
        from io import StringIO, BytesIO
        if isinstance(content, bytes):
            stream = BytesIO(content)
        else:
            stream = StringIO(content)
            
        findings = u_parser.parse(stream, file.filename)
        
        processed = []
        for f in findings[:10]:
            processed.append({
                "title": f.title,
                "severity": f.severity,
                "description": f.description[:200] + "..." if f.description and len(f.description) > 200 else f.description,
                "file_path": f.file_path,
                "component_name": f.component_name,
                "cve": f.cve
            })
            
        return jsonify({
            "success": True,
            "count": len(findings),
            "preview": processed
        })
    except ParseError as e:
        # A problem with the admin's own sample, described for the admin.
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception as e:
        # SEC-10: anything else (a database error included) stays in the log under the reference.
        db.session.rollback()
        reference = log_internal_error('PARSER_TEST', e)
        return jsonify({"success": False, "error": gettext('The parser test failed (reference %(reference)s).', reference=reference)}), 500

@config_bp.route('/config/parsers/<int:pid>/delete', methods=['POST', 'DELETE'])
@login_required
@security_config_required
def delete_parser(pid):
    from models.native import NativeParserDefinition
    parser_def = db.session.query(NativeParserDefinition).filter_by(id=pid, is_active=True).first_or_404()
    name = parser_def.name

    # An enabled catalog scanner reading through this parser would start
    # failing every v3 import. Make the admin decide about the scanner first.
    from services.scanner_catalog_service import scanners_using_definition
    in_use = scanners_using_definition(db.session, pid)
    if in_use:
        flash(gettext("Custom parser '%(name)s' is used by enabled scanner(s): %(value)s. Disable or re-point them first.", name=name, value=', '.join(t.name for t in in_use)), "danger")
        return redirect(url_for('config.list_parsers'))

    parser_def.is_active = False
    try:
        _commit_decision_audit('parser_delete', target_type='parser_definition', target_id=pid,
            detail=f"Soft-deleted custom parser {name}")
        flash(gettext("Custom parser '%(name)s' deleted.", name=name), "success")

    except Exception as e:
        db.session.rollback()
        logger.error(f"Error deleting parser: {e}")
        flash(gettext('Failed to delete custom parser.'), "danger")
        
    return redirect(url_for('config.list_parsers'))


# ---------------------------------------------------------------------------
# PARSE-14 part 2 — the custom parser builder wizard (schema v2)
# ---------------------------------------------------------------------------
# The sample never reaches the database and is not kept on the server: the browser sends it again with every step
# (decision K9 a). Manual mapping, the dry run and activation are admin and sec_admin's (security_config_required);
# the AI card is admin's only (K3 b) and, in part 2, always off with its reason (K4 a; the call is part 3).

def _builder_sample(field='sample'):
    """(filename, bytes) of an uploaded sample, or (None, None)."""
    file = request.files.get(field)
    if file is None or not file.filename:
        return None, None
    from services.parser_builder_service import PARSER_SAMPLE_MAX_BYTES
    # Bounded read: one byte past the cap is enough to refuse, and the whole upload (the global limit is the scan
    # import's 256 MB) never sits in memory for a check that needs 8 MB.
    return file.filename, file.read(PARSER_SAMPLE_MAX_BYTES + 1)


def _builder_error(kind, message, status):
    return jsonify({'ok': False, 'kind': kind, 'error': message}), status


def _builder_definition_from_form():
    """The definition document the page sent, or None when it is not a JSON object."""
    import json
    try:
        doc = json.loads(request.form.get('definition') or '')
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _builder_too_large(content):
    from services.parser_builder_service import PARSER_SAMPLE_MAX_BYTES
    if len(content) > PARSER_SAMPLE_MAX_BYTES:
        return _builder_error('too_large', gettext('The sample is larger than %(max)s bytes, the most a builder sample '
                                                   'may be.', max=PARSER_SAMPLE_MAX_BYTES), 413)
    return None


def _builder_ai_state():
    from services import parser_builder_service as builder
    return builder.ai_step_state(current_user.role, current_app.config.get('SETTINGS_SERVICE'))


def _builder_texts():
    """The page script's words (every one through gettext here, none in the script)."""
    return {
        'reupload': gettext('Choose the sample file again to continue.'),
        'no_file': gettext('Choose a sample file first.'),
        'uploading': gettext('Reading the sample…'),
        'running': gettext('Running the dry run…'),
        'saving': gettext('Saving…'),
        'network': gettext('The server could not be reached. Try again.'),
        'invalid_json': gettext('The JSON is not valid: %(error)s'),
        'add_field': gettext('Add field'),
        'remove': gettext('Remove'),
        'path': gettext('Path on the finding'),
        'ancestor': gettext('Path on an enclosing object'),
        'const': gettext('Constant'),
        'concat': gettext('Template'),
        'depth': gettext('depth'),
        'add_transform': gettext('Add transform…'),
        'word': gettext('Scanner word'),
        'add_row': gettext('Add row'),
        'section': gettext('Section'),
        'add_section': gettext('Add section'),
        'remove_section': gettext('Remove section'),
        'guess_done': gettext('First guess from the key names. Nothing was sent anywhere. Check the identity and the severity table before the dry run.'),
        'dry_run_first': gettext('Run the dry run before activating.'),
        'no_sample': gettext('No sample value'),
        'errors_title': gettext('The definition has problems:'),
        'dedup_hint': gettext('Only mapped, non-volatile fields can decide an identity.'),
        'activated': gettext('Activated.'),
        'restored': gettext('A draft from this browser was restored. Choose the sample file again to continue.'),
        'proposing': gettext('Asking the AI provider… this can take a minute.'),
    }


def _builder_config(ai_state, definition=None, doc=None, active_findings=0):
    from services import parser_definition_schema as schema
    from services import parser_builder_service as builder
    return {
        'urls': {
            'inspect': url_for('config.parser_builder_inspect'),
            'dry_run': url_for('config.parser_builder_dry_run'),
            'activate': url_for('config.parser_builder_activate'),
            'request': url_for('config.parser_builder_request'),
            'propose': url_for('config.parser_builder_propose'),
            'list': url_for('config.list_parsers'),
        },
        'vocabulary': {
            'output_fields': list(schema.OUTPUT_FIELDS),
            'required': list(schema.REQUIRED_FIELDS),
            'transforms': {op: {'required': dict(req), 'optional': dict(opt)} for op, (req, opt) in schema.TRANSFORMS.items()},
            'scan_classes': list(schema.SCAN_CLASSES),
            'severities': list(schema.SEVERITIES) if hasattr(schema, 'SEVERITIES') else ['Critical', 'High', 'Medium', 'Low', 'Info'],
            'dedup_allowed': list(schema.DEDUP_FIELDS_ALLOWED),
            'attribute_to_output': dict(schema.ATTRIBUTE_TO_OUTPUT),
            'output_to_attribute': dict(schema.OUTPUT_TO_ATTRIBUTE),
            'file_line_parts': list(schema.FILE_LINE_PARTS),
            'max_ancestor_depth': schema.MAX_ANCESTOR_DEPTH,
            'max_sections': schema.MAX_SECTIONS,
        },
        'limits': {'sample_bytes': builder.PARSER_SAMPLE_MAX_BYTES, 'preview_rows': builder.PREVIEW_ROWS},
        'definition': ({'id': definition.id, 'name': definition.name, 'revision': definition.revision,
                        'active_findings': active_findings, 'schema_version': definition.schema_version}
                       if definition is not None else None),
        'doc': doc,
        'ai': ai_state,
        't': _builder_texts(),
    }


@config_bp.route('/config/parsers/builder')
@login_required
@security_config_required
def parser_builder():
    from models.native import NativeParserDefinition
    from services import parser_builder_service as builder
    from services import parser_definition_schema as schema
    from services import scanner_catalog_service as catalog
    definition, doc, active_findings = None, None, 0
    raw_id = request.args.get('definition')
    if raw_id:
        try:
            definition = db.session.query(NativeParserDefinition).filter_by(id=int(raw_id), is_active=True).first_or_404()
        except ValueError:
            abort(404)
        doc = definition.definition if schema.is_v2(definition) else builder.v1_to_v2(definition)
        active_findings = builder.active_findings_count(db.session, definition)
    ai_state = _builder_ai_state()
    return render_template(
        'config/parser_builder.html', definition=definition, doc=doc, ai_state=ai_state,
        active_findings=active_findings, scanner_categories=catalog.CATEGORIES,
        builder_config=_builder_config(ai_state, definition, doc, active_findings),
        sample_max_bytes=builder.PARSER_SAMPLE_MAX_BYTES)


@config_bp.route('/config/parsers/builder/inspect', methods=['POST'])
@login_required
@security_config_required
def parser_builder_inspect():
    from services import parser_builder_service as builder
    from services.parsers import ParseError
    filename, content = _builder_sample()
    if content is None:
        return _builder_error('no_file', gettext('Choose a sample file first.'), 400)
    too_large = _builder_too_large(content)
    if too_large:
        return too_large
    fmt = builder.detect_format(filename, content)
    if fmt is None:
        return _builder_error('unsupported', gettext(
            'This file is not a JSON, XML or CSV document a definition can read (an archive, a binary report or an '
            'empty file). Describe the scanner and create a coded parser request instead.'), 422)
    try:
        shape = builder.structure(content, fmt, filename)
        doc, notes = builder.first_guess(content, fmt, filename)
    except ParseError as exc:
        return _builder_error('invalid', str(exc), 422)
    payload = {
        'ok': True, 'format': fmt, 'filename': filename, 'sample_bytes': len(content),
        'structure': shape.to_dict(),
        'structure_html': render_template('config/_parser_structure.html', shape=shape, filename=filename),
        'doc': doc, 'notes': notes,
    }
    # PARSE-14 part 3: what the AI step would send, shown before anything is sent (admin only, K3 b).
    ai_state = _builder_ai_state()
    if ai_state is not None and ai_state.get('available'):
        try:
            sk = builder.skeleton(content, fmt, filename)
        except ParseError:
            sk = None
        if sk is not None:
            payload['skeleton'] = {'bytes': sk.bytes, 'too_large': sk.too_large}
            payload['skeleton_html'] = render_template('config/_parser_skeleton.html', sk=sk,
                                                       max_bytes=builder.SKELETON_MAX_BYTES)
    return jsonify(payload)


@config_bp.route('/config/parsers/builder/dry-run', methods=['POST'])
@login_required
@security_config_required
def parser_builder_dry_run():
    from services import parser_builder_service as builder
    filename, content = _builder_sample()
    if content is None:
        return _builder_error('no_file', gettext('Choose a sample file first.'), 400)
    doc = _builder_definition_from_form()
    if doc is None:
        return _builder_error('invalid_definition', gettext('The definition is not a JSON object.'), 400)
    too_large = _builder_too_large(content)
    if too_large:
        return too_large
    scanner = (request.form.get('name') or '').strip() or 'custom'
    preview_rows = None if request.form.get('preview') == 'all' else builder.PREVIEW_ROWS
    report = builder.dry_run(doc, content, filename, scanner=scanner, preview_rows=preview_rows)
    comparison = None
    second_name, second = _builder_sample('second')
    if second is not None and report.ok:
        if len(second) > builder.PARSER_SAMPLE_MAX_BYTES:
            comparison = builder.RunComparison(errors=[gettext('The second sample is larger than %(max)s bytes.',
                                                               max=builder.PARSER_SAMPLE_MAX_BYTES)])
        else:
            comparison = builder.compare_runs(doc, content, second, filename, second_name, scanner=scanner)
    html = render_template('config/_parser_dry_run.html', report=report, comparison=comparison,
                           filename=filename, second_name=second_name, preview_rows=builder.PREVIEW_ROWS)
    return jsonify({'ok': report.ok, 'html': html, 'report': report.to_dict(),
                    'comparison': comparison.to_dict() if comparison is not None else None})


@config_bp.route('/config/parsers/builder/activate', methods=['POST'])
@login_required
@security_config_required
def parser_builder_activate():
    from models.native import NativeParserDefinition
    from services import parser_builder_service as builder
    doc = _builder_definition_from_form()
    if doc is None:
        return _builder_error('invalid_definition', gettext('The definition is not a JSON object.'), 400)
    note = (request.form.get('note') or '').strip()[:500] or None
    # The origin and the model that proposed the definition (PARSE-14 part 3) come from the token the proposal route
    # signed, never from a posted label (review 086 P6): without a valid token the revision is `manual`.
    origin, origin_model = builder.origin_from_token(request.form.get('origin_token'), doc,
                                                     getattr(current_user, 'id', None))
    actor = getattr(current_user, 'email', '') or ''
    raw_id = (request.form.get('definition_id') or '').strip()
    try:
        if raw_id:
            try:
                definition = db.session.query(NativeParserDefinition).filter_by(id=int(raw_id), is_active=True).first()
            except ValueError:
                definition = None
            if definition is None:
                return _builder_error('not_found', gettext('The parser definition does not exist.'), 404)
            result = builder.save_revision(db.session, definition, doc, actor_email=actor, origin=origin, note=note,
                                           origin_model=origin_model)
            if result.blocked:
                db.session.commit()      # the refusal's audit row
                html = render_template('config/_parser_identity_block.html', definition=definition,
                                       active_findings=result.active_findings, changes=result.changes)
                return jsonify({'ok': False, 'blocked': True, 'active_findings': result.active_findings,
                                'changes': result.changes, 'html': html}), 409
            if result.errors:
                db.session.rollback()
                return jsonify({'ok': False, 'errors': result.errors}), 422
            db.session.commit()
            flash(gettext("Custom parser '%(name)s' saved as revision %(n)s.", name=definition.name, n=result.revision),
                  'success')
            return jsonify({'ok': True, 'revision': result.revision, 'redirect': url_for('config.list_parsers')})
        aliases = [a.strip() for a in re.split(r'[,\n]', request.form.get('aliases') or '') if a.strip()]
        result = builder.activate(
            db.session, name=request.form.get('name') or '', doc=doc, category=(request.form.get('category') or '').strip(),
            aliases=aliases, actor_email=actor, origin=origin, note=note, origin_model=origin_model,
            import_enabled=(request.form.get('import_enabled', '1') != '0'))
        if not result.ok:
            db.session.rollback()
            return jsonify({'ok': False, 'errors': result.errors}), 422
        db.session.commit()
        flash(gettext("Custom parser '%(name)s' is active (revision 1). Imports with scan_type=%(name)s now go through it.",
                      name=result.definition.name), 'success')
        return jsonify({'ok': True, 'definition_id': result.definition.id, 'redirect': url_for('config.list_parsers')})
    except Exception as exc:  # noqa: BLE001 - SEC-10: the reference goes to the log, not to the page
        db.session.rollback()
        reference = log_internal_error('PARSER_BUILDER', exc)
        return _builder_error('internal', gettext('Saving the parser failed (reference %(reference)s).',
                                                  reference=reference), 500)


def _proposal_problem_text(proposal):
    """The proposal's outcome as one sentence for the person (eager gettext: nothing the provider wrote is in it)."""
    from services import parser_builder_service as builder
    texts = {
        'valid': gettext('The proposal passed validation and the dry run. Check it, then run the dry run yourself.'),
        'invalid': ngettext('The last proposal still has %(n)s problem after %(attempts)s attempt(s); it is in the '
                            'editor for you to fix.',
                            'The last proposal still has %(n)s problems after %(attempts)s attempt(s); it is in the '
                            'editor for you to fix.', len(proposal.problems), n=len(proposal.problems),
                            attempts=proposal.attempts),
        'no_definition': gettext('No usable definition came back after %(attempts)s attempt(s). Map the fields by '
                                 'hand.', attempts=proposal.attempts),
        'provider_failed': gettext('The AI provider did not answer. Try again later, or map the fields by hand.'),
        'budget': gettext('The daily AI token budget has no room for this request. Map the fields by hand.'),
        'too_large': gettext('The structure of this sample is larger than %(max)s bytes even with fewer examples and '
                             'less depth, so it is not sent. Map the fields by hand.',
                             max=builder.SKELETON_MAX_BYTES),
        'unreadable': gettext('The sample could not be read.'),
    }
    return texts.get(proposal.outcome, texts['no_definition'])


@config_bp.route('/config/parsers/builder/propose', methods=['POST'])
@login_required
@admin_required
def parser_builder_propose():
    """PARSE-14 part 3: the AI proposal. Admin only (K3 b), offered only while AI review is on and a provider is
    usable (K2 b, rechecked here). Only the redacted skeleton is sent; the answer is validated and dry-run before the
    page sees it, and the call is audited without the sample or the prompt."""
    from services import parser_builder_service as builder
    ai_state = _builder_ai_state()
    if not ai_state or not ai_state.get('available'):
        return _builder_error('ai_off', gettext('AI proposals are not available right now.'), 409)
    filename, content = _builder_sample()
    if content is None:
        return _builder_error('no_file', gettext('Choose a sample file first.'), 400)
    too_large = _builder_too_large(content)
    if too_large:
        return too_large
    fmt = builder.detect_format(filename, content)
    if fmt is None:
        return _builder_error('unsupported', gettext(
            'This file is not a JSON, XML or CSV document a definition can read (an archive, a binary report or an '
            'empty file). Describe the scanner and create a coded parser request instead.'), 422)
    scanner = (request.form.get('name') or '').strip() or 'custom'
    raw_id = (request.form.get('definition_id') or '').strip()
    definition_id = ascii_int(raw_id)
    try:
        proposal = builder.propose(content, fmt, filename, scanner=scanner)
    except Exception as exc:  # noqa: BLE001 - SEC-10: the reference goes to the log, not to the page
        reference = log_internal_error('PARSER_AI_PROPOSAL', exc)
        return _builder_error('internal', gettext('The AI proposal failed (reference %(reference)s).',
                                                  reference=reference), 500)
    builder.audit_proposal(proposal, content=content, definition_id=definition_id)
    # The model's note is provider text: eager gettext with a parameter, escaped by the template (never a LazyString).
    note = gettext('Model note: %(note)s', note=proposal.notes) if proposal.notes else ''
    html = render_template('config/_parser_ai_result.html', proposal=proposal, message=_proposal_problem_text(proposal),
                           note=note)
    editable = proposal.doc if proposal.outcome in ('valid', 'invalid') else None
    token = builder.origin_token(editable, proposal.model, getattr(current_user, 'id', None)) if editable else None
    return jsonify({'ok': proposal.ok, 'outcome': proposal.outcome, 'doc': editable, 'html': html,
                    'model': proposal.model, 'attempts': proposal.attempts, 'origin_token': token})


@config_bp.route('/config/parsers/builder/request', methods=['POST'])
@login_required
@security_config_required
def parser_builder_request():
    """The coded parser request (§6): a Markdown (or JSON) download with the structure, never the sample."""
    import json
    from datetime import datetime, timezone
    from flask import Response
    from services import parser_builder_service as builder
    from services.parsers import ParseError
    scanner = (request.form.get('scanner') or '').strip()[:200] or 'scanner'
    filenames = []
    shape = report = None
    doc = _builder_definition_from_form()
    filename, content = _builder_sample()
    if content is not None:
        filenames.append(filename)
        if len(content) <= builder.PARSER_SAMPLE_MAX_BYTES:
            fmt = builder.detect_format(filename, content)
            if fmt is not None:
                try:
                    shape = builder.structure(content, fmt, filename)
                    if doc is not None:
                        report = builder.dry_run(doc, content, filename, scanner=scanner)
                except ParseError:
                    shape = None
    markdown, data = builder.coded_request(
        scanner=scanner, version=(request.form.get('version') or '').strip()[:100],
        category=(request.form.get('category') or '').strip()[:20], reason=(request.form.get('reason') or '').strip()[:200],
        notes=(request.form.get('notes') or '').strip()[:builder.REQUEST_NOTES_MAX_CHARS], structure=shape,
        attempted_doc=doc,
        dry_run_report=report, requested_by=getattr(current_user, 'email', '') or '', filenames=filenames,
        sample_bytes=(len(content) if content is not None else None))
    slug = re.sub(r'[^A-Za-z0-9._-]+', '-', scanner).strip('-') or 'scanner'
    stamp = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    if request.args.get('format') == 'json':
        body = json.dumps(data, indent=2, ensure_ascii=False)
        return Response(body, mimetype='application/json',
                        headers={'Content-Disposition': content_disposition(f'parser-request-{slug}-{stamp}.json')})
    return Response(markdown, mimetype='text/markdown; charset=utf-8',
                    headers={'Content-Disposition': content_disposition(f'parser-request-{slug}-{stamp}.md')})


@config_bp.route('/config/parsers/<int:pid>/revisions')
@login_required
@security_config_required
def parser_revisions(pid):
    from models.native import NativeParserDefinition, NativeParserDefinitionRevision
    from services import parser_builder_service as builder
    definition = db.session.query(NativeParserDefinition).filter_by(id=pid, is_active=True).first_or_404()
    revisions = (db.session.query(NativeParserDefinitionRevision).filter_by(definition_id=pid)
                 .order_by(NativeParserDefinitionRevision.revision.desc()).all())
    return render_template('config/parser_revisions.html', definition=definition, revisions=revisions,
                           active_findings=builder.active_findings_count(db.session, definition))


@config_bp.route('/config/parsers/<int:pid>/revisions/<int:rev>/rollback', methods=['POST'])
@login_required
@security_config_required
def parser_rollback(pid, rev):
    from models.native import NativeParserDefinition
    from services import parser_builder_service as builder
    definition = db.session.query(NativeParserDefinition).filter_by(id=pid, is_active=True).first_or_404()
    try:
        result = builder.rollback(db.session, definition, rev, actor_email=getattr(current_user, 'email', '') or '')
        if result.blocked:
            db.session.commit()
            flash(ngettext(
                "Rollback refused: revision %(rev)s identifies findings differently, and %(n)s active finding was imported with the current identity. Create a new definition under a new name instead.",
                "Rollback refused: revision %(rev)s identifies findings differently, and %(n)s active findings were imported with the current identity. Create a new definition under a new name instead.",
                result.active_findings, rev=rev, n=result.active_findings), 'danger')
        elif result.errors:
            db.session.rollback()
            flash(gettext('Rollback failed: %(error)s', error='; '.join(result.errors)), 'danger')
        else:
            db.session.commit()
            flash(gettext("Revision %(rev)s of '%(name)s' is active again as revision %(n)s.", rev=rev,
                          name=definition.name, n=result.revision), 'success')
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        reference = log_internal_error('PARSER_ROLLBACK', exc)
        flash(gettext('Rollback failed (reference %(reference)s).', reference=reference), 'danger')
    return redirect(url_for('config.parser_revisions', pid=pid))


@config_bp.route('/config/sla')
@login_required
@config_viewer_required
def sla_index():
    # SLAProductTypeConfig is an ALIAS of SLAProductConfig (both -> the
    # sla_product_type_config table, portfolio level). Querying "both" listed
    # every portfolio override twice — once labelled Product, once Project —
    # while the 35 real project-level rows in SLAProjectConfig were never read.
    from models.native import (SLAInstanceConfig, SLAProductConfig, SLAProjectConfig,
                               SLARiskConfig, NativeProductType, NativeProduct,
                               NativeProject, NativePrioritizationEngine)

    instance_slas = db.session.query(SLAInstanceConfig).all()
    prod_type_slas = db.session.query(SLAProductConfig).all()
    prod_slas = db.session.query(SLAProjectConfig).all()
    risk_slas = db.session.query(SLARiskConfig).all()
    engines = db.session.query(NativePrioritizationEngine).order_by(NativePrioritizationEngine.name).all()

    product_types = db.session.query(NativeProductType).order_by(NativeProductType.name).all()
    # BUG-02: the "Project" override's list (projects, SLAProjectConfig.product_id).
    products = db.session.query(NativeProject).order_by(NativeProject.name).all()

    # Naming in this schema is inverted: NativeProduct aliases
    # NativeProductType (n_product_type) while NativeProject is n_product.
    # SLAProjectConfig.product_id points at n_product, so project-level rows
    # must be named from NativeProject — looking them up in the product-type
    # map is why every one of them rendered as "Unknown Project".
    pt_map = {pt.id: pt.name for pt in product_types}
    prod_map = {p.id: p.name for p in db.session.query(NativeProject).all()}
    engine_map = {e.id: e.name for e in engines}

    global_slas = {s.severity: s.days for s in instance_slas}

    type_groups = {}
    for s in prod_type_slas:
        if s.product_type_id not in type_groups:
            type_groups[s.product_type_id] = {
                'level': 'Product',
                'target_id': s.product_type_id,
                'target_name': pt_map.get(s.product_type_id, 'Unknown Product'),
                'Critical': None, 'High': None, 'Medium': None, 'Low': None, 'Info': None,
                'ids': {}
            }
        type_groups[s.product_type_id][s.severity] = s.days
        type_groups[s.product_type_id]['ids'][s.severity] = s.id

    prod_groups = {}
    for s in prod_slas:
        if s.product_id not in prod_groups:
            prod_groups[s.product_id] = {
                'level': 'Project',
                'target_id': s.product_id,
                'target_name': prod_map.get(s.product_id, 'Unknown Project'),
                'Critical': None, 'High': None, 'Medium': None, 'Low': None, 'Info': None,
                'ids': {}
            }
        prod_groups[s.product_id][s.severity] = s.days
        prod_groups[s.product_id]['ids'][s.severity] = s.id

    pivoted_overrides = list(type_groups.values()) + list(prod_groups.values())

    # Group risk SLA configs by engine for display
    risk_groups = {}
    for r in risk_slas:
        eid = r.engine_id
        if eid not in risk_groups:
            risk_groups[eid] = {'engine_name': engine_map.get(eid, f'Engine #{eid}'), 'rows': []}
        risk_groups[eid]['rows'].append(r)

    return render_template('config/sla.html',
                           global_slas=global_slas,
                           pivoted_overrides=pivoted_overrides,
                           product_types=product_types,
                           products=products,
                           instance_slas=instance_slas,
                           pt_map=pt_map,
                           prod_map=prod_map,
                           risk_groups=risk_groups,
                           engines=engines)

def _sla_days_refusal():
    """The one sentence every SLA write path shows for days outside the bounds (SLA-DAYS-BOUNDS)."""
    from services.sla_service import SLA_DAYS_MIN, SLA_DAYS_MAX
    return gettext('SLA days must be a whole number from %(min)s to %(max)s.', min=SLA_DAYS_MIN, max=SLA_DAYS_MAX)


def _disabled_row_unchanged(row, days_text):
    """A disabled SLA row's stored days, posted back as shown: nothing the person changed (an old disabled row may
    hold 0, which the bounds refuse for a new value)."""
    return (row is not None and not row.enabled and isinstance(days_text, str)
            and days_text.strip() == str(row.days))


@config_bp.route('/config/sla/instance', methods=['POST'])
@login_required
@security_config_required
def add_instance_sla():
    from models.native import SLAInstanceConfig
    from utils.audit import log_action
    
    sla_mapping = {
        'Critical': request.form.get('sla_critical'),
        'High': request.form.get('sla_high'),
        'Medium': request.form.get('sla_medium'),
        'Low': request.form.get('sla_low'),
        'Info': request.form.get('sla_info')
    }
    
    from services.sla_service import parse_sla_days
    # Validate every field before storing any: a refused form changes nothing. A disabled row's old days are shown in
    # the form and posted back unchanged: that is not a change, so it is left as it is.
    stored = {r.severity: r for r in db.session.query(SLAInstanceConfig).all()}
    keep = {sev for sev, days_str in sla_mapping.items() if _disabled_row_unchanged(stored.get(sev), days_str)}
    for sev, days_str in sla_mapping.items():
        if sev not in keep and days_str and days_str.strip() and parse_sla_days(days_str) is None:
            db.session.rollback()
            flash(_sla_days_refusal(), "danger")
            return redirect(url_for('config.sla_index'))

    try:
        for sev, days_str in sla_mapping.items():
            if sev in keep:
                continue
            if days_str and days_str.strip():
                days = parse_sla_days(days_str)
                sla = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
                if sla:
                    sla.days = days
                else:
                    sla = SLAInstanceConfig(severity=sev, days=days)
                    db.session.add(sla)
            else:
                # Delete if cleared
                sla = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
                if sla:
                    db.session.delete(sla)
                    
        db.session.commit()
        flash(gettext('Global SLA defaults updated successfully.'), "success")
        log_action('sla_instance_update', target_type='sla_instance_config', detail="Updated global SLA threshold overrides")
    except Exception as e:
        db.session.rollback()
        flash(gettext('An error occurred while applying updates.'), "danger")
        
    return redirect(url_for('config.sla_index'))

@config_bp.route('/config/sla/overrides/bulk', methods=['POST'])
@login_required
@security_config_required
def bulk_overrides():
    # 'product-type' is the portfolio table, 'product' the project table.
    # This used to import SLAProductConfig for the second one, which is the
    # same class as SLAProductTypeConfig — so every project-level save either
    # wrote to the portfolio table or raised on a product_id it has no column
    # for.
    from models.native import SLAProductConfig, SLAProjectConfig
    from models import db
    from services.sla_service import parse_sla_days, valid_sla_severity

    # First pass: read and check every field. One bad field refuses the whole form and nothing is stored.
    model_of = {'product-type': (SLAProductConfig, 'product_type_id'), 'product': (SLAProjectConfig, 'product_id')}
    changes = []  # (model, id column, target id, severity, days or None for "clear", the stored row or None)
    for key, value in request.form.items():
        if not key.startswith('override_days_'):
            continue
        parts = key.split('_')
        if len(parts) < 5:
            continue
        level, severity = parts[2], parts[4]
        target_id = ascii_int(parts[3])
        if level not in model_of or target_id is None or not valid_sla_severity(severity):
            db.session.rollback()
            flash(gettext('Invalid SLA override field. Nothing was saved.'), "danger")
            return redirect(url_for('config.sla_index'))
        model, id_column = model_of[level]
        sla = db.session.query(model).filter_by(**{id_column: target_id, 'severity': severity}).first()
        days_str = value.strip()
        if _disabled_row_unchanged(sla, days_str):
            continue  # a disabled row's old days, posted back as shown
        days = None
        if days_str:
            days = parse_sla_days(days_str)
            if days is None:
                db.session.rollback()
                flash(_sla_days_refusal(), "danger")
                return redirect(url_for('config.sla_index'))
        changes.append((model, id_column, target_id, severity, days, sla))

    updated = cleared = 0
    for model, id_column, target_id, severity, days, sla in changes:
        if days is None:
            if sla:
                db.session.delete(sla)
                cleared += 1
        elif sla:
            if sla.days != days:
                sla.days = days
                updated += 1
        else:
            db.session.add(model(**{id_column: target_id, 'severity': severity, 'days': days}))
            updated += 1

    try:
        db.session.commit()
        flash(gettext('SLA Overrides updated successfully.'), "success")
        if updated or cleared:
            log_action('sla_override_bulk_update', target_type='sla_override_config',
                       detail=f"Bulk SLA overrides saved: {updated} set, {cleared} cleared")
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error saving bulk SLA overrides: {e}")
        flash(gettext('Failed to apply override updates.'), "danger")

    return redirect(url_for('config.sla_index'))

@config_bp.route('/config/sla/product-type', methods=['POST'])
@login_required
@security_config_required
def add_product_type_sla():
    from models.native import SLAProductTypeConfig
    from utils.audit import log_action
    
    # UX-3 M6: the override modal posts one `target_id`; `product_type_id` is still read for older callers.
    pt_id = request.form.get('target_id') or request.form.get('product_type_id')
    severity = request.form.get('severity')
    days = request.form.get('days')
    
    if not pt_id or not severity or not days:
        flash(gettext('Product, severity, and days are required.'), "danger")
        return redirect(url_for('config.sla_index'))
        
    from services.sla_service import parse_sla_days, valid_sla_severity
    pt_id = ascii_int(pt_id)
    if pt_id is None:
        flash(gettext('Invalid numeric fields provided.'), "danger")
        return redirect(url_for('config.sla_index'))
    if not valid_sla_severity(severity):
        flash(gettext('Invalid severity.'), "danger")
        return redirect(url_for('config.sla_index'))
    days = parse_sla_days(days)
    if days is None:
        flash(_sla_days_refusal(), "danger")
        return redirect(url_for('config.sla_index'))

    sla = db.session.query(SLAProductTypeConfig).filter_by(product_type_id=pt_id, severity=severity).first()
    if sla:
        sla.days = days
        action_detail = f"Updated ProductType({pt_id}) SLA for {severity} to {days} days"
    else:
        sla = SLAProductTypeConfig(product_type_id=pt_id, severity=severity, days=days)
        db.session.add(sla)
        action_detail = f"Added ProductType({pt_id}) SLA for {severity}: {days} days"
        
    try:
        db.session.commit()
        flash(gettext('Product SLA configured successfully.'), "success")
        log_action('sla_product_type_update', target_type='sla_product_type_config', detail=action_detail)
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error saving ProductType SLA: {e}")
        flash(gettext('Failed to save SLA configuration.'), "danger")
        
    return redirect(safe_local_path(request.form.get('redirect_to')) or safe_referrer() or url_for('config.sla_index'))

@config_bp.route('/config/sla/product', methods=['POST'])
@login_required
@security_config_required
def add_product_sla():
    # BUG-02: the project override is SLAProjectConfig (sla_product_config,
    # product_id = the project). SLAProductConfig is the portfolio table; its
    # product_id is a read-only property, so this route raised on every save.
    from models.native import SLAProjectConfig
    from utils.audit import log_action
    
    prod_id = request.form.get('target_id') or request.form.get('product_id')
    severity = request.form.get('severity')
    days = request.form.get('days')
    
    if not prod_id or not severity or not days:
        flash(gettext('Project, severity, and days are required.'), "danger")
        return redirect(url_for('config.sla_index'))
        
    from services.sla_service import parse_sla_days, valid_sla_severity
    prod_id = ascii_int(prod_id)
    if prod_id is None:
        flash(gettext('Invalid numeric fields provided.'), "danger")
        return redirect(url_for('config.sla_index'))
    if not valid_sla_severity(severity):
        flash(gettext('Invalid severity.'), "danger")
        return redirect(url_for('config.sla_index'))
    days = parse_sla_days(days)
    if days is None:
        flash(_sla_days_refusal(), "danger")
        return redirect(url_for('config.sla_index'))

    sla = db.session.query(SLAProjectConfig).filter_by(product_id=prod_id, severity=severity).first()
    if sla:
        sla.days = days
        action_detail = f"Updated Product({prod_id}) SLA for {severity} to {days} days"
    else:
        sla = SLAProjectConfig(product_id=prod_id, severity=severity, days=days)
        db.session.add(sla)
        action_detail = f"Added Product({prod_id}) SLA for {severity}: {days} days"
        
    try:
        db.session.commit()
        flash(gettext('Project SLA configured successfully.'), "success")
        log_action('sla_product_update', target_type='sla_product_config', detail=action_detail)
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error saving Product SLA: {e}")
        flash(gettext('Failed to save SLA configuration.'), "danger")
        
    return redirect(safe_local_path(request.form.get('redirect_to')) or safe_referrer() or url_for('config.sla_index'))

@config_bp.route('/config/sla/<string:level>/<int:cid>/delete', methods=['POST', 'DELETE'])
@login_required
@security_config_required
def delete_sla(level, cid):
    from models.native import SLAInstanceConfig, SLAProductConfig, SLAProjectConfig
    from utils.audit import log_action

    # 'product-type' is the portfolio table, 'product' the project table
    # (BUG-02: 'product' used to delete the portfolio row with the same id).
    model_map = {
        'instance': SLAInstanceConfig,
        'product-type': SLAProductConfig,
        'product': SLAProjectConfig
    }
    
    if level not in model_map:
        flash(gettext('Invalid override level.'), "danger")
        return redirect(url_for('config.sla_index'))
        
    sla = db.session.get(model_map[level], cid)
    if not sla:
        flash(gettext('SLA configuration not found.'), "warning")
        return redirect(url_for('config.sla_index'))
        
    try:
        db.session.delete(sla)
        db.session.commit()
        flash(gettext('SLA configuration deleted successfully.'), "success")
        log_action(f'sla_{level.replace("-", "_")}_delete', target_type=f'sla_{level.replace("-", "_")}_config', detail=f"Deleted {level} SLA rule ID {cid}")
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error deleting SLA: {e}")
        flash(gettext('Failed to delete SLA configuration.'), "danger")
        
    return redirect(url_for('config.sla_index'))


@config_bp.route('/config/sla/risk', methods=['POST'])
@login_required
@security_config_required
def add_risk_sla():
    from models.native import SLARiskConfig, NativePrioritizationEngine
    from utils.audit import log_action

    from services.sla_service import parse_sla_days
    engine_id = ascii_int(request.form.get('engine_id'))
    risk_level = request.form.get('risk_level', '').strip()
    days_text = (request.form.get('days') or '').strip()

    if not engine_id or not risk_level or not days_text:
        flash(gettext('Engine, risk level, and days are all required.'), "warning")
        return redirect(url_for('config.sla_index'))

    if risk_level not in ('urgent', 'needs_action', 'medium', 'low'):
        flash(gettext('Invalid risk level.'), "danger")
        return redirect(url_for('config.sla_index'))

    days = parse_sla_days(days_text)
    if days is None:
        flash(_sla_days_refusal(), "danger")
        return redirect(url_for('config.sla_index'))

    existing = db.session.query(SLARiskConfig).filter_by(engine_id=engine_id, risk_level=risk_level).first()
    if existing:
        existing.days = days
        existing.enabled = True
        action = 'update'
    else:
        db.session.add(SLARiskConfig(engine_id=engine_id, risk_level=risk_level, days=days, enabled=True))
        action = 'create'

    try:
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error saving risk SLA: {e}")
        flash(gettext('An error occurred while applying updates.'), "danger")
        return redirect(url_for('config.sla_index'))
    engine = db.session.get(NativePrioritizationEngine, engine_id)
    log_action(f'sla_risk_{action}', target_type='sla_risk_config',
               detail=f"{action.title()} risk SLA: {risk_level}={days}d on engine '{engine.name if engine else engine_id}'")
    flash(gettext('Risk-based SLA rule saved.'), "success")
    return redirect(url_for('config.sla_index'))


@config_bp.route('/config/sla/risk/<int:cid>/delete', methods=['POST'])
@login_required
@security_config_required
def delete_risk_sla(cid):
    from models.native import SLARiskConfig
    from utils.audit import log_action

    cfg = db.session.get(SLARiskConfig, cid)
    if not cfg:
        flash(gettext('Risk SLA rule not found.'), "warning")
        return redirect(url_for('config.sla_index'))

    db.session.delete(cfg)
    db.session.commit()
    log_action('sla_risk_delete', target_type='sla_risk_config', detail=f"Deleted risk SLA rule ID {cid}")
    flash(gettext('Risk SLA rule deleted.'), "success")
    return redirect(url_for('config.sla_index'))


_ENGINE_WEIGHT_FIELDS = (
    # (weights key, form field, default)
    ('severity', 'w_severity', 30),
    ('exploitability', 'w_exploit', 20),
    ('criticality', 'w_criticality', 15),
    ('data_classification', 'w_data_classification', 10),
    ('compliance', 'w_compliance', 10),
    ('environment', 'w_environment', 5),
    ('has_auth', 'w_has_auth', 5),
    ('external_audience', 'w_ext', 3),
    ('internet_accessible', 'w_net', 2),
)
_ENGINE_NAME_MAX = 255


def _form_int(raw, default):
    """A whole number from a form field: `default` when the field is absent,
    ValueError when it is blank or not a whole number."""
    if raw is None:
        return default
    return int(raw.strip())


def _parse_engine_form(form):
    """(name, weights, risk_thresholds, error) from a prioritization engine form.

    The browser's min/max and `required` are not a check: a blank field was a
    500 (`int('')`), and weights outside 0..100 passed because only their sum
    was tested (-50 and 150 sum to 100). `error` is a translated message, or
    None when the form is acceptable; the thresholds' own rules stay in
    `validate_risk_thresholds`."""
    from services.priority_service import DEFAULT_RISK_THRESHOLDS, validate_risk_thresholds

    name = form.get('name', '').strip()
    if not name:
        return name, None, None, gettext('Engine name is required.')
    if len(name) > _ENGINE_NAME_MAX:
        return name, None, None, gettext('Engine name is too long (at most %(max)s characters).', max=_ENGINE_NAME_MAX)

    weights = {}
    try:
        for key, field, default in _ENGINE_WEIGHT_FIELDS:
            weights[key] = _form_int(form.get(field), default)
    except ValueError:
        return name, None, None, gettext('Each prioritization weight must be a whole number between 0 and 100.')
    if any(not 0 <= value <= 100 for value in weights.values()):
        return name, None, None, gettext('Each prioritization weight must be a whole number between 0 and 100.')
    if sum(weights.values()) != 100:
        return name, None, None, gettext('Total sum of prioritization weights must equal 100%.')

    try:
        risk_thresholds = {
            key: _form_int(form.get(field), DEFAULT_RISK_THRESHOLDS[key])
            for key, field in (('urgent', 't_urgent'), ('needs_action', 't_needs_action'), ('medium', 't_medium'))
        }
    except ValueError:
        return name, None, None, gettext('Risk thresholds must be whole numbers.')
    return name, weights, risk_thresholds, validate_risk_thresholds(risk_thresholds)


def _engine_name_taken(name, exclude_id=None):
    """True when another prioritization engine already has exactly this name.

    `n_prioritization_engine.name` is a plain unique column (case-sensitive), so the
    check is an exact match; `exclude_id` keeps an engine's own name from counting
    when it is saved again."""
    from models.native import NativePrioritizationEngine
    query = db.session.query(NativePrioritizationEngine.id).filter(NativePrioritizationEngine.name == name)
    if exclude_id is not None:
        query = query.filter(NativePrioritizationEngine.id != exclude_id)
    return query.first() is not None


def _engine_name_taken_message():
    return gettext('A prioritization engine with this name already exists.')


@config_bp.route('/config/prioritization-engines', methods=['GET', 'POST'])
@login_required
@security_config_required
def prioritization_engines():
    from models.native import NativePrioritizationEngine, NativeProduct, NativeProductPrioritizationEngine
    from sqlalchemy.exc import IntegrityError
    from services.manual_scan_service import _is_unique_violation
    
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'create':
            description = request.form.get('description', '').strip()
            is_default = request.form.get('is_default') == 'on'

            name, weights, risk_thresholds, form_error = _parse_engine_form(request.form)
            if not form_error and _engine_name_taken(name):
                form_error = _engine_name_taken_message()
            if form_error:
                flash(form_error, "danger")
            else:
                try:
                    if is_default:
                        db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
                    
                    engine = NativePrioritizationEngine(
                        name=name,
                        description=description,
                        is_default=is_default,
                        weights=weights,
                        risk_thresholds=risk_thresholds
                    )
                    db.session.add(engine)
                    _commit_decision_audit('create_prioritization_engine', target_type='prioritization_engine', detail=f"Created engine {name}")
                    flash(gettext('Prioritization engine created successfully.'), "success")
                except IntegrityError as e:
                    # The name check above is not atomic: a second request may have
                    # created the same name in between. Only a unique violation is
                    # that race; any other integrity error keeps the generic reference.
                    db.session.rollback()
                    if _is_unique_violation(e):
                        flash(_engine_name_taken_message(), "danger")
                    else:
                        internal_error_flash('PRIORITIZATION_ENGINE_CREATE', e, gettext('Failed to create prioritization engine.'))
                except Exception as e:
                    db.session.rollback()
                    internal_error_flash('PRIORITIZATION_ENGINE_CREATE', e, gettext('Failed to create prioritization engine.'))
                    
        elif action == 'set_default':
            engine_id = ascii_int(request.form.get('engine_id'))
            engine = db.session.get(NativePrioritizationEngine, engine_id) if engine_id is not None else None
            if engine is None:
                flash(gettext('Prioritization engine not found.'), "danger")
            else:
                try:
                    previous = db.session.query(NativePrioritizationEngine).filter(
                        NativePrioritizationEngine.is_default.is_(True)).order_by(NativePrioritizationEngine.id).all()
                    previous_text = ', '.join(f"{p.name} (id {p.id})" for p in previous) or 'none'
                    db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
                    engine.is_default = True
                    # Which engine scores every product changes: the switch and its audit row commit together.
                    from utils.audit import human_actor, commit_audited_transaction
                    commit_audited_transaction(
                        'set_default_prioritization_engine', target_type='prioritization_engine',
                        target_id=str(engine.id),
                        detail=f"Default engine {previous_text} -> {engine.name} (id {engine.id})",
                        session=db.session, stage=log_action, actor=human_actor(current_user))
                    from utils.priority_recompute import trigger_priority_recompute_all_products
                    trigger_priority_recompute_all_products()
                    flash(gettext('Set %(name)s as default prioritization engine. Re-scoring affected projects in the background.', name=engine.name), "success")
                except Exception as e:
                    db.session.rollback()
                    internal_error_flash('PRIORITIZATION_ENGINE_SET_DEFAULT', e, gettext('Failed to set default engine.'))
                
    # BUG-02: the portfolio link is NativeProductPrioritizationEngine, the
    # project link NativeProjectPrioritizationEngine (after the 2026-08-21
    # rename NativeProductTypePrioritizationEngine is an alias of the first).
    from models.native import NativeProjectPrioritizationEngine
    engines = db.session.query(NativePrioritizationEngine).all()

    prod_counts = {}
    prj_counts = {}
    for e in engines:
        prod_counts[e.id] = db.session.query(NativeProductPrioritizationEngine).filter_by(engine_id=e.id).count()
        prj_counts[e.id] = db.session.query(NativeProjectPrioritizationEngine).filter_by(engine_id=e.id).count()

    return render_template('config/prioritization_engines.html',
                           engines=engines,
                           prod_counts=prod_counts,
                           prj_counts=prj_counts)


def _engine_snapshot(engine, portfolio_ids, project_ids):
    """What an engine edit can change, as plain values: name, description, weights, thresholds, default flag and
    the portfolios and projects the engine is assigned to."""
    return {
        'name': engine.name,
        'description': engine.description or '',
        'weights': dict(engine.weights or {}),
        'risk_thresholds': dict(engine.risk_thresholds or {}),
        'is_default': bool(engine.is_default),
        'portfolios': sorted({int(i) for i in portfolio_ids}),
        'projects': sorted({int(i) for i in project_ids}),
    }


def _engine_change_detail(engine_id, before, after):
    """Audit detail for an engine edit: old -> new for each value that changed (weights and thresholds per key)."""
    changes = []
    for field in ('name', 'description', 'is_default', 'portfolios', 'projects'):
        if before[field] != after[field]:
            changes.append(f"{field} {before[field]!r} -> {after[field]!r}")
    for field in ('weights', 'risk_thresholds'):
        for key in sorted(set(before[field]) | set(after[field])):
            if before[field].get(key) != after[field].get(key):
                changes.append(f"{field}.{key} {before[field].get(key)!r} -> {after[field].get(key)!r}")
    return (f"Updated engine {after['name']} (id {engine_id}): " + '; '.join(changes)) if changes \
        else f"Saved engine {after['name']} (id {engine_id}) with no change"


@config_bp.route('/config/prioritization-engines/<int:id>/edit', methods=['GET', 'POST'])
@login_required
@security_config_required
def edit_prioritization_engine(id):
    # BUG-02: NativeProduct is the portfolio (n_product_type), linked through
    # NativeProductPrioritizationEngine.product_type_id; NativeProject is the
    # project (n_product), linked through NativeProjectPrioritizationEngine.
    # This view used the portfolio classes for both, so its GET was a 500 and
    # saving projects always failed.
    from models.native import (
        NativePrioritizationEngine, NativeProject,
        NativeProductPrioritizationEngine, NativeProjectPrioritizationEngine
    )
    from sqlalchemy.exc import IntegrityError
    from services.manual_scan_service import _is_unique_violation
    from services.scope_options_service import options_for, require_offered

    engine = db.session.get(NativePrioritizationEngine, id)
    if not engine:
        flash(gettext('Prioritization engine not found.'), "danger")
        return redirect(url_for('config.prioritization_engines'))
        
    if request.method == 'POST':
        # Capture what this engine covered BEFORE this edit, so both
        # newly-covered and newly-UNcovered products can be re-scored below
        # (an unassigned product falls back to a different engine and its
        # findings' stored scores would otherwise go stale).
        old_was_default = engine.is_default
        old_portfolio_ids = [link.product_type_id for link in db.session.query(NativeProductPrioritizationEngine)
                             .filter_by(engine_id=engine.id).all()]
        old_project_ids = [link.product_id for link in db.session.query(NativeProjectPrioritizationEngine)
                           .filter_by(engine_id=engine.id).all()]

        # The assignment radio: 'all' = the default engine; 'product' = the
        # portfolios ticked (NativeProduct); 'project' = the projects ticked
        # (NativeProject).
        scope = request.form.get('assignment_scope', 'product')
        # SELECTOR-STD-01 P3: the ticked Products or Projects are checked against what the page offered (every Product and
        # Project, for an administrator): a malformed or unknown id is a 404, never a 500 on the foreign key and never
        # skipped. One id sent twice is one assignment. Only the list the chosen radio reads is checked.
        scope_options = options_for(current_user, 'manage', kind='product')
        chosen_portfolio_ids = list(dict.fromkeys(
            require_offered(scope_options, 'product', raw) for raw in request.form.getlist('products'))
        ) if scope == 'product' else []
        chosen_project_ids = list(dict.fromkeys(
            require_offered(scope_options, 'project', raw) for raw in request.form.getlist('projects'))
        ) if scope == 'project' else []
        before = _engine_snapshot(engine, old_portfolio_ids, old_project_ids)
        
        name, weights, risk_thresholds, form_error = _parse_engine_form(request.form)
        if not form_error and _engine_name_taken(name, exclude_id=engine.id):
            form_error = _engine_name_taken_message()
        if form_error:
            flash(form_error, "danger")
        else:
            try:
                engine.name = name
                engine.description = request.form.get('description', '').strip()
                if scope == 'all':
                    db.session.query(NativePrioritizationEngine).update({NativePrioritizationEngine.is_default: False})
                    engine.is_default = True
                    # Clear direct assignments
                    db.session.query(NativeProductPrioritizationEngine).filter_by(engine_id=engine.id).delete()
                    db.session.query(NativeProjectPrioritizationEngine).filter_by(engine_id=engine.id).delete()
                else:
                    engine.is_default = False
                    
                engine.weights = weights
                engine.risk_thresholds = risk_thresholds
                
                if scope in ('product', 'project'):
                    db.session.query(NativeProductPrioritizationEngine).filter_by(engine_id=engine.id).delete()
                    db.session.query(NativeProjectPrioritizationEngine).filter_by(engine_id=engine.id).delete()
                if scope == 'product':
                    for pid in chosen_portfolio_ids:
                        db.session.add(NativeProductPrioritizationEngine(product_type_id=pid, engine_id=engine.id))
                elif scope == 'project':
                    for prj_id in chosen_project_ids:
                        db.session.add(NativeProjectPrioritizationEngine(product_id=prj_id, engine_id=engine.id))

                # Weights, thresholds and the default flag re-score every product; the edit and its audit row
                # (old and new values) commit together.
                after = _engine_snapshot(engine, chosen_portfolio_ids, chosen_project_ids)
                from utils.audit import human_actor, commit_audited_transaction
                commit_audited_transaction(
                    'update_prioritization_engine', target_type='prioritization_engine', target_id=str(engine.id),
                    detail=_engine_change_detail(engine.id, before, after),
                    session=db.session, stage=log_action, actor=human_actor(current_user))

                # Re-score every product this engine covered before OR covers
                # now, so stored priority/risk_level never go stale.
                if old_was_default or scope == 'all':
                    from utils.priority_recompute import trigger_priority_recompute_all_products
                    trigger_priority_recompute_all_products()
                else:
                    from utils.priority_recompute import trigger_priority_recompute
                    affected_project_ids = set(old_project_ids)
                    affected_project_ids |= set(chosen_project_ids)
                    new_portfolio_ids = set(chosen_portfolio_ids)
                    all_portfolio_ids = set(old_portfolio_ids) | new_portfolio_ids
                    if all_portfolio_ids:
                        affected_project_ids |= {
                            row.id for row in db.session.query(NativeProject.id)
                            .filter(NativeProject.prod_type_id.in_(all_portfolio_ids)).all()
                        }
                    for project_id in affected_project_ids:
                        trigger_priority_recompute(project_id)

                flash(gettext('Prioritization engine updated successfully. Re-scoring affected findings in the background.'), "success")
                return redirect(url_for('config.prioritization_engines'))
            except IntegrityError as e:
                db.session.rollback()
                if _is_unique_violation(e):
                    flash(_engine_name_taken_message(), "danger")
                else:
                    internal_error_flash('PRIORITIZATION_ENGINE_UPDATE', e, gettext('Failed to update prioritization engine.'))
            except Exception as e:
                db.session.rollback()
                internal_error_flash('PRIORITIZATION_ENGINE_UPDATE', e, gettext('Failed to update prioritization engine.'))
                
    assigned_pids = [link.product_type_id for link in db.session.query(NativeProductPrioritizationEngine)
                     .filter_by(engine_id=engine.id).all()]
    assigned_prjids = [link.product_id for link in db.session.query(NativeProjectPrioritizationEngine)
                       .filter_by(engine_id=engine.id).all()]
    return render_template('config/edit_prioritization_engine.html',
                           engine=engine,
                           scope_options=options_for(current_user, 'manage', kind='product'),
                           assigned_pids=assigned_pids,
                           assigned_prjids=assigned_prjids)


def _project_name_taken(name, exclude_id=None):
    """True when another Project already has exactly this name (the column is unique, case-exact)."""
    from models.native import NativeProject
    query = db.session.query(NativeProject.id).filter(NativeProject.name == name)
    if exclude_id is not None:
        query = query.filter(NativeProject.id != exclude_id)
    return query.first() is not None


def _project_name_taken_message(name):
    return gettext("A project named '%(name)s' already exists.", name=name)


def _parse_project_form(form):
    """(fields, form_error) for the Project create and edit form (PROJECT-FORM-BOUNDS).

    `form_error` is a translated sentence for the person, or None; on an error nothing is applied. A name that
    another Project has is checked by the caller, which knows the Project being edited.
    """
    from models.native import NativeProduct
    from services.priority_service import CRITICALITY_SCORES, DATA_CLASS_SCORES

    name = form.get('name', '').strip()
    if not name:
        return None, gettext('Project name is required.')
    if len(name) > 255:
        return None, gettext('Project name is too long (at most %(max)s characters).', max=255)

    type_id = None
    raw_type_id = form.get('prod_type_id')
    if raw_type_id and raw_type_id.strip():
        type_id = ascii_int(raw_type_id, minimum=1)
        if type_id is None or not db.session.get(NativeProduct, type_id):
            return None, gettext('Choose an existing product.')

    dedup_scope = form.get('dedup_scope', 'environment')
    if dedup_scope not in ('environment', 'product'):
        return None, gettext('Dedup Scope must be Environment or Project.')

    criticality = form.get('criticality', 'none')
    if criticality not in CRITICALITY_SCORES:
        return None, gettext('Choose a valid criticality.')

    data_classification = form.get('data_classification', 'internal')
    if data_classification not in DATA_CLASS_SCORES:
        return None, gettext('Choose a valid data classification.')

    user_records = None
    raw_user_records = form.get('user_records')
    if raw_user_records and raw_user_records.strip():
        user_records = ascii_int(raw_user_records, minimum=0)
        if user_records is None:
            return None, gettext('Estimated User Records must be a whole number, 0 or more.')

    return {
        'name': name,
        'type_id': type_id,
        'dedup_scope': dedup_scope,
        'criticality': criticality,
        'data_classification': data_classification,
        'user_records': user_records,
    }, None


def _project_move_refusal(user, project_id, old_type_id, new_type_id, owned=None):
    """`(sentence, audit reason)` when `user` may not move Project `project_id` from `old_type_id` to `new_type_id`.

    ACCESS-S1: a Product's grants reach every Project under it, so moving a Project changes who holds what on it. A
    maintainer of the Project who owns the target Product would inherit the owner level on it, and a blank Product
    takes the Project away from every member and team of the old one. Admin and sec_admin may always. Anyone else
    needs an explicit owner grant (`get_user_portfolio_access_map`: direct or through a team, never the baseline) on
    the Product it leaves and on the Product it joins. A Project with no Product (old None) has no Product grant to
    ask for, so the owner level on the Project itself is asked instead (R1: a maintainer of such a Project who owns
    the target Product would otherwise become its owner); a blank target asks only for the old Product.

    `owned` is the person's `get_user_portfolio_access_map`, when the caller already read it (the Projects page asks
    this for every row it draws); left out, it is read here.
    """
    if old_type_id == new_type_id:
        return None
    if getattr(user, 'role', None) in ('admin', 'sec_admin'):
        return None
    from services.access_service import get_project_access_level, get_user_portfolio_access_map
    if owned is None:
        owned = get_user_portfolio_access_map(user)
    if old_type_id is None:
        if get_project_access_level(user, project_id) != 'owner' or owned.get(new_type_id) != 'owner':
            return (gettext('Access denied: moving this project into a product requires owner access on the project '
                            'and on that product, or administrator access.'),
                    'owner access on the project and on the target product is required')
        return None
    for product_id in (old_type_id, new_type_id):
        if product_id is not None and owned.get(product_id) != 'owner':
            return (gettext('Access denied: moving a project to another product requires owner access on both '
                            'products, or administrator access.'),
                    'owner access on both products is required')
    return None


def _product_label(product_id):
    """`'name' (#id)` for the audit detail; a blank Product reads as none."""
    from models.native import NativeProduct
    if product_id is None:
        return 'none'
    product = db.session.get(NativeProduct, product_id)
    return f"'{product.name}' (#{product_id})" if product else f'#{product_id}'


def _movable_products(user, rows, owned=None):
    """The `(id, name)` Products `user` may move a Project into (SELECTOR-STD-01, Edit Project modal): every Product for
    an admin or sec_admin, else the ones they hold an explicit owner grant on, which is what `_project_move_refusal`
    asks of the target (and of the Product the Project leaves). `options_for(user, 'manage', kind='product',
    level='owner')` is the same set; the harness holds them together. Whether the person may move one particular
    Project at all is `_project_may_move`. `owned` is the person's portfolio access map when the caller read it."""
    if getattr(user, 'role', None) in ('admin', 'sec_admin'):
        return list(rows)
    if owned is None:
        from services.access_service import get_user_portfolio_access_map
        owned = get_user_portfolio_access_map(user)
    return [row for row in rows if owned.get(row[0]) == 'owner']


def _project_may_move(user, project, owned, movable_ids):
    """Whether `user` may move `project` to a Product at all, asked of `_project_move_refusal` itself so the page never
    draws the picker for a Project the POST would refuse for every choice. A Project in a Product asks the blank target
    (which needs only the owner level on the old Product); a Project in none asks a Product of the offered set."""
    if getattr(user, 'role', None) in ('admin', 'sec_admin'):
        return True
    if project.prod_type_id is not None:
        return _project_move_refusal(user, project.id, project.prod_type_id, None, owned=owned) is None
    return bool(movable_ids) and _project_move_refusal(user, project.id, None, min(movable_ids), owned=owned) is None


#: The Product choice value of the Create Project form that means "make a Product from `new_product_name`".
NEW_PRODUCT_CHOICE = 'new'


def _product_name_taken_message(name):
    """After a unique violation (the session is rolled back): the refusal, naming the Product that holds the name as it
    is spelled (PRODUCT-NAME-CI-01). The sentence is gettext in services/product_service."""
    return product_service.race_refusal(db.session, name)


def _stage_new_product(name, description=''):
    """The open-transaction Product + creator-owner grant of `services/product_service.stage_new_product`."""
    return product_service.stage_new_product(db.session, name, description, getattr(current_user, 'id', None))


@config_bp.route('/config/products/new', methods=['POST'])
@login_required
@config_viewer_required
def create_product_type():
    """Create a Product (the portfolio the v3 upload refuses to create). admin and sec_admin, as creating a Project."""
    from sqlalchemy.exc import IntegrityError
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import commit_audited_transaction, human_actor

    name, error = product_service.parse_product_name(request.form.get('name'))
    if not error:
        error = product_service.name_refusal(db.session, name)      # another Product's name, ignoring letter case
    if error:
        flash(error, "danger")
        return redirect(url_for('config.config_products'))
    description = request.form.get('description', '').strip()

    try:
        product = _stage_new_product(name, description)
        commit_audited_transaction(
            'create_product_type', target_type='product_type', target_id=str(product.id),
            detail=f"Created product {name}", session=db.session, stage=log_action,
            actor=human_actor(current_user))
    except IntegrityError as exc:
        db.session.rollback()
        if _is_unique_violation(exc):
            flash(_product_name_taken_message(name), "danger")
        else:
            internal_error_flash('PRODUCT_TYPE_CREATE', exc, gettext('Failed to create the product.'))
        return redirect(url_for('config.config_products'))

    from routes.dashboard import invalidate_products_cache
    invalidate_products_cache()
    flash(gettext("Product '%(name)s' created. A pipeline can now upload to it.", name=name), "success")
    return redirect(url_for('config.config_products'))


def _products_list_url():
    """The Project list with the filters the person had (hidden q/type_id fields), so a POST does not drop them."""
    params = {}
    q = (request.form.get('q') or '').strip()
    if q:
        params['q'] = q
    type_id = ascii_int(request.form.get('type_id'), minimum=1)
    if type_id:
        params['type_id'] = type_id
    return url_for('config.config_products', **params)


@config_bp.route('/config/products', methods=['GET', 'POST'])
@login_required
def config_products():
    from models.native import NativeProject, NativeProduct
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']

    if request.method == 'POST':
        action = request.form.get('action')

        # 'create'/'delete' affect the whole product lifecycle (no existing
        # membership to check against yet, or a destructive/global action),
        # so those require admin/sec_admin. 'edit' can also be done by a
        # maintainer+ who already has access to that specific product —
        # mirrors routes/projects.py:update_project_settings's gate, which
        # this route previously had none of at all.
        if action in ('create', 'delete') and current_user.role not in ('admin', 'sec_admin'):
            flash(gettext('Access denied: administrator access is required.'), "danger")
            return redirect(_products_list_url())
        if action == 'edit':
            from services.access_service import get_project_access_level
            prod_id_for_check = request.form.get('id')
            prod_id_int = ascii_int(prod_id_for_check, minimum=1)
            if not prod_id_int:
                flash(gettext('Project not found.'), "danger")
                return redirect(_products_list_url())
            access_lvl = get_project_access_level(current_user, prod_id_int)
            if current_user.role not in ('admin', 'sec_admin') and access_lvl not in ('maintainer', 'owner'):
                flash(gettext('Access denied: maintainer access on this project is required.'), "danger")
                return redirect(_products_list_url())

        from sqlalchemy.exc import IntegrityError
        from services.manual_scan_service import _is_unique_violation

        if action == 'create':
            # "New Product…" in the Product select: the Product is made from `new_product_name` in this same
            # transaction. The parser sees the form without the choice, as "No Product", and the Product is set below.
            new_product_name = None
            parse_form = request.form
            if request.form.get('prod_type_id') == NEW_PRODUCT_CHOICE:
                parse_form = request.form.copy()
                parse_form.pop('prod_type_id')
            elif (request.form.get('prod_type_id') or '').strip():
                # SELECTOR-STD-01 P10: a Product id other than the two page choices ("No Product", "New Product…") is
                # one the picker offered: 404 for a malformed or unknown id, 403 for one outside the set.
                from services.scope_options_service import options_for, require_offered
                require_offered(options_for(current_user, 'manage', kind='product'), 'product',
                                request.form.get('prod_type_id'))
            fields, form_error = _parse_project_form(parse_form)
            if not form_error and _project_name_taken(fields['name']):
                form_error = _project_name_taken_message(fields['name'])
            if not form_error and parse_form is not request.form:
                new_product_name, form_error = product_service.parse_product_name(request.form.get('new_product_name'))
                if not form_error:
                    form_error = product_service.name_refusal(db.session, new_product_name)
            if form_error:
                flash(form_error, "danger")
                return redirect(_products_list_url())
            name = fields['name']
            type_id = fields['type_id']
            dedup_scope = fields['dedup_scope']
            criticality = fields['criticality']
            data_classification = fields['data_classification']
            user_records = fields['user_records']
            description = request.form.get('description', '').strip()

            try:
                revenue = finite_float(request.form.get('revenue'), minimum=0.0)
            except ValueError:
                flash(gettext('Revenue must be a non-negative number.'), "danger")
                return redirect(_products_list_url())

            ai_rev = request.form.get('ai_review_enabled')
            ai_review_enabled = True if ai_rev == '1' else False if ai_rev == '0' else None
            from services.priority_service import normalize_compliance_scope

            new_product = None
            if new_product_name:
                try:
                    new_product = _stage_new_product(new_product_name)
                except IntegrityError as e:
                    db.session.rollback()
                    if _is_unique_violation(e):
                        flash(_product_name_taken_message(new_product_name), "danger")
                    else:
                        internal_error_flash('PRODUCT_TYPE_CREATE', e, gettext('Failed to create the product.'))
                    return redirect(_products_list_url())
                type_id = new_product.id

            prod = NativeProject(
                name=name,
                description=description,
                prod_type_id=type_id,
                dedup_enabled=request.form.get('dedup_enabled') == '1',
                dedup_scope=dedup_scope,
                ai_review_enabled=ai_review_enabled,
                criticality=criticality,
                data_classification=data_classification,
                compliance_scope=normalize_compliance_scope(request.form.getlist('compliance_scope')),
                has_auth=request.form.get('has_auth') == '1',
                user_records=user_records,
                revenue=revenue,
                external_audience=request.form.get('external_audience') == '1',
                internet_accessible=request.form.get('internet_accessible') == '1',
                grading_enabled=request.form.get('grading_enabled', '1') == '1'
            )
            db.session.add(prod)
            try:
                db.session.flush()
            except IntegrityError as e:
                db.session.rollback()
                if _is_unique_violation(e):
                    flash(_project_name_taken_message(name), "danger")
                else:
                    internal_error_flash('PRODUCT_CREATE', e, gettext('Failed to create the project.'))
                return redirect(_products_list_url())

            # PROD-05 (K19 a): the one gate for creating a Project. Nothing happens without SECOPS_LICENCE_REQUIRED.
            from services.licence_usage_service import LicenceProjectLimit, claim_project_slot
            try:
                claim_project_slot(db.session, prod)
            except LicenceProjectLimit as exc:
                db.session.rollback()
                flash(exc.user_message(), "danger")
                return redirect(_products_list_url())

            # Auto-grant creator owner access so product is not ownerless
            if current_user and getattr(current_user, 'id', None):
                from models.native import NativeProjectMember
                creator_member = NativeProjectMember(
                    product_id=prod.id,
                    user_id=current_user.id,
                    access_level='owner',
                    granted_by='product_creation'
                )
                db.session.add(creator_member)

            product_audit = None
            if new_product is not None:
                # The Product's audit row commits with the Product, in this transaction.
                from utils.audit import human_actor
                product_audit = log_action(
                    'create_product_type', target_type='product_type', target_id=str(new_product.id),
                    detail=f"Created product {new_product.name} (with its first project {name})",
                    session=db.session, commit=False, actor=human_actor(current_user))

            try:
                _commit_decision_audit("create_product", target_type="product", target_id=prod.id,
                    detail=f"Created product {name}")
            except IntegrityError as e:
                db.session.rollback()
                if _is_unique_violation(e):
                    flash(_project_name_taken_message(name), "danger")
                else:
                    internal_error_flash('PRODUCT_CREATE', e, gettext('Failed to create the project.'))
                return redirect(_products_list_url())

            if new_product is not None:
                from routes.dashboard import invalidate_products_cache
                from utils.audit import forward_audit
                invalidate_products_cache()
                forward_audit(product_audit)
                flash(gettext("Product '%(name)s' created.", name=new_product.name), "success")
            from markupsafe import Markup, escape
            flash(Markup(gettext("Project '%(name)s' created successfully. <a href=\"%(url)s\" class=\"alert-link\">Manage access & members</a>", name=escape(name), url=url_for('config.product_access', id=prod.id))), "success")
            
        elif action == 'edit':
            prod_id_raw = request.form.get('id')
            prod_id = ascii_int(prod_id_raw, minimum=1)
            # ACCESS-R5: the row stays locked until the commit, so the Product the move check read is the Product the
            # write replaces (two saves of one Project cannot both pass the check against the old Product). FOR NO KEY
            # UPDATE: it still serialises two edits, but does not block imports inserting child rows of the Project.
            prod = (db.session.get(NativeProject, prod_id, with_for_update={'key_share': True},
                                   populate_existing=True)
                    if prod_id else None)
            if not prod:
                flash(gettext('Project not found.'), "danger")
                return redirect(_products_list_url())
            fields, form_error = _parse_project_form(request.form)
            if not form_error and _project_name_taken(fields['name'], exclude_id=prod.id):
                form_error = _project_name_taken_message(fields['name'])
            if form_error:
                flash(form_error, "danger")
                return redirect(_products_list_url())
            name = fields['name']
            type_id = fields['type_id']
            # ACCESS-S1: before any write. A refused move leaves the Project exactly as it was.
            old_type_id = prod.prod_type_id
            move_refusal = _project_move_refusal(current_user, prod.id, old_type_id, type_id)
            if move_refusal:
                refusal_sentence, refusal_reason = move_refusal
                log_action("update_product_refused", target_type="product", target_id=prod.id,
                           detail=f"Moving project '{prod.name}' from product {_product_label(old_type_id)} to "
                                  f"{_product_label(type_id)} refused: {refusal_reason}")
                flash(refusal_sentence, "danger")
                return redirect(_products_list_url())
            if type_id is not None and type_id != old_type_id:
                # SELECTOR-STD-01: a Product to move into is one the Edit form offered this person (an owner grant on it,
                # or any Product for an admin): 403 for another one, before anything is written. It runs after the move
                # check on purpose: a refused move keeps its flash and its `update_product_refused` audit row (ACCESS-S1),
                # and what passes that check is always in the set, so this stays the guard that makes the set and the
                # check disagree loudly. The unchanged Product and "No Product" are the form's own values; an unknown
                # or malformed id was already refused by the parser above.
                from services.scope_options_service import options_from_products, require_offered
                require_offered(options_from_products('manage', _movable_products(
                    current_user, db.session.query(NativeProduct.id, NativeProduct.name).all())), 'product', type_id)
            dedup_scope = fields['dedup_scope']
            criticality = fields['criticality']
            data_classification = fields['data_classification']
            user_records = fields['user_records']

            try:
                revenue = finite_float(request.form.get('revenue'), minimum=0.0)
            except ValueError:
                flash(gettext('Revenue must be a non-negative number.'), "danger")
                return redirect(_products_list_url())

            if name != prod.name:
                from models.native import NativeProjectNameHistory
                db.session.add(NativeProjectNameHistory(product_id=prod.id, old_name=prod.name))

            prod.name = name
            prod.description = request.form.get('description', '').strip()
            prod.prod_type_id = type_id

            prod.dedup_enabled = request.form.get('dedup_enabled') == '1'
            prod.dedup_scope = dedup_scope

            ai_rev = request.form.get('ai_review_enabled')
            prod.ai_review_enabled = True if ai_rev == '1' else False if ai_rev == '0' else None

            # Risk-context inheritance is managed where the parent portfolio is
            # visible — the Project page and Product Details — not here: this
            # form has no such field, so reading one would only ever produce a
            # silent False and switch inheritance off behind the user's back.
            from services.priority_service import normalize_compliance_scope
            new_compliance = normalize_compliance_scope(request.form.getlist('compliance_scope'))

            # Business-context fields drive the priority score — track whether
            # any of them actually changed so we know whether this product's
            # existing findings need re-scoring (Phase B2 recompute trigger).
            context_fields_changed = (
                prod.criticality != criticality or
                prod.data_classification != data_classification or
                set(prod.compliance_scope or []) != set(new_compliance) or
                prod.has_auth != (request.form.get('has_auth') == '1') or
                prod.external_audience != (request.form.get('external_audience') == '1') or
                prod.internet_accessible != (request.form.get('internet_accessible') == '1')
            )

            prod.criticality = criticality
            prod.data_classification = data_classification
            prod.compliance_scope = new_compliance
            prod.has_auth = request.form.get('has_auth') == '1'
            prod.user_records = user_records
            prod.revenue = revenue
            prod.external_audience = request.form.get('external_audience') == '1'
            prod.internet_accessible = request.form.get('internet_accessible') == '1'
            prod.grading_enabled = request.form.get('grading_enabled', '1') == '1'

            try:
                update_detail = f"Updated product {name}"
                if old_type_id != type_id:
                    update_detail += f"; moved from product {_product_label(old_type_id)} to {_product_label(type_id)}"
                _commit_decision_audit("update_product", target_type="product", target_id=prod.id,
                    detail=update_detail)
            except IntegrityError as e:
                db.session.rollback()
                if _is_unique_violation(e):
                    flash(_project_name_taken_message(name), "danger")
                else:
                    internal_error_flash('PRODUCT_UPDATE', e, gettext('Failed to update the project.'))
                return redirect(_products_list_url())


            if context_fields_changed:
                from utils.priority_recompute import trigger_priority_recompute
                trigger_priority_recompute(prod.id)
                flash(gettext("Project '%(name)s' updated successfully. Re-scoring findings in the background.", name=name), "success")
            else:
                flash(gettext("Project '%(name)s' updated successfully.", name=name), "success")
            
        elif action == 'delete':
            prod_id_raw = request.form.get('id')
            prod_id = ascii_int(prod_id_raw, minimum=1)
            prod = db.session.get(NativeProject, prod_id) if prod_id else None
            if not prod:
                flash(gettext('Project not found.'), "danger")
                return redirect(_products_list_url())
            # PROD-05 (K19 a): a trial licence cannot delete Projects (its ledger would not free the place anyway).
            from services.licence_usage_service import project_delete_refusal
            refusal = project_delete_refusal(db.session)
            if refusal is not None:
                log_action("delete_product_refused", target_type="product", target_id=prod_id,
                           detail="Deleting a Project is refused while the installed licence is a trial.")
                abort(403)
            if prod:
                name = prod.name
                # Bulk, not `session.delete(prod)`: the ORM cascade emits one
                # DELETE per row and a large product never finishes inside a
                # request. See services/finding_deletion_service.py.
                from services.finding_deletion_service import delete_product
                detached = delete_product(db.session, prod.id)
                db.session.expunge(prod)
                _commit_deletion_audit("delete_product", target_type="product", target_id=prod_id,
                           detail=f"Deleted product {name} — {detached.audit_detail()}")
                flash(gettext("Project '%(name)s' deleted successfully.", name=name), "success")
                
        return redirect(_products_list_url())
        
    search_query = request.args.get('q', '').strip()
    filter_type_id = ascii_int(request.args.get('type_id'), minimum=1)

    products_q = db.session.query(NativeProject).order_by(NativeProject.name)
    if current_user.role not in ('admin', 'sec_admin'):
        from services.access_service import get_user_project_access_map, _rank
        access_map = get_user_project_access_map(current_user)
        manageable_ids = [
            project_id for project_id, level in access_map.items()
            if _rank(level) >= _rank('maintainer')
        ]
        if not manageable_ids:
            abort(403)
        products_q = products_q.filter(NativeProject.id.in_(manageable_ids))
    if search_query:
        escaped_query = findings_service._escape_like_query(search_query)
        products_q = products_q.filter(NativeProject.name.ilike(f'%{escaped_query}%', escape='\\'))
    if filter_type_id:
        products_q = products_q.filter(NativeProject.prod_type_id == filter_type_id)
    products = products_q.all()

    product_types = db.session.query(NativeProduct).order_by(NativeProduct.name).all()
    from services.access_service import get_all_grantees_bulk
    from models.dashboard import User

    product_ids = [p.id for p in products]
    grantees_by_prod = get_all_grantees_bulk(product_ids) if product_ids else {}
    all_user_ids = {uid for grantees in grantees_by_prod.values() for uid, _ in grantees}
    users_by_id = {u.id: u for u in db.session.query(User).filter(User.id.in_(all_user_ids)).all()} if all_user_ids else {}

    access_summary = {}
    for p in products:
        grantees = grantees_by_prod.get(p.id, [])
        owner_id = None
        owner_name = "Unassigned"
        owner_grantees = [g for g in grantees if g[1] == 'owner']
        for uid, _ in owner_grantees:
            u = users_by_id.get(uid)
            if u:
                owner_id = u.id
                owner_name = u.name or u.email.split('@')[0]
                break
        level_rank = {'viewer': 0, 'developer': 1, 'maintainer': 2, 'owner': 3}
        members = sorted(
            (
                {'name': users_by_id[uid].name or users_by_id[uid].email.split('@')[0], 'level': level}
                for uid, level in grantees if uid in users_by_id
            ),
            key=lambda m: (-level_rank.get(m['level'], 0), m['name'].lower())
        )
        access_summary[p.id] = {
            'owner_id': owner_id,
            'owner_name': owner_name,
            'count': len(grantees),
            'members': members
        }

    # PROD-05 (K19 a): no delete button while the installed licence is a trial (the POST is refused as well).
    from services.licence_usage_service import project_delete_refusal
    # SELECTOR-STD-01 P10 (A6): the Create Project form's Product picker (staff only, like the form). The Products are
    # the rows read above, wrapped (no statement); tests/test_scope_pickers_option_sets.py holds them to options_for.
    from services.scope_options_service import options_from_products
    product_options = (options_from_products('manage', [(pt.id, pt.name) for pt in product_types])
                       if current_user.role in ('admin', 'sec_admin') else None)
    # The Edit Project modal's Product picker (shown to every role that sees the modal): the Products this person may
    # move a Project into, and the Projects they may move at all. The modal is one form for every row, so a row the
    # person may not move gets a read-only Product (its value posted unchanged) instead of a picker that would offer
    # choices the POST refuses.
    from services.access_service import get_user_portfolio_access_map
    owned = {} if current_user.role in ('admin', 'sec_admin') else get_user_portfolio_access_map(current_user)
    movable = _movable_products(current_user, [(pt.id, pt.name) for pt in product_types], owned=owned)
    edit_product_options = options_from_products('manage', movable)
    movable_project_ids = {p.id for p in products
                           if _project_may_move(current_user, p, owned, [row[0] for row in movable])}
    from services.ai_review_state import state as get_ai_review_state
    ai_state = get_ai_review_state()
    return render_template('config/products.html', products=products, product_types=product_types,
                           product_options=product_options, edit_product_options=edit_product_options,
                           movable_project_ids=movable_project_ids,
                           product_names={pt.id: pt.name for pt in product_types}, access_summary=access_summary,
                           search_query=search_query, filter_type_id=filter_type_id,
                           trial_no_delete=project_delete_refusal(db.session) is not None,
                           ai_state=ai_state)


@config_bp.route('/config/products/<int:prod_id>/notifications', methods=['GET', 'POST'])
@login_required
def config_product_notifications(prod_id):
    from models.native import NativeProject, NativeNotificationConfig
    
    prod = db.session.get(NativeProject, prod_id)
    if not prod:
        abort(404)

    from services.access_service import has_explicit_project_access
    if not has_explicit_project_access(current_user, prod_id, 'maintainer'):
        abort(403)

    config = db.session.query(NativeNotificationConfig).filter_by(product_id=prod_id).first()
    if not config:
        config = NativeNotificationConfig(product_id=prod_id)
        db.session.add(config)
        db.session.commit()

    if request.method == 'POST':
        values, validation_error = _validated_notification_form(request.form)
        if validation_error:
            flash(validation_error, "danger")
            return redirect(url_for('config.config_product_notifications', prod_id=prod_id))

        for field, value in values.items():
            setattr(config, field, value)

        db.session.commit()
        log_action(
            "update_notification_config",
            target_type="product",
            target_id=prod_id,
            detail=f"Updated notification routing for {prod.name}",
        )
        flash(gettext('Notification configuration saved successfully.'), "success")
        return redirect(url_for('config.config_product_notifications', prod_id=prod_id))

    return render_template('config/product_notifications.html', prod=prod, config=config)


@config_bp.route('/config/products/<int:prod_id>/risk-approval', methods=['GET', 'POST'])
@login_required
def config_product_risk_approval(prod_id):
    from models.native import NativeProject, NativeRiskApprovalConfig

    prod = db.session.get(NativeProject, prod_id)
    if not prod:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('config.config_products'))

    from services.access_service import get_project_access_level
    access_lvl = get_project_access_level(current_user, prod_id)
    if current_user.role not in ('admin', 'sec_admin') and access_lvl not in ('maintainer', 'owner'):
        flash(gettext('Access denied: maintainer access on this project is required.'), "danger")
        return redirect(url_for('config.config_products'))

    config = db.session.query(NativeRiskApprovalConfig).filter_by(product_id=prod_id).first()
    if not config:
        config = NativeRiskApprovalConfig(product_id=prod_id)
        db.session.add(config)
        if request.method != 'POST':
            db.session.commit()

    if request.method == 'POST':
        level = request.form.get('min_approver_level', 'maintainer')
        if level not in ('maintainer', 'owner', 'sec_admin_only'):
            level = 'maintainer'
        config.min_approver_level = level
        _commit_decision_audit("update_risk_approval_config", target_type="product", target_id=prod_id,
            detail=f"Set minimum Risk Acceptance approver level to '{level}' for '{prod.name}'")
        flash(gettext('Risk Acceptance approval settings saved.'), "success")
        return redirect(url_for('config.config_product_risk_approval', prod_id=prod_id))

    return render_template('config/product_risk_approval.html', prod=prod, config=config)


@config_bp.route('/config/products/<int:prod_id>/projects', methods=['GET'])
@login_required
def config_projects(prod_id):
    """Deprecated. The layer this page managed is not a layer any more.

    The hierarchy is Product -> Project -> Environment -> Scan -> Finding.
    This page sat *under* a Project and offered a second "Projects" list — the
    legacy Engagement layer (`NativeEngagement`, table `n_project`) — with its
    own create/edit/delete. That is what made a Project appear to contain
    Projects. The import path stopped producing Engagement rows at migration
    061; only this screen still did.

    `<prod_id>` is a `NativeProject` id (a Project), so an authorized GET goes
    to that Project's Environments page, which is where its management surface
    lives now. POST is not registered at all: Flask answers 405 with
    `Allow: GET`, the request body is never replayed against another endpoint,
    and no ID is carried across the two ID spaces. The `n_project` table and
    its rows are untouched — this removes a screen, not data.
    """
    from models.native import NativeProject

    product = db.session.get(NativeProject, prod_id)
    if not product:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('config.config_products'))

    # Authorize before redirecting: the destination is this Project's
    # management surface, so the bar is the same one it enforces.
    from services.access_service import get_project_access_level
    access_lvl = get_project_access_level(current_user, product.id)
    if current_user.role not in ('admin', 'sec_admin') and access_lvl not in ('maintainer', 'owner'):
        flash(gettext('Access denied: maintainer access on this project is required.'), "danger")
        return redirect(url_for('config.config_products'))

    return redirect(url_for('config.config_environments', product_id=product.id))


@config_bp.route('/config/projects/<int:engagement_id>/environments', methods=['GET'])
@login_required
def config_engagement_environments(engagement_id):
    """Deprecated. Environments are managed under their Project, not under a
    legacy Engagement (`NativeEngagement`, table `n_project`).

    `n_product.id` and `n_project.id` are independent sequences, so the same
    number routinely names a row in both (77 such pairs on the dev database at
    the time this was written). Nothing links here any more; the path survives
    only so bookmarks resolve. It reads the engagement, follows its FK to the
    Project that really owns it, checks rights on *that* Project, and redirects
    there — it never treats `engagement_id` as a product id, and never carries
    it into the other ID space. POST is not registered: Flask answers 405 with
    `Allow: GET`, so an old form submission is refused whole rather than
    replayed against a differently-scoped page.
    """
    from models.native import NativeEngagement

    engagement = db.session.get(NativeEngagement, engagement_id)
    if not engagement:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('config.config_products'))

    product = engagement.project
    if not product:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('config.config_products'))

    from services.access_service import get_project_access_level
    access_lvl = get_project_access_level(current_user, product.id)
    if current_user.role not in ('admin', 'sec_admin') and access_lvl not in ('maintainer', 'owner'):
        flash(gettext('Access denied: maintainer access on this project is required.'), "danger")
        return redirect(url_for('config.config_products'))

    return redirect(url_for('config.config_environments', product_id=product.id))


@config_bp.route('/config/products/<int:product_id>/environments', methods=['GET', 'POST'])
@login_required
def config_environments(product_id):
    """The Environments of one Project (`NativeProject`, table `n_product`).

    `<product_id>` is a Project id — the URL keeps the historical word. This is
    the only environment management surface: a Project's environments hang off
    `NativeEnvironment.product_id`, which migration 061 backfilled for every
    pre-existing row and which the import path has set directly ever since. The
    legacy `project_id` (an Engagement) is preserved where it exists but is
    never an ownership or authorization identity.

    `in_scope` is the single definition of "belongs to this page" and is applied
    to the listing and to every ownership check, so a row that is not listed
    cannot be edited or deleted either.
    """
    from models.native import NativeProject, NativeEnvironment, NativeEnvironmentNameHistory
    from datetime import datetime

    product = db.session.get(NativeProject, product_id)
    if not product:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('config.config_products'))

    from services.access_service import get_project_access_level
    access_lvl = get_project_access_level(current_user, product.id)
    if current_user.role not in ('admin', 'sec_admin') and access_lvl not in ('maintainer', 'owner'):
        flash(gettext('Access denied: maintainer access on this project is required.'), "danger")
        return redirect(url_for('config.config_products'))

    in_scope = (NativeEnvironment.product_id == product.id,)
    form_action = url_for('config.config_environments', product_id=product.id)
    # SEC-14: an address on a host with a connection is the Project owner's, an admin's or a sec_admin's to set,
    # change or clear; a maintainer edits the rest (`repository_address_service`).
    from services import repository_address_service as addresses
    may_change_address = addresses.may_change_address(current_user, product.id)

    def refuse_address(env_name, env_id, old, new):
        host = addresses.address_host(new) if addresses.is_connection_host(new) else addresses.address_host(old)
        log_action(addresses.ACTION_REFUSED, target_type=addresses.AUDIT_TARGET,
                   target_id=str(env_id) if env_id else None,
                   detail=f"Refused: repository address of environment {env_name!r} in project {product.name!r} "
                          f"from {old!r} to {new!r}; an address on a host with a connection ({host}) is changed only "
                          f"by the Project's owner, an admin or a sec_admin")
        flash(gettext("Only the Project's owner, an admin or a sec_admin can set, change or clear a repository "
                      "address on a host with a connection (%(host)s). Nothing was saved.", host=host), "danger")
        return redirect(form_action)

    def flash_removed_from_address(address):
        """SEC-14b: the address was saved without what it was typed with. The notice names it and never repeats it."""
        if 'credentials' in address.removed:
            flash(gettext('Credentials were removed from the repository address before it was saved.'), "warning")
        elif address.removed:
            flash(gettext('The query string and fragment were removed from the repository address before it was '
                          'saved.'), "warning")

    def scoped_environment(env_id):
        """The environment `env_id`, but only if it is inside this page's scope."""
        if not env_id:
            return None
        return db.session.query(NativeEnvironment).filter(
            NativeEnvironment.id == env_id, *in_scope
        ).first()

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'create':
            name = request.form.get('name', '').strip()
            desc = request.form.get('description', '').strip()
            # SEC-04: only an http(s) repository address is stored; it becomes a link. SEC-14b: never with the
            # credentials, query or fragment it was typed with.
            address = repository_address(request.form.get('source_code_management_uri'))
            scm_uri, scm_warning = address.url, address.warning if address.url is None else None
            if scm_warning:
                flash(gettext('Repository URL was not saved: %(scm_warning)s.', scm_warning=scm_warning), "warning")
            ai_rev = request.form.get('ai_review_enabled')
            ai_review_enabled = True if ai_rev == '1' else False if ai_rev == '0' else None
            
            if not name:
                flash(gettext('Environment Name is required.'), "danger")
                return redirect(form_action)
            # A type or status the form does not offer is refused, not stored as typed (it would change what the
            # Environment is). A missing field takes the default.
            chosen = checked_type_and_status(request.form)
            if chosen is None:
                flash(gettext('The Environment type or status is not one of the offered values. Nothing was saved.'),
                      "danger")
                return redirect(form_action)
            env_type, status = chosen
            if scm_uri and not may_change_address and addresses.needs_authority(None, scm_uri):
                return refuse_address(name, None, None, scm_uri)
            start_date = None
            end_date = None
            if env_type == 'pentest':
                try:
                    start_date = parse_form_date(request.form.get('start_date'))
                    end_date = parse_form_date(request.form.get('end_date'))
                except ValueError:
                    flash(gettext('Start date and end date must be YYYY-MM-DD.'), "danger")
                    return redirect(form_action)
            flash_removed_from_address(address)

            # No shadow Engagement row. The comment that used to stand here
            # claimed one was needed "for database FK integrity"; re-checked
            # against the current schema, it is not: `n_environment.project_id`
            # has been nullable since migration 061, and the import path has
            # been inserting environments with it NULL ever since (19 of the
            # 172 rows on the dev database at the time of writing). Ownership
            # is `product_id`, and every reader resolves it from there.
            #
            # One environment per name in a project (migration 183): created
            # under its name lock like every other writer's, and a name that
            # exists (or that an upload creates meanwhile) is refused, never
            # a second row and never a 500.
            from services.scan_stream_service import get_or_create_environment
            env, created = get_or_create_environment(
                db.session, product.id, name,
                type=env_type,
                status=status,
                description=desc,
                source_code_management_uri=scm_uri or None,
                ai_review_enabled=ai_review_enabled,
                start_date=start_date,
                end_date=end_date
            )
            if not created:
                db.session.rollback()
                flash(gettext("An environment named '%(name)s' already exists in this project.", name=name), "danger")
                return redirect(form_action)
            db.session.commit()
            log_action("create_environment", target_type="environment", detail=f"Created environment {name} in project {product.name}")
            flash(gettext("Environment '%(name)s' created successfully.", name=name), "success")
            
        elif action == 'edit':
            env = scoped_environment(request.form.get('id'))
            if not env:
                flash(gettext('Environment not found.'), "danger")
                return redirect(form_action)
                
            name = request.form.get('name', '').strip()
            if not name:
                flash(gettext('Environment Name is required.'), "danger")
                return redirect(form_action)

            # SEC-14: read the new address before anything changes, so a refusal saves nothing.
            old_scm = env.source_code_management_uri
            address = repository_address(request.form.get('source_code_management_uri'))
            new_scm, scm_warning = address.url, address.warning if address.url is None else None
            if scm_warning:
                # Typed text that cannot be stored (an SSH remote, another scheme, no host) is not "clear it": the
                # stored address stays, so nothing changes and no authority is needed. A blank field still clears.
                new_scm = old_scm
            if not may_change_address:
                if addresses.needs_authority(old_scm, new_scm):
                    return refuse_address(env.name, env.id, old_scm, new_scm)
                if addresses.same_address(old_scm, new_scm):
                    new_scm = old_scm       # the same repository, spelled another way: the stored spelling stays

            # A pentest environment's dates are read before anything changes, so an unreadable date saves nothing.
            # An unoffered type or status is refused; the row's own current value is accepted unchanged.
            chosen = checked_type_and_status(request.form, env.type, env.status)
            if chosen is None:
                flash(gettext('The Environment type or status is not one of the offered values. Nothing was saved.'),
                      "danger")
                return redirect(form_action)
            new_type, new_status = chosen
            new_start_date = new_end_date = None
            if new_type == 'pentest':
                try:
                    new_start_date = parse_form_date(request.form.get('start_date'))
                    new_end_date = parse_form_date(request.form.get('end_date'))
                except ValueError:
                    flash(gettext('Start date and end date must be YYYY-MM-DD.'), "danger")
                    return redirect(form_action)

            if name != env.name:
                # One environment per name in a project (migration 183). The
                # check gives the reason; the unique index catches a rename or
                # an upload that takes the name between it and the commit.
                taken = db.session.query(NativeEnvironment.id).filter(
                    NativeEnvironment.product_id == env.product_id,
                    NativeEnvironment.name == name,
                    NativeEnvironment.id != env.id).first()
                if taken:
                    flash(gettext("An environment named '%(name)s' already exists in this project.", name=name),
                          "danger")
                    return redirect(form_action)
                db.session.add(NativeEnvironmentNameHistory(environment_id=env.id, old_name=env.name))
                
            env.name = name
            env.type = new_type
            env.status = new_status
            env.description = request.form.get('description', '').strip()
            env.source_code_management_uri = new_scm
            addresses.clear_if_settled(env)
            if scm_warning:
                flash(gettext('Repository URL was not saved: %(scm_warning)s.', scm_warning=scm_warning), "warning")
            
            ai_rev = request.form.get('ai_review_enabled')
            env.ai_review_enabled = True if ai_rev == '1' else False if ai_rev == '0' else None
            
            if env.type == 'pentest':
                env.start_date = new_start_date
                env.end_date = new_end_date
            else:
                env.start_date = None
                env.end_date = None
                
            from sqlalchemy.exc import IntegrityError
            from services.scan_stream_service import is_environment_name_conflict
            try:
                db.session.commit()
            except IntegrityError as exc:
                db.session.rollback()
                if not is_environment_name_conflict(exc):
                    raise
                flash(gettext("An environment named '%(name)s' already exists in this project.", name=name), "danger")
                return redirect(form_action)
            flash_removed_from_address(address)
            log_action("edit_environment", target_type="environment", detail=f"Updated environment {name}")
            flash(gettext("Environment '%(name)s' updated successfully.", name=name), "success")
            
        elif action == 'delete':
            env = scoped_environment(request.form.get('id'))
            if env:
                name = env.name
                env_id = env.id
                from services.finding_deletion_service import delete_environments
                detached = delete_environments(db.session, [env_id])
                db.session.expunge(env)
                _commit_deletion_audit("delete_environment", target_type="environment", target_id=env_id,
                           detail=f"Deleted environment {name} — {detached.audit_detail()}")
                flash(gettext("Environment '%(name)s' deleted successfully.", name=name), "success")
                
        return redirect(form_action)
        
    environments = db.session.query(NativeEnvironment).filter(*in_scope).all()
    # SEC-14: the rows whose address this person may not change (on a host with a connection): the edit window shows
    # the value read-only, with the reason.
    locked = set()
    if not may_change_address:
        hosts = {}
        for e in environments:
            host = addresses.address_host(e.source_code_management_uri)
            if host and host not in hosts:
                hosts[host] = addresses.is_connection_host(e.source_code_management_uri)
            if host and hosts[host]:
                locked.add(e.id)
    from services.ai_review_state import state as get_ai_review_state
    ai_state = get_ai_review_state()
    return render_template('config/environments.html', product=product,
                           environments=environments, form_action=form_action,
                           scm_locked_ids=locked, may_change_address=may_change_address,
                           ai_state=ai_state, environment_types=ENVIRONMENT_TYPES,
                           environment_statuses=ENVIRONMENT_STATUSES)


@config_bp.route('/config/environments/<int:env_id>/findings', methods=['GET', 'POST'])
@login_required
def config_findings(env_id):
    from models.native import NativeEnvironment, NativeTest, NativeFinding
    from datetime import date
    
    env = db.session.get(NativeEnvironment, env_id)
    if not env:
        flash(gettext('Environment not found.'), "danger")
        return redirect(url_for('config.config_products'))

    # Gate before the GET-side Manual Assessment creation as well as every
    # mutation. The legacy engagement id is never an authorization identity.
    from services.access_service import get_project_access_level
    access_level = get_project_access_level(current_user, env.product_id) if env.product_id else None
    if current_user.role not in ('admin', 'sec_admin') and access_level not in ('maintainer', 'owner'):
        abort(403)

    # Get or create the default "Manual Assessment" test for this environment
    test = db.session.query(NativeTest).filter_by(environment_id=env_id, title="Manual Assessment").first()
    if not test:
        test = NativeTest(environment_id=env_id, title="Manual Assessment", scan_date=date.today())
        db.session.add(test)
        db.session.commit()
        
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'create':
            title = request.form.get('title', '').strip()
            severity = request.form.get('severity', 'Medium')
            description = request.form.get('description', '').strip()
            mitigation = request.form.get('mitigation', '').strip()
            component_name = request.form.get('component_name', '').strip()
            component_version = request.form.get('component_version', '').strip()
            
            if not title:
                flash(gettext('Title is required.'), "danger")
                return redirect(url_for('config.config_findings', env_id=env_id))
                
            finding = NativeFinding(
                test_id=test.id,
                title=title,
                severity=severity,
                description=description,
                mitigation=mitigation,
                component_name=component_name,
                component_version=component_version,
                active=True,
                date=date.today()
            )
            db.session.add(finding)
            db.session.commit()
            log_action("create_native_finding", target_type="finding", detail=f"Created finding {title}")
            flash(gettext('Manual finding created successfully.'), "success")
            
        elif action == 'edit':
            fid = request.form.get('id')
            finding = db.session.get(NativeFinding, fid)
            if not finding or finding.test_id != test.id:
                flash(gettext('Finding not found.'), "danger")
                return redirect(url_for('config.config_findings', env_id=env_id))
                
            title = request.form.get('title', '').strip()
            if not title:
                flash(gettext('Title is required.'), "danger")
                return redirect(url_for('config.config_findings', env_id=env_id))
                
            finding.title = title
            finding.severity = request.form.get('severity', 'Medium')
            finding.description = request.form.get('description', '').strip()
            finding.mitigation = request.form.get('mitigation', '').strip()
            finding.component_name = request.form.get('component_name', '').strip()
            finding.component_version = request.form.get('component_version', '').strip()
            finding.active = request.form.get('active') == '1'
            
            db.session.commit()
            log_action("edit_native_finding", target_type="finding", detail=f"Updated finding {title}")
            flash(gettext('Finding updated successfully.'), "success")
            
        elif action == 'delete':
            fid = request.form.get('id')
            finding = db.session.get(NativeFinding, fid)
            if finding and finding.test_id == test.id:
                from services.finding_deletion_service import (
                    delete_findings_in_scope, finding_scope_for_ids)
                detached = delete_findings_in_scope(
                    db.session, finding_scope_for_ids([finding.id]))
                db.session.expunge(finding)
                _commit_deletion_audit("delete_native_finding", target_type="finding", target_id=fid,
                           detail=f"Deleted finding — {detached.audit_detail()}")
                flash(gettext('Finding deleted successfully.'), "success")
                
        return redirect(url_for('config.config_findings', env_id=env_id))
        
    findings = db.session.query(NativeFinding).filter_by(test_id=test.id).all()
    return render_template('config/findings.html', environment=env, findings=findings)


def _user_can_manage_auto_rule(user, target_type, target_ids_list):
    """Whether `user` may create/edit/delete a rule with this scope.
    'global' rules affect every project, so only admin/sec_admin may touch
    them. 'product'/'project'-scoped rules require maintainer+ access on
    EVERY project the rule reaches (fail-closed), as the matcher
    (risk_approval_service.run_auto_risk_acceptance_rules) reads them:
    target_type='product' ids are portfolios (NativeProduct, n_product_type),
    reaching their projects; target_type='project' ids are projects
    (NativeProject, n_product).

    BUG-02: this used the portfolio model for projects and the portfolio-level
    access check on project ids, so the answer was about whatever shared the
    number."""
    from services.access_service import get_project_access_level
    from models.native import NativeProject
    if user.role in ('admin', 'sec_admin'):
        return True
    if target_type == 'global':
        return False
    id_list = {n for n in (ascii_int(str(t)) for t in target_ids_list) if n is not None}
    if not id_list:
        return False
    if target_type == 'product':
        project_ids = [row.id for row in db.session.query(NativeProject.id)
                       .filter(NativeProject.prod_type_id.in_(id_list)).all()]
    elif target_type == 'project':
        project_ids = [row.id for row in db.session.query(NativeProject.id).filter(NativeProject.id.in_(id_list)).all()]
        if len(project_ids) != len(id_list):   # a project that does not exist is not a scope
            return False
    else:
        return False
    if not project_ids:
        return False
    levels = ['viewer', 'developer', 'maintainer', 'owner']
    for project_id in project_ids:
        lvl = get_project_access_level(user, project_id)
        idx = levels.index(lvl) if lvl in levels else -1
        if idx < levels.index('maintainer'):
            return False
    return True


@config_bp.route('/config/rules', methods=['GET', 'POST'])
@login_required
def config_rules():
    from models.dashboard import AutoRiskAcceptanceRule
    from services.risk_approval_service import rule_has_selector

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'create':
            name = request.form.get('rule_name', '').strip()
            target_type = request.form.get('target_type', 'global')
            target_ids_list = request.form.getlist('target_id')
            target_ids_str = ",".join([str(x).strip() for x in target_ids_list if str(x).strip()])
            cve = request.form.get('cve', '').strip()
            component_name = request.form.get('component_name', '').strip()
            max_severity = request.form.get('max_severity', 'Medium')
            max_risk_level = request.form.get('max_risk_level') or None

            if not name:
                flash(gettext('Rule Name is required.'), "danger")
                return redirect(url_for('config.config_rules'))

            if not rule_has_selector(cve, component_name):
                # ARG-7: a rule with neither would accept every finding in its scope at or below its limits.
                flash(gettext('Enter a CVE, a component name, or both: a rule needs at least one.'), "danger")
                return redirect(url_for('config.config_rules'))

            if not _user_can_manage_auto_rule(current_user, target_type, target_ids_list):
                flash(gettext('Access denied: you need maintainer access to every targeted product/project to create this rule (or Security Admin for global rules).'), "danger")
                return redirect(url_for('config.config_rules'))

            target_id = None
            if target_ids_list and target_ids_list[0]:
                try:
                    target_id = int(target_ids_list[0])
                except ValueError:
                    pass

            rule = AutoRiskAcceptanceRule(
                rule_name=name,
                target_type=target_type,
                target_id=target_id,
                target_ids=target_ids_str,
                cve=cve,
                component_name=component_name,
                max_severity=max_severity,
                max_risk_level=max_risk_level,
                is_active=True,
                created_by_id=current_user.id,
                created_by_name=current_user.name,
                created_by_email=current_user.email,
            )
            db.session.add(rule)
            try:
                db.session.flush()
                _commit_decision_audit("create_auto_rule", target_type="auto_risk_acceptance_rule",
                                       target_id=rule.id, detail=f"Created rule {name}")
            except Exception:
                db.session.rollback()
                raise
            flash(gettext('Automated Risk Acceptance Rule created successfully.'), "success")

        elif action == 'edit':
            rid = request.form.get('id')
            rule = db.session.get(AutoRiskAcceptanceRule, rid)
            if not rule:
                flash(gettext('Rule not found.'), "danger")
                return redirect(url_for('config.config_rules'))

            name = request.form.get('rule_name', '').strip()
            if not name:
                flash(gettext('Rule Name is required.'), "danger")
                return redirect(url_for('config.config_rules'))

            cve = request.form.get('cve', '').strip()
            component_name = request.form.get('component_name', '').strip()
            if not rule_has_selector(cve, component_name):
                # ARG-7: a rule with neither would accept every finding in its scope at or below its limits.
                flash(gettext('Enter a CVE, a component name, or both: a rule needs at least one.'), "danger")
                return redirect(url_for('config.config_rules'))

            target_type = request.form.get('target_type', 'global')
            target_ids_list = request.form.getlist('target_id')
            target_ids_str = ",".join([str(x).strip() for x in target_ids_list if str(x).strip()])

            # Check against BOTH the rule's existing scope and the new
            # requested scope — editing must not be usable to either escape
            # from or move into a scope the caller isn't authorized for.
            if not _user_can_manage_auto_rule(current_user, rule.target_type, (rule.target_ids or '').split(',')):
                flash(gettext("Access denied: you do not have maintainer access to this rule's current scope."), "danger")
                return redirect(url_for('config.config_rules'))
            if not _user_can_manage_auto_rule(current_user, target_type, target_ids_list):
                flash(gettext('Access denied: you need maintainer access to every targeted product/project.'), "danger")
                return redirect(url_for('config.config_rules'))

            target_id = None
            if target_ids_list and target_ids_list[0]:
                try:
                    target_id = int(target_ids_list[0])
                except ValueError:
                    pass

            before_scope = (rule.target_type, rule.target_id, rule.target_ids,
                            rule.cve, rule.component_name, rule.max_severity, rule.max_risk_level)
            rule.rule_name = name
            rule.target_type = target_type
            rule.target_id = target_id
            rule.target_ids = target_ids_str
            rule.cve = cve
            rule.component_name = component_name
            rule.max_severity = request.form.get('max_severity', 'Medium')
            rule.max_risk_level = request.form.get('max_risk_level') or None
            rule.is_active = request.form.get('is_active') == '1'

            after_scope = (rule.target_type, rule.target_id, rule.target_ids,
                           rule.cve, rule.component_name, rule.max_severity, rule.max_risk_level)
            _commit_decision_audit("edit_auto_rule", target_type="auto_risk_acceptance_rule",
                                   target_id=rule.id,
                                   detail=f"Updated rule {name}; scope/limits: {before_scope} → {after_scope}")
            flash(gettext('Rule updated successfully.'), "success")

        elif action == 'delete':
            rid = request.form.get('id')
            rule = db.session.get(AutoRiskAcceptanceRule, rid)
            if rule:
                if not _user_can_manage_auto_rule(current_user, rule.target_type, (rule.target_ids or '').split(',')):
                    flash(gettext("Access denied: you do not have maintainer access to this rule's scope."), "danger")
                    return redirect(url_for('config.config_rules'))
                db.session.delete(rule)
                _commit_decision_audit("delete_auto_rule", target_type="auto_risk_acceptance_rule",
                                       target_id=rule.id, detail=f"Deleted rule {rule.rule_name}")
                flash(gettext('Rule deleted successfully.'), "success")

        return redirect(url_for('config.config_rules'))

    rules = db.session.query(AutoRiskAcceptanceRule).all()
    # BUG-02: the 'project' list was portfolios, so a project rule targeted the
    # project that happened to share the portfolio's number.
    from models.native import NativeProduct, NativeProject
    products = db.session.query(NativeProduct).order_by(NativeProduct.name).all()
    projects = db.session.query(NativeProject).order_by(NativeProject.name).all()
    return render_template('config/rules.html', rules=rules, products=products, projects=projects)


def _rule_preview_refusal_text(code):
    """The sentence for each refusal `preview_rule_matches` answers with. Fixed text: no exception text reaches the page."""
    return {
        'no_selector': gettext('Enter a CVE, a component name, or both: a rule needs at least one.'),
        'no_scope': gettext('Select at least one target for this scope.'),
        'invalid': gettext('This scope or limit cannot be applied as written, so the rule would accept nothing.'),
        'too_slow': gettext('Counting took too long. Narrow the criteria and try again.'),
    }[code]


#: A preview that has not answered in this many milliseconds is cancelled in the database (`SET LOCAL`, the request's
#: transaction only) and answers 'too_slow'.
RULE_PREVIEW_TIMEOUT_MS = 8000


@config_bp.route('/config/rules/preview', methods=['POST'])
@login_required
def config_rules_preview():
    """How many open findings the rule form's current values would accept (the rules page's Create and Edit windows).

    Read-only: nothing is written and no audit row. Who may ask is who may save the rule (`_user_can_manage_auto_rule`,
    on the form's scope and, when `id` names a saved rule, on its current scope too). The count is
    `risk_approval_service.preview_rule_matches`, which decides through the engine's own query and guards.
    Answers JSON: {count, capped, cap, sample: [{id, title, severity, url}], refused, refused_code, inactive}."""
    from types import SimpleNamespace
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError
    from models.dashboard import AutoRiskAcceptanceRule
    from services.risk_approval_service import PREVIEW_COUNT_CAP, preview_rule_matches
    from utils.errors import internal_error_response

    target_type = request.form.get('target_type', 'global')
    target_ids_list = request.form.getlist('target_id')
    if not _user_can_manage_auto_rule(current_user, target_type, target_ids_list):
        return jsonify({'detail': gettext('You may not preview rules for this scope.')}), 403
    rule_id = request.form.get('id', type=int)
    if rule_id:
        saved = db.session.get(AutoRiskAcceptanceRule, rule_id)
        if saved is None:
            return jsonify({'detail': gettext('Rule not found.')}), 404
        if not _user_can_manage_auto_rule(current_user, saved.target_type, (saved.target_ids or '').split(',')):
            return jsonify({'detail': gettext('You may not preview rules for this scope.')}), 403

    # The values as the form's save reads them (`config_rules`): the same defaults, the same stripping.
    rule = SimpleNamespace(
        rule_name='preview',
        target_type=target_type,
        target_ids=",".join(str(x).strip() for x in target_ids_list if str(x).strip()),
        target_id=None,
        cve=request.form.get('cve', '').strip(),
        component_name=request.form.get('component_name', '').strip(),
        max_severity=request.form.get('max_severity', 'Medium'),
        max_risk_level=request.form.get('max_risk_level') or None,
    )
    body = {'count': 0, 'capped': False, 'cap': PREVIEW_COUNT_CAP, 'sample': [], 'refused': None,
            'refused_code': None, 'inactive': request.form.get('is_active') == '0'}
    try:
        db.session.execute(text(f"SET LOCAL statement_timeout = {int(RULE_PREVIEW_TIMEOUT_MS)}"))
        result = preview_rule_matches(db.session, rule)
        if result['refused']:
            body.update(refused=_rule_preview_refusal_text(result['refused']), refused_code=result['refused'])
        else:
            body.update(count=result['count'], capped=result['capped'],
                        sample=[{'id': f.id, 'title': f.title or '', 'severity': f.severity or '',
                                 'url': url_for('projects.finding_details', finding_id=f.id)}
                                for f in result['sample']])
    except OperationalError as exc:
        db.session.rollback()
        if getattr(exc.orig, 'pgcode', None) == '57014':      # query_canceled: our own timeout
            body.update(count=0, capped=False, sample=[], refused=_rule_preview_refusal_text('too_slow'),
                        refused_code='too_slow')
            return jsonify(body)
        return internal_error_response('rules_preview', exc, 'the rule preview')
    except Exception as exc:
        db.session.rollback()
        return internal_error_response('rules_preview', exc, 'the rule preview')
    finally:
        db.session.rollback()       # a read: ends the transaction and with it the SET LOCAL
    return jsonify(body)


#: What each vuln-intel upload expects, named in its failure and "nothing read"
#: messages. The parsers skip what they cannot read, so a wrong file usually
#: ends as "0 processed" rather than an error; the admin still needs to know
#: what the right file looks like.
_EPSS_UPLOAD_HINT = lazy_gettext("Check that it is FIRST.org's EPSS CSV (plain or .gz): a header row "
                                  "'cve,epss,percentile', then one row per CVE.")
_KEV_UPLOAD_HINT = lazy_gettext("Check that it is CISA's KEV catalog JSON: an object with a 'vulnerabilities' "
                                "list whose entries carry 'cveID'.")
_ADVISORY_UPLOAD_HINT = lazy_gettext("Check that it is OSV / GitHub Advisory data: a .zip of OSV JSON records "
                                     "(such as an ecosystem's all.zip), or one OSV JSON record or a list of them.")


@config_bp.route('/config/vuln-intel', methods=['GET', 'POST'])
@login_required
@security_config_required
def config_vuln_intel():
    """Admin-only, instance-wide EPSS/KEV enrichment settings + manual upload
    (air-gapped path) + status of the last auto-fetch (connected path)."""
    from services.settings_service import SettingsService
    from services.vuln_intel_service import (
        ingest_epss_file, ingest_kev_file, fetch_and_ingest_epss, fetch_and_ingest_kev, KevCatalogRejected,
    )

    settings = SettingsService(current_app)

    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'save_settings':
            # The EPSS/KEV and No-Fix switches are registry settings now: their own sections save them through
            # save_registry_settings (changed fields only, one audit row per key). This form wrote both keys on every
            # save. A page opened before the change may still post it: it writes nothing, and says so.
            flash(gettext('The automatic fetch and awaiting-fix acceptance switches are saved from their own sections now. '
                          'Nothing was changed.'), "warning")

        elif action == 'upload_epss':
            file = request.files.get('epss_file')
            if not file or file.filename == '':
                flash(gettext('No EPSS file selected.'), "danger")
            else:
                try:
                    findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
                    uploaded_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
                    result = ingest_epss_file(file.read(), db.session, mode='manual', uploaded_by_id=uploaded_by_id)
                    log_action('vuln_intel_manual_upload', target_type='vuln_intel', detail=f"Uploaded EPSS file: {result['processed']} CVEs processed")
                    if result['processed']:
                        flash(gettext('EPSS data ingested: %(processed)s CVEs processed, %(updated)s updated.', processed=result['processed'], updated=result['updated']), "success")
                    else:
                        flash(gettext('No EPSS rows were read from the file. %(hint)s', hint=_EPSS_UPLOAD_HINT), "warning")
                except Exception as e:
                    db.session.rollback()
                    internal_error_flash('VULN_INTEL_UPLOAD_EPSS', e, gettext('Failed to ingest EPSS file. %(hint)s', hint=_EPSS_UPLOAD_HINT))

        elif action == 'upload_kev':
            file = request.files.get('kev_file')
            if not file or file.filename == '':
                flash(gettext('No KEV file selected.'), "danger")
            else:
                try:
                    findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
                    uploaded_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
                    result = ingest_kev_file(file.read(), db.session, mode='manual', uploaded_by_id=uploaded_by_id)
                    if result.get('rejected'):
                        log_action('vuln_intel_manual_upload', target_type='vuln_intel',
                                   detail=f"KEV file rejected, no flag changed: {result['rejected']}")
                        flash(gettext('KEV file rejected: %(rejected)s. No KEV flag was changed. %(hint)s', rejected=result['rejected'], hint=_KEV_UPLOAD_HINT), "danger")
                    else:
                        log_action('vuln_intel_manual_upload', target_type='vuln_intel', detail=f"Uploaded KEV file: {result['processed']} CVEs processed")
                        flash(gettext('KEV data ingested: %(processed)s CVEs processed, %(updated)s updated.', processed=result['processed'], updated=result['updated']), "success")
                except Exception as e:
                    db.session.rollback()
                    internal_error_flash('VULN_INTEL_UPLOAD_KEV', e, gettext('Failed to ingest KEV file. %(hint)s', hint=_KEV_UPLOAD_HINT))

        elif action == 'fetch_now_epss':
            try:
                result = fetch_and_ingest_epss(db.session, settings)
                log_action('vuln_intel_manual_fetch', target_type='vuln_intel', detail=f"Manually triggered EPSS fetch: {result['processed']} CVEs processed")
                flash(gettext('EPSS fetch complete: %(processed)s CVEs processed, %(updated)s updated.', processed=result['processed'], updated=result['updated']), "success")
            except AdminInputError as e:
                flash(e.user_message(), "warning")
            except Exception as e:
                db.session.rollback()
                internal_error_flash('VULN_INTEL_FETCH_EPSS', e,
                                     gettext('Failed to fetch EPSS data — check outbound internet access to epss.empiricalsecurity.com.'))

        elif action == 'fetch_now_kev':
            try:
                result = fetch_and_ingest_kev(db.session, settings)
                if result.get('skipped'):
                    flash(gettext('KEV catalog unchanged since the last fetch — nothing to do.'), "info")
                else:
                    log_action('vuln_intel_manual_fetch', target_type='vuln_intel', detail=f"Manually triggered KEV fetch: {result['processed']} CVEs processed")
                    flash(gettext('KEV fetch complete: %(processed)s CVEs processed, %(updated)s updated.', processed=result['processed'], updated=result['updated']), "success")
            except KevCatalogRejected as e:
                flash(gettext('KEV catalog rejected: %(reason)s. No KEV flag was changed.', reason=str(e)), "danger")
            except AdminInputError as e:
                flash(e.user_message(), "warning")
            except Exception as e:
                db.session.rollback()
                internal_error_flash('VULN_INTEL_FETCH_KEV', e,
                                     gettext('Failed to fetch KEV data — check outbound internet access to cisa.gov.'))

        return redirect(url_for('config.config_vuln_intel'))

    return _vuln_intel_page(settings)


def _intel_feed_card():
    """What the Intel feed card shows (INT-02 part 4): the feed's state from `n_intel_feed_apply`, its sections in
    apply order, whether this version trusts any feed key at all, and the upload limit. INT-03 part 2 adds the licence
    form's facts: whether this version trusts any licence key, and the licence file's limit. INT-03 part 7 adds the
    licence's state (`licence`) and the download's (`download`), which `intel_feed_card_service.build` works out.
    `show_key_notices` (OSS-01) is whether the two "this version has no signing key yet" notices are drawn;
    `show_licence_section` is whether the Licence section is drawn (`licence_service.section_shown`).

    ONBOARD-01 S5: where `intel_feed_card_service.card_shown` says the feed cannot matter, the page draws no card and
    nothing is read for it: the answer is `{'shown': False}`.

    A state that cannot be read leaves the card to say so; it never takes the page down.
    """
    from services import (intel_feed_card_service, intel_feed_client, intel_feed_keys, intel_feed_service as feed,
                          licence_keys, licence_service)
    settings = current_app.config.get('SETTINGS_SERVICE')
    if not intel_feed_card_service.card_shown(db.session, settings):
        return {'shown': False}
    card = {'shown': True, 'status': None, 'sections': [], 'keys_installed': bool(intel_feed_keys.TRUSTED_KEYS),
            'limit': f'{feed.FEED_BUNDLE_MAX_BYTES // 1024 ** 3} GiB', 'unreadable': False,
            'licence_keys_installed': bool(licence_keys.LICENCE_KEYS),
            'licence_limit': f'{licence_service.MAX_FILE_BYTES // 1024} KiB',
            # INT-03 part 5: whether "Check now" may start (the switch on, the address and the key set).
            'download_enabled': intel_feed_client.feed_enabled(settings),
            # OSS-01: the two "no signing key yet" notices say something to an installation that has the feed set up
            # or a licence in force; to one that has neither they promise a release that is not coming.
            'show_key_notices': intel_feed_client.feed_configured(settings) or licence_service.in_force(db.session),
            # Whether the Licence section is drawn at all: a licence in force, or a build that trusts a licence key.
            'show_licence_section': licence_service.section_shown(db.session)}
    try:
        card['status'] = feed.feed_status(db.session)
        card['sections'] = feed.section_rows(card['status'])
    except Exception:
        db.session.rollback()
        logger.warning("Intel feed card: the state could not be read", exc_info=True)
        card['status'], card['sections'], card['unreadable'] = None, [], True
    card.update(intel_feed_card_service.build(db.session, settings))
    return card


def _vuln_intel_page(settings):
    """The Vulnerability Intelligence page: the GET answer, and the 413 answer of the feed and licence uploads."""
    from models.native import NativeVulnIntelIngestLog
    from services.setting_registry import INTEL_FEED_PAGE, INTEL_SOURCES_PAGE, NO_FIX_PAGE
    last_epss = db.session.query(NativeVulnIntelIngestLog).filter_by(source='epss').order_by(NativeVulnIntelIngestLog.created_at.desc()).first()
    last_kev = db.session.query(NativeVulnIntelIngestLog).filter_by(source='kev').order_by(NativeVulnIntelIngestLog.created_at.desc()).first()

    from services import intel_onboarding_service

    return render_template('config/vuln_intel.html',
                           # INTEL-ON-01: the same card as on the Projects page and the setup checklist.
                           intel_card=intel_onboarding_service.card(db.session, current_user),
                           registry_sections=[
                               (_registry_section(INTEL_SOURCES_PAGE), lazy_gettext('Feeds and the high-EPSS threshold'),
                                'config/partials/registry_section.html'),
                               (_registry_section(NO_FIX_PAGE), lazy_gettext('Awaiting-fix acceptance: rules and limits'),
                                'config/partials/registry_section.html'),
                           ],
                           # INT-03 part 2: the feed's switch, address and licence key, drawn inside the Intel feed card.
                           intel_feed_settings=_registry_section(INTEL_FEED_PAGE),
                           last_epss=last_epss, last_kev=last_kev, intel_feed=_intel_feed_card(),
                           network_notes=network_notes(current_app.config.get('SETTINGS_SERVICE')))


@config_bp.route('/config/vuln-intel/feed', methods=['POST'])
@login_required
@security_config_required
def upload_intel_feed():
    """INT-02 part 4: apply an intel feed package (a bundle zip) an admin uploads: the way in for an installation
    without internet access, and the way to try the feed before the download client exists.

    The file is copied to a temporary file, its manifest and signature are verified here, while the admin waits (a
    refusal is shown at once and recorded as the card's last failed attempt, and nothing is applied), and the apply
    runs in a background thread under Job Health, because a snapshot with npm takes longer than a request may. The
    size limit follows `routes/branding.py::_reject_oversized`: the declared length decides, before the file is copied.
    (Flask-WTF has already parsed the multipart body by the time any view runs, as for the logo upload, so only the
    ingress can refuse a body unread.) The card on /config/vuln-intel shows the outcome.

    INT-03 part 6 (K8 = 1): while the licence is in force and not active, no package is applied, a rollback included.
    So too when it is active but leaves the `intel_feed` right out (the download's `no_right`; follow-up to part 6).
    That is answered first, before the file is copied, as a flash with the reason: it is not recorded as the card's
    last failed attempt, because nothing is wrong with the package. Without a licence and without
    SECOPS_LICENCE_REQUIRED the upload works as it did.
    """
    from services import intel_feed_service as feed, licence_service
    from services.settings_service import SettingsService
    from utils.audit import human_actor

    path, handed_over = None, False
    try:
        licence = licence_service.licence_status()
        if licence['in_force'] and licence['status'] != licence_service.ACTIVE:
            logger.info('[INTEL-FEED] upload by %s refused: the licence is %s', current_user.id, licence['status'])
            flash(gettext('Intel feed packages are not applied while the licence is not active. %(reason)s',
                          reason=licence_service.state_text(licence) or ''), 'warning')
            return redirect(url_for('config.config_vuln_intel') + '#intel-feed')
        if licence_service.not_granted(licence_service.RIGHT_INTEL_FEED, licence):
            logger.info('[INTEL-FEED] upload by %s refused: the licence does not include the intel feed', current_user.id)
            flash(gettext('Intel feed packages are not applied. %(reason)s',
                          reason=licence_service.state_text(licence, licence_service.RIGHT_INTEL_FEED)), 'warning')
            return redirect(url_for('config.config_vuln_intel') + '#intel-feed')
        feed.check_upload_size(request.content_length)
        file = request.files.get('feed_bundle')
        if not file or file.filename == '':
            raise AdminInputError(N_('No intel feed package selected.'))
        path = feed.store_upload(file.stream)
        findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
        uploaded_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
        actor = human_actor(current_user)
        # "Allow an older package" is asked for on this form only: a download never goes backwards.
        force = request.form.get('allow_older') == '1'
        manifest = feed.verify_upload(db.session, path, actor=actor, uploaded_by_id=uploaded_by_id, force=force)
        feed.start_upload_apply(current_app._get_current_object(), path, manifest, actor=actor,
                                uploaded_by_id=uploaded_by_id, force=force)
        handed_over = True
        flash(gettext('Intel feed package %(sequence)s was accepted and is being applied in the background. '
                      'Refresh this page to follow it on the Intel feed card.', sequence=manifest.sequence), 'info')
    except feed.FeedTooLarge as exc:
        flash(exc.user_message(), 'danger')
        return _vuln_intel_page(SettingsService(current_app)), 413
    except (AdminInputError, feed.FeedRejected) as exc:
        flash(exc.user_message(), 'danger')
    except feed.FeedBusy as exc:
        flash(exc.user_message(), 'warning')
    except Exception as e:
        db.session.rollback()
        internal_error_flash('INTEL_FEED_UPLOAD', e, gettext('The intel feed package could not be processed.'))
    finally:
        if path is not None and not handed_over:
            feed.discard_upload(path)
    return redirect(url_for('config.config_vuln_intel') + '#intel-feed')


#: INT-09 part 7: one fixed sentence per way an approval of the offered runner image is refused.
def _runner_image_refusal(reason):
    from services import runner_image_offer_service as offers
    return {
        offers.BAD_DIGEST: gettext('The runner image digest in the request is not valid.'),
        offers.FEED_OFF: gettext('Turn on the download and set the feed service address and the licence key first.'),
        offers.NO_OFFER: gettext('The intel feed offers no runner image.'),
        offers.STALE: gettext('The intel feed offers a different runner image now. Look at the card again before '
                              'approving.'),
        offers.ALREADY_IN_USE: gettext('That runner image is already the one in use.'),
        offers.NO_ADDRESS: gettext('The feed service address cannot name the image. Check Download settings.'),
        offers.NOT_SAVED: gettext('The runner image settings were not saved.'),
    }.get(reason, gettext('The runner image was not approved.'))


@config_bp.route('/config/vuln-intel/feed/runner-image', methods=['POST'])
@login_required
@admin_required
def approve_runner_image():
    """INT-09 part 7 (K4 = 1): the administrator approves the runner image the intel feed offers. Both settings
    (`MANUAL_SCAN_AGENT_IMAGE` and its digest) are written through the settings registry as the person, with its
    `settings_update` audit rows and a `manual_scan_runner_image_approved` row; the form carries the digest the card
    showed, and a different one is refused (the offer changed since the page was drawn). Admin only: it decides what
    code runs in the cluster, and the settings it writes are admin settings."""
    from services import runner_image_offer_service as offers
    back = url_for('config.config_vuln_intel') + '#intel-feed'
    try:
        found = offers.approve(db.session, digest=request.form.get('digest'), user=current_user,
                               settings=current_app.config.get('SETTINGS_SERVICE'))
        flash(gettext('The runner image %(digest)s is approved. Scans started from now on use it.',
                      digest=found['digest'][:19]), 'success')
    except offers.Refused as exc:
        db.session.rollback()
        text = _runner_image_refusal(exc.reason)
        flash(' '.join([text, *exc.detail]), 'warning')
    except Exception as e:
        db.session.rollback()
        internal_error_flash('INTEL_FEED_RUNNER_IMAGE', e, gettext('The runner image could not be approved.'))
    return redirect(back)


@config_bp.route('/config/vuln-intel/feed/check', methods=['POST'])
@login_required
@security_config_required
def check_intel_feed_now():
    """INT-03 part 5: "Check now" on the Intel feed card (plan, section 6) -- a download run outside the daily
    schedule, for the first setup, for lifting the licence band right after a payment, or after a failure.

    Refused with a flash while the download is off or unconfigured (the switch, the address, the key), and while a
    run holds the download lock. Otherwise the run starts in a daemon thread (`intel_feed_client.start_manual_check`:
    its own app context, `job_run('intel_feed_check')`, the person as the actor and on the row) and the answer says
    so at once, as the upload's does; the card shows the outcome. The daily claim is not taken: the scheduled run
    still runs today. Admin and security admin, like the switch.
    """
    from services import intel_feed_client as client
    from utils.audit import human_actor
    back = url_for('config.config_vuln_intel') + '#intel-feed'
    if not client.feed_enabled(current_app.config.get('SETTINGS_SERVICE')):
        flash(gettext('Turn on the download and set the feed service address and the licence key before checking.'),
              'warning')
        return redirect(back)
    try:
        if not client.download_lock_free(db.session):
            flash(gettext('An intel feed check is already running. Refresh this page to follow it on the Intel feed '
                          'card.'), 'warning')
            return redirect(back)
        findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
        requested_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
        client.start_manual_check(current_app._get_current_object(), actor=human_actor(current_user),
                                  requested_by_id=requested_by_id)
        flash(gettext('The intel feed check has started. Refresh this page to follow it on the Intel feed card.'),
              'info')
    except Exception as e:
        db.session.rollback()
        internal_error_flash('INTEL_FEED_CHECK', e, gettext('The intel feed check could not be started.'))
    return redirect(back)


#: What a licence form's request carries around the file itself (the multipart boundary and part headers, the CSRF
#: token), on top of the licence file's own limit.
LICENCE_FORM_ALLOWANCE = 8 * 1024


@config_bp.route('/config/vuln-intel/licence', methods=['POST'])
@login_required
@admin_required
def upload_licence():
    """INT-03 part 2: install the licence file an admin uploads (plan, section 2; docs/intel-licence-format.md,
    section 6). Admin only: a licence is a commercial document, and it decides whether the feed and AI review run.

    The declared length decides before the file is read (`routes/branding.py::_reject_oversized`): over the licence
    file's 64 KiB and the form around it, the answer is a 413 with the page. `install_licence` verifies the file,
    stores it and writes its audit row in one transaction. A refusal is flashed as its reason's fixed text, in the
    viewer's language; no answer repeats anything of the file (the detailed English sentence goes to the log).
    """
    from services import licence_service
    from services.settings_service import SettingsService
    from utils.audit import human_actor
    back = url_for('config.config_vuln_intel') + '#intel-licence'
    declared = request.content_length
    if declared is not None and declared > licence_service.MAX_FILE_BYTES + LICENCE_FORM_ALLOWANCE:
        flash(licence_service.refusal_text('too_large'), 'danger')
        return _vuln_intel_page(SettingsService(current_app)), 413
    file = request.files.get('licence_file')
    if not file or file.filename == '':
        flash(gettext('No licence file selected.'), 'danger')
        return redirect(back)
    # One byte over the limit is enough: install_licence refuses the file as too large without the rest.
    data = file.stream.read(licence_service.MAX_FILE_BYTES + 1)
    try:
        result = licence_service.install_licence(data, source=licence_service.SOURCE_UPLOAD,
                                                 actor=human_actor(current_user))
    except licence_service.LicenceRejected as exc:
        logger.info('[LICENCE] upload by %s refused (%s): %s', current_user.id, exc.reason, exc)
        flash(licence_service.refusal_text(exc.reason), 'danger')
    except Exception as e:
        db.session.rollback()
        internal_error_flash('INTEL_LICENCE_UPLOAD', e, gettext('The licence file could not be installed.'))
    else:
        if result.status == licence_service.UNCHANGED:
            flash(gettext('This licence is already installed; nothing changed.'), 'info')
        else:
            flash(gettext('The licence was installed.'), 'success')
    return redirect(back)


#: RPT-03: the room the signing key form takes beside the PKCS#12 file (password field, CSRF token, multipart framing).
SIGNING_KEY_FORM_ALLOWANCE = 8 * 1024


def _signing_card_url():
    return url_for('config.settings', category='mail', _anchor='scan-report-signing')


def _signing_site():
    """(site name, verify address) the seal prints, the same the PDF's document control prints."""
    from services.branding_service import BrandingService
    from services.settings_service import get_dashboard_url
    return (BrandingService.get_branding_context()['site_name'],
            f"{get_dashboard_url().rstrip('/')}/reports/scan/verify")


def _signing_save_failed(exc):
    """An unexpected failure while saving the signing key. A database error's text carries the statement's parameters,
    and here those are the password and the PKCS#12 (`routes/integration_connections._save_failed`): the log gets the
    error's class and a reference, never its text or its traceback (`internal_error_flash` would log both)."""
    reference = uuid.uuid4().hex[:12]
    logger.error('[SCAN_REPORT_SIGNING_KEY_SAVE] [correlation_id=%s] %s (the error text is not logged: it may carry '
                 'the key or its password)', reference, type(exc).__name__)
    flash(gettext('The signing key could not be saved (correlation ID: %(id)s).', id=reference), 'danger')


@config_bp.route('/config/scan-reports/signing-key', methods=['POST'])
@login_required
@admin_required
def scan_report_signing_key_save():
    """RPT-03 part 1 (plan 3.2): install the PKCS#12 an admin uploads as the scan reports' signing key. Saving is
    checking: `install_signing_key` opens the file with the password (or the environment's, or none), refuses a key
    that cannot sign with its reason, and writes the rows and the audit row in one transaction. Nothing of the file or
    the password reaches a flash, the log or the audit detail: a refusal is its reason's fixed text, an unexpected
    failure a reference. The declared length is compared first and an oversized upload answers 413 with the Mail
    settings page; the request form is parsed before the route runs (CSRF protection reads it), so this is a limit on
    what is kept and stored, not on what the server receives."""
    from services import scan_report_signing as signing
    from utils.audit import human_actor
    back = _signing_card_url()
    declared = request.content_length
    if declared is not None and declared > signing.SIGNING_PKCS12_MAX_BYTES + SIGNING_KEY_FORM_ALLOWANCE:
        flash(gettext('The signing key was not saved: %(reason)s.', reason=signing.reason_text(signing.TOO_LONG)),
              'danger')
        return settings('mail'), 413     # the page itself, like `upload_licence`: a browser does not follow a 413
    file = request.files.get('signing_pkcs12')
    if not file or file.filename == '':
        flash(gettext('No PKCS#12 file selected.'), 'danger')
        return redirect(back)
    data = file.stream.read(signing.SIGNING_PKCS12_MAX_BYTES + 1)
    password = request.form.get('signing_password') or None
    if carries_sealed_marker(password):
        # SEC-24: the password is stored with the key, and stored it would be taken for an encrypted value. The file
        # has to be exported again with another password.
        flash(sealed_marker_message(), 'danger')
        return redirect(back)
    try:
        result = signing.install_signing_key(data, password, actor=human_actor(current_user))
    except signing.SigningKeyError as exc:
        db.session.rollback()
        logger.info('[SCAN_REPORT_SIGN] signing key upload by %s refused (%s).', current_user.id, exc.reason)
        flash(gettext('The signing key was not saved: %(reason)s.', reason=signing.reason_text(exc.reason)),
              'danger')
    except Exception as e:
        db.session.rollback()
        _signing_save_failed(e)
    else:
        flash(gettext('The signing key was saved: %(name)s. Every PDF scan report is sealed from now on.',
                      name=result.summary.subject_cn), 'success')
        if 'no_key_usage' in result.warnings:
            flash(gettext('The certificate has no key usage extension; Acrobat may show a warning.'), 'warning')
    return redirect(back)


@config_bp.route('/config/scan-reports/signing-key/remove', methods=['POST'])
@login_required
@admin_required
def scan_report_signing_key_remove():
    """RPT-03 part 1: remove the database's signing key (reports are no longer sealed). A key from the environment is
    removed where it is set."""
    from services import scan_report_signing as signing
    from utils.audit import human_actor
    try:
        removed = signing.remove_signing_key(actor=human_actor(current_user))
    except Exception as e:
        db.session.rollback()
        internal_error_flash('SCAN_REPORT_SIGNING_KEY', e, gettext('The signing key could not be removed.'))
    else:
        if removed is None:
            flash(gettext('No signing key is saved on this page; a key from the environment is removed where it is '
                          'set.'), 'info')
        else:
            if signing.is_configured():
                flash(gettext('The signing key was removed. The signing key from the environment is used from now '
                              'on; scan reports are still sealed.'), 'success')
            else:
                flash(gettext('The signing key was removed. Scan reports are no longer sealed.'), 'success')
    return redirect(_signing_card_url())


@config_bp.route('/config/scan-reports/signing-key/test', methods=['POST'])
@login_required
@admin_required
def scan_report_signing_key_test():
    """RPT-03 (plan 3.9): seal a one-page PDF with the installed key (and the time stamp server, when one is set),
    validate it, store nothing; the result is flashed and audited."""
    from services import scan_report_signing as signing
    from utils.audit import human_actor
    try:
        site_name, verify_url = _signing_site()
        result = signing.test_sign(actor=human_actor(current_user), language=getattr(current_user, 'locale', None)
                                   or 'en', site_name=site_name, verify_url=verify_url,
                                   timestamper_factory=signing.configured_timestamper)
    except Exception as e:
        db.session.rollback()
        internal_error_flash('SCAN_REPORT_SIGNING_KEY', e, gettext('The signing key could not be tested.'))
        return redirect(_signing_card_url())
    if result.ok:
        message = gettext('The test seal is valid; signed by %(name)s. No PDF was stored.', name=result.subject_cn)
        if result.tsa == 'ok':
            message += ' ' + gettext('A time stamp was added.')
        elif result.tsa.startswith('failed'):
            message += ' ' + gettext('No time stamp could be obtained (%(reason)s).',
                                     reason=signing.tsa_reason_text(result.tsa))
        flash(message, 'success')
    elif result.reason == 'error':
        flash(gettext('The test seal could not be made (reference %(reference)s).', reference=result.reference),
              'danger')
    elif result.reason == 'invalid':
        flash(gettext('The test seal was made, but it does not validate.'), 'danger')
    else:
        flash(gettext('The signing key cannot be used: %(reason)s.', reason=signing.reason_text(result.reason)),
              'danger')
    return redirect(_signing_card_url())


@config_bp.route('/config/advisory/data', methods=['POST'])
@login_required
@security_config_required
def advisory_data_action():
    """Upload an OSV/Advisory file or start a background fetch; moved from /config/vuln-intel to the Advisory tab."""
    from services.settings_service import SettingsService
    from services.vuln_intel_service import (
        ADVISORY_INPUT_MAX_BYTES, UnreadableAdvisoryInput, ingest_advisory_file, trigger_async_advisory_fetch)
    settings = SettingsService(current_app)
    declared = request.content_length
    if declared is not None and declared > ADVISORY_INPUT_MAX_BYTES:
        # Per route, before the body (or the form in it) is read: a global MAX_CONTENT_LENGTH cannot do this, scan
        # imports are bigger (routes/branding.py::_reject_oversized).
        flash(gettext('The file is larger than %(mib)s MiB.', mib=ADVISORY_INPUT_MAX_BYTES // 1024 ** 2), 'danger')
        return redirect(url_for('config.settings', category='advisory') + '#registry-advisory-advisory-data')
    action = request.form.get('action')
    if action == 'upload_advisory':
        file = request.files.get('advisory_file')
        if not file or file.filename == '':
            flash(gettext('No OSV/Advisory file selected.'), "danger")
        else:
            try:
                findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
                uploaded_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
                result = ingest_advisory_file(file.stream, db.session, mode='manual', uploaded_by_id=uploaded_by_id)
                log_action('vuln_intel_manual_upload', target_type='vuln_intel', detail=f"Uploaded OSV/Advisory file: {result['processed']} mappings processed")
                if result['processed']:
                    flash(gettext('OSV/Advisory data ingested: %(processed)s package mappings processed.', processed=result['processed']), "success")
                else:
                    flash(gettext('No OSV/Advisory package mappings were read from the file. %(hint)s', hint=_ADVISORY_UPLOAD_HINT), "warning")
            except UnreadableAdvisoryInput as e:
                # A fixed sentence: the reason word goes to the log, the page repeats nothing of the file or the error.
                db.session.rollback()
                logger.warning('[ADVISORY-UPLOAD] the file is not readable OSV data (%s)', e.reason)
                if e.reason == 'too_large':
                    flash(gettext('The file is larger than %(mib)s MiB.', mib=ADVISORY_INPUT_MAX_BYTES // 1024 ** 2),
                          'danger')
                else:
                    flash(gettext('No OSV/Advisory package mappings were read from the file. %(hint)s',
                                  hint=_ADVISORY_UPLOAD_HINT), 'warning')
            except Exception as e:
                db.session.rollback()
                internal_error_flash('VULN_INTEL_UPLOAD_ADVISORY', e, gettext('Failed to ingest OSV/Advisory file. %(hint)s', hint=_ADVISORY_UPLOAD_HINT))

    elif action == 'fetch_now_advisory':
        try:
            started, msg = trigger_async_advisory_fetch(current_app._get_current_object(), settings)
            if started:
                log_action('vuln_intel_manual_fetch', target_type='vuln_intel', detail="Manually triggered background OSV Advisory fetch")
                flash(msg, "info")
            else:
                flash(msg, "warning")
        except Exception as e:
            internal_error_flash('VULN_INTEL_FETCH_ADVISORY', e, gettext('Failed to trigger background OSV Advisory fetch.'))

    else:
        abort(400)
    return redirect(url_for('config.settings', category='advisory') + '#registry-advisory-advisory-data')


@config_bp.route('/config/advisory/content-index', methods=['POST'])
@login_required
@security_config_required
def advisory_content_index_upload():
    """ADV-15 (b): load the content index package (version lists and code path lists) without internet."""
    from services.content_index_package_service import ingest_content_index
    file = request.files.get('content_index_file')
    if not file or file.filename == '':
        flash(gettext('No content index file selected.'), 'danger')
    else:
        try:
            findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
            uploaded_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
            stats = ingest_content_index(db.session, file.stream, filename=file.filename,
                                         uploaded_by_id=uploaded_by_id)
            log_action('advisory_content_index_upload', target_type='vuln_intel',
                       detail=(f"{stats['source']}: {stats['versions']} version lists, {stats['paths_added']} path "
                               f"lists added, {stats['paths_replaced']} replaced a failed read, "
                               f"{stats['paths_conflict']} conflicts, {stats['rejected']} lines rejected"))
            flash(gettext('Content index loaded: %(versions)s version lists, %(paths)s path lists added or '
                          'completed, %(conflicts)s left as stored (they differ), %(rejected)s lines skipped. The '
                          'next content check uses them.', versions=stats['versions'],
                          paths=stats['paths_added'] + stats['paths_replaced'], conflicts=stats['paths_conflict'],
                          rejected=stats['rejected']),
                  'warning' if stats['rejected'] or stats['paths_conflict'] else 'success')
        except AdminInputError as exc:
            flash(exc.user_message(), 'danger')
        except Exception as e:
            db.session.rollback()
            internal_error_flash('ADV_CONTENT_INDEX_UPLOAD', e, gettext('The content index could not be loaded.'))
    return redirect(url_for('config.settings', category='advisory') + '#content-index')


@config_bp.route('/config/advisory/nvd-cve', methods=['POST'])
@login_required
@security_config_required
def advisory_nvd_cve_upload():
    """CPE-02 part 4: load an official NVD JSON 2.0 file; only the CVEs the CPE check looks at are written."""
    from services.nvd_cve_service import UPLOAD_MAX_BYTES, NvdUploadError, ingest_upload
    target = url_for('config.settings', category='advisory') + '#nvd-cve'
    declared = request.content_length
    if declared is not None and declared > UPLOAD_MAX_BYTES:
        # Per route, before the body is read (a global MAX_CONTENT_LENGTH cannot do this).
        flash(gettext('The NVD file is larger than %(mb)s MB.', mb=UPLOAD_MAX_BYTES // 1024 ** 2), 'danger')
        return redirect(target)
    file = request.files.get('nvd_cve_file')
    if not file or file.filename == '':
        flash(gettext('No NVD file selected.'), 'danger')
        return redirect(target)
    try:
        findings_svc = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
        uploaded_by_id = findings_svc.resolve_native_user_id(current_user.email, display_name=current_user.name)
        stats = ingest_upload(db.session, file.stream, uploaded_by_id=uploaded_by_id)
        log_action('nvd_cve_upload', target_type='vuln_intel',
                   detail=(f"NVD file: {stats['read']} records read, {stats['matched']} in the CPE check's scope "
                           f"({stats['in_scope']} CVEs), {stats['written']} written"))
        flash(gettext('NVD file loaded: %(read)s records read, %(matched)s of the %(scope)s CVEs the CPE check looks '
                      'at were in it, %(written)s written.', read=stats['read'], matched=stats['matched'],
                      scope=stats['in_scope'], written=stats['written']), 'success')
    except NvdUploadError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception as e:
        db.session.rollback()
        internal_error_flash('NVD_CVE_UPLOAD', e, gettext('The NVD file could not be loaded.'))
    return redirect(target)


@config_bp.route('/config/advisory/cpe-check/run', methods=['POST'])
@login_required
@security_config_required
def advisory_cpe_check_run():
    """CPE-02 part 10: compute the CPE check's dry run, or the measurement over closed findings, in the background.
    Neither changes a finding; each is claimed once per window across workers."""
    from services import cpe_check_service as ccs
    target = url_for('config.settings', category='advisory') + '#cpe-readiness'
    kind = request.form.get('kind', '')
    if kind not in ccs.RUN_CLAIM_NAMES:
        flash(gettext('Invalid action specified.'), 'danger')
        return redirect(target)
    if not ccs.claim_run_slot(db.session, kind):
        flash(gettext('This was started in the last 10 minutes; reload the page shortly.'), 'info')
        return redirect(target)
    ccs.trigger_run(current_app._get_current_object(), kind)
    log_action('cpe_check_dry_run_requested' if kind == 'dry_run' else 'cpe_check_measurement_requested',
               target_type='advisory_content', detail=f'Requested the CPE check {kind.replace("_", " ")}.')
    flash(gettext('It is being computed; reload the page in a minute.'), 'info')
    return redirect(target)


def _enrichment_kept_count():
    """FEED-ENRICH-01-F1: how many open findings the advisory enrichment keeps off `mismatch` (verdict rows whose
    `named_package_status` carries an `enrichment` note, written by the verdict sweep). Reads the verdict table only."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as Verdict
    from services.findings_service import FindingsService
    note = db.func.json_extract_path_text(Verdict.named_package_status, 'enrichment', 'from')
    return (db.session.query(db.func.count(Verdict.finding_id))
            .join(NativeFinding, NativeFinding.id == Verdict.finding_id)
            .filter(Verdict.verdict.in_(('match', 'undecided')), note.isnot(None),
                    FindingsService._robust_active_filter()).scalar() or 0)


def _advisory_status():
    """What the Advisory tab shows beside its settings: the data's last update and the content check's dry run."""
    from models.native import NativeAdvisoryIntel, NativeVulnIntelIngestLog
    from services.advisory_content_service import BLOCK_ADVISORY_ID_ONLY as ACS_BLOCK_ADVISORY_ID_ONLY
    from services.advisory_content_service import BLOCK_FILE_IS_ADVISORY_PACKAGE as ACS_BLOCK_FILE_IS_ADVISORY
    from services.advisory_content_service import latest_dry_run_summary
    from services.vuln_intel_service import is_advisory_fetch_in_progress
    status = {'last_advisory': None, 'advisory_count': 0, 'is_advisory_running': False, 'dry_run': None,
              'content_index': None, 'nvd_cve': None, 'cpe': None,
              'would_close': None, 'risk_untracked': None, 'advisory_id_only': None, 'no_index': None,
              'file_is_advisory_package': None, 'artifact_differs': None, 'enrichment_kept': None}
    try:
        status['last_advisory'] = (db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory')
                                   .order_by(NativeVulnIntelIngestLog.created_at.desc()).first())
        status['advisory_count'] = feed_only(db.session.query(NativeAdvisoryIntel)).count()   # INV-03: feed rows
        status['is_advisory_running'] = is_advisory_fetch_in_progress()
        from services.content_index_package_service import content_index_status
        status['content_index'] = content_index_status(db.session)
        from services.nvd_cve_service import store_status
        status['nvd_cve'] = store_status(db.session)
        status['enrichment_kept'] = _enrichment_kept_count()
        run = latest_dry_run_summary(db.session)
        if run is not None:
            summary = run.summary or {}
            status['dry_run'] = run
            status['would_close'] = summary.get('would_close')
            # adv-13-followups (0.7.9) adds this blocker; until then the key is absent and the line is not drawn.
            status['risk_untracked'] = (summary.get('left_to_people') or {}).get('risk_untracked')
            # ADV-17: findings the check leaves to people because they carry only a GHSA id. Absent in a run stored
            # before ADV-17, and then not drawn (same rule as `risk_untracked`).
            status['advisory_id_only'] = (summary.get('left_to_people') or {}).get(ACS_BLOCK_ADVISORY_ID_ONLY)
            # ADV-28: open findings whose scanned jar is the advisory's package in range, whatever the scanner named
            # it; and how many findings' files differ from their scanner's name. Absent in a run stored before ADV-28.
            if 'artifact_identity' in summary:
                status['file_is_advisory_package'] = (summary.get('left_to_people') or {}).get(
                    ACS_BLOCK_FILE_IS_ADVISORY, 0)
                status['artifact_differs'] = (summary.get('artifact_identity') or {}).get('differs', 0)
            # ADV-15 (e): findings left undecided only because nothing local lists their package. A run stored before
            # the causes were counted has no `undecided_by`, and none at all is not worth a line.
            status['no_index'] = (summary.get('undecided_by') or {}).get('no_index') or None
    except Exception:
        db.session.rollback()
        logger.warning("Advisory tab: status could not be read", exc_info=True)
    try:
        # CPE-02 part 10: the CPE check's readiness card, read on its own so a failure leaves the rest of the tab.
        from services.cpe_check_service import readiness
        status['cpe'] = readiness(db.session)
    except Exception:
        db.session.rollback()
        logger.warning("Advisory tab: the CPE check's readiness could not be read", exc_info=True)
    return status


#: Where each registry section lives (SET-02), so a save returns to its page.
_REGISTRY_PAGES = {('threat-intel', 'No-Fix'): 'config.config_vuln_intel',
                   ('scans', 'Import and stream identity'): 'config.settings',
                   ('scans', 'Coverage policy'): 'config.settings',
                   ('scans', 'Runner'): 'config.settings',
                   ('scans', 'Runner resources'): 'config.settings',
                   ('scans', 'CI recipes'): 'config.settings',
                   ('ai-review', 'Limits'): 'config.settings',
                   ('advisory', 'Advisory data'): 'config.settings',
                   ('advisory', 'Package matching and content check'): 'config.settings',
                   ('advisory', 'CPE check'): 'config.settings',
                   ('threat-intel', 'Sources and threshold'): 'config.config_vuln_intel',
                   ('mail', 'Weekly report schedule'): 'config.settings',
                   ('mail', 'Scan reports'): 'config.settings',
                   ('connected-features', 'Dependency updates'): 'config.connected_features',
                   ('connected-features', 'Inbound webhooks'): 'config.connected_features',
                   ('connected-features', 'Automatic issues'): 'config.connected_features',
                   ('authentication', 'Sign-in'): 'config.settings',
                   ('threat-intel', 'Intel feed'): 'config.config_vuln_intel',
                   ('api-tokens', 'Self-service tokens'): 'config.api_tokens',
                   ('branding', 'Links'): 'config.settings'}
_REGISTRY_PAGE_ARGS = {('scans', 'Import and stream identity'): {'category': 'scans'},
                       ('scans', 'Coverage policy'): {'category': 'scans'},
                       ('scans', 'Runner'): {'category': 'scans'},
                       ('scans', 'Runner resources'): {'category': 'scans'},
                       ('scans', 'CI recipes'): {'category': 'scans'},
                       ('ai-review', 'Limits'): {'category': 'ai-review'},
                       ('advisory', 'Advisory data'): {'category': 'advisory'},
                       ('advisory', 'Package matching and content check'): {'category': 'advisory'},
                       ('advisory', 'CPE check'): {'category': 'advisory'},
                       ('mail', 'Weekly report schedule'): {'category': 'mail'},
                       ('mail', 'Scan reports'): {'category': 'mail'},
                       ('connected-features', 'Dependency updates'): {},
                       ('connected-features', 'Inbound webhooks'): {},
                       ('connected-features', 'Automatic issues'): {},
                       ('authentication', 'Sign-in'): {'category': 'authentication'},
                       ('api-tokens', 'Self-service tokens'): {},
                       ('branding', 'Links'): {'category': 'branding'}}


def _registry_section(group):
    """A registry section for the current user, with the errors and confirmations the last save left."""
    from flask import g, session
    from services.setting_registry import section_view
    # Popped once per request: several sections can share a page, and each shows only its own keys' errors.
    if 'registry_errors' not in g:
        g.registry_errors = session.pop('registry_errors', None) or {}
    errors = g.registry_errors
    pending = session.get('registry_pending') or {}
    return section_view(group, current_user.role, errors=errors, pending=pending)


@config_bp.route('/config/settings/registry/save', methods=['POST'])
@login_required
@security_config_required
def save_registry_settings():
    """Save one registry section (SET-02): only changed fields, validated, confirmed where it must be, audited."""
    from flask import session
    from services import setting_registry as registry
    from utils.audit import human_actor
    group = registry.group_from(request.form.get('group'))
    if group is None or group not in _REGISTRY_PAGES:
        abort(400)
    back = url_for(_REGISTRY_PAGES[group], **_REGISTRY_PAGE_ARGS.get(group, {})) + '#' + registry.anchor_of(group)
    if request.form.get('cancel_confirmation'):
        session.pop('registry_pending', None)
        flash(gettext('The change was not saved.'), "info")
        return redirect(back)

    result = registry.save(group, request.form, current_user.role, actor=human_actor(current_user))
    if result.unconfirmed:
        session['registry_pending'] = {key: request.form.get(key) for key in result.unconfirmed}
        flash(gettext('A change needs your confirmation before it is saved; see below.'), "warning")
    else:
        session.pop('registry_pending', None)
    if result.errors:
        session['registry_errors'] = result.errors
        flash(ngettext('%(num)s setting was not saved; see the field marked below.',
                       '%(num)s settings were not saved; see the fields marked below.',
                       len(result.errors)), "danger")
    if result.refused:
        flash(ngettext('%(num)s setting can only be changed by an admin and was not saved.',
                       '%(num)s settings can only be changed by an admin and were not saved.',
                       len(result.refused)), "warning")
    if result.saved:
        flash(gettext('Saved: %(keys)s.', keys=', '.join(result.saved)), "success")
    elif not (result.errors or result.unconfirmed or result.refused):
        flash(gettext('Nothing changed.'), "info")
    return redirect(back)


@config_bp.route('/config/settings/registry/reset', methods=['POST'])
@login_required
@security_config_required
def reset_registry_setting():
    """Delete a registry key's database row: the environment or the code default applies again."""
    from services import setting_registry as registry
    from utils.audit import human_actor
    key = request.form.get('key', '')
    spec = registry.spec_for(key)
    if spec is None or spec.group not in _REGISTRY_PAGES:
        abort(400)
    if registry.reset(key, current_user.role, actor=human_actor(current_user)):
        flash(gettext('%(key)s is back to its environment or default value.', key=key), "success")
    else:
        flash(gettext('%(key)s was not reset.', key=key), "warning")
    return redirect(url_for(_REGISTRY_PAGES[spec.group], **_REGISTRY_PAGE_ARGS.get(spec.group, {}))
                    + '#' + registry.anchor_of(spec.group))


def _may_manage_project_access(project_id):
    """Who may open and change a Project's access panel: admin, sec_admin, or an owner of that Project.

    The same rule as the Product panel (`product_type_access` and its POST siblings). It is a role check on the
    panel, not an implicit owner level: `get_project_access_level` still gives only admin the implicit owner, so what
    a sec_admin sees elsewhere does not change. The last-owner guard and the team-grant rule already treat sec_admin
    as an administrator.
    """
    from services.access_service import get_project_access_level
    if current_user.role in ('admin', 'sec_admin'):
        return True
    return get_project_access_level(current_user, project_id) == 'owner'


@config_bp.route('/config/products/<int:id>/access', methods=['GET', 'POST'])
@login_required
def product_access(id):
    from models.native import NativeProject, NativeProjectMember, NativeProjectTeam, NativeTeam
    from models import User
    
    prod = db.session.get(NativeProject, id)
    if not prod:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    # Check access level - requires owner
    from utils.auth import require_product_access
    # We can't use the decorator directly because id isn't matching product_id kwargs, let's manually check
    if not _may_manage_project_access(id):
        if request.args.get('partial'):
            # A fetched fragment: a redirect would be swallowed and the modal
            # would show the dashboard's HTML inside itself.
            from markupsafe import escape
            message = escape(gettext('You do not have permission to manage access on this project.'))
            return f"<div class='p-4 text-center text-muted'>{message}</div>", 403
        flash(gettext('Access denied: insufficient privileges.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    if request.method == 'POST':
        # fallback
        pass
        
    from services.access_service import get_inherited_grantees_for_product
    direct_members = db.session.query(NativeProjectMember).filter_by(product_id=id).all()
    for m in direct_members:
        m.source = None
    team_links = db.session.query(NativeProjectTeam).filter_by(product_id=id).all()
    for t in team_links:
        t.source = None

    inh_users, inh_teams = get_inherited_grantees_for_product(id)
    all_members = list(direct_members) + inh_users
    all_teams = list(team_links) + inh_teams

    # Keycloak sync runs on a periodic background job (app.py) now, not
    # inline on every page load -- this route just reads the local table.
    users = db.session.query(User).order_by(User.name).all()

    teams = db.session.query(NativeTeam).order_by(NativeTeam.name).all()
    
    # Map user names (every user: a grant a manager still holds keeps its name in the table)
    user_map = {u.id: u.name or u.email for u in users}
    # KC-03: the picker offers nobody whose role is read-only; a grant to a manager would count for nothing.
    users = [u for u in users if not is_read_only(u) and not is_deactivated(u)]
    team_map = {t.id: t.name for t in teams}
    
    # The project page opens this panel in a modal and fetches just the
    # fragment (same lazy-load shape as the changelog modal), so the page it
    # sits on pays nothing for data nobody has asked to see yet.
    template = ('config/_access_panel.html' if request.args.get('partial')
                else 'config/project_access.html')

    return render_template(
        template,
        project=prod,
        direct_members=all_members,
        team_links=all_teams,
        users=users,
        teams=teams,
        user_map=user_map,
        team_map=team_map,
        return_url=request.args.get('return_url'),
    )

def _refuse_project_access_change(message, project_id):
    """A refused grant: a translated flash, nothing written, back to where the form was posted.

    The rollback ends the transaction at once, so the row lock the last-owner guard took is released now.
    """
    db.session.rollback()
    flash(message, "danger")
    return redirect(_access_return_url('config.product_access', id=project_id))


def _last_project_owner_message():
    # One msgid for the Project revoke and demote refusals (the last-owner guard, services/last_owner_guard.py).
    return gettext('This would leave the Project with no owner. Make another user an owner first, or ask an administrator.')


def _refuse_last_product_owner(product_id):
    db.session.rollback()    # nothing was written; releases the last-owner guard's row lock
    flash(gettext('This would leave the Product with no owner. Make another user an owner first, or ask an administrator.'), "danger")
    return redirect(url_for('config.product_type_access', id=product_id))


def _valid_access_level(access_level):
    from services.access_service import ACCESS_LEVELS
    return access_level in ACCESS_LEVELS


def _grantee_label(user):
    return f"{user.id} ({user.name or user.email})" if (user.name or user.email) else str(user.id)


@config_bp.route('/config/products/<int:id>/access/users', methods=['POST'])
@login_required
def add_product_user(id):
    from models.native import NativeProject, NativeProjectMember
    from utils.audit import human_actor, commit_audited_transaction
    prod = db.session.get(NativeProject, id)
    if not prod:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    if not _may_manage_project_access(id):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    # One entry per person, in the order submitted.
    user_ids = list(dict.fromkeys(request.form.getlist('user_id')))
    access_level = request.form.get('access_level', 'viewer')

    if not user_ids:
        flash(gettext('User required.'), "danger")
        return redirect(_access_return_url('config.product_access', id=id))
    if not _valid_access_level(access_level):
        return _refuse_project_access_change(gettext('Choose a valid access level.'), id)

    # Everything is checked before anything is written: the grant is all or nothing. The picker offers only
    # people who exist and hold a role that can write (KC-03); a hand-made request gets the same rule.
    grantees = []
    for user_id in user_ids:
        user = db.session.get(User, user_id) if user_id and len(user_id) <= 100 else None
        if user is None:
            return _refuse_project_access_change(gettext('The selected user does not exist.'), id)
        if is_read_only(user):
            return _refuse_project_access_change(
                gettext('%(name)s has a read-only role and cannot be given access.', name=user.name or user.email or user.id), id)
        if is_deactivated(user):
            # ACCESS-R6: a deactivated account holds nothing; a grant row would only wait for a later activation.
            return _refuse_project_access_change(
                gettext('%(name)s is deactivated and cannot be given access.', name=user.name or user.email or user.id), id)
        grantees.append(user)

    # Giving an owner a lower level takes the owner away; the last direct owner stays unless an admin acts.
    if access_level != 'owner' and project_would_lose_last_owner(current_user, id, [u.id for u in grantees]):
        return _refuse_project_access_change(_last_project_owner_message(), id)

    # Upsert -- one row per submitted user_id, same access_level for all
    # (the modal supports selecting several people at once; the existing
    # per-row "change access level" dropdown just submits a single id here
    # too, so this loop runs once for that case).
    described = []
    for user in grantees:
        existing = db.session.query(NativeProjectMember).filter_by(product_id=id, user_id=user.id).first()
        if existing:
            described.append(f"{_grantee_label(user)} (was {existing.access_level})")
            existing.access_level = access_level
        else:
            described.append(_grantee_label(user))
            mem = NativeProjectMember(
                product_id=id,
                user_id=user.id,
                access_level=access_level,
                granted_by=current_user.id
            )
            db.session.add(mem)

    # The grant and its audit row commit together: an authorization change with no record of who made it
    # must not exist.
    commit_audited_transaction(
        'grant_project_user', target_type='project_member', target_id=str(id),
        detail=f"Granted {access_level} access to {len(grantees)} user(s) on project {prod.name} (id {id}): {', '.join(described)}",
        session=db.session, stage=log_action, actor=human_actor(current_user))
    from routes.dashboard import invalidate_products_cache
    invalidate_products_cache()
    flash(ngettext('User access granted.', 'Access granted to %(num)s users.', len(user_ids)), "success")
    return redirect(_access_return_url('config.product_access', id=id))

@config_bp.route('/config/products/<int:id>/access/teams', methods=['POST'])
@login_required
def add_product_team(id):
    from models.native import NativeProject, NativeProjectTeam, NativeTeam
    from utils.audit import human_actor, commit_audited_transaction
    prod = db.session.get(NativeProject, id)
    if not prod:
        flash(gettext('Project not found.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    if not _may_manage_project_access(id):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    team_id = (request.form.get('team_id') or '').strip()
    access_level = request.form.get('access_level', 'viewer')
    
    if not team_id:
        flash(gettext('Team required.'), "danger")
        return redirect(_access_return_url('config.product_access', id=id))
    if not _valid_access_level(access_level):
        return _refuse_project_access_change(gettext('Choose a valid access level.'), id)
    try:
        team_pk = int(team_id)
        if not 0 < team_pk < 2 ** 31:
            raise ValueError(team_id)
    except ValueError:
        return _refuse_project_access_change(gettext('The selected team does not exist.'), id)
    team = db.session.get(NativeTeam, team_pk)
    if team is None:
        return _refuse_project_access_change(gettext('The selected team does not exist.'), id)
        
    existing = db.session.query(NativeProjectTeam).filter_by(product_id=id, team_id=team_pk).first()
    was = ''
    if existing:
        was = f" (was {existing.access_level})"
        existing.access_level = access_level
    else:
        tmem = NativeProjectTeam(
            product_id=id,
            team_id=team_pk,
            access_level=access_level,
            granted_by=current_user.id
        )
        db.session.add(tmem)

    commit_audited_transaction(
        'grant_project_team', target_type='project_team', target_id=str(id),
        detail=f"Granted {access_level} access to team {team_pk} ({team.name}){was} on project {prod.name} (id {id})",
        session=db.session, stage=log_action, actor=human_actor(current_user))
    from routes.dashboard import invalidate_products_cache
    invalidate_products_cache()
    flash(gettext('Team access granted.'), "success")
    return redirect(_access_return_url('config.product_access', id=id))

@config_bp.route('/config/products/<int:id>/access/users/<uid>/delete', methods=['POST'])
@login_required
def delete_product_user(id, uid):
    from models.native import NativeProject, NativeProjectMember
    from utils.audit import human_actor, commit_audited_transaction
    if not _may_manage_project_access(id):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))

    mem = db.session.query(NativeProjectMember).filter_by(product_id=id, user_id=uid).first()
    if mem:
        if project_would_lose_last_owner(current_user, id, [uid]):
            return _refuse_project_access_change(_last_project_owner_message(), id)
        prod = db.session.get(NativeProject, id)
        revoked_level = mem.access_level
        db.session.delete(mem)
        commit_audited_transaction(
            'revoke_project_user', target_type='project_member', target_id=str(id),
            detail=f"Revoked {revoked_level} access for user {uid} on project {prod.name if prod else id} (id {id})",
            session=db.session, stage=log_action, actor=human_actor(current_user))
        from routes.dashboard import invalidate_products_cache
        invalidate_products_cache()
        flash(gettext('User access revoked.'), "success")

    return redirect(_access_return_url('config.product_access', id=id))

@config_bp.route('/config/products/<int:id>/access/teams/<int:tid>/delete', methods=['POST'])
@login_required
def delete_product_team(id, tid):
    from models.native import NativeProject, NativeProjectTeam
    from utils.audit import human_actor, commit_audited_transaction
    if not _may_manage_project_access(id):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))

    tmem = db.session.query(NativeProjectTeam).filter_by(product_id=id, team_id=tid).first()
    if tmem:
        prod = db.session.get(NativeProject, id)
        revoked_level = tmem.access_level
        db.session.delete(tmem)
        commit_audited_transaction(
            'revoke_project_team', target_type='project_team', target_id=str(id),
            detail=f"Revoked {revoked_level} access for team {tid} on project {prod.name if prod else id} (id {id})",
            session=db.session, stage=log_action, actor=human_actor(current_user))
        from routes.dashboard import invalidate_products_cache
        invalidate_products_cache()
        flash(gettext('Team access revoked.'), "success")

    return redirect(_access_return_url('config.product_access', id=id))


def _access_return_url(fallback_endpoint, **values):
    """Where an access grant/revoke should land.

    The panel is rendered both as its own page and inside a modal on the
    project page; a form posted from the modal has to come back to the project,
    not bounce the user onto the standalone page. Same-site path check
    (utils.safe_redirect), as projects.bulk_action's return_url.
    """
    candidate = safe_local_path(request.form.get('return_url'))
    if candidate:
        return candidate
    return url_for(fallback_endpoint, **values)


# There is no engagement-level access management, and there never was a table
# behind it. /config/projects/<id>/access and its four POST siblings used to
# live here: they fetched a NativeProject by an *engagement* id and queried
# NativeProjectMember.filter_by(project_id=...), a column that model has never
# had (it is product_id) -- so every one of them raised InvalidRequestError the
# moment it was called. Grants exist at portfolio (n_product_member's parent)
# and project (n_product_member) level only; an engagement can only inherit.
# Access for everything under a project is managed at
# /config/products/<project_id>/access.


@config_bp.route('/config/product-types/<int:id>/access', methods=['GET'])
@login_required
def product_type_access(id):
    from models.native import NativeProductType, NativeProductTypeMember, NativeProductTypeTeam, NativeTeam
    from models import User
    from services.access_service import get_product_type_access_level
    
    prod_type = db.session.get(NativeProductType, id)
    if not prod_type:
        flash(gettext('Product not found.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    lvl = get_product_type_access_level(current_user, id)
    if lvl != 'owner' and current_user.role not in ('admin', 'sec_admin'):
        flash(gettext('Access denied: insufficient privileges.'), "danger")
        return redirect(url_for('dashboard.index'))
        
    direct_members = db.session.query(NativeProductTypeMember).filter_by(product_type_id=id).all()
    for m in direct_members:
        m.source = None
    team_links = db.session.query(NativeProductTypeTeam).filter_by(product_type_id=id).all()
    for t in team_links:
        t.source = None

    # Keycloak sync runs on a periodic background job (app.py) now, not
    # inline on every page load -- this route just reads the local table.
    users = db.session.query(User).order_by(User.name).all()
    teams = db.session.query(NativeTeam).order_by(NativeTeam.name).all()
    
    user_map = {u.id: u.name or u.email for u in users}
    team_map = {t.id: t.name for t in teams}
    users = [u for u in users if not is_read_only(u) and not is_deactivated(u)]   # KC-03: no read-only role; ACCESS-R6: no deactivated account
    
    return render_template(
        'config/product_access.html',
        product=prod_type,
        direct_members=direct_members,
        team_links=team_links,
        users=users,
        teams=teams,
        user_map=user_map,
        team_map=team_map
    )

def _refuse_product_access_change(message, product_id):
    """A refused Product grant: a translated flash, nothing written, back to the Product's access page."""
    flash(message, "danger")
    return redirect(url_for('config.product_type_access', id=product_id))


def _commit_product_access_change(action, target_type, product_id, detail):
    """Commit the staged Product grant or revoke with its audit row (one transaction, a named human actor).

    Returns True when committed. A lost unique race (SQLSTATE 23505, two owners granting the same person at once) is
    reported as a fixed message and returns False; any other database error is re-raised. The session is rolled back
    first. `log_action` is passed from this module: the fault-injection seam the audit tests use.
    """
    from sqlalchemy.exc import IntegrityError
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import human_actor, commit_audited_transaction
    try:
        commit_audited_transaction(
            action, target_type=target_type, target_id=str(product_id), detail=detail,
            session=db.session, stage=log_action, actor=human_actor(current_user))
    except IntegrityError as exc:
        db.session.rollback()
        if not _is_unique_violation(exc):
            raise
        flash(gettext('Someone else changed this access at the same moment. Reload the page and try again.'), "warning")
        return False
    from routes.dashboard import invalidate_products_cache
    invalidate_products_cache()
    return True


@config_bp.route('/config/product-types/<int:id>/access/users', methods=['POST'])
@login_required
def add_product_type_user(id):
    from models.native import NativeProductType, NativeProductTypeMember
    from services.access_service import get_product_type_access_level

    prod_type = db.session.get(NativeProductType, id)
    if not prod_type:
        flash(gettext('Product not found.'), "danger")
        return redirect(url_for('dashboard.index'))

    lvl = get_product_type_access_level(current_user, id)
    if lvl != 'owner' and current_user.role not in ('admin', 'sec_admin'):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))

    # One entry per person, in the order submitted.
    user_ids = list(dict.fromkeys(request.form.getlist('user_id')))
    access_level = request.form.get('access_level', 'viewer')

    if not user_ids:
        flash(gettext('User required.'), "danger")
        return redirect(url_for('config.product_type_access', id=id))
    if not _valid_access_level(access_level):
        return _refuse_product_access_change(gettext('Choose a valid access level.'), id)

    # Everything is checked before anything is written: the grant is all or nothing, as on the Project panel.
    grantees = []
    for user_id in user_ids:
        user = db.session.get(User, user_id) if user_id and len(user_id) <= 100 else None
        if user is None:
            return _refuse_product_access_change(gettext('The selected user does not exist.'), id)
        if is_read_only(user):
            return _refuse_product_access_change(
                gettext('%(name)s has a read-only role and cannot be given access.', name=user.name or user.email or user.id), id)
        if is_deactivated(user):
            # ACCESS-R6: a deactivated account holds nothing; a grant row would only wait for a later activation.
            return _refuse_product_access_change(
                gettext('%(name)s is deactivated and cannot be given access.', name=user.name or user.email or user.id), id)
        grantees.append(user)

    # Giving an owner a lower level takes the owner away; the last direct owner stays unless an admin acts.
    if access_level != 'owner' and product_would_lose_last_owner(current_user, id, [u.id for u in grantees]):
        return _refuse_last_product_owner(id)

    described = []
    for user in grantees:
        existing = db.session.query(NativeProductTypeMember).filter_by(product_type_id=id, user_id=user.id).first()
        if existing:
            described.append(f"{_grantee_label(user)} (was {existing.access_level})")
            existing.access_level = access_level
        else:
            described.append(_grantee_label(user))
            db.session.add(NativeProductTypeMember(
                product_type_id=id,
                user_id=user.id,
                access_level=access_level,
                granted_by=current_user.id
            ))

    if _commit_product_access_change(
            'grant_product_type_user', 'product_type_member', id,
            f"Granted {access_level} access to {len(grantees)} user(s) on product type {prod_type.name}: {', '.join(described)}"):
        flash(ngettext('User access granted.', 'Access granted to %(num)s users.', len(grantees)), "success")
    return redirect(url_for('config.product_type_access', id=id))

@config_bp.route('/config/product-types/<int:id>/access/teams', methods=['POST'])
@login_required
def add_product_type_team(id):
    from models.native import NativeProductType, NativeProductTypeTeam, NativeTeam
    from services.access_service import get_product_type_access_level

    prod_type = db.session.get(NativeProductType, id)
    if not prod_type:
        flash(gettext('Product not found.'), "danger")
        return redirect(url_for('dashboard.index'))

    lvl = get_product_type_access_level(current_user, id)
    if lvl != 'owner' and current_user.role not in ('admin', 'sec_admin'):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))

    team_id = (request.form.get('team_id') or '').strip()
    access_level = request.form.get('access_level', 'viewer')

    if not team_id:
        flash(gettext('Team required.'), "danger")
        return redirect(url_for('config.product_type_access', id=id))
    if not _valid_access_level(access_level):
        return _refuse_product_access_change(gettext('Choose a valid access level.'), id)
    try:
        team_pk = int(team_id)
        if not 0 < team_pk < 2 ** 31:
            raise ValueError(team_id)
    except ValueError:
        return _refuse_product_access_change(gettext('The selected team does not exist.'), id)
    team = db.session.get(NativeTeam, team_pk)
    if team is None:
        return _refuse_product_access_change(gettext('The selected team does not exist.'), id)

    existing = db.session.query(NativeProductTypeTeam).filter_by(product_type_id=id, team_id=team_pk).first()
    was = ''
    if existing:
        was = f" (was {existing.access_level})"
        existing.access_level = access_level
    else:
        db.session.add(NativeProductTypeTeam(
            product_type_id=id,
            team_id=team_pk,
            access_level=access_level,
            granted_by=current_user.id
        ))

    if _commit_product_access_change(
            'grant_product_type_team', 'product_type_team', id,
            f"Granted {access_level} access to team {team_pk} ({team.name}){was} on product type {prod_type.name}"):
        flash(gettext('Team access granted.'), "success")
    return redirect(url_for('config.product_type_access', id=id))

@config_bp.route('/config/product-types/<int:id>/access/users/<uid>/delete', methods=['POST'])
@login_required
def delete_product_type_user(id, uid):
    from models.native import NativeProductType, NativeProductTypeMember
    from services.access_service import get_product_type_access_level

    lvl = get_product_type_access_level(current_user, id)
    if lvl != 'owner' and current_user.role not in ('admin', 'sec_admin'):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))

    mem = db.session.query(NativeProductTypeMember).filter_by(product_type_id=id, user_id=uid).first()
    if mem:
        if product_would_lose_last_owner(current_user, id, [uid]):
            return _refuse_last_product_owner(id)
        prod_type = db.session.get(NativeProductType, id)
        revoked_level = mem.access_level
        db.session.delete(mem)
        if _commit_product_access_change(
                'revoke_product_type_user', 'product_type_member', id,
                f"Revoked {revoked_level} access for user {uid} on product type {prod_type.name if prod_type else id} (id {id})"):
            flash(gettext('User access revoked.'), "success")

    return redirect(url_for('config.product_type_access', id=id))

@config_bp.route('/config/product-types/<int:id>/access/teams/<int:tid>/delete', methods=['POST'])
@login_required
def delete_product_type_team(id, tid):
    from models.native import NativeProductType, NativeProductTypeTeam
    from services.access_service import get_product_type_access_level

    lvl = get_product_type_access_level(current_user, id)
    if lvl != 'owner' and current_user.role not in ('admin', 'sec_admin'):
        flash(gettext('Access denied.'), "danger")
        return redirect(url_for('dashboard.index'))

    tmem = db.session.query(NativeProductTypeTeam).filter_by(product_type_id=id, team_id=tid).first()
    if tmem:
        prod_type = db.session.get(NativeProductType, id)
        revoked_level = tmem.access_level
        db.session.delete(tmem)
        if _commit_product_access_change(
                'revoke_product_type_team', 'product_type_team', id,
                f"Revoked {revoked_level} access for team {tid} on product type {prod_type.name if prod_type else id} (id {id})"):
            flash(gettext('Team access revoked.'), "success")

    return redirect(url_for('config.product_type_access', id=id))


@config_bp.route('/config/discover-projects', methods=['GET', 'POST'])
@login_required
@security_config_required
def discover_projects():
    """Repository discovery (DISC-01; GitLab and GitHub since INTG-04 part B, Azure DevOps since INTG-07 part B,
    Bitbucket since INTG-08 part B): list, review each repository's names, then import in one transaction.

    The form only ever carries repository ids; every step re-reads the repositories from the host's API, so the SCM
    URI written is the host's own address, never a value posted back by the browser.

    The repositories come from one SCM connection (`scm_discovery_service.discovery_connections`). With one (the
    usual case, and the legacy settings' virtual GitLab) there is nothing to choose; with several the page offers
    them (`connection`, carried by every step's form) and starts on the one the legacy GitLab settings name. A
    `connection` that is not one of them (switched off, SCM off, unknown) is refused with 400, never replaced.
    """
    from utils.auth import get_gitlab_token
    from utils.audit import human_actor
    from utils.errors import internal_error_flash
    from services import scm_discovery_service as discovery
    from services.gitlab_service import GitLabService, service_for
    from services.integrations import connections, providers
    bridge = current_app.config.get('GITLAB_SERVICE')

    choices = discovery.discovery_connections()
    by_key = {connection.key: connection for connection in choices}
    asked = request.values.get('connection') or ''
    connection = by_key.get(asked)
    connection_key = None
    page = {'connection_choices': choices if len(choices) > 1 else [],
            'provider_labels': {choice.provider: providers.label_of(choice.provider) for choice in choices}}

    def no_source(token_missing=False):
        # UX-1 D5: the page a person clicked appears, with an empty state that links to Integrations (it used to
        # redirect to Project management with a flash).
        return render_template('config/discover_projects.html', projects=[], status={}, truncated=False, roles={},
                               administrator=False, max_pages=0, connection_key=None, provider='gitlab',
                               provider_label='', listing={}, error=None, no_source=True,
                               token_missing=token_missing, max_selected=discovery.DISCOVERY_MAX_SELECTED, **page)

    if asked and connection is None:
        return render_template('config/discover_projects.html', projects=[], status={}, truncated=False, roles={},
                               administrator=False,
                               max_pages=0, connection_key=None, provider='gitlab', provider_label='',
                               listing={}, error=gettext('That connection is switched off, does not read '
                                                         'repositories, or does not exist. Choose another one.'),
                               **page), 400
    if connection is None and choices:
        default, _reason = connections.select('gitlab', 'scm')
        connection = default if default is not None else choices[0]
    if connection is not None and len(choices) > 1:
        connection_key = connection.key

    if connection is not None and connection.provider == 'github':
        from services.integrations.scm.github import GitHubScmProvider
        # No client of its own: each call makes one (an App's from an installation token, a token connection's from
        # its secret) and closes it (INTG-04 D4: an App's key never goes into IntegrationHttp).
        source = discovery.GitHubSource(GitHubScmProvider(connection, None), connection)
        hosts = tuple(connection.hosts)
    elif connection is not None and connection.provider == 'bitbucket':
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        # No client of its own either: each call makes one from the connection's token and closes it. Cloud's list
        # follows the answer's own `next`; Data Center's follows `nextPageStart` (INTG-08 part B).
        source = discovery.BitbucketSource(BitbucketScmProvider(connection, None), connection)
        hosts = tuple(connection.hosts)
    elif connection is not None and connection.provider == 'azure_devops':
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        # No client of its own either: each call makes one (a PAT's, or an Entra connection's with its bearer token
        # as a header) and closes it (INTG-07 D4: an Entra secret never goes into IntegrationHttp).
        source = discovery.AzureDevOpsSource(AzureDevOpsScmProvider(connection, None), connection)
        hosts = tuple(connection.hosts)
    else:
        gitlab_service = service_for(connection, bridge=bridge) if bridge is not None else None
        if isinstance(gitlab_service, GitLabService) and not gitlab_service.is_configured('scm'):
            return no_source()
        own = gitlab_service.connection() if isinstance(gitlab_service, GitLabService) else None
        # The legacy GitLab's token is `GITLAB_API_TOKEN` (get_gitlab_token); a saved connection's is its own secret.
        gitlab_token = gitlab_service.get_app_token() if own is not None and not own.legacy else get_gitlab_token()
        if not gitlab_service or not gitlab_token:
            return no_source(token_missing=True)
        source = discovery.GitLabSource(gitlab_service, gitlab_token, connection)
        hosts = tuple(getattr(connection or own, 'hosts', ()) or ())
    provider_label = providers.label_of(source.provider)
    fetch_failed = gettext("Could not fetch the repositories from %(provider)s.", provider=provider_label)

    def review(rows, status=200, error=None):
        # INTG-14-F1: one administrator check for the page, only when a review is rendered.
        if source.provider == 'gitlab' and source.is_admin():
            for row in rows:
                row.administrator = True
        # SELECTOR-STD-01 P10 (A7): the Product of each row is `ui.scope_select` over options_for(user, 'manage'); the
        # discovery pages are admin and sec_admin's, so the set is every Product.
        from services.scope_options_service import options_for
        product_options = options_for(current_user, 'manage', kind='product')
        return render_template('config/discover_projects_review.html', rows=rows, product_options=product_options,
                               new_portfolio=discovery.NEW_PORTFOLIO, error=error, connection_key=connection_key,
                               provider=source.provider, provider_label=provider_label), status

    if request.method == 'POST':
        ids = source.parse_ids(request.form.getlist('project_ids'))
        if not ids:
            flash(gettext("Select at least one repository."), "warning")
            return redirect(url_for('config.discover_projects', connection=connection_key))
        if len(ids) > discovery.DISCOVERY_MAX_SELECTED:
            # sec-082b L6: refused before any request; each id is one read of the repository.
            flash(gettext("Select at most %(max)s repositories at a time.", max=discovery.DISCOVERY_MAX_SELECTED),
                  "warning")
            return redirect(url_for('config.discover_projects', connection=connection_key))
        if request.form.get('step') == 'import':
            # SELECTOR-STD-01 P10 (A7): a Product id a row posts (not "New product…") is one the picker offered: 404 for a
            # malformed or unknown id, 403 for one outside the set, before the repositories are fetched or anything is
            # written. A repository left out of the import is neither validated nor written, so it is not asked.
            from services.scope_options_service import options_for, require_offered
            offered = options_for(current_user, 'manage', kind='product')
            for rid in ids:
                choice = (request.form.get(f'portfolio_{rid}') or '').strip()
                if choice and choice != discovery.NEW_PORTFOLIO and request.form.get(f'skip_{rid}') != '1':
                    require_offered(offered, 'product', choice)
        try:
            details = source.fetch(ids)
        except Exception as e:
            # The exception text (hosts, URLs) goes to the log with a correlation ID, never to the page.
            internal_error_flash('scm_discovery_fetch', e, fetch_failed)
            return redirect(url_for('config.discover_projects', connection=connection_key))
        if request.form.get('step') != 'import':
            return review(discovery.plan_rows(db.session, details, hosts=hosts))

        rows = discovery.plan_rows(db.session, details, form=request.form, hosts=hosts)
        missing = [rid for rid in ids if rid not in {d.id for d in details}]
        if missing:
            if source.provider == 'gitlab':
                error = gettext("Nothing was imported: GitLab no longer returns project id(s) %(ids)s.",
                                ids=', '.join(missing))
            else:
                error = gettext("Nothing was imported: %(provider)s no longer returns repository id(s) %(ids)s.",
                                provider=provider_label, ids=', '.join(missing))
            return review(rows, 400, error)
        # UX-1 D3: a repository the person left out is neither validated nor written; the rest is still one transaction.
        chosen = [r for r in rows if not r.skipped]
        if not chosen:
            return review(rows, 400, gettext("Nothing was imported: every repository is left out of this import."))
        if any(r.errors for r in chosen):
            return review(rows, 400, gettext("Nothing was imported. Fix the rows marked below, or leave them out."))
        try:
            summary = discovery.apply_rows(db.session, chosen, human_actor(current_user), connection=connection)
        except discovery.DiscoveryImportError as e:
            # PROD-05 (K19 a): the licence's Project limit. Written for the person; nothing was imported.
            from services.licence_usage_service import LicenceProjectLimit
            if isinstance(e.cause, LicenceProjectLimit):
                rows = discovery.plan_rows(db.session, details, form=request.form, hosts=hosts)
                return review(rows, 403, gettext("Nothing was imported. %(reason)s", reason=e.cause.user_message()))
            # The repository path is safe to show; the cause (SQL and parameters of a failed flush) is logged only.
            where = e.row.repo.full_path if e.row is not None else gettext('saving')
            internal_error_flash('scm_discovery_import', e.cause,
                                 gettext("Nothing was imported: the import stopped at %(where)s.", where=where))
            rows = discovery.plan_rows(db.session, details, form=request.form, hosts=hosts)
            return review(rows, 500)
        from routes.dashboard import invalidate_products_cache
        invalidate_products_cache()
        return render_template('config/discover_projects_result.html', rows=chosen, summary=summary,
                               provider=source.provider, provider_label=provider_label)

    try:
        details, truncated = source.list()
    except Exception as e:
        internal_error_flash('scm_discovery_list', e, fetch_failed)
        details, truncated = [], False
    lookup, looked_up_id = None, None
    raw_lookup = (request.args.get('lookup') or '').strip()
    if raw_lookup:
        # DISC-02 part D / DISC-02-F1: one repository by path or address, on every provider. The value is validated
        # before any request; the read goes to the connection's own host. On the legacy settings' virtual GitLab
        # `hosts` can be empty: the service's own address names the host then.
        lookup = {'value': raw_lookup, 'error': None, 'note': None}
        try:
            if source.provider == 'gitlab':
                lookup_hosts = hosts
                if not lookup_hosts:
                    own_url = getattr(gitlab_service, 'gitlab_url', '')
                    lookup_hosts = ((urlparse(own_url).netloc,) if isinstance(own_url, str) and own_url else ())
                lookup_path = discovery.gitlab_lookup_path(raw_lookup, lookup_hosts)
            else:
                lookup_path = source.parse_lookup(raw_lookup)
        except discovery.LookupRefused as e:
            lookup['error'] = str(e)
        else:
            try:
                found = source.lookup(lookup_path)
            except Exception as e:
                # Never the URL or the host: the exception text goes to the log with a correlation ID.
                lookup_failed = (gettext("Could not look the project up on GitLab.") if source.provider == 'gitlab'
                                 else gettext("Could not look the repository up on %(provider)s.",
                                              provider=provider_label))
                internal_error_flash('scm_discovery_lookup', e, lookup_failed)
            else:
                if found is None:
                    lookup['error'] = source.lookup_not_found()
                elif any(d.id == found.id for d in details):
                    looked_up_id = found.id
                    lookup['note'] = source.lookup_already_listed()
                else:
                    details.append(found)
                    looked_up_id = found.id
    status = discovery.imported_status(db.session, details, hosts=hosts)
    # INTG-14 part D: the role of a project this page read one by one (the path lookup); the list carries none.
    # INTG-14-F1: an instance administrator's token reads as "Administrator" on every row (one `GET /user` for the page).
    administrator = source.provider == 'gitlab' and bool(details) and source.is_admin()
    roles = {d.id: hint for d in details for hint in [discovery.role_hint_of(d, administrator=administrator)]
             if hint is not None}
    return render_template('config/discover_projects.html', projects=details, status=status, truncated=truncated,
                           lookup=lookup, administrator=administrator, looked_up_id=looked_up_id, roles=roles,
                           lookup_placeholder=getattr(source, 'lookup_placeholder', None),
                           max_pages=source.max_pages, connection_key=connection_key, provider=source.provider,
                           max_repositories=getattr(source, 'max_repositories', None),
                           provider_label=provider_label, listing=source.listing,
                           auth_kind=getattr(connection, 'auth_kind', None), error=None,
                           max_selected=discovery.DISCOVERY_MAX_SELECTED, **page)


@config_bp.route('/config/scan-coverage')
@login_required
def scan_coverage():
    if current_user.role not in ('admin', 'sec_admin'):
        abort(403)
    from services.coverage_service import (
        display_categories,
        get_scan_coverage_matrix,
        get_freshness_threshold_days,
        get_expected_categories,
    )
    matrix = get_scan_coverage_matrix(db.session, with_left_out=True)
    freshness_days = get_freshness_threshold_days()
    expected_categories = get_expected_categories()
    return render_template(
        'config/scan_coverage.html',
        matrix=matrix,
        freshness_days=freshness_days,
        expected_categories=expected_categories,
        coverage_categories=display_categories(matrix),
    )


@config_bp.route('/config/api-tokens')
@login_required
@security_config_required
def api_tokens():
    from services.scope_options_service import options_for
    from services.api_token_service import (KNOWN_SCOPES, PROJECT_SCOPED_ONLY, creator_deactivated_token_ids,
                                            is_expired, list_api_tokens, token_scope_summaries, v2_import_usage)
    from services.setting_registry import API_TOKENS_PAGE
    from utils.cache_headers import no_store
    tokens = list_api_tokens()
    # SEC-16: a new token reaches this page as a flash after the create redirect, and the flash is consumed while the
    # page renders, so the page is never cacheable (a back/forward cache would keep the token).
    return no_store(make_response(render_template(
        'config/api_tokens.html', tokens=tokens, v2_usage=v2_import_usage(days=30),
        token_scopes=token_scope_summaries(tokens), creator_deactivated=creator_deactivated_token_ids(),
        # SELECTOR-STD-01 P2: every Product and Project an administrator may name, each Project with its Product.
        scope_options=options_for(current_user, 'token', kind='project'),
        known_scopes=KNOWN_SCOPES, project_scoped_only=PROJECT_SCOPED_ONLY,
        # TOK-SELF-01: which tokens have passed their expiry, and the self-service switch (admin edits it).
        expired_ids={t.id for t in tokens if is_expired(t)},
        registry_sections=[(_registry_section(API_TOKENS_PAGE), lazy_gettext('Self-service tokens'),
                            'config/partials/registry_section.html')])))


def _admin_expiry(raw):
    """TOK-SELF-01: the optional expiry an administrator gives a token, in whole days from now: (datetime or None,
    valid). Empty: no expiry. No real upper limit for an administrator's token (100 years keeps the date valid)."""
    from datetime import datetime, timedelta, timezone
    text = str(raw or '').strip()
    if not text:
        return None, True
    if not (text.isascii() and text.isdigit()) or int(text) < 1 or int(text) > 36500:
        return None, False
    return datetime.now(timezone.utc) + timedelta(days=int(text)), True


def _scope_target_ids(field, model):
    """TOK-01: the form's ids for `field` that name an existing `model` row, and whether any value did not: one that
    is not an id, or an id with no row. The same id sent twice is one choice (it used to read as a deleted row)."""
    raw = [str(v) for v in request.form.getlist(field)]
    is_id = [v.isascii() and v.isdigit() for v in raw]          # isdigit alone passes '²', which int() rejects
    wanted = {int(v) for v, ok in zip(raw, is_id) if ok}
    found = {i for (i,) in db.session.query(model.id).filter(model.id.in_(wanted)).all()} if wanted else set()
    return sorted(found), not all(is_id) or found != wanted


@config_bp.route('/config/api-tokens/create', methods=['POST'])
@login_required
@security_config_required
def create_api_token_route():
    from models.native import NativeProduct, NativeProject
    from services.scope_options_service import options_for, require_offered
    from services.api_token_service import (PROJECT_SCOPED_ONLY, UnknownScopeError, creation_audit_detail,
                                            generate_api_token, parse_scopes)
    name = request.form.get('name', '').strip()
    if not name:
        flash(gettext('Token name is required.'), "danger")
        return redirect(url_for('config.api_tokens'))

    selected_scopes = request.form.getlist('scopes')
    try:
        scopes = parse_scopes(selected_scopes) or ['read']
    except UnknownScopeError as exc:
        # TOK-01 K5: only KNOWN_SCOPES; `admin` was a super-scope a crafted form could ask for.
        flash(gettext('Unknown token scope: %(scopes)s', scopes=', '.join(exc.unknown)), 'danger')
        return redirect(url_for('config.api_tokens'))
    scopes_str = ','.join(scopes)

    # TOK-01: which projects the token acts on.
    all_projects = request.form.get('all_projects') == '1'
    project_ids, bad_projects = _scope_target_ids('project_ids', NativeProject)
    portfolio_ids, bad_portfolios = _scope_target_ids('portfolio_ids', NativeProduct)
    if bad_projects or bad_portfolios:
        flash(gettext('A selected project or product no longer exists; choose again.'), 'danger')
        return redirect(url_for('config.api_tokens'))
    # SELECTOR-STD-01 P2: what the form offered is what `options_for` holds; an id it did not offer is refused (403),
    # never dropped. A stale or malformed id was refused above, with the sentence a person can act on.
    scope_options = options_for(current_user, 'token', kind='project')
    for project_id in project_ids:
        require_offered(scope_options, 'project', project_id)
    for portfolio_id in portfolio_ids:
        require_offered(scope_options, 'product', portfolio_id)
    if project_ids and portfolio_ids:
        # A Product row already covers every Project in it: a posted Project of a posted Product is not a second row.
        covered = {i for (i,) in db.session.query(NativeProject.id).filter(
            NativeProject.id.in_(project_ids), NativeProject.prod_type_id.in_(portfolio_ids)).all()}
        project_ids = [i for i in project_ids if i not in covered]
    if set(scopes) & PROJECT_SCOPED_ONLY and not (project_ids or portfolio_ids):
        flash(gettext('Choose at least one project or product for the scan and scan_logs scopes.'), 'danger')
        return redirect(url_for('config.api_tokens'))
    if not (all_projects or project_ids or portfolio_ids):
        flash(gettext('Choose projects or products, or allow all projects.'), 'danger')
        return redirect(url_for('config.api_tokens'))
    expires_at, expiry_valid = _admin_expiry(request.form.get('expiry_days'))
    if not expiry_valid:
        flash(gettext('The expiry must be a whole number of days, at least 1.'), 'danger')
        return redirect(url_for('config.api_tokens'))

    try:
        # The token and its audit row commit together: a failed audit insert leaves no token behind (and no raw
        # token is ever shown for a credential that has no record).
        from utils.audit import commit_audited_transaction, human_actor
        token_obj, raw_token = generate_api_token(name=name, scopes=scopes_str, created_by_email=current_user.email,
                                                  all_projects=all_projects, project_ids=project_ids,
                                                  portfolio_ids=portfolio_ids, commit=False, expires_at=expires_at,
                                                  created_by_user_id=current_user.id)
        detail = creation_audit_detail(token_obj.name, scopes_str, all_projects=all_projects,
                                       project_ids=project_ids, portfolio_ids=portfolio_ids)
        if expires_at is not None:
            detail += f"; expires {expires_at:%Y-%m-%d %H:%M} UTC"
        commit_audited_transaction(
            'create_api_token', target_type='api_token', target_id=str(token_obj.id),
            detail=detail, session=db.session, actor=human_actor(current_user))
        issued = {'name': token_obj.name, 'raw': raw_token, 'expires_at': expires_at}
    except Exception as e:
        # A database error's parameters include the new token's hash.
        db.session.rollback()
        internal_error_flash('API_TOKEN_CREATE', e, gettext('Error creating API token.'))
        from utils.cache_headers import no_store
        return no_store(redirect(url_for('config.api_tokens')))

    # The raw value is in this one response and nowhere else: not a flash (the session cookie is signed, not
    # encrypted), not a redirect, not the URL, not a log. no-store keeps it out of every cache.
    from utils.cache_headers import no_store
    return no_store(make_response(render_template('config/api_token_created.html', issued=issued)))


@config_bp.route('/config/api-tokens/<int:token_id>/revoke', methods=['POST'])
@login_required
@security_config_required
def revoke_api_token_route(token_id):
    from services.api_token_service import stage_revoke_api_token
    from utils.audit import commit_audited_transaction, human_actor
    try:
        # The revocation and its audit row commit together; a failed audit insert leaves the token active. A token
        # another administrator revoked a moment ago matches no row, so it gets no second audit row.
        revoked = stage_revoke_api_token(token_id)
        if revoked:
            commit_audited_transaction(
                'revoke_api_token', target_type='api_token', target_id=str(token_id),
                detail=f"Revoked API token #{token_id}", session=db.session, actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('API_TOKEN_REVOKE', exc, gettext('The API token could not be revoked.'))
        return redirect(safe_local_path(request.form.get('next')) or url_for('config.api_tokens'))
    if revoked:
        flash(gettext('API Token successfully revoked.'), "success")
    else:
        flash(gettext('API Token not found or already revoked.'), "warning")
    # The Users page's warning revokes one token from there and comes back to it (same-site paths only).
    return redirect(safe_local_path(request.form.get('next')) or url_for('config.api_tokens'))


@config_bp.route('/config/package-registries')
@login_required
@security_config_required
def package_registries():
    from models.native import NativePackageRegistry, NativePackageRegistryRoute
    from services.scope_options_service import options_for
    registries = db.session.query(NativePackageRegistry).order_by(
        NativePackageRegistry.ecosystem.asc(), NativePackageRegistry.name.asc()
    ).all()
    routes = db.session.query(NativePackageRegistryRoute).order_by(
        NativePackageRegistryRoute.priority.desc(), NativePackageRegistryRoute.id.asc()
    ).all()
    from services.package_registry_service import registry_binding_view, registry_ca_summary
    return render_template(
        'config/package_registries.html',
        registries=registries,
        routes=routes,
        # SELECTOR-STD-01 P10 (A8): the routing rule's Project scope, ui.scope_select over options_for(user, 'manage').
        route_project_options=options_for(current_user, 'manage', kind='project'),
        # MS-07C-SEL: the Products and Projects an image registry login may be bound to, and what each is bound to.
        # SELECTOR-STD-01 P2: ui.scope_select in scope mode over options_for(user, 'token'), as on the API tokens page.
        scope_options=options_for(current_user, 'token', kind='project'),
        bindings=registry_binding_view(db.session, registries),
        ca_summaries={registry.id: registry_ca_summary(registry.ca_bundle_pem)
                      for registry in registries if registry.ca_bundle_pem},
    )


def _registry_host_key(url):
    """The host[:port] of a registry address, lower case, for "did the host change" (any ecosystem); '' when unreadable."""
    from urllib.parse import urlsplit
    try:
        return urlsplit(str(url or '').strip()).netloc.lower().rpartition('@')[2]
    except ValueError:
        return ''


@config_bp.route('/config/package-registries/save', methods=['POST'])
@login_required
@security_config_required
def save_package_registry():
    import re
    from models import SystemSetting
    from models.native import NativePackageRegistry
    from services.content_source_service import reserved_source_name
    from services.package_registry_service import (
        SUPPORTED_AUTH_TYPES,
        SUPPORTED_PROTOCOLS,
        validate_registry_profile,
    )

    profile_id = request.form.get('profile_id', type=int)
    profile = db.session.get(NativePackageRegistry, profile_id) if profile_id else NativePackageRegistry()
    if profile_id and not profile:
        flash(gettext('Package registry profile not found.'), 'danger')
        return redirect(url_for('config.package_registries'))

    original_ecosystem = profile.ecosystem if profile_id else None
    original_base_url = profile.base_url if profile_id else None
    original_ca = (profile.ca_bundle_pem or '') if profile_id else ''
    original_verify_tls = bool(profile.verify_tls) if profile_id else True
    ecosystem = (request.form.get('ecosystem') or '').strip().lower()
    protocol = (request.form.get('protocol') or '').strip().lower()
    auth_type = (request.form.get('auth_type') or 'none').strip().lower()
    auth_header = (request.form.get('auth_header') or '').strip() or None
    if ecosystem not in SUPPORTED_PROTOCOLS or protocol not in SUPPORTED_PROTOCOLS.get(ecosystem, ()):
        flash(gettext('Invalid ecosystem/protocol combination.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if auth_type not in SUPPORTED_AUTH_TYPES:
        flash(gettext('Invalid registry authentication type.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if auth_header and not re.fullmatch(r'[A-Za-z0-9-]+', auth_header):
        flash(gettext('Authentication header may contain only letters, numbers, and hyphens.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if profile_id and original_ecosystem != ecosystem and profile.routes:
        flash(gettext('Delete or move this profile’s routing rules before changing its ecosystem.'), 'warning')
        return redirect(url_for('config.package_registries'))

    profile.name = (request.form.get('name') or '').strip()
    profile.ecosystem = ecosystem
    profile.protocol = protocol
    profile.base_url = (request.form.get('base_url') or '').strip()
    profile.auth_type = auth_type
    # MS-07C: an image registry profile has no custom header (a Docker config.json cannot carry one).
    profile.auth_header = None if ecosystem == 'oci' else auth_header
    profile.username = (request.form.get('username') or '').strip() or None
    # REG-CA-01 (K3 b): there is no switch to turn TLS verification off. A save always verifies; a profile saved
    # with it off earlier keeps that only until it is saved again. A private CA, or a self-signed server certificate,
    # is pasted into the CA field instead.
    profile.verify_tls = True
    profile.ca_bundle_pem = (request.form.get('ca_bundle_pem') or '').strip() or None
    profile.timeout_seconds = request.form.get('timeout_seconds', default=10, type=int) or 10
    profile.enabled = request.form.get('enabled') == '1'

    if not profile.name:
        flash(gettext('Registry profile name is required.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if reserved_source_name(profile.name):
        # The content check records a profile's name as where a file list came from, and these two names are how it
        # says "the public registry" and "the intel feed" (services/content_source_service.py).
        flash(gettext("A registry profile cannot be named 'public' or start with 'feed:': the content check uses "
                      "those names for the public registry and the intel feed."), 'danger')
        return redirect(url_for('config.package_registries'))
    duplicate = db.session.query(NativePackageRegistry.id).filter(
        NativePackageRegistry.name == profile.name,
        NativePackageRegistry.id != (profile.id or 0),
    ).first()
    if duplicate:
        flash(gettext('A registry profile with that name already exists.'), 'danger')
        return redirect(url_for('config.package_registries'))

    valid, validation_error = validate_registry_profile(profile, resolve_dns=True)
    if not valid:
        flash(validation_error, 'danger')
        return redirect(url_for('config.package_registries'))

    secret = request.form.get('secret') or ''
    if carries_sealed_marker(secret):
        # SEC-24: stored, it would be taken for an encrypted value and be unreadable at once.
        db.session.rollback()
        flash(sealed_marker_message(), 'danger')
        return redirect(url_for('config.package_registries'))
    # A stored credential belongs to the host (and the kind of registry) it was written for (MS-07C review): whatever the
    # ecosystem, a profile whose host or ecosystem changes needs its credential entered again, so oci -> pypi -> oci can
    # never carry the old credential to a new host.
    if (profile_id and not secret and profile.secret_setting_key and auth_type != 'none'
            and (original_ecosystem != ecosystem or _registry_host_key(original_base_url) != _registry_host_key(profile.base_url))):
        db.session.rollback()
        flash(gettext('Enter the credential again when you change the registry address or ecosystem: the stored one '
                      'was written for the old host.'), 'danger')
        return redirect(url_for('config.package_registries'))
    # MS-07C-SEL: an image registry (oci) host may have several profiles (each with its own name, which is unique), each
    # open to every Project or bound to Products and Projects; the run of an image scan chooses among them.
    if ecosystem == 'nuget':
        # MS-07N (K3 a): one feed, one profile (the build sandbox maps a repository's source to the profile covering it).
        from services.package_registry_service import nuget_feed_conflict
        other = nuget_feed_conflict(db.session, profile)
        if other:
            db.session.rollback()
            flash(gettext('The NuGet registry profile %(other)s is already enabled for this feed; one feed has one '
                          'profile.', other=other), 'danger')
            return redirect(url_for('config.package_registries'))
    try:
        if not profile.id:
            db.session.add(profile)
            db.session.flush()

        old_secret_key = profile.secret_setting_key
        if auth_type == 'none':
            if old_secret_key:
                db.session.query(SystemSetting).filter_by(key=old_secret_key).delete()
            profile.secret_setting_key = None
        else:
            secret_key = old_secret_key or f'PACKAGE_REGISTRY_{profile.id}_SECRET'
            stored = db.session.get(SystemSetting, secret_key)
            if secret:
                if stored:
                    stored.value = secret
                    stored.is_secret = True
                else:
                    db.session.add(SystemSetting(
                        key=secret_key,
                        value=secret,
                        description=f'Credential for package registry profile {profile.name}',
                        is_secret=True,
                    ))
            elif not stored:
                raise AdminInputError(N_('A credential is required for the selected authentication type.'))
            profile.secret_setting_key = secret_key

        # MS-07C-SEL: which Products and Projects may use an image registry login (other ecosystems keep none).
        from services.package_registry_service import read_registry_bindings, stage_registry_bindings
        bound_only, product_ids, project_ids = read_registry_bindings(request.form)
        binding_changes = stage_registry_bindings(db.session, profile, bound_only=bound_only,
                                                  product_ids=product_ids, project_ids=project_ids,
                                                  user=current_user)

        # A profile or route change moves which registry is authoritative for
        # a package, which invalidates every no-fix answer gathered through the
        # old one — including answers a sweep is mid-way through gathering from
        # a catalog snapshot taken before this commit.
        from services.package_registry_service import bump_routing_revision
        bump_routing_revision(db.session)
        action = 'update_package_registry' if profile_id else 'create_package_registry'
        new_ca = profile.ca_bundle_pem or ''
        detail = f"{profile.name} ({profile.protocol})"
        if ecosystem == 'oci':
            # MS-07C-SEL: an image registry login is named by name and host (the id is the row's target_id).
            from services import manual_scan_service as ms
            detail = f"{profile.name} ({profile.protocol}, {ms.profile_registry_host(profile.base_url) or '-'})"
        if binding_changes:
            detail += '; ' + binding_changes
        if original_ca != new_ca:
            # The CA is a certificate, not a secret, but the row says only that it changed, never what it holds.
            detail += '; ca_bundle: ' + ('cleared' if not new_ca else 'set' if not original_ca else 'changed')
        if profile_id and not original_verify_tls:
            detail += '; verify_tls: false -> true'
        _commit_decision_audit(action, target_type='package_registry', target_id=profile.id, detail=detail)
        flash(gettext("Registry profile '%(name)s' saved.", name=profile.name), 'success')
    except AdminInputError as exc:
        # Raised above with a message written for the admin. Any other
        # ValueError is not, and falls through to the generic branch.
        db.session.rollback()
        flash(gettext('Failed to save registry profile: %(reason)s', reason=exc.user_message()), 'danger')
    except Exception as exc:
        # A database error's parameters include the credential being stored.
        db.session.rollback()
        internal_error_flash('PACKAGE_REGISTRY_SAVE', exc, gettext('Failed to save registry profile.'))
    return redirect(url_for('config.package_registries'))


@config_bp.route('/config/package-registries/<int:profile_id>/delete', methods=['POST'])
@login_required
@security_config_required
def delete_package_registry(profile_id):
    from models import SystemSetting
    from models.native import NativeNoFixAutoRA, NativePackageRegistry
    profile = db.session.get(NativePackageRegistry, profile_id)
    if not profile:
        flash(gettext('Package registry profile not found.'), 'warning')
        return redirect(url_for('config.package_registries'))
    bound_count = db.session.query(NativeNoFixAutoRA.id).filter_by(
        registry_profile_id=profile.id
    ).count()
    if bound_count:
        flash(
            gettext("Registry '%(name)s' is bound to %(bound_count)s awaiting-fix checks. Disable it or requeue those checks before deleting it.", name=profile.name, bound_count=bound_count),
            'warning',
        )
        return redirect(url_for('config.package_registries'))
    name = profile.name
    secret_key = profile.secret_setting_key
    db.session.delete(profile)
    if secret_key:
        db.session.query(SystemSetting).filter_by(key=secret_key).delete()
    from services.package_registry_service import bump_routing_revision
    bump_routing_revision(db.session)
    _commit_decision_audit('delete_package_registry', target_type='package_registry', target_id=profile_id,
        detail=f'Deleted registry profile {name}')
    flash(gettext("Registry profile '%(name)s' deleted.", name=name), 'success')
    return redirect(url_for('config.package_registries'))


@config_bp.route('/config/package-registry-routes/save', methods=['POST'])
@login_required
@security_config_required
def save_package_registry_route():
    from models.native import NativePackageRegistry, NativePackageRegistryRoute
    from services.package_registry_service import (
        SUPPORTED_FALLBACK_POLICIES,
        SUPPORTED_MATCH_TYPES,
    )
    route_id = request.form.get('route_id', type=int)
    route = db.session.get(NativePackageRegistryRoute, route_id) if route_id else None
    if route_id and not route:
        flash(gettext('Registry route not found.'), 'danger')
        return redirect(url_for('config.package_registries'))
    registry = db.session.get(NativePackageRegistry, request.form.get('registry_id', type=int))
    if not registry:
        flash(gettext('Select a valid registry profile.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if registry.ecosystem == 'oci':
        flash(gettext('An image registry profile is not a package source and takes no routing rules.'), 'danger')
        return redirect(url_for('config.package_registries'))
    match_type = (request.form.get('match_type') or 'exact').strip().lower()
    fallback_policy = (request.form.get('fallback_policy') or 'authoritative').strip().lower()
    pattern = (request.form.get('pattern') or '').strip()
    # SELECTOR-STD-01 P10 (A8): an empty Project scope is "Global"; any other value is a Project the picker offered
    # (404 for a malformed or unknown id, 403 for one outside the set).
    raw_project = (request.form.get('project_id') or '').strip()
    project_id = None
    if raw_project:
        from services.scope_options_service import options_for, require_offered
        project_id = require_offered(options_for(current_user, 'manage', kind='project'), 'project', raw_project)
    if match_type not in SUPPORTED_MATCH_TYPES or fallback_policy not in SUPPORTED_FALLBACK_POLICIES:
        flash(gettext('Invalid registry route options.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if match_type != 'default' and not pattern:
        flash(gettext('Exact and prefix routes require a package pattern.'), 'danger')
        return redirect(url_for('config.package_registries'))

    route = route or NativePackageRegistryRoute()
    route.name = (request.form.get('name') or '').strip() or f'{registry.name} route'
    route.registry_id = registry.id
    route.project_id = project_id
    route.ecosystem = registry.ecosystem
    route.match_type = match_type
    route.pattern = '' if match_type == 'default' else pattern
    route.priority = max(-1000, min(request.form.get('priority', default=100, type=int) or 100, 1000))
    route.fallback_policy = fallback_policy
    route.enabled = request.form.get('enabled') == '1'
    if not route.id:
        db.session.add(route)
    # A profile or route change moves which registry is authoritative for
    # a package, which invalidates every no-fix answer gathered through the
    # old one — including answers a sweep is mid-way through gathering from
    # a catalog snapshot taken before this commit.
    from services.package_registry_service import bump_routing_revision
    try:
        bump_routing_revision(db.session)
        db.session.flush()
        action = 'update_package_registry_route' if route_id else 'create_package_registry_route'
        _commit_decision_audit(action, target_type='package_registry_route', target_id=route.id,
            detail=f"{route.name}: {route.match_type} {route.pattern} -> {registry.name}")
    except Exception:
        db.session.rollback()
        raise
    flash(gettext("Registry route '%(name)s' saved.", name=route.name), 'success')
    return redirect(url_for('config.package_registries'))


@config_bp.route('/config/package-registry-routes/<int:route_id>/delete', methods=['POST'])
@login_required
@security_config_required
def delete_package_registry_route(route_id):
    from models.native import NativePackageRegistryRoute
    route = db.session.get(NativePackageRegistryRoute, route_id)
    if not route:
        flash(gettext('Registry route not found.'), 'warning')
        return redirect(url_for('config.package_registries'))
    name = route.name
    db.session.delete(route)
    from services.package_registry_service import bump_routing_revision
    bump_routing_revision(db.session)
    _commit_decision_audit('delete_package_registry_route', target_type='package_registry_route', target_id=route_id,
        detail=f'Deleted registry route {name}')
    flash(gettext("Registry route '%(name)s' deleted.", name=name), 'success')
    return redirect(url_for('config.package_registries'))


@config_bp.route('/config/package-registries/<int:profile_id>/test', methods=['POST'])
@login_required
@security_config_required
def test_package_registry(profile_id):
    from models.native import NativePackageRegistry
    from services.package_registry_service import RegistryCatalog, check_registry_target
    profile = db.session.get(NativePackageRegistry, profile_id)
    if not profile:
        flash(gettext('Package registry profile not found.'), 'danger')
        return redirect(url_for('config.package_registries'))
    if profile.ecosystem == 'oci':
        flash(gettext('The connection test checks package versions and does not apply to an image registry profile.'),
              'warning')
        return redirect(url_for('config.package_registries'))
    package_name = (request.form.get('package_name') or '').strip()
    installed_version = (request.form.get('installed_version') or '').strip()
    if not package_name or not installed_version:
        flash(gettext('Package name and installed version are required for a connection test.'), 'warning')
        return redirect(url_for('config.package_registries'))
    from services.settings_service import SettingsService
    if (profile.auth_type != 'none' and profile.secret_setting_key
            and _stored_secret_unreadable(SettingsService(), profile.secret_setting_key)):
        # SEC-24: the profile's credential is stored and does not open; nothing is sent, and the sentence says why.
        log_action('test_package_registry_failed', target_type='package_registry', target_id=profile.id,
                   detail=f'Test failed for {package_name}; error_code=configuration; the stored credential cannot '
                          f'be read')
        flash(secret_unreadable_message(), 'danger')
        return redirect(url_for('config.package_registries'))
    catalog = RegistryCatalog(db.session)
    target = catalog.target_for_profile(profile.id)
    result = check_registry_target(target, package_name, installed_version) if target else None
    if result and result.ok:
        detail = f"newer version {result.latest_version}" if result.latest_version else 'no newer version'
        if result.latest_version:
            flash(gettext('Registry test succeeded for %(package_name)s: newer version %(version)s.',
                          package_name=package_name, version=result.latest_version), 'success')
        else:
            flash(gettext('Registry test succeeded for %(package_name)s: no newer version.',
                          package_name=package_name), 'success')
        log_action('test_package_registry', target_type='package_registry', target_id=profile.id,
                   detail=f'Test succeeded for {package_name}; {detail}')
    else:
        # `error` is the client's own fixed message (SEC-07 e); the exception, if any, is in the log under the
        # correlation ID, which the admin can quote.
        error = result.error if result else 'Profile could not be resolved.'
        error_code = result.error_code if result else 'configuration'
        reference = getattr(result, 'correlation_id', None) if result else None
        suffix = f' (reference {reference})' if reference else ''
        logger.warning(
            'Package registry test failed: profile_id=%s profile=%s package=%s error_code=%s reference=%s error=%s',
            profile.id, profile.name, package_name, error_code, reference, error,
        )
        log_action(
            'test_package_registry_failed', target_type='package_registry', target_id=profile.id,
            detail=f'Test failed for {package_name}; error_code={error_code}; {error}{suffix}',
        )
        # The audit row above stays English; the flash is built from its own msgids.
        shown = result.error if result else gettext('Profile could not be resolved.')
        if reference:
            flash(gettext('Registry test failed: %(error)s (reference %(reference)s)', error=shown,
                          reference=reference), 'danger')
        else:
            flash(gettext('Registry test failed: %(error)s', error=shown), 'danger')
    return redirect(url_for('config.package_registries'))


@config_bp.route('/config/package-registry-routes/<int:route_id>/requeue', methods=['POST'])
@login_required
@security_config_required
def requeue_package_registry_route(route_id):
    from models.native import NativePackageRegistryRoute
    from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
    route = db.session.get(NativePackageRegistryRoute, route_id)
    if not route:
        flash(gettext('Registry route not found.'), 'warning')
        return redirect(url_for('config.package_registries'))
    if not route.enabled:
        # Requeuing onto a disabled route would point rows at a source the
        # admin has explicitly turned off. Enable the route first.
        flash(gettext('Route is disabled. Enable it before requeuing rows onto it.'), 'warning')
        return redirect(url_for('config.package_registries'))
    # Business rules (scope, matching, active acceptances, bound) live in the
    # service; the route stays thin.
    matched = requeue_rows_for_registry_route(db.session, route)
    log_action('requeue_package_registry_route', target_type='package_registry_route', target_id=route.id,
               detail=f'Requeued {matched} No-Fix rows for route {route.name}')
    flash(ngettext('%(num)s matching awaiting-fix check requeued.', '%(num)s matching awaiting-fix checks requeued.', matched), 'success')
    return redirect(url_for('config.package_registries'))


@config_bp.route('/config/job-health')
@login_required
@security_config_required
def job_health():
    from services.job_health_service import (get_audit_write_health, get_scheduled_jobs_health,
                                              get_settings_encryption_health)
    from services.ai_review_service import get_quota_cooldown_until
    from services.outbox_service import outbox_delivery_queue_health
    summary = get_scheduled_jobs_health()
    audit_write_health = get_audit_write_health()
    db_connections = _db_connection_card()
    sign_in = _sign_in_card()
    scanner_updater = _scanner_updater_card(include_runner=role_of(current_user) == ADMIN)
    missing_parents = _missing_parents_card()
    delivery_queue = outbox_delivery_queue_health()
    ci_uploads = _ci_uploads_card()
    runner_summary = _runner_summary_card()
    # SEC-24 part A3: the key and the secret rows in numbers; `admin` only (names of settings), never a value.
    settings_encryption = get_settings_encryption_health() if role_of(current_user) == ADMIN else None
    # OPS-03: which process runs the scheduler, from the record its watchdog tick writes to the shared cache.
    from services.scheduler_runtime import scheduler_status
    scheduler_card = scheduler_status(current_app)
    # Checked per-provider now that AI review can fail over between
    # OpenRouter and Google AI Studio -- one provider's cooldown no longer
    # means AI review as a whole is paused, so each gets its own banner.
    openrouter_cooldown_until = get_quota_cooldown_until('OPENROUTER')
    google_ai_studio_cooldown_until = get_quota_cooldown_until('GOOGLE_AI_STUDIO')
    return render_template(
        'config/job_health.html', summary=summary,
        audit_write_health=audit_write_health,
        openrouter_cooldown_until=openrouter_cooldown_until,
        google_ai_studio_cooldown_until=google_ai_studio_cooldown_until,
        db_connections=db_connections,
        scheduler_card=scheduler_card,
        sign_in=sign_in,
        scanner_updater=scanner_updater,
        missing_parents=missing_parents,
        delivery_queue=delivery_queue,
        ci_uploads=ci_uploads,
        runner_summary=runner_summary,
        settings_encryption=settings_encryption,
        runners_link=role_of(current_user) == ADMIN,
        # SITE-01: not to the shared account of a public demo: host names and what an error said.
        show_internals=not demo_mode.is_shared_account(current_user),
    )


def _runner_summary_card():
    """RUNNER-01 part 1.5b: the runners in numbers, `runner` dispatch mode only (None in `direct` mode, which reads no
    runner table). Counts only, so both roles that may open this page see it; the template draws the link to the Runners
    page for `admin` alone. None too when it cannot be read (the page still draws, without the card)."""
    from services.scan_runner_summary_service import runner_summary
    try:
        return runner_summary(current_app)
    except Exception as e:
        log_internal_error('JOB_HEALTH_RUNNER_SUMMARY', e)
        db.session.rollback()
        return None


def _ci_uploads_card():
    """CIH-01: refused CI uploads of the last 24 hours, with the link to the project x scanner page. None when the
    count cannot be read (the page still draws, without the card)."""
    from services.ci_upload_health_service import CARD_WINDOW_HOURS, refusals_last_day
    try:
        return {'refused': refusals_last_day(db.session), 'hours': CARD_WINDOW_HOURS}
    except Exception as e:
        log_internal_error('JOB_HEALTH_CI_UPLOADS', e)
        db.session.rollback()
        return None


def _missing_parents_card():
    """INT-09-MVN-SEEDS step 4: the parent POMs and BOMs missing across the last 30 days of incomplete feed-mode scans,
    once each, with one seed line for the updater's MAVEN_POM_SEEDS (services/maven_seed_summary.py; bounded query).
    None when no scan names one (a feed-off installation never sees the card) or when it cannot be built (the page
    still draws)."""
    from services.maven_seed_summary import ROW_LIMIT, TOP_COORDINATES, WINDOW_DAYS, missing_parents_summary
    try:
        summary = missing_parents_summary(db.session)
    except Exception as e:
        log_internal_error('JOB_HEALTH_MAVEN_PARENTS', e)
        db.session.rollback()
        return None
    if summary is None:
        return None
    return dict(summary, days=WINDOW_DAYS, top=TOP_COORDINATES, row_limit=ROW_LIMIT)


def _scanner_updater_card(include_runner=False):
    """K8S-1 A5: the scanner data updater CronJob's last success, read from the Kubernetes API (kept per process for
    60 s, 10 s when it could not be read, so a slow cluster does not hold every page load); a state
    that says "unknown" or "not configured" in fixed words when it cannot be read; None when it cannot be built (the
    page still draws). RUNNER-01 part 4.3: in `runner` dispatch mode the oldest scanner data the online runners
    announce, no cluster read; the runner is named for an administrator only (`include_runner`), as the Runners page
    is theirs."""
    from services import scanner_updater_status as updater
    try:
        status = updater.card_status()
        label, tone, sentence = updater.describe(status, include_runner=include_runner)
    except Exception as e:
        log_internal_error('JOB_HEALTH_SCANNER_UPDATER', e)
        db.session.rollback()
        return None
    return {'state': status['state'], 'label': label, 'tone': tone, 'sentence': sentence,
            'last_success': status['last_success'], 'checked_at': status['checked_at']}


def _db_connection_card():
    """OPS-01: the server's connection use, read on page load; None when it cannot be read."""
    import os
    from services.db_connection_service import connection_usage, pool_ceiling
    try:
        usage = connection_usage(db.session)
    except Exception as e:
        log_internal_error('JOB_HEALTH_DB_CONNECTIONS', e)
        db.session.rollback()
        return None
    return dict(usage, ceiling=pool_ceiling(os.environ))


def _sign_in_card():
    """LOGIN-05: sign-ins, callback failures, the alias Continue sends and the last probe; None when it cannot be
    built (the page still draws)."""
    from services.login_signals import sign_in_card
    try:
        return sign_in_card(db.session)
    except Exception as e:
        log_internal_error('JOB_HEALTH_SIGN_IN', e)
        db.session.rollback()
        return None


@config_bp.route('/config/scan-streams')
@login_required
@security_config_required
def scan_streams():
    from services.scan_stream_service import DEFAULT_STALE_DAYS, orphan_stream_report
    try:
        stale_days = max(1, int(request.args.get('stale_days', DEFAULT_STALE_DAYS)))
    except (TypeError, ValueError):
        stale_days = DEFAULT_STALE_DAYS
    report = orphan_stream_report(db.session, stale_days=stale_days)
    return render_template('config/scan_streams.html', report=report, stale_days=stale_days)


@config_bp.route('/config/scan-streams/adopt', methods=['POST'])
@login_required
@security_config_required
def adopt_scan_stream_route():
    from services.scan_stream_service import StreamKey, adopt_scan_stream

    try:
        source = StreamKey.from_token(request.form.get('source_token', ''))
        target = StreamKey.from_token(request.form.get('target_token', ''))
        # Whether two streams are one scan is a judgement call the service
        # cannot make, so it does not try; it only refuses the combinations
        # that are wrong regardless of judgement.
        result = adopt_scan_stream(db.session, source, target)
        # The audit row is staged into the SAME transaction as the move, and
        # log_action is told not to swallow its own failure. Committing the move
        # first and logging afterwards left the one outcome nobody can accept:
        # a permanent, unattributed rewrite of which stream governs a set of
        # findings.
        log_action('adopt_scan_stream', target_type='scan_stream',
                   target_id=f'env:{source.environment_id}',
                   detail=result.audit_detail(source, target),
                   commit=False)
        db.session.commit()
    except AdminInputError as exc:
        # The service's own refusals, written for the admin. Any other
        # ValueError falls through to the generic branch below.
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return redirect(url_for('config.scan_streams'))
    except Exception:
        db.session.rollback()
        current_app.logger.exception('Scan stream adoption failed; nothing was moved.')
        flash(gettext('The adoption could not be completed; no stream was moved.'), 'danger')
        return redirect(url_for('config.scan_streams'))
    from services.scan_stream_service import display_stream_label
    flash(gettext("'%(source)s' was adopted into '%(target)s': %(tests)s tests and %(findings)s active findings moved. "
                  "No finding was closed — the next scan decides.", source=display_stream_label(source.label),
                  target=display_stream_label(target.label),
                  tests=result.tests_moved, findings=result.active_findings_moved), 'success')
    if result.colliding_identities:
        flash(ngettext("%(num)s finding identity is already active in the target stream. It is a duplicate the fork "
                       "produced; the next scan keeps one of each identity open and closes the other. The closed copy is "
                       "not a fix, it is the duplicate being reconciled.",
                       "%(num)s finding identities are already active in the target stream. They are duplicates the "
                       "fork produced; the next scan keeps one of each identity open and closes the other. The closed "
                       "copy is not a fix, it is the duplicate being reconciled.", result.colliding_identities), 'warning')
    return redirect(url_for('config.scan_streams'))


@config_bp.route('/config/no-fix-auto-ra')
@login_required
@security_config_required
def no_fix_auto_ra_dashboard():
    from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary
    from services.setting_registry import default_of
    from services.settings_service import SettingsService
    settings = SettingsService(current_app)
    enabled = settings.get_bool('NO_FIX_AUTO_RA_ENABLED', default_of('NO_FIX_AUTO_RA_ENABLED'))
    # NOFIX-REV-01-F8: `?row=<id>` (the risk acceptance list's link) opens that tracking row with its evidence.
    summary = get_no_fix_auto_ra_summary(db.session, row_id=request.args.get('row', type=int))
    return render_template('config/no_fix_auto_ra_dashboard.html', summary=summary, enabled=enabled)


@config_bp.route('/config/no-fix-auto-ra/trigger-sweep', methods=['POST'])
@login_required
@security_config_required
def trigger_no_fix_sweep():
    import threading
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    from services.no_fix_auto_ra_service import JOB_NAME, report_job_summary, run_no_fix_daily_job
    from services.setting_registry import default_of
    from services.settings_service import SettingsService
    from utils.audit import human_actor

    settings = SettingsService(current_app)
    if not settings.get_bool('NO_FIX_AUTO_RA_ENABLED', default_of('NO_FIX_AUTO_RA_ENABLED')):
        flash(gettext('Awaiting-fix acceptance is disabled. Enable it before starting a sweep.'), "warning")
        return redirect(url_for('config.no_fix_auto_ra_dashboard'))

    # The same slot as the nightly chain's (OPS-02 claim, the UTC date every claim is keyed by, never the host's local
    # date): a sweep started by a person takes today's run, and the nightly one then finds it claimed.
    if not claim_date(db.session, JOB_NAME, utc_today()):
        flash(gettext("Today's awaiting-fix acceptance sweep has already been claimed or is running."), "warning")
        return redirect(url_for('config.no_fix_auto_ra_dashboard'))

    app = current_app._get_current_object()
    log_action(
        'no_fix_auto_ra_manual_sweep',
        target_type='scheduled_job',
        target_id=JOB_NAME,
        detail="Manual No-Fix Auto-RA sweep started",
        actor=human_actor(current_user),
    )

    def _run_claimed_sweep():
        with app.app_context():
            with job_run('no_fix_auto_ra') as outcome:
                report_job_summary(outcome, run_no_fix_daily_job(app))

    t = threading.Thread(target=_run_claimed_sweep, daemon=True)
    t.start()
    flash(gettext('Awaiting-fix acceptance sweep started. Its progress is available in Job Health.'), "info")
    return redirect(url_for('config.no_fix_auto_ra_dashboard'))


# -- CPE-02 part 14 (K3 = a): administrator-approved package -> CPE product mappings ------------------------------------
# Settings, Advisory, next to the CPE check. sec_admin and admin only (`security_config_required`); every write is one
# transaction with its audit row (`services/cpe_mapping_service.py`). The CPE check reads the active rows on its next
# run, so a change shows on a finding after that run, not at once.

def _cpe_mappings_target():
    return url_for('config.settings', category='advisory') + '#cpe-mappings'


def _cpe_mappings_for_page():
    """What the Advisory tab's mapping section draws: every mapping (never raises: the tab renders without it)."""
    from services import cpe_mapping_service as cms
    try:
        return {'rows': cms.list_mappings(db.session), 'ecosystems': cms.ECOSYSTEMS, 'max': cms.MAX_MAPPINGS,
                'max_note': cms.MAX_NOTE}
    except Exception:
        db.session.rollback()
        logger.warning("Advisory tab: the CPE package mappings could not be read", exc_info=True)
        return None


def _cpe_mapping_write(action, success_message, log_tag):
    """Run one mapping write: `action()` commits on success; a refused input flashes its reason, anything else is
    logged with a correlation ID and rolled back. Always back to the mapping section."""
    from services.cpe_mapping_service import MappingError
    try:
        action()
        flash(success_message, 'success')
    except MappingError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception as exc:
        db.session.rollback()
        internal_error_flash(log_tag, exc, gettext('The mapping could not be saved.'))
    return redirect(_cpe_mappings_target())


@config_bp.route('/config/advisory/cpe-mappings', methods=['POST'])
@login_required
@security_config_required
def cpe_mapping_create():
    from services import cpe_mapping_service as cms
    form = request.form
    return _cpe_mapping_write(
        lambda: cms.create_mapping(
            db.session, ecosystem=form.get('ecosystem'), package_pattern=form.get('package_pattern'),
            cpe_vendor=form.get('cpe_vendor'), cpe_product=form.get('cpe_product'),
            evidence_url=form.get('evidence_url'), note=form.get('note'), actor=current_user),
        gettext('Mapping added. The CPE check uses it from its next run.'), 'CPE_MAPPING_CREATE')


@config_bp.route('/config/advisory/cpe-mappings/<int:mapping_id>/update', methods=['POST'])
@login_required
@security_config_required
def cpe_mapping_update(mapping_id):
    from services import cpe_mapping_service as cms
    form = request.form
    return _cpe_mapping_write(
        lambda: cms.update_mapping(db.session, mapping_id, evidence_url=form.get('evidence_url'),
                                   note=form.get('note'), actor=current_user),
        gettext('Mapping updated. The CPE check uses it from its next run.'), 'CPE_MAPPING_UPDATE')


@config_bp.route('/config/advisory/cpe-mappings/<int:mapping_id>/active', methods=['POST'])
@login_required
@security_config_required
def cpe_mapping_active(mapping_id):
    from services import cpe_mapping_service as cms
    active = request.form.get('active') == '1'
    return _cpe_mapping_write(
        lambda: cms.set_active(db.session, mapping_id, active, actor=current_user),
        gettext('Mapping enabled. The CPE check uses it from its next run.') if active
        else gettext('Mapping disabled. The CPE check stops using it from its next run.'), 'CPE_MAPPING_ACTIVE')


@config_bp.route('/config/advisory/cpe-mappings/<int:mapping_id>/delete', methods=['POST'])
@login_required
@security_config_required
def cpe_mapping_delete(mapping_id):
    from services import cpe_mapping_service as cms
    return _cpe_mapping_write(
        lambda: cms.delete_mapping(db.session, mapping_id, actor=current_user),
        gettext('Mapping removed. The CPE check stops using it from its next run.'), 'CPE_MAPPING_DELETE')
