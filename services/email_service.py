import logging
import re
import smtplib
from flask import render_template, current_app
from flask_babel import gettext, ngettext
from flask_mail import Connection, Message
from services.app_mode import current_mode
from services.mail_logo import add_logo
from services.settings_service import get_dashboard_url, parse_bool, read_secret

logger = logging.getLogger(__name__)

#: Seconds an SMTP connect or reply may take. Flask-Mail 0.10 has no timeout of
#: its own and ignores MAIL_TIMEOUT: `smtplib.SMTP(server, port)` waits as long
#: as the operating system lets it. An unanswering server then holds the thread
#: that sends -- a scheduler job, a request, an AI review pool worker (BUG-08).
MAIL_TIMEOUT_SECONDS = 30


class _TimedConnection(Connection):
    """Flask-Mail's connection, with a socket timeout on the SMTP host."""

    def __init__(self, mail, timeout):
        super().__init__(mail)
        self.timeout = timeout

    def configure_host(self):
        # Flask-Mail's own configure_host, with the timeout it does not pass.
        mail = self.mail
        host_class = smtplib.SMTP_SSL if mail.use_ssl else smtplib.SMTP
        host = host_class(mail.server, mail.port, timeout=self.timeout)
        host.set_debuglevel(int(mail.debug))
        if mail.use_tls:
            host.starttls()
        if mail.username and mail.password:
            host.login(mail.username, mail.password)
        return host


def send_with_timeout(mail, message, timeout=MAIL_TIMEOUT_SECONDS):
    """Send `message` through the Flask-Mail client `mail`, bounded by `timeout`.

    Use it instead of `mail.send(message)` wherever a Flask-Mail client is built.
    It connects through `mail`'s own settings, never `current_app`'s. Every mail leaves here, so the logo is added here.
    """
    add_logo(message)
    with _TimedConnection(mail.state, timeout) as connection:
        message.send(connection)


class _TimedMail:
    """The client `get_mail_client` returns: a Flask-Mail client whose `send` has the timeout.

    Callers keep calling `mail.send(msg)`; everything else is the wrapped client's.
    """

    def __init__(self, mail):
        self._mail = mail

    def send(self, message):
        send_with_timeout(self._mail, message)

    def __getattr__(self, name):
        return getattr(self._mail, name)


class _UnconfiguredMail:
    """AIR-01 part 5: the client outside production mode when no mail server is set.

    The senders check the mode after getting a client and report a development-mode message as suppressed (True);
    this keeps that. It never connects: a sender that tried to send anyway gets an error, and returns False.
    """

    def __init__(self, reason='Mail server not configured (MAIL_SERVER is empty); nothing is sent.'):
        self._reason = reason

    def send(self, message):
        raise RuntimeError(self._reason)


def _not_configured(settings=None):
    """No server: None in production (the senders return False), the no-op client elsewhere (they stay "suppressed")."""
    logger.warning("Mail server not configured (MAIL_SERVER is empty); nothing is sent.")
    return None if current_mode(settings) == 'production' else _UnconfiguredMail()


#: SEC-24: the log line for a stored SMTP password that does not open. It names the setting, never a value.
MAIL_PASSWORD_UNREADABLE = ('The stored SMTP password (MAIL_PASSWORD) cannot be read with this installation\'s settings '
                            'encryption key; nothing is sent. Enter the password again.')


def _password_unreadable(settings=None):
    """SEC-24: a mail server and a user are set and the stored password does not open. Nothing is sent: not without
    authentication, and not through the mail account the environment configured at boot (`_application_client`), which
    is what a password that is simply not set falls back to. The answer is the not-configured one: None in production
    (the senders return False), the client that never connects elsewhere."""
    logger.error(MAIL_PASSWORD_UNREADABLE)
    return None if current_mode(settings) == 'production' else _UnconfiguredMail(MAIL_PASSWORD_UNREADABLE)


def _application_client():
    """The client app.py built from the environment at boot, with the timeout. Flask-Mail keeps the server it was
    built with (`''` when app.py found none); without one this is the not-configured client."""
    mail = current_app.config.get('MAIL')
    if mail is None:
        return None
    if not str(getattr(mail, 'server', '') or '').strip():
        return _not_configured()
    return _TimedMail(mail)


def get_mail_client():
    """
    Returns a Mail client configured with the latest system settings from DB.
    """
    settings = current_app.config.get('SETTINGS_SERVICE')
    if not settings:
        return _application_client()
        
    # Get current SMTP settings. AIR-01 part 5: an empty server is "not configured" -- the senders return False and
    # nothing leaves the installation. It used to fall back to smtp.gmail.com; migration 175 wrote that address
    # explicitly for installations that relied on it.
    server = str(settings.get('MAIL_SERVER') or '').strip()
    if not server:
        return _not_configured(settings)
    port = int(settings.get('MAIL_PORT', 587))
    use_tls = parse_bool(settings.get('MAIL_USE_TLS'), True, key='MAIL_USE_TLS')
    user = settings.get('MAIL_USERNAME')
    password, password_unreadable = read_secret(settings, 'MAIL_PASSWORD')

    if password_unreadable:
        return _password_unreadable(settings)
    if not user or not password:
        logger.warning("SMTP credentials missing in settings, falling back to app config.")
        return _application_client()

    # Create a fresh Mail instance for "on air" changes
    from flask_mail import Mail
    # We can't easily re-init the extension on the app without causing issues,
    # but we can create a temporary app context or just a standalone Mail object if it supports it.
    # Flask-Mail is a thin wrapper around smtplib.
    # A cleaner way is to update app.config and use the existing extension.
    
    current_app.config['MAIL_SERVER'] = server
    current_app.config['MAIL_PORT'] = port
    current_app.config['MAIL_USE_TLS'] = use_tls
    current_app.config['MAIL_USERNAME'] = user
    current_app.config['MAIL_PASSWORD'] = password
    current_app.config['MAIL_DEFAULT_SENDER'] = user
    
    # Create a fresh Mail instance to respect the new config
    # Flask-Mail reads config ONLY at init, so updating app.config alone is not enough for existing instance.
    new_mail = Mail(current_app)
    return _TimedMail(new_mail)

SUBJECT_MAX_LENGTH = 200
# C0 and C1 control characters that are not whitespace (str.split() already treats \t \n \r \v \f, the C0 separators
# \x1c-\x1f and \x85 as whitespace).
_SUBJECT_CONTROL_CHARS = re.compile('[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]')


def subject_line(text):
    """One safe subject line: every whitespace run (line breaks, tabs, no-break spaces) becomes one space, other control
    characters are dropped, and the result is cut to SUBJECT_MAX_LENGTH with an ellipsis.

    Flask-Mail refuses a subject holding a bare line break (`has_bad_headers`), and `_send_by_locale` turns that into a
    False its callers retry, so a finding title with a line break (a SonarQube `message`, a gosec `details`) meant the
    alert never went out. A clean subject comes back byte-identical, so translations are unaffected.
    """
    cleaned = _SUBJECT_CONTROL_CHARS.sub('', '' if text is None else str(text))
    cleaned = ' '.join(cleaned.split())
    if len(cleaned) > SUBJECT_MAX_LENGTH:
        cleaned = cleaned[:SUBJECT_MAX_LENGTH - 1].rstrip() + '\u2026'
    return cleaned


def _site_prefixed(subject):
    """`[<site name>] subject`: the instance's name, never a fixed product name.

    Every notification subject passes through here, so this is where a subject is made one safe line (`subject_line`).
    """
    from services.branding_service import BrandingService
    return subject_line(f"[{BrandingService.get_site_name()}] {subject}")


def _send_by_locale(mail, emails, build, what):
    """Send one message per recipient language (I18N-07). Returns True only when every language group was sent.

    `build(recipients)` makes the Message and runs inside `force_locale(<that language>)`, so its subject, template
    text and dates are in the recipients' language whatever the active request's is. When all recipients share a
    language this is one message, as before.

    KC-03: addresses of read-only users (the manager) are dropped first; a list that only they made up counts as sent.
    ACCESS-R2: so are the addresses of deactivated accounts.

    Partial success is a failure: the callers retry a False (the pending-notification delivery rows, the stale and SLA
    claims), and a retry may send the languages that went out once more. For a security notification a duplicate is
    better than a loss, and SMTP failures tend to hit every send at once. The warning names what went and what did not.
    """
    from flask_babel import force_locale
    from services.locale_service import group_emails_by_locale
    from services.user_identity import drop_unmailable_role_emails
    # KC-03: a manager's mail is the weekly manager report only (it does not come through here), whatever put the
    # address on the list: a Product contact, a grant, an extra address.
    # ACCESS-R2: and a deactivated account's mail is none, for the same reasons (its grant rows are kept). One lookup
    # for both, so a case-only twin pair (one manager, one deactivated) is dropped too.
    kept = drop_unmailable_role_emails(emails)
    groups = group_emails_by_locale(kept)
    if not groups:
        if any(isinstance(e, str) and e.strip() for e in emails or []):
            # Everyone on the list was read-only. That is not a failure, and the callers retry a False: a Product
            # whose only contact is a manager would be retried every hour for nothing.
            logger.info(f"Skipped {what}: every recipient holds a read-only role or is deactivated.")
            return True
        return False
    sent, failed = [], []
    for locale, recipients in groups.items():
        try:
            with force_locale(locale):
                message = build(recipients)
            mail.send(message)
        except Exception as e:
            failed.append(locale)
            logger.error(f"Failed to send {what} ({locale}) to {recipients}: {e}")
            continue
        sent.append(locale)
        logger.info(f"Sent {what} ({locale}) to {recipients}")
    if sent and failed:
        logger.warning(f"{what}: sent in {', '.join(sent)}, failed in {', '.join(failed)}; the caller's retry may "
                       f"send {', '.join(sent)} again")
    return not failed


def notification_settings_url(settings=None):
    """The Profile section where a person chooses their project e-mails (NOTIF-01), or None while DASHBOARD_URL is unset:
    the e-mail then has no such line (`templates/email/_manage_notifications.html`) rather than a link to nowhere."""
    from utils.safe_links import safe_href
    base = get_dashboard_url(settings, fallback=None)
    return safe_href(f"{base.rstrip('/')}/profile/#email-notifications") if base else None


def send_scan_notification(users, product_id, product_name, scan_list, no_fix_accepted=None):
    """
    Sends an email notification to the specified users about a new scan.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')

    # Suppress emails in development mode
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed scan notification for {product_name} (would send to {[u['email'] for u in users if u.get('email')]})")
        return True  # Return True so records get updated normally

    req_emails = [u['email'] for u in users if u.get('email')]
    if not req_emails:
        logger.info(f"No valid recipients for {product_name} notification.")
        return False

    tools = ", ".join(set(s['scan_info']['tool'] for s in scan_list))
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        return Message(
            subject=_site_prefixed(gettext('New Scan Results (%(tools)s): %(product)s',
                                           tools=tools, product=product_name)),
            recipients=recipients,
            html=render_template(
                'email/scan_notification.html',
                product_id=product_id,
                product_name=product_name,
                users=users,
                scans=scan_list,
                no_fix_accepted=no_fix_accepted or [],
                dashboard_url=dashboard_url,
                manage_url=notification_settings_url(settings)
            )
        )

    return _send_by_locale(mail, req_emails, build, f"scan notification for {product_name}")


def send_stale_notification(users, product_id, product_name, last_scan_date):
    """
    Sends an email notification to users about a stale project (no scans > 14 days).
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping stale notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')

    # Suppress emails in development mode
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed stale notification for {product_name}")
        return True

    if not users:
        logger.info(f"No valid recipients for stale notification for {product_name}.")
        return False

    req_emails = [u['email'] for u in users if u.get('email')]
    if not req_emails:
        logger.info(f"No valid email addresses found for stale notification for {product_name}.")
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        return Message(
            subject=_site_prefixed(gettext('ACTION REQUIRED: Security Scan Needed for %(product)s',
                                           product=product_name)),
            recipients=recipients,
            html=render_template(
                'email/stale_warning.html',
                product_id=product_id,
                product_name=product_name,
                users=users,
                last_scan_date=last_scan_date,
                dashboard_url=dashboard_url,
                manage_url=notification_settings_url(settings)
            )
        )

    return _send_by_locale(mail, req_emails, build, f"stale notification for {product_name}")


def send_sla_breach_digest(users, product_name, product_id, breaches):
    """
    Sends a daily summary digest of findings that have breached SLA limits.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping SLA breach digest.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)

    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed SLA breach digest for {product_name}")
        return True

    if not users:
        return False

    req_emails = [u['email'] for u in users if u.get('email')]
    if not req_emails:
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        return Message(
            subject=_site_prefixed(ngettext('URGENT: %(num)d SLA Breach Detected in %(product)s',
                                            'URGENT: %(num)d SLA Breaches Detected in %(product)s',
                                            len(breaches), product=product_name)),
            recipients=recipients,
            html=render_template(
                'email/sla_breach_digest.html',
                product_id=product_id,
                product_name=product_name,
                users=users,
                breaches=breaches,
                dashboard_url=dashboard_url,
                manage_url=notification_settings_url(settings)
            )
        )

    return _send_by_locale(mail, req_emails, build, f"SLA breach digest for {product_name}")


def send_risk_acceptance_requested(emails, ra, finding_count, requester_email, requester_name):
    """
    Notifies eligible approvers that a new Risk Acceptance request needs review.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping Risk Acceptance request notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed Risk Acceptance request notification for '{ra.name}' (would send to {emails})")
        return True

    if not emails:
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        return Message(
            subject=_site_prefixed(gettext('Risk Acceptance needs your approval: %(name)s', name=ra.name)),
            recipients=recipients,
            html=render_template(
                'email/risk_acceptance_requested.html',
                ra=ra,
                finding_count=finding_count,
                requester_email=requester_email,
                requester_name=requester_name,
                dashboard_url=dashboard_url
            )
        )

    return _send_by_locale(mail, emails, build, f"Risk Acceptance request notification for '{ra.name}'")


def send_risk_acceptance_decided(requester_email, ra, decision, finding_count, approver_email=None, approver_name=None, reason=None):
    """
    Notifies the requester that their Risk Acceptance request was approved or rejected.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping Risk Acceptance decision notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed Risk Acceptance {decision} notification for '{ra.name}' (would send to {requester_email})")
        return True

    if not requester_email:
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        # Two whole sentences, not a translated word inside one: word order differs between languages.
        if decision == 'approved':
            subject = gettext('Risk Acceptance Approved: %(name)s', name=ra.name)
        else:
            subject = gettext('Risk Acceptance Rejected: %(name)s', name=ra.name)
        return Message(
            subject=_site_prefixed(subject),
            recipients=recipients,
            html=render_template(
                'email/risk_acceptance_decided.html',
                ra=ra,
                decision=decision,
                finding_count=finding_count,
                approver_email=approver_email,
                approver_name=approver_name,
                reason=reason,
                dashboard_url=dashboard_url
            )
        )

    return _send_by_locale(mail, [requester_email], build, f"Risk Acceptance {decision} notification for '{ra.name}'")


def send_no_fix_reopened(users, finding_dict, tracking_row):
    """
    Sends an email notification when an auto-risk-accepted finding is reopened
    because a newer version has become available upstream on the package registry.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping No-Fix Reopened notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)

    pkg_name = getattr(tracking_row, 'package_name', '') if tracking_row else ''
    latest_ver = getattr(tracking_row, 'reopened_version', '') if tracking_row else ''

    if isinstance(users, list):
        req_emails = [u['email'] for u in users if isinstance(u, dict) and u.get('email')]
    elif isinstance(users, str):
        req_emails = [users]
    else:
        req_emails = []

    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed No-Fix Reopened notification for '{pkg_name}' (would send to {req_emails})")
        return True

    if not req_emails:
        logger.info(f"No valid recipients for No-Fix Reopened notification ({pkg_name}).")
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        return Message(
            subject=_site_prefixed(gettext('Fix published for %(package)s (%(version)s): awaiting-fix acceptance ended',
                                           package=pkg_name, version=latest_ver)),
            recipients=recipients,
            html=render_template(
                'email/no_fix_reopened.html',
                finding=finding_dict,
                tracking=tracking_row,
                dashboard_url=dashboard_url,
                manage_url=notification_settings_url(settings)
            )
        )

    return _send_by_locale(mail, req_emails, build, f"No-Fix Reopened notification for '{pkg_name}'")


def send_malicious_package_alert(users, project_name, project_id, findings):
    """MAL-01: the incident e-mail for one project's new (or reopened) malicious package findings, one message per
    recipient language. `users` are recipient dicts with an `email`; `findings` dicts with `id`, `package`, `version`,
    `ecosystem`, `advisory_id` and `environment`. Fixed text only: no exception text, no scanner prose. True when sent
    (or suppressed outside production), False otherwise."""
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping the malicious package alert.")
        return False
    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    if isinstance(users, list):
        req_emails = [u['email'] for u in users if isinstance(u, dict) and u.get('email')]
    elif isinstance(users, str):
        req_emails = [users]
    else:
        req_emails = []
    count = len(findings or [])
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed the malicious package alert for project #{project_id} "
                    f"({count} finding(s), {len(req_emails)} recipient(s))")
        return True
    if not req_emails or not count:
        logger.info(f"No recipients or no findings for the malicious package alert of project #{project_id}.")
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        return Message(
            subject=_site_prefixed(ngettext('Malicious package found: %(project)s (%(num)s package)',
                                            'Malicious packages found: %(project)s (%(num)s packages)', count,
                                            project=project_name)),
            recipients=recipients,
            html=render_template('email/malicious_package_alert.html', project_name=project_name,
                                 project_id=project_id, findings=findings, dashboard_url=dashboard_url,
                                 manage_url=notification_settings_url(settings)))

    return bool(_send_by_locale(mail, req_emails, build, f"malicious package alert for project #{project_id}"))


def send_no_fix_retired(users, finding_dict, tracking_row, kind, reason=None):
    """The e-mail for an awaiting-fix acceptance that ended for a reason other than a published fix (NOFIX-REV-01-F4):
    a covering acceptance, a closed finding, a threat-intel revoke or a lost eligibility. `kind` is one of
    `no_fix_retire_text.RETIRE_KINDS`; the fix reopen has `send_no_fix_reopened`."""
    from services import no_fix_retire_text as texts
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping No-Fix retired notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)

    pkg_name = getattr(tracking_row, 'package_name', '') if tracking_row else ''
    version = getattr(tracking_row, 'reopened_version', None) if tracking_row else None

    if isinstance(users, list):
        req_emails = [u['email'] for u in users if isinstance(u, dict) and u.get('email')]
    elif isinstance(users, str):
        req_emails = [users]
    else:
        req_emails = []

    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed No-Fix retired notification for '{pkg_name}' (would send to {req_emails})")
        return True

    if not req_emails:
        logger.info(f"No valid recipients for No-Fix retired notification ({pkg_name}).")
        return False
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        headline = texts.retire_headline(kind)
        return Message(
            subject=_site_prefixed(gettext('Awaiting-fix acceptance ended: %(package)s', package=pkg_name)),
            recipients=recipients,
            html=render_template(
                'email/no_fix_retired.html',
                headline=headline,
                sentence=texts.retire_sentence(kind, pkg_name, version),
                reason=reason if kind in (texts.INELIGIBLE, texts.THREAT_INTEL, texts.CLOSED) else None,
                version=version,
                finding=finding_dict,
                tracking=tracking_row,
                dashboard_url=dashboard_url,
                manage_url=notification_settings_url(settings)
            )
        )

    return _send_by_locale(mail, req_emails, build, f"No-Fix retired notification for '{pkg_name}'")


def send_no_fix_digest(users, product_name, product_id, accepted, reopened, ended=None):
    """
    Sends a daily summary digest of findings that were newly auto-risk-accepted
    or reopened during the nightly No-Fix-Available sweep. `ended` (NOFIX-REV-01-F4) lists the acceptances that
    ended for another reason than a published fix (each item carries its `kind`).
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping No-Fix digest.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)

    if isinstance(users, list):
        req_emails = [u['email'] for u in users if isinstance(u, dict) and u.get('email')]
    elif isinstance(users, str):
        req_emails = [users]
    else:
        req_emails = []

    if not req_emails:
        logger.info(f"No valid recipients for No-Fix digest for {product_name}.")
        return False

    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed No-Fix digest for {product_name} (would send to {req_emails})")
        return True

    total_count = len(accepted or []) + len(reopened or []) + len(ended or [])
    dashboard_url = get_dashboard_url(settings)

    def build(recipients):
        from services import no_fix_retire_text as texts
        # The headline is read in this recipient's language, so it is made here and not when the line was collected.
        ended_lines = [dict(item, headline=texts.retire_headline(item['kind'])) for item in (ended or [])]
        return Message(
            subject=_site_prefixed(gettext('Awaiting-fix acceptance daily digest (%(count)s): %(product)s',
                                           count=total_count, product=product_name)),
            recipients=recipients,
            html=render_template(
                'email/no_fix_digest.html',
                product_id=product_id,
                product_name=product_name,
                users=users if isinstance(users, list) else [{'email': users}],
                accepted=accepted or [],
                reopened=reopened or [],
                ended=ended_lines,
                dashboard_url=dashboard_url,
                manage_url=notification_settings_url(settings)
            )
        )

    return _send_by_locale(mail, req_emails, build, f"No-Fix digest for {product_name}")


def _scan_stream_queue_subject(streams, total_findings):
    """Whole sentences per case. A queue whose every stream only waits for its successor's runs needs no decision."""
    waiting = sum(1 for s in streams if s.get('waiting'))
    if streams and waiting == len(streams):
        return gettext("%(streams)s scan stream(s) waiting for their successor's runs (%(findings)s open findings)",
                       streams=len(streams), findings=total_findings)
    return gettext('%(streams)s orphaned scan stream(s) need a decision (%(findings)s open findings)',
                   streams=len(streams), findings=total_findings)


def send_scan_stream_queue_digest(recipients, streams, total_findings, dashboard_url=None):
    """Tell the security team which orphaned scan streams are waiting on a person.

    `streams` is a list of dicts from `orphan_stream_report` (product, environment,
    stream label, active findings, suggested target). Returns True/False, never None.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping scan-stream queue digest.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    emails = [e for e in (recipients or []) if e]
    if not emails:
        logger.info("No recipients for scan-stream queue digest.")
        return False
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed scan-stream queue digest (would send to {emails})")
        return True

    from services.branding_service import BrandingService
    site_name = BrandingService.get_site_name()
    dashboard_url = dashboard_url or get_dashboard_url(settings)

    def build(group):
        return Message(
            subject=_site_prefixed(_scan_stream_queue_subject(streams, total_findings)),
            recipients=group,
            html=render_template('email/scan_stream_queue_digest.html', streams=streams,
                                 total_findings=total_findings, dashboard_url=dashboard_url,
                                 site_name=site_name),
        )

    return _send_by_locale(mail, emails, build, "scan-stream queue digest")


def _upload_health_subject(late, rejections, reminder, ci_alerts=None):
    """Whole sentences per case, so a translation can order its words freely."""
    if ci_alerts and not late and not rejections:
        subject = gettext('%(alerts)s CI upload alert(s)', alerts=len(ci_alerts))
    elif late and rejections:
        subject = gettext('%(late)s late scan stream(s) and %(refused)s new refused upload(s)',
                          late=len(late), refused=len(rejections))
    elif late:
        subject = gettext('%(late)s late scan stream(s)', late=len(late))
    elif rejections:
        subject = gettext('%(refused)s new refused upload(s)', refused=len(rejections))
    else:
        subject = gettext('Upload health')
    return gettext('Reminder: %(subject)s', subject=subject) if reminder else subject


def send_upload_health_digest(recipients, late, rejections, *, reminder=False, dashboard_url=None,
                              ci_alerts=None, owners_only=False):
    """Tell admins which scan streams missed their rhythm and which CI uploads were refused (SCANS-10).

    `late` comes from `stream_cadence_service.late_streams` (each row may carry `new`), `rejections` from
    `upload_rejection_service.new_rejections`. Every value in them was sent by a CI job; the template
    autoescapes them. CIH-01 F1: `ci_alerts` (`ci_upload_health_service.alerts` items, the new ones) is the "CI
    uploads" section; `owners_only` is a project owner's mail, which has that section alone and no link to the
    Operations page (an owner may not open it). Returns True/False, never None.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping upload health digest.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    emails = [e for e in (recipients or []) if e]
    if not emails:
        logger.info("No recipients for upload health digest.")
        return False
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed upload health digest (would send to {emails})")
        return True

    from services.branding_service import BrandingService
    site_name = BrandingService.get_site_name()
    dashboard_url = dashboard_url or get_dashboard_url(settings)

    def build(group):
        return Message(
            subject=_site_prefixed(_upload_health_subject(late, rejections, reminder, ci_alerts)),
            recipients=group,
            html=render_template('email/upload_health_digest.html', late=late, rejections=rejections,
                                 reminder=reminder, dashboard_url=dashboard_url, site_name=site_name,
                                 ci_alerts=ci_alerts or [], owners_only=owners_only,
                                 # An administrator's digest is not a project e-mail: no setting stops it.
                                 manage_url=notification_settings_url(settings) if owners_only else None),
        )

    return _send_by_locale(mail, emails, build, "upload health digest")


def licence_page_url(dashboard_url=None):
    """The licence page, absolute when the dashboard URL is set (PROD-05-C2): the lock e-mail's only link."""
    base = (dashboard_url if dashboard_url is not None else get_dashboard_url()) or ''
    return f"{base.rstrip('/')}/licence/"


def send_licence_locked_notice(recipients, state, dashboard_url=None):
    """Tell the administrators that this installation has no valid licence and how to install one (PROD-05-C2).

    `state` is `licence_service.licence_status()`'s for a locked installation (`licence_gate.locked()`). The text is the
    licence page's own fixed sentences (`routes.licence.headline`) in each recipient's language (I18N-07): a state, a
    date, the way to the licence page, nothing from the licence file but its dates and kind, and no error text.
    Returns True/False, never None.
    """
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping licence notice.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    emails = [e for e in (recipients or []) if e]
    if not emails:
        logger.info("No recipients for the licence notice.")
        return False
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed licence notice (would send to {emails})")
        return True

    from routes.licence import headline
    from services.branding_service import BrandingService
    site_name = BrandingService.get_site_name()
    licence_url = licence_page_url(get_dashboard_url(settings))

    def build(group):
        title, detail = headline(state)
        return Message(
            subject=_site_prefixed(gettext('Licence: %(title)s', title=title)),
            recipients=group,
            html=render_template('email/licence_locked.html', title=title, detail=detail, licence_url=licence_url,
                                 site_name=site_name),
        )

    return _send_by_locale(mail, emails, build, "licence notice")


def _rule_path(*endpoints, suffix=''):
    """The path of the first of `endpoints` the application has (a job builds the mail outside a request), plus
    `suffix`; '' when none. Only rules without arguments are asked for."""
    for endpoint in endpoints:
        rules = list(current_app.url_map.iter_rules(endpoint)) if endpoint in current_app.view_functions else []
        if rules:
            return rules[0].rule + suffix
    return ''


def send_api_token_expiry_notice(recipient, token, days, expires_at):
    """Tell the creator of an API token that it expires in `days` days (14 or 1; TOK-SELF-01), in their language.

    The mail names the token, its prefix and its expiry, and where to make a new one; never the token's value (it is
    not stored) and nothing of its hash. Returns True/False, never None."""
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping API token expiry notice.")
        return False
    if not recipient:
        return False
    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed API token expiry notice for token #{token.id}")
        return True
    from services.branding_service import BrandingService
    site_name = BrandingService.get_site_name()
    base = (get_dashboard_url(settings) or '').rstrip('/')
    path = _rule_path('profile.index', 'preferences.index', suffix='#api-tokens') \
        if getattr(token, 'self_service', False) else _rule_path('config.api_tokens')
    page_url = f'{base}{path}' if base and path else ''

    def build(group):
        subject = ngettext('API token %(name)s expires in %(num)s day',
                           'API token %(name)s expires in %(num)s days', days, name=token.name)
        return Message(
            subject=_site_prefixed(subject),
            recipients=group,
            html=render_template('email/api_token_expiry.html', token_name=token.name,
                                 token_prefix=token.token_prefix, days=days, expires_at=expires_at,
                                 self_service=bool(getattr(token, 'self_service', False)), page_url=page_url,
                                 site_name=site_name),
        )

    return bool(_send_by_locale(mail, [recipient], build, f"API token expiry notice for token #{token.id}"))


def scan_report_page_url(report, dashboard_url=None):
    """The report's page, absolute when the dashboard URL is set (RPT-01): the e-mail's only way to the PDF."""
    base = (dashboard_url if dashboard_url is not None else get_dashboard_url()) or ''
    return f"{base.rstrip('/')}/reports/scan/{report.id}/"


def send_scan_report_ready(report, ok):
    """Tell the person who requested scan report `report` that it is ready (`ok`) or could not be made (RPT-01, K3).

    One recipient, the requester, in their own language (I18N-07). The body names the report, its scope and a link to
    its page; it never carries the PDF, a finding or a count of findings: the document is downloaded from the page,
    behind sign-in and the report permission. Returns True/False, never None.
    """
    recipient = getattr(getattr(report, 'requested_by', None), 'email', None)
    if not recipient:
        logger.info(f"No recipient for scan report {getattr(report, 'report_no', '?')}.")
        return False
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping scan report notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed scan report notification for {report.report_no} "
                    f"(would send to {recipient})")
        return True

    from services.branding_service import BrandingService
    site_name = BrandingService.get_site_name()
    report_url = scan_report_page_url(report, get_dashboard_url(settings))

    def build(recipients):
        # Whole sentences: word order differs between languages. RPT-06 part 4: a comparison says so.
        if getattr(report, 'kind', None) == 'evidence_pack':
            subject = (gettext('Audit evidence pack ready: %(report_no)s', report_no=report.report_no) if ok else
                       gettext('Audit evidence pack could not be generated: %(report_no)s',
                               report_no=report.report_no))
        elif getattr(report, 'kind', None) == 'delta':
            subject = (gettext('Comparison report ready: %(report_no)s', report_no=report.report_no) if ok else
                       gettext('Comparison report could not be generated: %(report_no)s', report_no=report.report_no))
        elif ok:
            subject = gettext('Scan report ready: %(report_no)s', report_no=report.report_no)
        else:
            subject = gettext('Scan report could not be generated: %(report_no)s', report_no=report.report_no)
        return Message(
            subject=_site_prefixed(subject),
            recipients=recipients,
            html=render_template('email/scan_report_ready.html', report=report, ok=bool(ok),
                                 report_url=report_url, site_name=site_name),
        )

    return _send_by_locale(mail, [recipient], build, f"scan report notification for {report.report_no}")


#: RPT-04: the kinds of e-mail a scheduled scan report sends.
SCHEDULED_REPORT_KINDS = ('ready', 'unchanged', 'failed')


def _schedule_text(schedule):
    """'Weekly, on Monday' / 'Monthly, on day 1' in the active language (called inside `force_locale`)."""
    if schedule is None:
        return None
    if schedule.cadence == 'weekly' and schedule.weekday is not None:
        from babel.dates import get_day_names
        from flask_babel import get_locale
        day = get_day_names('wide', locale=str(get_locale() or 'en'))[schedule.weekday]
        return gettext('Weekly, on %(day)s', day=day)
    if schedule.day_of_month is not None:
        return gettext('Monthly, on day %(day)s of the month', day=schedule.day_of_month)
    return None


def send_scheduled_scan_report(report, emails, kind, previous=None):
    """Tell the recipients of a scheduled scan report (RPT-04) that it is ready, that nothing changed since the
    previous one (`kind='unchanged'`, with `previous`, the report that still holds), or that it could not be made.

    `emails` are the schedule's recipients as `scan_report_schedule_service` chose them (for a failure, its creator
    only). One message per recipient language (I18N-07): every recipient reads their own. Like the requester's
    notice (K3) the body names the report, its scope and its schedule and links its page (the previous report's page
    when nothing changed); it never carries the PDF, a finding or a count of findings. Returns True/False, never None.
    """
    if kind not in SCHEDULED_REPORT_KINDS:
        raise ValueError(f'scheduled scan report e-mail: unknown kind {kind!r}')
    emails = [e for e in (emails or []) if isinstance(e, str) and e.strip()]
    if not emails:
        logger.info(f"No recipient for scheduled scan report {getattr(report, 'report_no', '?')}.")
        return False
    mail = get_mail_client()
    if not mail:
        logger.warning("Mail not configured, skipping scheduled scan report notification.")
        return False

    settings = current_app.config.get('SETTINGS_SERVICE')
    app_mode = current_mode(settings)
    if app_mode != 'production':
        logger.info(f"[{app_mode.upper()}] Suppressed scheduled scan report notification for {report.report_no} "
                    f"(would send to {len(emails)} recipient(s))")
        return True

    from services.branding_service import BrandingService
    site_name = BrandingService.get_site_name()
    dashboard_url = get_dashboard_url(settings)
    report_url = scan_report_page_url(report, dashboard_url)
    previous_url = scan_report_page_url(previous, dashboard_url) if previous is not None else None
    schedule = getattr(report, 'schedule', None)
    if schedule is None and getattr(report, 'schedule_id', None):
        from models import db
        from models.native import NativeScanReportSchedule
        schedule = db.session.get(NativeScanReportSchedule, report.schedule_id)

    def build(recipients):
        # Whole sentences per kind: word order differs between languages.
        if kind == 'ready':
            subject = gettext('Scheduled scan report ready: %(report_no)s', report_no=report.report_no)
        elif kind == 'unchanged' and previous is not None:
            subject = gettext('No change since scan report %(report_no)s', report_no=previous.report_no)
        elif kind == 'unchanged':
            subject = gettext('No change since the last scheduled scan report')
        else:
            subject = gettext('Scheduled scan report could not be generated: %(report_no)s',
                              report_no=report.report_no)
        return Message(
            subject=_site_prefixed(subject),
            recipients=recipients,
            html=render_template('email/scan_report_scheduled.html', report=report, kind=kind, previous=previous,
                                 report_url=report_url, previous_url=previous_url,
                                 schedule_text=_schedule_text(schedule), site_name=site_name,
                                 manage_url=notification_settings_url(settings)),
        )

    return _send_by_locale(mail, emails, build, f"scheduled scan report notification for {report.report_no}")
