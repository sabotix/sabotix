import ipaddress
import logging
from urllib.parse import urlsplit

import requests

from services.integrations import netcheck

logger = logging.getLogger(__name__)


def webhook_address_refusal(url, *, resolver=None):
    """'' when a Slack/Teams webhook address may be posted to, else a `netcheck` reason code (CHAT-WEBHOOK-SSRF).

    A project maintainer, not only an admin, sets these addresses, so they get the host check an administrator's
    connection address gets (`netcheck.check_host`): loopback, link-local (the cloud metadata address), metadata names,
    unspecified, multicast, reserved and "this network" addresses are refused, written in the address in any form
    (`127.1`, `2130706433`, `[::ffff:7f00:1]`) or among the addresses its name resolves to. A private address written
    as an IP literal (RFC 1918, IPv6 unique-local, either one inside an IPv6 address) is refused too, as the old
    `_is_safe_url` already did for the dotted IPv4 forms. A host *name* that resolves to a private address still passes:
    that policy is unchanged. Not `check_admin_address`: Teams/Power Automate addresses carry a query string.

    Checked when the address is saved and again before every post, since a name can resolve elsewhere later.
    `resolver` replaces `socket.getaddrinfo` (tests).
    """
    if not isinstance(url, str) or not url.strip():
        return netcheck.INVALID
    url = url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return netcheck.INVALID
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return netcheck.INVALID
    scheme = parts.scheme.lower()
    if scheme not in ('http', 'https'):
        return netcheck.SCHEME
    if parts.username is not None or parts.password is not None or '@' in parts.netloc:
        return netcheck.CREDENTIALS
    if not hostname:
        return netcheck.NO_HOST
    if _private_ip_literal(hostname):
        return netcheck.BLOCKED_ADDRESS
    return netcheck.check_host(hostname, port or (80 if scheme == 'http' else 443), resolver=resolver).reason


def _private_ip_literal(hostname):
    """Whether `hostname` is an IP literal of a private address, judging an IPv6 address that carries an IPv4 one
    (mapped, 6to4, NAT64) by the IPv4 address."""
    try:
        address = ipaddress.ip_address(hostname.rstrip('.').split('%', 1)[0])
    except ValueError:
        return False
    if address.version == 6:
        embedded = address.ipv4_mapped if address.ipv4_mapped is not None else address.sixtofour
        if embedded is None and address in netcheck.NAT64:
            embedded = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        if embedded is not None:
            address = embedded
    return address.is_private


def _post_webhook(channel, webhook_url, payload, ok_statuses):
    """Post `payload` to a chat webhook; True only for an answer in `ok_statuses`.

    The address is checked again first, no redirect is followed (a 3xx is a failed delivery: a public host could
    otherwise send the post on to an internal or metadata address), and the log carries the status code and a fixed
    reason only: the address's path and query are the webhook's secret, and the answer's body is the remote's text.
    """
    refusal = webhook_address_refusal(webhook_url)
    if refusal:
        logger.warning(f"[{channel} NOTIF REFUSED] webhook address not allowed ({refusal})")
        return False
    try:
        response = requests.post(webhook_url, json=payload, timeout=10, allow_redirects=False)
    except Exception as e:
        # The exception text of a requests error carries the URL, path and query included.
        logger.error(f"[{channel} NOTIF ERROR] {type(e).__name__}")
        return False
    if response.status_code in ok_statuses:
        return True
    if 300 <= response.status_code < 400:
        logger.warning(f"[{channel} NOTIF FAILED] HTTP {response.status_code}: redirect not followed")
    else:
        logger.warning(f"[{channel} NOTIF FAILED] HTTP {response.status_code}")
    return False

def is_production_mode() -> bool:
    from services.app_mode import is_production
    return is_production()


def _mode():
    from services.app_mode import current_mode
    return current_mode()

def chat_locale():
    """Chat messages go to a channel, not a person: they are written in the admin's default language (I18N-07),
    whatever language the request or job that sends them is in."""
    from flask_babel import force_locale
    from services.locale_service import default_locale
    return force_locale(default_locale())


def _view_details():
    from flask_babel import gettext
    try:
        with chat_locale():
            return gettext('View Details')
    except RuntimeError:   # no application context: nothing to read the language from
        return 'View Details'


def stale_scan_message(product_name, last_scan_date):
    """(title, message) of the stale-scan chat alert."""
    from flask_babel import gettext
    from services.locale_service import format_ldate
    with chat_locale():
        return (gettext('Stale Scan Alert: %(name)s', name=product_name),
                gettext("Project '%(name)s' has not received scan updates since %(date)s.", name=product_name,
                        date=format_ldate(last_scan_date, 'yMMMd')))


def sla_breach_message(product_name, count):
    """(title, message) of the SLA breach chat digest."""
    from flask_babel import gettext, ngettext
    with chat_locale():
        return (gettext('SLA Breach Digest: %(name)s', name=product_name),
                ngettext("Project '%(name)s' has %(num)d active SLA-breached vulnerability!",
                         "Project '%(name)s' has %(num)d active SLA-breached vulnerabilities!", count,
                         name=product_name))


def page_link(kind, object_id):
    """The address of a project's or a finding's page (`kind`: 'project' or 'finding') for `link=`; None when the
    installation does not know its own address."""
    from services.settings_service import get_dashboard_url
    base = (get_dashboard_url(fallback='') or '').rstrip('/')
    return f'{base}/{kind}/{int(object_id)}' if base else None


def scan_import_message(product_name, scan_count):
    """(title, message) of the new-scan chat alert."""
    from flask_babel import gettext
    with chat_locale():
        return (gettext('Scan Alert: %(name)s', name=product_name),
                gettext("New security scan imported for project '%(name)s'. Total scans: %(count)s.",
                        name=product_name, count=scan_count))


def no_fix_reopened_message(package, ecosystem, new_version, old_version, finding_title, severity):
    """(title, message) of the awaiting-fix (No-Fix) reopened chat alert, Slack/Teams markdown."""
    from flask_babel import gettext
    from services.locale_service import enum_label
    with chat_locale():
        return (gettext('Awaiting-fix acceptance ended: %(package)s', package=package),
                '\n'.join([
                    '🔓 *' + gettext('Awaiting-fix acceptance ended: a fix is published') + '*',
                    '• ' + gettext('*Package*: `%(package)s` (%(ecosystem)s)', package=package, ecosystem=ecosystem),
                    '• ' + gettext('*New Version*: `%(new)s` (was `%(old)s`)', new=new_version, old=old_version),
                    '• ' + gettext('*Finding*: %(title)s (%(severity)s)', title=finding_title,
                                   severity=enum_label(severity, 'severity')),
                ]))


def no_fix_retired_message(kind, package, ecosystem, version, finding_title, severity, reason=None):
    """(title, message) of the chat alert for an awaiting-fix acceptance that ended for a reason other than a published
    fix (NOFIX-REV-01-F4; the fix reopen is `no_fix_reopened_message`). Slack/Teams markdown. `reason` is the stored
    reason text the row shows, sent for the kinds that have one."""
    from flask_babel import gettext
    from services import no_fix_retire_text as texts
    from services.locale_service import enum_label
    with chat_locale():
        lines = [
            '🔓 *' + texts.retire_headline(kind) + '*',
            '• ' + gettext('*Package*: `%(package)s` (%(ecosystem)s)', package=package, ecosystem=ecosystem),
        ]
        if version:
            lines.append('• ' + gettext('*Fixed in*: `%(version)s`', version=version))
        if reason and kind in (texts.INELIGIBLE, texts.THREAT_INTEL, texts.CLOSED):
            lines.append('• ' + gettext('*Reason*: %(reason)s', reason=reason))
        lines.append('• ' + gettext('*Finding*: %(title)s (%(severity)s)', title=finding_title,
                                    severity=enum_label(severity, 'severity')))
        return (gettext('Awaiting-fix acceptance ended: %(package)s', package=package), '\n'.join(lines))


#: MAL-01: packages named in one chat message; the rest is a count (the e-mail lists them all).
MALICIOUS_CHAT_LIST_MAX = 10


def malicious_package_message(project_name, findings):
    """(title, message) of the MAL-01 incident chat alert for one project, Slack/Teams markdown. Fixed text and the
    stored package, version, ecosystem and record id only."""
    from flask_babel import gettext, ngettext
    findings = list(findings or [])
    with chat_locale():
        lines = ['🚨 *' + ngettext('%(num)s malicious package version in project %(project)s',
                                   '%(num)s malicious package versions in project %(project)s', len(findings),
                                   project=project_name) + '*']
        for finding in findings[:MALICIOUS_CHAT_LIST_MAX]:
            lines.append('• ' + gettext('`%(package)s` %(version)s (%(ecosystem)s), %(record)s, environment %(env)s',
                                        package=finding.get('package') or '', version=finding.get('version') or '',
                                        ecosystem=finding.get('ecosystem') or '', record=finding.get('advisory_id') or '',
                                        env=finding.get('environment') or ''))
        if len(findings) > MALICIOUS_CHAT_LIST_MAX:
            lines.append(gettext('… and %(num)s more (see the e-mail and the findings list)',
                                 num=len(findings) - MALICIOUS_CHAT_LIST_MAX))
        lines.append(gettext('Remove the package, rotate the secrets the build and the service could read, and check '
                             'the lockfile history.'))
        return gettext('Malicious package: %(project)s', project=project_name), '\n'.join(lines)


def send_slack_notification(webhook_url: str, title: str, message: str, severity: str = "Info", link: str = None) -> bool:
    if not webhook_url or not webhook_url.startswith("http"):
        return False

    if not is_production_mode():
        logger.info(f"[CHAT_NOTIF SUPPRESSED - APP_MODE={_mode()}] Slack: {title} - {message}")
        return True

    payload = {
        "text": f"*{title}*\n{message}" + (f"\n<{link}|{_view_details()}>" if link else "")
    }

    if _post_webhook('SLACK', webhook_url, payload, (200,)):
        logger.info(f"[SLACK NOTIF SENT] {title}")
        return True
    return False

def send_teams_notification(webhook_url: str, title: str, message: str, severity: str = "Info", link: str = None) -> bool:
    if not webhook_url or not webhook_url.startswith("http"):
        return False

    if not is_production_mode():
        logger.info(f"[CHAT_NOTIF SUPPRESSED - APP_MODE={_mode()}] Teams: {title} - {message}")
        return True

    payload = {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": "0076D7",
        "summary": title,
        "sections": [{
            "activityTitle": title,
            "text": message,
            "markdown": True
        }]
    }

    if link:
        payload["potentialAction"] = [{
            "@type": "OpenUri",
            "name": _view_details(),
            "targets": [{"os": "default", "uri": link}]
        }]

    if _post_webhook('TEAMS', webhook_url, payload, (200, 202)):
        logger.info(f"[TEAMS NOTIF SENT] {title}")
        return True
    return False
