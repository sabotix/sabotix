"""Integrations › Connections (INTG-03 part B): the integration connections, admin only (U4 a).

A connection is one source code host or issue tracker instance: its address, its credential (write-only, stored as
the setting `INTEGRATION_CONNECTION_<id>_SECRET`), an optional CA bundle and its capabilities. INTG-03 opened GitLab
connections (D2); INTG-04 part A adds GitHub (github.com, GHE.com, Enterprise Server; SCM only, D11; INTG-05 part B lets Issues
be turned on, for the projects bound to its repositories), with a GitHub
App (App ID or Client ID, Installation ID, and the App's private key as the write-only secret: D1, D2) or a personal
access token. INTG-05 part C adds Jira Cloud: issues only, the account's e-mail (the connection's `username`, not a
secret) and an API token (the secret), its Test button `GET /myself` and `GET /serverInfo` (C-5). INTG-07 part A2 adds
Azure DevOps (Services or Server; a Microsoft Entra service principal with a client secret or a certificate, Services
only, or a personal access token), saved through `connections.save_azure_devops`; INTG-05 part D lets Issues be turned
on for it (Azure Boards work items). INTG-08 part A adds Bitbucket (Cloud with one workspace
per installation, or Data Center; an API token or an access token on Cloud, an HTTP access token on Data Center; SCM
only), saved through `connections.save_bitbucket`. INTG-06 part B adds Jira Data Center (the address with its context
path, a personal access token; the Test button reads `serverInfo` first, without the token) and moves every Jira save
onto `connections.save_jira`. The legacy settings of
every provider show in the same list as virtual connections (O6,
`services/integrations/connections.py`). Until part C2 the GitLab paths keep reading the legacy settings: a saved
connection is used by its Test button only, and it takes over its host's calls with C2.

Every write is audited (`integration_connection_*`, target `integration_connection`), with the credential recorded as
`***`. The credential never reaches a page, a log line, an audit detail or a flash. Addresses pass `netcheck` when
saved and when tested (D7, U1: https only). The page JS is `initIntegrationConnectionTest` in static/js/secops.js.
"""
import hmac
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import Blueprint, abort, current_app, flash, jsonify, make_response, redirect, render_template, request, url_for
from flask_babel import gettext, lazy_gettext, ngettext
from flask_login import current_user, login_required

from models import db
from routes.config import admin_required
from services.integrations import azure_devops_auth, connections, errors, github_app, netcheck, providers, scopes
from services.integrations.http import PEM_MAX_LEN, SECRET_MAX_LEN, ca_bundle_file
from services.integrations.providers import (AUTH_BASIC_EMAIL_TOKEN, AUTH_BASIC_PAT, AUTH_BEARER,
                                             AUTH_BITBUCKET_ACCESS_TOKEN, AUTH_BITBUCKET_API_TOKEN,
                                             AUTH_BITBUCKET_HTTP_TOKEN, AUTH_ENTRA_CERTIFICATE, AUTH_ENTRA_SECRET,
                                             AUTH_GITHUB_APP, AUTH_PAT, AUTH_PRIVATE_TOKEN, CLOUD, GHE_COM,
                                             SELF_HOSTED)
from services.integrations.urls import normalise_host
from services.secret_seal import SecretUnreadable
from services.settings_service import carries_sealed_marker, sealed_marker_message, secret_unreadable_message
from utils.audit import human_actor, log_action
from utils.errors import internal_error_response_class_only

integration_connections_bp = Blueprint('integration_connections', __name__, url_prefix='/config/integrations')
logger = logging.getLogger(__name__)

AUDIT_TARGET = 'integration_connection'
NAME_MAX_LEN = 120
URL_MAX_LEN = 500

EDITION_LABELS = {CLOUD: lazy_gettext('gitlab.com'), SELF_HOSTED: lazy_gettext('Self-managed')}
AUTH_LABELS = {
    AUTH_PRIVATE_TOKEN: lazy_gettext('Personal, group or project access token (PRIVATE-TOKEN)'),
    AUTH_BEARER: lazy_gettext('OAuth or bearer token (Authorization: Bearer)'),
}
#: INTG-04: GitHub's editions and credential kinds (a product's and a host's names are not translated).
GITHUB_EDITION_LABELS = {CLOUD: 'github.com', GHE_COM: 'GHE.com', SELF_HOSTED: 'GitHub Enterprise Server'}
GITHUB_AUTH_LABELS = {AUTH_GITHUB_APP: lazy_gettext('GitHub App'),
                      AUTH_PAT: lazy_gettext('Fine-grained personal access token')}
#: INTG-05 part C, INTG-06 part B: Jira's editions (product names, not translated) and credential kinds; Cloud takes the
#: e-mail and API token, Data Center a personal access token (`providers.JIRA_AUTH_KINDS_BY_EDITION`, K21 a).
JIRA_EDITION_LABELS = {CLOUD: 'Jira Cloud', SELF_HOSTED: 'Jira Data Center'}
JIRA_AUTH_LABELS = {AUTH_BASIC_EMAIL_TOKEN: lazy_gettext('E-mail and API token (Authorization: Basic)'),
                    AUTH_PAT: lazy_gettext('Personal access token (Authorization: Bearer)')}
#: INTG-07 part A2: Azure DevOps' editions (product names, not translated) and credential kinds. Entra is Services only.
ADO_EDITION_LABELS = {CLOUD: 'Azure DevOps Services', SELF_HOSTED: 'Azure DevOps Server'}
ADO_AUTH_LABELS = {
    AUTH_ENTRA_SECRET: lazy_gettext('Microsoft Entra service principal: client secret'),
    AUTH_ENTRA_CERTIFICATE: lazy_gettext('Microsoft Entra service principal: certificate'),
    AUTH_BASIC_PAT: lazy_gettext('Personal access token'),
}
#: The Server releases behind each REST version of `azure_devops_auth.SERVER_API_VERSIONS` (K20 a), as the version
#: select and the list name them (release numbers only, nothing to translate).
ADO_SERVER_RELEASES = {'7.1': '2022.1, 2022.2, 2025', '7.0': '2022', '6.0': '2020'}
#: INTG-08 part A: Bitbucket's editions (product names, not translated) and credential kinds; Cloud takes the first two,
#: Data Center the third (`providers.BITBUCKET_AUTH_KINDS_BY_EDITION`). The list's chip says "Cloud" or "Data Center".
BITBUCKET_EDITION_LABELS = {CLOUD: 'Bitbucket Cloud', SELF_HOSTED: 'Bitbucket Data Center'}
BITBUCKET_EDITION_CHIPS = {CLOUD: 'Cloud', SELF_HOSTED: 'Data Center'}
BITBUCKET_AUTH_LABELS = {
    AUTH_BITBUCKET_API_TOKEN: lazy_gettext('API token (Atlassian account)'),
    AUTH_BITBUCKET_ACCESS_TOKEN: lazy_gettext('Access token (workspace, project or repository)'),
    AUTH_BITBUCKET_HTTP_TOKEN: lazy_gettext('HTTP access token'),
}
EDITION_LABELS_BY_PROVIDER = {'gitlab': EDITION_LABELS, 'github': GITHUB_EDITION_LABELS, 'jira': JIRA_EDITION_LABELS,
                              'azure_devops': ADO_EDITION_LABELS, 'bitbucket': BITBUCKET_EDITION_LABELS}
#: The part that opens each provider still listed greyed out on the form (K1 a order). INTG-08 part A opened the last.
COMING_WITH = {}
#: The providers whose save goes through the service layer (the rules, the row, the credential and the audit in one
#: transaction): `connections.save_<provider>`.
SERVICE_SAVED = ('azure_devops', 'bitbucket', 'jira')
#: Providers whose row is open in `providers.PROVIDERS` but whose form comes later: the form keeps them greyed out and
#: refuses them. INTG-07 part A1 listed Azure DevOps here; part A2 opened its form.
FORM_PENDING = frozenset()
#: INTG-05 part D: the providers whose new-connection form starts with Issues unticked (their connections often serve
#: repositories only, and Bitbucket's never serve issues); the box follows the provider until the administrator
#: touches it. The form script reads it through `_form_behaviour`'s `issues`.
ISSUES_OFF_BY_DEFAULT = frozenset({'github', 'azure_devops', 'bitbucket'})
#: A GitHub App ID (digits) or Client ID (`Iv23li...`, `Iv1.0123...`): not a secret, at most the column's 100.
APP_ID_MAX_LEN = 100
_APP_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')
INSTALLATION_ID_MAX = 2 ** 63 - 1
ERROR_CLASS_LABELS = {
    errors.AUTH: lazy_gettext('Credential rejected'),
    errors.FORBIDDEN: lazy_gettext('Access denied'),
    errors.NOT_FOUND: lazy_gettext('Not found: check the API address'),
    errors.RATE_LIMITED: lazy_gettext('Rate limited'),
    errors.TRANSIENT: lazy_gettext('No answer'),
    errors.REJECTED: lazy_gettext('Refused'),
    errors.NOT_CONFIGURED: lazy_gettext('No credential'),
    errors.TARGET_MISSING: lazy_gettext('Installation not found'),
    errors.UNSUPPORTED: lazy_gettext('Not supported'),
    errors.UNKNOWN: lazy_gettext('Failed'),
}


# -- reading -----------------------------------------------------------------------------------------------------------

def _connection_or_404(connection_id):
    from models.native import NativeIntegrationConnection
    connection = db.session.get(NativeIntegrationConnection, connection_id)
    if connection is None:
        abort(404)
    return connection


def _status_tone(error_class):
    """The chip dot of a failed test: amber for "try again later", red for what a person has to fix (the mock's)."""
    return 'var(--sev-medium)' if error_class in (errors.RATE_LIMITED, errors.TRANSIENT) else 'var(--sev-high)'


def _last_test(connection):
    """What the list and the form show of a saved connection's last test: {'at', 'ok', 'label', 'dot', 'message'},
    the latest of its last success and its last failure; None before the first test."""
    ok_at, error_at = connection.last_ok_at, connection.last_error_at
    if ok_at is None and error_at is None:
        return None
    # `at_local`: the Test result card's time, in the zone and format of the Polling card (INTG-09 part C follow-up).
    if error_at is None or (ok_at is not None and _aware(ok_at) >= _aware(error_at)):
        return {'at': ok_at, 'at_local': _local(ok_at), 'ok': True, 'label': gettext('OK'), 'dot': 'var(--ok)',
                'message': ''}
    return {'at': error_at, 'at_local': _local(error_at), 'ok': False, 'dot': _status_tone(connection.last_error_class),
            'label': str(ERROR_CLASS_LABELS.get(connection.last_error_class, ERROR_CLASS_LABELS[errors.UNKNOWN])),
            'message': connection.last_error or ''}


def _earlier_failure(connection):
    """The last failure, when a later success is the last test (the form's "Earlier")."""
    last = _last_test(connection)
    if not last or not last['ok'] or connection.last_error_at is None:
        return None
    return {'at': connection.last_error_at, 'at_local': _local(connection.last_error_at),
            'dot': _status_tone(connection.last_error_class),
            'label': str(ERROR_CLASS_LABELS.get(connection.last_error_class, ERROR_CLASS_LABELS[errors.UNKNOWN])),
            'message': connection.last_error or ''}


def _aware(value):
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _edition_label(connection):
    if connection.provider == 'bitbucket' and not connection.legacy:
        return BITBUCKET_EDITION_CHIPS.get(connection.edition, connection.edition)
    if connection.provider == 'azure_devops' and not connection.legacy:
        # The list's chip (the approved mock): "Services", or "Server <releases> · <api-version>".
        if connection.edition != SELF_HOSTED:
            return 'Services'
        version = getattr(connection, 'api_version', None)
        return f'Server {ADO_SERVER_RELEASES[version]} · {version}' if version in ADO_SERVER_RELEASES else 'Server'
    labels = EDITION_LABELS_BY_PROVIDER.get(connection.provider)
    if labels is not None:
        return labels.get(connection.edition, connection.edition)
    return connection.host if connection.edition == CLOUD else lazy_gettext('Self-hosted')


#: The credential labels of each provider: a kind's label is its provider's (`pat` is GitHub's fine-grained token and
#: Jira Data Center's personal access token).
AUTH_LABELS_BY_PROVIDER = {'gitlab': AUTH_LABELS, 'github': GITHUB_AUTH_LABELS, 'jira': JIRA_AUTH_LABELS,
                           'azure_devops': ADO_AUTH_LABELS, 'bitbucket': BITBUCKET_AUTH_LABELS}


def _auth_label(kind, provider=None):
    own = AUTH_LABELS_BY_PROVIDER.get(provider, {}).get(kind)
    return own or (AUTH_LABELS.get(kind) or GITHUB_AUTH_LABELS.get(kind) or JIRA_AUTH_LABELS.get(kind)
                   or ADO_AUTH_LABELS.get(kind) or BITBUCKET_AUTH_LABELS.get(kind))


def _row(connection, env_counts, issue_counts, now=None):
    """One connection as the list and the usage card show it; nothing secret, only whether a credential is set."""
    source = connections.secret_source(connection)
    return {
        'connection': connection,
        'legacy': connection.legacy,
        'provider_label': providers.label_of(connection.provider),
        'edition_label': _edition_label(connection),
        'secret_source': source,
        'auth_label': _auth_label(connection.auth_kind, connection.provider),
        'last_test': None if connection.legacy else _last_test(connection),
        'environments': sum(env_counts.get(host, 0) for host in connection.hosts),
        'issues': issue_counts.get(connection.key, 0),
        'sync': _sync_chip(connection, now=now),
    }


@integration_connections_bp.route('/')
@login_required
@admin_required
def list_connections():
    saved = connections.saved_connections()
    virtual = connections.legacy_virtual_connections(saved=saved)
    env_counts = connections.environment_counts_by_host()
    issue_counts = connections.linked_issue_counts()
    # A replaced legacy row stays, muted, while issues opened before the conversion still go through its settings.
    # The counts are the grouped query above: `legacy:<tracker type>` is the links that name no connection.
    legacy_counts = {key.split(':', 1)[1]: count for key, count in issue_counts.items() if key.startswith('legacy:')}
    kept = connections.legacy_kept(saved=saved, counts=legacy_counts)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    rows = [_row(c, env_counts, issue_counts, now) for c in saved + virtual]
    for virtual_connection, replaced_by, count in kept:
        row = _row(virtual_connection, env_counts, issue_counts, now)
        row.update({'kept': count, 'replaced_by': replaced_by})
        rows.append(row)
    # INTG-12 part B: the issues the rules queued or opened today on each saved connection (one grouped query).
    from services import issue_rule_view_service
    automatic = issue_rule_view_service.automatic_issues_today(db.session, now)
    for row in rows:
        row['auto_today'] = automatic.get(getattr(row['connection'], 'id', None), 0) if not row['legacy'] else 0
    # The legacy Azure DevOps token names no organization: "Convert to a connection" needs exactly one known from its
    # issue links and project mappings (the other legacy rows convert from their own settings).
    ado_row = next((r for r in rows if r['legacy'] and not r.get('kept') and r['connection'].provider == 'azure_devops'),
                   None)
    if ado_row is not None:
        ado_row['organizations'] = connections.legacy_azure_devops_organizations()
    legacy_gitlab = next((v for v in virtual if v.provider == 'gitlab'), None)
    # The Legacy settings card (INTG-SCM-TAB-RETIRE-01 part B): every legacy key that still has a value, with the
    # grouped link counts the page already has (no second issue_link query).
    legacy_settings = connections.legacy_setting_rows(saved=saved, counts=legacy_counts)
    for legacy_setting in legacy_settings:
        legacy_setting['provider_label'] = providers.label_of(legacy_setting['provider'])
    return render_template('config/integration_connections.html', rows=rows, saved_count=len(saved),
                           legacy_count=len(virtual) + len(kept), legacy_gitlab=legacy_gitlab,
                           legacy_settings=legacy_settings)


def _legacy_clear_refusal_text(reason):
    """The flash for the `connections.CLEAR_*` (or 'nothing') that stopped a Clear."""
    return {
        connections.CLEAR_KEPT: gettext('Older issues still use this setting: it was not cleared.'),
        connections.CLEAR_NO_CONNECTION: gettext('No saved GitLab connection serves this address yet: GITLAB_URL was '
                                                 'not cleared.'),
        connections.CLEAR_MAPPINGS: gettext('Project mappings that are not converted yet still need this address: '
                                            'GITLAB_URL was not cleared.'),
        connections.CLEAR_ENVIRONMENT: gettext('The deployment sets this value: remove the variable from the '
                                               'deployment. Nothing was cleared.'),
    }.get(reason, gettext('This setting has no value to clear.'))


@integration_connections_bp.route('/legacy/<key>/clear', methods=['POST'])
@login_required
@admin_required
def clear_legacy_setting(key):
    """Clear one legacy setting from the Legacy settings card (INTG-SCM-TAB-RETIRE-01 part B). It runs what the
    Settings tab's `clear_secret__<KEY>` box and its save ran: the value becomes empty through `SettingsService`, and
    one `settings_update` row says so, a secret's value in neither (`<KEY>: changed`). The decision and its audit row
    commit together. A key the page would not offer a button for is refused here as well."""
    from routes.config import SECRET_SETTING_KEYS, _audit_value, _page_value
    from utils.audit import commit_audited_transaction
    from utils.errors import internal_error_flash_class_only
    target = url_for('integration_connections.list_connections', _anchor='legacy-settings')
    if not any(key in provider_keys for provider_keys in connections.LEGACY_SETTING_KEYS.values()):
        abort(404)
    refusal = connections.legacy_clear_refusal(key)
    if refusal is not None:
        flash(_legacy_clear_refusal_text(refusal), 'warning')
        return redirect(target)
    is_secret = key in SECRET_SETTING_KEYS
    from models import SystemSetting
    row = db.session.get(SystemSetting, key)
    # SEC-24: a plain setting's old value is read in clear for the audit detail (a sealed row an old guess marked
    # secret is opened, '' when it cannot be read); the audit never gets sealed text.
    old = _page_value(key, row.value) if row is not None else ''
    try:
        current_app.config.get('SETTINGS_SERVICE').stage(key, '', is_secret=is_secret)
        detail = f'{key}: changed' if is_secret else f'{key}: {_audit_value(old)} → {_audit_value("")}'
        commit_audited_transaction(
            'settings_update', target_type='system_setting',
            detail=f'Changed 1 setting(s) in scm-integration: {detail}',
            session=db.session, stage=log_action, actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        internal_error_flash_class_only('legacy_setting_clear', exc, gettext('The setting could not be cleared.'))
        return redirect(target)
    flash(gettext('%(key)s was cleared.', key=key), 'success')
    return redirect(target)


# -- the form ----------------------------------------------------------------------------------------------------------

def _form_values(connection=None):
    """The form's fields for an existing connection, or the defaults of a new one. No credential, ever."""
    if connection is None:
        return {'provider': 'gitlab', 'edition': SELF_HOSTED, 'name': '', 'web_url': '', 'api_url': '',
                'auth_kind': AUTH_PRIVATE_TOKEN, 'ca_bundle_pem': '', 'scm_enabled': True, 'issues_enabled': True,
                'enabled': True, 'app_id': '', 'installation_id': '', 'username': '', 'tenant_id': '',
                'api_version': '', 'token_scope': 'site', 'cloud_id': ''}
    cloud_id = (providers.jira_gateway_cloud_id(connection.api_url)
                if connection.provider == 'jira' and connection.edition == CLOUD else None)
    return {'provider': connection.provider, 'edition': connection.edition, 'name': connection.name,
            'web_url': connection.web_url, 'api_url': connection.api_url or '', 'auth_kind': connection.auth_kind,
            'ca_bundle_pem': connection.ca_bundle_pem or '', 'scm_enabled': connection.scm_enabled,
            'issues_enabled': connection.issues_enabled, 'enabled': connection.enabled,
            'app_id': connection.app_id or '',
            'installation_id': '' if connection.installation_id is None else str(connection.installation_id),
            'username': connection.username or '', 'tenant_id': getattr(connection, 'tenant_id', None) or '',
            'api_version': getattr(connection, 'api_version', None) or '',
            # INTG-06 part C: a Jira Cloud connection whose API address is the gateway's uses a scoped token (no column).
            'token_scope': 'gateway' if cloud_id else 'site', 'cloud_id': cloud_id or ''}


def _posted_values():
    form = request.form
    return {
        'provider': (form.get('provider') or '').strip(),
        'edition': (form.get('edition') or '').strip(),
        'name': (form.get('name') or '').strip(),
        'web_url': (form.get('web_url') or '').strip(),
        'api_url': (form.get('api_url') or '').strip(),
        'auth_kind': (form.get('auth_kind') or '').strip(),
        'ca_bundle_pem': (form.get('ca_bundle_pem') or '').strip(),
        'scm_enabled': form.get('scm_enabled') == '1',
        'issues_enabled': form.get('issues_enabled') == '1',
        'enabled': form.get('enabled') == '1',
        'app_id': (form.get('app_id') or '').strip(),
        'installation_id': (form.get('installation_id') or '').strip(),
        'username': (form.get('username') or '').strip(),
        'tenant_id': (form.get('tenant_id') or '').strip(),
        'api_version': (form.get('api_version') or '').strip(),
        'token_scope': 'gateway' if (form.get('token_scope') or '').strip() == 'gateway' else 'site',
    }


def _posted_secret(values):
    """The credential typed on the form: a GitHub App's private key and an Azure DevOps certificate (the private key
    and its certificate) come from their own text areas (normalised to `\n` line ends), every other credential from
    the one-line field."""
    if values['auth_kind'] == AUTH_GITHUB_APP:
        return github_app.normalise_pem(request.form.get('private_key') or '')
    if values['provider'] == 'azure_devops' and values['auth_kind'] == AUTH_ENTRA_CERTIFICATE:
        return github_app.normalise_pem(request.form.get('entra_certificate') or '')
    return request.form.get('secret') or ''


def _address_problem(url, label):
    check = netcheck.check_admin_address(url)
    if check.ok:
        return None
    return gettext('%(field)s: %(reason)s', field=label, reason=check.message)


def _normalised_web_url(url):
    """`https://Host[:port][/context]` -> lower-case host, no trailing slash (the stored form)."""
    parts = urlsplit(url)
    netloc = parts.netloc.lower()
    return f"{parts.scheme.lower()}://{netloc}{parts.path.rstrip('/')}"


def _validate(values, secret, clear_secret, connection):
    """The problems with a posted form, as translated sentences; `values` is normalised in place."""
    from models.native import NativeIntegrationConnection
    problems = []
    spec = providers.PROVIDERS.get(values['provider'])
    if spec is None or not spec.enabled or spec.name in FORM_PENDING:
        problems.append(gettext('Only GitLab, GitHub, Azure DevOps, Bitbucket and Jira connections can be saved in '
                                'this release.'))
        return problems
    github = spec.name == 'github'
    if values['edition'] not in spec.editions:
        if github:
            problems.append(gettext('Choose github.com, GHE.com or GitHub Enterprise Server.'))
        else:
            problems.append(gettext('Choose gitlab.com or self-managed.'))
        return problems
    if values['edition'] == CLOUD and spec.cloud_web_url:
        values['web_url'] = spec.cloud_web_url
    # A Jira connection (and its e-mail) is saved by `connections.save_jira` (INTG-06 part B): nothing here keeps one.
    values['username'] = ''
    if github and values['edition'] != SELF_HOSTED:
        # github.com and GHE.com have one API address each, derived from the address (§3.1); only an Enterprise
        # Server's can be typed.
        values['api_url'] = ''
    if not values['name']:
        problems.append(gettext('A connection needs a name.'))
    elif len(values['name']) > NAME_MAX_LEN:
        problems.append(gettext('The name is longer than %(max)s characters.', max=NAME_MAX_LEN))
    if values['auth_kind'] not in spec.auth_kinds:
        problems.append(gettext('Choose how the credential is sent.'))
    if values['auth_kind'] == AUTH_GITHUB_APP:
        problems += _github_app_problems(values)
    else:
        values['app_id'], values['installation_id'] = '', ''

    host = ''
    if not values['web_url']:
        problems.append(gettext('A connection needs its address.'))
    elif len(values['web_url']) > URL_MAX_LEN:
        problems.append(gettext('The address is longer than %(max)s characters.', max=URL_MAX_LEN))
    else:
        problem = _address_problem(values['web_url'], gettext('Address'))
        if problem:
            problems.append(problem)
        else:
            values['web_url'] = _normalised_web_url(values['web_url'])
            host = normalise_host(urlsplit(values['web_url']).hostname)
            if github and values['edition'] == GHE_COM:
                if providers.ghe_com_subdomain(host) is None:
                    problems.append(gettext('A GHE.com address is https://<subdomain>.ghe.com.'))
                    host = ''
                else:
                    values['web_url'] = f'https://{host}'
    if values['api_url']:
        if len(values['api_url']) > URL_MAX_LEN:
            problems.append(gettext('The API address is longer than %(max)s characters.', max=URL_MAX_LEN))
        else:
            problem = _address_problem(values['api_url'], gettext('API address'))
            if problem:
                problems.append(problem)
            else:
                values['api_url'] = values['api_url'].rstrip('/')

    if values['ca_bundle_pem']:
        if len(values['ca_bundle_pem'].encode('utf-8')) > PEM_MAX_LEN:
            problems.append(gettext('The CA bundle is longer than %(max)s KiB.', max=PEM_MAX_LEN // 1024))
        else:
            try:
                ca_bundle_file(values['ca_bundle_pem'])
            except ValueError:
                problems.append(gettext('The CA bundle is not a list of PEM certificates.'))

    if secret and values['auth_kind'] == AUTH_GITHUB_APP:
        problem = _private_key_problem(secret)
        if problem:
            problems.append(problem)
    elif secret:
        if carries_sealed_marker(secret):
            problems.append(sealed_marker_message())      # SEC-24: stored, it would be taken for an encrypted value
        elif len(secret) > SECRET_MAX_LEN or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in secret):
            problems.append(gettext('The credential must be one line of at most %(max)s characters, without '
                                    'spaces.', max=SECRET_MAX_LEN))
    elif connection is None:
        problems.append(gettext("Paste the App's private key.") if values['auth_kind'] == AUTH_GITHUB_APP
                        else gettext('Enter the credential: a connection without one would see only public '
                                     'projects.'))
    elif not clear_secret and connection.secret_setting_key and (
            connection.provider != values['provider']
            or (connection.auth_kind == AUTH_GITHUB_APP) != (values['auth_kind'] == AUTH_GITHUB_APP)):
        # The stored secret is a token of another provider, or a token where a private key is needed (or the
        # reverse): keeping it would leave the connection with a credential of the wrong kind.
        problems.append(gettext('Enter the new credential: the stored one is of another kind.'))
    elif not clear_secret and connection.secret_setting_key and connections.origin_changed(
            connection, values['web_url'], values['api_url']):
        # SEC-082b L2: the stored credential is not sent to another address; the form asks for it again.
        problems.append(connections.origin_changed_problem())

    own_id = connection.id if connection is not None else 0
    if values['name'] and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.name == values['name'], NativeIntegrationConnection.id != own_id).first():
        problems.append(gettext('A connection with this name already exists.'))
    if host and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.host == host, NativeIntegrationConnection.id != own_id).first():
        problems.append(gettext('A connection for %(host)s already exists: one connection per host.', host=host))
    values['host'] = host
    return problems


def _github_app_problems(values):
    """The App ID (or Client ID) and the Installation ID: both needed, neither a secret (D7)."""
    problems = []
    app_id = values['app_id']
    if not app_id:
        problems.append(gettext('A GitHub App connection needs its App ID or Client ID.'))
    elif len(app_id) > APP_ID_MAX_LEN or not _APP_ID.match(app_id):
        problems.append(gettext('The App ID is a number and the Client ID looks like Iv23li…: letters, digits, dots, '
                                'dashes and underscores, at most %(max)s characters.', max=APP_ID_MAX_LEN))
    installation_id = values['installation_id']
    if not installation_id:
        problems.append(gettext('A GitHub App connection needs its Installation ID.'))
    # ISDIGIT-INT: `isdigit()` is True for "\u00b2", which int() refuses, and int() raises on a run over 4300 digits;
    # the column is a BIGINT, so a number has at most 19 ASCII digits.
    elif (not installation_id.isascii() or not installation_id.isdigit() or len(installation_id) > 19
          or not 0 < int(installation_id) <= INSTALLATION_ID_MAX):
        problems.append(gettext('The Installation ID is the number at the end of the installation page address.'))
    return problems


def _private_key_problem(pem):
    """The sentence for a private key that cannot be used (D2), or None. Never the key, never cryptography's text."""
    try:
        github_app.load_private_key(pem)
    except github_app.PrivateKeyError as exc:
        if exc.reason == github_app.TOO_LONG:
            return gettext('The private key is longer than %(max)s KiB.', max=PEM_MAX_LEN // 1024)
        if exc.reason == github_app.ENCRYPTED:
            return gettext('The private key is protected by a password: paste the key GitHub generated, '
                           'unencrypted.')
        return gettext('The private key must be an unencrypted RSA private key in PEM form, as GitHub generates it.')
    return None


def _store_secret(connection, secret):
    """Write the credential under the connection's own key, in the caller's transaction (`connections.store_secret`,
    shared with the service-level save of INTG-07)."""
    connections.store_secret(connection, secret)


def _drop_secret(connection):
    connections.drop_secret(connection)


_AUDITED_FIELDS = ('provider', 'edition', 'name', 'web_url', 'api_url', 'auth_kind', 'username', 'scm_enabled',
                   'issues_enabled', 'enabled', 'app_id', 'installation_id')
#: Fields audited only when they hold something on either side: a GitLab connection's audit line does not list them.
_AUDITED_WHEN_SET = frozenset({'app_id', 'installation_id', 'username'})


def _audit_detail(before, after, secret_changed):
    """`field: old -> new` for every changed field the audit may show; the CA bundle as set/changed/cleared, the
    credential only as `***` (`setting_registry.audit_value`'s rule; `connections.audit_detail`)."""
    return connections.audit_detail(before, after, secret_changed, _AUDITED_FIELDS, _AUDITED_WHEN_SET)


def _save_failed(exc):
    """An unexpected failure while saving. A database error's text carries the statement's parameters, the credential
    among them: the log gets its class and a reference, never its text or traceback."""
    reference = uuid.uuid4().hex[:12]
    logger.error('[INTEGRATION_CONNECTION_SAVE] [correlation_id=%s] %s (the error text is not logged: it may carry the '
                 'credential)', reference, type(exc).__name__)
    flash(gettext('The connection could not be saved (correlation ID: %(id)s).', id=reference), 'danger')


def _render_form(connection, values, problems=(), status=200, *, issues_follow_provider=False,
                 webhook_secret_once=None):
    usage = {'secret_source': None, 'secret_key_name': connections.SECRET_KEY_TEMPLATE.format('<id>'),
             'last_test': None, 'earlier_failure': None, 'environments': 0, 'linked_issues': 0, 'audit_entries': 0}
    if connection is not None and connection.id is not None:
        env_counts = connections.environment_counts_by_host()
        usage.update(
            secret_source=connections.secret_source(connection),
            secret_key_name=connection.secret_setting_key or connections.secret_key_for(connection.id),
            last_test=_last_test(connection), earlier_failure=_earlier_failure(connection),
            environments=sum(env_counts.get(host, 0) for host in connection.hosts),
            linked_issues=connections.linked_issue_count(connection.id),
            audit_entries=_audit_count(connection.id))
    key = certificate = None
    if (connection is not None and connection.id is not None and connection.auth_kind == AUTH_GITHUB_APP
            and usage['secret_source']):
        # The fingerprint and size of the stored private key, derived from it for this page (D2); never stored.
        key = github_app.key_info(connections.secret_of(connection))
    if (connection is not None and connection.id is not None and connection.provider == 'azure_devops'
            and connection.auth_kind == AUTH_ENTRA_CERTIFICATE and usage['secret_source']):
        # INTG-07 part A2: the certificate's thumbprint (as Entra lists it) and its end, never the PEM (D22).
        certificate = azure_devops_auth.certificate_info(connections.secret_of(connection))
    return render_template(
        'config/integration_connection_form.html', connection=connection, values=values, problems=problems,
        provider_specs=_form_specs(), coming_with=COMING_WITH, edition_labels=EDITION_LABELS,
        jira_edition_labels=JIRA_EDITION_LABELS, jira_auth_labels=JIRA_AUTH_LABELS,
        provider_label=providers.label_of(connection.provider) if connection is not None else '',
        auth_labels=AUTH_LABELS, gitlab_cloud_url=providers.provider('gitlab').cloud_web_url,
        github_edition_labels=GITHUB_EDITION_LABELS, github_auth_labels=GITHUB_AUTH_LABELS,
        edition_labels_by_provider=EDITION_LABELS_BY_PROVIDER, key_info=key, certificate_info=certificate,
        ado_edition_labels=ADO_EDITION_LABELS, ado_auth_labels=ADO_AUTH_LABELS,
        bitbucket_edition_labels=BITBUCKET_EDITION_LABELS, bitbucket_auth_labels=BITBUCKET_AUTH_LABELS,
        bitbucket_workspace=(providers.bitbucket_workspace(connection.web_url)
                             if connection is not None and connection.provider == 'bitbucket' else None),
        form_behaviour=_form_behaviour(),
        # INTG-14 part B: what each credential kind's token needs, from the one table (`scopes.py`).
        token_checklists={name: scopes.form_checklists(name) for name in scopes.supported_providers()},
        polling=(_polling_card(connection) if connection is not None and connection.id is not None else None),
        # INTG-09 part D: the Webhooks card; the secret only on the response to the request that made it.
        webhook=(_webhook_card(connection) if connection is not None and connection.id is not None else None),
        webhook_secret_once=webhook_secret_once,
        ado_server_versions=[(version, ADO_SERVER_RELEASES.get(version, label))
                             for version, label in azure_devops_auth.SERVER_API_VERSIONS],
        issues_follow_provider=issues_follow_provider,
        test_missing=_test_missing(connection, values, usage['secret_source']), **usage), status


def _test_missing(connection, values, secret_source):
    """The labels of the fields the test before save still needs, for the provider, edition and credential kind on the
    form; empty when the button starts enabled. The page script keeps the same list live from the fields marked
    `data-test-required` that are in use (the form's required `*` fields), so the two follow one rule: a name; the
    address unless the edition fixes it (`_form_behaviour`'s `fixed`); Jira Cloud's e-mail; an Entra service
    principal's tenant and client IDs (Azure DevOps Services); a GitHub App's App ID and Installation ID; and the
    credential, unless a stored one is of the provider and kind chosen. The server's own validation decides the rest."""
    provider, edition, auth = values.get('provider'), values.get('edition'), values.get('auth_kind')
    missing = []
    if not values.get('name'):
        missing.append(gettext('Name'))
    if not values.get('web_url') and not ((_form_behaviour().get(provider) or {}).get('fixed') or {}).get(edition):
        missing.append(gettext('Address'))
    entra = provider == 'azure_devops' and edition == CLOUD and auth in (AUTH_ENTRA_SECRET, AUTH_ENTRA_CERTIFICATE)
    required = [
        (provider == 'jira' and edition == CLOUD, 'username', gettext('E-mail')),
        (entra, 'tenant_id', gettext('Directory (tenant) ID')),
        (entra, 'app_id', gettext('Application (client) ID')),
        (provider == 'github' and auth == AUTH_GITHUB_APP, 'app_id', gettext('App ID or Client ID')),
        (provider == 'github' and auth == AUTH_GITHUB_APP, 'installation_id', gettext('Installation ID')),
    ]
    missing += [label for applies, field, label in required if applies and not values.get(field)]
    stored = (connection is not None and connection.id is not None and secret_source
              and connection.provider == provider and connection.auth_kind == auth)
    if not stored:
        if auth == AUTH_GITHUB_APP:
            missing.append(gettext('Private key (PEM)'))
        elif entra and auth == AUTH_ENTRA_CERTIFICATE:
            missing.append(gettext('Private key and certificate (PEM)'))
        else:
            missing.append(gettext('Credential'))
    return missing


def _form_behaviour():
    """What the form script needs to know of each provider, as the form's `data-provider-rules` JSON (organizer
    item 9: `initIntegrationConnectionForm` names no provider). Per provider: whether a new form ticks Issues
    (`issues`), the address an edition fixes (`fixed`), the editions whose API address is derived (`derived`: the field
    read-only and empty), the API address placeholder per edition (`api`; `*` for every edition; `api_scope`, keyed
    `<edition>:<scope>`, for an edition's credential scope option, INTG-06 part C), and the editions
    without a corporate CA (`no_ca`). `issues` is `ISSUES_OFF_BY_DEFAULT`'s answer, the same one the server's new form
    starts with. Eager `gettext`: the JSON is written once per page."""
    rules = {
        'gitlab': {'fixed': {}, 'derived': [], 'api': {}, 'no_ca': []},
        'github': {'fixed': {CLOUD: providers.GITHUB_CLOUD_WEB_URL}, 'derived': [CLOUD, GHE_COM],
                   'api': {CLOUD: providers.GITHUB_CLOUD_API_URL, GHE_COM: 'https://api.<subdomain>.ghe.com',
                           SELF_HOSTED: '<address>/api/v3'}, 'no_ca': []},
        'jira': {'fixed': {}, 'derived': [CLOUD, SELF_HOSTED],
                 'api': {CLOUD: '<address>' + providers.JIRA_CLOUD_API_PATH,
                         SELF_HOSTED: '<address>' + providers.JIRA_DC_API_PATH},
                 # INTG-06 part C: Jira Cloud with a scoped token or a service account: the API address is the gateway's.
                 'api_scope': {f'{CLOUD}:gateway': f'{providers.JIRA_GATEWAY_ROOT}/<cloudId>'
                                                   f'{providers.JIRA_CLOUD_API_PATH}'},
                 # sec-082b I12: Jira Cloud's certificates are public; `connections.validate_jira` keeps no bundle.
                 'no_ca': [CLOUD]},
        'azure_devops': {'fixed': {}, 'derived': [CLOUD, SELF_HOSTED],
                         'api': {'*': gettext('Same as the address')}, 'no_ca': [CLOUD]},
        'bitbucket': {'fixed': {}, 'derived': [CLOUD],
                      'api': {CLOUD: providers.BITBUCKET_CLOUD_API_URL,
                              SELF_HOSTED: '<address>' + providers.BITBUCKET_DC_API_PATH}, 'no_ca': [CLOUD]},
    }
    for name, rule in rules.items():
        rule['issues'] = name not in ISSUES_OFF_BY_DEFAULT
    return rules


def _form_specs():
    """The provider rows the form lists: a row in `FORM_PENDING` shows as not available yet."""
    from dataclasses import replace
    return [replace(spec, enabled=False) if spec.name in FORM_PENDING else spec
            for spec in providers.PROVIDERS.values()]


def _audit_count(connection_id):
    from models.dashboard import AuditLog
    return AuditLog.query.filter(AuditLog.target_type == AUDIT_TARGET,
                                 AuditLog.target_id == str(connection_id)).count()


@integration_connections_bp.route('/new', methods=['GET', 'POST'])
@login_required
@admin_required
def new_connection():
    if request.method == 'GET':
        values = _form_values()
        if request.args.get('from_legacy') == 'gitlab':
            # "Convert to a connection" (D3): the address is filled in from the legacy setting; the credential is not
            # copied, the administrator enters it again, so it never lives in two places.
            legacy_url = connections.legacy_gitlab_url()
            if legacy_url:
                # A login written into the old address is not carried over either: the form takes https only, and
                # the credential has its own field.
                parts = urlsplit(legacy_url)
                values['web_url'] = parts._replace(netloc=parts.netloc.rsplit('@', 1)[-1]).geturl()
                values['edition'] = CLOUD if normalise_host(urlsplit(legacy_url).hostname) == 'gitlab.com' \
                    else SELF_HOSTED
                values['name'] = normalise_host(urlsplit(legacy_url).hostname)
        converting = False
        if request.args.get('from_legacy') == 'jira':
            converting = _prefill_from_legacy_jira(values)
        elif request.args.get('from_legacy') == 'github':
            converting = _prefill_from_legacy_github(values)
        elif request.args.get('from_legacy') == 'azure_devops':
            converting = _prefill_from_legacy_azure_devops(values)
        if converting:
            # A conversion means the administrator wants issues through the connection: the Issues box starts ticked
            # and is settled, so the client-side "follows the provider" default below never unticks it.
            return _render_form(None, values, issues_follow_provider=False)
        # INTG-05 part B (organizer, 2026-10-04): on a fresh new-connection form the Issues box follows the provider
        # until the administrator sets it (ticked for GitLab and Jira, unticked for GitHub and Azure DevOps, whose
        # connections often serve repositories only; `initIntegrationConnectionForm`). A form re-rendered after a
        # refused save, and an existing connection's form, show what they were given.
        values['issues_enabled'] = values['provider'] not in ISSUES_OFF_BY_DEFAULT
        return _render_form(None, values, issues_follow_provider=True)
    return _save(None)


def _prefill_from_legacy_jira(values):
    """"Convert to a connection" for `JIRA_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN`: a Jira form with the address (https
    only, no login in it, no trailing slash, the context path kept) and Issues on. A Jira Cloud site (`*.atlassian.net`)
    gets the Cloud edition and the account e-mail; any other address Jira Data Center (INTG-06 part B), whose personal
    access token carries its user, so the e-mail is not used. No token is copied: it is typed again, so a secret never
    lives in two places (INTG-03 D3), and a Data Center needs a personal access token anyway. True when the form was
    filled in."""
    legacy = connections.legacy_jira_connection()
    if legacy is None:
        return False
    parts = urlsplit(legacy.web_url)
    web_url = f"https://{parts.netloc.rsplit('@', 1)[-1].lower()}{parts.path.rstrip('/')}"
    if legacy.edition == CLOUD:
        values.update(provider='jira', edition=CLOUD, name=legacy.host, api_url='', auth_kind=AUTH_BASIC_EMAIL_TOKEN,
                      web_url=web_url, username=legacy.username or '', scm_enabled=False, issues_enabled=True)
    else:
        values.update(provider='jira', edition=SELF_HOSTED, name=legacy.host, api_url='', auth_kind=AUTH_PAT,
                      web_url=web_url, username='', scm_enabled=False, issues_enabled=True)
    return True


def _prefill_from_legacy_github(values):
    """The same for `GITHUB_API_TOKEN`: github.com, a personal access token, SCM and Issues on. The token is not
    copied. True when the form was filled in (the setting is there)."""
    legacy = connections.legacy_github_connection()
    if legacy is None:
        return False
    values.update(provider='github', edition=CLOUD, name=legacy.host, web_url=providers.provider('github').cloud_web_url,
                  api_url='', auth_kind=AUTH_PAT, scm_enabled=True, issues_enabled=True)
    return True


def _prefill_from_legacy_azure_devops(values):
    """The same for `AZURE_DEVOPS_TOKEN`, when exactly one organization is known (`connections.legacy_azure_devops_
    organizations`): Azure DevOps Services at `https://dev.azure.com/<org>`, a personal access token, Issues on and SCM
    off (the legacy token only ever served work items). The token is not copied. True when the form was filled in;
    with none or several organizations the plain form is shown (the list does not offer the link then)."""
    organizations = connections.legacy_azure_devops_organizations()
    if len(organizations) != 1:
        return False
    organization = organizations[0]
    values.update(provider='azure_devops', edition=CLOUD, name=organization,
                  web_url=f'https://{providers.AZURE_DEVOPS_SERVICES_HOST}/{organization}', api_url='',
                  auth_kind=AUTH_BASIC_PAT, scm_enabled=False, issues_enabled=True)
    return True


@integration_connections_bp.route('/<int:connection_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_connection(connection_id):
    connection = _connection_or_404(connection_id)
    if request.method == 'GET':
        return _render_form(connection, _form_values(connection))
    return _save(connection)


def _save_with_service(connection, values, secret, clear_secret):
    """INTG-07 part A2, INTG-08 part A: an Azure DevOps or Bitbucket connection is saved by the service layer
    (`connections.save_azure_devops`, `connections.save_bitbucket`: the rules, the row, the credential and the audit in
    one transaction). Its refusals are the form's errors, its notes (an address rewritten, an unusual token shape)
    flash messages."""
    save = getattr(connections, f"save_{values['provider']}")
    try:
        saved = save(values, secret, connection=connection, clear_secret=bool(clear_secret))
    except connections.ConnectionRefused as refused:
        db.session.rollback()
        return _render_form(connection, values, refused.problems, status=400)
    except Exception as exc:
        db.session.rollback()
        _save_failed(exc)
        return _render_form(connection, values, status=500)
    github_app.forget_tokens(saved.connection.id)
    flash(gettext("Connection '%(name)s' saved.", name=saved.connection.name), 'success')
    for note in saved.notes:
        flash(note, 'warning')
    return redirect(url_for('integration_connections.edit_connection', connection_id=saved.connection.id))


def _apply_form_values(connection, values):
    """A GitLab or GitHub connection's columns from `_validate`d values: shared by the save and the test before save,
    so the test sees the row the save would write."""
    connection.provider = values['provider']
    connection.edition = values['edition']
    connection.name = values['name']
    connection.web_url = values['web_url']
    connection.api_url = values['api_url'] or None
    connection.host = values['host']
    connection.auth_kind = values['auth_kind']
    connection.ca_bundle_pem = values['ca_bundle_pem'] or None
    connection.scm_enabled = values['scm_enabled']
    connection.issues_enabled = values['issues_enabled']
    connection.enabled = values['enabled']
    connection.app_id = values['app_id'] or None
    connection.username = values['username'] or None
    connection.installation_id = int(values['installation_id']) if values['installation_id'] else None
    connection.tenant_id = None         # Azure DevOps' fields (INTG-07): another provider has none
    connection.api_version = None


def _save(connection):
    from models.native import NativeIntegrationConnection
    values = _posted_values()
    secret = _posted_secret(values)
    clear_secret = request.form.get('clear_secret') == '1' or None
    if clear_secret and secret:
        clear_secret = None     # a new credential wins over "clear"
    spec = providers.PROVIDERS.get(values['provider'])
    if values['provider'] in SERVICE_SAVED and spec is not None and spec.enabled and spec.name not in FORM_PENDING:
        return _save_with_service(connection, values, secret, clear_secret)
    problems = _validate(values, secret, clear_secret, connection)
    if problems:
        return _render_form(connection, values, problems, status=400)

    before = _form_values(connection) if connection is not None else None
    created = connection is None
    try:
        if created:
            connection = NativeIntegrationConnection()
            db.session.add(connection)
        _apply_form_values(connection, values)
        db.session.flush()      # the id names the credential's setting
        if secret:
            _store_secret(connection, secret)
        elif clear_secret:
            _drop_secret(connection)
        after = _form_values(connection)
        log_action('integration_connection_create' if created else 'integration_connection_update',
                   target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f'{connection.name}: ' + _audit_detail(before, after, bool(secret)), commit=False)
        if secret:
            log_action('integration_connection_secret_set', target_type=AUDIT_TARGET, target_id=connection.id,
                       detail=f'{connection.name}: secret: ***', commit=False)
        elif clear_secret:
            log_action('integration_connection_secret_cleared', target_type=AUDIT_TARGET, target_id=connection.id,
                       detail=f'{connection.name}: secret cleared', commit=False)
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        _save_failed(exc)
        return _render_form(None if created else connection, values, status=500)
    github_app.forget_tokens(connection.id)     # a token minted for the previous key or App is not used again
    azure_devops_auth.forget_tokens(connection.id)      # the same for an Entra token, when it was Azure DevOps
    flash(gettext("Connection '%(name)s' saved.", name=connection.name), 'success')
    if values['auth_kind'] == AUTH_PAT and secret.startswith('ghp_'):
        flash(gettext('This is a classic personal access token: it grants far more than this connection needs. A '
                      'fine-grained token, or a GitHub App, is recommended.'), 'warning')
    return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id))


# -- actions -----------------------------------------------------------------------------------------------------------

def _set_enabled(connection_id, on):
    connection = _connection_or_404(connection_id)
    if connection.enabled != on:
        connection.enabled = on
        log_action('integration_connection_enable' if on else 'integration_connection_disable',
                   target_type=AUDIT_TARGET, target_id=connection.id, detail=connection.name, commit=False)
        db.session.commit()
    if on:
        flash(gettext("Connection '%(name)s' enabled.", name=connection.name), 'success')
    else:
        flash(gettext("Connection '%(name)s' disabled: no call goes to %(host)s through it.",
                      name=connection.name, host=connection.host), 'success')
    return redirect(request.form.get('next') == 'form'
                    and url_for('integration_connections.edit_connection', connection_id=connection.id)
                    or url_for('integration_connections.list_connections'))


@integration_connections_bp.route('/<int:connection_id>/enable', methods=['POST'])
@login_required
@admin_required
def enable_connection(connection_id):
    return _set_enabled(connection_id, True)


@integration_connections_bp.route('/<int:connection_id>/disable', methods=['POST'])
@login_required
@admin_required
def disable_connection(connection_id):
    return _set_enabled(connection_id, False)


@integration_connections_bp.route('/<int:connection_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_connection(connection_id):
    connection = _connection_or_404(connection_id)
    linked = connections.linked_issue_count(connection.id)
    if linked:
        flash(gettext("Connection '%(name)s' has %(count)s linked issues: disable it instead of deleting it.",
                      name=connection.name, count=linked), 'warning')
        return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id))
    # INTG-05 part A: a project's issue tracker binding names its connection (ON DELETE RESTRICT).
    from services.issue_binding_service import binding_count
    bound = binding_count(connection.id)
    if bound:
        flash(ngettext("Connection '%(name)s' is the issue tracker target of %(num)s project: remove that binding "
                       "first, or disable the connection.",
                       "Connection '%(name)s' is the issue tracker target of %(num)s projects: remove those bindings "
                       "first, or disable the connection.", bound, name=connection.name), 'warning')
        return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id))
    name, host = connection.name, connection.host
    github_app.forget_tokens(connection.id)
    azure_devops_auth.forget_tokens(connection.id)
    _drop_secret(connection)
    connections.drop_webhook_secret(connection)         # INTG-09 part D: its hook's secret goes with it
    db.session.delete(connection)
    log_action('integration_connection_delete', target_type=AUDIT_TARGET, target_id=connection_id,
               detail=f'{name} ({host})', commit=False)
    db.session.commit()
    flash(gettext("Connection '%(name)s' deleted.", name=name), 'success')
    return redirect(url_for('integration_connections.list_connections'))


@integration_connections_bp.route('/<int:connection_id>/secret/clear', methods=['POST'])
@login_required
@admin_required
def clear_connection_secret(connection_id):
    connection = _connection_or_404(connection_id)
    if connection.secret_setting_key:
        github_app.forget_tokens(connection.id)
        azure_devops_auth.forget_tokens(connection.id)
        _drop_secret(connection)
        log_action('integration_connection_secret_cleared', target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f'{connection.name}: secret cleared', commit=False)
        db.session.commit()
    flash(gettext("The credential of '%(name)s' is cleared.", name=connection.name), 'success')
    return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id))


# -- INTG-09 part B: the tracker poll on the list and on the connection page -----------------------------------------

#: The Sync chip's dot per kind (`tracker_poll_service.sync_state`): green after a clean poll, amber for "read some,
#: try again later", red for what a person has to fix, grey for "not polled" (the approved mock).
SYNC_DOTS = {'ok': 'var(--ok)', 'partial': 'var(--sev-medium)', 'skipped': 'var(--sev-medium)',
             'paused': 'var(--sev-medium)', 'failed': 'var(--sev-high)'}
#: The requests each lane sends, as the card's "How it reads" names them (code, not translated).
POLL_BATCH_REQUESTS = {'gitlab': 'GET /projects/:id/issues?iids[]=…&per_page=100',
                       'jira': 'POST /rest/api/3/issue/bulkfetch',
                       'azure_devops': 'POST /_apis/wit/workitemsbatch'}
POLL_JIRA_DC_BATCH_REQUEST = 'POST /rest/api/2/search'
POLL_SINCE_REQUESTS = {'github': 'GET /repos/:owner/:repo/issues?state=all&since=…'}
POLL_SINGLE_REQUESTS = {'gitlab': 'GET …/issues/:iid', 'github': 'GET …/issues/:number',
                        'jira': 'GET …/issue/:key', 'azure_devops': 'GET …/_apis/wit/workitems/:id'}


#: How the connection page writes a time of its own (the Polling card's last poll, the Test result card), in `_local`.
LOCAL_TIME_FORMAT = '%Y-%m-%d %H:%M:%S'


def _local(moment):
    """A naive UTC column value in the scheduler's zone (Europe/Istanbul), as the schedule states its times."""
    from services.schedule import ZONE
    return _aware(moment).astimezone(ZONE) if moment is not None else None


def _poll_reason(state):
    """The words for why the last poll stopped or the connection is paused: the class's label (the budget's own)."""
    from services.tracker_poll_service import BUDGET
    if state['error_class'] == BUDGET:
        return gettext('hourly budget spent')
    if state['error_class']:
        return str(ERROR_CLASS_LABELS.get(state['error_class'], ERROR_CLASS_LABELS[errors.UNKNOWN]))
    return ''


def _sync_chip(connection, now=None):
    """The Integrations list's Sync chip: {'label', 'dot', 'title', 'polled'} (the approved mock's Sync column: the
    poll's icon when `polled`, none where there is nothing to read)."""
    from services import tracker_poll_service as poll
    chip = _sync_chip_text(poll, poll.sync_state(connection, now=now))
    chip['polled'] = not chip.pop('nothing_to_read', False)
    chip['webhook'] = _webhook_chip(connection)
    return chip


def _webhook_chip(connection):
    """INTG-09 part D: the Sync column's second chip, only for a connection that accepts deliveries and has had one:
    {'label', 'dot', 'title'}, or None."""
    from services.integrations.webhooks import service as webhooks
    if getattr(connection, 'legacy', False) or not getattr(connection, 'webhook_enabled', False):
        return None
    if not webhooks.inbound_enabled() or not webhooks.accepts(connection):
        return None
    last = _local(connection.webhook_last_at)
    if last is None:
        return {'label': gettext('Webhook: no delivery yet'), 'dot': 'var(--ink-4)', 'title': ''}
    outcome = connection.webhook_last_outcome or ''
    return {'label': gettext('Webhook %(time)s', time=last.strftime('%H:%M')),
            'dot': 'var(--ok)' if outcome in ('processed', 'queued') else 'var(--ink-4)',
            'title': gettext('Last delivery %(when)s: %(outcome)s', when=last.strftime('%Y-%m-%d %H:%M %Z'),
                             outcome=str(WEBHOOK_OUTCOME_LABELS.get(outcome, outcome)))}


def _sync_chip_text(poll, state):
    kind = state['kind']
    grey = 'var(--ink-4)'
    last = _local(state['last_at'])
    title = gettext('Last poll %(when)s', when=last.strftime('%Y-%m-%d %H:%M %Z')) if last else ''
    if kind == poll.SYNC_NO_ISSUES:
        return {'label': gettext('No issues'), 'dot': grey, 'title': gettext('This provider has no issues to read.'),
                'nothing_to_read': True}
    if kind == poll.SYNC_ISSUES_OFF:
        return {'label': gettext('Issues off'), 'dot': grey, 'title': gettext('Issues is off; nothing is read.'),
                'nothing_to_read': True}
    if kind == poll.SYNC_DISABLED:
        return {'label': gettext('Not polled'), 'dot': grey, 'title': gettext('The connection is disabled.')}
    if kind == poll.SYNC_LEGACY:
        return {'label': gettext('Polling'), 'dot': grey,
                'title': gettext('The legacy settings keep no poll record here; each poll is in the log.')}
    if kind == poll.SYNC_POLL_OFF:
        return {'label': gettext('Polling off'), 'dot': grey, 'title': title}
    if kind == poll.SYNC_PAUSED:
        until = _local(state['paused_until'])
        return {'label': gettext('Polling paused · %(reason)s', reason=_poll_reason(state)),
                'dot': SYNC_DOTS['paused'], 'title': gettext('Paused until %(when)s', when=until.strftime('%H:%M %Z'))}
    if kind == poll.SYNC_NEVER:
        return {'label': gettext('Not polled yet'), 'dot': grey, 'title': ''}
    if kind == poll.STATUS_FAILED:
        label = gettext('Polling failed · %(reason)s', reason=_poll_reason(state))
    elif kind == poll.STATUS_SKIPPED:
        label = gettext('Polling skipped · %(reason)s', reason=_poll_reason(state) or gettext('nothing read'))
    elif kind == poll.STATUS_PARTIAL:
        label = gettext('Polling %(time)s · partial', time=last.strftime('%H:%M'))
    else:
        label = gettext('Polling %(time)s', time=last.strftime('%H:%M'))
    return {'label': label, 'dot': SYNC_DOTS.get(kind, grey), 'title': title}


def _how_it_reads(connection):
    """(lane, batch request, single request) for the card's "How it reads": `batch`, `since` or `single`."""
    from services.issue_tracker.registry import capabilities_of
    capabilities = capabilities_of(connection.provider)
    single = POLL_SINGLE_REQUESTS.get(connection.provider, '')
    if 'since_read' in capabilities and connection.provider in POLL_SINCE_REQUESTS:
        return 'since', POLL_SINCE_REQUESTS[connection.provider], single
    if 'batch_read' in capabilities and connection.provider in POLL_BATCH_REQUESTS:
        request_line = POLL_BATCH_REQUESTS[connection.provider]
        if connection.provider == 'jira' and connection.edition == SELF_HOSTED:
            request_line = POLL_JIRA_DC_BATCH_REQUEST
        return 'batch', request_line, single
    return 'single', '', single


def _polling_card(connection):
    """What the connection page's Polling card shows (the approved mock; plan §3.4); None for a provider without issues
    to read (Bitbucket: no card)."""
    from services import schedule
    from services import tracker_poll_service as poll
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    state = poll.sync_state(connection, now=now)
    if state['kind'] == poll.SYNC_NO_ISSUES:
        return None
    lane, batch_request, single_request = _how_it_reads(connection)
    # The next slot the job will read this connection in: after the pause, while it is paused.
    start = _aware(max(now, state['paused_until'] or now))
    upcoming = schedule.fire_times('tracker_poll_job', start, start + timedelta(hours=1))
    reason = _poll_reason(state)
    detail = ''
    if state['status'] in (poll.STATUS_PARTIAL, poll.STATUS_FAILED, poll.STATUS_SKIPPED) and state['error']:
        # The engine's sentence (SEC-10: the class and a reference, never the provider's text); the budget's is
        # said in the page's language instead.
        detail = (gettext("The connection's hourly budget was spent; the rest waits for the next hour.")
                  if state['error_class'] == poll.BUDGET else state['error'])
    return {
        'state': state,
        'chip': _sync_chip(connection, now=now),
        'last_local': _local(state['last_at']),
        'paused_local': _local(state['paused_until']),
        'reason': reason,
        'detail': detail,
        'duration': poll.last_duration(connection),
        'counts': poll.link_counts(db.session, connection, now=now) if state['kind'] != poll.SYNC_ISSUES_OFF else None,
        'percent': min(100, round(100 * state['used'] / state['cap'])) if state['cap'] else 0,
        'lane': lane, 'batch_request': batch_request, 'single_request': single_request,
        'batch_size': poll.BATCH.get(connection.provider, 100), 'verify': poll.VERIFY_PER_POLL,
        'first_pages': poll.GITHUB_FIRST_PAGES, 'closed_days': poll.CLOSED_POLL_DAYS,
        'next_local': upcoming[0] if upcoming else None,
        'every_minutes': schedule.cadence('tracker_poll_job') // 60,
        'job_id': 'tracker_poll_job',
        'can_poll_now': state['pollable'] and not (state['kind'] == poll.SYNC_PAUSED
                                                   and state['error_class'] not in (errors.AUTH,
                                                                                    errors.NOT_CONFIGURED)),
    }


@integration_connections_bp.route('/<int:connection_id>/polling', methods=['POST'])
@login_required
@admin_required
def set_polling(connection_id):
    """The Polling card's switch (plan §3.4): its own small POST, so it takes effect without the form's Save."""
    connection = _connection_or_404(connection_id)
    on = request.form.get('poll_enabled') == '1'
    if bool(connection.poll_enabled) != on:
        connection.poll_enabled = on
        log_action('integration_connection_polling_on' if on else 'integration_connection_polling_off',
                   target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f"{connection.name}: polling {'on' if on else 'off'}", commit=False)
        db.session.commit()
    if on:
        flash(gettext("Polling is on for '%(name)s': its linked issues are read every %(minutes)s minutes.",
                      name=connection.name, minutes=_poll_minutes()), 'success')
    else:
        flash(gettext("Polling is off for '%(name)s': its linked issues are not read until it is turned on again.",
                      name=connection.name), 'success')
    return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id) + '#polling')


def _poll_minutes():
    from services.schedule import cadence
    return cadence('tracker_poll_job') // 60


def _poll_now_message(connection, result):
    """(flash text, category) for what "Poll now" did."""
    from services.tracker_poll_service import budget_for
    name = connection.name
    if result.outcome == 'not_pollable':
        return gettext("'%(name)s' is not polled: the connection, its Issues or its polling is off.", name=name), \
            'warning'
    if result.outcome == 'paused':
        until = _local(result.paused_until)
        return gettext("'%(name)s' is paused until %(when)s at the tracker's request (rate limit); nothing was read.",
                       name=name, when=until.strftime('%H:%M %Z') if until else '—'), 'warning'
    if result.outcome == 'too_soon':
        return gettext("'%(name)s' was polled from this page less than a minute ago; try again in a minute.",
                       name=name), 'warning'
    if result.outcome == 'idle':
        return gettext("'%(name)s' has no linked issue to poll; nothing was asked.", name=name), 'info'
    if result.outcome == 'unconfigured':
        return gettext("'%(name)s' has no usable credential or address; nothing was read.", name=name), 'warning'
    if result.outcome == 'skipped':
        return gettext("The hourly budget of %(cap)s requests of '%(name)s' is spent; nothing was read. The next hour's "
                       "poll reads its %(links)s links.", cap=budget_for(connection.provider), name=name,
                       links=result.links), 'warning'
    run = result.run
    counts = run.counts
    status, error_class, _error = run.summary()
    text = gettext("Polled '%(name)s': %(read)s of %(links)s links read, %(drift)s differ from the tracker, "
                   "%(orphaned)s orphaned, %(restored)s restored. Requests: %(requests)s.",
                   name=name, read=counts['read'], links=len(run.links), drift=counts['drift'],
                   orphaned=counts['orphaned'], restored=counts['restored'], requests=run.requests)
    if status == 'ok':
        return text, 'success'
    reason = _poll_reason({'error_class': error_class})
    return text + ' ' + gettext('Not everything was read: %(reason)s.', reason=reason or gettext('see the card')), \
        'warning'


@integration_connections_bp.route('/<int:connection_id>/poll', methods=['POST'])
@login_required
@admin_required
def poll_connection_now(connection_id):
    """"Poll now" (D14): one poll of this connection, counted against its hourly budget, at most once a minute per
    connection across every pod. Audited when a poll ran (or the budget refused it); the flash says what it read."""
    from services.tracker_poll_service import poll_now
    connection = _connection_or_404(connection_id)
    result = poll_now(connection)
    if result.outcome in ('polled', 'skipped', 'idle', 'unconfigured'):
        run = result.run
        summary = (f"{run.summary()[0]}, {run.counts['read']}/{len(run.links)} read, {run.requests} requests"
                   if run is not None else result.outcome)
        log_action('integration_connection_polled', target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f'{connection.name}: {summary}', commit=False)
        db.session.commit()
    message, category = _poll_now_message(connection, result)
    flash(message, category)
    return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id) + '#polling')


# -- INTG-09 part D: the Webhooks card -------------------------------------------------------------------------------

#: Why a delivery was refused, as the card says it (`verify.REASONS` and the endpoint's own two).
WEBHOOK_REJECTION_LABELS = {
    'missing_signature': lazy_gettext('No signature or token in the delivery'),
    'bad_signature': lazy_gettext('Wrong or missing signature'),
    'stale_timestamp': lazy_gettext('Timestamp outside the 5-minute window'),
    'sha1_refused': lazy_gettext('Only the SHA-1 signature was sent; SHA-256 is required'),
    'bad_credentials': lazy_gettext('Wrong basic-authentication user name or password'),
    'unsupported_provider': lazy_gettext('Provider not supported'),
    'too_large': lazy_gettext('Body over 1 MiB'),
    'malformed_body': lazy_gettext('The body is not JSON'),
    'no_signing_token': lazy_gettext('Signed by GitLab, but no signing token is stored here'),
}
WEBHOOK_OUTCOME_LABELS = {
    'queued': lazy_gettext('Queued'),
    'processed': lazy_gettext('Processed'),
    'ignored': lazy_gettext('Ignored'),
}


def _webhook_steps(connection):
    """How to register the hook on the provider (the approved mock's "Set up in ..." steps), per provider."""
    if connection.provider == 'gitlab':
        return [
            gettext('Project (or group) › Settings › Webhooks › Add new webhook; the URL above; the secret in '
                    'Secret token (GitLab sends it as X-Gitlab-Token).'),
            gettext('Triggers: Issues events. Add Push events and Tag push events only with the scan switch on. '
                    'Nothing else is read.'),
            gettext('Self-managed GitLab: Admin › Settings › Network › Outbound requests › "Allow requests to the '
                    'local network from webhooks and integrations", or the dashboard\'s address in the allowlist. '
                    'GitLab refuses local addresses by default.'),
            gettext('Test › Issues events. The delivery appears below within a minute.'),
            gettext('To sign deliveries instead (GitLab 19.1 and later; 19.0 behind a feature flag): in the same '
                    'webhook, Generate signing token, copy it (GitLab shows it once) and paste it into "GitLab '
                    'signing token" below. GitLab makes this token; the secret above cannot be used as one. Until '
                    'it is pasted here, signed deliveries are refused.'),
        ]
    if connection.provider == 'github':
        return [
            gettext('Repository (or organization) › Settings › Webhooks › Add webhook; the URL above; content type '
                    'application/json; the secret in Secret.'),
            gettext('Events: Issues. Add Pushes only with the scan switch on: it carries new branches and tags too. '
                    'Nothing else is read.'),
            gettext('GitHub signs each delivery with X-Hub-Signature-256; the ping it sends on creation is '
                    'answered and ignored.'),
        ]
    if connection.provider == 'jira':
        return [
            gettext('Jira settings › System › WebHooks › Create a WebHook; the URL above; the secret in Secret.'),
            gettext('Events: Issue created, updated and deleted; optionally a JQL filter for the projects bound '
                    'here. Comments and worklogs are not read.'),
            gettext('Jira Cloud signs each delivery with X-Hub-Signature and retries a failed one for about an '
                    'hour; a retry carries the same identifier and is a duplicate here.'),
        ]
    if connection.provider == 'bitbucket':
        return [
            gettext('Repository settings › Webhooks › Add webhook; the URL above; the secret in Secret.'),
            gettext('Bitbucket has no issues to read: only Repository › Push (Data Center: refs changed) matters, '
                    'and only with the scan switch on.'),
        ]
    if connection.provider == 'azure_devops':
        return [
            gettext('Project settings › Service hooks › Create subscription › Web Hooks.'),
            gettext('Trigger: Work item updated (and created, deleted, restored); with the scan switch, Code '
                    'pushed.'),
            gettext('Action: the URL above; Basic authentication user name "webhook", password the secret; '
                    'Resource details to send: Minimal. The dashboard reads the work item itself.'),
        ]
    return []


def _webhook_card(connection):
    """What the connection page's Webhooks card shows (the approved mock; plan §3.6): the two switches' state, the URL
    and the secret's whereabouts (never the secret), the last delivery, the last rejection and today's counts. None
    for a provider without a verifier. The secret shown once travels separately (`webhook_secret_once`)."""
    from services.integrations.webhooks import service as webhooks
    from services.integrations.webhooks.verify import GITLAB_TIMESTAMP_WINDOW, VERIFIERS
    if connection.provider not in VERIFIERS:
        return None
    installation_on = webhooks.inbound_enabled()
    ok, refusal = webhooks.can_accept(connection)
    has_secret = bool(connection.webhook_secret_setting_key and connection.webhook_public_id)
    if not installation_on:
        kind = 'installation_off'
    elif refusal == 'jira_dc_unconfirmed':
        kind = 'jira_dc'
    elif not has_secret:
        kind = 'no_secret'
    elif webhooks.accepts(connection):
        kind = 'accepting'
    else:
        kind = 'off'
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    day_live = (connection.webhook_day_started_at is not None
                and connection.webhook_day_started_at >= now.replace(hour=0, minute=0, second=0, microsecond=0))
    rejected_reason = connection.webhook_rejected_reason
    return {
        'kind': kind,
        'installation_on': installation_on,
        'has_secret': has_secret,
        'enabled': bool(connection.webhook_enabled),
        'can_switch': installation_on and ok,
        'refusal': refusal,
        'unsigned': webhooks.is_unsigned(connection),
        'url': webhooks.webhook_url(connection) if has_secret else None,
        'path_template': '/integrations/webhooks/<id>',
        'secret_key_name': connection.webhook_secret_setting_key
        or f'INTEGRATION_CONNECTION_{connection.id}_WEBHOOK_SECRET',
        'rotated_local': _local(connection.webhook_secret_rotated_at),
        'setting_key': webhooks.SETTING_KEY,
        'last': ({'at': _local(connection.webhook_last_at), 'event': connection.webhook_last_event,
                  'outcome': connection.webhook_last_outcome,
                  'outcome_label': WEBHOOK_OUTCOME_LABELS.get(connection.webhook_last_outcome or '',
                                                              connection.webhook_last_outcome),
                  'detail': connection.webhook_last_detail}
                 if connection.webhook_last_at else None),
        'rejected': ({'at': _local(connection.webhook_rejected_at),
                      'reason': WEBHOOK_REJECTION_LABELS.get(rejected_reason or '', rejected_reason)}
                     if connection.webhook_rejected_at else None),
        'day': {'processed': connection.webhook_day_processed if day_live else 0,
                'ignored': connection.webhook_day_ignored if day_live else 0,
                'rejected': connection.webhook_day_rejected if day_live else 0},
        'scan_trigger': bool(connection.webhook_scan_trigger),
        'scan': _webhook_scan_line(connection, now),
        'steps': _webhook_steps(connection),
        'provider_label': providers.label_of(connection.provider),
        'host': connection.host,
        'max_mib': webhooks.WEBHOOK_MAX_BYTES // (1024 * 1024),
        'per_minute': webhooks.WEBHOOK_LIMIT.split()[0],
        'window_minutes': GITLAB_TIMESTAMP_WINDOW // 60,
        'job_id': 'webhook_dispatch_job',
        # INTG-09 follow-up: GitLab's own signing token, pasted here; only whether one is stored, never the value.
        'signing': ({'set': connections.has_webhook_signing_token(connection),
                     'key_name': f'INTEGRATION_CONNECTION_{connection.id}_WEBHOOK_SIGNING_TOKEN'}
                    if connection.provider == 'gitlab' else None),
    }


def _webhook_scan_line(connection, now):
    """Part E's lines on the card: the cap, this hour's scans, whether manual scans are on, the last scan a webhook of
    this connection queued (environment, ref, status, when)."""
    from services import manual_scan_service as ms
    from services.integrations.webhooks import scan_trigger
    from models.native import NativeEnvironment
    last = None
    try:
        job = scan_trigger.last_scan(db.session, connection)
        if job is not None:
            environment = db.session.get(NativeEnvironment, job.environment_id)
            last = {'at': _local(job.queued_at), 'ref': job.ref, 'job_id': job.id,
                    'environment': environment.name if environment is not None else f'#{job.environment_id}',
                    'status': str(ms.STATUS_LABELS.get(job.status, job.status))}
    except Exception:
        logger.warning("Webhook card: the last scan of connection %s could not be read.", connection.id,
                       exc_info=True)
    return {'per_hour': scan_trigger.WEBHOOK_SCANS_PER_HOUR, 'this_hour': scan_trigger.hour_scans(connection, now),
            'manual_scans_on': ms.get_settings(current_app).enabled, 'last': last}


def _webhook_refusal_text(connection, reason):
    if reason == 'jira_dc_unconfirmed':
        return gettext("Jira Data Center's webhook secret support has not been confirmed on a real installation; "
                       "until it is, '%(name)s' is read by polling only (an unsigned webhook is accepted from Azure "
                       "DevOps alone).", name=connection.name)
    if reason == 'no_secret':
        return gettext("Generate a secret for '%(name)s' first: a hook without one cannot verify a delivery.",
                       name=connection.name)
    if reason == 'unsupported_provider':
        return gettext("'%(name)s': this provider's webhooks are not supported.", name=connection.name)
    return gettext("Webhooks cannot be turned on for '%(name)s'.", name=connection.name)


def _webhooks_anchor(connection):
    return redirect(url_for('integration_connections.edit_connection', connection_id=connection.id) + '#webhooks')


@integration_connections_bp.route('/<int:connection_id>/webhook', methods=['POST'])
@login_required
@admin_required
def set_webhook(connection_id):
    """The Webhooks card's switch (D6, the connection's half): its own small POST, audited. On needs a secret and a
    provider whose deliveries can be verified."""
    from services.integrations.webhooks import service as webhooks
    connection = _connection_or_404(connection_id)
    on = request.form.get('webhook_enabled') == '1'
    if on:
        ok, reason = webhooks.can_accept(connection)
        if not ok:
            flash(_webhook_refusal_text(connection, reason), 'warning')
            return _webhooks_anchor(connection)
    if bool(connection.webhook_enabled) != on:
        connection.webhook_enabled = on
        log_action('integration_webhook_enabled' if on else 'integration_webhook_disabled',
                   target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f"{connection.name}: webhooks {'on' if on else 'off'}", commit=False)
        db.session.commit()
    if on and not webhooks.inbound_enabled():
        flash(gettext("Webhooks are on for '%(name)s', but this installation's switch (%(key)s) is off: the path "
                      "answers 404 until an administrator turns it on.", name=connection.name,
                      key=webhooks.SETTING_KEY), 'warning')
    elif on:
        flash(gettext("Webhooks are on for '%(name)s': verified deliveries to its URL are queued and read within a "
                      "minute.", name=connection.name), 'success')
    else:
        flash(gettext("Webhooks are off for '%(name)s': its URL answers 404; polling keeps reading its issues.",
                      name=connection.name), 'success')
    return _webhooks_anchor(connection)


@integration_connections_bp.route('/<int:connection_id>/webhook/secret', methods=['POST'])
@login_required
@admin_required
def rotate_webhook_secret(connection_id):
    """Generate the hook's secret (and its public id, the first time) or rotate it. The secret is shown once, on this
    response only; the audit line says `***`. A rotation invalidates the old secret at once."""
    from services.integrations.webhooks import service as webhooks
    connection = _connection_or_404(connection_id)
    first = not connection.webhook_secret_setting_key
    try:
        secret = webhooks.generate_secret(connection)
        log_action('integration_webhook_secret_rotated', target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f"{connection.name}: webhook secret *** {'generated' if first else 'rotated'} "
                          f"({connection.webhook_secret_setting_key})", commit=False)
        db.session.commit()
    except Exception as exc:
        # A database error's parameters may include the new secret: only the class reaches the log.
        db.session.rollback()
        logger.error("Webhook secret of connection %s could not be written: %s", connection_id, type(exc).__name__)
        flash(gettext('The secret could not be saved. Check the logs.'), 'danger')
        return _webhooks_anchor(connection)
    if first:
        flash(gettext("Secret generated for '%(name)s'. Copy it now: it is not shown again.", name=connection.name),
              'success')
    else:
        flash(gettext("Secret rotated for '%(name)s'. The old one stopped working; paste the new one into the "
                      "provider now.", name=connection.name), 'success')
    from utils.cache_headers import no_store
    body, status = _render_form(connection, _form_values(connection), webhook_secret_once=secret)
    return no_store(make_response(body, status))


@integration_connections_bp.route('/<int:connection_id>/webhook/signing-token', methods=['POST'])
@login_required
@admin_required
def save_webhook_signing_token(connection_id):
    """INTG-09 follow-up: store (or clear, `clear=1`) the signing token GitLab generated for this connection's hook.
    GitLab only. The value is checked strictly (`whsec_` + base64 of 24 to 64 bytes), stored write-only and never
    shown, flashed or logged; the audit line says `***`."""
    from services.integrations.webhooks.verify import signing_key
    connection = _connection_or_404(connection_id)
    if connection.provider != 'gitlab':
        abort(404)
    if request.form.get('clear') == '1':
        if connections.drop_webhook_signing_token(connection):
            log_action('integration_webhook_signing_token_cleared', target_type=AUDIT_TARGET,
                       target_id=connection.id, detail=f'{connection.name}: GitLab signing token *** cleared',
                       commit=False)
            db.session.commit()
        flash(gettext("Signing token removed for '%(name)s'. Signed deliveries are refused until a new one is "
                      "pasted; clear the signing token in GitLab and keep the secret token there.",
                      name=connection.name), 'success')
        return _webhooks_anchor(connection)
    token = (request.form.get('signing_token') or '').strip()
    secret = connections.webhook_secret_of(connection)
    if token and secret and hmac.compare_digest(token.encode('utf-8'), secret.encode('utf-8')):
        flash(gettext("That is this dashboard's secret: it goes into GitLab's Secret token field. A signing token "
                      "is generated by GitLab (Generate signing token). Nothing was saved."), 'warning')
        return _webhooks_anchor(connection)
    if signing_key(token) is None:
        flash(gettext('That is not a GitLab signing token: it starts with whsec_ followed by base64 (Settings › '
                      'Webhooks › Generate signing token in GitLab). Nothing was saved.'), 'warning')
        return _webhooks_anchor(connection)
    replaced = connections.has_webhook_signing_token(connection)
    try:
        connections.store_webhook_signing_token(connection, token)
        log_action('integration_webhook_signing_token_set', target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f"{connection.name}: GitLab signing token *** {'replaced' if replaced else 'stored'} "
                          f"(INTEGRATION_CONNECTION_{connection.id}_WEBHOOK_SIGNING_TOKEN)", commit=False)
        db.session.commit()
    except Exception as exc:
        # A database error's parameters may include the token: only the class reaches the log.
        db.session.rollback()
        logger.error("Webhook signing token of connection %s could not be written: %s", connection_id,
                     type(exc).__name__)
        flash(gettext('The signing token could not be saved. Check the logs.'), 'danger')
        return _webhooks_anchor(connection)
    flash(gettext("Signing token stored for '%(name)s'. Signed deliveries from GitLab are checked against it.",
                  name=connection.name), 'success')
    return _webhooks_anchor(connection)


@integration_connections_bp.route('/<int:connection_id>/webhook/scan-trigger', methods=['POST'])
@login_required
@admin_required
def set_webhook_scan_trigger(connection_id):
    """Part E's switch: push and tag events of this connection start manual scans (plan §3.7, K39 a). Admin only and
    audited; on needs a connection that can accept webhooks (a secret, a verifiable provider). Scans also need the
    installation switch, the connection's webhook switch and MANUAL_SCAN_ENABLED; the flash says which is off."""
    from services import manual_scan_service as ms
    from services.integrations.webhooks import scan_trigger
    from services.integrations.webhooks import service as webhooks
    connection = _connection_or_404(connection_id)
    on = request.form.get('webhook_scan_trigger') == '1'
    if on:
        ok, reason = webhooks.can_accept(connection)
        if not ok:
            flash(_webhook_refusal_text(connection, reason), 'warning')
            return _webhooks_anchor(connection)
    if bool(connection.webhook_scan_trigger) != on:
        connection.webhook_scan_trigger = on
        log_action('integration_webhook_scan_trigger_changed', target_type=AUDIT_TARGET, target_id=connection.id,
                   detail=f"{connection.name}: scan trigger {'on' if on else 'off'}", commit=False)
        db.session.commit()
    if not on:
        flash(gettext("Push and tag events of '%(name)s' no longer start scans; they are answered and ignored.",
                      name=connection.name), 'success')
        return _webhooks_anchor(connection)
    missing = []
    if not webhooks.inbound_enabled():
        missing.append(webhooks.SETTING_KEY)
    if not connection.webhook_enabled:
        missing.append(gettext('Accept webhooks'))
    if not ms.get_settings(current_app).enabled:
        missing.append('MANUAL_SCAN_ENABLED')
    if missing:
        flash(gettext("The scan switch of '%(name)s' is on, but no scan starts until these are on too: %(missing)s.",
                      name=connection.name, missing=', '.join(missing)), 'warning')
    else:
        flash(gettext("Push and tag events of '%(name)s' now start scans, at most %(n)s an hour.",
                      name=connection.name, n=scan_trigger.WEBHOOK_SCANS_PER_HOUR), 'success')
    return _webhooks_anchor(connection)


#: INTG-04: the GitHub test's step titles (`scm/github.py` STEP_*), as (passed, failed).
STEP_TITLES = {
    'app': (lazy_gettext('App key accepted'), lazy_gettext('App key rejected')),
    'token': (lazy_gettext('Installation token minted'), lazy_gettext('No installation token')),
    'repositories': (lazy_gettext('Repositories visible'), lazy_gettext('Repositories not readable')),
    'user': (lazy_gettext('Token accepted'), lazy_gettext('Token rejected')),
    'user_repositories': (lazy_gettext('Repositories visible'), lazy_gettext('Repositories not readable')),
    # INTG-05 part C (C-5): Jira's test (`JiraTrackerService.test_connection`).
    'jira_myself': (lazy_gettext('Credential accepted'), lazy_gettext('Credential rejected')),
    'jira_server': (lazy_gettext('Site answered'), lazy_gettext('Site information not readable')),
    # INTG-06 part B: Jira Data Center's third step is `projects` (`GET /project?maxResults=1`), shared with Azure
    # DevOps.
    # INTG-07 part A2: Azure DevOps' test (`scm/azure_devops.py` STEP_*); `repositories` is shared with GitHub.
    'entra_token': (lazy_gettext('Microsoft Entra token issued'), lazy_gettext('No Microsoft Entra token')),
    'projects': (lazy_gettext('Projects visible'), lazy_gettext('Projects not readable')),
    # INTG-08 part A: Bitbucket's test (`scm/bitbucket.py` STEP_*); `user`, `repositories` and `projects` are shared.
    'workspace': (lazy_gettext('Workspace visible'), lazy_gettext('Workspace not readable')),
    'version': (lazy_gettext('Version read'), lazy_gettext('Version not readable')),
}


def _step_payload(step):
    """One step of a connection test for the result card: a title, and a detail line of the request, its answer and
    what it said (no text the provider wrote, other than the App's own name, the account's login or display name and
    a Bitbucket Data Center's version)."""
    titles = STEP_TITLES.get(step.get('key'))
    # A step that passed with a warning (INTG-08: a project token cannot read its workspace) shows its "not" title.
    shown_ok = step.get('ok') and not (step.get('warning') and step.get('key') == 'workspace')
    title = str(titles[0] if shown_ok else titles[1]) if titles else str(step.get('key'))
    if step.get('key') == 'version' and not step.get('ok') and step.get('version'):
        title = gettext('Version not supported')      # read, but below Bitbucket Data Center 8.0 (K28 a)
    if step.get('key') == 'jira_server' and step.get('too_old'):
        title = gettext('Version not supported')      # read, but below Jira Data Center 8.14 (K22 a)
    parts = [f"{step.get('request', '')} → HTTP {step['status']}" if step.get('status') is not None
             else str(step.get('request', ''))]
    if step.get('ok'):
        key = step.get('key')
        if key == 'app':
            parts.append(gettext('App %(name)s (id %(id)s)', name=step.get('app_name') or step.get('app_slug') or '?',
                                 id=step.get('github_app_id')))
        elif key == 'token':
            granted = sorted((step.get('permissions') or {}).items())
            permissions = ', '.join(f'{name}: {level}' for name, level in granted)
            parts.append(gettext('expires in %(minutes)s min', minutes=step.get('expires_in_minutes')))
            if permissions:
                parts.append(permissions)
            parts.append(gettext('held in memory only'))
        elif key == 'entra_token':
            if step.get('expires_in_minutes') is not None:
                parts.append(gettext('expires in %(minutes)s min', minutes=step['expires_in_minutes']))
            parts.append(gettext('held in memory only'))
        elif key == 'workspace':
            if step.get('warning'):
                parts.append(gettext('a project or repository access token cannot read its workspace; not an error'))
            elif step.get('private') is True:
                parts.append(gettext('private workspace'))
            elif step.get('private') is False:
                parts.append(gettext('public workspace'))
        elif key == 'version':
            if step.get('version'):
                parts.append(gettext('Bitbucket Data Center %(version)s', version=step['version']))
            parts.append(gettext('sent with the token') if step.get('credential_sent')
                         else gettext('no credential sent'))
            if step.get('warning'):
                parts.append(gettext('below 9.0: out of Atlassian support'))
        elif key == 'projects':
            # `$top=1`: one project read, and Azure DevOps' continuation token says whether there are more.
            if not step.get('count'):
                parts.append(gettext('the credential sees no project'))
            elif step.get('more'):
                parts.append(gettext('the credential sees more than one project'))
            else:
                parts.append(gettext('the credential sees one project'))
        elif key == 'repositories':
            if step.get('total_count') is not None:
                parts.append(ngettext('%(num)s repository', '%(num)s repositories', step['total_count']))
            if step.get('repository_selection'):
                parts.append(f"repository_selection: {step['repository_selection']}")
            if isinstance(step.get('repositories'), int):
                parts.append(ngettext('%(num)s repository', '%(num)s repositories', step['repositories']))
                if step.get('disabled'):
                    parts.append(ngettext('%(num)s disabled, not counted', '%(num)s disabled, not counted',
                                          step['disabled']))
            elif step.get('total_count') is None and 'count' in step:
                # INTG-08: a one-item page (`?limit=1`, `?pagelen=1`) without a total says none, one, or more.
                if not step['count']:
                    parts.append(gettext('the credential sees no repository'))
                elif step.get('more'):
                    parts.append(gettext('the credential sees more than one repository'))
                else:
                    parts.append(gettext('the credential sees one repository'))
        elif key == 'user':
            parts.append(gettext('signed in as %(login)s', login=step.get('login') or '?'))
        elif key == 'user_repositories':
            parts.append(gettext('the token can list repositories') if step.get('listed')
                         else gettext('the token lists no repository'))
        elif key == 'jira_myself':
            parts.append(gettext('signed in as %(login)s', login=step.get('display_name') or '?'))
            if step.get('account_type'):
                parts.append(f"accountType: {step['account_type']}")
            if step.get('user_name'):
                parts.append(f"name: {step['user_name']}")
        elif key == 'jira_server':
            parts.append(' '.join(part for part in (step.get('deployment_type'), step.get('version')) if part) or '?')
            if 'credential_sent' in step:
                parts.append(gettext('sent with the token') if step.get('credential_sent')
                             else gettext('no credential sent'))
            if step.get('warning'):
                parts.append(gettext('below 10.3: Atlassian support has ended or ends soon'))
    elif step.get('scope_error'):
        # INTG-06 part C: a scoped Jira token whose scopes do not allow this call.
        parts.append(gettext("the token's scopes do not allow this request"))
        if step.get('missing_scopes'):
            parts.append(gettext('missing: %(scopes)s', scopes=', '.join(step['missing_scopes'])))
        if step.get('granted_scopes'):
            parts.append(gettext('granted: %(scopes)s', scopes=', '.join(step['granted_scopes'])))
    elif step.get('key') == 'version' and step.get('version'):
        parts.append(gettext('Bitbucket Data Center %(version)s', version=step['version']))
        parts.append(gettext('older than 8.0: not supported'))
    elif step.get('key') == 'jira_server' and step.get('version'):
        parts.append(' '.join(part for part in (step.get('deployment_type'), step.get('version')) if part))
        if step.get('too_old'):
            parts.append(gettext('older than 8.14: no personal access tokens'))
        elif 'credential_sent' in step:
            parts.append(gettext('sent with the token') if step.get('credential_sent')
                         else gettext('no credential sent'))
    elif step.get('key') == 'jira_myself' and step.get('status') == 401:
        parts.append(gettext('the token may have expired'))
    dot = 'var(--sev-high)'
    if step.get('ok'):
        dot = 'var(--sev-medium)' if step.get('warning') else 'var(--ok)'
    return {'ok': bool(step.get('ok')), 'title': title, 'detail': ' · '.join(parts), 'dot': dot}


def _tstu_text(tstu):
    """Azure DevOps' rate limit headers (`info['tstu']`, INTG-07): what is left of the TSTU budget and when it resets."""
    remaining, limit = tstu.get('remaining'), tstu.get('limit')
    if remaining is not None and limit is not None:
        parts = [gettext('%(remaining)s of %(limit)s TSTU remaining', remaining=remaining, limit=limit)]
    elif remaining is not None:
        parts = [gettext('%(remaining)s remaining', remaining=remaining)]
    else:
        parts = []
    if tstu.get('resource'):
        parts.append(str(tstu['resource']))
    reset = tstu.get('reset')
    if isinstance(reset, int) and 0 < reset < 2 ** 33:
        parts.append(gettext('resets %(time)s', time=datetime.fromtimestamp(reset, timezone.utc).strftime(
            '%H:%M UTC')))
    return ' · '.join(parts)


def _jira_rate_text(rate):
    """Jira Data Center's token bucket (`info['jira_rate']`, INTG-06 D13): what is left of it and how it refills."""
    parts = []
    if rate.get('remaining') is not None and rate.get('limit') is not None:
        parts.append(gettext('%(remaining)s of %(limit)s remaining', remaining=rate['remaining'], limit=rate['limit']))
    elif rate.get('remaining') is not None:
        parts.append(gettext('%(remaining)s remaining', remaining=rate['remaining']))
    if rate.get('fill_rate') is not None and rate.get('interval') is not None:
        parts.append(gettext('refills %(count)s every %(seconds)s s', count=rate['fill_rate'],
                             seconds=rate['interval']))
    return ' · '.join(parts)


def _hourly_text(hourly):
    """Bitbucket Cloud's rate limit headers (`info['hourly']`, INTG-08): the hourly limit of the resource, and whether
    Bitbucket says it is near (it sends no count of what is left)."""
    parts = []
    if hourly.get('limit') is not None:
        parts.append(gettext('%(limit)s per hour for %(resource)s', limit=hourly['limit'],
                             resource=hourly.get('resource') or '?'))
    if hourly.get('near_limit') is not None:
        parts.append(f"X-RateLimit-NearLimit: {'true' if hourly['near_limit'] else 'false'}")
    return ' · '.join(parts)


_KIND_TEXTS = {
    'personal': lazy_gettext('personal access token'),
    'project': lazy_gettext('project access token'),
    'group': lazy_gettext('group access token'),
    'classic': lazy_gettext('classic personal access token'),
    'fine_grained': lazy_gettext('fine-grained personal access token'),
    'app': lazy_gettext('GitHub App installation'),
    # INTG-14 part C3: Azure DevOps and Bitbucket.
    'pat': lazy_gettext('Azure DevOps personal access token'),
    'entra': lazy_gettext('Microsoft Entra service principal'),
    'api_token': lazy_gettext('Atlassian API token'),
    'access_token': lazy_gettext('Bitbucket access token'),
    'http_token': lazy_gettext('Bitbucket HTTP access token'),
}
_FEATURE_STATE_TEXTS = {
    scopes.OK: lazy_gettext('available'), scopes.MISSING: lazy_gettext('missing'),
    scopes.UNKNOWN: lazy_gettext('not confirmed'), scopes.OFF: lazy_gettext('turned off'), scopes.INFO: lazy_gettext('note'),
}
_FEATURE_STATE_DOTS = {scopes.OK: 'var(--ok)', scopes.MISSING: 'var(--sev-high)'}


def _expiry_text(expires_at, now):
    """`2026-12-01 (in 55 days)`; the date only once it has passed. Datetimes are UTC, a naive one included."""
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    date = expires_at.strftime('%Y-%m-%d')
    days = int((expires_at - now).total_seconds() // 86400)
    return gettext('%(date)s (in %(days)s days)', date=date, days=days) if days >= 0 else date


def _permissions_text(found):
    """`Contents: read and write, Metadata: read` for a GitHub App's permission list, which names every level a
    permission implies (`Contents: read`, `Contents: read and write`): the highest of each is what is shown."""
    highest = {}
    for item in found:
        name, _, level = str(item).partition(': ')
        highest[name] = level
    return ', '.join(f'{name}: {level}' if level else name for name, level in highest.items())


def _token_facts(detected, now, provider=None):
    """The result card's rows for what a provider said of the token: its kind and name, who it signs in as, its scopes
    and its expiry. A part the provider did not say is a row that says so (scopes) or no row (the rest): it is never
    shown as an answer."""
    facts = []
    kind = _KIND_TEXTS.get(detected.get('token_kind'))
    name = detected.get('token_name')
    described = []
    if kind:
        described.append(str(kind))
    if name:
        described.append(gettext('named %(name)s', name=name))
    if described:
        facts.append([gettext('Token'), ' · '.join(described)])
    if detected.get('login'):
        facts.append([gettext('Signed in as'), detected['login']])
    found = detected.get('scopes')
    is_app = detected.get('token_kind') == 'app'
    if found is None and provider == 'gitlab':
        facts.append([gettext('Token scopes'), gettext("GitLab did not report this token's scopes (GitLab before 15.5, "
                                                      "or an OAuth token): what it can do below is not confirmed")])
    elif found is None and detected.get('token_kind') == 'fine_grained':
        facts.append([gettext('Token scopes'), gettext(
            "GitHub does not report a fine-grained token's permissions: a missing one shows as a 403 or 404 in the "
            "step that needs it, and what it can do below is not confirmed")])
    elif found is None and is_app:
        facts.append([gettext('App permissions'), gettext(
            "GitHub did not report the App's permissions: what it can do below is not confirmed")])
    elif found is None and detected.get('token_kind') == 'pat':
        facts.append([gettext('Token scopes'), gettext(
            "Azure DevOps does not report a personal access token's scopes: a missing one shows as a 401 or 403 in "
            "the step that needs it, and what it can do below is not confirmed")])
    elif found is None and detected.get('token_kind') == 'entra':
        facts.append([gettext('Token scopes'), gettext(
            'a service principal has no scopes: its access level and group membership decide what it can do, and '
            'what it can do below is not confirmed')])
    elif found is None and detected.get('token_kind') == 'http_token':
        facts.append([gettext('Token scopes'), gettext(
            "Bitbucket Data Center reports no permissions for an HTTP access token: the project and repository steps "
            "passed, so it can read; the rest is not confirmed")])
    elif found is None and provider == 'bitbucket':
        facts.append([gettext('Token scopes'), gettext(
            "Bitbucket does not list a token's scopes; it names them only when it refuses a request: what it can do "
            "below is not confirmed")])
    elif found is None:
        facts.append([gettext('Token scopes'), gettext("The provider did not report this token's scopes: what it can "
                                                      "do below is not confirmed")])
    elif is_app:
        facts.append([gettext('App permissions'), _permissions_text(found)])
    else:
        facts.append([gettext('Token scopes'), ', '.join(found) if found else
                      gettext('GitLab lists none') if provider == 'gitlab' else gettext('none: the token has no scope')])
    if detected.get('expires_at') is not None:
        facts.append([gettext('Expires'), _expiry_text(detected['expires_at'], now)])
    elif detected.get('scope_source') == 'self':
        facts.append([gettext('Expires'), gettext('never')])
    if detected.get('repository_selection') == 'all':
        facts.append([gettext('Repository access'), gettext(
            "all repositories of the installation's account: discovery lists every one of them")])
    return facts


def _table_kind(connection, detected):
    """The credential kind whose row of the scope table fits what the test found: a GitHub personal access token
    that answered with `X-OAuth-Scopes` is a classic one, which the table keeps apart (`pat_classic`)."""
    if connection.provider == 'github' and connection.auth_kind == 'pat' and detected.get('token_kind') == 'classic':
        return 'pat_classic'
    return connection.auth_kind


def _token_features(connection, detected):
    """[{label, state, state_label, dot, reason}] for the features this connection uses, from the one table
    (`scopes.feature_availability`); [] for a provider the table does not cover."""
    if connection is None or connection.provider not in scopes.PROFILES:
        return []
    try:
        states = scopes.feature_availability(connection.provider, _table_kind(connection, detected),
                                             bool(connection.issues_enabled), detected)
    except ValueError:
        return []
    labels = {feature.key: feature.label for feature in scopes.FEATURES}
    return [{'feature': item.feature, 'label': str(labels[item.feature]), 'state': item.state,
             'state_label': str(_FEATURE_STATE_TEXTS[item.state]),
             'dot': _FEATURE_STATE_DOTS.get(item.state, 'var(--ink-4)'),
             'reason': str(item.reason) if item.reason else ''} for item in states]


def _token_warnings(connection, detected, now):
    """Sentences for a token with more than it needs or little time left. Warnings only (K41 a): nothing here fails a
    test or refuses a credential."""
    if connection is None or connection.provider not in scopes.PROFILES:
        return []
    try:
        found = scopes.least_privilege(connection.provider, _table_kind(connection, detected),
                                       bool(connection.issues_enabled), detected)
    except ValueError:
        return []
    if detected.get('token_kind') == 'classic':
        found = [gettext('A classic token: its repo scope includes write access this connection does not need. A '
                         'fine-grained token or a GitHub App is recommended.')] + found
    expiry = scopes.expiry_warning(detected.get('expires_at'), now)
    return [str(text) for text in found + ([expiry] if expiry else [])]


def result_payload(result, tested_at=None, connection=None):
    """A connection test as JSON for `initIntegrationConnectionTest`: every text already in the request's language,
    so the script writes `textContent` only.
    A GitHub or Jira test adds its steps (`steps`), shown above the facts. A provider that read what its token is
    (`info['detected']`, INTG-14) adds token facts, `features` (what the connection can do with it: available, missing,
    not confirmed, off) and `warnings`; `connection` says which features the connection uses (INTG-14 part C1)."""
    info = result.info or {}
    now = datetime.now(timezone.utc)
    facts = []
    if result.status is not None:
        facts.append([gettext('Answer'), gettext('HTTP %(status)s in %(ms)s ms', status=result.status,
                                                 ms=result.latency_ms if result.latency_ms is not None else '?')])
    if result.ok and 'projects_listed' in info:
        # DISC-02: discovery lists internal and public projects too, so the membership count is not what it lists.
        projects = info.get('projects')
        if projects is not None:
            facts.append([gettext('Member of'), gettext(
                '%(count)s projects (X-Total). Discovery also lists internal and public projects: there the token '
                'can only read.', count=projects)])
        elif info.get('projects_listed'):
            facts.append([gettext('Member of'), gettext(
                'more projects than GitLab counts (no X-Total). Discovery also lists internal and public projects: '
                'there the token can only read.')])
        else:
            facts.append([gettext('Member of'), gettext(
                'no project. Discovery still lists internal and public projects: there the token can only read.')])
    if info.get('retry_after') is not None:
        facts.append([gettext('Retry after'), gettext('%(seconds)s s', seconds=info['retry_after'])])
    rate = info.get('rate_limit') or {}
    tstu = info.get('tstu') or {}
    hourly = info.get('hourly') or {}
    jira_rate = info.get('jira_rate') or {}
    if tstu:
        facts.append([gettext('Rate limit'), _tstu_text(tstu)])
    elif jira_rate:
        facts.append([gettext('Rate limit'), _jira_rate_text(jira_rate)])
    elif hourly:
        facts.append([gettext('Rate limit'), _hourly_text(hourly)])
    elif rate.get('remaining') is not None:
        facts.append([gettext('Rate limit'), gettext('%(remaining)s remaining', remaining=rate['remaining'])])
    steps = [step for step in info.get('steps') or () if isinstance(step, dict)]
    detected = info.get('detected') if result.ok and isinstance(info.get('detected'), dict) else None
    if detected is not None:
        facts.extend(_token_facts(detected, now, connection.provider if connection is not None else None))
    if info.get('classic_token') and detected is None:
        facts.append([gettext('Token'), gettext('classic: it grants far more than this needs; a fine-grained token '
                                                'is recommended')])
    if info.get('single_repository'):
        facts.append([gettext('Token sees'), gettext('one repository: repository discovery needs a workspace or '
                                                     'project access token')])
    if info.get('version_warning'):
        facts.append([gettext('Version'), gettext('below 9.0: Atlassian no longer supports it; the connection works')])
    if info.get('cloud_id'):
        facts.append([gettext('Cloud id'), info['cloud_id']])
    if result.ok and info.get('scoped'):
        facts.append([gettext('Token scopes'), gettext('allow the calls of this test: GET /myself and a project read')])
    if info.get('jira_version_warning'):
        facts.append([gettext('Version'), gettext('below 10.3, the oldest release Atlassian still supports: the '
                                                  'connection works')])
    if info.get('context_path_hint'):
        facts.append([gettext('Hint'), gettext("The address may need Jira's context path, as Jira's own Base URL "
                                               "shows it (for example https://host/jira).")])
    if info.get('api_version_header') is False:
        facts.append([gettext('API version'), gettext('this server refused the X-GitHub-Api-Version header; '
                                                      'requests are sent without it')])
    request_id = next((step['request_id'] for step in reversed(steps) if step.get('request_id')), None)
    activity_id = next((step['activity_id'] for step in reversed(steps) if step.get('activity_id')), None)
    if request_id:
        facts.append([gettext('Request id'), f'X-GitHub-Request-Id: {request_id}'])
    elif activity_id:
        facts.append([gettext('Request id'), f'ActivityId: {activity_id}'])
    if result.ok:
        label = gettext('OK')
    elif info.get(connections.ADDRESS_REFUSED):
        label = gettext('Address refused')
    else:
        label = str(ERROR_CLASS_LABELS.get(result.error_class, ERROR_CLASS_LABELS[errors.UNKNOWN]))
    if info.get(connections.ADDRESS_REFUSED):
        message = str(netcheck.reason_text(info[connections.ADDRESS_REFUSED]))
    elif info.get(connections.SECRET_UNREADABLE_INFO):
        # SEC-24: the stored credential does not open with this installation's key; nothing was sent.
        message = secret_unreadable_message()
    else:
        message = '' if result.ok else result.message
    return {
        'ok': bool(result.ok), 'error_class': result.error_class, 'label': label,
        'dot': 'var(--ok)' if result.ok else _status_tone(result.error_class),
        'message': message, 'status': result.status, 'latency_ms': result.latency_ms, 'facts': facts,
        'steps': [_step_payload(step) for step in steps],
        'features': _token_features(connection, detected) if detected is not None else [],
        'warnings': _token_warnings(connection, detected, now) if detected is not None else [],
        # The Polling card's zone and format (the scheduler's zone; INTG-09 part C follow-up), as the card's
        # server-rendered time is.
        'tested_at': _local(tested_at or now).strftime(LOCAL_TIME_FORMAT),
    }


@integration_connections_bp.route('/<int:connection_id>/test', methods=['POST'])
@login_required
@admin_required
def check_connection(connection_id):
    """The Test button: the address check, then the provider's test through the connection's `IntegrationHttp`:
    GitLab's `GET /api/v4/projects?per_page=1&membership=true` (D8); GitHub's steps (`scm/github.py`). A disabled
    connection can be tested too: the administrator asks for this one test. The outcome is recorded on the connection
    and in the audit log (class and status, never the provider's text)."""
    connection = _connection_or_404(connection_id)
    result = connections.run_test(connection)
    now = datetime.now(timezone.utc)
    connections.record_test(connection, result, now)
    log_action('integration_connection_test', target_type=AUDIT_TARGET, target_id=connection.id,
               detail=f"{connection.name}: {'ok' if result.ok else result.error_class}"
                      f"{f' (HTTP {result.status})' if result.status is not None else ''}", commit=False)
    db.session.commit()
    return jsonify(result_payload(result, now, connection))


# -- test before save --------------------------------------------------------------------------------------------------

def _unsaved_test_target(connection):
    """(problems, transient, secret) for the form as posted: the save's own preparation and rules (`_validate` for
    GitLab and GitHub, `connections.validate_<provider>` for the service-saved providers), then an unsaved row with
    the columns the save would write. On an existing connection's form an empty credential field means the stored
    credential, unless "clear" is ticked; the save's rules already refuse a stored credential of another kind or for
    another origin (SEC-082b L2). Nothing is added to the session."""
    values = _posted_values()
    secret = _posted_secret(values)
    clear_secret = request.form.get('clear_secret') == '1'
    if clear_secret and secret:
        clear_secret = False        # a new credential wins over "clear", as on save
    spec = providers.PROVIDERS.get(values['provider'])
    if values['provider'] in SERVICE_SAVED and spec is not None and spec.enabled and spec.name not in FORM_PENDING:
        return connections.unsaved_connection(values, secret, connection=connection, clear_secret=clear_secret)
    problems = _validate(values, secret, clear_secret or None, connection)
    if problems:
        return problems, None, None
    transient = connections.transient_connection(lambda row: _apply_form_values(row, values), connection=connection)
    return [], transient, connections.unsaved_secret(secret, connection, clear_secret)


def _refused_payload(problems, now):
    """The answer to a form the save would refuse: nothing was sent; the save's own sentences, none quoting the
    credential. The same keys as `result_payload`, so the script draws it the same way."""
    return {'ok': False, 'error_class': None, 'label': gettext('Not tested'), 'dot': 'var(--sev-high)',
            'message': '', 'problems': [str(problem) for problem in problems], 'status': None, 'latency_ms': None,
            'facts': [], 'steps': [], 'features': [], 'warnings': [],
            'tested_at': _local(now).strftime(LOCAL_TIME_FORMAT)}


@integration_connections_bp.route('/test-unsaved', methods=['POST'])
@integration_connections_bp.route('/<int:connection_id>/test-unsaved', methods=['POST'])
@login_required
@admin_required
def check_unsaved_connection(connection_id=None):
    """Test before save: the form's values, as posted, tested exactly as the saved connection's Test button tests
    (`connections.run_test`: the address check with DNS, then the provider's own test), without saving anything. The
    same role as saving (admin), a form POST under CSRF, the save's validation first (a refused form sends nothing and
    answers 400 with the save's sentences). Nothing is written but the audit row (`integration_connection_test_unsaved`,
    class and status only); the connection's last test is not recorded, since the tested values are not the saved
    ones. The answer is `result_payload`'s, which never carries the credential or a provider's body; an unexpected
    failure is logged by class and reference only, because the request holds a credential."""
    connection =_connection_or_404(connection_id) if connection_id is not None else None
    now = datetime.now(timezone.utc)
    transient = None
    try:
        problems, transient, secret = _unsaved_test_target(connection)
        if problems:
            return jsonify(_refused_payload(problems, now)), 400
        result = connections.run_test(transient, secret=secret)
        payload = result_payload(result, now, transient)
    except SecretUnreadable:
        # SEC-24: the form left the credential field empty, so the test would send the stored one, and that does not
        # open with this installation's key: nothing is sent, and the sentence says why.
        db.session.rollback()
        result = connections.unreadable_result()
        log_action('integration_connection_test_unsaved', target_type=AUDIT_TARGET,
                   target_id=connection.id if connection is not None else None,
                   detail=f"{connection.name if connection is not None else 'new connection'}, not saved: "
                          f'{result.error_class} (stored credential cannot be read)',
                   actor=human_actor(current_user))
        return jsonify(result_payload(result, now, connection))
    except Exception as exc:
        db.session.rollback()
        return internal_error_response_class_only('INTEGRATION_CONNECTION_TEST_UNSAVED', exc, 'the connection test')
    finally:
        if transient is not None:
            connections.forget_unsaved(transient)       # INTG-TBS-F1: no token outlives an add form's test
    log_action('integration_connection_test_unsaved', target_type=AUDIT_TARGET,
               target_id=connection.id if connection is not None else None,
               detail=f"{transient.name} ({transient.host}), not saved: {'ok' if result.ok else result.error_class}"
                      f"{f' (HTTP {result.status})' if result.status is not None else ''}",
               actor=human_actor(current_user))
    return jsonify(payload)
