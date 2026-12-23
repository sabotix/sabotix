"""services/integrations/connections.py -- which connection serves a host, and the bridge to the legacy settings
(INTG-03 part B, §3.3 and §3.4).

A connection is either a saved row (`models.native.NativeIntegrationConnection`, Integrations › Connections) or a virtual
one the bridge builds from the legacy settings (O6): `GITLAB_URL` + `GITLAB_API_TOKEN`, `GITHUB_API_TOKEN`,
`JIRA_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN`, `AZURE_DEVOPS_TOKEN`. A virtual connection is not built for a host a saved
row already has: the row replaces the legacy settings for that host, and the settings page says so next to them
(`legacy_shadowed_keys`). Nothing is copied: a credential lives in one place only (D3).

The credential of a saved row is the write-only setting `INTEGRATION_CONNECTION_<id>_SECRET` (`secret_key_for`):
`secret_of` reads it, the page writes and clears it, nothing renders it. A virtual connection's credential is its
legacy setting.

Since part C2 the GitLab paths (issue sync, AI review, manual scan, Renovate, discovery) go through connections:
`select` picks the one a call without a connection of its own uses (the legacy `GITLAB_URL` host's, else the only
one), `by_host`/`for_uri` the one a repository address names, `secret_of` its credential and `http_for` its client;
`services.gitlab_service.GitLabService` and `services.issue_tracker.registry` build on them. Offline first: with no
saved row and no legacy setting there is no connection, and no GitLab call is made.

INTG-07 part A: an Azure DevOps connection is saved through `save_azure_devops` (`validate_azure_devops` holds every
rule, so the form of part A2 and any other caller refuse the same things): one Services organization per installation
and one Server collection per host (K19 a), Entra on Services only, the legacy `{org}.visualstudio.com` address stored
as `dev.azure.com/{org}` and found again through the connection's alias. Since INTG-05 part D a saved Azure DevOps
connection can take Azure Boards work items (Issues on); one on `dev.azure.com` with Issues on replaces the virtual
`AZURE_DEVOPS_TOKEN` connection as GitLab's and GitHub's do, and one with Issues off leaves it in place (`_replaces`).
The links opened before keep the legacy token (`connection_id` NULL), and the list keeps the replaced row while they
exist (`legacy_kept`).

INTG-08 part A: a Bitbucket connection is saved through `save_bitbucket` (`validate_bitbucket` holds every rule): one
Cloud workspace per installation (the `bitbucket.org` host, K26 a), one Data Center installation per host, the
credential kind by edition (K27 a), SCM only. Bitbucket has no legacy setting, so no virtual connection.

INTG-06 part B: a Jira connection is saved through `save_jira` (`validate_jira` holds every rule): Jira Cloud with the
account's e-mail and an API token, or Jira Data Center (`self_hosted`, the address with its context path) with a
personal access token (K21 a); issues only; one connection per host. The legacy `JIRA_URL` connection keeps its v3
address and the Cloud dialect whatever its host: its links were opened that way.

INTG-06 part C: a Jira Cloud connection can use a scoped API token or a service account's token (`token_scope` on the
form, `gateway`). Those tokens are only accepted by Atlassian's API gateway, so the save reads the site's cloud id
(`cloud_id_of`: one GET at `<site>/_edge/tenant_info` through `IntegrationHttp`) and stores
`https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3` in `api_url` (no new column; `providers.jira_gateway_cloud_id`
reads it back). The web address stays the site, for browse links.
"""
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import urlsplit

from services.integrations import errors, netcheck, providers
from services.integrations.errors import IntegrationResult
from services.integrations.providers import (AUTH_AUTO, AUTH_BASIC_EMAIL_TOKEN, AUTH_BASIC_PAT, AUTH_BEARER,
                                             AUTH_BITBUCKET_ACCESS_TOKEN, AUTH_BITBUCKET_API_TOKEN,
                                             AUTH_BITBUCKET_HTTP_TOKEN, AUTH_ENTRA_CERTIFICATE, AUTH_ENTRA_SECRET,
                                             AUTH_PAT, CLOUD, JIRA_CLOUD_API_PATH, SELF_HOSTED)
from services.integrations.urls import normalise_host, try_repository_ref

logger = logging.getLogger(__name__)

#: The setting a saved connection's credential is stored under (SET-04: `setting_key_policy.OWN_EDITOR`).
SECRET_KEY_TEMPLATE = 'INTEGRATION_CONNECTION_{}_SECRET'

#: The legacy settings each provider's virtual connection is read from, in the settings page's order.
LEGACY_SETTING_KEYS = {
    'gitlab': ('GITLAB_URL', 'GITLAB_API_TOKEN'),
    'github': ('GITHUB_API_TOKEN',),
    'jira': ('JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN'),
    'azure_devops': ('AZURE_DEVOPS_TOKEN',),
}

GITHUB_HOSTS = ('github.com', 'www.github.com')
AZURE_DEVOPS_HOST = providers.AZURE_DEVOPS_SERVICES_HOST


def secret_key_for(connection_id):
    return SECRET_KEY_TEMPLATE.format(int(connection_id))


@dataclass(frozen=True)
class VirtualConnection:
    """A connection the bridge reads from the legacy settings. Shaped like a saved row where the page and the HTTP
    layer read one; `secret_key` is the legacy setting that holds its credential, never the credential itself."""

    provider: str
    edition: str
    web_url: str
    api_url: str
    host: str
    hosts: tuple
    auth_kind: str
    secret_key: str
    settings_keys: tuple
    scm_enabled: bool
    issues_enabled: bool
    username: str | None = None
    enabled: bool = True
    legacy: bool = True
    id: None = None
    ca_bundle_pem: None = None
    last_ok_at: None = None
    last_error_at: None = None
    last_error_class: None = None
    last_error: None = None
    secret_setting_key: None = field(default=None, repr=False)
    # INTG-09 part A1: the poll reads a virtual connection too (its links are the ones without a saved connection).
    # It has no columns: polling is on, and its budget and pause live in the shared cache
    # (`tracker_poll_service`); its summary goes to the log only.
    poll_enabled: bool = True
    poll_cursor_at: None = None
    poll_paused_until: None = None
    poll_last_at: None = None
    poll_hour_started_at: None = None
    poll_hour_requests: int = 0

    @property
    def name(self):
        return providers.label_of(self.provider)

    @property
    def key(self):
        return f'legacy:{self.provider}'

    @property
    def effective_api_url(self):
        return self.api_url


# -- reading the settings ---------------------------------------------------------------------------------------------

def _settings(settings):
    if settings is not None:
        return settings
    from services.settings_service import SettingsService
    return SettingsService()


def _text(value):
    """A setting's value as stripped text; '' for None and for anything that is not text (a test's mock)."""
    return value.strip() if isinstance(value, str) else ''


def _host_of(url):
    try:
        return normalise_host(urlsplit(url).hostname)
    except ValueError:
        return ''


def _origin_of(url):
    """(scheme, host, port) of an address, the port filled in from the scheme; None when it cannot be read."""
    try:
        parts = urlsplit(str(url or '').strip())
        host, port = normalise_host(parts.hostname), parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not host or scheme not in ('http', 'https'):
        return None
    return scheme, host, port or (443 if scheme == 'https' else 80)


def origin_changed(connection, web_url, api_url='', *, api=True):
    """Whether the address an edit posts reaches another origin (scheme, host or port) than the stored connection's
    (SEC-082b L2): the stored credential is then not kept, because the next Test or background call would send it to
    the new address. A path alone is not a change. An empty API address is the web address's origin (the provider's
    own rule); `api=False` leaves the API address out (Jira and Azure DevOps derive it from the web address). An
    address that cannot be read is left to its own refusal: this answers False."""
    new_web = _origin_of(web_url)
    if new_web is None:
        return False
    old_web = _origin_of(getattr(connection, 'web_url', None))
    if old_web != new_web:
        return True
    if not api:
        return False
    new_api = _origin_of(api_url) if str(api_url or '').strip() else new_web
    old_api = _origin_of(getattr(connection, 'api_url', None)) if getattr(connection, 'api_url', None) else old_web
    return new_api is not None and old_api != new_api


def origin_changed_problem():
    """The sentence an edit gets when `origin_changed` and no new credential was typed."""
    from flask_babel import gettext
    return gettext('Enter the credential again: the address changed, and the stored credential is not sent to '
                   'another address.')


def legacy_gitlab_url(settings=None):
    """The legacy GitLab address: the `GITLAB_URL` setting, else the environment variable (SettingsService falls back
    to it when there is no row; `app.config['GITLAB_URL']` holds it when the row is there but empty), without a
    trailing slash; '' when neither is set. There is no built-in default any more (U2, and part C2 removed
    `GitLabService`'s own `https://gitlab.com`)."""
    url = _text(_settings(settings).get('GITLAB_URL'))
    if not url:
        from flask import current_app, has_app_context
        if has_app_context():
            url = _text(current_app.config.get('GITLAB_URL'))
    return url.rstrip('/')


def legacy_gitlab_host(settings=None):
    """The host of the legacy GitLab address, read the way the host checks always read it (an address without a
    scheme still names its host); None when there is no address."""
    url = legacy_gitlab_url(settings)
    if not url:
        return None
    return _host_of(url if '//' in url else f'https://{url}') or None


def legacy_gitlab_connection(url):
    """The virtual GitLab connection for a legacy address (the setting's, or one typed on the
    convert form before it is saved), or None when the address has no host. Its credential is `GITLAB_API_TOKEN`, sent the way
    `GitLabService` sends it (`auto`: the header follows the token's form)."""
    url = _text(url).rstrip('/')
    host = _host_of(url) if url else ''
    if not host:
        return None
    return VirtualConnection(
        provider='gitlab', edition=CLOUD if host == 'gitlab.com' else SELF_HOSTED, web_url=url,
        api_url=f'{url}/api/v4', host=host, hosts=(host,), auth_kind=AUTH_AUTO, secret_key='GITLAB_API_TOKEN',
        settings_keys=LEGACY_SETTING_KEYS['gitlab'], scm_enabled=True, issues_enabled=True)


def _legacy_secret_present(settings, key):
    """Whether the legacy credential `key` is there, for the virtual connection that exists only while it is
    (GitHub's and Azure DevOps'): set, or (SEC-24) stored and not readable now. A token that cannot be opened is still
    the token the older issue links were opened with: its virtual connection stays (its calls answer "no credential"
    until the token can be read or is entered again), so the Legacy settings card keeps saying what replaced it and
    who still reads it, and offers no Clear for a token older issues need. One read (`get_secret`); a settings object
    that is not the application's service (a test's own) is asked through `get`, as before."""
    from services.secret_seal import SecretUnreadable
    from services.settings_service import SettingsService
    service = _settings(settings)
    if not isinstance(service, SettingsService):
        return bool(_text(service.get(key)))
    try:
        return bool(_text(service.get_secret(key)))
    except SecretUnreadable:
        return True


def legacy_github_connection(settings=None):
    """The virtual GitHub connection of the legacy `GITHUB_API_TOKEN` (github.com, its API at `api.github.com`, the
    token sent as a Bearer token), or None when the setting is empty. Issues only: GitHub's SCM side is its saved
    connections' (INTG-04), and the advisory lookup keeps its own use of the token.

    INTG-05 part B: the issue links that name no saved connection (`issue_link.connection_id` NULL, every GitHub
    issue opened before part B) go through this one, whether or not a saved connection took the `github.com` host:
    they were opened with this token, and a saved connection with Issues off must not take them over."""
    if not _legacy_secret_present(settings, 'GITHUB_API_TOKEN'):
        return None
    return VirtualConnection(
        provider='github', edition=CLOUD, web_url='https://github.com', api_url='https://api.github.com',
        host=GITHUB_HOSTS[0], hosts=GITHUB_HOSTS, auth_kind=AUTH_BEARER, secret_key='GITHUB_API_TOKEN',
        settings_keys=LEGACY_SETTING_KEYS['github'], scm_enabled=False, issues_enabled=True)


def legacy_jira_connection(settings=None):
    """The virtual Jira connection of the legacy `JIRA_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN` settings, or None when
    `JIRA_URL` has no host. Its API address carries the version (C-2: `<JIRA_URL>/rest/api/3`, as a saved Jira Cloud
    connection's does), so the adapter's paths are version-less and its requests go to the same addresses as before.

    INTG-05 part C: the issue links that name no saved connection (every Jira issue opened before part C) go through
    this one, whether or not a saved connection took the host, as GitHub's legacy links do."""
    settings = _settings(settings)
    jira_url = _text(settings.get('JIRA_URL')).rstrip('/')
    jira_host = _host_of(jira_url) if jira_url else ''
    if not jira_host:
        return None
    return VirtualConnection(
        provider='jira', edition=CLOUD if jira_host.endswith('.atlassian.net') else SELF_HOSTED,
        web_url=jira_url, api_url=f'{jira_url}{JIRA_CLOUD_API_PATH}', host=jira_host, hosts=(jira_host,),
        auth_kind=AUTH_BASIC_EMAIL_TOKEN, secret_key='JIRA_API_TOKEN', settings_keys=LEGACY_SETTING_KEYS['jira'],
        username=_text(settings.get('JIRA_EMAIL')) or None, scm_enabled=False, issues_enabled=True)


#: An Azure DevOps organization name as the conversion accepts it (letters, digits and hyphens, at most 50): anything
#: else a ref or an address yields is not an organization (a bare ref that is a project name with a space, say).
_ADO_ORGANIZATION = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,49}$')


def _ado_organization_of_address(url):
    """The organization an Azure DevOps work item address names: `dev.azure.com/<org>/...` or `<org>.visualstudio.com`;
    '' for anything else."""
    try:
        parts = urlsplit(_text(url))
        host = (parts.hostname or '').lower()
    except ValueError:
        return ''
    if host == AZURE_DEVOPS_HOST:
        return parts.path.strip('/').split('/', 1)[0]
    suffix = providers.AZURE_DEVOPS_LEGACY_SUFFIX
    if host.endswith(suffix) and '.' not in host[:-len(suffix)]:
        return host[:-len(suffix)]
    return ''


def legacy_azure_devops_organizations():
    """The Azure DevOps organizations the legacy `AZURE_DEVOPS_TOKEN` is used with, sorted, one spelling each (names
    compare without case; the spelling that sorts first is kept, so the answer does not depend on row order). The
    token names none, and the old organization setting is gone (INTG-01-F1), so they come from where the legacy adapter
    takes them: the first segment of the `org/project` ref of each issue link that names no connection (a bare ref
    is both, as the adapter reads it), the same of each Azure DevOps project mapping, and, for a link with no ref,
    the organization in its address. "Convert to a connection" is offered only when this is exactly one (a Services
    connection serves one organization)."""
    from models import IssueLink, db
    from models.dashboard import ProjectMapping
    found = {}

    def add(name):
        name = _text(name)
        if _ADO_ORGANIZATION.match(name):
            key = name.casefold()
            found[key] = min(name, found.get(key, name))

    links = (db.session.query(IssueLink.tracker_project_ref, IssueLink.issue_url)
             .filter(IssueLink.tracker_type == 'azure_devops', IssueLink.connection_id.is_(None)).distinct().all())
    for ref, url in links:
        ref = _text(ref).strip('/')
        add(ref.split('/', 1)[0] if ref else _ado_organization_of_address(url))
    mappings = (db.session.query(ProjectMapping.project_ref, ProjectMapping.gitlab_path)
                .filter(ProjectMapping.tracker_type == 'azure_devops').all())
    for ref, path in mappings:
        ref = _text(ref or path).strip('/')
        add(ref.split('/', 1)[0])
    return sorted(found.values(), key=str.casefold)


def _legacy_candidates(settings):
    """Every virtual connection the legacy settings describe, before a saved row takes its host away."""
    settings = _settings(settings)
    found = []

    gitlab = legacy_gitlab_connection(legacy_gitlab_url(settings))
    if gitlab is not None:
        found.append(gitlab)

    github = legacy_github_connection(settings)
    if github is not None:
        found.append(github)

    jira = legacy_jira_connection(settings)
    if jira is not None:
        found.append(jira)

    if _legacy_secret_present(settings, 'AZURE_DEVOPS_TOKEN'):
        found.append(VirtualConnection(
            provider='azure_devops', edition=CLOUD, web_url=f'https://{AZURE_DEVOPS_HOST}',
            api_url=f'https://{AZURE_DEVOPS_HOST}', host=AZURE_DEVOPS_HOST, hosts=(AZURE_DEVOPS_HOST,),
            # INTG-07: a PAT is Basic with an empty user name (it was `bearer`, which nothing read). The Boards adapter
            # still sends the legacy token itself, through urllib (INTG-05 part D kept that path for the old links).
            auth_kind=AUTH_BASIC_PAT, secret_key='AZURE_DEVOPS_TOKEN',
            settings_keys=LEGACY_SETTING_KEYS['azure_devops'], scm_enabled=False, issues_enabled=True))
    return found


# -- saved rows --------------------------------------------------------------------------------------------------------

# A page that asks "which connections are saved" from six helpers (the finding page: repository host, issue targets,
# the bindable-connection check, the create-issue capability) reads the table once. The memo exists only inside a view
# wrapped in `reads_connections_once` (a GET page that never saves a connection), and any flush that touches a
# connection row empties it, so no caller can see a list older than its own writes.
_CONNECTIONS_MEMO_ATTR = '_saved_connections_request_memo'


def _connections_memo():
    from flask import g, has_request_context
    if not has_request_context():
        return None
    return getattr(g, _CONNECTIONS_MEMO_ATTR, None)


def reads_connections_once(view):
    """Decorator for a read-only view: `saved_connections()` queries once for the whole request."""
    from functools import wraps

    @wraps(view)
    def wrapper(*args, **kwargs):
        from flask import g, has_request_context
        if not has_request_context() or getattr(g, _CONNECTIONS_MEMO_ATTR, None) is not None:
            return view(*args, **kwargs)
        setattr(g, _CONNECTIONS_MEMO_ATTR, {})
        try:
            return view(*args, **kwargs)
        finally:
            g.pop(_CONNECTIONS_MEMO_ATTR, None)
    return wrapper


def _register_connections_memo_reset():
    from itertools import chain
    from sqlalchemy import event
    from sqlalchemy.orm import Session

    @event.listens_for(Session, 'after_flush')
    def _forget_connections_on_flush(session, flush_context):
        memo = _connections_memo()
        if not memo:
            return
        from models.native import NativeIntegrationConnection
        if any(isinstance(obj, NativeIntegrationConnection)
               for obj in chain(session.new, session.dirty, session.deleted)):
            memo.clear()


_register_connections_memo_reset()


def saved_connections():
    """Every saved connection, by name."""
    memo = _connections_memo()
    if memo is not None and 'rows' in memo:
        return list(memo['rows'])
    from models import db
    from models.native import NativeIntegrationConnection
    rows = (db.session.query(NativeIntegrationConnection)
            .order_by(NativeIntegrationConnection.name, NativeIntegrationConnection.id).all())
    if memo is not None:
        memo['rows'] = rows
    return list(rows)


def _replaces(row, virtual):
    """Whether the saved `row` on one of `virtual`'s hosts replaces it. It does, except an Azure DevOps connection with
    Issues off (INTG-07): the virtual `AZURE_DEVOPS_TOKEN` connection only ever served Boards, so a saved connection
    replaces it once it serves work items itself (INTG-05 part D), as GitLab's and GitHub's do."""
    if virtual.provider == 'azure_devops' and not row.issues_enabled:
        return False
    return True


def legacy_virtual_connections(settings=None, saved=None):
    """The bridge (O6): the virtual connections whose hosts no saved row has (that replaces them: `_replaces`)."""
    saved = saved_connections() if saved is None else saved
    return [virtual for virtual in _legacy_candidates(settings)
            if not any(row.host in virtual.hosts and _replaces(row, virtual) for row in saved)]


def legacy_shadowed(settings=None, saved=None):
    """[(virtual connection, the saved row that replaced it)]: legacy settings no longer used for their host."""
    saved = saved_connections() if saved is None else saved
    pairs = []
    for virtual in _legacy_candidates(settings):
        row = next((row for host in virtual.hosts for row in saved
                    if row.host == host and _replaces(row, virtual)), None)
        if row is not None:
            pairs.append((virtual, row))
    return pairs


def legacy_shadowed_keys(settings=None, saved=None):
    """{legacy setting key: the saved row that replaced it}, for the "Replaced" state of the Legacy settings card (U3 a)."""
    return {key: row for virtual, row in legacy_shadowed(settings, saved) for key in virtual.settings_keys}


#: The setting an older issue of each tracker type actually reads once a saved connection has taken its host, which is
#: where the Settings page says the setting must stay. GitLab is the address (`select` finds the legacy host from
#: `GITLAB_URL`; the token is the saved connection's own), the others are the credential the legacy transport sends.
LEGACY_KEPT_NOTE_KEY = {'gitlab': 'GITLAB_URL', 'github': 'GITHUB_API_TOKEN', 'jira': 'JIRA_API_TOKEN',
                        'azure_devops': 'AZURE_DEVOPS_TOKEN'}


def legacy_link_counts():
    """{tracker type: issue links that name no saved connection}, in one grouped query: the links that keep going
    through the legacy settings (INTG-03: NULL `connection_id` is the legacy rule).

    Closed links count, on purpose (INTG-SCM-TAB-RETIRE-01 part C): the tracker of a closed link is read again when its
    finding becomes active (`issue_sync_service.sync_single_finding` `needs_reopen`, the drift sweep's `wants_reopen`
    that stages it, the delivery job that makes it) and the tracker poll reads the links closed in the last
    `CLOSED_POLL_DAYS`; all of them go through `select`, which for GitLab looks the host up from `GITLAB_URL`."""
    from sqlalchemy import func
    from models import IssueLink, db
    rows = (db.session.query(IssueLink.tracker_type, func.count(IssueLink.id))
            .filter(IssueLink.connection_id.is_(None)).group_by(IssueLink.tracker_type).all())
    return {tracker_type: count for tracker_type, count in rows}


def legacy_kept(settings=None, saved=None, counts=None):
    """[(virtual connection, the saved row that replaced it, number of older issues)]: the replaced legacy settings
    that issue links with `connection_id` NULL still use. Without such a link a replaced row is not listed. `counts`
    is `{tracker type: n}` when the caller already has it (the list page's own grouped query); otherwise it is read,
    and only when something was replaced at all."""
    pairs = legacy_shadowed(settings, saved)
    if not pairs:
        return []
    if counts is None:
        counts = legacy_link_counts()
    return [(virtual, row, counts[virtual.provider]) for virtual, row in pairs if counts.get(virtual.provider)]


def legacy_kept_keys(settings=None, saved=None):
    """{setting key: (number of older issues, the saved row)} for the Legacy settings card's "still in use" notes."""
    return {LEGACY_KEPT_NOTE_KEY[virtual.provider]: (count, row)
            for virtual, row, count in legacy_kept(settings, saved) if virtual.provider in LEGACY_KEPT_NOTE_KEY}


#: The legacy settings that hold a credential (the settings page masks them: `routes/config.SECRET_SETTING_KEYS`, which
#: a test keeps in step with this). The others are plain text an administrator typed.
LEGACY_SECRET_KEYS = frozenset({'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN'})

#: What a legacy setting is, as the Legacy settings card says it (INTG-SCM-TAB-RETIRE-01 part B).
LEGACY_REPLACED = 'replaced'            # a saved connection took the host the setting served
LEGACY_NOT_REPLACED = 'not_replaced'    # its virtual connection is still on the list (Convert to a connection)
LEGACY_SERVES_BOARDS = 'serves_boards'  # AZURE_DEVOPS_TOKEN beside an Azure DevOps connection with Issues off (INTG-07)
LEGACY_STANDS_ALONE = 'stands_alone'    # no address of its own: no virtual connection is built from it

#: Why the card offers no Clear button for a key, or that it does.
CLEAR_ALLOWED = 'allowed'
CLEAR_KEPT = 'kept'                     # older issues still read it
CLEAR_NO_CONNECTION = 'no_connection'   # GITLAB_URL while no saved GitLab connection serves its host (owner Q4 a)
CLEAR_MAPPINGS = 'mappings'            # GITLAB_URL while a project mapping still waits to be converted (it needs the host)
CLEAR_ENVIRONMENT = 'environment'       # the deployment sets it: there is nothing in the database to clear


def _unconverted_mapping_count():
    from services.issue_binding_service import unconverted_gitlab_mappings
    return len(unconverted_gitlab_mappings())


def legacy_setting_rows(settings=None, saved=None, counts=None):
    """One row per legacy setting that has a value, for the Legacy settings card: `{key, provider, secret, value,
    source, state, replaced_by, kept, offer}`. `source` is 'database' (a `system_setting` row with text) or
    'environment' (no row, or `GITLAB_URL`'s environment fallback). `value` is the text of a plain setting stored in
    the database and None for a secret and for anything the environment sets (a deployment's value is not the page's
    to print). `state` is a `LEGACY_*` constant, `replaced_by` the saved row of `LEGACY_REPLACED`, `kept` the number
    of older issues that still read the key (`legacy_kept`), `offer` a `CLEAR_*` constant. Empty when no legacy
    setting has a value. `counts` is `{tracker type: n}` when the caller already ran the grouped issue-link query."""
    from models import SystemSetting, db
    keys = [key for provider_keys in LEGACY_SETTING_KEYS.values() for key in provider_keys]
    stored = {row.key: row for row in db.session.query(SystemSetting).filter(SystemSetting.key.in_(keys)).all()}
    present = {}
    for key in keys:
        row = stored.get(key)
        if row is not None and _text(row.value):
            present[key] = 'database'
        elif (row is None and _text(os.environ.get(key))) or (key == 'GITLAB_URL' and legacy_gitlab_url(settings)):
            present[key] = 'environment'
    if not present:
        return []

    saved = saved_connections() if saved is None else saved
    shadowed = legacy_shadowed_keys(settings, saved)
    kept = {LEGACY_KEPT_NOTE_KEY[virtual.provider]: count
            for virtual, _replacement, count in legacy_kept(settings, saved, counts)
            if virtual.provider in LEGACY_KEPT_NOTE_KEY}
    virtual_providers = {virtual.provider for virtual in legacy_virtual_connections(settings, saved)}
    boards_only = any(row.provider == 'azure_devops' and row.host == AZURE_DEVOPS_HOST and not row.issues_enabled
                      for row in saved)
    rows = []
    for provider, provider_keys in LEGACY_SETTING_KEYS.items():
        for key in provider_keys:
            if key not in present:
                continue
            source, secret = present[key], key in LEGACY_SECRET_KEYS
            mappings = 0
            replaced_by = shadowed.get(key)
            if replaced_by is not None:
                state = LEGACY_REPLACED
            elif key == 'AZURE_DEVOPS_TOKEN' and boards_only:
                state = LEGACY_SERVES_BOARDS
            elif provider in virtual_providers:
                state = LEGACY_NOT_REPLACED
            else:
                state = LEGACY_STANDS_ALONE
            if source == 'environment':
                offer = CLEAR_ENVIRONMENT
            elif kept.get(key):
                offer = CLEAR_KEPT
            elif key == 'GITLAB_URL' and not (replaced_by is not None and replaced_by.provider == 'gitlab'
                                              and usable(replaced_by)):
                offer = CLEAR_NO_CONNECTION
            elif key == 'GITLAB_URL' and (mappings := _unconverted_mapping_count()):
                # The address is how a legacy `project_mapping` finds the connection it converts to; every other
                # reader falls back to the one saved GitLab connection (`GitLabService.connection`, `select`).
                offer = CLEAR_MAPPINGS
            else:
                offer = CLEAR_ALLOWED
            rows.append({'key': key, 'provider': provider, 'secret': secret, 'source': source,
                         'value': _plain_text(key, stored[key].value) if source == 'database' and not secret else None,
                         'state': state, 'replaced_by': replaced_by, 'kept': kept.get(key, 0), 'mappings': mappings,
                         'offer': offer})
    return rows


def legacy_clear_refusal(key, settings=None, saved=None):
    """None when the Legacy settings card may clear `key` now, else why not: 'unknown' (not a legacy setting),
    'nothing' (it has no value), or a `CLEAR_*` constant other than `CLEAR_ALLOWED`. The route asks this again on every
    POST, so a stale page cannot clear what the card would have refused."""
    if not any(key in provider_keys for provider_keys in LEGACY_SETTING_KEYS.values()):
        return 'unknown'
    row = next((row for row in legacy_setting_rows(settings, saved) if row['key'] == key), None)
    if row is None:
        return 'nothing'
    return None if row['offer'] == CLEAR_ALLOWED else row['offer']


def all_connections(settings=None):
    """Saved rows first (by name), then the bridge's virtual connections."""
    saved = saved_connections()
    return saved + legacy_virtual_connections(settings, saved)


def by_host(host, settings=None):
    """The connection for `host`: a saved row (enabled or not: a disabled one is found and refused for that reason)
    before a virtual one. None when no connection has the host."""
    host = normalise_host(host)
    if not host:
        return None
    from models import db
    from models.native import NativeIntegrationConnection
    row = db.session.query(NativeIntegrationConnection).filter_by(host=host).first()
    if row is not None:
        return row
    # INTG-04: an alias host (`www.github.com`) belongs to the connection of its main host (`github.com`).
    main = next((main for main, aliases in providers.HOST_ALIASES.items() if host in aliases), None)
    row = db.session.query(NativeIntegrationConnection).filter_by(host=main).first() if main else None
    if row is not None:
        return row
    # INTG-07 (D3): `{org}.visualstudio.com` belongs to the Services connection of `{org}`, and to no other.
    if host.endswith(providers.AZURE_DEVOPS_LEGACY_SUFFIX):
        row = db.session.query(NativeIntegrationConnection).filter_by(
            host=providers.AZURE_DEVOPS_SERVICES_HOST, provider='azure_devops').first()
        if row is not None and host in providers.host_aliases_for(row):
            return row
    return next((virtual for virtual in _legacy_candidates(settings) if host in virtual.hosts), None)


#: MS-PUBLIC-01 (owner decision AK1 a, 2026-12-21): the hosts whose public repositories a scan may read and clone without
#: a credential, and only those. A constant, never a setting: a person writes a path under one of these hosts, never a
#: host. Host -> (provider, web address, API address, the main host the aliases belong to).
PUBLIC_SCAN_HOSTS = {
    'github.com': ('github', 'https://github.com', 'https://api.github.com', 'github.com'),
    'www.github.com': ('github', 'https://github.com', 'https://api.github.com', 'github.com'),
    'gitlab.com': ('gitlab', 'https://gitlab.com', 'https://gitlab.com/api/v4', 'gitlab.com'),
}


@dataclass(frozen=True)
class PublicScanConnection(VirtualConnection):
    """MS-PUBLIC-01: the anonymous connection of a public repository on a `PUBLIC_SCAN_HOSTS` host. It has no credential
    and no setting behind it (`secret_key` is empty, `auth_kind` is `none`), and it is not legacy, so `secret_of` reads
    nothing for it. Only `public_scan_connection` makes one; `by_host`, `for_uri`, `select`, `enabled` and
    `all_connections` never return one, so the issue bridge, AI review, discovery, the webhook scan trigger, the DAST
    routing sources and the repository address authority (SEC-14) never see it."""

    legacy: bool = False
    public: bool = True

    @property
    def key(self):
        # Its own pacing and cool-down key: a rate limit on tokenless reads never holds the legacy or a saved connection.
        return f'public:{self.host}'


def public_scan_host(host):
    """Whether `host` is one of `PUBLIC_SCAN_HOSTS` (after normalisation)."""
    return normalise_host(host) in PUBLIC_SCAN_HOSTS


def public_scan_connection(host):
    """The anonymous connection of `host` when it is one of `PUBLIC_SCAN_HOSTS`, else None. Reads no setting and no
    row: whether the host may be scanned this way (the switch, no saved connection) is the caller's decision
    (`manual_scan_service.resolve_scm_target(..., allow_public=True)`)."""
    host = normalise_host(host)
    entry = PUBLIC_SCAN_HOSTS.get(host)
    if entry is None:
        return None
    provider, web_url, api_url, main = entry
    hosts = tuple(name for name, value in PUBLIC_SCAN_HOSTS.items() if value[3] == main)
    return PublicScanConnection(
        provider=provider, edition=CLOUD, web_url=web_url, api_url=api_url, host=main, hosts=hosts,
        auth_kind=providers.AUTH_NONE, secret_key='', settings_keys=(), scm_enabled=True, issues_enabled=False)


def public_scan_address_check(connection, *, resolver=None):
    """`netcheck.check_host` on the anonymous connection's API host and port 443, before any request: a name that
    resolves to a loopback, link-local or metadata address is refused (the address checks every connection passes)."""
    api_host = urlsplit(connection.effective_api_url).hostname or ''
    return netcheck.check_host(api_host, 443, resolver=resolver)


def public_scan_http(connection):
    """The anonymous connection's `IntegrationHttp`: https only, no redirect followed, bounded reads, no retry, and
    no credential at all (`secret=None`, `auth_kind` none; no setting is read). ValueError for anything that is not a
    `PublicScanConnection`."""
    from services.integrations.http import IntegrationHttp
    if not isinstance(connection, PublicScanConnection) or connection.auth_kind != providers.AUTH_NONE:
        raise ValueError('only an anonymous public scan connection reads without a credential')
    view = SimpleNamespace(provider=connection.provider, id=None, api_url=connection.effective_api_url,
                           auth_kind=providers.AUTH_NONE, ca_bundle_pem=None, legacy=False, username=None,
                           unsaved_key=connection.key)
    return IntegrationHttp(view, secret=None, retries=0)


def saved_by_host(host):
    """The saved connection for `host` (enabled or not), or None. No settings are read."""
    host = normalise_host(host)
    if not host:
        return None
    from models import db
    from models.native import NativeIntegrationConnection
    return db.session.query(NativeIntegrationConnection).filter_by(host=host).first()


def usable(connection, capability=None):
    """Whether calls may go through `connection` for `capability` ('scm', 'issues' or None)."""
    if connection is None or not connection.enabled:
        return False
    if capability == 'scm':
        return bool(connection.scm_enabled)
    if capability == 'issues':
        return bool(connection.issues_enabled)
    return True


def same_connection(a, b):
    """Whether `a` and `b` are the same connection: the same saved row, or the virtual connection of one host."""
    if a is None or b is None:
        return False
    if a.legacy or b.legacy:
        return bool(a.legacy and b.legacy and a.provider == b.provider and a.host == b.host)
    return a.id is not None and a.id == b.id


#: Why `select` found no connection: nothing is configured, the one that would serve is switched off, or more than
#: one could serve and none is the legacy settings' (`ambiguous`; only links from before migration 203 can be).
SELECT_NOT_CONFIGURED = 'not_configured'
SELECT_DISABLED = 'disabled'
SELECT_AMBIGUOUS = 'ambiguous'


def select(provider, capability, settings=None):
    """(connection, None) for the one connection of `provider` a call without a connection of its own goes through,
    or (None, reason). The legacy settings name it when they have an address: the connection on that host (the
    saved one that took the host, else the virtual one), since everything made before connections existed was made
    there. Without a legacy address, the one usable connection of `provider`; with several, none (`ambiguous`):
    picking one would write to an instance nobody chose."""
    if provider == 'gitlab':
        host = legacy_gitlab_host(settings)
        if host:
            connection = by_host(host, settings)
            if connection is not None and connection.provider == provider:
                return (connection, None) if usable(connection, capability) else (None, SELECT_DISABLED)
    candidates = enabled(capability, provider=provider, settings=settings)
    if len(candidates) == 1:
        return candidates[0], None
    return None, (SELECT_AMBIGUOUS if candidates else SELECT_NOT_CONFIGURED)


def for_uri(uri, settings=None):
    """(connection, repository path) for a repository address, or None (unreadable address, or no connection)."""
    ref = try_repository_ref(uri)
    if ref is None:
        return None
    connection = by_host(ref.host, settings)
    return (connection, ref.path) if connection is not None else None


def enabled(capability=None, provider=None, settings=None):
    """The connections calls may go through: enabled saved rows and virtual ones, with `capability` ('scm' or
    'issues') on and of `provider`, when given."""
    def wanted(connection):
        if not connection.enabled or (provider and connection.provider != provider):
            return False
        if capability == 'scm':
            return bool(connection.scm_enabled)
        if capability == 'issues':
            return bool(connection.issues_enabled)
        return True
    return [connection for connection in all_connections(settings) if wanted(connection)]


# -- the credential ---------------------------------------------------------------------------------------------------

#: SEC-24: `secret_state`'s answers (the same words as `SettingsService.secret_state`).
SECRET_UNSET = 'unset'
SECRET_SET = 'set'
SECRET_UNREADABLE = 'unreadable'
#: SEC-24: `IntegrationResult.info` flag of a test refused because the stored credential cannot be read; the page shows
#: `settings_service.SECRET_UNREADABLE_MSGID` in the request's language (`result_payload`).
SECRET_UNREADABLE_INFO = 'secret_unreadable'


def _plain_text(key, stored):
    """SEC-24: a plain (not secret) setting's stored value as the page prints it: a sealed one (a row an old guess
    marked secret) opened, '' when it cannot be read. Never the sealed text."""
    from services.secret_seal import SecretUnreadable
    from services.settings_service import open_stored
    try:
        return _text(open_stored(key, stored))
    except SecretUnreadable:
        return ''


def _secret_setting(connection):
    return connection.secret_key if connection.legacy else connection.secret_setting_key


def secret_of(connection, settings=None, *, strict=False):
    """The connection's credential, or None. A saved row's is its own setting; a virtual one's is its legacy setting.
    Never logged, never rendered. SEC-24: a stored credential that cannot be opened is None, like an unset one;
    `strict` raises `secret_seal.SecretUnreadable` for it instead (a Test button, a test before save)."""
    key = _secret_setting(connection)
    if not key:
        return None
    service = _settings(settings)
    if strict and hasattr(service, 'get_secret'):       # a settings object without it (a test's own) is read leniently
        return _text(service.get_secret(key)) or None
    return _text(service.get(key)) or None


def secret_state(connection, settings=None):
    """SEC-24: `SECRET_SET`, `SECRET_UNSET` or `SECRET_UNREADABLE` for the connection's credential, without handing it
    out (the settings service's `secret_state`; a settings object without one is asked through `get`, which cannot
    tell an unreadable value from an unset one)."""
    key = _secret_setting(connection)
    if not key:
        return SECRET_UNSET
    service = _settings(settings)
    if hasattr(service, 'secret_state'):
        return service.secret_state(key)
    return SECRET_SET if _text(service.get(key)) else SECRET_UNSET


def unreadable_result():
    """SEC-24: what a Test answers when the stored credential cannot be read: nothing was sent. `message` is the
    English sentence (what `record_test` keeps on the row, like every other result's)."""
    from services.settings_service import SECRET_UNREADABLE_MSGID
    return IntegrationResult(ok=False, error_class=errors.NOT_CONFIGURED, message=SECRET_UNREADABLE_MSGID,
                             info={SECRET_UNREADABLE_INFO: True})


def secret_source(connection, settings=None):
    """Where the credential is: 'database' (a `system_setting` row), 'environment' (an environment variable only a
    legacy setting can come from), or None (not set). For the page's chip; the value is never read into it."""
    from models import SystemSetting, db
    key = connection.secret_key if connection.legacy else connection.secret_setting_key
    if not key:
        return None
    row = db.session.get(SystemSetting, key)
    if row is not None and _text(row.value):
        return 'database'
    if connection.legacy and _text(os.environ.get(key)):
        return 'environment'
    return None


# -- calls ------------------------------------------------------------------------------------------------------------

_UNSET = object()


def http_for(connection, *, settings=None, secret=_UNSET, retries=0):
    """The connection's `IntegrationHttp`. ValueError when its address or credential cannot be used (not https, a
    malformed credential, a Basic credential without its user name): the message names the rule, never the value.
    `username` is the Basic credential's user name (Jira's e-mail, C-1); the other kinds do not read it."""
    from services.integrations.http import IntegrationHttp
    if connection.auth_kind in (AUTH_ENTRA_SECRET, AUTH_ENTRA_CERTIFICATE):
        # INTG-07 D4: an Entra connection's secret is traded for a token; it is never a request's credential.
        raise ValueError("a Microsoft Entra connection's secret is not a request credential")
    view = SimpleNamespace(provider=connection.provider, id=connection.id, api_url=connection.effective_api_url,
                           auth_kind=connection.auth_kind, ca_bundle_pem=connection.ca_bundle_pem,
                           legacy=connection.legacy, username=getattr(connection, 'username', None),
                           unsaved_key=getattr(connection, 'unsaved_key', None))
    if secret is _UNSET:
        secret = secret_of(connection, settings)
    return IntegrationHttp(view, secret=secret, retries=retries)


def _tracker_class(connection):
    spec = providers.PROVIDERS.get(connection.provider)
    if spec is None or not spec.tracker_class or spec.scm_class:
        return None
    import importlib
    module, _, name = spec.tracker_class.rpartition('.')
    return getattr(importlib.import_module(module), name)


def _scm_class(connection):
    spec = providers.PROVIDERS.get(connection.provider)
    if spec is None or not spec.scm_class:
        return None
    import importlib
    module, _, name = spec.scm_class.rpartition('.')
    return getattr(importlib.import_module(module), name)


def scm_provider(connection, http=None, settings=None, *, client=True):
    """The connection's `ScmProvider`, or None for a provider without one. A connection whose credential kind is in
    `providers.HEADER_ONLY_AUTH_KINDS` gets no `http`: a GitHub App's secret is its private key and an Entra
    connection's its client secret or certificate, which never go into `IntegrationHttp` (INTG-04 D4, INTG-07 D17);
    the provider makes its own clients and sends the token it gets as a request header.

    `client=False` builds no `IntegrationHttp` either (INTG-04 part C): for what needs the connection's credential and
    not a request of its own -- the scan runner's `clone_credential`, which then behaves as before even for a secret
    or an address a client would refuse. A GitHub provider still makes its own client when it has to mint a token."""
    provider_class = _scm_class(connection)
    if provider_class is None:
        return None
    if not client:
        return provider_class(connection, http, settings=settings)
    if http is None and connection.auth_kind in providers.HEADER_ONLY_AUTH_KINDS:
        return provider_class(connection, None, settings=settings)
    return provider_class(connection, http if http is not None else http_for(connection, settings=settings))


#: The address check failed: `IntegrationResult.info['address_reason']` holds netcheck's reason code.
ADDRESS_REFUSED = 'address'


def run_test(connection, *, settings=None, secret=_UNSET, resolver=None):
    """Test a connection the way an administrator's button does: the address check (`netcheck`, with DNS) on its web
    and API addresses, then the provider's own test through `IntegrationHttp`, with retries on (D6: the test is the
    one path that retries from the start). An `IntegrationResult`; nothing is recorded here (`record_test`).

    A provider with an SCM side tests through its `ScmProvider`; an issue-tracker-only provider (Jira, INTG-05 part
    C, C-5) through its tracker adapter's `test_connection` (Cloud `GET /myself`, `GET /serverInfo`; Data Center, INTG-06
    D12, `GET /serverInfo` without the token, `GET /myself`, `GET /project`)."""
    from services.integrations.http import MAX_ATTEMPTS_READ
    for address in dict.fromkeys((connection.web_url, connection.effective_api_url)):
        check = netcheck.check_admin_address(address, resolver=resolver)
        if not check.ok:
            return IntegrationResult(ok=False, error_class=errors.REJECTED, message=str(check.message),
                                     info={ADDRESS_REFUSED: check.reason})
    if secret is _UNSET:
        if secret_state(connection, settings) == SECRET_UNREADABLE:
            return unreadable_result()      # SEC-24: someone pressed Test; say why nothing was sent
        secret = secret_of(connection, settings)
    if not secret:
        return IntegrationResult(ok=False, error_class=errors.NOT_CONFIGURED,
                                 message=f'No {providers.label_of(connection.provider)} credential is set.')
    if connection.auth_kind in providers.HEADER_ONLY_AUTH_KINDS:
        # INTG-04 D4, INTG-07 D17: a GitHub App's private key, an Entra client secret or certificate is not a
        # credential IntegrationHttp takes; the provider signs or trades it for a token and makes its own clients
        # (retries on, as below).
        return _scm_class(connection)(connection, None, secret=secret, settings=settings).test_connection()
    try:
        http = http_for(connection, settings=settings, secret=secret, retries=MAX_ATTEMPTS_READ - 1)
    except ValueError as exc:
        return IntegrationResult(ok=False, error_class=errors.REJECTED, message=str(exc))
    with http:
        scm = scm_provider(connection, http)
        if scm is not None:
            return scm.test_connection()
        tracker_class = _tracker_class(connection)
        tracker = tracker_class(connection=connection, http=http) if tracker_class is not None else None
        if tracker is None or not hasattr(tracker, 'test_connection'):
            return IntegrationResult(ok=False, error_class=errors.UNSUPPORTED,
                                     message=f'{providers.label_of(connection.provider)} has no connection test yet.')
        return tracker.test_connection()


def record_test(connection, result, now=None):
    """Write a test's outcome on a saved row (D12): `last_ok_at`, or the failure's time, class and sentence. The
    earlier failure stays when a later test works, so the page can show it. A virtual connection keeps nothing."""
    if connection.legacy:
        return
    now = now or datetime.now(timezone.utc)
    if result.ok:
        connection.last_ok_at = now
    else:
        connection.last_error_at = now
        connection.last_error_class = (result.error_class or errors.UNKNOWN)[:30]
        connection.last_error = (result.message or '')[:500]


# -- where connections are used ----------------------------------------------------------------------------------------

def environment_counts_by_host():
    """{host: number of environments whose repository address is on it} (`n_environment` only: the legacy
    engagement level is not written any more)."""
    from models import db
    from models.native import NativeEnvironment
    counts = {}
    rows = (db.session.query(NativeEnvironment.source_code_management_uri)
            .filter(NativeEnvironment.source_code_management_uri.isnot(None)).all())
    for (uri,) in rows:
        host = _host_of(_text(uri)) if '//' in _text(uri) else ''
        if host:
            counts[host] = counts.get(host, 0) + 1
    return counts


def linked_issue_counts():
    """{connection key: number of issue links}: a saved row's are the links that name it; a virtual connection's
    (`legacy:<tracker type>`) are its tracker type's links that name none."""
    from sqlalchemy import func
    from models import IssueLink, db
    counts = {}
    rows = (db.session.query(IssueLink.connection_id, IssueLink.tracker_type, func.count(IssueLink.id))
            .group_by(IssueLink.connection_id, IssueLink.tracker_type).all())
    for connection_id, tracker_type, count in rows:
        key = str(connection_id) if connection_id is not None else f'legacy:{tracker_type}'
        counts[key] = counts.get(key, 0) + count
    return counts


def linked_issue_count(connection_id):
    """The issue links that name a saved connection: deleting it is refused while there are any."""
    from models import IssueLink, db
    return db.session.query(IssueLink.id).filter(IssueLink.connection_id == connection_id).count()


# -- saving (INTG-07 part A: Azure DevOps through the service layer) --------------------------------------------------

NAME_MAX_LEN = 120
URL_MAX_LEN = 500


class ConnectionRefused(ValueError):
    """A save refused: `problems` are sentences in the request's language, none quoting a credential."""

    def __init__(self, problems):
        super().__init__('; '.join(str(problem) for problem in problems))
        self.problems = list(problems)


@dataclass(frozen=True)
class SavedConnection:
    """A saved connection and the notes a page shows with it (an address rewritten, an unusual token shape)."""

    connection: object
    notes: tuple = ()


def store_secret(connection, secret):
    """Write the credential under the connection's own key, in the caller's transaction. SEC-24: a credential that
    starts with the sealed marker raises `SealedMarkerRefused` (the forms' validation refuses it first, with the
    sentence): stored, it would be unreadable at once."""
    from models import SystemSetting, db
    from services.settings_service import SealedMarkerRefused, carries_sealed_marker
    key = f'INTEGRATION_CONNECTION_{int(connection.id)}_SECRET'     # SECRET_KEY_TEMPLATE; written out so the SET-04
    # scan reads the key family off the source (setting_key_policy.OWN_EDITOR)
    if carries_sealed_marker(secret):
        raise SealedMarkerRefused(key)
    row = db.session.get(SystemSetting, key)
    if row is None:
        db.session.add(SystemSetting(key=key, value=secret, is_secret=True,
                                     description=f'Credential of integration connection {connection.id}'))
    else:
        row.value = secret
        row.is_secret = True
    connection.secret_setting_key = key
    # INTG-09 part C (a follow-up of part B): a poll paused because the credential was rejected or missing waits for
    # the end of its hour; a new credential is the fix, so the next poll may try it. A 429's `Retry-After` is the
    # tracker's own and stays.
    from services.integrations.errors import AUTH, NOT_CONFIGURED
    if getattr(connection, 'poll_paused_until', None) is not None \
            and getattr(connection, 'poll_last_error_class', None) in (AUTH, NOT_CONFIGURED):
        connection.poll_paused_until = None


def drop_secret(connection):
    """Delete the connection's credential, in the caller's transaction. The key is always the connection's own
    (`store_secret` writes no other), so it is named from the id."""
    from models import SystemSetting, db
    if connection.secret_setting_key:
        db.session.query(SystemSetting).filter(
            SystemSetting.key == f'INTEGRATION_CONNECTION_{int(connection.id)}_SECRET').delete(synchronize_session=False)
    connection.secret_setting_key = None


def store_webhook_secret(connection, secret):
    """INTG-09 part D: write the connection's inbound webhook secret under its own key, in the caller's transaction.
    Write-only, like the credential; a rotation overwrites the row, so the old secret stops working at once."""
    from models import SystemSetting, db
    key = f'INTEGRATION_CONNECTION_{int(connection.id)}_WEBHOOK_SECRET'   # written out so the SET-04 scan reads the
    # key family off the source (setting_key_policy.OWN_EDITOR)
    row = db.session.get(SystemSetting, key)
    if row is None:
        db.session.add(SystemSetting(key=key, value=secret, is_secret=True,
                                     description=f'Inbound webhook secret of integration connection {connection.id}'))
    else:
        row.value = secret
        row.is_secret = True
    connection.webhook_secret_setting_key = key


def webhook_secret_of(connection, settings=None):
    """The connection's inbound webhook secret, or None. Read by the verifier only; never logged, never rendered."""
    key = getattr(connection, 'webhook_secret_setting_key', None)
    if not key:
        return None
    return _text(_settings(settings).get(key)) or None


def drop_webhook_secret(connection):
    """Delete the connection's inbound webhook secret, in the caller's transaction (the connection is deleted)."""
    from models import SystemSetting, db
    if getattr(connection, 'webhook_secret_setting_key', None):
        db.session.query(SystemSetting).filter(
            SystemSetting.key == f'INTEGRATION_CONNECTION_{int(connection.id)}_WEBHOOK_SECRET').delete(
            synchronize_session=False)
    connection.webhook_secret_setting_key = None
    drop_webhook_signing_token(connection)


def store_webhook_signing_token(connection, token):
    """INTG-09 follow-up: write the signing token GitLab generated for the connection's hook, in the caller's
    transaction. Write-only, like the webhook secret: never rendered, never logged, the audit line says `***`. The
    caller has checked its shape (`webhooks.verify.signing_key`). No column names it; the key is the connection's
    own."""
    from models import SystemSetting, db
    key = f'INTEGRATION_CONNECTION_{int(connection.id)}_WEBHOOK_SIGNING_TOKEN'   # written out for the SET-04 scan
    row = db.session.get(SystemSetting, key)
    if row is None:
        db.session.add(SystemSetting(key=key, value=token, is_secret=True,
                                     description=f'GitLab webhook signing token of integration connection '
                                                 f'{connection.id}'))
    else:
        row.value = token
        row.is_secret = True


def webhook_signing_token_of(connection, settings=None):
    """The signing token stored for the connection's hook, or None. Read by the verifier only."""
    return _text(_settings(settings).get(
        f'INTEGRATION_CONNECTION_{int(connection.id)}_WEBHOOK_SIGNING_TOKEN')) or None


def has_webhook_signing_token(connection):
    """Whether a signing token is stored, for the card: the key is looked up, the value is not returned."""
    from models import SystemSetting, db
    return db.session.query(SystemSetting.key).filter(
        SystemSetting.key == f'INTEGRATION_CONNECTION_{int(connection.id)}_WEBHOOK_SIGNING_TOKEN',
        SystemSetting.value.isnot(None), SystemSetting.value != '').first() is not None


def drop_webhook_signing_token(connection):
    """Delete the stored signing token, in the caller's transaction (cleared on the card, or the connection is
    deleted). True when there was one."""
    from models import SystemSetting, db
    return bool(db.session.query(SystemSetting).filter(
        SystemSetting.key == f'INTEGRATION_CONNECTION_{int(connection.id)}_WEBHOOK_SIGNING_TOKEN').delete(
        synchronize_session=False))


def audit_detail(before, after, secret_changed, fields, when_set=frozenset()):
    """`field: old -> new` for every changed field in `fields` (those in `when_set` only when they hold something on
    either side); the CA bundle as set/changed/cleared, the credential only as `***` (`setting_registry.audit_value`'s
    rule)."""
    parts = []
    for name in fields:
        if name in when_set and not (before or {}).get(name) and not after.get(name):
            continue
        if before is None:
            parts.append(f'{name}: {after.get(name)}')
        elif before.get(name) != after.get(name):
            parts.append(f'{name}: {before.get(name)} -> {after.get(name)}')
    old_pem, new_pem = (before or {}).get('ca_bundle_pem') or '', after.get('ca_bundle_pem') or ''
    if old_pem != new_pem:
        parts.append('ca_bundle: ' + ('cleared' if not new_pem else 'set' if not old_pem else 'changed'))
    if secret_changed:
        parts.append('secret: ***')
    return '; '.join(parts) or 'no change'


AZURE_DEVOPS_AUDITED_FIELDS = ('provider', 'edition', 'name', 'web_url', 'auth_kind', 'tenant_id', 'app_id',
                               'api_version', 'scm_enabled', 'issues_enabled', 'enabled')
_AZURE_DEVOPS_AUDITED_WHEN_SET = frozenset({'tenant_id', 'app_id', 'api_version'})


def _audit_values(connection, fields=AZURE_DEVOPS_AUDITED_FIELDS):
    return {name: getattr(connection, name, None) for name in tuple(fields) + ('ca_bundle_pem',)}


def _text_value(values, name):
    value = values.get(name)
    return value.strip() if isinstance(value, str) else ''


def _one_line_problem(secret):
    from flask_babel import gettext
    from services.integrations.http import SECRET_MAX_LEN
    from services.settings_service import carries_sealed_marker, sealed_marker_message
    if carries_sealed_marker(secret):
        return sealed_marker_message()      # SEC-24: stored, it would be taken for an encrypted value
    if len(secret) > SECRET_MAX_LEN or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in secret):
        return gettext('The credential must be one line of at most %(max)s characters, without spaces.',
                       max=SECRET_MAX_LEN)
    return None


def _certificate_problem(pem):
    """The sentence for a certificate credential that cannot be used (D22), or None. Never a part of the PEM, never
    cryptography's text."""
    from flask_babel import gettext
    from services.integrations import azure_devops_auth as auth
    from services.integrations.http import PEM_MAX_LEN
    try:
        auth.load_certificate(pem)
    except auth.CertificateError as exc:
        if exc.reason == auth.EXPIRED:
            return gettext('The certificate has expired: upload a new one to the app registration and paste it here '
                           'with its private key.')
        if exc.reason == auth.MISMATCH:
            return gettext('The private key does not match the certificate.')
        if exc.reason == auth.ENCRYPTED:
            return gettext('The private key is protected by a password: paste it unencrypted.')
        if exc.reason == auth.TOO_LONG:
            return gettext('The private key and the certificate are longer than %(max)s KiB.',
                           max=PEM_MAX_LEN // 1024)
        return gettext('Paste the RSA private key, unencrypted, and its certificate, both in PEM form.')
    return None


def validate_azure_devops(values, secret, *, connection=None, clear_secret=False):
    """(problems, notes) for an Azure DevOps connection about to be saved, as sentences in the request's language;
    `values` is normalised in place (the stored address, `host`, the fields its credential kind does not use emptied).

    The rules (plan §3.1, §3.2): Services' address is `https://dev.azure.com/<org>` (`https://<org>.visualstudio.com`
    is rewritten to it, with a note); Server's a collection address with an API version from
    `SERVER_API_VERSIONS`; both pass `netcheck`. Entra (client secret or certificate) is Services only and needs a
    tenant ID and a client ID; a certificate PEM is checked (`azure_devops_auth.load_certificate`). One connection per
    host: on `dev.azure.com` that is one organization per installation (K19 a), on a Server one collection per host.
    Issues (Azure Boards work items) are the administrator's choice since INTG-05 part D."""
    from flask_babel import gettext
    from models import db
    from models.native import NativeIntegrationConnection
    from services.integrations import azure_devops_auth as auth
    from services.integrations.github_app import normalise_pem
    from services.integrations.http import PEM_MAX_LEN, ca_bundle_file

    problems, notes = [], []
    spec = providers.provider('azure_devops')
    for name in ('edition', 'name', 'web_url', 'auth_kind', 'tenant_id', 'app_id', 'api_version', 'ca_bundle_pem'):
        values[name] = _text_value(values, name)
    for name in ('scm_enabled', 'issues_enabled', 'enabled'):
        values[name] = bool(values.get(name))
    edition, auth_kind = values['edition'], values['auth_kind']
    entra = auth_kind in (AUTH_ENTRA_SECRET, AUTH_ENTRA_CERTIFICATE)

    if edition not in spec.editions:
        problems.append(gettext('Choose Azure DevOps Services or Azure DevOps Server.'))
    if not values['name']:
        problems.append(gettext('A connection needs a name.'))
    elif len(values['name']) > NAME_MAX_LEN:
        problems.append(gettext('The name is longer than %(max)s characters.', max=NAME_MAX_LEN))
    if auth_kind not in spec.auth_kinds:
        problems.append(gettext('Choose how the credential is sent.'))
    elif edition == SELF_HOSTED and entra:
        problems.append(gettext('Azure DevOps Server takes a personal access token only: Microsoft Entra service '
                                'principals work with Azure DevOps Services.'))

    host = ''
    if not values['web_url']:
        problems.append(gettext('A connection needs its address.'))
    elif len(values['web_url']) > URL_MAX_LEN:
        problems.append(gettext('The address is longer than %(max)s characters.', max=URL_MAX_LEN))
    elif edition in spec.editions:
        try:
            if edition == CLOUD:
                web_url, from_alias = auth.services_web_url(values['web_url'])
            else:
                web_url, from_alias = auth.server_web_url(values['web_url']), False
        except auth.AddressError as exc:
            if exc.reason == auth.SERVICES_HOST_ON_SERVER:
                problems.append(gettext('This is an Azure DevOps Services address: choose Azure DevOps Services.'))
            elif edition == CLOUD:
                problems.append(gettext('An Azure DevOps Services address is https://dev.azure.com/<organization>.'))
            else:
                problems.append(gettext('An Azure DevOps Server address is its collection address, for example '
                                        'https://server/tfs/DefaultCollection.'))
        else:
            check = netcheck.check_admin_address(web_url)
            if not check.ok:
                problems.append(gettext('%(field)s: %(reason)s', field=gettext('Address'), reason=check.message))
            else:
                values['web_url'] = web_url
                host = normalise_host(urlsplit(web_url).hostname)
                if from_alias:
                    notes.append(gettext('Saved as %(address)s: the current form of the organization address.',
                                         address=web_url))

    if edition == SELF_HOSTED:
        if values['api_version'] not in {version for version, _label in auth.SERVER_API_VERSIONS}:
            problems.append(gettext('Choose the Azure DevOps Server version: it sets the API version requests name.'))
    else:
        values['api_version'] = ''
    if entra and edition != SELF_HOSTED:
        if not auth.is_tenant_id(values['tenant_id']):
            problems.append(gettext('A Microsoft Entra connection needs its tenant ID (the directory ID): a GUID or a '
                                    'domain name such as contoso.onmicrosoft.com.'))
        if not auth.is_client_id(values['app_id']):
            problems.append(gettext('A Microsoft Entra connection needs its client ID (the application ID), a GUID.'))
    else:
        values['tenant_id'], values['app_id'] = '', ''

    if values['ca_bundle_pem']:
        if len(values['ca_bundle_pem'].encode('utf-8')) > PEM_MAX_LEN:
            problems.append(gettext('The CA bundle is longer than %(max)s KiB.', max=PEM_MAX_LEN // 1024))
        else:
            try:
                ca_bundle_file(values['ca_bundle_pem'])
            except ValueError:
                problems.append(gettext('The CA bundle is not a list of PEM certificates.'))

    if secret and auth_kind == AUTH_ENTRA_CERTIFICATE:
        problem = _certificate_problem(normalise_pem(secret))
        if problem:
            problems.append(problem)
    elif secret:
        problem = _one_line_problem(secret)
        if problem:
            problems.append(problem)
        elif auth_kind == AUTH_BASIC_PAT and edition == CLOUD and auth.pat_warning(secret):
            notes.append(gettext('This token is not shaped as Azure DevOps Services personal access tokens are (84 '
                                 'characters): check that the whole token was pasted.'))
    elif connection is None:
        if auth_kind == AUTH_ENTRA_CERTIFICATE:
            problems.append(gettext('Paste the private key and the certificate.'))
        elif auth_kind == AUTH_ENTRA_SECRET:
            problems.append(gettext('Enter the client secret.'))
        else:
            problems.append(gettext('Enter the personal access token.'))
    elif not clear_secret and connection.secret_setting_key and (
            connection.provider != 'azure_devops' or connection.auth_kind != auth_kind):
        problems.append(gettext('Enter the new credential: the stored one is of another kind.'))
    elif not clear_secret and connection.secret_setting_key and origin_changed(
            connection, values['web_url'], api=False):
        problems.append(origin_changed_problem())

    own_id = connection.id if connection is not None else 0
    if values['name'] and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.name == values['name'], NativeIntegrationConnection.id != own_id).first():
        problems.append(gettext('A connection with this name already exists.'))
    if host and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.host == host, NativeIntegrationConnection.id != own_id).first():
        if host == providers.AZURE_DEVOPS_SERVICES_HOST:
            problems.append(gettext('A connection for dev.azure.com already exists: an installation connects to one '
                                    'Azure DevOps organization.'))
        elif edition == SELF_HOSTED:
            problems.append(gettext('A connection for %(host)s already exists: one Azure DevOps Server collection per '
                                    'host.', host=host))
        else:
            problems.append(gettext('A connection for %(host)s already exists: one connection per host.', host=host))
    values['host'] = host
    return problems, notes


def save_azure_devops(values, secret, *, connection=None, clear_secret=False, actor=None, commit=True):
    """Create (or, with `connection`, update) an Azure DevOps connection; a `SavedConnection`, or `ConnectionRefused`
    with the problems `validate_azure_devops` found. `secret` is the credential typed now ('' keeps the stored one;
    `clear_secret` drops it). The row, the credential and the audit rows (`integration_connection_*`, the credential
    as `***`) are written in one transaction, committed unless `commit` is False; a failure rolls it back and is
    raised. This process's Entra tokens of the connection are forgotten, and so are the type states the tracker poll cached."""
    from services.integrations import azure_devops_auth
    from services.integrations.github_app import normalise_pem

    values = dict(values)
    secret = secret or ''
    if values.get('auth_kind') == AUTH_ENTRA_CERTIFICATE and secret:
        secret = normalise_pem(secret)
    if clear_secret and secret:
        clear_secret = False        # a new credential wins over "clear"
    problems, notes = validate_azure_devops(values, secret, connection=connection, clear_secret=clear_secret)
    if problems:
        raise ConnectionRefused(problems)
    connection = _write_connection(
        'azure_devops', values, secret, connection=connection, clear_secret=clear_secret, actor=actor, commit=commit,
        fields=AZURE_DEVOPS_AUDITED_FIELDS, when_set=_AZURE_DEVOPS_AUDITED_WHEN_SET,
        columns=provider_columns('azure_devops', values))
    azure_devops_auth.forget_tokens(connection.id)
    # INTG-09 follow-up: the type states the poll kept for an hour (shared cache) may belong to what was just changed.
    from services.issue_tracker.azure_devops import forget_cached_states
    forget_cached_states(connection.id)
    return SavedConnection(connection=connection, notes=tuple(notes))


def apply_columns(connection, provider, values, columns):
    """Set a connection's columns from validated `values` (normalised by its provider's `validate_*`) and the
    provider's own `columns` (`provider_columns`); the columns a provider does not use are emptied. Shared by the save
    (`_write_connection`) and the unsaved test (`transient_connection`), so both see the same row."""
    connection.provider = provider
    connection.edition = values['edition']
    connection.name = values['name']
    connection.web_url = values['web_url']
    connection.host = values['host']
    connection.auth_kind = values['auth_kind']
    connection.ca_bundle_pem = values['ca_bundle_pem'] or None
    connection.scm_enabled = values['scm_enabled']
    connection.issues_enabled = values['issues_enabled']
    connection.enabled = values['enabled']
    own = {'api_url': None, 'username': None, 'tenant_id': None, 'app_id': None, 'api_version': None,
           'installation_id': None}
    own.update(columns)
    for name, value in own.items():
        setattr(connection, name, value)


def _write_connection(provider, values, secret, *, connection, clear_secret, actor, commit, fields, when_set,
                      columns):
    """Write a validated connection (`values` normalised by its provider's `validate_*`): the row, its credential and
    the audit rows (`integration_connection_*`, the credential as `***`) in one transaction, committed unless `commit`
    is False; a failure rolls it back and is raised. `columns` are the provider's own columns (the others a provider
    does not use are emptied). The connection."""
    from models import db
    from models.native import NativeIntegrationConnection
    from utils.audit import log_action

    before = _audit_values(connection, fields) if connection is not None else None
    created = connection is None
    try:
        if created:
            connection = NativeIntegrationConnection()
            db.session.add(connection)
        apply_columns(connection, provider, values, columns)
        db.session.flush()      # the id names the credential's setting
        if secret:
            store_secret(connection, secret)
        elif clear_secret:
            drop_secret(connection)
        detail = audit_detail(before, _audit_values(connection, fields), bool(secret), fields, when_set)
        log_action('integration_connection_create' if created else 'integration_connection_update',
                   target_type='integration_connection', target_id=connection.id,
                   detail=f'{connection.name}: {detail}', commit=False, actor=actor)
        if secret:
            log_action('integration_connection_secret_set', target_type='integration_connection',
                       target_id=connection.id, detail=f'{connection.name}: secret: ***', commit=False, actor=actor)
        elif clear_secret:
            log_action('integration_connection_secret_cleared', target_type='integration_connection',
                       target_id=connection.id, detail=f'{connection.name}: secret cleared', commit=False, actor=actor)
        if commit:
            db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return connection


# -- Bitbucket (INTG-08 part A) -----------------------------------------------------------------------------------------

BITBUCKET_AUDITED_FIELDS = ('provider', 'edition', 'name', 'web_url', 'api_url', 'auth_kind', 'scm_enabled',
                            'issues_enabled', 'enabled')
_BITBUCKET_AUDITED_WHEN_SET = frozenset({'api_url'})
#: The token prefix each Bitbucket kind is expected to carry (plan §3.13: a note when it does not, never a refusal).
BITBUCKET_TOKEN_PREFIX = {AUTH_BITBUCKET_API_TOKEN: 'ATATT', AUTH_BITBUCKET_ACCESS_TOKEN: 'ATCTT',
                          AUTH_BITBUCKET_HTTP_TOKEN: 'BBDC-'}
#: A Bitbucket Cloud app password's prefix: app passwords stopped working on 2026-07-28 [B6].
BITBUCKET_APP_PASSWORD_PREFIX = 'ATBB'


def _bitbucket_cloud_address(url):
    """(stored address, None) for a Bitbucket Cloud address, or (None, the reason's key): `uuid` for a workspace named
    by its `{uuid}`, `shape` for anything else that is not `https://bitbucket.org/<workspace>`."""
    workspace = providers.bitbucket_workspace(url)
    if workspace:
        return f'https://{providers.BITBUCKET_CLOUD_HOST}/{workspace}', None
    try:
        segments = [segment for segment in urlsplit(url).path.split('/') if segment]
    except ValueError:
        segments = []
    if len(segments) == 1 and segments[0].startswith(('{', '%7B', '%7b')):
        return None, 'uuid'
    return None, 'shape'


def _bitbucket_dc_address(url):
    """(stored address, whether a tail was cut) for a Data Center address: lower-case scheme and host, no trailing `/`,
    and a typed API or clone tail (`/rest`, `/rest/api/<version>`, `/scm`) removed, so what remains is the installation
    address with its context path (§3.1). ValueError when the address cannot be read."""
    parts = urlsplit(url)
    parts.port      # noqa: B018 -- raises on a malformed port
    segments = [segment for segment in parts.path.split('/') if segment]
    lowered = [segment.lower() for segment in segments]
    cut = len(segments)
    if lowered and lowered[-1] == 'scm':
        cut = len(segments) - 1
    elif 'rest' in lowered:
        index = len(lowered) - 1 - lowered[::-1].index('rest')
        tail = lowered[index:]
        if tail == ['rest'] or (len(tail) == 3 and tail[1] == 'api'):
            cut = index
    path = '/'.join(segments[:cut])
    stored = f"{parts.scheme.lower()}://{parts.netloc.lower()}" + (f'/{path}' if path else '')
    return stored, cut != len(segments)


def validate_bitbucket(values, secret, *, connection=None, clear_secret=False):
    """(problems, notes) for a Bitbucket connection about to be saved, as sentences in the request's language; `values`
    is normalised in place (the stored address, `host`, the fields its edition does not use emptied).

    The rules (plan §3.1, §3.2; K26 a, K27 a): Cloud's address is `https://bitbucket.org/<workspace>` (the slug, lower
    case; not the root, not a `{uuid}`), its API address derived and never stored, no CA bundle; Data Center's address
    is the installation with its context path (a typed `/rest/...` or `/scm` tail is cut, with a note), its API address
    optional (empty means `<address>/rest/api/latest`). Both pass `netcheck`. Cloud takes an API token or an access
    token, Data Center an HTTP access token. One connection per host: on `bitbucket.org` that is one workspace per
    installation. SCM only: Issues are off (Bitbucket has no issue tracker; issues go to Jira)."""
    from flask_babel import gettext
    from models import db
    from models.native import NativeIntegrationConnection
    from services.integrations.http import PEM_MAX_LEN, ca_bundle_file

    problems, notes = [], []
    spec = providers.provider('bitbucket')
    for name in ('edition', 'name', 'web_url', 'api_url', 'auth_kind', 'ca_bundle_pem'):
        values[name] = _text_value(values, name)
    for name in ('scm_enabled', 'enabled'):
        values[name] = bool(values.get(name))
    values['issues_enabled'] = False
    edition, auth_kind = values['edition'], values['auth_kind']

    if edition not in spec.editions:
        problems.append(gettext('Choose Bitbucket Cloud or Bitbucket Data Center.'))
    if not values['name']:
        problems.append(gettext('A connection needs a name.'))
    elif len(values['name']) > NAME_MAX_LEN:
        problems.append(gettext('The name is longer than %(max)s characters.', max=NAME_MAX_LEN))
    if auth_kind not in spec.auth_kinds:
        problems.append(gettext('Choose how the credential is sent.'))
    elif edition == CLOUD and auth_kind not in providers.BITBUCKET_AUTH_KINDS_BY_EDITION[CLOUD]:
        problems.append(gettext("Bitbucket Cloud takes an API token or an access token: HTTP access tokens are "
                                "Bitbucket Data Center's."))
    elif edition == SELF_HOSTED and auth_kind not in providers.BITBUCKET_AUTH_KINDS_BY_EDITION[SELF_HOSTED]:
        problems.append(gettext("Bitbucket Data Center takes an HTTP access token: API tokens and access tokens are "
                                "Bitbucket Cloud's."))

    host = ''
    if not values['web_url']:
        problems.append(gettext('A connection needs its address.'))
    elif len(values['web_url']) > URL_MAX_LEN:
        problems.append(gettext('The address is longer than %(max)s characters.', max=URL_MAX_LEN))
    elif edition == CLOUD:
        web_url, reason = _bitbucket_cloud_address(values['web_url'])
        if reason == 'uuid':
            problems.append(gettext('A Bitbucket Cloud address is https://bitbucket.org/<workspace>. Use the workspace '
                                    'slug from the address bar, not its {uuid}.'))
        elif reason:
            problems.append(gettext('A Bitbucket Cloud address is https://bitbucket.org/<workspace>: the workspace, '
                                    'not a repository and not the API.'))
        else:
            check = netcheck.check_admin_address(web_url)
            if not check.ok:
                problems.append(gettext('%(field)s: %(reason)s', field=gettext('Address'), reason=check.message))
            else:
                values['web_url'], host = web_url, providers.BITBUCKET_CLOUD_HOST
    elif edition == SELF_HOSTED:
        try:
            web_url, cut = _bitbucket_dc_address(values['web_url'])
        except ValueError:
            web_url, cut = None, False
        dc_host = _host_of(web_url) if web_url else ''
        if dc_host in (providers.BITBUCKET_CLOUD_HOST, urlsplit(providers.BITBUCKET_CLOUD_API_URL).hostname):
            problems.append(gettext('This is a Bitbucket Cloud address: choose Bitbucket Cloud.'))
        elif not web_url:
            problems.append(gettext('%(field)s: %(reason)s', field=gettext('Address'),
                                    reason=gettext('the address could not be read')))
        else:
            check = netcheck.check_admin_address(web_url)
            if not check.ok:
                problems.append(gettext('%(field)s: %(reason)s', field=gettext('Address'), reason=check.message))
            else:
                values['web_url'], host = web_url, dc_host
                if cut:
                    notes.append(gettext('Saved as %(address)s: the installation address, without the API or clone '
                                         'path.', address=web_url))

    if edition == SELF_HOSTED and values['api_url']:
        if len(values['api_url']) > URL_MAX_LEN:
            problems.append(gettext('The API address is longer than %(max)s characters.', max=URL_MAX_LEN))
        else:
            check = netcheck.check_admin_address(values['api_url'])
            if not check.ok:
                problems.append(gettext('%(field)s: %(reason)s', field=gettext('API address'), reason=check.message))
            else:
                values['api_url'] = values['api_url'].rstrip('/')
    else:
        values['api_url'] = ''      # Cloud's API address is fixed (D1)

    if edition != SELF_HOSTED:
        values['ca_bundle_pem'] = ''    # Bitbucket Cloud's certificates are public: no bundle is kept for it
    elif values['ca_bundle_pem']:
        if len(values['ca_bundle_pem'].encode('utf-8')) > PEM_MAX_LEN:
            problems.append(gettext('The CA bundle is longer than %(max)s KiB.', max=PEM_MAX_LEN // 1024))
        else:
            try:
                ca_bundle_file(values['ca_bundle_pem'])
            except ValueError:
                problems.append(gettext('The CA bundle is not a list of PEM certificates.'))

    if secret:
        problem = _one_line_problem(secret)
        if problem:
            problems.append(problem)
        elif secret.startswith(BITBUCKET_APP_PASSWORD_PREFIX):
            notes.append(gettext('This looks like a Bitbucket app password (ATBB…). App passwords stopped working on '
                                 '2026-07-28: create an API token or an access token.'))
        elif auth_kind in BITBUCKET_TOKEN_PREFIX and not secret.startswith(BITBUCKET_TOKEN_PREFIX[auth_kind]):
            notes.append(gettext('This token does not start as Bitbucket tokens of this kind do (%(prefix)s…): check '
                                 'that the whole token was pasted.', prefix=BITBUCKET_TOKEN_PREFIX[auth_kind]))
    elif connection is None:
        problems.append(gettext('Enter the token.'))
    elif not clear_secret and connection.secret_setting_key and (
            connection.provider != 'bitbucket' or connection.auth_kind != auth_kind):
        problems.append(gettext('Enter the new credential: the stored one is of another kind.'))
    elif not clear_secret and connection.secret_setting_key and origin_changed(
            connection, values['web_url'], values['api_url']):
        problems.append(origin_changed_problem())

    own_id = connection.id if connection is not None else 0
    if values['name'] and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.name == values['name'], NativeIntegrationConnection.id != own_id).first():
        problems.append(gettext('A connection with this name already exists.'))
    if host and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.host == host, NativeIntegrationConnection.id != own_id).first():
        if host == providers.BITBUCKET_CLOUD_HOST:
            problems.append(gettext('A connection for bitbucket.org already exists: an installation connects to one '
                                    'Bitbucket workspace.'))
        else:
            problems.append(gettext('A connection for %(host)s already exists: one Bitbucket Data Center installation '
                                    'per host.', host=host))
    values['host'] = host
    return problems, notes


def save_bitbucket(values, secret, *, connection=None, clear_secret=False, actor=None, commit=True):
    """Create (or, with `connection`, update) a Bitbucket connection; a `SavedConnection`, or `ConnectionRefused` with
    the problems `validate_bitbucket` found. `secret` is the token typed now ('' keeps the stored one; `clear_secret`
    drops it). Written like `save_azure_devops`: the row, the token and the audit rows (the token as `***`) in one
    transaction."""
    values = dict(values)
    secret = (secret or '').strip()
    if clear_secret and secret:
        clear_secret = False        # a new credential wins over "clear"
    problems, notes = validate_bitbucket(values, secret, connection=connection, clear_secret=clear_secret)
    if problems:
        raise ConnectionRefused(problems)
    connection = _write_connection(
        'bitbucket', values, secret, connection=connection, clear_secret=clear_secret, actor=actor, commit=commit,
        fields=BITBUCKET_AUDITED_FIELDS, when_set=_BITBUCKET_AUDITED_WHEN_SET,
        columns=provider_columns('bitbucket', values))
    return SavedConnection(connection=connection, notes=tuple(notes))


# -- Jira Cloud's cloud id (INTG-06 part C) -----------------------------------------------------------------------------

#: What the lookup's answer is read up to: `{"cloudId": "<uuid>"}` is a few dozen bytes.
CLOUD_ID_MAX_BYTES = 4096


class CloudIdError(ValueError):
    """The cloud id could not be read. `reason` is one of `unreachable` (no answer), `status` (an HTTP status other
    than 200, in `status`), `redirect` (a 3xx, never followed), `unreadable` (not a JSON object), `bad_id` (no UUID
    in `cloudId`), `refused` (the address cannot be requested: not https)."""

    def __init__(self, reason, status=None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def cloud_id_of(web_url, *, ca_bundle_pem=None):
    """The cloud id (a lower-case UUID) of the Jira Cloud site at `web_url`: one `GET <origin>/_edge/tenant_info`, which
    Atlassian answers to anyone, so no credential is sent. It goes through `IntegrationHttp` (https only, no redirect
    followed, nothing logged but the status, the answer read up to `CLOUD_ID_MAX_BYTES`) at the origin of the address,
    whatever path the address has. The caller has already passed the address through `netcheck`. `CloudIdError`
    otherwise."""
    import json
    from services.integrations.http import IntegrationHttp, IntegrationRequestError

    try:
        parts = urlsplit(str(web_url or '').strip())
        origin = f'{parts.scheme}://{parts.netloc}'
        view = SimpleNamespace(provider='jira', id=None, api_url=origin, auth_kind=providers.AUTH_NONE,
                               ca_bundle_pem=ca_bundle_pem, legacy=False, username=None)
        http = IntegrationHttp(view)
    except ValueError:
        raise CloudIdError('refused') from None
    try:
        with http:
            response = http.request('GET', providers.JIRA_TENANT_INFO_PATH, headers={'Accept': 'application/json'},
                                    stream=True)
            try:
                status = response.status_code
                if 300 <= status < 400:
                    raise CloudIdError('redirect', status)
                if status != 200:
                    raise CloudIdError('status', status)
                data = next(response.iter_content(CLOUD_ID_MAX_BYTES + 1), b'')
            finally:
                response.close()
    except IntegrationRequestError:
        raise CloudIdError('unreachable') from None
    if len(data) > CLOUD_ID_MAX_BYTES:
        raise CloudIdError('unreadable')
    try:
        body = json.loads(data.decode('utf-8'))
    except ValueError:
        raise CloudIdError('unreadable') from None
    if not isinstance(body, dict):
        raise CloudIdError('unreadable')
    cloud_id = providers._canonical_uuid(body.get('cloudId'))
    if cloud_id is None:
        raise CloudIdError('bad_id')
    return cloud_id


def _cloud_id_problem(error):
    """The form's sentence for a failed lookup: what happened and what to do; never Atlassian's text."""
    from flask_babel import gettext
    if error.reason == 'status':
        return gettext('The cloud id could not be read: the site answered HTTP %(status)s at /_edge/tenant_info. A '
                       'scoped token needs it to build its API address.', status=error.status)
    if error.reason == 'redirect':
        return gettext('The cloud id could not be read: the site answered with a redirect (HTTP %(status)s), which is '
                       'never followed. Use the address the site itself answers on.', status=error.status)
    if error.reason == 'unreachable':
        return gettext('The cloud id could not be read: the site did not answer at /_edge/tenant_info.')
    if error.reason == 'refused':
        return gettext('The cloud id could not be read: the address must be an https address.')
    return gettext("The cloud id could not be read: the site's answer does not hold one (a UUID in cloudId). Check "
                   "that the address is your Jira Cloud site.")


# -- Jira (INTG-06 part B) --------------------------------------------------------------------------------------------

JIRA_AUDITED_FIELDS = ('provider', 'edition', 'name', 'web_url', 'api_url', 'auth_kind', 'username', 'scm_enabled',
                       'issues_enabled', 'enabled')
_JIRA_AUDITED_WHEN_SET = frozenset({'username', 'api_url'})
#: A Jira account e-mail as the connection keeps it (`username`, Cloud only): one address, no spaces, at most the
#: column's 255.
JIRA_USERNAME_MAX_LEN = 255
_JIRA_EMAIL = re.compile(r'^[^@\s:]+@[^@\s:]+\.[^@\s:]+$')


def _jira_address(url):
    """(stored address, whether a tail was cut) for a Jira address: lower-case scheme and host, no trailing `/`, the
    context path kept, and a typed API tail (`/rest`, `/rest/api/<version>`) removed. ValueError when the address
    cannot be read."""
    parts = urlsplit(url)
    parts.port      # noqa: B018 -- raises on a malformed port
    segments = [segment for segment in parts.path.split('/') if segment]
    lowered = [segment.lower() for segment in segments]
    cut = len(segments)
    if 'rest' in lowered:
        index = len(lowered) - 1 - lowered[::-1].index('rest')
        tail = lowered[index:]
        if tail == ['rest'] or (len(tail) == 3 and tail[1] == 'api'):
            cut = index
    path = '/'.join(segments[:cut])
    stored = f"{parts.scheme.lower()}://{parts.netloc.lower()}" + (f'/{path}' if path else '')
    return stored, cut != len(segments)


def validate_jira(values, secret, *, connection=None, clear_secret=False):
    """(problems, notes) for a Jira connection about to be saved, as sentences in the request's language; `values` is
    normalised in place (the stored address, `host`, the fields its edition does not use emptied).

    The rules (INTG-05 part C; INTG-06 plan §3.5, K21 a): Jira Cloud takes the account's e-mail (the Basic credential's
    user name, not a secret) and an API token; a Cloud address off `*.atlassian.net` saves with a note (a custom domain
    is possible). Jira Data Center takes a personal access token only, and its address is the installation with its
    context path (`https://host/jira`); an `*.atlassian.net` address is refused for it. A typed `/rest/...` tail is cut,
    with a note. Both pass `netcheck`; the API address is derived (`<address>/rest/api/3` or `/rest/api/2`) and never
    typed. Issues only. One connection per host."""
    from flask_babel import gettext
    from models import db
    from models.native import NativeIntegrationConnection
    from services.integrations.http import PEM_MAX_LEN, ca_bundle_file

    problems, notes = [], []
    spec = providers.provider('jira')
    for name in ('edition', 'name', 'web_url', 'auth_kind', 'username', 'ca_bundle_pem'):
        values[name] = _text_value(values, name)
    values['enabled'] = bool(values.get('enabled'))
    values['issues_enabled'] = bool(values.get('issues_enabled'))
    values['scm_enabled'] = False       # Jira has no repositories
    values['api_url'] = ''              # derived from the address and the edition (D2); see `scoped` below
    edition, auth_kind = values['edition'], values['auth_kind']
    # INTG-06 part C: the option exists on Jira Cloud only; anything but `gateway` is the plain API token.
    scoped = edition == CLOUD and _text_value(values, 'token_scope') == 'gateway'
    values['token_scope'] = 'gateway' if scoped else 'site'

    if edition not in spec.editions:
        problems.append(gettext('Choose Jira Cloud or Jira Data Center.'))
    if not values['name']:
        problems.append(gettext('A connection needs a name.'))
    elif len(values['name']) > NAME_MAX_LEN:
        problems.append(gettext('The name is longer than %(max)s characters.', max=NAME_MAX_LEN))
    if auth_kind not in spec.auth_kinds:
        problems.append(gettext('Choose how the credential is sent.'))
    elif edition == CLOUD and auth_kind not in providers.JIRA_AUTH_KINDS_BY_EDITION[CLOUD]:
        problems.append(gettext("Jira Cloud takes the account's e-mail and an API token: personal access tokens are "
                                "Jira Data Center's."))
    elif edition == SELF_HOSTED and auth_kind not in providers.JIRA_AUTH_KINDS_BY_EDITION[SELF_HOSTED]:
        problems.append(gettext('Jira Data Center takes a personal access token (Jira 8.14 or later): a user name '
                                'and password are not offered.'))

    if edition == CLOUD:
        username = values['username']
        if not username:
            problems.append(gettext('A Jira connection needs the e-mail of the account its API token belongs to.'))
        elif len(username) > JIRA_USERNAME_MAX_LEN or not _JIRA_EMAIL.match(username):
            problems.append(gettext('The e-mail is one address, at most %(max)s characters, without spaces.',
                                    max=JIRA_USERNAME_MAX_LEN))
    else:
        values['username'] = ''         # a personal access token carries its user

    host = ''
    if not values['web_url']:
        problems.append(gettext('A connection needs its address.'))
    elif len(values['web_url']) > URL_MAX_LEN:
        problems.append(gettext('The address is longer than %(max)s characters.', max=URL_MAX_LEN))
    elif edition in spec.editions:
        check = netcheck.check_admin_address(values['web_url'])
        try:
            web_url, cut = _jira_address(values['web_url']) if check.ok else (None, False)
        except ValueError:
            web_url, cut = None, False
        if not check.ok:
            problems.append(gettext('%(field)s: %(reason)s', field=gettext('Address'), reason=check.message))
        elif not web_url:
            problems.append(gettext('%(field)s: %(reason)s', field=gettext('Address'),
                                    reason=gettext('the address could not be read')))
        else:
            jira_host = _host_of(web_url)
            on_cloud_host = jira_host.endswith(providers.JIRA_CLOUD_SUFFIX)
            if edition == SELF_HOSTED and on_cloud_host:
                problems.append(gettext('This is a Jira Cloud site (*.atlassian.net): choose Jira Cloud.'))
            else:
                values['web_url'], host = web_url, jira_host
                if cut:
                    notes.append(gettext('Saved as %(address)s: the Jira address, without the API path.',
                                         address=web_url))
                if edition == CLOUD and not on_cloud_host:
                    notes.append(gettext('This is not an atlassian.net address. That is fine for a Jira Cloud site '
                                         'on its own domain; if Jira runs on your own server, choose Jira Data '
                                         'Center.'))

    if edition == CLOUD:
        # sec-082b I12: Jira Cloud's certificates are public (the site, a custom domain and api.atlassian.com alike);
        # a bundle would be the only trust store for them. Bitbucket Cloud's rule.
        values['ca_bundle_pem'] = ''
    elif values['ca_bundle_pem']:
        if len(values['ca_bundle_pem'].encode('utf-8')) > PEM_MAX_LEN:
            problems.append(gettext('The CA bundle is longer than %(max)s KiB.', max=PEM_MAX_LEN // 1024))
        else:
            try:
                ca_bundle_file(values['ca_bundle_pem'])
            except ValueError:
                problems.append(gettext('The CA bundle is not a list of PEM certificates.'))

    if secret:
        problem = _one_line_problem(secret)
        if problem:
            problems.append(problem)
    elif connection is None:
        if auth_kind == AUTH_PAT:
            problems.append(gettext('Enter the credential: a personal access token of the bot user.'))
        else:
            problems.append(gettext('Enter the credential: the API token of the account above.'))
    elif not clear_secret and connection.secret_setting_key and (
            connection.provider != 'jira' or connection.auth_kind != auth_kind
            or (connection.edition == CLOUD and edition == CLOUD
                and bool(providers.jira_gateway_cloud_id(connection.api_url)) != scoped)):
        # A scoped token and an unscoped one are different tokens: the stored one does not work after the switch.
        problems.append(gettext('Enter the new credential: the stored one is of another kind.'))
    elif not clear_secret and connection.secret_setting_key and origin_changed(
            connection, values['web_url'], api=False):
        problems.append(origin_changed_problem())

    own_id = connection.id if connection is not None else 0
    if values['name'] and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.name == values['name'], NativeIntegrationConnection.id != own_id).first():
        problems.append(gettext('A connection with this name already exists.'))
    if host and db.session.query(NativeIntegrationConnection.id).filter(
            NativeIntegrationConnection.host == host, NativeIntegrationConnection.id != own_id).first():
        problems.append(gettext('A connection for %(host)s already exists: one connection per host.', host=host))
    values['host'] = host
    if scoped and not problems:
        stored = providers.jira_gateway_cloud_id(connection.api_url) if connection is not None else None
        if stored and connection.web_url == values['web_url']:
            values['api_url'] = providers.jira_gateway_api_url(stored)      # the same site: its cloud id is known
        else:
            try:
                values['api_url'] = providers.jira_gateway_api_url(
                    cloud_id_of(values['web_url'], ca_bundle_pem=values['ca_bundle_pem'] or None))
            except CloudIdError as error:
                problems.append(_cloud_id_problem(error))
    return problems, notes


def save_jira(values, secret, *, connection=None, clear_secret=False, actor=None, commit=True):
    """Create (or, with `connection`, update) a Jira connection; a `SavedConnection`, or `ConnectionRefused` with the
    problems `validate_jira` found. `secret` is the API token or personal access token typed now ('' keeps the stored
    one; `clear_secret` drops it). Written like `save_bitbucket`: the row, the token and the audit rows (the token as
    `***`) in one transaction."""
    values = dict(values)
    secret = (secret or '').strip()
    if clear_secret and secret:
        clear_secret = False        # a new credential wins over "clear"
    problems, notes = validate_jira(values, secret, connection=connection, clear_secret=clear_secret)
    if problems:
        raise ConnectionRefused(problems)
    connection = _write_connection(
        'jira', values, secret, connection=connection, clear_secret=clear_secret, actor=actor, commit=commit,
        fields=JIRA_AUDITED_FIELDS, when_set=_JIRA_AUDITED_WHEN_SET,
        columns=provider_columns('jira', values))
    return SavedConnection(connection=connection, notes=tuple(notes))


# -- the provider columns and the test before save (INTG-TEST-BEFORE-SAVE) -------------------------------------------

def provider_columns(provider, values):
    """The columns a service-saved provider writes besides the shared ones (`apply_columns`), from its validated
    `values`: the one mapping `save_azure_devops`, `save_bitbucket`, `save_jira` and `unsaved_connection` use."""
    if provider == 'azure_devops':
        return {'api_url': None, 'tenant_id': values['tenant_id'] or None, 'app_id': values['app_id'] or None,
                'api_version': values['api_version'] or None}
    if provider == 'bitbucket':
        return {'api_url': values['api_url'] or None}
    if provider == 'jira':
        return {'username': values['username'] or None, 'api_url': values['api_url'] or None}
    raise ValueError(f'{provider} is not saved by the service layer')


def _service_secret(provider, values, secret):
    """The typed credential as the provider's `save_*` reads it: an Azure DevOps certificate normalised to `\\n` line
    ends, a Bitbucket or Jira token stripped."""
    if provider == 'azure_devops':
        from services.integrations.github_app import normalise_pem
        secret = secret or ''
        return normalise_pem(secret) if values.get('auth_kind') == AUTH_ENTRA_CERTIFICATE and secret else secret
    return (secret or '').strip()


def unsaved_secret(secret, connection, clear_secret):
    """The credential a test before save sends: the one typed now; on an existing connection's form an empty field
    means the stored one (the save's rule), unless "clear" is ticked; '' when there is none (the test then answers
    "No credential" without a request)."""
    if secret:
        return secret
    if connection is None or clear_secret:
        return ''
    return secret_of(connection, strict=True) or ''     # SEC-24: unreadable raises; the route answers the sentence


def transient_connection(fill, *, connection=None):
    """An unsaved `NativeIntegrationConnection` whose columns `fill(row)` sets as the save would (`apply_columns` for
    the service-saved providers, the form's own writer for GitLab and GitHub). It is never
    added to the session and names no credential setting (`secret_setting_key` None), so nothing reads a stored secret
    through it: the caller hands the credential to `run_test`. On an existing connection's form it carries that
    connection's id, so pacing is shared with the saved row; its token cache keys still differ (no `updated_at`), so
    a token minted for the saved row is never reused for changed values.

    INTG-TBS-F1: on the add form (no `connection`) the row has no id, which would make its pacing key
    `legacy:<provider>`, the bridge's. It gets `unsaved_key` (`unsaved:<provider>:<random>`, new for each test) instead,
    which `ScmHttpClient`/`IntegrationHttp.key`, the pacers and the token caches use; `forget_unsaved` drops what the
    test kept under it."""
    import uuid
    from models.native import NativeIntegrationConnection
    transient = NativeIntegrationConnection()
    fill(transient)
    transient.secret_setting_key = None
    transient.id = connection.id if connection is not None else None
    if connection is None:
        transient.unsaved_key = f'unsaved:{transient.provider}:{uuid.uuid4().hex}'
    return transient


def forget_unsaved(transient):
    """Drop what an add form's test before save kept in this process under its own key (the tokens and held failures
    of `github_app` and `azure_devops_auth`, and its pacer's entry), so nothing minted for an unsaved test outlives
    the request. No-op for an edit form's (it carries the saved id, and its keys are not dropped here)."""
    key = getattr(transient, 'unsaved_key', None)
    if not key or getattr(transient, 'id', None) is not None:
        return
    from services.integrations import azure_devops_auth, github_app
    github_app.forget_tokens(key)
    azure_devops_auth.forget_tokens(key)
    # The pacer's entry under the test's own key (one per test, otherwise kept for the life of the process). The
    # provider's `unsaved:<provider>` cool-down is another key and stays.
    from services.integrations.scm import _common
    _common.reset_pacing(key)


_SERVICE_VALIDATORS = {'azure_devops': 'validate_azure_devops', 'bitbucket': 'validate_bitbucket',
                       'jira': 'validate_jira'}


def unsaved_connection(values, secret, *, connection=None, clear_secret=False):
    """The test before save for a provider the service layer saves (Azure DevOps, Bitbucket, Jira): (problems,
    transient, secret). The posted `values` and `secret` go through exactly the save's preparation and its
    `validate_*` (the address through `netcheck`, one connection per host and per name, a stored credential never
    reused for another kind or another origin); with problems the transient is None and nothing is called. Nothing is
    written: no row, no setting (the caller audits the test)."""
    provider = values.get('provider')
    validate = globals()[_SERVICE_VALIDATORS[provider]]
    values = dict(values)
    secret = _service_secret(provider, values, secret)
    if clear_secret and secret:
        clear_secret = False        # a new credential wins over "clear", as on save
    problems, _notes = validate(values, secret, connection=connection, clear_secret=clear_secret)
    if problems:
        return list(problems), None, None
    columns = provider_columns(provider, values)
    transient = transient_connection(lambda row: apply_columns(row, provider, values, columns), connection=connection)
    return [], transient, unsaved_secret(secret, connection, clear_secret)
