"""services/integrations/providers.py -- the providers a connection can be made to (INTG-03 part A, §3.1).

One row per provider: its display name, whether a connection to it can be made in this release, the editions and
credential kinds a connection form offers, how its API address follows from its web address, the user name a clone
sends with the token, and where its adapter classes live (dotted paths, so reading the table imports nothing).

INTG-03 opened GitLab (D2): GitLab.com and self-managed, several instances. INTG-04 part A opens GitHub: github.com,
GHE.com (Enterprise Cloud with data residency) and GitHub Enterprise Server, SCM only (its issues stay on the legacy
`GITHUB_API_TOKEN` until INTG-05, D11). INTG-05 part C opens Jira Cloud: issues only, e-mail and API token
(`basic_email_token`), its API address `<site>/rest/api/3` (C-2: the version is in the address, the adapter's paths
are version-less). INTG-06 part B adds Jira Data Center (`self_hosted`): a personal access token (`pat`, sent as
`Authorization: Bearer`, K21 a) and the API address `<address>/rest/api/2`, the context path kept. INTG-07 part A fills Azure
DevOps: Services (`https://dev.azure.com/<org>`, one organization per installation, K19 a) and Server (a collection
address), with a Microsoft Entra service principal (client secret or certificate; Services only) or a personal
access token; INTG-05 part D builds the Azure Boards adapter from such a connection. INTG-08 part A fills Bitbucket:
Cloud (`https://bitbucket.org/<workspace>`, one workspace per installation, K26 a; its API on its own host,
`https://api.bitbucket.org/2.0`) and Data Center (the installation address with its context path; API
`<address>/rest/api/latest`), SCM only, with an API token or an access token (Cloud) or an HTTP access token (Data
Center), all three sent as `Authorization: Bearer` (K27 a). The order is the recommended provider order (K1 a), which
the form follows.

Part B's connection page and `connections.py` read it: the form offers what a row says, and `connections.scm_provider`
builds the class `scm_class` names.
"""
import re
from dataclasses import dataclass, field

CLOUD = 'cloud'
SELF_HOSTED = 'self_hosted'
#: GitHub Enterprise Cloud with data residency: `https://<subdomain>.ghe.com`, API at `https://api.<subdomain>.ghe.com`.
GHE_COM = 'ghe_com'

#: Credential kinds. `auto` is never offered on a form: it is the bridge's legacy connection built from
#: `GITLAB_API_TOKEN`, whose header today is guessed from the token's form (`GitLabService._get_auth_header`).
AUTH_PRIVATE_TOKEN = 'private_token'
AUTH_BEARER = 'bearer'
AUTH_AUTO = 'auto'
AUTH_NONE = 'none'
#: INTG-04: a GitHub App. The connection's secret is the App's private key (PEM), which never goes into
#: `IntegrationHttp` (D4): `services/integrations/github_app.py` signs a JWT with it and mints installation tokens,
#: and those are sent as `Authorization: Bearer`.
AUTH_GITHUB_APP = 'github_app'
#: INTG-04: a GitHub personal access token (fine-grained recommended; a classic one is accepted with a warning).
AUTH_PAT = 'pat'
#: INTG-05 part C: Jira Cloud's e-mail and API token, sent as `Authorization: Basic <e-mail:token>`. The e-mail is the
#: connection's `username` (not a secret); the token is its secret.
AUTH_BASIC_EMAIL_TOKEN = 'basic_email_token'
#: Jira Cloud's REST API v3, appended to the site address (C-2).
JIRA_CLOUD_API_PATH = '/rest/api/3'
#: INTG-06 part B (D2): Jira Data Center's REST API v2, appended to the installation address with its context path.
JIRA_DC_API_PATH = '/rest/api/2'
#: INTG-06 part C (D15): a scoped API token or a service account's token is not accepted on the site's address; its
#: requests go to Atlassian's API gateway, `https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`, where the cloud id
#: is the site's (`<site>/_edge/tenant_info`). The connection stays a Jira Cloud one with `basic_email_token`; its
#: `api_url` column holds the gateway address (no new column) and its `web_url` stays the site, for browse links.
JIRA_GATEWAY_HOST = 'api.atlassian.com'
JIRA_GATEWAY_ROOT = f'https://{JIRA_GATEWAY_HOST}/ex/jira'
#: The path of the lookup, at the site's origin (never at a context path).
JIRA_TENANT_INFO_PATH = '/_edge/tenant_info'
#: The credential kind each Jira edition takes (K21 a: Data Center a personal access token only, no user name and
#: password). The form offers these; `connections.validate_jira` refuses the others.
JIRA_AUTH_KINDS_BY_EDITION = {CLOUD: (AUTH_BASIC_EMAIL_TOKEN,), SELF_HOSTED: (AUTH_PAT,)}
#: Jira Cloud's site hosts (a custom domain is possible, so a Cloud address elsewhere is a note, not a refusal).
JIRA_CLOUD_SUFFIX = '.atlassian.net'
#: INTG-07: a Microsoft Entra service principal (Azure DevOps Services only). The stored secret is its client secret,
#: or its certificate and private key (one PEM); `services/integrations/azure_devops_auth.py` trades it for an access
#: token, which is sent as `Authorization: Bearer` per request (D4: it is longer than `IntegrationHttp`'s 512).
AUTH_ENTRA_SECRET = 'entra_secret'
AUTH_ENTRA_CERTIFICATE = 'entra_certificate'
#: INTG-07: an Azure DevOps personal access token, sent as `Authorization: Basic base64(":" + PAT)` (empty user name).
AUTH_BASIC_PAT = 'basic_pat'
#: The kinds whose stored secret never goes into `IntegrationHttp` as its credential: it is a key or a client secret
#: the provider signs or trades for a token, and the token goes in a request header (INTG-04 D4, INTG-07 D17).
#: `connections.scm_provider` and `connections.run_test` give these providers no client of the connection's own.
HEADER_ONLY_AUTH_KINDS = frozenset({AUTH_GITHUB_APP, AUTH_ENTRA_SECRET, AUTH_ENTRA_CERTIFICATE})
#: INTG-08 (D3, K27 a): Bitbucket's three credential kinds, each one token sent as `Authorization: Bearer`. Cloud takes an
#: Atlassian account's API token (scoped, expiring) or a workspace, project or repository access token; Data Center an
#: HTTP access token (personal, project or repository). No Basic, no app password (switched off 2026-07-28), no OAuth.
AUTH_BITBUCKET_API_TOKEN = 'bitbucket_api_token'
AUTH_BITBUCKET_ACCESS_TOKEN = 'bitbucket_access_token'
AUTH_BITBUCKET_HTTP_TOKEN = 'bitbucket_http_token'
BITBUCKET_AUTH_KINDS = (AUTH_BITBUCKET_API_TOKEN, AUTH_BITBUCKET_ACCESS_TOKEN, AUTH_BITBUCKET_HTTP_TOKEN)
#: The kinds each Bitbucket edition takes (the form offers these, `connections.validate_bitbucket` refuses the others).
BITBUCKET_AUTH_KINDS_BY_EDITION = {CLOUD: (AUTH_BITBUCKET_API_TOKEN, AUTH_BITBUCKET_ACCESS_TOKEN),
                                   SELF_HOSTED: (AUTH_BITBUCKET_HTTP_TOKEN,)}

GITHUB_CLOUD_WEB_URL = 'https://github.com'
GITHUB_CLOUD_API_URL = 'https://api.github.com'
GHE_COM_SUFFIX = '.ghe.com'
#: The extra hosts a connection's host also answers for: a repository address on `www.github.com` belongs to the
#: github.com connection (today's `GITHUB_HOSTS` rule).
HOST_ALIASES = {'github.com': ('www.github.com',)}

#: INTG-07: Azure DevOps Services' host. One connection per host (INTG-03 D5) means one Services organization per
#: installation (K19 a); its legacy address `https://<org>.visualstudio.com` is an alias of that one organization's
#: connection only (`host_aliases_for`), never of `dev.azure.com` as a whole.
AZURE_DEVOPS_SERVICES_HOST = 'dev.azure.com'
AZURE_DEVOPS_LEGACY_SUFFIX = '.visualstudio.com'

#: INTG-08 (D1): Bitbucket Cloud's web host and its API, which lives on a host of its own (fixed: an administrator never
#: types it). Data Center's API is `<installation address>/rest/api/latest` (`latest` is REST 1.0).
BITBUCKET_CLOUD_HOST = 'bitbucket.org'
BITBUCKET_CLOUD_API_URL = 'https://api.bitbucket.org/2.0'
BITBUCKET_DC_API_PATH = '/rest/api/latest'
#: A Bitbucket Cloud workspace slug as an address names it (lower case; plan §3.13).
BITBUCKET_WORKSPACE_SLUG = re.compile(r'^[a-z0-9_-]{1,64}$')


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    label: str                          # a product name: not translated
    enabled: bool = False               # whether a connection to it can be made in this release
    editions: tuple = ()
    auth_kinds: tuple = ()
    cloud_web_url: str | None = None
    api_path: str = ''                  # appended to the web address to reach the API
    clone_username: str | None = None
    capabilities: frozenset = field(default_factory=frozenset)
    tracker_class: str | None = None    # dotted path of the IssueTracker adapter
    scm_class: str | None = None        # dotted path of the ScmProvider
    #: (edition, web_url) -> API address, for a provider whose API address is not `web_url + api_path` (GitHub).
    api_url_of: object = None

    def api_url(self, web_url, edition=None):
        """The API address for a connection whose web address is `web_url` (no trailing slash)."""
        if not self.enabled:
            raise ValueError(f'{self.label} connections are not available yet')
        if self.api_url_of is not None:
            return self.api_url_of(edition, web_url)
        return (web_url or '').rstrip('/') + self.api_path


def ghe_com_subdomain(host):
    """The subdomain of a GHE.com host (`octocorp.ghe.com` -> `octocorp`), or None for any other host: one DNS label
    in front of `.ghe.com`, nothing more."""
    host = str(host or '').strip().rstrip('.').lower()
    if not host.endswith(GHE_COM_SUFFIX):
        return None
    label = host[:-len(GHE_COM_SUFFIX)]
    if not label or '.' in label or label.startswith('-') or label.endswith('-') or not all(
            ch.isalnum() or ch == '-' for ch in label) or not label.isascii():
        return None
    return label


def _github_api_url(edition, web_url):
    """GitHub's three API addresses (GitHub docs, read 2026-10-04): `https://api.github.com`;
    `https://api.<subdomain>.ghe.com`; `<web address>/api/v3` on Enterprise Server."""
    if edition == CLOUD:
        return GITHUB_CLOUD_API_URL
    web_url = (web_url or '').rstrip('/')
    if edition == GHE_COM:
        from urllib.parse import urlsplit
        subdomain = ghe_com_subdomain(urlsplit(web_url).hostname)
        if subdomain is None:
            raise ValueError('a GHE.com address is https://<subdomain>.ghe.com')
        return f'https://api.{subdomain}{GHE_COM_SUFFIX}'
    return web_url + '/api/v3'


def _jira_api_url(edition, web_url):
    """Jira's two API roots (D2): `<site>/rest/api/3` on Cloud, `<address>/rest/api/2` on Data Center, where the
    address keeps its context path (`https://jira.corp.example/jira/rest/api/2`)."""
    return (web_url or '').rstrip('/') + (JIRA_DC_API_PATH if edition == SELF_HOSTED else JIRA_CLOUD_API_PATH)


def _canonical_uuid(value):
    """`value` as a lower-case, hyphenated UUID, or None. Only text of exactly that shape: no braces, no urn, no
    whitespace, no path."""
    import re
    import uuid
    text = value if isinstance(value, str) else ''
    if not re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', text):
        return None
    try:
        return str(uuid.UUID(text))
    except ValueError:
        return None


def jira_gateway_api_url(cloud_id):
    """The gateway address of a Jira Cloud site's REST API v3 (D15). ValueError when `cloud_id` is not a UUID: nothing
    else is ever put into an address."""
    canonical = _canonical_uuid(cloud_id)
    if canonical is None:
        raise ValueError('a Jira cloud id is a UUID')
    return f'{JIRA_GATEWAY_ROOT}/{canonical}{JIRA_CLOUD_API_PATH}'


def jira_gateway_cloud_id(api_url):
    """The cloud id of a Jira gateway address (`https://api.atlassian.com/ex/jira/<id>/rest/api/3`), or None for any
    other address: the way a saved connection says it uses a scoped token."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(api_url or '').strip())
        port = parts.port
    except ValueError:
        return None
    if (parts.scheme != 'https' or (parts.hostname or '').lower() != JIRA_GATEWAY_HOST or port is not None
            or parts.username is not None or parts.query or parts.fragment):
        return None
    segments = parts.path.rstrip('/').split('/')
    expected = ['', 'ex', 'jira', None] + JIRA_CLOUD_API_PATH.strip('/').split('/')
    if len(segments) != len(expected) or any(want is not None and got != want
                                             for got, want in zip(segments, expected)):
        return None
    return _canonical_uuid(segments[3])


def _bitbucket_api_url(edition, web_url):
    """Bitbucket's two API roots (D1): Cloud's is fixed, `https://api.bitbucket.org/2.0`, whatever the workspace; Data
    Center's is the installation address (with its context path) plus `/rest/api/latest`."""
    if edition == CLOUD:
        return BITBUCKET_CLOUD_API_URL
    return (web_url or '').rstrip('/') + BITBUCKET_DC_API_PATH


def bitbucket_workspace(web_url):
    """The workspace of a Bitbucket Cloud address (`https://bitbucket.org/Octo-Corp/` -> `octo-corp`), or None when
    the address is not one: https, host `bitbucket.org`, exactly one path segment that is a workspace slug (not a
    `{uuid}`, which a slug pattern refuses)."""
    from urllib.parse import unquote, urlsplit
    try:
        parts = urlsplit(str(web_url or '').strip())
        host = (parts.hostname or '').lower()
    except ValueError:
        return None
    if parts.scheme.lower() != 'https' or host != BITBUCKET_CLOUD_HOST or parts.query or parts.fragment:
        return None
    segments = [segment for segment in parts.path.split('/') if segment]
    if len(segments) != 1:
        return None
    workspace = unquote(segments[0]).lower()
    return workspace if BITBUCKET_WORKSPACE_SLUG.match(workspace) else None


PROVIDERS = {
    'gitlab': ProviderSpec(
        name='gitlab', label='GitLab', enabled=True,
        editions=(CLOUD, SELF_HOSTED),
        auth_kinds=(AUTH_PRIVATE_TOKEN, AUTH_BEARER),
        cloud_web_url='https://gitlab.com',
        api_path='/api/v4',
        clone_username='oauth2',
        capabilities=frozenset({'scm', 'issues'}),
        tracker_class='services.issue_tracker.gitlab.GitLabTrackerService',
        scm_class='services.integrations.scm.gitlab.GitLabScmProvider',
    ),
    # INTG-04 part A: SCM (D11); `x-access-token` is the user name GitHub documents for a token in a clone. INTG-05
    # part B builds the issue adapter from a connection with Issues on (`registry.CONNECTION_TRACKERS`); part E names
    # its class here, so `registry.SUPPORTED_TRACKERS` comes from this table. `capabilities` is INTG-04's and unchanged.
    'github': ProviderSpec(
        name='github', label='GitHub', enabled=True,
        editions=(CLOUD, GHE_COM, SELF_HOSTED),
        auth_kinds=(AUTH_GITHUB_APP, AUTH_PAT),
        cloud_web_url=GITHUB_CLOUD_WEB_URL,
        clone_username='x-access-token',
        capabilities=frozenset({'scm'}),
        tracker_class='services.issue_tracker.github.GitHubTrackerService',
        scm_class='services.integrations.scm.github.GitHubScmProvider',
        api_url_of=_github_api_url,
    ),
    # INTG-05 part C: Jira Cloud, issues only. Every site has its own address (`https://<site>.atlassian.net`), so
    # there is no fixed cloud address; the API address is `<site>/rest/api/3`. INTG-06 part B: Jira Data Center
    # (`self_hosted`), `<address>/rest/api/2` with a personal access token. One adapter for both (D3).
    'jira': ProviderSpec(
        name='jira', label='Jira', enabled=True,
        editions=(CLOUD, SELF_HOSTED),
        auth_kinds=(AUTH_BASIC_EMAIL_TOKEN, AUTH_PAT),
        capabilities=frozenset({'issues'}),
        tracker_class='services.issue_tracker.jira.JiraTrackerService',
        api_url_of=_jira_api_url,
    ),
    # INTG-07 part A: one row for Services and Server (D1: the API address is the organization's or collection's own
    # address); Entra is Services only (`services.integrations.connections.validate_azure_devops` refuses it on
    # Server). A PAT clones with any user name but an empty one (D12: `pat`). Since INTG-05 part D the Boards adapter
    # is built from the connection when Issues are on (`registry.CONNECTION_TRACKERS`).
    'azure_devops': ProviderSpec(
        name='azure_devops', label='Azure DevOps', enabled=True,
        editions=(CLOUD, SELF_HOSTED),
        auth_kinds=(AUTH_ENTRA_SECRET, AUTH_ENTRA_CERTIFICATE, AUTH_BASIC_PAT),
        clone_username='pat',
        capabilities=frozenset({'scm', 'issues'}),
        tracker_class='services.issue_tracker.azure_devops.AzureDevOpsTrackerService',
        scm_class='services.integrations.scm.azure_devops.AzureDevOpsScmProvider',
        api_url_of=lambda edition, web_url: (web_url or '').rstrip('/'),
    ),
    # INTG-08 part A: Cloud and Data Center in one row (D1: the API address follows the edition); SCM only (D2: Bitbucket
    # Cloud removed its issue tracker on 2026-08-20 and Data Center never had one, so issues go to Jira). `x-token-auth`
    # is the clone user name for every kind on both editions (D11).
    'bitbucket': ProviderSpec(
        name='bitbucket', label='Bitbucket', enabled=True,
        editions=(CLOUD, SELF_HOSTED),
        auth_kinds=BITBUCKET_AUTH_KINDS,
        clone_username='x-token-auth',
        capabilities=frozenset({'scm'}),
        scm_class='services.integrations.scm.bitbucket.BitbucketScmProvider',
        api_url_of=_bitbucket_api_url,
    ),
}


def provider(name):
    """The row for `name`; ValueError for a provider that is not in the table."""
    try:
        return PROVIDERS[name]
    except KeyError:
        raise ValueError(f'unknown provider {name!r}') from None


def enabled_providers():
    return [spec for spec in PROVIDERS.values() if spec.enabled]


def label_of(name):
    """The display name of `name`, or the name itself for one the table does not know."""
    spec = PROVIDERS.get(name)
    return spec.label if spec else str(name)


def api_url(name, edition, web_url):
    """The API address of a connection: GitLab's is `<web address>/api/v4`, for GitLab.com and self-managed alike;
    GitHub's follows its edition (`_github_api_url`); Jira's is `<site>/rest/api/3` on Cloud and `<address>/rest/api/2`
    on Data Center (`_jira_api_url`); Bitbucket's follows its edition (`_bitbucket_api_url`)."""
    spec = provider(name)
    if edition not in spec.editions:
        raise ValueError(f'{spec.label} has no {edition!r} edition')
    return spec.api_url(web_url, edition)


def host_aliases(host):
    """The other hosts a connection whose host is `host` answers for (`www.github.com` for `github.com`)."""
    return HOST_ALIASES.get(str(host or '').lower(), ())


def azure_devops_organization(web_url):
    """The organization of an Azure DevOps Services address (`https://dev.azure.com/Fabrikam` -> `fabrikam`), or None
    when the address is not one: host `dev.azure.com` and exactly one path segment."""
    from urllib.parse import unquote, urlsplit
    try:
        parts = urlsplit(str(web_url or '').strip())
        host = (parts.hostname or '').lower()
    except ValueError:
        return None
    segments = [segment for segment in parts.path.split('/') if segment]
    if host != AZURE_DEVOPS_SERVICES_HOST or len(segments) != 1:
        return None
    return unquote(segments[0]).lower() or None


def host_aliases_for(connection):
    """The other hosts `connection` answers for. An Azure DevOps Services connection's depend on its organization
    (D3: `{org}.visualstudio.com`); every other connection's are its host's (`host_aliases`)."""
    if getattr(connection, 'provider', None) == 'azure_devops' and getattr(connection, 'edition', None) == CLOUD:
        organization = azure_devops_organization(getattr(connection, 'web_url', None))
        return (f'{organization}{AZURE_DEVOPS_LEGACY_SUFFIX}',) if organization else ()
    return host_aliases(getattr(connection, 'host', None))
