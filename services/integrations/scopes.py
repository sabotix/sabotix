"""services/integrations/scopes.py -- what an SCM connection's token needs: provider x credential kind x feature (INTG-14 part A).

One table, as data, for what the dashboard asks of a token: the scope, permission or role a provider names, which feature
needs it, and what breaks without it. The connection form's "what this token needs" card (part B), the connection test's
feature summary and least-privilege warnings (parts C1-C3), the role chips (part D) and the setup documents (part E) all
read this table; none of them spells a scope name of its own. A scope that changes is changed here once.

Nothing in this module sends a request, reads the database or the settings: it is data and pure functions. A caller that
tested a token passes what the provider said in a `detected` dictionary, and the functions below turn it into a
per-feature answer. The contract of `detected` (every key optional; a missing key means "not read"):

    scopes                list of the scope or permission names the provider reported for the token, in the same
                          spelling as this table (`read_api`, `repo`, `Contents: read`, `read:repository:bitbucket`), or
                          None when the provider cannot say (a GitHub fine-grained token, an Azure DevOps personal
                          access token, Bitbucket Data Center, an old GitLab). None is "unknown", never "none".
    scope_source          where `scopes` came from: 'self' (GitLab `personal_access_tokens/self`), 'x-oauth-scopes'
                          (GitHub classic), 'app' (GitHub `GET /app` / the installation token's `permissions`; see
                          `github_permission_scopes`), '403-detail' (Bitbucket Cloud's `error.detail.granted`).
    expires_at            a datetime (aware, or naive meaning UTC) or None.
    token_kind            'personal', 'project', 'group' (GitLab), 'classic', 'fine_grained', 'app' (GitHub), 'pat', 'entra'
                          (Azure DevOps), 'api_token', 'access_token', 'http_token' (Bitbucket) or None.
    login                 who the token signs in as, or None.
    probes                {feature: True/False/None}: a cheap request that exercised a feature. True is proof, False is
                          the provider refusing it, None or absent is "not tried".
    repository_selection  GitHub's 'all' or 'selected', or None.

Decision K41 (a): a token with more than it needs gets a *warning*, never a refusal. `least_privilege` and
`expiry_warning` therefore only return sentences; no function here decides to reject a credential, and a caller that
later wants the stricter answers (K41 b, c) makes them from the same lists.

The scope names are the providers' own and are never translated; the explanations around them are (`lazy_gettext` for
the fixed texts; the texts that carry a name a provider sent use the eager `gettext`, which Jinja escapes: a lazy string
is rendered unescaped).

Sources, read 2026-10-07 (internal plan INTG-14 §9): GitLab access token scopes and roles
([G1]-[G3]), GitHub permissions for fine-grained tokens and OAuth scopes ([H2], [H3]), Azure DevOps OAuth scopes ([A4]),
Bitbucket API token and access token scopes ([B5]), HTTP access tokens ([D2]).
"""
from dataclasses import dataclass
from datetime import timezone
from typing import NamedTuple

from flask_babel import gettext, lazy_gettext

from services.integrations import providers

# -- features ----------------------------------------------------------------------------------------------------------

DISCOVERY = 'discovery'
REFS_TREE_FILE = 'refs_tree_file'
CLONE = 'clone'
DEPENDENCY_UPDATES = 'dependency_updates'
ISSUES = 'issues'
READBACK = 'readback'
USER_LOOKUP = 'user_lookup'
WEBHOOK = 'webhook'


@dataclass(frozen=True)
class Feature:
    key: str
    label: object                       # lazy text
    issues_only: bool = False           # a feature that exists only when the connection's Issues box is ticked


#: The features that use a connection's credential, in the order every card and table lists them. `refs_tree_file` is
#: the ref -> SHA lookup, the file tree and file contents (manifest detection, AI review, the DAST route source);
#: `clone` is the manual scan's git clone; `webhook` is an information row: the token is not used for it.
FEATURES = (
    Feature(DISCOVERY, lazy_gettext('Repository discovery')),
    Feature(REFS_TREE_FILE, lazy_gettext('Refs, trees and files')),
    Feature(CLONE, lazy_gettext('Manual scan (clone)')),
    Feature(DEPENDENCY_UPDATES, lazy_gettext('Dependency updates')),
    Feature(ISSUES, lazy_gettext('Issues (open, comment, close, reopen)'), issues_only=True),
    Feature(READBACK, lazy_gettext('Issue read-back (polling)'), issues_only=True),
    Feature(USER_LOOKUP, lazy_gettext('Assignee lookup by e-mail'), issues_only=True),
    Feature(WEBHOOK, lazy_gettext('Webhook')),
)
FEATURE_KEYS = tuple(feature.key for feature in FEATURES)
_FEATURES = {feature.key: feature for feature in FEATURES}

#: `feature_availability` states. `missing` is only ever what a provider said (a scope list that lacks the scope, or a
#: refused probe); `unknown` is everything else, and is never shown as available.
OK = 'ok'
MISSING = 'missing'
UNKNOWN = 'unknown'
OFF = 'off'
INFO = 'info'
STATES = (OK, MISSING, UNKNOWN, OFF, INFO)

#: A token that expires within this many days gets a warning (a code constant: nobody tunes it).
TOKEN_EXPIRY_WARN_DAYS = 14

#: Scopes a GitLab token of this connection never needs (plan §3.7): any of them present is a warning. `api` is judged
#: separately: it is the right scope while Issues is on and more than needed while it is off.
GITLAB_UNNEEDED_SCOPES = ('sudo', 'admin_mode', 'write_repository', 'write_registry', 'read_registry', 'create_runner',
                          'manage_runner', 'k8s_proxy', 'ai_features', 'read_service_ping', 'read_virtual_registry',
                          'write_virtual_registry')
#: GitHub classic scopes with far more than a read-and-issues connection needs.
GITHUB_CLASSIC_OVERBROAD = ('admin:', 'delete_repo', 'workflow', 'write:')
#: Bitbucket Cloud's granular API token scopes start with the verb (`write:repository:bitbucket`); an access token's
#: end with it (`repository:write`).
BITBUCKET_OVERBROAD_PREFIXES = ('write:', 'admin:', 'delete:')
BITBUCKET_OVERBROAD_SUFFIXES = (':write', ':admin', ':delete')

#: A scope that makes another redundant in a copy-and-paste list (`api` already includes `read_api`).
_SUPERSEDES = {'gitlab': {'api': ('read_api',)}}

#: The text of a scope where the bare name does not say what to tick (Azure DevOps' form and Bitbucket's access token
#: screens name them differently). The scope name stays the first thing shown.
SCOPE_LABELS = {
    ('azure_devops', 'vso.code'): lazy_gettext('Code (Read)'),
    ('azure_devops', 'vso.project'): lazy_gettext('Project and team (Read)'),
    ('azure_devops', 'vso.work_write'): lazy_gettext('Work Items (Read & write)'),
    ('bitbucket', 'repository'): lazy_gettext('Repositories: Read'),
    ('bitbucket', 'pullrequest'): lazy_gettext('Pull requests: Read'),
}


# -- the table ---------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Requirement:
    """What one feature needs of a token of one credential kind.

    `scopes` are all required (the least that works); `alternatives` are broader scopes of which any one also satisfies
    the feature (`api` for `read_api`); `limited` are scopes that satisfy it only in part (GitHub's `public_repo`:
    public repositories only), the explanation being `note`. `role` is the role or membership rule per project, and
    `without` what stops working when the requirement is not met. An empty `scopes` means that no scope the provider
    reports decides the feature (a role does, or it is an information row)."""
    feature: str
    scopes: tuple = ()
    alternatives: tuple = ()
    role: object = None
    without: object = None
    limited: tuple = ()
    note: object = None

    @property
    def label(self):
        return _FEATURES[self.feature].label

    @property
    def issues_only(self):
        return _FEATURES[self.feature].issues_only


@dataclass(frozen=True)
class Profile:
    """One credential kind's row of the table: its requirements and the words around them. `where` is a lazy text or a
    `{edition: text}` dictionary with a `'*'` default. `role_rule` is the one-sentence membership rule the copyable list
    ends with, `role_rule_issues` what it gains while Issues is on; `avoid` are scopes the token should not carry."""
    requirements: tuple
    where: object
    kind_hint: object = None
    role_rule: object = None
    role_rule_issues: object = None
    avoid: tuple = ()


def _req(feature, scopes=(), alternatives=(), role=None, without=None, limited=(), note=None):
    return Requirement(feature, tuple(scopes), tuple(alternatives), role, without, tuple(limited), note)


# Shared sentences ---------------------------------------------------------------------------------------------------

_WEBHOOK_BY_PERSON = lazy_gettext('The hook is registered on the provider by a person; the token is not used for it.')
_NO_ASSIGNEE = lazy_gettext('The assignee stays empty; the issue is still opened.')
_NO_SCM_FILES = lazy_gettext('No branch or tag SHA and no manifest detection; AI review cannot read files.')
_NO_CLONE = lazy_gettext('A manual scan fails at the clone.')
_NO_DEPS = lazy_gettext('The Dependency updates page is empty.')
_NO_READBACK = lazy_gettext('Polling the issues back reports a partial result.')
_NO_LIST = lazy_gettext('The repository list is empty or the request is refused.')
_NO_ISSUES = lazy_gettext('Opening, commenting, closing and reopening issues is refused; the issue binding check says '
                          'so.')
_INSTALL_IS_ACCESS = lazy_gettext('No role: the installation is the access. Install the App on the repositories to '
                                  'read.')

# GitLab -------------------------------------------------------------------------------------------------------------

_GITLAB = Profile(
    where=lazy_gettext('Group › Settings › Access tokens (a group token), Project › Settings › Access tokens (a '
                       'project token) or your avatar › Edit profile › Access tokens (a personal token).'),
    kind_hint=lazy_gettext('Recommended: a group access token, one token for a whole group, its bot user is not a '
                           'person. A project access token covers one project. A personal access token only for an '
                           'account dedicated to the dashboard.'),
    role_rule=lazy_gettext('Reporter, on the group or project the token belongs to. Developer is not needed; a Guest '
                           'cannot read the code of a private project.'),
    avoid=GITLAB_UNNEEDED_SCOPES,
    requirements=(
        _req(DISCOVERY, ('read_api',), ('api',),
             role=lazy_gettext('Membership is not required for internal and public projects (self-managed; GitLab.com '
                               'has no internal projects). A private project needs the account to be a member: Guest '
                               'is enough to list it.'),
             without=_NO_LIST),
        _req(REFS_TREE_FILE, ('read_api',), ('api',),
             role=lazy_gettext('Reporter in a private project (a Guest sees code only in public and internal '
                               'projects).'),
             without=_NO_SCM_FILES),
        _req(CLONE, ('read_repository',), ('api',),
             role=lazy_gettext('Reporter in a private project (Pull project code).'),
             without=_NO_CLONE),
        _req(DEPENDENCY_UPDATES, ('read_api',), ('api',),
             role=lazy_gettext('A Guest sees merge requests in public and internal projects, Reporter in a private '
                               'one.'),
             without=_NO_DEPS),
        _req(ISSUES, ('api',),
             role=lazy_gettext('Reporter. A Guest can open a confidential issue but sees only its own, and editing the '
                               'due date or labels needs Planner or higher.'),
             without=_NO_ISSUES),
        _req(READBACK, ('read_api',), ('api',),
             role=lazy_gettext('Reporter (the safe rule: a Reporter sees every issue, the author only its own).'),
             without=_NO_READBACK),
        _req(USER_LOOKUP, ('read_api',), ('api',),
             note=lazy_gettext('A token that is not an administrator matches only an e-mail address the user made '
                               'public.'),
             without=_NO_ASSIGNEE),
        _req(WEBHOOK, role=lazy_gettext('The person who registers the hook in GitLab needs the Maintainer role in the '
                                        'project; the token is not used.')),
    ))

# GitHub -------------------------------------------------------------------------------------------------------------

_GH_METADATA = 'Metadata: read'
_GH_CONTENTS = 'Contents: read'
_GH_PULLS = 'Pull requests: read'
_GH_ISSUES = 'Issues: read and write'

_GITHUB_WEBHOOK = lazy_gettext("The App's own webhook stays inactive; a repository or organization webhook is registered "
                               "by a person with admin rights, the token is not used.")
_GITHUB_PAT_WEBHOOK = lazy_gettext('A repository or organization webhook is registered by a person with admin rights; '
                                   'the token is not used.')
_GITHUB_LOOKUP_NOTE = lazy_gettext('GitHub lists no permission for the user search; when it returns nothing the '
                                   'assignee stays empty.')


def _github_requirements(*, discovery, contents, pulls, issues, role=None, webhook, lookup=(), discovery_limited=(),
                         discovery_note=None, issue_role=None):
    return (
        _req(DISCOVERY, discovery, role=role, without=_NO_LIST, limited=discovery_limited, note=discovery_note),
        _req(REFS_TREE_FILE, contents, without=_NO_SCM_FILES),
        _req(CLONE, contents, without=_NO_CLONE),
        _req(DEPENDENCY_UPDATES, pulls, without=_NO_DEPS),
        _req(ISSUES, issues, role=issue_role, without=_NO_ISSUES),
        _req(READBACK, issues, without=_NO_READBACK),
        _req(USER_LOOKUP, lookup, note=_GITHUB_LOOKUP_NOTE, without=_NO_ASSIGNEE),
        _req(WEBHOOK, role=webhook),
    )


_GITHUB_APP = Profile(
    where=lazy_gettext('GitHub › Settings › Developer settings › GitHub Apps › your App › Permissions & events '
                       '(Repository permissions).'),
    kind_hint=lazy_gettext('Recommended: installation tokens are short-lived and narrowed to the repositories and '
                           'permissions below. Nothing else is needed.'),
    role_rule=_INSTALL_IS_ACCESS,
    requirements=_github_requirements(
        discovery=(_GH_METADATA,), contents=(_GH_CONTENTS,), pulls=(_GH_PULLS,), issues=(_GH_ISSUES, _GH_METADATA),
        role=_INSTALL_IS_ACCESS, webhook=_GITHUB_WEBHOOK))

_GITHUB_PAT = Profile(
    where=lazy_gettext('GitHub › Settings › Developer settings › Personal access tokens › Fine-grained tokens.'),
    kind_hint=lazy_gettext('A fine-grained token (github_pat_…): resource owner is the account or organization that '
                           'owns the repositories, repository access only the repositories to scan.'),
    role_rule=lazy_gettext('Read access to the repositories. With Issues on, setting labels and assignees needs push '
                           'access to the repository.'),
    requirements=_github_requirements(
        discovery=(_GH_METADATA,), contents=(_GH_CONTENTS,), pulls=(_GH_PULLS,), issues=(_GH_ISSUES, _GH_METADATA),
        role=lazy_gettext('Only the repositories chosen under "Only select repositories" are listed.'),
        issue_role=lazy_gettext('Labels and assignees need push access to the repository.'),
        webhook=_GITHUB_PAT_WEBHOOK))

_GITHUB_PAT_CLASSIC = Profile(
    where=lazy_gettext('GitHub › Settings › Developer settings › Personal access tokens › Tokens (classic).'),
    kind_hint=lazy_gettext('Accepted with a warning: the repo scope includes write access this connection does not '
                           'need. Prefer a GitHub App or a fine-grained token.'),
    role_rule=lazy_gettext('Read access to the repositories; the token sees what its user sees.'),
    avoid=GITHUB_CLASSIC_OVERBROAD,
    requirements=_github_requirements(
        discovery=('repo',), contents=('repo',), pulls=('repo',), issues=('repo',), lookup=('repo',),
        discovery_limited=('public_repo',),
        discovery_note=lazy_gettext('public_repo is enough for public repositories only.'),
        webhook=_GITHUB_PAT_WEBHOOK))

# Azure DevOps -------------------------------------------------------------------------------------------------------

_ADO_WEBHOOK = lazy_gettext('A person registers the service hook; the token is not used.')
_ADO_NO_PROJECTS = lazy_gettext('Projects and repositories are not listed.')


def _ado_pat_requirements():
    return (
        _req(DISCOVERY, ('vso.project', 'vso.code'), without=_ADO_NO_PROJECTS),
        _req(REFS_TREE_FILE, ('vso.code',), without=_NO_SCM_FILES),
        _req(CLONE, ('vso.code',), without=_NO_CLONE),
        _req(DEPENDENCY_UPDATES, ('vso.code',), without=_NO_DEPS),
        _req(ISSUES, ('vso.work_write',), without=_NO_ISSUES),
        _req(READBACK, ('vso.work_write',), without=_NO_READBACK),
        _req(WEBHOOK, role=_ADO_WEBHOOK),
    )


_ADO_PAT = Profile(
    where={
        '*': lazy_gettext('Azure DevOps › User settings › Personal access tokens › New token, organization-scoped '
                          '(a global token stops working on 2026-12-01).'),
        providers.SELF_HOSTED: lazy_gettext('Azure DevOps Server › your profile › Personal access tokens, in the '
                                            'collection.'),
    },
    kind_hint=lazy_gettext('Tied to a person and it expires. Create it organization-scoped with the scopes below and '
                           'nothing more.'),
    role_rule=lazy_gettext('The token acts as its user: that user needs access to the projects to scan.'),
    requirements=_ado_pat_requirements())

_ADO_ENTRA_REQUIREMENTS = (
    _req(DISCOVERY,
         role=lazy_gettext('Access level Basic (Stakeholder cannot see repositories), and the Readers group in each '
                           'project to scan.'),
         without=_ADO_NO_PROJECTS),
    _req(REFS_TREE_FILE, role=lazy_gettext('The Readers group of the project.'), without=_NO_SCM_FILES),
    _req(CLONE, role=lazy_gettext('The Readers group of the project.'), without=_NO_CLONE),
    _req(DEPENDENCY_UPDATES, role=lazy_gettext('The Readers group of the project.'), without=_NO_DEPS),
    _req(ISSUES, role=lazy_gettext('The Contributors group of the project ("Edit work items").'), without=_NO_ISSUES),
    _req(READBACK, role=lazy_gettext('The Readers group of the project.'), without=_NO_READBACK),
    _req(WEBHOOK, role=_ADO_WEBHOOK),
)
_ADO_ENTRA = Profile(
    where=lazy_gettext('Microsoft Entra admin center › App registrations (the service principal), then Azure DevOps › '
                       'Organization settings › Users › Add users.'),
    kind_hint=lazy_gettext('Recommended for Services: an identity that is not a person. It has no scopes: the access '
                           'level and the group membership decide what it can do.'),
    role_rule=lazy_gettext('Access level Basic, and the Readers group in each project to scan.'),
    role_rule_issues=lazy_gettext('With Issues on, also the Contributors group in the projects that get work items.'),
    requirements=_ADO_ENTRA_REQUIREMENTS)

# Bitbucket ----------------------------------------------------------------------------------------------------------

_BB_WEBHOOK = lazy_gettext('A person registers the webhook; the token is not used.')
_BB_API_REPO = 'read:repository:bitbucket'
_BB_API_PR = 'read:pullrequest:bitbucket'


def _bitbucket_requirements(discovery, repository, pulls, discovery_without=_NO_LIST, role=None):
    return (
        _req(DISCOVERY, discovery, role=role, without=discovery_without),
        _req(REFS_TREE_FILE, repository, role=role, without=_NO_SCM_FILES),
        _req(CLONE, repository, role=role, without=_NO_CLONE),
        _req(DEPENDENCY_UPDATES, pulls, role=role, without=_NO_DEPS),
        _req(WEBHOOK, role=_BB_WEBHOOK),
    )


_BITBUCKET_API_TOKEN = Profile(
    where=lazy_gettext('id.atlassian.com › Security › API tokens › Create API token with scopes › product Bitbucket.'),
    kind_hint=lazy_gettext('Scoped, expires within a year, tied to a person. Read scopes only: nothing that writes.'),
    avoid=(),
    requirements=_bitbucket_requirements(
        (_BB_API_REPO, 'read:project:bitbucket', 'read:workspace:bitbucket', 'read:user:bitbucket'),
        (_BB_API_REPO,), (_BB_API_PR,),
        discovery_without=lazy_gettext(
            'No repository list. Without read:workspace and read:user the connection test fails at its workspace and '
            '"token accepted" steps; without read:project discovery shows no project names.')))

_BITBUCKET_ACCESS_TOKEN = Profile(
    where=lazy_gettext('Workspace settings › Access tokens (Premium), Project settings › Access tokens (Premium) or '
                       'Repository settings › Access tokens.'),
    kind_hint=lazy_gettext('Tied to the workspace, not to a person. A workspace or project token sees every repository '
                           'under it, a repository token one repository.'),
    role_rule=None,
    requirements=_bitbucket_requirements(('repository',), ('repository',), ('pullrequest',)))

_BITBUCKET_HTTP_TOKEN = Profile(
    where=lazy_gettext('Project settings › HTTP access tokens, or your profile › HTTP access tokens.'),
    kind_hint=lazy_gettext('Data Center 8.0 or later. A project token is recommended; a personal token acts as its '
                           'user.'),
    role_rule=lazy_gettext('Project Read and repository Read: a repository permission cannot be lower than its '
                           "project's."),
    requirements=_bitbucket_requirements(('Project: Read', 'Repository: Read'), ('Repository: Read',),
                                         ('Repository: Read',)))

#: provider -> credential kind -> Profile. `pat_classic` is a variant of GitHub's `pat` (one credential kind, two token
#: formats); `auto` (the legacy bridge) and `bearer` of GitLab are `private_token` with another header.
PROFILES = {
    'gitlab': {providers.AUTH_PRIVATE_TOKEN: _GITLAB},
    'github': {providers.AUTH_GITHUB_APP: _GITHUB_APP, providers.AUTH_PAT: _GITHUB_PAT,
               'pat_classic': _GITHUB_PAT_CLASSIC},
    'azure_devops': {providers.AUTH_BASIC_PAT: _ADO_PAT, providers.AUTH_ENTRA_SECRET: _ADO_ENTRA,
                     providers.AUTH_ENTRA_CERTIFICATE: _ADO_ENTRA},
    'bitbucket': {providers.AUTH_BITBUCKET_API_TOKEN: _BITBUCKET_API_TOKEN,
                  providers.AUTH_BITBUCKET_ACCESS_TOKEN: _BITBUCKET_ACCESS_TOKEN,
                  providers.AUTH_BITBUCKET_HTTP_TOKEN: _BITBUCKET_HTTP_TOKEN},
}
_ALIASES = {('gitlab', providers.AUTH_BEARER): providers.AUTH_PRIVATE_TOKEN,
            ('gitlab', providers.AUTH_AUTO): providers.AUTH_PRIVATE_TOKEN}

#: provider -> credential kind -> the requirements (`Requirement`, in `FEATURES` order, a row per feature the provider
#: supports: Bitbucket has none for Issues and assignee lookup, Azure DevOps none for assignee lookup).
REQUIREMENTS = {provider: {kind: profile.requirements for kind, profile in kinds.items()}
                for provider, kinds in PROFILES.items()}

#: How the connection form groups the credential kinds into blocks (part B): `auth_kinds` are the form's radio values the
#: block shows for (the kinds of one block share the table row), `editions` narrow it (None: every edition), `variants`
#: are the table keys it draws, the first the main one.
@dataclass(frozen=True)
class FormBlock:
    auth_kinds: tuple
    variants: tuple
    editions: tuple = ()
    titles: tuple = ()                  # a lazy heading per variant, only when a block draws more than one


FORM_BLOCKS = {
    'gitlab': (FormBlock((providers.AUTH_PRIVATE_TOKEN, providers.AUTH_BEARER), (providers.AUTH_PRIVATE_TOKEN,)),),
    'github': (
        FormBlock((providers.AUTH_GITHUB_APP,), (providers.AUTH_GITHUB_APP,)),
        FormBlock((providers.AUTH_PAT,), (providers.AUTH_PAT, 'pat_classic'),
                  titles=(lazy_gettext('Fine-grained token (recommended)'), lazy_gettext('Classic token'))),
    ),
    'azure_devops': (
        FormBlock((providers.AUTH_BASIC_PAT,), (providers.AUTH_BASIC_PAT,), editions=(providers.CLOUD,)),
        FormBlock((providers.AUTH_BASIC_PAT,), (providers.AUTH_BASIC_PAT,), editions=(providers.SELF_HOSTED,)),
        FormBlock((providers.AUTH_ENTRA_SECRET, providers.AUTH_ENTRA_CERTIFICATE), (providers.AUTH_ENTRA_SECRET,),
                  editions=(providers.CLOUD,)),
    ),
    'bitbucket': (
        FormBlock((providers.AUTH_BITBUCKET_API_TOKEN,), (providers.AUTH_BITBUCKET_API_TOKEN,)),
        FormBlock((providers.AUTH_BITBUCKET_ACCESS_TOKEN,), (providers.AUTH_BITBUCKET_ACCESS_TOKEN,)),
        FormBlock((providers.AUTH_BITBUCKET_HTTP_TOKEN,), (providers.AUTH_BITBUCKET_HTTP_TOKEN,)),
    ),
}


def supported_providers():
    """The providers the table covers, in the form's order."""
    return tuple(name for name in providers.PROVIDERS if name in PROFILES)


def canonical_kind(provider, auth_kind):
    """The table's key for a credential kind (`bearer` and `auto` of GitLab are `private_token`). ValueError for a
    provider or a kind the table has no row for: nothing is guessed."""
    kind = _ALIASES.get((provider, auth_kind), auth_kind)
    if provider not in PROFILES:
        raise ValueError(f'no token requirements for provider {provider!r}')
    if kind not in PROFILES[provider]:
        raise ValueError(f'no token requirements for {provider!r} with the credential kind {auth_kind!r}')
    return kind


def profile(provider, auth_kind):
    return PROFILES[provider][canonical_kind(provider, auth_kind)]


def requirement(provider, auth_kind, feature):
    """The `Requirement` of `feature`, or None for a feature this provider does not offer."""
    for item in profile(provider, auth_kind).requirements:
        if item.feature == feature:
            return item
    return None


def scope_label(provider, scope):
    """The text that explains `scope` on a form (`Code (Read)` for `vso.code`), or None when the name says it."""
    return SCOPE_LABELS.get((provider, scope))


# -- the form's checklist ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Checklist:
    """What a form card shows for one provider, credential kind and Issues state: where the token is made, the kind
    recommended, the scopes (all of them, de-duplicated, the broad one replacing the narrow), the membership rule, the
    requirement per feature and the scopes to leave out. `text` is the plain text the Copy button copies."""
    provider: str
    edition: object
    auth_kind: str
    issues_enabled: bool
    where: object
    kind_hint: object
    scopes: tuple
    role_rule: object
    role_extra: object
    lines: tuple
    avoid: tuple

    @property
    def scope_items(self):
        """[(scope, explanation or None)] for the chips."""
        return tuple((scope, scope_label(self.provider, scope)) for scope in self.scopes)

    @property
    def text(self):
        """The copyable plain text: where, scopes, role. Scope names are the provider's; the words around them are in
        the viewer's language (evaluated at the call, in the request)."""
        out = [f"{gettext('Create it at')}: {self.where}"]
        if self.scopes:
            out.append(f"{gettext('Scopes')}:")
            out.extend(f'  {scope}' for scope in self.scopes)
        if self.role_rule or self.role_extra:
            out.append(f"{gettext('Role')}: " + ' '.join(str(part) for part in (self.role_rule, self.role_extra)
                                                         if part))
        return '\n'.join(out)


def _where_of(prof, edition):
    where = prof.where
    if isinstance(where, dict):
        return where.get(edition) or where['*']
    return where


def checklist(provider, edition, auth_kind, issues_enabled):
    """The `Checklist` of a credential kind. `edition` only picks the wording of `where` (Azure DevOps Services and
    Server differ) and may be None. Issues off leaves out the features that exist only with Issues on, and with them
    their scopes (GitLab asks for `api` only while Issues is on)."""
    kind = canonical_kind(provider, auth_kind)
    prof = PROFILES[provider][kind]
    lines = tuple(item for item in prof.requirements if issues_enabled or not item.issues_only)
    scopes = []
    for item in lines:
        for scope in item.scopes:
            if scope not in scopes:
                scopes.append(scope)
    # The broad scope takes the place of the narrow one it includes (`api` where `read_api` was).
    broader = {narrow: broad for broad, narrows in _SUPERSEDES.get(provider, {}).items() if broad in scopes
               for narrow in narrows}
    merged = []
    for scope in scopes:
        scope = broader.get(scope, scope)
        if scope not in merged:
            merged.append(scope)
    scopes = tuple(merged)
    return Checklist(provider=provider, edition=edition, auth_kind=kind, issues_enabled=bool(issues_enabled),
                     where=_where_of(prof, edition), kind_hint=prof.kind_hint, scopes=scopes,
                     role_rule=prof.role_rule, role_extra=prof.role_rule_issues if issues_enabled else None,
                     lines=lines, avoid=prof.avoid)


def form_checklists(provider):
    """What the connection form draws for `provider`: [(FormBlock, [(variant key, title or None, Checklist with Issues
    off, Checklist with Issues on)])]. Both Issues states are drawn and the form shows the one its Issues box says (a
    provider without Issues has equal pairs, drawn once)."""
    blocks = []
    for block in FORM_BLOCKS.get(provider, ()):
        edition = block.editions[0] if len(block.editions) == 1 else None
        drawn = []
        for index, variant in enumerate(block.variants):
            title = block.titles[index] if index < len(block.titles) else None
            drawn.append((variant, title, checklist(provider, edition, variant, False),
                          checklist(provider, edition, variant, True)))
        blocks.append((block, drawn))
    return blocks


# -- detection: what the provider said ---------------------------------------------------------------------------------

class FeatureState(NamedTuple):
    feature: str
    state: str
    reason: object


def _scope_list(detected):
    scopes = (detected or {}).get('scopes')
    if scopes is None:
        return None
    return {str(scope) for scope in scopes}


def _judge(req, detected):
    probe = ((detected or {}).get('probes') or {}).get(req.feature)
    if probe is True:
        return OK, None
    if probe is False:
        return MISSING, gettext('The provider refused the request this feature makes.')
    if not req.scopes:
        return UNKNOWN, gettext('No scope the provider reports decides this: it is confirmed only when the feature '
                                'runs.')
    have = _scope_list(detected)
    if have is None:
        return UNKNOWN, gettext('The provider does not report this token\'s scopes, so this is not confirmed.')
    if set(req.scopes) <= have or any(alternative in have for alternative in req.alternatives):
        return OK, None
    absent = [scope for scope in req.scopes if scope not in have]
    if any(scope in have for scope in req.limited):
        return MISSING, str(req.note) if req.note else gettext('Only in part: %(scopes)s is missing.',
                                                                scopes=', '.join(absent))
    return MISSING, gettext('Missing: %(scopes)s.', scopes=', '.join(absent))


def feature_availability(provider, auth_kind, issues_enabled, detected):
    """[FeatureState(feature, state, reason)] for every feature this provider offers, in `FEATURES` order.

    `off`: an Issues feature while Issues is unticked. `info`: the webhook row (the token is not used). `ok` only on
    proof (a probe that answered, or a scope list that has the scope); `missing` only when the provider said so (a scope
    list without the scope, or a refused probe); everything else is `unknown`, never `ok`. `reason` is a sentence for
    the states other than `ok` (None for `ok`)."""
    out = []
    for feature in FEATURES:
        req = requirement(provider, auth_kind, feature.key)
        if req is None:
            continue
        if feature.issues_only and not issues_enabled:
            out.append(FeatureState(feature.key, OFF, gettext('Issues is off for this connection.')))
        elif feature.key == WEBHOOK:
            out.append(FeatureState(feature.key, INFO, str(req.role) if req.role else None))
        else:
            state, reason = _judge(req, detected)
            out.append(FeatureState(feature.key, state, reason))
    return out


def github_permission_scopes(permissions):
    """The scope names `detected['scopes']` takes for a GitHub App's `permissions` object (`{'contents': 'read',
    'issues': 'write'}`): a level implies the lower ones (write includes read), so `Contents: read and write` also
    gives `Contents: read`. Not a mapping, or an unknown level, gives nothing for that key."""
    if not isinstance(permissions, dict):
        return []
    labels = []
    for name, level in sorted(permissions.items()):
        base = str(name).replace('_', ' ').capitalize()
        levels = {'read': ('read',), 'write': ('read', 'read and write'),
                  'admin': ('read', 'read and write', 'admin')}.get(str(level))
        for implied in levels or ():
            labels.append(f'{base}: {implied}')
    return labels


def _needed_scopes(provider, auth_kind, issues_enabled):
    needed = set()
    for item in profile(provider, auth_kind).requirements:
        if issues_enabled or not item.issues_only:
            needed.update(item.scopes)
            needed.update(item.alternatives)
    return needed


def least_privilege(provider, auth_kind, issues_enabled, detected):
    """Warning sentences for a token that has more than this connection needs; an empty list when nothing is known or
    nothing is over. Never a refusal (K41 a)."""
    have = _scope_list(detected)
    if not have:
        return []
    kind = canonical_kind(provider, auth_kind)
    warnings = []
    if provider == 'gitlab':
        if 'api' in have and not issues_enabled:
            warnings.append(gettext('The token has the api scope, which can write. With Issues off, read_api is '
                                    'enough.'))
        extra = [scope for scope in GITLAB_UNNEEDED_SCOPES if scope in have]
        if extra:
            warnings.append(gettext('Scopes this connection does not need: %(scopes)s.', scopes=', '.join(extra)))
    elif provider == 'github' and kind == 'pat_classic':
        extra = sorted(scope for scope in have if scope.startswith(GITHUB_CLASSIC_OVERBROAD))
        if extra:
            warnings.append(gettext('Scopes this connection does not need: %(scopes)s.', scopes=', '.join(extra)))
    elif provider == 'github':
        needed = _needed_scopes(provider, kind, issues_enabled)
        # `Issues: read and write` is needed, so the `Issues: read` it implies is not an excess.
        needed |= {scope.replace('read and write', 'read') for scope in needed}
        extra = sorted(scope for scope in have if scope not in needed)
        if extra:
            warnings.append(gettext('Permissions this connection does not need: %(scopes)s.', scopes=', '.join(extra)))
    elif provider == 'bitbucket':
        extra = sorted(scope for scope in have if scope.startswith(BITBUCKET_OVERBROAD_PREFIXES)
                       or scope.endswith(BITBUCKET_OVERBROAD_SUFFIXES))
        if extra:
            warnings.append(gettext('Scopes that write, which this connection does not need: %(scopes)s.',
                                    scopes=', '.join(extra)))
    return warnings


def expiry_warning(expires_at, now):
    """A sentence for a token that has expired or expires within `TOKEN_EXPIRY_WARN_DAYS` days, else None. `expires_at`
    and `now` are datetimes (a naive one is UTC); None for no expiry known."""
    if expires_at is None:
        return None
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    remaining = (expires_at - now).total_seconds()
    if remaining <= 0:
        return gettext('The token has expired.')
    days = int(remaining // 86400)
    if days < TOKEN_EXPIRY_WARN_DAYS:
        return gettext('The token expires on %(date)s (in %(days)s days).', date=expires_at.strftime('%Y-%m-%d'),
                       days=days)
    return None


# -- GitLab role hint (INTG-14 part D) ---------------------------------------------------------------------------------

#: GitLab's per-project access levels, with GitLab's own names (not translated). 0 is GitLab's "No access": the project
#: read answered, and the account has neither a project nor a group role (an internal or public project it only sees).
ROLE_NO_ACCESS = 0
ROLE_GUEST = 10
ROLE_PLANNER = 15
ROLE_REPORTER = 20
GITLAB_ROLE_NAMES = {50: 'Owner', 40: 'Maintainer', 30: 'Developer', 25: 'Security Manager', ROLE_REPORTER: 'Reporter',
                     ROLE_PLANNER: 'Planner', ROLE_GUEST: 'Guest', 5: 'Minimal access'}


def gitlab_access_level(permissions):
    """The account's access level in one GitLab project, from the `permissions` object of the single project read
    (`GET /projects/:id`): the larger of `project_access.access_level` and `group_access.access_level`.

    None when the object is absent (the `simple=true` list carries no permissions [G4]: not read, which is not "not a
    member"); `ROLE_NO_ACCESS` (0) when GitLab answered with neither role (`project_access` and `group_access` null)."""
    if not isinstance(permissions, dict):
        return None
    levels = []
    for key in ('project_access', 'group_access'):
        entry = permissions.get(key)
        level = entry.get('access_level') if isinstance(entry, dict) else None
        if isinstance(level, int) and not isinstance(level, bool):
            levels.append(level)
    return max(levels) if levels else ROLE_NO_ACCESS


class RoleHint(NamedTuple):
    #: The chip text, and the colour token of its dot.
    label: str
    dot: str
    #: One sentence for the review step: what this role lets the dashboard do in the project.
    line: str
    #: True when the role is Reporter or higher (the matrix's rule for issues).
    reporter: bool


def role_hint(provider, access_level, visibility, issues_enabled=True, administrator=False):
    """The role chip and sentence for one GitLab project (plan §3.5, K43 a), or None when there is nothing to say: a
    provider that has no per-project role here, or an `access_level` that was not read (None).

    `access_level`: GitLab's number (50 Owner ... 10 Guest), or 0 when the account is not a member. A project the
    account is not a member of stays listed and importable (K43 a); the role only decides which features work.

    `administrator` (INTG-14-F1): the account is an instance administrator (`GET /user` `is_admin`, read once per page).
    GitLab sends an administrator no role in a project it is not a member of, yet it can do everything there: below
    Reporter, and for a role that was not read (None, the short list), the answer is "Administrator" with every
    feature working. A real Reporter-or-higher role stays what it is."""
    if provider != 'gitlab':
        return None
    try:
        level = int(access_level) if access_level is not None else None
    except (TypeError, ValueError):
        return None
    if administrator and (level is None or level < ROLE_REPORTER):
        return RoleHint(gettext('Administrator'), 'var(--ok)',
                        gettext('The account is an instance administrator: every feature works in this project.'),
                        True)
    if level is None:
        return None
    visibility = str(visibility or '').lower()
    if level <= ROLE_NO_ACCESS:
        label = gettext('Not a member: read only')
        if visibility == 'private':
            # Private projects are listed to members only; an administrator's token is the exception.
            line = gettext('The account has no role in this private project (an administrator\'s token still sees '
                           'it). Add the service account as Reporter.')
        elif issues_enabled:
            line = gettext('Not a member: discovery, scans and dependency updates work; for issues add the service '
                           'account as Reporter.')
        else:
            line = gettext('Not a member: discovery, scans and dependency updates work.')
        return RoleHint(label, 'var(--accent)', line, False)
    name = GITLAB_ROLE_NAMES.get(level) or str(level)
    label = gettext('Role: %(role)s', role=name)
    if level >= ROLE_REPORTER:
        line = (gettext('Enough to read the code and to open and close issues.') if issues_enabled
                else gettext('Enough to read the code.'))
        return RoleHint(label, 'var(--ok)', line, True)
    line = gettext('Guest or Planner: the code of a private project cannot be read and issue metadata cannot be '
                   'edited. Make the account Reporter.')
    return RoleHint(label, 'var(--warning)', line, False)
