"""Repository discovery (DISC-01; provider-neutral since INTG-04 part B): the names a repository gets, the matching
rules and the one-transaction write.

The names a discovered repository gets are the names its CI will send later, so the first CI upload lands in this
project instead of opening a second one:

- **GitLab:** Product (portfolio) = ``CI_PROJECT_NAMESPACE_SLUG``, Project = ``CI_PROJECT_PATH_SLUG`` (GitLab's own
  63-character rule, `gitlab_slug`), Environment = Development. The CI template sends exactly these.
- **GitHub (D9):** Product = the owner, Project = ``owner-repo``, both through the CI generator's slug rule
  (`services.ci_generator._slug`), Environment = Development. The GitHub Actions job the generator writes carries the
  chosen Project's names as fixed values, so the wizard only has to be pointed at this Project.
- **Azure DevOps (INTG-07 part B, D16):** Product = the project, Project = ``project-repository`` (the repository name
  once when it is named like its project), both through the same slug rule, Environment = Development. The id is the
  repository's GUID; the address is built from the connection and percent-encoded (`Web%20Portal`), and
  `imported_status` knows the address shapes an environment may carry (legacy ``visualstudio.com`` host,
  ``DefaultCollection``, encoded or plain names).
- **Bitbucket (INTG-08 part B, D16):** Product = the Bitbucket project's name, Project = ``project-repository`` (the
  repository slug once when it is named like its project), through the same slug rule, Environment = Development. The
  workspace (Cloud) and the project key (Data Center) are not names: one workspace holds every project. The id is the
  Cloud repository's ``{uuid}`` or the Data Center repository's number; the address is built from the connection, and
  `imported_status` knows the shapes an environment may carry (Cloud ``<workspace>/<slug>`` with or without ``.git``;
  Data Center ``projects/KEY/repos/slug``, ``scm/key/slug.git``, ``users/name/repos/slug`` and a ``/browse`` tail, with
  the context path, without case).
- The SCM URI is the host's own address of the repository; it is never rebuilt from a guessed host.

The user can change any name on the review screen. A GitLab name the CI template cannot follow is shown as a warning;
a change that v3 import would reject (a project name that lives in another portfolio) blocks the import.

The import also writes the host's id of the repository (`n_environment.scm_repository_id`, INTG-03 D11) and whether
it is private (`n_environment.scm_repository_private`, INTG-04 D10: private or internal True, public False, unknown
NULL) on the environment that points at it. The visibility is a hint for the issue side; INTG-02's live read when an
issue is created stays the decision (K10). A public repository can be imported (U7 a).

`imported_status` matches a listed repository on its id first (D13: a renamed repository is not "new"), then on its
path. `services/gitlab_discovery_service.py` re-exports this module under its old name.
"""
import dataclasses
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, unquote, urlparse

from flask_babel import gettext
from sqlalchemy import func

from models.native import NativeEngagement, NativeEnvironment, NativeProduct, NativeProject
from services.integrations.scm.base import RepositoryInfo, private_of
from services.licence_usage_service import claim_project_slot
from utils.safe_links import http_repository_url

SLUG_MAX = 63
DEFAULT_ENVIRONMENT = 'Development'
NEW_PORTFOLIO = 'new'
#: The providers whose repositories discovery lists.
DISCOVERY_PROVIDERS = ('gitlab', 'github', 'azure_devops', 'bitbucket')
#: Audit action names never change: GitLab's import keeps its own; every other provider's is the provider-neutral one.
AUDIT_ACTION_GITLAB = 'gitlab_discovery_import'
AUDIT_ACTION = 'scm_discovery_import'
#: `audit_log.target_id` is 255 characters; the ids of a bigger import (an Azure DevOps GUID is 36) go to the detail.
AUDIT_TARGET_ID_MAX = 255
#: sec-082b L6: the most repositories one review or import posts. Each is one read (Bitbucket and Azure DevOps: one
#: paced request, Bitbucket Cloud counts it against its 1,000 an hour) inside the request, so the selection is bounded;
#: the page says so when more are ticked. A code constant, not a setting.
DISCOVERY_MAX_SELECTED = 100

#: `imported_status` values; a repository missing from the answer is new.
STATUS_IMPORTED = 'imported'
STATUS_RENAMED = 'renamed'              # matched on its id; the environment's address names its old path
STATUS_HOST_DIFFERS = 'host_differs'    # matched on its path under another host

__all__ = [
    'SLUG_MAX', 'DEFAULT_ENVIRONMENT', 'NEW_PORTFOLIO', 'DISCOVERY_PROVIDERS', 'AUDIT_ACTION_GITLAB', 'AUDIT_ACTION',
    'STATUS_IMPORTED', 'STATUS_RENAMED', 'STATUS_HOST_DIFFERS', 'RepositoryInfo', 'private_of', 'repository',
    'gitlab_slug', 'cigen_slug', 'ci_identity', 'imported_status', 'DiscoveryRow', 'plan_rows', 'role_hint_of',
    'DiscoveryImportError', 'apply_rows', 'discovery_connections', 'GitLabSource', 'GitHubSource',
    'AzureDevOpsSource', 'BitbucketSource', 'posted_repository_ids', 'LookupRefused', 'gitlab_lookup_path',
    'repository_lookup_path',
]


def role_hint_of(repo, administrator=False):
    """`scopes.role_hint` for one repository (None when there is nothing to say). `administrator`: the connection's
    account is an instance administrator (INTG-14-F1; the caller reads it once per page)."""
    from services.integrations.scopes import role_hint
    return role_hint(repo.provider, repo.access_level, repo.visibility, administrator=administrator)


def repository(value):
    """`value` as `RepositoryInfo`: one already, or a GitLab detail dict (`GitLabService._project_detail`'s shape,
    which the GitLab bridge and DISC-01's callers still pass)."""
    if isinstance(value, RepositoryInfo):
        return value
    from services.integrations.scm.gitlab import repository_info
    return repository_info(value)


def gitlab_slug(value):
    """GitLab's CI_*_SLUG rule: lower case, anything outside [a-z0-9] becomes '-', 63 characters, no edge '-'.

    Mirrors ``Gitlab::Utils.slugify``: truncate first, then strip, so a cut that ends on '-' loses it. Non-ASCII
    letters are not transliterated ('ş' becomes '-'), exactly as GitLab does.
    """
    return re.sub(r'[^a-z0-9]', '-', (value or '').lower())[:SLUG_MAX].strip('-')


def cigen_slug(value):
    """The CI generator's slug rule (`services.ci_generator._slug`): lower case, runs outside [a-z0-9] become one
    '-', no edge '-', no length cap."""
    from services.ci_generator import _slug
    return _slug(value or '')


def ci_identity(repo):
    """What this repository's CI sends: product_name, project_name, environment (see the module docstring)."""
    repo = repository(repo)
    if repo.provider == 'gitlab':
        return {'portfolio': gitlab_slug(repo.namespace), 'project': gitlab_slug(repo.full_path),
                'environment': DEFAULT_ENVIRONMENT}
    if repo.provider == 'azure_devops':
        portfolio = cigen_slug(repo.namespace)
        # A repository named like its project (Azure DevOps names are not case sensitive) is named once.
        same = repo.name.casefold() == repo.namespace.casefold()
        project = portfolio if same else cigen_slug(f'{repo.namespace}-{repo.name}')
        return {'portfolio': portfolio, 'project': project, 'environment': DEFAULT_ENVIRONMENT}
    if repo.provider == 'bitbucket':
        # The project's name, not `full_path`'s first segment (the workspace, or the project key): one workspace
        # holds every project. A repository named like its project (Bitbucket slugs are lower case) is named once.
        portfolio = cigen_slug(repo.namespace)
        same = repo.name.casefold() == repo.namespace.casefold()
        project = portfolio if same else cigen_slug(f'{repo.namespace}-{repo.name}')
        return {'portfolio': portfolio, 'project': project, 'environment': DEFAULT_ENVIRONMENT}
    owner, _, name = repo.full_path.partition('/')
    return {'portfolio': cigen_slug(owner), 'project': cigen_slug(f'{owner}-{name}'),
            'environment': DEFAULT_ENVIRONMENT}


def _uri_path_and_host(uri):
    parsed = urlparse(uri or '')
    path = parsed.path.strip('/')
    if path.endswith('.git'):
        path = path[:-4]
    # An address may carry percent-encoded names (`Web%20Portal`); both sides of a comparison are read decoded.
    return unquote(path).lower(), (parsed.hostname or '').lower()


def _path_forms(repo):
    """The lower-case paths an environment's address may name `repo` by. One for GitLab and GitHub (`full_path`). An
    Azure DevOps repository's own address path (`<organization or collection>/<project>/_git/<repository>`), and the
    shapes the same repository has elsewhere: on the legacy `<organization>.visualstudio.com` host the path has no
    organization and may start with `DefaultCollection`; a repository named like its project may be written
    `.../_git/<repository>`."""
    if repo.provider == 'bitbucket':
        return _bitbucket_path_forms(repo)
    if repo.provider != 'azure_devops':
        return {repo.full_path.lower()}
    own = _uri_path_and_host(repo.web_url)[0]
    project, _, name = repo.full_path.lower().partition('/_git/')
    tails = {f'{project}/_git/{name}'}
    if project == name:
        tails.add(f'_git/{name}')
    forms = set()
    for tail in tails:
        prefix = own[:-len(tail)].strip('/') if own.endswith(tail) else ''
        forms |= {f'{prefix}/{tail}'.strip('/'), tail, f'defaultcollection/{tail}'}
    return forms


def _bitbucket_path_forms(repo):
    """The lower-case paths an environment's address may name a Bitbucket repository by (both sides of a comparison are
    lower case, so a project key matches without case). Cloud: `<workspace>/<slug>` only (`.git` is dropped when the
    address is read). Data Center, with the connection's context path as its own address has it: the web shape
    (`projects/KEY/repos/slug`, a personal one `users/name/repos/slug`) with or without a `/browse` tail, and the clone
    shape (`scm/key/slug`, a personal one `scm/~name/slug`)."""
    own = _uri_path_and_host(repo.web_url)[0]
    key, slug = (repo.project_key or '').lower(), repo.name.lower()
    if not key:
        return {own, repo.full_path.lower()}
    web = f'users/{key[1:]}/repos/{slug}' if key.startswith('~') else f'projects/{key}/repos/{slug}'
    if not own.endswith(web):
        return {own, repo.full_path.lower()}
    prefix = own[:-len(web)].strip('/')

    def under(tail):
        return f'{prefix}/{tail}'.strip('/')
    return {own, under(web), under(f'{web}/browse'), under(f'scm/{key}/{slug}'),
            under(f'projects/{key}/repos/{slug}')}


def _own_hosts(repo, hosts):
    """The hosts an environment address may name for `repo`: the connection's (an alias included) and the
    repository's own address's."""
    own = {str(h).lower() for h in (hosts or ()) if h}
    host = _uri_path_and_host(repo.web_url)[1]
    if host:
        own.add(host)
    return own


def _id_matches(session, repos):
    """{repository id: [(environment, its address's path, its host)]} for the environments that carry one of `repos`'
    ids (`scm_repository_id`)."""
    ids = sorted({r.id for r in repos if r.id})
    found = {}
    if not ids:
        return found
    for env in session.query(NativeEnvironment).filter(NativeEnvironment.scm_repository_id.in_(ids)) \
            .order_by(NativeEnvironment.id):
        path, host = _uri_path_and_host(env.source_code_management_uri)
        found.setdefault(env.scm_repository_id, []).append((env, path, host))
    return found


def imported_status(session, details, hosts=None):
    """{repository id (text): STATUS_*} for the repositories already present; the others are new.

    D13: an environment that carries the repository's id on one of `hosts` (the connection's) matches first -- its
    address names the same path (`imported`) or an older one (`renamed`). Without one the path is matched, not the
    host: environments imported by the old discovery carry `https://gitlab.com/<path>` on a self-hosted instance, and
    an exact URI match would call those repositories new and import them a second time (`host_differs`). An
    environment on the repository's own host that carries another id is another repository (GitHub gives a renamed
    repository's old name to the next one created with it), so it does not match on the path.
    """
    repos = [repository(d) for d in details]
    addresses = [(u, rid) for u, rid in session.query(NativeEnvironment.source_code_management_uri,
                                                      NativeEnvironment.scm_repository_id)
                 .filter(NativeEnvironment.source_code_management_uri.isnot(None))]
    addresses += [(u, None) for (u,) in session.query(NativeEngagement.source_code_management_uri)
                  .filter(NativeEngagement.source_code_management_uri.isnot(None))]
    by_path = {}
    for uri, rid in addresses:
        path, host = _uri_path_and_host(uri)
        if path:
            by_path.setdefault(path, []).append((host, rid))
    by_id = _id_matches(session, repos)
    status = {}
    for repo in repos:
        own = _own_hosts(repo, hosts)
        forms = _path_forms(repo)
        matched = [path for _env, path, host in by_id.get(repo.id, ()) if host in own]
        if matched:
            status[repo.id] = STATUS_IMPORTED if forms & set(matched) else STATUS_RENAMED
            continue
        found = {host for form in forms for host, rid in by_path.get(form, ())
                 if not (host in own and rid and rid != repo.id)}
        if found:
            status[repo.id] = STATUS_IMPORTED if found & own else STATUS_HOST_DIFFERS
    return status


@dataclass
class DiscoveryRow:
    """One repository on the review screen, with what importing it would do. `detail` is a `RepositoryInfo` (or a
    GitLab detail dict); `repo` is it as `RepositoryInfo`."""
    detail: object
    ci: dict
    portfolio_choice: str = ''           # an existing portfolio id as text, or NEW_PORTFOLIO
    portfolio_name: str = ''             # the name used when portfolio_choice is NEW_PORTFOLIO
    project_name: str = ''
    environment_name: str = ''
    update_scm: bool = True
    candidates: list = field(default_factory=list)   # [(id, name)] existing portfolios this one may mean
    portfolio: Optional[NativeProduct] = None
    project: Optional[NativeProject] = None
    environment: Optional[NativeEnvironment] = None
    scm_current: Optional[str] = None
    renamed_from: Optional[str] = None   # the address of the environment that carries this repository's id
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    administrator: bool = False          # INTG-14-F1: the connection's account is an instance administrator
    project_id: Optional[int] = None     # UX-1 D6: the project the import wrote or reused (set by `apply_rows`)
    skipped: bool = False              # UX-1 D3: "leave this repository out of this import" (`skip_<id>`)
    environment_choices: list = field(default_factory=list)   # UX-1 D1: names the Environment box suggests

    def __post_init__(self):
        self.repo = repository(self.detail)

    @property
    def repo_id(self):
        return self.repo.id

    @property
    def gitlab_id(self):
        """The repository's id (DISC-01's name for it; the form fields are keyed on it)."""
        return self.repo.id

    @property
    def provider(self):
        return self.repo.provider

    @property
    def provider_label(self):
        from services.integrations import providers
        return providers.label_of(self.repo.provider)

    @property
    def web_url(self):
        # SEC-04: only an http(s) address is stored; anything else counts as no address (the row is refused).
        return http_repository_url(self.repo.web_url)[0]

    @property
    def role(self):
        """INTG-14 part D: the role chip and sentence of a GitLab project, or None (not GitLab, or the role was not
        read). Discovery does not know the connection's Issues switch here, so the sentence speaks of issues."""
        return role_hint_of(self.repo, administrator=self.administrator)

    @property
    def portfolio_label(self):
        return self.portfolio.name if self.portfolio is not None else self.portfolio_name

    @property
    def scm_differs(self):
        return bool(self.scm_current) and self.scm_current != self.web_url


def _default_portfolio(session, slug):
    """(choice, candidates): an exact name wins; otherwise the case-insensitive matches, which the user picks from."""
    exact = session.query(NativeProduct).filter(NativeProduct.name == slug).first()
    if exact is not None:
        return str(exact.id), [(exact.id, exact.name)]
    similar = (session.query(NativeProduct).filter(func.lower(NativeProduct.name) == slug.lower())
               .order_by(NativeProduct.id).all()) if slug else []
    candidates = [(p.id, p.name) for p in similar]
    if len(similar) == 1:
        return str(similar[0].id), candidates
    return ('' if similar else NEW_PORTFOLIO), candidates


def _known_environment(session, repo, hosts, by_id):
    """The environment that carries `repo`'s id on one of its hosts and still belongs to a project, or None."""
    own = _own_hosts(repo, hosts)
    for env, _path, host in by_id.get(repo.id, ()):
        if host in own and env.product_id is not None:
            project = session.get(NativeProject, env.product_id)
            if project is not None:
                return env, project
    return None


def plan_rows(session, details, form=None, hosts=None):
    """Build the review rows. `form` holds the user's edits (keyed `<field>_<repository id>`); None means defaults.

    Default names are the CI's, except for a repository an environment already carries by id (D13): its row starts
    on that environment's product, project and name, so a renamed repository is offered for an address update, not
    as a second project. `hosts` are the connection's hosts (the id match is per host)."""
    repos = [repository(d) for d in details]
    by_id = _id_matches(session, repos) if form is None else {}
    rows = []
    for repo in repos:
        ci = ci_identity(repo)
        choice, candidates = _default_portfolio(session, ci['portfolio'])
        row = DiscoveryRow(detail=repo, ci=ci, portfolio_choice=choice, portfolio_name=ci['portfolio'],
                           project_name=ci['project'], environment_name=ci['environment'], candidates=candidates)
        if form is not None:
            rid = repo.id
            row.portfolio_choice = (form.get(f'portfolio_{rid}') or '').strip()
            row.portfolio_name = (form.get(f'portfolio_name_{rid}') or '').strip()
            row.project_name = (form.get(f'project_{rid}') or '').strip()
            row.environment_name = (form.get(f'environment_{rid}') or '').strip()
            row.update_scm = form.get(f'update_scm_{rid}') == '1'
            row.skipped = form.get(f'skip_{rid}') == '1'
        else:
            known = _known_environment(session, repo, hosts, by_id)
            if known is not None:
                env, project = known
                owner = session.get(NativeProduct, project.prod_type_id) if project.prod_type_id else None
                if owner is not None:
                    row.portfolio_choice, row.portfolio_name = str(owner.id), owner.name
                    row.candidates = [(owner.id, owner.name)]
                row.project_name, row.environment_name = project.name, env.name
                row.renamed_from = env.source_code_management_uri
        _resolve(session, row)
        rows.append(row)
    _suggest_environments(session, rows, preselect=form is None)
    for row in rows:
        if row.skipped:
            # UX-1 D3: a repository left out is not validated: its errors do not block the others.
            row.errors, row.warnings = [], []
    _check_batch([row for row in rows if not row.skipped])
    return rows


def _suggest_environments(session, rows, preselect):
    """UX-1 D1: the names the Environment box suggests, in one query for the whole page: the existing project's
    environments, then `DEFAULT_ENVIRONMENT` (what the CI template sends) and the name the row carries. On the
    first review of a repository whose project exists and whose own address an environment already carries, that
    environment is preselected; the CI-aligned default stays the value everywhere else."""
    project_ids = {row.project.id for row in rows if row.project is not None}
    names, uris = {}, {}
    if project_ids:
        for env in (session.query(NativeEnvironment).filter(NativeEnvironment.product_id.in_(project_ids))
                    .order_by(NativeEnvironment.name).all()):
            names.setdefault(env.product_id, []).append(env.name)
            uris.setdefault((env.product_id, env.source_code_management_uri), env.name)
    for row in rows:
        if preselect and row.project is not None and row.renamed_from is None and row.web_url:
            carried = uris.get((row.project.id, row.web_url))
            if carried and carried != row.environment_name:
                row.environment_name = carried
                row.errors, row.warnings = [], []
                _resolve(session, row)
        known = list(names.get(row.project.id, ())) if row.project is not None else []
        for extra in (DEFAULT_ENVIRONMENT, row.environment_name):
            if extra and extra not in known:
                known.append(extra)
        row.environment_choices = known


def _resolve(session, row):
    if not row.web_url:
        row.errors.append(gettext('%(provider)s did not return a web address for this repository.',
                                  provider=row.provider_label))
    # Portfolio
    if row.portfolio_choice == NEW_PORTFOLIO:
        if not row.portfolio_name:
            row.errors.append(gettext('Enter a name for the new product.'))
        else:
            # PRODUCT-NAME-CI-01: a name that equals an existing Product ignoring letter case is refused, naming the
            # Product as it is spelled.
            from services.product_service import existing_product_name
            existing = existing_product_name(session, row.portfolio_name)
            if existing is not None:
                row.errors.append(gettext('Product "%(name)s" already exists; select it from the list.', name=existing))
    elif row.portfolio_choice.isdigit():
        from utils.helpers import ascii_int          # ISDIGIT-INT: '\u00b2' and a 5000-digit run are no product
        portfolio_id = ascii_int(row.portfolio_choice)
        row.portfolio = session.get(NativeProduct, portfolio_id) if portfolio_id is not None else None
        if row.portfolio is None:
            row.errors.append(gettext('The selected product no longer exists.'))
    else:
        row.errors.append(gettext('Several products match "%(slug)s"; choose one.', slug=row.ci['portfolio']))
    # Project: the name is global (n_product.name is unique, and v3 import looks it up without the portfolio).
    if not row.project_name:
        row.errors.append(gettext('Enter a project name.'))
    else:
        existing = session.query(NativeProject).filter(NativeProject.name == row.project_name).first()
        if existing is not None:
            if row.portfolio is not None and existing.prod_type_id == row.portfolio.id:
                row.project = existing
            else:
                owner = session.get(NativeProduct, existing.prod_type_id) if existing.prod_type_id else None
                row.errors.append(gettext('Project "%(name)s" already exists in product "%(owner)s". v3 import would '
                                          'reject uploads for it with 409; choose another project name.',
                                          name=row.project_name, owner=owner.name if owner else '—'))
    # Environment
    if not row.environment_name:
        row.errors.append(gettext('Enter an environment name.'))
    elif row.project is not None:
        row.environment = (session.query(NativeEnvironment)
                           .filter(NativeEnvironment.product_id == row.project.id,
                                   NativeEnvironment.name == row.environment_name).first())
        if row.environment is not None:
            row.scm_current = row.environment.source_code_management_uri
    # What the GitLab CI template will send. A GitHub job carries the chosen Project's names as fixed values (the CI
    # generator writes them), so there is nothing it could not follow.
    if row.provider == 'gitlab' and (row.portfolio_label, row.project_name, row.environment_name) != \
            (row.ci['portfolio'], row.ci['project'], row.ci['environment']):
        row.warnings.append(gettext('The CI template cannot upload to these names as they are; set PRODUCT_NAME / '
                                    'DD_PRODUCT_TYPE in the project\'s CI.'))


def _check_batch(rows):
    """Two rows may share a new product, but never a project name."""
    seen = {}
    for row in rows:
        if row.project_name and row.project is None:
            if row.project_name in seen:
                row.errors.append(gettext('Another selected project uses the project name "%(name)s".',
                                          name=row.project_name))
            seen.setdefault(row.project_name, row)


def posted_repository_ids(provider, values, connection=None):
    """The repository ids a discovery form posted that are ids of `provider`'s repositories, in a stable order: digits
    for GitLab and GitHub, a GUID (lower case) for Azure DevOps, a lower-case `{uuid}` for Bitbucket Cloud and digits
    for Bitbucket Data Center (`connection` says which). Anything else is dropped before a request is made."""
    values = list(values)
    if provider == 'azure_devops':
        from services.integrations.scm.azure_devops import repository_guid
        return sorted({guid for guid in (repository_guid(v) for v in values) if guid})
    if provider == 'bitbucket':
        from services.integrations.scm.bitbucket import repository_id
        ids = {rid for rid in (repository_id(connection, v) for v in values) if rid}
        return sorted(ids) if getattr(connection, 'edition', None) == 'cloud' else sorted(ids, key=int)
    # ISDIGIT-INT: int() raises on a run over 4300 digits; a repository id has at most 18 (Bitbucket's pattern).
    return [str(i) for i in sorted({int(v) for v in values
                                    if str(v).isascii() and str(v).isdigit() and len(str(v)) <= 18})]


def _audit_target_id(ids, limit=AUDIT_TARGET_ID_MAX):
    """The ids joined by commas, or as many whole ids as fit `limit` and `,+N more` when they do not."""
    joined = ','.join(ids)
    if len(joined) <= limit:
        return joined
    budget = limit - len(',+99999 more')
    kept = []
    for rid in ids:
        if len(','.join(kept + [rid])) > budget:
            break
        kept.append(rid)
    return ','.join(kept) + f',+{len(ids) - len(kept)} more'


class DiscoveryImportError(Exception):
    def __init__(self, row, cause):
        super().__init__(str(cause))
        self.row, self.cause = row, cause


def apply_rows(session, rows, actor, connection=None):
    """Write every row in one transaction with its audit row; on any failure nothing is written.

    Returns a summary dict. Raises DiscoveryImportError naming the row it stopped at. `connection` (the one the
    repositories were read through) is named in the audit detail.
    """
    from utils.audit import commit_audited_transaction
    from services.integrations import providers
    from services.scan_stream_service import get_or_create_environment, lock_environment_names
    created = {'portfolios': 0, 'projects': 0, 'environments': 0}
    reused = {'portfolios': 0, 'projects': 0, 'environments': 0}
    scm_changes = []
    new_portfolios = {}
    lines = []
    provider = rows[0].provider if rows else 'gitlab'
    row = None
    try:
        # One environment per name in a project (migration 183). A CI upload may create a row's environment between
        # the review screen and this write, so each one is created under its name lock and found when it is there
        # (`get_or_create_environment`). The names in existing projects are locked in one sorted batch first, as the
        # routed import and the DAST-02 move lock theirs; nothing else can create an environment in a project this
        # transaction creates.
        lock_environment_names(session, [(r.project.id, r.environment_name) for r in rows
                                         if r.project is not None and r.environment is None])
        for row in rows:
            portfolio = row.portfolio
            if portfolio is None:
                # Keyed ignoring letter case: "Acme" and "acme" on two rows are one new Product (PRODUCT-NAME-CI-01).
                portfolio = new_portfolios.get(row.portfolio_name.lower())
                if portfolio is None:
                    portfolio = NativeProduct(name=row.portfolio_name)
                    session.add(portfolio)
                    session.flush()
                    new_portfolios[row.portfolio_name.lower()] = portfolio
                    created['portfolios'] += 1
            else:
                reused['portfolios'] += 1
            project = row.project
            if project is None:
                project = NativeProject(name=row.project_name, prod_type_id=portfolio.id, dedup_enabled=True)
                session.add(project)
                session.flush()
                claim_project_slot(session, project)      # PROD-05 (K19 a): at the limit the whole import stops
                created['projects'] += 1
            else:
                reused['projects'] += 1
            row.project_id = project.id
            environment = row.environment
            created_environment = False
            if environment is None:
                environment, created_environment = get_or_create_environment(
                    session, project.id, row.environment_name, source_code_management_uri=row.web_url)
            if created_environment:
                created['environments'] += 1
            else:
                # Found at review time, or created since (by a CI upload, or by an earlier row of this batch): an
                # existing environment, and its address is changed only as the review screen showed.
                reused['environments'] += 1
                if not environment.source_code_management_uri:
                    environment.source_code_management_uri = row.web_url
                elif row.scm_differs and row.update_scm:
                    scm_changes.append((environment.id, environment.source_code_management_uri, row.web_url))
                    environment.source_code_management_uri = row.web_url
            if environment.source_code_management_uri == row.web_url:
                # INTG-03 part C2 (D11): the host's own id of the repository the environment now points at, so a
                # renamed repository is still matched (INTG-04 D13). INTG-04 D10: whether it is private, as the host
                # says now (every import writes it again; unknown is NULL). An environment that keeps another
                # address keeps both.
                environment.scm_repository_id = str(row.repo_id)
                environment.scm_repository_private = row.repo.private
            session.flush()
            lines.append(f"{row.repo.full_path} -> {portfolio.name} / {project.name} / {environment.name}")
        row = None
        if provider == 'gitlab':
            action, target_type = AUDIT_ACTION_GITLAB, 'gitlab_discovery'
            detail = (f"GitLab discovery import: {len(rows)} project(s). ")
        else:
            action, target_type = AUDIT_ACTION, 'scm_discovery'
            detail = f"Repository discovery import ({providers.label_of(provider)}): {len(rows)} repository(ies). "
        detail += (f"Created {created['portfolios']} product(s), {created['projects']} project(s), "
                   f"{created['environments']} environment(s); reused {reused['projects']} project(s), "
                   f"{reused['environments']} environment(s). " + '; '.join(lines))
        if scm_changes:
            detail += ' SCM URI changed: ' + '; '.join(f"environment {eid}: {old} -> {new}"
                                                      for eid, old, new in scm_changes)
        if connection is not None:
            detail += f" Connection: {connection.name} ({connection.host})."
        ids = [str(r.repo_id) for r in rows]
        target_id = _audit_target_id(ids)
        if target_id != ','.join(ids):
            detail += ' Repository ids: ' + ','.join(ids)
        commit_audited_transaction(action, target_type=target_type, target_id=target_id, detail=detail,
                                   session=session, actor=actor)
    except Exception as exc:
        session.rollback()
        raise DiscoveryImportError(row, exc) from exc
    return {'created': created, 'reused': reused, 'scm_changes': scm_changes}


# -- where the repositories come from ---------------------------------------------------------------------------------

def discovery_connections(settings=None):
    """The connections discovery may list: enabled, SCM on, of a provider discovery knows (saved rows by name, then
    the legacy settings' virtual GitLab)."""
    from services.integrations import connections
    return [c for c in connections.enabled('scm', settings=settings) if c.provider in DISCOVERY_PROVIDERS]


class LookupRefused(ValueError):
    """A lookup value that is refused before any request is made; the message is the page's sentence."""


_LOOKUP_PATH = re.compile(r'^[A-Za-z0-9_.\-/]{1,255}$')


def gitlab_lookup_path(value, hosts):
    """DISC-02 part D: the project path (`group/sub/project`) a lookup value names, or `LookupRefused`.

    `value` is a path, or an address on one of the connection's `hosts` (``https://host/group/project``, with or
    without ``.git`` or a ``/-/tree/main`` tail). An address on any other host is refused here, so no request is made
    and the value can never steer one: the read always goes to the connection's own GitLab (no SSRF). A path is
    `[A-Za-z0-9_.-/]`, at most 255 characters, no ``..`` and no empty segment; a project always has a namespace, so a
    single segment (a group or a user) is refused too.
    """
    text = (value or '').strip()
    bad_path = gettext("Enter a project path such as group/project, or the project's address on this GitLab.")
    if not text:
        raise LookupRefused(bad_path)
    if '://' in text:
        parsed = urlparse(text)
        allowed = {h.strip().lower() for h in hosts or () if h}
        try:
            hostname = (parsed.hostname or '').lower()
            netloc = parsed.netloc.lower()
        except ValueError:
            raise LookupRefused(bad_path)
        if parsed.scheme not in ('http', 'https') or not hostname or parsed.username or parsed.password:
            raise LookupRefused(bad_path)
        if netloc not in allowed and hostname not in allowed:
            raise LookupRefused(gettext("That address is not on this connection's GitLab. Enter a project path or "
                                        "an address on the connection's own host."))
        text = parsed.path
        text = text.split('/-/')[0]
        if text.endswith('/-'):
            text = text[:-2]
    text = text.strip('/')
    if text.endswith('.git'):
        text = text[:-4]
    segments = text.split('/')
    if (not _LOOKUP_PATH.match(text) or '..' in text or len(segments) < 2
            or any(not segment for segment in segments)):
        raise LookupRefused(bad_path)
    return text


_GITHUB_OWNER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')
_GITHUB_REPOSITORY = re.compile(r'^[A-Za-z0-9_.-]{1,100}$')
#: An Azure DevOps project or repository name as a lookup accepts it: no control character, none of the characters
#: Azure DevOps refuses in a name or that would change an address (`/ \\ % ? # @`), at most 128 characters.
_AZURE_NAME = re.compile(r'^[^\x00-\x1f\x7f\\/:*?"<>|;#$\{\}+=\[\]%@,]{1,128}$')


def _address_parts(connection, text, bad_path, label):
    """(host as the connection spells it, path) of an address on one of the connection's hosts, or `LookupRefused`.

    Checked before any request: only http(s), a host that is one of the connection's (its own, its aliases), no
    password. A user name before the `@` (`https://user@host/...`, the shape a clone address is copied in) is dropped
    -- it is no secret -- and a password is refused. The host the request goes to is never this one: the provider's
    client always uses the connection's own API address (no SSRF).
    """
    try:
        parsed = urlparse(text)
        hostname = (parsed.hostname or '').lower()
        netloc = parsed.netloc.rpartition('@')[2].lower()
        password = parsed.password
    except ValueError:
        raise LookupRefused(bad_path)
    if parsed.scheme.lower() not in ('http', 'https') or not hostname or password is not None:
        raise LookupRefused(bad_path)
    from services.integrations import providers
    allowed = {str(h).strip().lower() for h in (tuple(getattr(connection, 'hosts', None) or ())
                                                   + tuple(providers.host_aliases_for(connection))
                                                   + (getattr(connection, 'host', None),)) if h}
    if netloc in allowed:
        return netloc, parsed.path
    if hostname in allowed:
        return hostname, parsed.path
    raise LookupRefused(gettext("That address is not on this connection's %(provider)s. Enter a repository path or "
                                "an address on the connection's own host.", provider=label))


def _path_segments(path):
    """The segments of a lookup path without `.git`, or None when one is empty, `.` or `..`."""
    raw = (path or '').strip().strip('/')
    if raw.endswith('.git'):
        raw = raw[:-4]
    segments = raw.split('/') if raw else []
    if not segments or any(segment in ('', '.', '..') for segment in segments):
        return None
    return segments


def _github_lookup_path(connection, text):
    bad = gettext("Enter a repository path such as owner/repository, or the repository's address on this GitHub.")
    if '://' in text:
        _host, path = _address_parts(connection, text, bad, 'GitHub')
        segments = (path or '').strip('/').split('/')
        if len(segments) < 2:
            raise LookupRefused(bad)
        segments = _path_segments('/'.join(segments[:2]))
    else:
        segments = _path_segments(text)
        if segments is not None and len(segments) != 2:
            segments = None
    if (segments is None or not _GITHUB_OWNER.match(segments[0]) or not _GITHUB_REPOSITORY.match(segments[1])):
        raise LookupRefused(bad)
    return '/'.join(segments)


def _azure_name(value):
    return value if _AZURE_NAME.match(value) and value.strip() == value and value not in ('.', '..', '_git') else None


def _azure_devops_lookup_path(connection, text):
    bad = gettext("Enter a repository path such as project/repository, or the repository's address in this Azure "
                  "DevOps organization.")
    if '://' in text:
        from services.integrations.scm import azure_devops
        host, path = _address_parts(connection, text, bad, 'Azure DevOps')
        segments = [unquote(part) for part in (path or '').strip('/').split('/')]
        if '_git' not in segments[:-1]:
            raise LookupRefused(bad)
        segments = segments[:segments.index('_git') + 2]
        found = azure_devops.repository_path(connection, '/'.join(quote(part, safe='') for part in segments), host)
        if found is None:
            raise LookupRefused(gettext("That address is not in this connection's Azure DevOps organization. Enter "
                                        "a repository path or an address in it."))
        project, repository = found
    else:
        segments = _path_segments(text)
        if segments is not None and len(segments) == 3 and segments[1] == '_git':
            segments = [segments[0], segments[2]]
        if segments is None or len(segments) != 2:
            raise LookupRefused(bad)
        project, repository = segments
    if _azure_name(project) is None or _azure_name(repository) is None:
        raise LookupRefused(bad)
    return f'{project}/{repository}'


def _bitbucket_lookup_path(connection, text):
    from services.integrations.scm import bitbucket
    if getattr(connection, 'edition', None) == 'cloud':
        bad = gettext("Enter a repository path such as workspace/repository, or the repository's address in this "
                      "workspace.")
    else:
        bad = gettext("Enter a repository path such as PROJECTKEY/repository, or the repository's address on this "
                      "Bitbucket.")
    if '://' in text:
        host, path = _address_parts(connection, text, bad, 'Bitbucket')
        found = bitbucket.repository_path(connection, path, host)
    else:
        found = bitbucket.locate(connection, text)
    if found is None:
        raise LookupRefused(bad)
    return found.path


def repository_lookup_path(connection, value):
    """DISC-02-F1: the repository path a lookup value names on a GitHub, Azure DevOps or Bitbucket `connection`, or
    `LookupRefused` -- before any request, whatever the value. The path is the provider's own shape: GitHub
    `owner/repo`, Azure DevOps `project/repo`, Bitbucket Cloud `workspace/slug`, Data Center `PROJECTKEY/slug`. The
    value is that path or an address on one of the connection's hosts that names a repository (a `.git`, a `tree`,
    `blob`, `browse` or `_git` part and a `user@` are taken off). An address on any other host, a bad path or an
    address with a password is refused here, so the value can never steer a request (no SSRF)."""
    text = (value or '').strip()
    provider = getattr(connection, 'provider', None)
    handler = {'github': _github_lookup_path, 'azure_devops': _azure_devops_lookup_path,
               'bitbucket': _bitbucket_lookup_path}.get(provider)
    if handler is None:
        raise ValueError(f'no repository lookup for provider {provider!r}')
    return handler(connection, text)


class GitLabSource:
    """GitLab's repositories through `GitLabService` (the application's bridge, or one for a saved connection): the
    requests DISC-01 has always made -- the project list the token can see (DISC-02: not only its memberships), then
    one project read per id at the review and the import step."""

    provider = 'gitlab'

    def parse_ids(self, values):
        return posted_repository_ids(self.provider, values, self.connection)

    def __init__(self, service, token, connection=None):
        self.service, self.token, self.connection = service, token, connection
        self.max_pages = getattr(service, 'DISCOVERY_MAX_PAGES', 50)
        self.listing = {}

    def list(self):
        details, truncated = self.service.list_project_details(self.token)
        return [repository(d) for d in details], truncated

    def lookup(self, path):
        """DISC-02 part D: one project by its (already validated) path as `RepositoryInfo`, or None when GitLab does
        not show it to this token (a 404 answers for a missing project and for a hidden one alike)."""
        detail = self.service.get_project_detail(self.token, path)
        return repository(detail) if detail is not None else None

    def is_admin(self):
        """INTG-14-F1: whether the token's account is an instance administrator; one `GET /user` per page (the answer
        is kept on the source, which lives for one request). A service that cannot say, or fails, is "no"."""
        if not hasattr(self, '_admin'):
            check = getattr(self.service, 'token_is_admin', None)
            try:
                self._admin = bool(check is not None and check(self.token) is True)
            except Exception:
                self._admin = False
        return self._admin

    #: The sentences of a lookup that found nothing or found a listed one (DISC-02 part D).

    def lookup_not_found(self):
        return gettext("GitLab does not show this project to the connection's account: give "
                       "the account at least the Reporter role on the project or its group.")

    def lookup_already_listed(self):
        return gettext("That project is already in the list.")

    def fetch(self, ids):
        found = []
        for rid in ids:
            detail = self.service.get_project_detail(self.token, int(rid))
            if detail is not None:
                found.append(repository(detail))
        return found


class GitHubSource:
    """GitHub's repositories through a connection's `GitHubScmProvider`. The review and import steps list again and
    read each chosen repository by its current `owner/repo` (D8): the form carries ids only, and an id the listing no
    longer has, or whose read answers another id, is missing."""

    provider = 'github'

    def parse_ids(self, values):
        return posted_repository_ids(self.provider, values, self.connection)

    def __init__(self, scm, connection):
        self.scm, self.connection = scm, connection
        from services.integrations.scm.github import DISCOVERY_MAX_PAGES
        self.max_pages = DISCOVERY_MAX_PAGES
        self.listing = {}

    def list(self):
        repos, truncated = self.scm.list_repositories(self.max_pages)
        self.listing = dict(self.scm.last_listing or {})
        return repos, truncated

    lookup_placeholder = 'owner/repository'

    def parse_lookup(self, value):
        return repository_lookup_path(self.connection, value)

    def lookup(self, path):
        """DISC-02-F1: one repository by its (already validated) `owner/repo` as `RepositoryInfo`, or None when GitHub
        does not show it to the connection (a 404 answers for a missing repository and for one the App installation
        or the token does not cover alike): the same read the review and import steps make."""
        return self.scm.get_repository(path)

    def lookup_not_found(self):
        if getattr(self.connection, 'auth_kind', None) == 'github_app':
            return gettext("GitHub does not show this repository to the connection's App installation: add the "
                           "repository to the installation on GitHub, then look it up again.")
        return gettext("GitHub does not show this repository to the connection's token: the token cannot see it. "
                       "Check the repositories it was given.")

    def lookup_already_listed(self):
        return gettext("That repository is already in the list.")

    def fetch(self, ids):
        listed, _truncated = self.list()
        by_id = {repo.id: repo for repo in listed}
        found = []
        for rid in ids:
            repo = by_id.get(str(rid))
            if repo is None:
                continue
            fresh = self.scm.get_repository(repo.full_path)
            if fresh is not None and fresh.id == repo.id:
                found.append(fresh)
        return found


class AzureDevOpsSource:
    """Azure DevOps' repositories through a connection's `AzureDevOpsScmProvider`: the list is one organization-level
    request. The review and import steps read each chosen repository by its GUID (D16: Azure DevOps reads by id at
    every version, so no second list is made); an id Azure DevOps no longer has, is disabled, or whose read answers
    another id, is missing."""

    provider = 'azure_devops'
    #: There are no pages; the page says how many repositories the list is cut at (`max_repositories`).
    max_pages = None

    def parse_ids(self, values):
        return posted_repository_ids(self.provider, values, self.connection)

    def __init__(self, scm, connection):
        self.scm, self.connection = scm, connection
        self.listing = {}

    @property
    def max_repositories(self):
        from services.integrations.scm import azure_devops
        return azure_devops.DISCOVERY_MAX_REPOSITORIES

    def list(self):
        repos, truncated = self.scm.list_repositories()
        self.listing = dict(self.scm.last_listing or {})
        return repos, truncated

    lookup_placeholder = 'project/repository'

    def parse_lookup(self, value):
        return repository_lookup_path(self.connection, value)

    def lookup(self, path):
        """DISC-02-F1: one repository by its (already validated) `project/repo` as `RepositoryInfo`
        (`GET {project}/_apis/git/repositories/{repo}`), or None when Azure DevOps does not show it to the
        connection's credential or it is disabled. The path is read as an address of the connection's own
        organization or collection, so the request goes to its own host."""
        project, _sep, repository = path.partition('/')
        prefix = urlparse(str(self.connection.web_url)).path.strip('/')
        return self.scm.get_repository('/'.join(part for part in (prefix, project, '_git', repository) if part))

    def lookup_not_found(self):
        return gettext("Azure DevOps does not show this repository to the connection's credential: check that it "
                       "has access to the project and can read its repositories.")

    def lookup_already_listed(self):
        return gettext("That repository is already in the list.")

    def fetch(self, ids):
        found = []
        for rid in ids:
            repo = self.scm.get_repository(rid)
            if repo is not None and repo.id == rid:
                found.append(repo)
        return found


class BitbucketSource:
    """Bitbucket's repositories through a connection's `BitbucketScmProvider` (both editions). The list is paged
    (Cloud by the answer's `next`, Data Center by `nextPageStart`). The review and import steps read each chosen
    repository again, never the list as it was: Cloud by its `{uuid}` (Bitbucket reads by it, so no list is made), Data
    Center by project key and slug after one list (it has no read by id). An id Bitbucket no longer has, or whose read
    answers another id, is missing. A Data Center repository without `defaultBranch` gets its default branch from its
    own endpoint, for the chosen repositories only."""

    provider = 'bitbucket'

    def __init__(self, scm, connection):
        self.scm, self.connection = scm, connection
        self.listing = {}

    @property
    def max_pages(self):
        from services.integrations.scm import bitbucket
        return bitbucket.DISCOVERY_MAX_PAGES

    def parse_ids(self, values):
        return posted_repository_ids(self.provider, values, self.connection)

    def list(self):
        repos, truncated = self.scm.list_repositories()
        self.listing = dict(self.scm.last_listing or {})
        return repos, truncated

    @property
    def lookup_placeholder(self):
        return 'workspace/repository' if getattr(self.connection, 'edition', None) == 'cloud' \
            else 'PROJECTKEY/repository'

    def parse_lookup(self, value):
        return repository_lookup_path(self.connection, value)

    def lookup(self, path):
        """DISC-02-F1: one repository by its (already validated) `workspace/slug` (Cloud) or `KEY/slug` (Data Center)
        as `RepositoryInfo`, or None when Bitbucket does not show it to the token (or, on Data Center, it is not
        available): the same read the review and import steps make."""
        return self.scm.get_repository(path)

    def lookup_not_found(self):
        return gettext("Bitbucket does not show this repository to the connection's token: check the token's "
                       "workspace, project and repository access.")

    def lookup_already_listed(self):
        return gettext("That repository is already in the list.")

    def fetch(self, ids):
        cloud = getattr(self.connection, 'edition', None) == 'cloud'
        by_id = {} if cloud else {repo.id: repo for repo in self.list()[0]}
        found = []
        for rid in ids:
            if cloud:
                fresh = self.scm.get_repository(rid)
            else:
                listed = by_id.get(str(rid))
                fresh = self.scm.get_repository(listed.full_path) if listed is not None else None
            if fresh is None or fresh.id != rid:
                continue
            if fresh.default_branch is None and not cloud:
                fresh = dataclasses.replace(fresh, default_branch=self.scm.default_branch(fresh))
            found.append(fresh)
        return found
