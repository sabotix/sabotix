"""ONB-01: the customer onboarding wizard's service (part 1: the checklist, the Product step and the repository step).

A new customer (a Product) used to be opened on six pages in the right order, and no page said what was missing. The
wizard (`routes/onboarding.py`) walks them in order, and this module is everything it knows:

- **The state is the data (K2 a).** No table: `checklist()` reads the rows each step already wrote (the Project's
  Product, an Environment with a repository address, live scan definitions, a live `scan` token that covers the
  Project) and `unfinished()` lists the Projects that have an address but no definition or no covering token. The CI
  snippet cannot be read from data, so its step is never "done" (`derived=False`); it is produced again on every visit.
- **Writers only call the services that already own the write.** `product_service` (the Product and its creator's
  owner grant), `scm_discovery_service` (`repository_lookup_path` through the source's `parse_lookup` or
  `gitlab_lookup_path`, then `plan_rows` and `apply_rows`: Project, Environment and the repository address are one
  transaction, the address comes from the host and never from the form -- SEC-14) and `scan_definition_service`
  (`create_definition`). This module has no validation of its own: a refusal is the called service's sentence.
- **A public repository needs no connection (ONBOARD-01-F1).** The repository step takes the full https address of a
  repository on a `connections.PUBLIC_SCAN_HOSTS` host under exactly the scan's rule (`manual_scan_service.
  public_scan_allowed`: the switch is on and the host has no connection) and reads it with the scan's own tokenless
  client (`PublicScmClient`). No connection is recorded, because there is none.
- **Audit.** Every writer keeps its own audit row (`create_product_type`, `scm_discovery_import`,
  `scan_definition_created`). The wizard adds a best-effort `onboarding_step` row per finished step so a customer's
  onboarding reads with one filter; it never decides anything.

Roles (K1 a): the routes admit an admin or a security admin, the roles that create Products and Projects and tokens
already. Nothing here widens that.
"""
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from flask_babel import gettext
from sqlalchemy import exists, func, or_

from models.dashboard import ApiToken, ApiTokenScope
from models.manual_scan import ScanDefinition
from models.native import NativeEnvironment, NativeProduct, NativeProject
from services import product_service
from services import scm_discovery_service as discovery
from services.api_token_service import unexpired_clause
from services.scan_definition_presets import PRESETS, Preset, preset_by_name

STEP_PRODUCT = 'product'
STEP_REPOSITORY = 'repository'
STEP_DEFINITIONS = 'definitions'
STEP_TOKEN = 'token'
STEP_CI = 'ci'
STEP_KEYS = (STEP_PRODUCT, STEP_REPOSITORY, STEP_DEFINITIONS, STEP_TOKEN, STEP_CI)

DONE = 'done'
MISSING = 'missing'
BLOCKED = 'blocked'

AUDIT_STEP_ACTION = 'onboarding_step'
STEP_NUMBERS = {key: number for number, key in enumerate(STEP_KEYS, start=1)}

#: The scope a wizard token carries (K4 a). `PROJECT_SCOPED_ONLY` in `api_token_service` means it needs a Project row.
TOKEN_SCOPE = 'scan'

UNFINISHED_PAGE_SIZE = 25


class OnboardingRefusal(Exception):
    """A refusal written for the person (already translated). `status` is the HTTP status a route answers with."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


class UnknownConnection(OnboardingRefusal):
    """A `connection` key that is not one of the connections discovery may list (switched off, SCM off, unknown)."""

    def __init__(self):
        super().__init__(gettext('That connection is switched off, does not read repositories, or does not exist. '
                                 'Choose another one.'), 400)


class SourceUnavailable(OnboardingRefusal):
    """No repository source at all (no connection, or a GitLab without a token). `token_missing` names which."""

    def __init__(self, token_missing=False):
        super().__init__(
            gettext('The GitLab connection has no API token. Add a token to it in Integrations › Connections, or connect '
                    'a GitHub, Azure DevOps or Bitbucket account.') if token_missing else
            gettext('No source-code connection is set up yet. Add one in Integrations › Connections first.'), 409)
        self.token_missing = token_missing


# -- the checklist ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Step:
    key: str
    label: str
    status: str                  # DONE, MISSING or BLOCKED
    detail: str = ''
    derived: bool = True         # False: nothing in the data says it is done (the CI snippet)

    @property
    def number(self):
        return STEP_NUMBERS[self.key]


@dataclass(frozen=True)
class Checklist:
    project: NativeProject
    product: Optional[NativeProduct]
    steps: tuple
    tokens: tuple = ()           # the live `scan` tokens that cover the Project: (id, name, prefix)
    environments: tuple = ()     # (id, name, repository address or None)

    @property
    def next_step(self):
        """The first derived step that is not done, else the CI step (the last one, always shown), else None."""
        for step in self.steps:
            if step.derived and step.status != DONE:
                return step
        return self.steps[-1] if self.steps else None

    @property
    def complete(self):
        return all(step.status == DONE for step in self.steps if step.derived)

    def step(self, key):
        return next((step for step in self.steps if step.key == key), None)


def _scope_listed(column, scope):
    """The comma-separated `scopes` text holds `scope` as a whole item (`scan` is not `scan_logs`)."""
    return func.concat(',', func.replace(column, ' ', ''), ',').like(f'%,{scope},%')


def _scan_token_covers(project_id, portfolio_id):
    """An EXISTS: a live token with the scan scope and a row for the project or for its Product, for the given
    columns/values (a correlated query when they are columns, one project when they are numbers)."""
    return exists().where(
        ApiToken.is_active.is_(True), unexpired_clause(), _scope_listed(ApiToken.scopes, TOKEN_SCOPE),
        ApiTokenScope.api_token_id == ApiToken.id,
        or_(ApiTokenScope.project_id == project_id,
            ApiTokenScope.portfolio_id == portfolio_id if portfolio_id is not None else False))


def covering_scan_tokens(session, project):
    """The live tokens with the `scan` scope that cover `project`: (id, name, prefix), newest first. One query. The
    rule is `api_token_service.token_allows_project`'s for a scoped scope: a Project row, or a row for its Product
    (`all_projects` does not open `scan`)."""
    portfolio_clause = (ApiTokenScope.portfolio_id == project.prod_type_id if project.prod_type_id is not None
                        else False)
    rows = (session.query(ApiToken.id, ApiToken.name, ApiToken.token_prefix)
            .filter(ApiToken.is_active.is_(True), unexpired_clause(), _scope_listed(ApiToken.scopes, TOKEN_SCOPE),
                    exists().where(ApiTokenScope.api_token_id == ApiToken.id,
                                   or_(ApiTokenScope.project_id == project.id, portfolio_clause)))
            .order_by(ApiToken.created_at.desc(), ApiToken.id.desc()).all())
    return tuple(tuple(row) for row in rows)


def _scm_connections_exist():
    try:
        return bool(discovery.discovery_connections())
    except Exception:       # a settings read must not break the checklist: "unknown" reads as "there is one"
        return True


def public_hosts():
    """The hosts (main names, no alias) whose public repositories the repository step reads without a token now; () when
    scans or `MANUAL_SCAN_PUBLIC_CLONE_ENABLED` are off. A host with a connection, a disabled one included, is not among
    them."""
    from services import manual_scan_service as ms
    from services.integrations import connections
    settings = ms.get_settings()
    if not ms.public_clone_enabled(settings) or not settings.enabled:
        return ()       # with scans off there is nothing to read a public repository for, and Connected features says off
    hosts = dict.fromkeys(connections.public_scan_connection(host).host for host in connections.PUBLIC_SCAN_HOSTS)
    return tuple(host for host in hosts if ms.public_scan_allowed(host, settings))


def checklist(session, project_id):
    """The wizard's steps for one Project, from the data; None when the Project does not exist."""
    project = session.get(NativeProject, project_id)
    if project is None:
        return None
    product = session.get(NativeProduct, project.prod_type_id) if project.prod_type_id else None
    environments = tuple(session.query(NativeEnvironment.id, NativeEnvironment.name,
                                       NativeEnvironment.source_code_management_uri)
                         .filter(NativeEnvironment.product_id == project.id)
                         .order_by(NativeEnvironment.name, NativeEnvironment.id).all())
    definitions = (session.query(ScanDefinition.name).filter(ScanDefinition.project_id == project.id,
                                                              ScanDefinition.deleted_at.is_(None))
                   .order_by(func.lower(ScanDefinition.name)).all())
    tokens = covering_scan_tokens(session, project)
    addressed = [env for env in environments if (env[2] or '').strip()]

    steps = [Step(STEP_PRODUCT, gettext('Product'), DONE if product is not None else MISSING,
                  product.name if product is not None else gettext('The Project is not in a Product yet.'))]
    if addressed:
        steps.append(Step(STEP_REPOSITORY, gettext('Project and repository'), DONE, addressed[0][2]))
    elif not _scm_connections_exist() and not public_hosts():
        steps.append(Step(STEP_REPOSITORY, gettext('Project and repository'), BLOCKED,
                          gettext('No source-code connection is set up: add one in Integrations › Connections.')))
    else:
        steps.append(Step(STEP_REPOSITORY, gettext('Project and repository'), MISSING,
                          gettext('No Environment of this Project has a repository address yet.')))
    steps.append(Step(STEP_DEFINITIONS, gettext('Scan definitions'), DONE if definitions else MISSING,
                      ', '.join(name for (name,) in definitions) if definitions
                      else gettext('The Project has no scan definition yet.')))
    steps.append(Step(STEP_TOKEN, gettext('Scan token'), DONE if tokens else MISSING,
                      ', '.join(token[1] for token in tokens) if tokens
                      else gettext('No live token with the scan scope covers this Project.')))
    steps.append(Step(STEP_CI, gettext('CI snippet'), MISSING,
                      gettext('Produced again on every visit; nothing is stored.'), derived=False))
    return Checklist(project=project, product=product, steps=tuple(steps), tokens=tokens,
                     environments=tuple(tuple(env) for env in environments))


def _unfinished_query(session):
    """The Projects that have a repository address and lack a live definition or a covering `scan` token."""
    has_address = exists().where(NativeEnvironment.product_id == NativeProject.id,
                                 func.coalesce(NativeEnvironment.source_code_management_uri, '') != '')
    has_definition = exists().where(ScanDefinition.project_id == NativeProject.id,
                                    ScanDefinition.deleted_at.is_(None))
    has_token = _scan_token_covers(NativeProject.id, NativeProject.prod_type_id)
    return has_address, has_definition, has_token


def unfinished(session, limit=UNFINISHED_PAGE_SIZE, offset=0):
    """(rows, total): the Projects an onboarding was begun for and not finished, newest first, one page. A row is
    `{'project_id', 'project', 'product', 'has_definitions', 'has_token'}`. Two queries however many Projects there
    are: the flags are EXISTS subqueries, never a query per Project."""
    has_address, has_definition, has_token = _unfinished_query(session)
    open_filter = (has_address, or_(~has_definition, ~has_token))
    total = session.query(func.count(NativeProject.id)).filter(*open_filter).scalar() or 0
    rows = (session.query(NativeProject.id, NativeProject.name, NativeProduct.name,
                          has_definition.label('has_definitions'), has_token.label('has_token'))
            .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id)
            .filter(*open_filter).order_by(NativeProject.id.desc()).limit(limit).offset(offset).all())
    return ([{'project_id': pid, 'project': name, 'product': product, 'has_definitions': bool(defs),
              'has_token': bool(token)} for pid, name, product, defs, token in rows], total)


# -- the audit trail --------------------------------------------------------------------------------------------------

def record_step(user, step_key, *, project_id=None, product_id=None, note=''):
    """Best-effort `onboarding_step` row for a finished step (never raises, never part of the decision). The target is
    the Project when there is one, else the Product."""
    from utils.audit import human_actor, log_action
    if project_id is not None:
        target_type, target_id = 'product', str(project_id)
    else:
        target_type, target_id = 'product_type', str(product_id) if product_id is not None else None
    detail = f"step={STEP_NUMBERS[step_key]} {step_key}" + (f' {note}' if note else '')
    try:
        log_action(AUDIT_STEP_ACTION, target_type=target_type, target_id=target_id, detail=detail,
                   actor=human_actor(user))
    except Exception:       # log_action does not raise; a bad actor must not stop the wizard either
        pass


# -- step 1: the Product ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ProductChoice:
    product: NativeProduct
    created: bool


def choose_product(session, user, *, product_id=None, new_name=None):
    """Use an existing Product (`product_id`) or make one (`new_name`), the way `/config/products/new` does: the same
    name rules, the same owner grant for the creator, the same `create_product_type` audit row in the same commit.
    Raises `OnboardingRefusal` with the service's sentence."""
    from sqlalchemy.exc import IntegrityError
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import commit_audited_transaction, human_actor
    from utils.helpers import ascii_int
    if (product_id or '') != '' and product_id != 'new':
        pid = ascii_int(product_id, minimum=1)
        product = session.get(NativeProduct, pid) if pid else None
        if product is None:
            raise OnboardingRefusal(gettext('The selected product no longer exists.'), 400)
        return ProductChoice(product, False)
    name, error = product_service.parse_product_name(new_name)
    if not error:
        error = product_service.name_refusal(session, name)       # letter case ignored (PRODUCT-NAME-CI-01)
    if error:
        raise OnboardingRefusal(error, 400)
    try:
        product = product_service.stage_new_product(session, name, '', getattr(user, 'id', None))
        commit_audited_transaction(
            'create_product_type', target_type='product_type', target_id=str(product.id),
            detail=f"Created product {name}", session=session, actor=human_actor(user))
    except IntegrityError as exc:
        session.rollback()
        if _is_unique_violation(exc):
            raise OnboardingRefusal(product_service.race_refusal(session, name), 400)
        raise
    return ProductChoice(product, True)


# -- step 2: the repository -------------------------------------------------------------------------------------------

@dataclass
class RepositorySource:
    """What the repository step reads from: the discovery source of the chosen connection, its hosts, the connection
    (None for the legacy settings' GitLab) and the choices the page offers.

    `public_hosts` are the hosts a full https address is read from without a token. `anonymous`: the address typed is
    on one of them, so `source` and `hosts` are that host's and `connection` has no part in the read. `source` is None
    when there is no connection and no such address was typed; `unavailable` then says why there is no connection."""
    source: object
    hosts: tuple
    connection: object
    choices: list = field(default_factory=list)
    gitlab_service: object = None
    public_hosts: tuple = ()
    anonymous: bool = False
    unavailable: Optional[SourceUnavailable] = None

    @property
    def connection_key(self):
        return self.connection.key if self.connection is not None and len(self.choices) > 1 else None

    @property
    def provider(self):
        return getattr(self.source, 'provider', None)


class PublicRepositorySource:
    """A public repository on a public scan host, read without a token: the scan's own anonymous client. It is a source
    of one lookup only; it lists nothing."""

    def __init__(self, connection):
        self.connection = connection
        self.provider = connection.provider

    def parse_lookup(self, value):
        return discovery.repository_lookup_path(self.connection, value)

    def lookup(self, path):
        from services import manual_scan_scm_service as scm
        try:
            return scm.PublicScmClient(self.connection.host).get_repository(path)
        except scm.ScmLookupError as exc:
            status = 404 if exc.msgid == scm.PUBLIC_REPOSITORY_NOT_SHOWN else exc.http_status
            raise OnboardingRefusal(exc.user_message(), status) from None


def _public_connection(address, hosts):
    """The anonymous connection of the public scan host `address` is on, or None: only a full https address without a
    user part and without another port, on one of `hosts`. Nothing is asked of any host here."""
    from services.integrations import connections
    if not hosts:
        return None
    try:
        parts = urlsplit((address or '').strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme != 'https' or '@' in parts.netloc or port not in (None, 443):
        return None
    connection = connections.public_scan_connection(host)
    return connection if connection is not None and connection.host in hosts else None


def _public_address_wanted(hosts):
    return gettext('Enter the full https address of a public repository on %(hosts)s. For any other repository, set up '
                   'a connection in Integrations › Connections.', hosts=', '.join(hosts))


def resolve_source(asked_key, bridge=None, address=''):
    """What the repository step reads `address` (what was typed; '' before anything is) from: the host's public API
    without a token when it is the full address of a repository on one of `public_hosts()`, else the connection
    (`_connection_source`). Without a connection the step still opens while a public host can be read
    (`RepositorySource.source` None); otherwise `SourceUnavailable`, as before."""
    hosts = public_hosts()
    try:
        context = _connection_source(asked_key, bridge)
    except SourceUnavailable as exc:
        if not hosts:
            raise
        context = RepositorySource(source=None, hosts=(), connection=None, unavailable=exc)
    context.public_hosts = hosts
    public = _public_connection(address, hosts)
    if public is not None:
        context.source, context.hosts, context.anonymous = PublicRepositorySource(public), tuple(public.hosts), True
    return context


def _connection_source(asked_key, bridge=None):
    """The source for the connection `asked_key` names, built the way `/config/discover-projects` builds it (the
    connection discovery would start on when none is asked, the legacy settings' GitLab when there is no saved
    connection). Raises `UnknownConnection` (400) for a key that is not one of the choices and `SourceUnavailable`
    when there is nothing to read from."""
    from utils.auth import get_gitlab_token
    from services.gitlab_service import GitLabService, service_for
    from services.integrations import connections
    choices = discovery.discovery_connections()
    by_key = {connection.key: connection for connection in choices}
    asked = (asked_key or '').strip()
    connection = by_key.get(asked)
    if asked and connection is None:
        raise UnknownConnection()
    if connection is None and choices:
        default, _reason = connections.select('gitlab', 'scm')
        connection = default if default is not None else choices[0]
    provider = getattr(connection, 'provider', None)
    gitlab_service = None
    if provider == 'github':
        from services.integrations.scm.github import GitHubScmProvider
        source, hosts = discovery.GitHubSource(GitHubScmProvider(connection, None), connection), tuple(connection.hosts)
    elif provider == 'bitbucket':
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        source = discovery.BitbucketSource(BitbucketScmProvider(connection, None), connection)
        hosts = tuple(connection.hosts)
    elif provider == 'azure_devops':
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        source = discovery.AzureDevOpsSource(AzureDevOpsScmProvider(connection, None), connection)
        hosts = tuple(connection.hosts)
    else:
        gitlab_service = service_for(connection, bridge=bridge) if bridge is not None else None
        if isinstance(gitlab_service, GitLabService) and not gitlab_service.is_configured('scm'):
            raise SourceUnavailable()
        own = gitlab_service.connection() if isinstance(gitlab_service, GitLabService) else None
        token = gitlab_service.get_app_token() if own is not None and not own.legacy else get_gitlab_token()
        if not gitlab_service or not token:
            raise SourceUnavailable(token_missing=True)
        source = discovery.GitLabSource(gitlab_service, token, connection)
        hosts = tuple(getattr(connection or own, 'hosts', ()) or ())
    return RepositorySource(source=source, hosts=hosts, connection=connection, choices=choices,
                            gitlab_service=gitlab_service)


def lookup_repository(context, raw):
    """The one repository `raw` (a path or an address on the connection's own host) names, as `RepositoryInfo`.

    The value is validated before any request is made (`gitlab_lookup_path`, or `repository_lookup_path` through the
    source's `parse_lookup`): an address on another host or a bad path is refused, so the value can never steer a
    request. Raises `OnboardingRefusal` with the lookup's sentence; a failed read raises the transport's exception
    for the route to log (`internal_error_flash`), never to show."""
    source = context.source
    if source is None:
        raise OnboardingRefusal(_public_address_wanted(context.public_hosts), 400)
    try:
        if source.provider == 'gitlab':
            hosts = context.hosts
            if not hosts:
                from urllib.parse import urlparse
                own_url = getattr(context.gitlab_service, 'gitlab_url', '')
                hosts = (urlparse(own_url).netloc,) if isinstance(own_url, str) and own_url else ()
            path = discovery.gitlab_lookup_path(raw, hosts)
        else:
            path = source.parse_lookup(raw)
    except discovery.LookupRefused as exc:
        raise OnboardingRefusal(_public_address_wanted(context.public_hosts) if context.anonymous else str(exc), 400)
    found = source.lookup(path)
    if found is None:
        raise OnboardingRefusal(source.lookup_not_found(), 404)
    return found


def plan_repository(session, context, repo, product, *, project_name='', environment_name='', update_scm=False):
    """The one discovery row for `repo` under `product`: the names are the CI's unless given. The Product is fixed
    (the row's portfolio choice is its id), so a name that lives in another Product is the row's own error."""
    repo = discovery.repository(repo)
    ci = discovery.ci_identity(repo)
    rid = repo.id
    form = {f'portfolio_{rid}': str(product.id), f'portfolio_name_{rid}': product.name,
            f'project_{rid}': (project_name or '').strip() or ci['project'],
            f'environment_{rid}': (environment_name or '').strip() or ci['environment'],
            f'update_scm_{rid}': '1' if update_scm else '0'}
    return discovery.plan_rows(session, [repo], form=form, hosts=context.hosts)[0]


def apply_repository(session, user, context, row):
    """Write the planned row (Project, Environment and the repository address in one transaction, with discovery's own
    `scm_discovery_import` audit row), then the `onboarding_step` row. Raises `OnboardingRefusal` when the row has
    errors, and `discovery.DiscoveryImportError` (nothing written) when the write fails; the route words those."""
    from utils.audit import human_actor
    if row.errors:
        raise OnboardingRefusal(gettext('Nothing was saved. Fix what is marked below.'), 400)
    summary = discovery.apply_rows(session, [row], human_actor(user),
                                   connection=None if context.anonymous else context.connection)
    record_step(user, STEP_REPOSITORY, project_id=row.project_id,
                note=f"{row.repo.full_path} -> {row.portfolio_label} / {row.project_name} / {row.environment_name}"
                     + ('; read without a token' if context.anonymous else ''))
    return summary


# -- step 3 (data side): the presets ----------------------------------------------------------------------------------

def scanner_reason(scanner, enabled_scanners):
    """Why this installation cannot run `scanner` ('' when it can): it has no runner adapter, or it is not in the
    manual scan scanners list (`MANUAL_SCAN_SCANNERS`). The sentence is written for the person."""
    from services.k8s_scan_job_service import scanner_is_supported
    if not scanner_is_supported(scanner):
        return gettext('%(scanner)s has no runner adapter in this deployment yet.', scanner=scanner)
    if scanner not in enabled_scanners:
        return gettext('%(scanner)s is not in the installation\'s list of manual scan scanners '
                       '(MANUAL_SCAN_SCANNERS).', scanner=scanner)
    return ''


def project_definition_rows(session, project_id):
    """What the Project's definitions are, in one statement: `(own_names, templates)`. `own_names` is the set of the
    lower-cased names of the Project's live rows; `templates` is `[(template, overridden)]`, the live scan definition
    templates of the Project's Product (SCANCFG-02) ordered by name, `overridden` being True when the Project has a
    live row of the same name (its override or its opt-out), so it does not inherit that template as it stands."""
    project = session.get(NativeProject, project_id)
    owner = ScanDefinition.project_id == project_id
    if project is not None and project.prod_type_id is not None:
        owner = or_(owner, ScanDefinition.product_type_id == project.prod_type_id)
    rows = (session.query(ScanDefinition).filter(owner, ScanDefinition.deleted_at.is_(None))
            .order_by(func.lower(ScanDefinition.name), ScanDefinition.id).all())
    own = {row.name.lower() for row in rows if row.project_id == project_id}
    return own, [(row, row.name.lower() in own) for row in rows if row.product_type_id is not None]


def preset_states(session, project_id, settings=None, rows=None):
    """Each preset with whether the Project has a live definition of that name already (`exists`), whether its Product
    has a template of that name that the Project inherits (`inherited`, the template row or None: SCANCFG-02, the
    Project resolves its Product's template by name, so a second row of that name would only override it), and whether
    this installation can run its scanner (`runnable`, with the sentence in `reason` when it cannot: the scanner is not
    in `MANUAL_SCAN_SCANNERS` or has no runner adapter). `rows` is `project_definition_rows`' answer when the caller has
    it already (the page shows the rest of the template list), else it is read here."""
    from services import manual_scan_service as ms
    settings = settings or ms.ManualScanSettings()
    live, templates = rows if rows is not None else project_definition_rows(session, project_id)
    inherited = {template.name.lower(): template for template, overridden in templates if not overridden}
    enabled = {name for name in settings.scanners}
    states = []
    for preset in PRESETS:
        reason = scanner_reason(preset.scanner, enabled)
        key = preset.name.lower()
        states.append({'preset': preset, 'exists': key in live, 'runnable': not reason, 'reason': reason,
                       'inherited': inherited.get(key)})
    return states


def create_presets(session, user, project_id, names, settings=None):
    """Create the named presets as definitions of `project_id` through `create_definition` (version 1, a revision and
    its audit row each). A preset whose name the Project already has is not created again (`'exists'`); one whose name
    its Product already has as a template is not created either, the Project inherits the template (`'inherited'`, no
    row); one this installation cannot run is skipped with its reason (`'unavailable'`). Returns [(preset, outcome,
    definition)]; outcome is `'created'`, `'exists'`, `'inherited'` or `'unavailable'`. An unknown name raises
    `OnboardingRefusal`."""
    from services import scan_definition_service as sds
    wanted = []
    for name in names:
        preset = preset_by_name(name)
        if preset is None:
            raise OnboardingRefusal(gettext('Unknown scan definition preset.'), 400)
        if preset not in wanted:
            wanted.append(preset)
    states = {state['preset'].name: state for state in preset_states(session, project_id, settings)}
    results = []
    for preset in wanted:
        state = states[preset.name]
        if state['exists']:
            results.append((preset, 'exists', None))
        elif state['inherited'] is not None:
            results.append((preset, 'inherited', state['inherited']))
        elif not state['runnable']:
            results.append((preset, 'unavailable', None))
        else:
            try:
                definition = sds.create_definition(session, user, project_id=project_id, name=preset.name,
                                                   scanner=preset.scanner, options=dict(preset.options),
                                                   settings=settings)
            except sds.ScanDefinitionConflict:
                results.append((preset, 'exists', None))
            else:
                results.append((preset, 'created', definition))
    return results


# -- step 4: the scan token -------------------------------------------------------------------------------------------

TOKEN_ROLES = ('admin', 'sec_admin')
TOKEN_NAME_PREFIX = 'onb-'


@dataclass(frozen=True)
class IssuedToken:
    """The token step's one new credential. `raw` is the only copy of its value (the row holds a hash): the route that
    made it shows it in that one response and keeps it nowhere. `repr` leaves it out so a log line cannot print it."""
    token: object
    raw: str = field(repr=False)

    @property
    def name(self):
        return self.token.name


def _token_name_limit():
    return ApiToken.__table__.c.name.type.length


def suggest_token_name(session, project):
    """`onb-<project>`, or `onb-<project>-2`, `-3`... when that name is taken (names are unique across tokens)."""
    limit = _token_name_limit()
    base = (TOKEN_NAME_PREFIX + (project.name or str(project.id)))[:limit]
    taken = {name.lower() for (name,) in session.query(ApiToken.name).filter(ApiToken.name.ilike(base + '%')).all()}
    if base.lower() not in taken:
        return base
    number = 2
    while True:
        suffix = f'-{number}'
        candidate = base[:limit - len(suffix)] + suffix
        if candidate.lower() not in taken:
            return candidate
        number += 1


def create_scan_token(session, user, project_id, name):
    """Make the Project's CI token (K4 a): scope `scan`, one row for this Project and no other, by the TOK-01 writer
    (`api_token_service.generate_api_token`), audited as `create_api_token` the way the API Tokens page audits it, the
    token and its audit row in one commit. Only an admin or a security admin (`TOKEN_ROLES`).

    A refusal (`OnboardingRefusal`) is a sentence: a taken name is refused, never made again, so a second pass through
    the wizard does not double the token. The raw value is returned in `IssuedToken` and written nowhere; the wizard's
    own `onboarding_step` row (the route writes it) names the token, not its value.
    """
    from sqlalchemy.exc import IntegrityError
    from services import name_safety
    from services.api_token_service import creation_audit_detail, generate_api_token
    from utils.audit import commit_audited_transaction, human_actor
    if getattr(user, 'role', None) not in TOKEN_ROLES:
        raise OnboardingRefusal(gettext('Only an admin or a security admin creates API tokens.'), 403)
    project = session.get(NativeProject, project_id)
    if project is None:
        raise OnboardingRefusal(gettext('Project not found.'), 404)
    name = str(name or '').strip()
    limit = _token_name_limit()
    if not name:
        raise OnboardingRefusal(gettext('Token name is required.'), 400)
    if len(name) > limit:
        raise OnboardingRefusal(gettext('A token name may have at most %(max)s characters.', max=limit), 400)
    if name_safety.problem(name) is not None:
        raise OnboardingRefusal(gettext('A token name may not hold a control character, an invisible character or '
                                        'the shape of a secret.'), 400)

    def taken():
        return OnboardingRefusal(gettext('A token named %(name)s already exists. Choose another name.', name=name), 400)

    if session.query(ApiToken.id).filter(ApiToken.name == name).first() is not None:
        raise taken()
    try:
        token, raw = generate_api_token(name=name, scopes=TOKEN_SCOPE, created_by_email=user.email,
                                        all_projects=False, project_ids=(project.id,), portfolio_ids=(), commit=False)
        commit_audited_transaction(
            'create_api_token', target_type='api_token', target_id=str(token.id),
            detail=creation_audit_detail(token.name, TOKEN_SCOPE, all_projects=False, project_ids=(project.id,),
                                         portfolio_ids=()),
            session=session, actor=human_actor(user))
    except IntegrityError as exc:
        session.rollback()
        if getattr(getattr(exc, 'orig', None), 'pgcode', None) != '23505':
            raise
        raise taken() from exc          # someone took the name between the check and the insert
    return IssuedToken(token=token, raw=raw)


# -- step 5: the CI snippet -------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class CiDefinition:
    name: str
    scanner: str
    selected: bool
    runnable: bool
    reason: str = ''


@dataclass(frozen=True)
class CiPlan:
    project: NativeProject
    environments: tuple              # (id, name, repository address): the Environments that have an address
    environment: Optional[tuple]     # the chosen one
    definitions: tuple               # CiDefinition, the live and turned-on definitions that Environment may run
    snippet: Optional[str]
    error: str = ''
    manual_scan_enabled: bool = True

    @property
    def other_ci_host(self):
        """The host of the chosen Environment's repository when it is known to run no GitLab CI job, else None."""
        return _other_ci_host(self.environment[2]) if self.environment else None


def _other_ci_host(address):
    """The host of a repository address whose connection (or public scan host) is of another provider than GitLab; None
    for GitLab and for a host nothing is known about."""
    from services.integrations import connections
    try:
        host = urlsplit((address or '').strip()).hostname
    except ValueError:
        return None
    # The saved row only: the legacy settings name no other CI host, and reading them all would cost a page six SELECTs.
    connection = connections.public_scan_connection(host) or connections.saved_by_host(host)
    return host if connection is not None and connection.provider != 'gitlab' else None


def ci_plan(session, project_id, environment_id=None, selected=None, settings=None, dashboard_url=None):
    """What the CI step shows for one Project: its Environments with an address, the chosen one (the first when none is
    asked for), the definitions that Environment may run (live, turned on, bound to it or to none) and the GitLab CI
    snippet for the selected ones. `selected` None selects every definition this installation can run. Three queries
    and the settings read, whatever the number of definitions. Returns None for a Project that does not exist; raises
    `OnboardingRefusal` for an Environment that is not one of the Project's with an address."""
    from services import ci_generator as gen
    from services import ci_scan_trigger
    from services import manual_scan_service as ms
    from services.k8s_scan_job_service import DAST_SCANNERS
    project = session.get(NativeProject, project_id)
    if project is None:
        return None
    settings = settings or ms.ManualScanSettings()
    environments = tuple(tuple(row) for row in
                         session.query(NativeEnvironment.id, NativeEnvironment.name,
                                       NativeEnvironment.source_code_management_uri)
                         .filter(NativeEnvironment.product_id == project.id,
                                 func.coalesce(NativeEnvironment.source_code_management_uri, '') != '')
                         .order_by(NativeEnvironment.name, NativeEnvironment.id).all())
    enabled = settings.enabled
    if not environments:
        return CiPlan(project, (), None, (), None, gettext(
            'No Environment of this Project has a repository address yet, so there is nothing to scan. Finish the '
            'repository step first.'), enabled)
    chosen = environments[0]
    if environment_id is not None:
        chosen = next((env for env in environments if env[0] == environment_id), None)
        if chosen is None:
            raise OnboardingRefusal(gettext('That Environment is not one of this Project\'s Environments with a '
                                            'repository address.'), 400)
    wanted = None if selected is None else {str(name).strip().lower() for name in selected}
    scanners = {name for name in settings.scanners}
    rows = (session.query(ScanDefinition.name, ScanDefinition.scanner)
            .filter(ScanDefinition.project_id == project.id, ScanDefinition.deleted_at.is_(None),
                    ScanDefinition.enabled.is_(True),
                    or_(ScanDefinition.environment_id.is_(None), ScanDefinition.environment_id == chosen[0]))
            .order_by(func.lower(ScanDefinition.name), ScanDefinition.id).all())
    definitions = []
    for name, scanner in rows:
        reason = scanner_reason(scanner, scanners)
        definitions.append(CiDefinition(name, scanner, not reason and (wanted is None or name.lower() in wanted),
                                        not reason, reason))
    if not definitions:
        return CiPlan(project, environments, chosen, (), None, gettext(
            'This Project has no turned-on scan definition that Environment %(environment)s may run. Create the '
            'definitions in the previous step first.', environment=chosen[1]), enabled)
    names = [d.name for d in definitions if d.selected]
    if not names:
        return CiPlan(project, environments, chosen, tuple(definitions), None,
                      gettext('Choose at least one scan definition.'), enabled)
    try:
        # DAST-20-C: a ZAP definition scans a web address, so its call carries no `ref`.
        snippet = ci_scan_trigger.gitlab_ci_snippet(dashboard_url, chosen[0], names, dast_definitions=[
            d.name for d in definitions if d.selected and d.scanner in DAST_SCANNERS])
    except gen.GeneratorError:
        return CiPlan(project, environments, chosen, tuple(definitions), None, gettext(
            'The snippet could not be written: the Dashboard URL setting (Settings > Application) must be a plain '
            'http(s) address.'), enabled)
    return CiPlan(project, environments, chosen, tuple(definitions), snippet, '', enabled)


__all__ = ['Preset', 'PRESETS', 'Checklist', 'Step', 'checklist', 'unfinished', 'choose_product', 'resolve_source',
           'public_hosts', 'PublicRepositorySource', 'lookup_repository', 'plan_repository', 'apply_repository',
           'preset_states', 'create_presets',
           'scanner_reason', 'project_definition_rows', 'suggest_token_name', 'create_scan_token', 'IssuedToken',
           'ci_plan', 'CiPlan',
           'record_step', 'OnboardingRefusal']
