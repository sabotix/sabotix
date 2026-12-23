"""The integration wizard's service layer (CIGEN-03, part 1): everything a page needs that is not layout.

The wizard is four server-rendered steps with its state in the URL (CI tool, scanner, where the findings go, the code),
so this module takes the request's query and answers with data: which step is next, what the generator wrote or what is
wrong with the selection. It renders nothing and reads no request.

* **Choices.** `scanners(session)` is the catalog's importable scanners grouped by category with their recipe;
  `ci_targets.REGISTRY` is the CI tools (`targets()`); `target_options(session, user)` is the Product > Project >
  Environment tree the user may pick from (K2: a signed-in user sees only what they have a real grant on, admins and
  security admins everything, and nothing is `[]`, never `None`).
* **Identity.** `default_service()` and `identity_for()` are the one place the names a pipeline sends are defaulted
  (MT-14b's organisation wizard calls them too), and `streams_for()` lists the streams that already exist in an
  Environment for a scanner, so the wizard can continue one instead of starting a second (K11).
* **Checks before the generator (K7).** `validate_selection()` applies the generator's own rules, read from its
  constants, with messages written for the page in the reader's language; `tests/test_cigen_03_service.py` runs both
  on the same inputs and fails when one accepts what the other refuses. A `GeneratorError` that still gets through is
  logged under a reference and never shown (SEC-07, SEC-10).
* **The token (K1 b).** `tokens_covering()` lists the active tokens that could already import into a project (admins
  and security admins only), and `create_pipeline_token()` makes one with the existing TOK-01 writer
  (`api_token_service.generate_api_token`): the `import` scope and one row for the chosen Product. The raw value is
  returned to the caller once; it is not stored, logged or audited, and the dataclass hides it from `repr`.

Nothing here writes the generated text, the names typed into the form or the token to a log or to the database.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from datetime import datetime

from flask_babel import gettext, lazy_gettext
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError

from models.native import NativeTest
from services import ci_generator as gen
from services import ci_recipes, ci_targets, name_safety
from services import scanner_catalog_service as catalog
from services.import_v3_service import SEVERITIES, TRIVY_FS_SCOPE_TOKENS
from utils.errors import N_, AdminInputError, log_internal_error

#: The scanner a caller that names none means, and the environment name used when none exists yet. MT-14b's first
#: pipeline for a new organisation and the documentation examples (K12) read the same two.
DEFAULT_SCANNER = 'Trivy Scan'
DEFAULT_ENVIRONMENT = 'main'

#: Who may see the tokens that cover a project and create one here: the roles of the API Tokens page
#: (`routes/config.security_config_required`).
TOKEN_ROLES = ('admin', 'sec_admin')
#: Who sees every Product and Project. Everyone else sees only what a grant gives them (K2).
UNRESTRICTED_ROLES = ('admin', 'sec_admin')

OTHER = 'other'
CATEGORY_ORDER = ('sca', 'sast', 'dast', 'secret', 'iac', 'license')

#: The scope an upload token gets from the wizard (K1): importing, nothing else.
TOKEN_SCOPES = 'import'

#: A recipe parameter's label, translated. The key is the recipe's own (English) label; a parameter without an entry
#: shows its recipe label as it is, and `tests/test_cigen_03_service.py` fails when a recipe gains one without an
#: entry here.
PARAM_LABELS = {
    'Directory to scan': lazy_gettext('Directory to scan'),
    'Trivy scanners (--scanners)': lazy_gettext('Trivy scanners (--scanners)'),
    'Semgrep rules (--config)': lazy_gettext('Semgrep rules (--config)'),
    'Target URL': lazy_gettext('Target URL'),
    'Go packages': lazy_gettext('Go packages'),
    'Requirements file': lazy_gettext('Requirements file'),
}

#: generator identity field -> (the wizard's query key, its label)
IDENTITY_LABELS = {
    'product_name': ('product_id', lazy_gettext('Product')),
    'project_name': ('project', lazy_gettext('Project')),
    'environment': ('environment', lazy_gettext('Environment')),
    'test_title': ('test_title', lazy_gettext('Stream name')),
    'service': ('service', lazy_gettext('Service')),
}

REPORT_LABEL = lazy_gettext('Report path')
RUNNER_TAGS_LABEL = lazy_gettext('Runner tags')

#: ONB-01 part 5: what each CI/CD variable a recipe names in `Recipe.secrets` is for (the names, never a value). A test
#: fails when a recipe names a variable that has no entry here.
SECRET_PURPOSES = {
    'NVD_API_KEY': lazy_gettext('An NVD API key, so the vulnerability database updates in time. Without one the update '
                                'is throttled and can take very long.'),
    'OSS_INDEX_USERNAME': lazy_gettext('The Sonatype OSS Index account (optional): it lets Java libraries be matched by '
                                       'package. Without it that analyzer stays off.'),
    'OSS_INDEX_TOKEN': lazy_gettext('The token of that Sonatype OSS Index account (optional).'),
    'SNYK_TOKEN': lazy_gettext('Your Snyk API token. Snyk refuses to run without it.'),
}


def secrets_for(recipe) -> list:
    """[(variable name, what it is for)] of the CI/CD variables `recipe`'s scanner reads, for the page. Names only."""
    return [(name, str(SECRET_PURPOSES.get(name, ''))) for name in recipe.secrets]

#: The query keys the wizard reads besides a recipe's parameter names (`Recipe.params`: scope, target, url, ...). A
#: test keeps every parameter name out of this set, so one key never means two things.
QUERY_KEYS = ('ci', 'scanner', 'product_id', 'project', 'environment', 'project_id', 'environment_id', 'test_title',
              'service', 'mode', 'close', 'severity', 'noreact', 'noblock', 'runner_tags', 'report', 'go', 'definition')

#: ONB-01 K11: the third `mode`, next to the recipes' `full` and `upload`. The pipeline does not run a scanner or upload a
#: report: it asks the platform to start saved scan definitions (`definition`, one value per name).
MODE_PLATFORM = 'platform'

#: DAST-20-C: the fourth `mode`, only for the ZAP Scan recipe on GitLab: not ZAP in the runner (`full`), but one
#: `secops_scan_trigger` call that asks the platform to run one saved ZAP definition (`definition`, one value).
MODE_ZAP_DEFINITION = 'zap_definition'
ZAP_RECIPE_NAME = 'ZAP Scan'

#: A column the generator's 255-character limit does not cover: a longer `service` would be refused by the database
#: at the first upload, so the wizard says so now. Read from the model, so a change there changes this.
_SERVICE_MAX = NativeTest.__table__.c.service.type.length


def param_label(param) -> str:
    """The label of a recipe parameter, in the reader's language."""
    return str(PARAM_LABELS.get(param.label, param.label))


# ----------------------------------------------------------------------------------------------------------------
# Scanners

@dataclass(frozen=True)
class ScannerChoice:
    """A scanner the wizard offers: a catalog row with the recipe that says how a pipeline runs it."""
    name: str               # the catalog name, what `scan_type` carries
    slug: str               # `[a-z0-9-]`, for documentation URLs and file names
    category: str           # one of CATEGORY_ORDER, or OTHER (SARIF and scanners an admin added)
    recipe: ci_recipes.Recipe
    builtin: bool           # the recipe is one of ci_recipes.RECIPES (or SARIF), not an admin scanner's upload recipe
    aliases: tuple = ()     # other spellings `scan_type` accepts for it

    @property
    def modes(self) -> tuple:
        return self.recipe.modes

    @property
    def runs_in_ci(self) -> bool:
        return ci_recipes.FULL in self.recipe.modes

    @property
    def closing(self) -> str:
        return ci_recipes.closes(self.recipe)


@dataclass(frozen=True)
class ScannerGroup:
    key: str
    rows: tuple

    @property
    def label(self) -> str:
        from services.locale_service import enum_label
        return enum_label(self.key, 'scanner_category')


def _builtin_categories() -> dict:
    return {name: (category, tuple(aliases)) for name, _parser, category, aliases, _drivers in catalog.DEFAULT_SCANNERS}


def builtin_choice(value) -> ScannerChoice | None:
    """The choice for a built-in recipe (or SARIF) named by its name, a spelling of it or its slug, whether or not
    this installation still accepts uploads for it. The documentation pages use it for a scanner an admin disabled."""
    key = catalog.normalize_scanner_name(value)
    if not key:
        return None
    categories = _builtin_categories()
    for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE]:
        category, aliases = categories.get(recipe.scanner, (OTHER, ()))
        names = {catalog.normalize_scanner_name(n) for n in (recipe.scanner, *aliases)}
        if key in names or str(value).strip().lower() == ci_targets.slug(recipe.scanner):
            return ScannerChoice(recipe.scanner, ci_targets.slug(recipe.scanner), category, recipe, True, aliases)
    return None


def scanners(session) -> list:
    """The scanners this installation accepts uploads for, grouped: a `ScannerGroup` per category in the wizard's
    order, then OTHER (SARIF first, then the scanners an admin added, upload only).

    `catalog.importable()` writes the built-in defaults on first use, like the parsers page does: the caller commits.
    """
    order = {name: index for index, (name, *_rest) in enumerate(catalog.DEFAULT_SCANNERS)}
    grouped, other = {}, []
    for tool in catalog.importable(session):
        definition = tool.parser_definition if tool.parser_definition_id is not None else None
        if tool.parser_definition_id is not None and (definition is None or not definition.is_active):
            continue                # an upload for it is refused (`catalog.ScannerUnavailable`), so it is not offered
        recipe = ci_recipes.recipe_for(tool.name)
        aliases = tuple(a for a in (tool.aliases or []) if isinstance(a, str) and a.strip())
        if recipe is None:
            other.append(ScannerChoice(tool.name, ci_targets.slug(tool.name), OTHER,
                                       ci_recipes.custom_recipe(tool.name), False, aliases))
            continue
        category = tool.category if tool.category in CATEGORY_ORDER else OTHER
        choice = ScannerChoice(tool.name, ci_targets.slug(tool.name), category, recipe, True, aliases)
        (other if category == OTHER else grouped.setdefault(category, [])).append(choice)
    groups = [ScannerGroup(key, tuple(sorted(grouped[key], key=lambda c: order.get(c.name, len(order)))))
              for key in CATEGORY_ORDER if key in grouped]
    sarif = ScannerChoice(ci_recipes.SARIF_RECIPE.scanner, ci_targets.slug(ci_recipes.SARIF_RECIPE.scanner), OTHER,
                          ci_recipes.SARIF_RECIPE, True, ())
    other.sort(key=lambda c: (c.name.lower(), c.name))
    groups.append(ScannerGroup(OTHER, (sarif, *other)))
    return groups


def find_scanner(session, value, *, groups=None) -> ScannerChoice | None:
    """The accepted scanner `value` names: its name, an alias or its slug, spelling-insensitive."""
    key = catalog.normalize_scanner_name(value)
    if not key:
        return None
    slug_key = str(value).strip().lower()
    rows = [row for group in (groups if groups is not None else scanners(session)) for row in group.rows]
    for row in rows:
        if key in {catalog.normalize_scanner_name(n) for n in (row.name, *row.aliases)} or slug_key == row.slug:
            return row
    return None


def targets() -> tuple:
    """The CI tools, in the order the wizard's first step shows them."""
    return ci_targets.REGISTRY


# ----------------------------------------------------------------------------------------------------------------
# Identity: the names a pipeline sends

def default_service(product_name, project_name) -> str:
    """The `service` a pipeline sends when the person names none: the project's name without the Product's prefix.

    A project is named `<product>-<name>` by convention: `contoso-anomaly-engine` in Product `contoso` is service
    `anomaly-engine`. Case does not matter for the prefix and the rest keeps its case; a name without the prefix (or
    that is only the prefix) stays as it is.
    """
    project = str(project_name or '').strip()
    product = str(product_name or '').strip()
    if product:
        prefix = product + '-'
        if project.lower().startswith(prefix.lower()):
            rest = project[len(prefix):].strip()
            if rest:
                return rest
    return project


def _scanner_name(scanner) -> str:
    if isinstance(scanner, ScannerChoice):
        return scanner.name
    if isinstance(scanner, ci_recipes.Recipe):
        return scanner.scanner
    name = str(scanner or '').strip() or DEFAULT_SCANNER
    recipe = ci_recipes.recipe_for(name)
    return recipe.scanner if recipe is not None else name


def identity_for(project, environment=None, scanner=DEFAULT_SCANNER, *, test_title=None, service=None) -> gen.Identity:
    """The five names a pipeline sends for `project` (a NativeProject row), with the defaults in one place.

    Product: the project's own. Environment: the row's name, the name given, or `DEFAULT_ENVIRONMENT` when the
    project has none yet. `test_title`: the scanner's catalog name. `service`: `default_service()`. Nothing is
    validated here; `validate_selection()` and the generator do that.
    """
    product = getattr(project, 'product', None)
    product_name = product.name if product is not None else ''
    if environment is None or environment == '':
        environment_name = DEFAULT_ENVIRONMENT
    else:
        environment_name = str(getattr(environment, 'name', environment)).strip() or DEFAULT_ENVIRONMENT
    return gen.Identity(product_name=product_name, project_name=project.name, environment=environment_name,
                        test_title=(test_title or _scanner_name(scanner)),
                        service=(service or default_service(product_name, project.name)))


# ----------------------------------------------------------------------------------------------------------------
# What the user may pick (K2)

def visible_project_ids(user):
    """The projects `user` may name in the wizard: None for no restriction (admin, sec_admin), else the set of projects
    they have a real grant on (direct, through a team, or through a Product), which is empty for someone with none.

    Empty is not None: collapsing them would show every Product to a user nobody assigned to anything. The baseline
    `viewer` of `access_service.get_all_project_access_levels` is not a grant and is not used.
    """
    if getattr(user, 'role', None) in UNRESTRICTED_ROLES:
        return None
    from services.access_service import get_user_project_access_map
    return set(get_user_project_access_map(user))


def target_options(session, user) -> list:
    """The Product > Project > Environment tree `user` may pick from, as plain dicts for the page and its script:
    `[{'id', 'name', 'projects': [{'id', 'name', 'former_names', 'environments': [{'id', 'name', 'status',
    'former_names'}]}]}]`, names sorted.

    `former_names` (CIGEN-UX-01 follow-up) are the names a Project or an Environment answered to before a rename that
    an upload still reaches it by (`_former_names`: one extra statement for the whole tree). A person sees only the
    former names of the Projects listed here, so a hidden Project's old name reads as a free one, like its current name.

    Environments are the CI/CD ones of each visible project, found through `NativeEnvironment.product_id` (never the
    engagement). A restricted user's Product is listed only when one of its projects is visible.
    """
    from models.native import NativeEnvironment, NativeProduct, NativeProject
    allowed = visible_project_ids(user)
    if allowed is not None and not allowed:
        return []
    project_query = session.query(NativeProject.id, NativeProject.name, NativeProject.prod_type_id)
    if allowed is not None:
        project_query = project_query.filter(NativeProject.id.in_(allowed))
    projects = project_query.order_by(func.lower(NativeProject.name), NativeProject.name).all()
    environments = {}
    former_projects, former_environments = {}, {}
    if projects:
        former_projects, former_environments = _former_names(session, [p.id for p in projects])
        rows = (session.query(NativeEnvironment.id, NativeEnvironment.name, NativeEnvironment.product_id,
                              NativeEnvironment.status)
                .filter(NativeEnvironment.product_id.in_([p.id for p in projects]),
                        or_(NativeEnvironment.type == 'ci_cd', NativeEnvironment.type.is_(None)))
                .order_by(func.lower(NativeEnvironment.name), NativeEnvironment.name).all())
        for env_id, name, project_id, status in rows:
            environments.setdefault(project_id, []).append(
                {'id': env_id, 'name': name, 'status': status, 'former_names': former_environments.get(env_id, [])})
    by_product = {}
    for project in projects:
        by_product.setdefault(project.prod_type_id, []).append(
            {'id': project.id, 'name': project.name, 'former_names': former_projects.get(project.id, []),
             'environments': environments.get(project.id, [])})
    product_query = session.query(NativeProduct.id, NativeProduct.name)
    if allowed is not None:
        product_query = product_query.filter(NativeProduct.id.in_(list(by_product)))
    return [{'id': pid, 'name': name, 'projects': by_product.get(pid, [])}
            for pid, name in product_query.order_by(func.lower(NativeProduct.name), NativeProduct.name).all()]


def _former_names(session, project_ids):
    """The former names an upload still reaches, for the Projects `project_ids` and their CI/CD Environments, in one
    statement: `({project_id: [old name]}, {environment_id: [old name]})`, names sorted.

    It lists exactly the names `import_v3_service.resolve_target` resolves through the name-history tables, and no
    other: the import tries the current name first (so an old name that is some Project's, or in the Project some
    Environment's, current name is not listed), and else takes the *latest* history row of that name, whichever
    Project (Environment of the Project) owns it. Both rules are applied over the whole tables and only then cut down
    to `project_ids` (and to the CI/CD Environments the tree lists), so a name whose latest owner the person may not see is not listed under an older, visible one.
    """
    from sqlalchemy import Integer, and_, cast, exists, select, union_all
    from sqlalchemy.orm import aliased
    from models.native import (NativeEnvironment, NativeEnvironmentNameHistory as EnvHistory, NativeProject,
                               NativeProjectNameHistory as ProjectHistory)
    other_environment = aliased(NativeEnvironment)
    latest_project = (select(ProjectHistory.product_id.label('project_id'), cast(None, Integer).label('environment_id'),
                             ProjectHistory.old_name.label('old_name'),
                             func.row_number().over(partition_by=ProjectHistory.old_name,
                                                    order_by=(ProjectHistory.changed_at.desc(),
                                                              ProjectHistory.id.desc())).label('latest'))
                      .where(~exists().where(NativeProject.name == ProjectHistory.old_name))
                      .subquery())
    latest_environment = (select(NativeEnvironment.product_id.label('project_id'),
                                 EnvHistory.environment_id.label('environment_id'),
                                 EnvHistory.old_name.label('old_name'),
                                 NativeEnvironment.type.label('type'),
                                 func.row_number().over(partition_by=(NativeEnvironment.product_id, EnvHistory.old_name),
                                                        order_by=(EnvHistory.changed_at.desc(),
                                                                  EnvHistory.id.desc())).label('latest'))
                          .join(NativeEnvironment, EnvHistory.environment_id == NativeEnvironment.id)
                          .where(~exists().where(and_(other_environment.product_id == NativeEnvironment.product_id,
                                                      other_environment.name == EnvHistory.old_name)))
                          .subquery())
    rows = session.execute(union_all(
        select(latest_project.c.project_id, latest_project.c.environment_id, latest_project.c.old_name)
        .where(latest_project.c.latest == 1, latest_project.c.project_id.in_(project_ids)),
        select(latest_environment.c.project_id, latest_environment.c.environment_id, latest_environment.c.old_name)
        .where(latest_environment.c.latest == 1, latest_environment.c.project_id.in_(project_ids),
               or_(latest_environment.c.type == 'ci_cd', latest_environment.c.type.is_(None))))).all()
    projects, environments = {}, {}
    for project_id, environment_id, old_name in rows:
        target = projects.setdefault(project_id, []) if environment_id is None \
            else environments.setdefault(environment_id, [])
        target.append(old_name)
    return ({key: sorted(names) for key, names in projects.items()},
            {key: sorted(names) for key, names in environments.items()})


def products_for(session, user) -> list:
    """The Products `user` may pick, `[{'id', 'name'}]` sorted by name; `[]` for a user with no grant."""
    return [{'id': option['id'], 'name': option['name']} for option in target_options(session, user)]


def _visible_product(session, user, product_id):
    """The Product row for `product_id` when `user` may use it, else None (one answer for "missing" and "not yours")."""
    if product_id is None:
        return None
    from models.native import NativeProduct, NativeProject
    product = session.get(NativeProduct, product_id)
    if product is None:
        return None
    allowed = visible_project_ids(user)
    if allowed is None:
        return product
    if not allowed:
        return None
    seen = (session.query(NativeProject.id)
            .filter(NativeProject.prod_type_id == product.id, NativeProject.id.in_(allowed)).first())
    return product if seen is not None else None


# ----------------------------------------------------------------------------------------------------------------
# Existing projects, environments and streams

def _existing_project(session, name):
    """The project `name` resolves to as the v3 import resolves it: the current name, else a former one."""
    from models.native import NativeProject, NativeProjectNameHistory
    name = str(name or '').strip()
    if not name:
        return None
    project = session.query(NativeProject).filter(NativeProject.name == name).first()
    if project is None:
        history = (session.query(NativeProjectNameHistory).filter(NativeProjectNameHistory.old_name == name)
                   .order_by(NativeProjectNameHistory.changed_at.desc()).first())
        if history is not None:
            project = session.get(NativeProject, history.product_id)
    return project


def _existing_environment(session, project, name):
    from models.native import NativeEnvironment, NativeEnvironmentNameHistory
    name = str(name or '').strip()
    if project is None or not name:
        return None
    environment = (session.query(NativeEnvironment)
                   .filter(NativeEnvironment.product_id == project.id, NativeEnvironment.name == name).first())
    if environment is None:
        history = (session.query(NativeEnvironmentNameHistory)
                   .join(NativeEnvironment, NativeEnvironmentNameHistory.environment_id == NativeEnvironment.id)
                   .filter(NativeEnvironmentNameHistory.old_name == name, NativeEnvironment.product_id == project.id)
                   .order_by(NativeEnvironmentNameHistory.changed_at.desc()).first())
        if history is not None:
            environment = session.get(NativeEnvironment, history.environment_id)
    return environment


@dataclass(frozen=True)
class StreamChoice:
    """One scan stream of an Environment and scanner: what `test_title` and `service` already name there.

    The branch is not part of a stream's identity, so uploads from different branches are one stream here.
    `open_findings` counts with `FindingsService._robust_active_filter()`, the number the project page shows.
    """
    test_title: str | None
    service: str | None
    last_seen: datetime | None
    imports: int
    open_findings: int


def streams_for(session, environment_id, scanner) -> list:
    """The streams that already exist in an Environment for `scanner`, newest upload first.

    Empty for `scan_type=SARIF` (its scanner is read from the file, so the wizard cannot know which stream an upload
    would continue) and for a scanner the catalog has no row for. It checks no access: titles, services and finding
    counts are data of the project, so callers reach it only for an Environment of a project the user may see
    (`build()` and `landing_for()` do).
    """
    from models.native import NativeFinding, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    from services.scan_stream_service import list_scan_streams
    name = _scanner_name(scanner)
    if catalog.is_generic_sarif(name) or environment_id is None:
        return []
    tool_id = session.query(NativeScanTool.id).filter(NativeScanTool.name == name).scalar()
    if tool_id is None:
        return []
    stats, _truncated = list_scan_streams(session, environment_id=environment_id)
    merged = {}
    for stat in stats:
        if stat.key.scan_tool_id != tool_id:
            continue
        key = (stat.key.test_title, stat.key.service)
        seen, imports = merged.get(key, (None, 0))
        last = stat.last_seen if seen is None or (stat.last_seen is not None and stat.last_seen > seen) else seen
        merged[key] = (last, imports + stat.test_count)
    if not merged:
        return []
    open_rows = (session.query(NativeTest.title, NativeTest.service, func.count(NativeFinding.id))
                 .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
                 .filter(NativeTest.environment_id == environment_id, NativeTest.scan_tool_id == tool_id,
                         FindingsService._robust_active_filter())
                 .group_by(NativeTest.title, NativeTest.service).all())
    open_by_key = {(title, service): count for title, service, count in open_rows}
    # A stream whose names hold a control character or a secret-shaped value (an old import, before the imports refused
    # them) is not offered: its names would be written into code, and a person cannot continue it by typing them.
    streams = [StreamChoice(title, service, last, imports, open_by_key.get((title, service), 0))
               for (title, service), (last, imports) in merged.items()
               if not (name_safety.problem(title or '') or name_safety.problem(service or ''))]
    streams.sort(key=lambda s: (s.last_seen is None, -(s.last_seen.timestamp() if s.last_seen else 0),
                                s.test_title or '', s.service or ''))
    return streams


def stream_note(scanner, environment_id, streams):
    """Why the stream list is empty, for the page to say (None when there are streams): `sarif` (the scanner is read
    from the file, so nothing can be listed ahead), `pick` (no Environment the wizard may show is selected yet) or
    `empty` (the Environment is there but has no stream for the scanner). Both `pick` answers read the same for a
    name that does not exist and one the person may not see."""
    if streams:
        return None
    if catalog.is_generic_sarif(_scanner_name(scanner)):
        return 'sarif'
    return 'pick' if environment_id is None else 'empty'


@dataclass(frozen=True)
class StreamListing:
    """The answer of `stream_listing()`: the Environment's streams for the scanner (newest first) and the names a new
    stream would get."""
    scanner: ScannerChoice
    streams: list
    environment_id: int | None
    default_title: str
    default_service: str
    continuing: StreamChoice | None = None      # the stream the typed names continue; None = a new stream

    @property
    def note(self):
        return stream_note(self.scanner, self.environment_id, self.streams)


def stream_listing(session, user, query) -> StreamListing | None:
    """The streams the wizard's step 3 lists for `query` (`scanner`, `product_id`, `project`, `environment`), read the
    way `build()` reads them: a project the user may not see, or one in another Product, is no project here, so it lists
    nothing and reads exactly like a name that does not exist. None for a scanner the wizard does not offer. The
    defaults are a function of the typed names only and carry no data of the project. `query` may carry the typed
    `test_title` and `service`: `continuing` is what `build()` would mark for them (`continued_stream()`)."""
    q = _Query(query)
    raw_scanner = q.text('scanner')
    scanner = find_scanner(session, raw_scanner) if raw_scanner else None
    if scanner is None:
        return None
    result = BuildResult()                  # `_read_location` reports its problems into one; nothing here shows them
    environment = _read_location(session, user, q, result)
    streams = streams_for(session, environment.id, scanner) if environment is not None else []
    identity = result.identity              # the typed `test_title` / `service` (empty = not typed), as `build()` reads them
    _named, continuing = continued_stream(streams, scanner, identity)
    return StreamListing(scanner, streams, environment.id if environment is not None else None, scanner.name,
                         default_service(identity.product_name, identity.project_name), continuing)


@dataclass(frozen=True)
class Landing:
    """Where the first upload of a finished selection lands, for the "after the first run" list."""
    project_id: int | None          # None when the project does not exist yet (the first upload creates it)
    environment_id: int | None
    stream: StreamChoice | None     # None when this stream does not exist yet
    last_build_id: str | None       # the build number of the stream's newest upload


def landing_for(session, user, identity, scanner) -> Landing:
    """What exists already for `identity` and `scanner`: the project, the environment, the stream and its last upload.

    A project that sits in another Product than `identity.product_name` counts as not existing (v3 refuses that), and
    so does one `user` may not see: a name typed into the wizard confers no access to the project's data.
    """
    from models.native import NativeScanTool, NativeTest
    project = _existing_project(session, identity.project_name)
    allowed = visible_project_ids(user)
    if project is not None and (project.product is None or project.product.name != identity.product_name
                                or (allowed is not None and project.id not in allowed)):
        project = None
    environment = _existing_environment(session, project, identity.environment)
    stream = last_build = None
    if environment is not None:
        stream = next((s for s in streams_for(session, environment.id, scanner)
                       if (s.test_title, s.service) == (identity.test_title, identity.service)), None)
    if stream is not None:
        tool_id = session.query(NativeScanTool.id).filter(NativeScanTool.name == _scanner_name(scanner)).scalar()
        newest = (session.query(NativeTest.build_id)
                  .filter(NativeTest.environment_id == environment.id, NativeTest.scan_tool_id == tool_id,
                          NativeTest.title == identity.test_title, NativeTest.service == identity.service)
                  .order_by(NativeTest.created.desc(), NativeTest.id.desc()).first())
        last_build = (newest[0] or None) if newest else None
    return Landing(project.id if project else None, environment.id if environment else None, stream, last_build)


# ----------------------------------------------------------------------------------------------------------------
# The dashboard address the generator writes

@dataclass(frozen=True)
class DashboardStatus:
    url: str            # what `generate()` would write (the setting, else the localhost fallback)
    configured: bool    # the setting has a value; False means the code carries the localhost fallback
    usable: bool        # `generate()` accepts it: a plain http(s) address


def dashboard_status() -> DashboardStatus:
    """Read once per page: the setting is cached, but a page calls `generate()` many times."""
    from services.settings_service import get_dashboard_url
    configured = bool(get_dashboard_url(fallback=''))
    url = str(get_dashboard_url() or '').strip().rstrip('/')
    return DashboardStatus(url, configured, bool(gen._BASE_URL.fullmatch(url)))


# ----------------------------------------------------------------------------------------------------------------
# Checks before the generator (K7)

@dataclass(frozen=True)
class SelectionError:
    """A problem with the selection, written for the person: `field` is the query key it belongs to (or
    `dashboard_url` for the installation's own address), `message` is already in the reader's language and is plain
    text for the page to escape, `kind` is `missing` (nothing was given) or `invalid`."""
    field: str
    message: str
    kind: str = 'invalid'


def _clean(value, max_length=255):
    """(text, problem) with the generator's rule (`ci_generator._clean`): problem is None, 'missing', 'control',
    'invisible', 'secret' or 'long'."""
    text = '' if value is None else str(value).strip()
    if not text:
        return text, 'missing'
    if gen._CONTROL.search(text):
        return text, 'control'
    if name_safety.has_invisible(text):
        return text, 'invisible'
    if name_safety.looks_like_secret(text):
        return text, 'secret'
    if len(text) > max_length:
        return text, 'long'
    return text, None


def _text_problem(key, label, problem, max_length):
    if problem == 'missing':
        return SelectionError(key, gettext('%(field)s is required.', field=label), 'missing')
    if problem == 'control':
        return SelectionError(key, gettext('%(field)s may not contain a line break or another control character.',
                                           field=label), 'invalid')
    if problem == 'invisible':
        return SelectionError(key, gettext('%(field)s may not contain an invisible or direction-changing character.',
                                           field=label), 'invalid')
    if problem == 'secret':
        return SelectionError(key, gettext('%(field)s looks like a secret (a token, a password or an address with '
                                           'credentials). Names are written into scripts and files, so a secret '
                                           'never goes into one. Use the CI secret for it.', field=label), 'invalid')
    return SelectionError(key, gettext('%(field)s is longer than %(max)s characters.', field=label, max=max_length),
                          'invalid')


def _read(source, name):
    if isinstance(source, dict):
        return source.get(name)
    return getattr(source, name, None)


def _runner_tag_errors(runner_tags) -> list:
    """The problems with the GitLab runner tags as typed (empty: none), worded for the page; one rule for the upload
    pipelines and for the platform-scan job."""
    errors = []
    _tags, tags_problem = gen.split_runner_tags(runner_tags)
    if tags_problem == 'count':
        errors.append(SelectionError('runner_tags', gettext('%(field)s takes at most %(max)s tags.',
                                                            field=RUNNER_TAGS_LABEL, max=gen.RUNNER_TAGS_MAX),
                                     'invalid'))
    elif tags_problem == 'shape':
        errors.append(SelectionError('runner_tags', gettext('Each runner tag may hold letters, digits and ". _ : / + -" '
                                                            'only, at most 63 characters, and must start with a '
                                                            'letter or digit. Separate tags with commas.'),
                                     'invalid'))
    elif tags_problem:
        errors.append(_text_problem('runner_tags', RUNNER_TAGS_LABEL, tags_problem, 1024))
    return errors


def validate_selection(recipe, *, target, mode, identity, params=None, minimum_severity=None, report=None,
                       dashboard_url=None, runner_tags=None) -> list:
    """Every problem `ci_generator.generate()` would refuse these inputs for, as `SelectionError`s in the reader's
    language. Empty exactly when `generate()` accepts them (the parity test runs both).

    Takes the generator's arguments: `target` is a `ci_generator` target key, `identity` an object or dict with the
    five identity fields, `params` a dict of raw recipe-parameter values, `report` None for the recipe's own path,
    `runner_tags` the GitLab runner tags as typed (empty: none).
    """
    errors = []
    if target not in gen.TARGETS:
        errors.append(SelectionError('ci', gettext('Choose a CI tool.'), 'invalid'))
    if mode not in recipe.modes:
        if mode not in (ci_recipes.UPLOAD, ci_recipes.FULL):
            errors.append(SelectionError('mode', gettext('Choose how the pipeline runs: run the scanner, or upload a '
                                                         'report.'), 'invalid'))
        else:
            errors.append(SelectionError('mode', gettext('%(scanner)s cannot be run by a pipeline: it only uploads a '
                                                         'report you already have.', scanner=recipe.scanner),
                                         'invalid'))
    elif target == gen.CURL and mode != ci_recipes.UPLOAD:
        errors.append(SelectionError('mode', gettext('The curl target only uploads a report you already have. '
                                                     'Choose another CI tool to run the scanner.'), 'invalid'))

    for name in gen.IDENTITY_FIELDS:
        key, label = IDENTITY_LABELS[name]
        _text, problem = _clean(_read(identity, name))
        if problem:
            errors.append(_text_problem(key, label, problem, 255))

    if minimum_severity and not any(s.lower() == str(minimum_severity).strip().lower() for s in SEVERITIES):
        errors.append(SelectionError('severity', gettext('Minimum severity must be one of: %(values)s.',
                                                         values=', '.join(SEVERITIES)), 'invalid'))

    report_path, problem = recipe.report, None
    if report is not None:
        report_path, problem = _clean(report, 1024)
    if problem:
        errors.append(_text_problem('report', REPORT_LABEL, problem, 1024))
    elif not gen._REPORT.fullmatch(report_path):
        errors.append(SelectionError('report', gettext('The report path may hold letters, digits, ".", "_", "-" and '
                                                       '"/" only, and may not start with "-".'), 'invalid'))

    errors.extend(_runner_tag_errors(runner_tags))

    given = params or {}
    for param in recipe.params:
        label = param_label(param)
        raw = given.get(param.name)
        if raw is None or str(raw).strip() == '':
            if param.default is None:
                errors.append(SelectionError(param.name, gettext('%(field)s is required for this scanner.',
                                                                 field=label), 'missing'))
                continue
            raw = param.default
        text, problem = _clean(raw, 1024)
        if problem:
            errors.append(_text_problem(param.name, label, problem, 1024))
        elif param.kind == 'url':
            if not gen._URL.fullmatch(text):
                errors.append(SelectionError(param.name, gettext('%(field)s must be an http:// or https:// URL.',
                                                                 field=label), 'invalid'))
        elif param.kind == 'scope':
            tokens = [t for t in re.split(r'[,\s]+', text) if t]
            if not tokens or any(t not in TRIVY_FS_SCOPE_TOKENS for t in tokens):
                errors.append(SelectionError(param.name, gettext('%(field)s accepts only: %(tokens)s.', field=label,
                                                                 tokens=', '.join(TRIVY_FS_SCOPE_TOKENS)), 'invalid'))
        elif text.startswith('-'):
            errors.append(SelectionError(param.name, gettext('%(field)s may not start with "-".', field=label),
                                         'invalid'))

    address = dashboard_status().url if dashboard_url is None else str(dashboard_url or '').strip().rstrip('/')
    if not gen._BASE_URL.fullmatch(address):
        errors.append(_dashboard_error())
    return errors


def _dashboard_error():
    return SelectionError('dashboard_url',
                          gettext('The Dashboard URL setting (Settings > Application) is not a plain http(s) address, '
                                  'so it cannot be written into a script. An administrator has to correct it.'),
                          'invalid')


# ----------------------------------------------------------------------------------------------------------------
# The wizard's answer

class _Query:
    """A request's query as the wizard reads it: one text per key, every value for a checkbox group, and "not sent"
    kept apart from "sent empty". Accepts a werkzeug MultiDict or a plain dict."""

    def __init__(self, query):
        self._query = query if query is not None else {}

    def values(self, key):
        """Every value sent for `key`, stripped, or None when the key was not sent."""
        if key not in self._query:
            return None
        if hasattr(self._query, 'getlist'):
            raw = self._query.getlist(key)
        else:
            raw = self._query[key]
            raw = list(raw) if isinstance(raw, (list, tuple)) else [raw]
        return [('' if value is None else str(value)).strip() for value in raw]

    def text(self, key) -> str:
        values = self.values(key)
        return values[0] if values else ''

    def integer(self, key):
        text = self.text(key)
        from utils.helpers import ascii_int
        return ascii_int(text, minimum=1)

    def flag(self, key):
        """True, False, or None when the key is absent or not a recognised yes/no."""
        text = self.text(key).lower()
        if text in ('1', 'true', 'on', 'yes'):
            return True
        if text in ('0', 'false', 'off', 'no'):
            return False
        return None


@dataclass
class BuildResult:
    """What `build()` knows about a selection. The page reads it and renders the step `step`."""
    step: int = 1                               # 1 CI tool, 2 scanner, 3 where and how, 4 the code
    target: ci_targets.CiTarget | None = None
    scanner: ScannerChoice | None = None
    product: dict | None = None                 # {'id', 'name'} of the chosen Product
    identity: gen.Identity | None = None        # the five names, defaults applied (set from step 3 on)
    mode: str | None = None                     # the mode the code is for (ci_recipes.FULL / UPLOAD)
    close: bool | None = None                   # what was asked; None = the scanner's own default
    severity: str | None = None
    do_not_reactivate: bool = False
    allow_failure: bool = True                  # K7: "never block the pipeline" (query `noblock`; on unless sent as 0)
    runner_tags: str = ''                       # ONB-01 part 5: GitLab runner tags as typed, comma-separated; '' = none
    definitions: int = 0                        # ONB-01 part 5: the existing Project's turned-on scan definitions
    report: str | None = None
    params: dict = field(default_factory=dict)  # recipe parameter name -> the raw value sent (None = not sent)
    project_exists: bool | None = None
    environment_exists: bool | None = None
    project_id: int | None = None               # the existing project the names resolve to
    environment_id: int | None = None           # the existing environment they resolve to
    streams: list = field(default_factory=list)  # the streams that environment already has for the scanner (K11)
    continuing: StreamChoice | None = None      # the one of them the names above continue; None = a new stream
    generated: gen.Generated | None = None
    errors: list = field(default_factory=list)
    notes: list = field(default_factory=list)   # plain text worth saying; not errors
    submitted: bool = False                     # the form's own button was used (`go=1`)
    dashboard: DashboardStatus | None = None
    # ONB-01 K11 (mode `platform`): the Project's definitions this Environment may run, the names chosen, and which
    # gate closed the mode (`project`, `environment`, `definitions`; '' = open).
    definition_choices: list = field(default_factory=list)
    chosen_definitions: list = field(default_factory=list)
    platform_gate: str = ''

    @property
    def platform(self) -> bool:
        return self.mode == MODE_PLATFORM

    @property
    def zap_definition(self) -> bool:
        return self.mode == MODE_ZAP_DEFINITION

    @property
    def existing_only(self) -> bool:
        """The mode scans an existing Project and Environment and uploads nothing (`platform`, `zap_definition`)."""
        return self.mode in (MODE_PLATFORM, MODE_ZAP_DEFINITION)

    @property
    def ok(self) -> bool:
        return self.generated is not None and not self.errors

    @property
    def visible_errors(self) -> list:
        """What to show: everything once the form was submitted, else only values that are wrong (a page reached by a
        link must not scold the reader for fields they have not seen yet)."""
        return [e for e in self.errors if self.submitted or e.kind == 'invalid']


def _step_error(key, raw, missing_message, invalid_message):
    return SelectionError(key, invalid_message if raw else missing_message, 'invalid' if raw else 'missing')


def build(session, user, query) -> BuildResult:
    """Turn the wizard's query into the next step's data, or into the generated code.

    Query keys: `ci`, `scanner`, `product_id`, `project`, `environment`, `test_title`, `service`, `mode`, `close`,
    `severity`, `noreact`, `noblock`, `runner_tags` (GitLab only), `report`, `go`, each recipe parameter under its own
    name (`scope`, `target`, `url`, `rules`, `requirements`), and `project_id` / `environment_id` (the deep link: they fill the names that are not
    given). The step is the first selection still missing or wrong; step 4 holds the generator's output.

    Names the person types are free text (a new project or environment is created by the first upload) and confer no
    access: the token decides. The Product must be one `user` may use. The generator is called only when every rule
    passes, and the text it returns is exactly what a caller shows or downloads.
    """
    q = _Query(query)
    result = BuildResult(submitted=q.flag('go') is True, dashboard=dashboard_status())

    raw_ci = q.text('ci')
    target = ci_targets.get(raw_ci)
    if target is None:
        result.errors.append(_step_error('ci', raw_ci, gettext('Choose a CI tool.'),
                                         gettext('That CI tool is not offered. Choose one from the list.')))
        return result
    result.target, result.step = target, 2

    if q.text('mode') == MODE_PLATFORM:
        return _build_platform(session, user, q, result, target)

    raw_scanner = q.text('scanner')
    scanner = find_scanner(session, raw_scanner) if raw_scanner else None
    if scanner is None:
        result.errors.append(_step_error('scanner', raw_scanner, gettext('Choose a scanner.'),
                                         gettext('That scanner does not accept uploads here. Choose another one.')))
        return result
    result.scanner, result.step = scanner, 3
    recipe = scanner.recipe

    environment = _read_location(session, user, q, result)
    if q.text('mode') == MODE_ZAP_DEFINITION and zap_definition_offered(scanner):
        reason = zap_definition_reason(target, scanner)
        if not reason:
            return _build_zap_definition(session, user, q, result, environment)
        result.notes.append(reason)         # a link that asks for it where it cannot be: the upload pipeline, and why
    _read_options(q, result, target, scanner)
    _default_names(session, result, scanner, environment)
    if result.project_id is not None:
        result.definitions = saved_definitions(session, result.project_id, scanner)

    identity = result.identity
    errors = validate_selection(recipe, target=target.key, mode=result.mode, identity=identity, params=result.params,
                                minimum_severity=result.severity, report=result.report,
                                dashboard_url=result.dashboard.url, runner_tags=result.runner_tags)
    named = {e.field for e in result.errors}       # the wizard's own, more specific message wins
    if not q.text('service') and 'project' in {e.field for e in errors}:
        # The service defaults from the project's name: with no project, its own "required" adds nothing.
        named.add('service')
    result.errors.extend(e for e in errors if e.field not in named)
    _extra_checks(result, scanner)
    if result.errors:
        if all(e.field == 'dashboard_url' for e in result.errors):
            result.step = 4           # nothing the person can correct here: the code page says so
        return result

    try:
        result.generated = gen.generate(
            recipe, identity=identity, target=target.key, mode=result.mode, close_old_findings=result.close,
            params=result.params, minimum_severity=result.severity, do_not_reactivate=result.do_not_reactivate,
            report=result.report, dashboard_url=result.dashboard.url, allow_failure=result.allow_failure,
            runner_tags=result.runner_tags)
    except gen.GeneratorError as exc:
        # A rule `validate_selection` does not know yet: the person gets a reference, the log gets the reason.
        reference = log_internal_error('CI_WIZARD_GENERATE', exc)
        result.errors.append(SelectionError(
            '', gettext('The pipeline could not be generated (reference %(reference)s).', reference=reference),
            'invalid'))
        return result
    result.step = 4
    return result


def _read_location(session, user, q, result):
    """Product, project and environment from the query, the deep-link ids filling what is not named. Returns the
    Environment row the names resolve to, or None."""
    from models.native import NativeEnvironment, NativeProject
    allowed = visible_project_ids(user)

    def may_see(project_id):
        return allowed is None or project_id in allowed

    environment_name = q.text('environment')
    project_row = None
    project_id = q.integer('project_id')
    if project_id is not None and may_see(project_id):
        project_row = session.get(NativeProject, project_id)
    deep_environment = q.integer('environment_id')
    if deep_environment is not None and not environment_name:
        row = session.get(NativeEnvironment, deep_environment)
        if row is not None and row.product_id is not None and may_see(row.product_id) \
                and (project_row is None or row.product_id == project_row.id):
            environment_name = row.name
            project_row = project_row or session.get(NativeProject, row.product_id)
    project_name = q.text('project') or (project_row.name if project_row is not None else '')

    product_id = q.integer('product_id')
    raw_product = q.text('product_id')
    if not raw_product and project_row is not None:
        product_id, raw_product = project_row.prod_type_id, str(project_row.prod_type_id or '')
    product = _visible_product(session, user, product_id)
    if product is None:
        result.errors.append(_step_error('product_id', raw_product, gettext('Choose a Product.'),
                                         gettext('Choose a Product from the list.')))
    else:
        result.product = {'id': product.id, 'name': product.name}

    existing = _existing_project(session, project_name)
    hidden = existing is not None and not may_see(existing.id)
    if hidden and product is not None and existing.prod_type_id != product.id:
        # A project of another Product that the person may not see reads exactly like a free name (CIGEN-04 review F2):
        # "already exists in another Product" would tell them that a name exists in a Product they have no grant on.
        existing, hidden = None, False
    result.project_exists = existing is not None
    environment = None
    if existing is not None and not hidden and product is not None and existing.prod_type_id != product.id:
        result.errors.append(SelectionError('project', gettext('A project with this name already exists in another '
                                                               'Product. Pick it from that Product, or use another '
                                                               'name.'), 'invalid'))
        existing = None             # v3 refuses the upload: nothing of that project is this selection's
    elif hidden:
        # A typed name confers no access: that the project exists is all the wizard says about it (its environments,
        # streams and counts are the project's data), so a new environment cannot be told from an existing one.
        result.environment_exists = None
        existing = None
    else:
        environment = _existing_environment(session, existing, environment_name)
        result.environment_exists = environment is not None
    result.project_id = existing.id if existing is not None else None
    result.environment_id = environment.id if environment is not None else None
    if existing is None and project_name and product is not None \
            and not any(e.field == 'project' for e in result.errors):
        # A Project the person may not see reads exactly like a free name here, as it does everywhere in this step.
        _note_new_project(session, result, product, project_name, allowed)
    if existing is not None and environment is None and environment_name:
        similar = _similar_environments(session, existing, environment_name)
        if similar:
            result.notes.append(gettext('%(environment)s is a new environment in %(project)s. Environments with a '
                                        'similar name already exist: %(similar)s. If this is a typo, the findings of '
                                        'this upload land in a separate stream.',
                                        environment=environment_name, project=existing.name,
                                        similar=', '.join(similar)))
    result.identity = gen.Identity(
        product_name=product.name if product is not None else '', project_name=project_name,
        environment=environment_name, test_title=q.text('test_title'), service=q.text('service'))
    return environment


def _note_new_project(session, result, product, name, allowed):
    """ONB-01 part 5: a typed Project name that is not one of the Product's yet. The first upload creates a Project, so a
    typo opens a second one: say so, and name the Product's visible Projects that look like the typed name."""
    from models.native import NativeProject
    query = session.query(NativeProject.name).filter(NativeProject.prod_type_id == product.id)
    if allowed is not None:
        query = query.filter(NativeProject.id.in_(allowed))
    similar = _similar_names(name, [n for (n,) in query])
    if similar:
        result.notes.append(gettext('%(project)s is a new Project in %(product)s. Projects with a similar name already '
                                    'exist: %(similar)s. If this is a typo, the first upload creates a second '
                                    'Project.', project=name, product=product.name, similar=', '.join(similar)))
    else:
        result.notes.append(gettext('%(project)s is not a Project of %(product)s yet: the first upload creates it. If '
                                    'you meant an existing Project, pick it from the list.',
                                    project=name, product=product.name))


def saved_definitions(session, project_id, choice=None) -> int:
    """ONB-01 part 5: how many scan definitions a Project runs that are turned on (its own and its Product's templates;
    SCANCFG-01). The wizard only says that they exist; the pipeline it writes does not use them. With `choice` (the
    scanner chosen in step 2, a `ScannerChoice`) only the definitions of that scanner count (`definition_scanners_for`):
    a Project with only a Gitleaks definition gets no band on the Trivy pipeline."""
    from services import scan_definition_service as sds
    wanted = None if choice is None else definition_scanners_for(choice)
    return sum(1 for definition, _source in sds.effective_definitions(session, project_id)
               if definition.enabled and (wanted is None or definition.scanner in wanted))


def definition_scanners_for(choice) -> set:
    """The scan definition scanner names (`ScanDefinition.scanner`, the platform's own: `Trivy`, `Semgrep`) whose reports
    are imported under the catalog scanner `choice`, with no installation gate (this is about which definitions exist,
    not about what can run; see `platform_scanner_for` for that). `Trivy Image` is left out as there. Empty for an
    admin-added scanner."""
    from services import manual_scan_service as ms
    if choice is None or not choice.builtin:
        return set()
    names = {catalog.normalize_scanner_name(n) for n in (choice.name, *choice.aliases)}
    return {scanner for scanner, import_type in ms.IMPORT_SCAN_TYPE_BY_SCANNER.items()
            if scanner != 'Trivy Image' and catalog.normalize_scanner_name(import_type) in names}


def _similar_names(name, existing):
    """The names in `existing` that read like `name`: the same once case and separators are ignored, else the closest
    ones (`difflib`, three at most). One rule for Environments and Projects."""
    def norm(value):
        return re.sub(r'[\s\-_]+', '', value or '').lower()

    return [n for n in existing if norm(n) == norm(name)] or difflib.get_close_matches(name, existing, n=3, cutoff=0.6)


def _similar_environments(session, project, name):
    from models.native import NativeEnvironment
    existing = [n for (n,) in session.query(NativeEnvironment.name).filter(NativeEnvironment.product_id == project.id)]
    return _similar_names(name, existing)


def _read_options(q, result, target, scanner):
    """Mode, close flag, severity, report and recipe parameters from the query."""
    recipe = scanner.recipe
    supported = tuple(m for m in recipe.modes if m in target.modes)
    requested = q.text('mode')
    if requested in supported:
        result.mode = requested
    else:
        result.mode = ci_recipes.FULL if ci_recipes.FULL in supported else ci_recipes.UPLOAD
        if requested == ci_recipes.FULL:
            # A link that asks for a run the pair cannot do: upload, and say why rather than refuse.
            if target.key == gen.CURL:
                result.notes.append(gettext('The curl target only uploads a report you already have, so the scanner '
                                            'is not run.'))
            else:
                result.notes.append(gettext('%(scanner)s cannot be run by a pipeline: it only uploads a report you '
                                            'already have.', scanner=scanner.name))
    result.close = q.flag('close')
    result.severity = q.text('severity') or None
    result.do_not_reactivate = bool(q.flag('noreact'))
    result.allow_failure = q.flag('noblock') is not False      # K7: on by default, off only when sent as 0
    result.report = q.text('report') or None
    if target.key == gen.GITLAB:
        result.runner_tags = q.text('runner_tags')
    for param in recipe.params:
        values = q.values(param.name)
        if values is None:
            result.params[param.name] = None
        elif param.kind == 'scope':
            result.params[param.name] = ','.join(v for v in values if v)
        else:
            result.params[param.name] = values[0] if values else ''


def continued_stream(streams, scanner, identity):
    """The one rule for "which stream do these names continue" (K11), shared by `build()` and `stream_listing()` so the
    page and the script's endpoint cannot disagree. `identity` carries the names as typed (empty = not typed): when
    neither `test_title` nor `service` was typed and a stream exists, the newest stream's names are taken; otherwise an
    empty one gets its default (the scanner's name, the project's name without the Product prefix). Returns
    `(identity with the names filled, the stream those names continue or None for a new stream)`."""
    title, service = identity.test_title, identity.service
    if not title and not service and streams:
        title, service = streams[0].test_title or '', streams[0].service or ''
    named = gen.Identity(
        product_name=identity.product_name, project_name=identity.project_name, environment=identity.environment,
        test_title=title or scanner.name, service=service or default_service(identity.product_name,
                                                                              identity.project_name))
    continuing = next((s for s in streams if (s.test_title, s.service) == (named.test_title, named.service)), None)
    return named, continuing


def _default_names(session, result, scanner, environment):
    """`test_title` and `service` the person left empty (K11): see `continued_stream()`. Lists the Environment's
    streams for the page and marks the one the names continue."""
    streams = streams_for(session, environment.id, scanner) if environment is not None else []
    result.identity, result.continuing = continued_stream(streams, scanner, result.identity)
    result.streams = streams


def _extra_checks(result, scanner):
    """Rules that are the wizard's own, not the generator's: a value the database would refuse at the first upload,
    and a Trivy scanner list left empty on purpose (the generator would fall back to the default)."""
    identity = result.identity
    if len(identity.service or '') > _SERVICE_MAX and not any(e.field == 'service' for e in result.errors):
        result.errors.append(SelectionError('service', gettext('%(field)s is longer than %(max)s characters.',
                                                               field=IDENTITY_LABELS['service'][1],
                                                               max=_SERVICE_MAX), 'invalid'))
    for param in scanner.recipe.params:
        if param.kind == 'scope' and result.params.get(param.name) == '' \
                and not any(e.field == param.name for e in result.errors):
            tokens = ', '.join(TRIVY_FS_SCOPE_TOKENS)
            result.errors.append(SelectionError(param.name, gettext('Choose at least one of: %(tokens)s.',
                                                                    tokens=tokens), 'missing'))


# ----------------------------------------------------------------------------------------------------------------
# Platform scan mode (ONB-01 K11): the job that starts saved scan definitions instead of uploading a report

def platform_mode_reason(target) -> str:
    """Why the platform-scan mode is not offered for CI tool `target` ('' when it is): the generator in
    `ci_scan_trigger` writes a GitLab job only in this version."""
    if target is None or target.key != gen.GITLAB:
        return gettext('Starting a saved scan from CI is written for GitLab only in this version.')
    return ''


@dataclass(frozen=True)
class PlatformChoice:
    """One scan definition the Project runs, as the mode lists it. `selected`: it is in the job; `runnable`: this
    installation can run its scanner (`reason` says why not); `source`: `project` or `product` (an inherited template)."""
    name: str
    scanner: str
    source: str
    selected: bool
    runnable: bool
    reason: str = ''


def _platform_choices(session, project_id, environment_id, sent, settings) -> list:
    """The effective, turned-on definitions of the Project that the Environment may run (its own rows bound to it or to
    none, and the Product's templates it did not override or opt out of). `sent` None selects every runnable one."""
    from services import onboarding_service
    from services import scan_definition_service as sds
    wanted = None if sent is None else {name.lower() for name in sent if name}
    scanners = set(settings.scanners)
    choices = []
    for definition, source in sds.effective_definitions(session, project_id):
        if not definition.enabled or source == sds.SOURCE_OPT_OUT:
            continue
        if definition.environment_id is not None and definition.environment_id != environment_id:
            continue
        reason = onboarding_service.scanner_reason(definition.scanner, scanners)
        choices.append(PlatformChoice(definition.name, definition.scanner, source,
                                      not reason and (wanted is None or definition.name.lower() in wanted),
                                      not reason, reason))
    return choices


def _build_platform(session, user, q, result, target):
    """`build()` for `mode=platform`. No scanner step: the saved definitions carry the scanner, its options and its scope.
    The Project and the Environment must exist (the platform scans a repository it already knows), the definitions are
    the Project's own, and the job is the onboarding wizard's `ci_scan_trigger` snippet with this wizard's runner tags and
    never-block switch. Step 3 until at least one definition is sent, step 4 with the code."""
    from services import ci_scan_trigger
    from services import manual_scan_service as ms
    reason = platform_mode_reason(target)
    if reason:
        result.errors.append(SelectionError('ci', reason, 'invalid'))
        return result
    result.mode, result.step = MODE_PLATFORM, 3
    environment = _read_location(session, user, q, result)
    result.notes.clear()            # the upload pipeline's "a new Project is created" notes do not apply here
    result.allow_failure = q.flag('noblock') is not False
    result.runner_tags = q.text('runner_tags')
    result.errors.extend(_runner_tag_errors(result.runner_tags))
    identity = result.identity
    if result.product is None:
        return result               # the Product error is already there
    if not identity.project_name:
        result.errors.append(SelectionError('project', gettext('Project is required.'), 'missing'))
        return result
    if result.project_id is None:
        # Also the answer for a Project the person may not see: it reads as one that does not exist.
        result.platform_gate = 'project'
        if any(e.field == 'project' for e in result.errors):
            return result           # `_read_location` already said why (the name is a Project of another Product)
        result.errors.append(SelectionError('project', gettext(
            'The platform starts only the saved scan definitions of a Project that exists. Create the Project and its '
            'definitions first.'), 'invalid'))
        return result
    if not identity.environment:
        result.errors.append(SelectionError('environment', gettext('Environment is required.'), 'missing'))
        return result
    if environment is None:
        result.platform_gate = 'environment'
        result.errors.append(SelectionError('environment', gettext(
            'That Environment is not one of the Project\'s. The platform scans an Environment that already exists and has '
            'a repository address; pick one from the list.'), 'invalid'))
        return result

    settings = ms.get_settings()
    if not settings.enabled:
        result.notes.append(gettext('Platform scans are switched off on this installation (MANUAL_SCAN_ENABLED), so '
                                    'the platform will refuse the job\'s calls until an administrator switches them on.'))
    try:
        ms.resolve_scm_target(environment, settings=settings)
    except ms.ScmTargetError:
        result.notes.append(gettext('This Environment has no repository address the platform can scan (it needs one on a '
                                    'host with an enabled connection), so the platform will refuse the job\'s calls. Set '
                                    'the address in the Environment\'s settings first.'))

    sent = q.values('definition')
    choices = _platform_choices(session, result.project_id, result.environment_id, sent, settings)
    result.definition_choices = choices
    if not any(choice.runnable for choice in choices):
        result.platform_gate = 'definitions'
        result.errors.append(SelectionError('definition', gettext(
            'This Project has no turned-on scan definition that this Environment may run. Create the definitions '
            'first.'), 'invalid'))
        return result
    if sent is None:
        return result               # first look: every runnable definition is ticked, nothing is generated yet
    names = []
    by_name = {choice.name.lower(): choice for choice in choices}
    for raw in sent:
        if not raw:
            continue
        choice = by_name.get(raw.lower())
        if choice is None:
            result.errors.append(SelectionError('definition', gettext(
                'A chosen scan definition is not one of this Project\'s turned-on definitions for this Environment. '
                'Choose again.'), 'invalid'))
            return result
        if not choice.runnable:
            result.errors.append(SelectionError('definition', choice.reason, 'invalid'))
            return result
        if choice.name not in names:
            names.append(choice.name)
    if not names:
        result.errors.append(SelectionError('definition', gettext('Choose at least one scan definition.'), 'missing'))
        return result
    if not gen._BASE_URL.fullmatch(result.dashboard.url):
        result.errors.append(_dashboard_error())
        result.step = 4
        return result
    try:
        from services.k8s_scan_job_service import DAST_SCANNERS
        dast = [name for name in names if by_name[name.lower()].scanner in DAST_SCANNERS]
        text = ci_scan_trigger.gitlab_ci_snippet(result.dashboard.url, result.environment_id, names,
                                                 runner_tags=result.runner_tags, allow_failure=result.allow_failure,
                                                 dast_definitions=dast)
    except gen.GeneratorError as exc:
        reference = log_internal_error('CI_WIZARD_PLATFORM_GENERATE', exc)
        result.errors.append(SelectionError(
            '', gettext('The pipeline could not be generated (reference %(reference)s).', reference=reference),
            'invalid'))
        return result
    result.chosen_definitions = names
    result.definitions = sum(1 for choice in choices if choice.runnable)
    result.generated = gen.Generated(text=text, filename=ci_scan_trigger.FILENAME, close_old_findings=False)
    result.step = 4
    return result


# ----------------------------------------------------------------------------------------------------------------
# ZAP: ask the platform to run the saved definition (DAST-20-C), the second choice of the ZAP recipe

def zap_definition_offered(scanner) -> bool:
    """The choice belongs to the ZAP Scan recipe only (a DAST definition is ZAP's, `k8s_scan_job_service.DAST_SCANNERS`)."""
    return scanner is not None and scanner.builtin and scanner.name == ZAP_RECIPE_NAME


def zap_definition_reason(target, scanner) -> str:
    """Why "ask Sabotix to run the saved definition" is not offered for this CI tool ('' when it is): the call is
    `secops_scan_trigger`, a function of the shared GitLab templates (ci-cd-templates)."""
    if not zap_definition_offered(scanner):
        return gettext('Only the ZAP Scan recipe can ask the platform to run a saved definition.')
    if target is None or target.key != gen.GITLAB:
        return gettext('The call that asks the platform to run a saved definition is part of the GitLab templates; it '
                       'is written for GitLab only in this version.')
    return ''


def _zap_choices(session, result, settings, sent):
    """The saved ZAP definitions of the Project that the Environment may run (`_platform_choices`, ZAP only), the chosen
    one selected: the one `sent` names, else the first that can run."""
    from dataclasses import replace
    from services.k8s_scan_job_service import DAST_SCANNERS
    choices = [choice for choice in _platform_choices(session, result.project_id, result.environment_id, None, settings)
               if choice.scanner in DAST_SCANNERS]
    chosen = next((c.name for c in choices if c.runnable and sent and c.name.lower() == sent.lower()), None)
    if chosen is None and not sent:
        chosen = next((c.name for c in choices if c.runnable), None)
    return [replace(choice, selected=choice.name == chosen) for choice in choices]


def _build_zap_definition(session, user, q, result, environment):
    """`build()` for `mode=zap_definition` (the ZAP Scan recipe on GitLab). The platform runs ZAP from a saved definition,
    so the Project and the Environment must exist; the person picks one of the definitions they may see for that
    Environment, and the text is `ci_scan_trigger.zap_platform_run`: one `secops_scan_trigger` call that names the
    Environment and the definition, no address, no login, no ref. Step 3 until a definition is sent, then step 4."""
    from models.native import NativeProject
    from services import ci_scan_trigger, dast_scan_service
    from services import manual_scan_service as ms
    result.mode, result.step = MODE_ZAP_DEFINITION, 3
    result.notes.clear()            # the upload pipeline's "a new Project is created" notes do not apply here
    identity = result.identity
    if result.product is None:
        return result               # the Product error is already there
    if not identity.project_name:
        result.errors.append(SelectionError('project', gettext('Project is required.'), 'missing'))
        return result
    if result.project_id is None:
        result.platform_gate = 'project'
        if any(e.field == 'project' for e in result.errors):
            return result
        result.errors.append(SelectionError('project', gettext(
            'The platform runs the saved ZAP definition of a Project that exists. Create the Project and its '
            'definition first.'), 'invalid'))
        return result
    if not identity.environment:
        result.errors.append(SelectionError('environment', gettext('Environment is required.'), 'missing'))
        return result
    if environment is None:
        result.platform_gate = 'environment'
        result.errors.append(SelectionError('environment', gettext(
            'That Environment is not one of the Project\'s. The platform scans an Environment that already exists; '
            'pick one from the list.'), 'invalid'))
        return result

    settings = ms.get_settings()
    sent_values = q.values('definition')
    sent = next((value for value in sent_values or () if value), '')
    choices = _zap_choices(session, result, settings, sent)
    result.definition_choices = choices
    if not settings.enabled:
        result.notes.append(gettext('Platform scans are switched off on this installation (MANUAL_SCAN_ENABLED), so '
                                    'the platform will refuse the job\'s calls until an administrator switches them on.'))
    if dast_scan_service.not_running_reason(settings) is not None:
        result.notes.append(gettext('ZAP cannot run on this installation yet, so the platform will refuse the job\'s '
                                    'calls until an administrator sets it up.'))
    if not dast_scan_service.can_start(user, result.project_id):
        result.notes.append(gettext(
            'Only an administrator, a security administrator, or a maintainer or owner of the Project can make the '
            'token that starts a DAST scan; the platform refuses the call of any other token.'))
    if not choices:
        result.platform_gate = 'definitions'
        result.errors.append(SelectionError('definition', gettext(
            'This Project has no saved ZAP definition for this Environment. Create one first.'), 'invalid'))
        return result
    if sent_values is None:
        return result               # first look: the first definition that can run is selected, nothing is generated
    if not sent:
        result.errors.append(SelectionError('definition', gettext('Choose a saved definition.'), 'missing'))
        return result
    choice = next((c for c in choices if c.name.lower() == sent.lower()), None)
    if choice is None:
        result.errors.append(SelectionError('definition', gettext(
            'The chosen definition is not one of this Project\'s turned-on ZAP definitions for this Environment. Choose '
            'again.'), 'invalid'))
        return result
    if not choice.runnable:
        result.errors.append(SelectionError('definition', choice.reason, 'invalid'))
        return result
    # The names come from the database, so the call names exactly what the platform resolves.
    project = session.get(NativeProject, result.project_id)
    named = gen.Identity(product_name=result.product['name'], project_name=project.name, environment=environment.name,
                         test_title='', service='')
    try:
        result.generated = ci_scan_trigger.zap_platform_run(identity=named, definition=choice.name)
    except gen.GeneratorError as exc:
        reference = log_internal_error('CI_WIZARD_ZAP_DEFINITION', exc)
        result.errors.append(SelectionError(
            '', gettext('The pipeline could not be generated (reference %(reference)s).', reference=reference),
            'invalid'))
        return result
    result.chosen_definitions = [choice.name]
    result.step = 4
    return result


# ----------------------------------------------------------------------------------------------------------------
# Tokens (K1 b)

def can_manage_tokens(user) -> bool:
    return getattr(user, 'role', None) in TOKEN_ROLES


def self_service_token_offer(user, product_id, project_id, *, platform=False):
    """TOK-SELF-01: what the wizard's "Create token" offers a person outside TOKEN_ROLES while the self-service switch
    is on, or None (no offer: the page says to ask an administrator, as before). A dict with `target` ('project' or
    'portfolio', the narrowest row `self_service_token_service.wizard_target` allows, None when the selection is not
    theirs: the page then says why) and the expiry choices. The platform-scan token is a Project token only."""
    from services import self_service_token_service as self_tokens
    if can_manage_tokens(user) or not self_tokens.may_self_serve(user):
        return None
    target = self_tokens.wizard_target(user, None if platform else product_id, project_id)
    if platform and target is not None and target[0] != 'project':
        target = None
    return {'target': target[0] if target else None, 'expiry_choices': self_tokens.EXPIRY_CHOICES,
            'default_expiry': self_tokens.DEFAULT_EXPIRY_DAYS, 'max_days': self_tokens.MAX_DAYS}


def create_self_service_pipeline_token(session, user, *, name, product_id, project_id, expiry_days, platform=False):
    """TOK-SELF-01: the wizard's token for a self-service person: scope `import` (an upload pipeline) or `scan` (the
    platform-scan job, a Project row only), the narrowest row `wizard_target` allows, the expiry they chose. Raises
    `self_service_token_service.SelfServiceRefusal`. Returns its `IssuedToken` (the same fields the page reads)."""
    from services import self_service_token_service as self_tokens
    offer = self_service_token_offer(user, product_id, project_id, platform=platform)
    if offer is None or offer['target'] is None:
        raise self_tokens.SelfServiceRefusal(
            gettext('You may not create a token for that Product or Project.'), 403)
    target = ({'project_id': int(project_id)} if offer['target'] == 'project'
              else {'portfolio_id': int(product_id)})
    return self_tokens.create(session, user, name=name, scopes=['scan' if platform else TOKEN_SCOPES],
                              expiry_days=expiry_days, **target)


@dataclass(frozen=True)
class CoveringToken:
    """An active token that could import into the project, without its value (only the prefix the API Tokens page
    already shows)."""
    id: int
    name: str
    prefix: str
    scopes: tuple
    last_used_at: datetime | None
    created_at: datetime | None
    scope: dict     # `token_scope_summaries()` for it: all_projects, projects, portfolios


@dataclass(frozen=True)
class TokenCoverage:
    tokens: tuple
    shared_key: bool        # the deprecated shared API_KEY is set: it imports into every project


def tokens_covering(session, user, product_name, project_name):
    """The active tokens that hold the `import` scope and cover importing into `project_name` of `product_name`, for an
    admin or security admin; None for anyone else (the page says to ask one).

    Uses `token_allows_import`, so a project that does not exist yet is covered the way the import will treat it: by
    an all-projects token or a row for its Product, never by a project row.
    """
    if not can_manage_tokens(user):
        return None
    from services.api_token_service import (is_usable, list_api_tokens, token_allows_import, token_has_scope,
                                            token_scope_summaries)
    from services.settings_service import SettingsService
    covering = [t for t in list_api_tokens()
                if is_usable(t) and token_has_scope(t, TOKEN_SCOPES)
                and token_allows_import(session, t, str(project_name or '').strip(), str(product_name or '').strip())]
    summaries = token_scope_summaries(covering)

    def recent_first(token):
        used = token.last_used_at
        return (used is None, -(used.timestamp() if used else 0), token.name.lower())

    rows = sorted(covering, key=recent_first)
    tokens = tuple(CoveringToken(t.id, t.name, t.token_prefix,
                                 tuple(s.strip() for s in (t.scopes or '').split(',') if s.strip()),
                                 t.last_used_at, t.created_at, summaries[t.id]) for t in rows)
    return TokenCoverage(tokens, bool(SettingsService().get('API_KEY')))


def suggest_token_name(session, ci_key, project_name) -> str:
    """A name for the pipeline's token, `<ci>-<project>`, that no token has yet (`-2`, `-3` when taken)."""
    from models import ApiToken
    limit = ApiToken.__table__.c.name.type.length
    project = str(project_name or '').strip()
    base = (f'{ci_key}-{project}' if project else f'{ci_key}-pipeline')[:limit]
    taken = {n for (n,) in session.query(ApiToken.name)
             .filter(ApiToken.name.startswith(base[:limit - 6], autoescape=True))}
    name, number = base, 1
    while name in taken:
        number += 1
        suffix = f'-{number}'
        name = base[:limit - len(suffix)] + suffix
    return name


class TokenNotAllowed(PermissionError):
    """`create_pipeline_token()` was asked by a role that may not create tokens (the route answers 403)."""


@dataclass(frozen=True)
class IssuedToken:
    """A token `create_pipeline_token()` made. `raw` is the only copy of its value: show it in that one response, never
    keep it (the row holds a hash), and never write it anywhere; `repr` leaves it out so a log line cannot."""
    token: object
    raw: str = field(repr=False)
    project_name: str = ''      # K8: set when the token has a row for this Project only; '' = a row for the Product
    product_name: str = ''

    @property
    def name(self) -> str:
        return self.token.name


def _name_taken(session, name) -> bool:
    from models import ApiToken
    return session.query(ApiToken.id).filter(ApiToken.name == name).first() is not None


def _is_unique_violation(exc) -> bool:
    return getattr(getattr(exc, 'orig', None), 'pgcode', None) == '23505'


def create_pipeline_token(session, user, *, name, product_id, project_id=None) -> IssuedToken:
    """Create the upload token for a pipeline (K1 b, K8): scope `import`, made by the existing TOK-01 writer, audited
    as `create_api_token` the way the API Tokens page audits it.

    K8, the narrowest row that works: when the Project exists (`project_id`, which must belong to the Product) the
    token has a row for that Project only. When it does not exist yet (the first upload opens it) there is no row to
    name, so the token has a row for the Product, which also covers projects opened in it later. The page says which.
    Raises `TokenNotAllowed` for a role outside TOKEN_ROLES and `AdminInputError` (a message for the form) for a
    missing or long or taken name and a Product or Project that is gone.

    `session` is `db.session`: the TOK-01 writer commits through it, and a lost race is rolled back on it.
    """
    if not can_manage_tokens(user):
        raise TokenNotAllowed('Only an admin or a security admin creates API tokens.')
    from models import ApiToken
    from models.native import NativeProduct, NativeProject
    from services.api_token_service import creation_audit_detail, generate_api_token
    from utils.audit import human_actor, log_action
    name = str(name or '').strip()
    limit = ApiToken.__table__.c.name.type.length
    if not name:
        raise AdminInputError(N_('Token name is required.'))
    if len(name) > limit:
        raise AdminInputError(N_('A token name may have at most %(max)s characters.'), max=limit)
    try:
        product = session.get(NativeProduct, int(product_id)) if product_id else None
    except (TypeError, ValueError):
        product = None
    if product is None:
        raise AdminInputError(N_('A selected project or product no longer exists; choose again.'))
    project = None
    if project_id:
        try:
            project = session.get(NativeProject, int(project_id))
        except (TypeError, ValueError):
            project = None
        if project is None or project.prod_type_id != product.id:
            raise AdminInputError(N_('A selected project or product no longer exists; choose again.'))
    project_ids = (project.id,) if project is not None else ()
    portfolio_ids = () if project is not None else (product.id,)
    if _name_taken(session, name):
        raise AdminInputError(N_('A token named %(name)s already exists. Choose another name.'), name=name)
    try:
        token, raw = generate_api_token(name=name, scopes=TOKEN_SCOPES, created_by_email=user.email,
                                        all_projects=False, project_ids=project_ids, portfolio_ids=portfolio_ids)
    except IntegrityError as exc:
        session.rollback()
        if not _is_unique_violation(exc):
            raise
        # Someone took the name between the check and the insert: the same answer as the check gives.
        raise AdminInputError(N_('A token named %(name)s already exists. Choose another name.'), name=name) from exc
    log_action('create_api_token', target_type='api_token', target_id=str(token.id),
               detail=creation_audit_detail(token.name, TOKEN_SCOPES, all_projects=False, project_ids=project_ids,
                                            portfolio_ids=portfolio_ids),
               actor=human_actor(user))
    return IssuedToken(token=token, raw=raw, project_name=project.name if project is not None else '',
                       product_name=product.name)


# ----------------------------------------------------------------------------------------------------------------
# What the platform scan API can do for the wizard's Environment (CIGEN-04 part 2, path C of the agent file)

def platform_scanner_for(choice, settings):
    """The platform's own name (`Trivy`, `Semgrep`) of the scanner `choice` (a `ScannerChoice`), when the platform can
    run it and the installation allows it; None otherwise (then the file has no path C). The platform's reports are
    imported under the catalog's names (`IMPORT_SCAN_TYPE_BY_SCANNER`), and a catalog row's spellings count as its name.
    `Trivy Image` needs an image digest the wizard knows nothing about, so it is never the answer."""
    from services import k8s_scan_job_service as k8s
    from services import manual_scan_service as ms
    if choice is None or not choice.builtin:
        return None
    names = {catalog.normalize_scanner_name(n) for n in (choice.name, *choice.aliases)}
    for scanner, import_type in ms.IMPORT_SCAN_TYPE_BY_SCANNER.items():
        if scanner != 'Trivy Image' and catalog.normalize_scanner_name(import_type) in names \
                and k8s.scanner_is_supported(scanner) and scanner in settings.scanners:
            return scanner
    return None


def scan_api_for(session, user, result, app=None):
    """The `agent_instructions.ScanApi` for `result`, or None when path C does not apply: the selection has no existing
    Environment the person may see, or the platform cannot run this scanner here.

    Reads the gates the scan API itself applies and states them; it does not start or check anything on the cluster
    (the readiness call does that, and the file tells the agent to make it). The token gate is known to an
    administrator or security admin only (the API Tokens page's rule); for anyone else it is None and the file asks."""
    from models.native import NativeEnvironment
    from services import manual_scan_service as ms
    from services.agent_instructions import ScanApi
    if result is None or not result.ok or not result.environment_exists or result.environment_id is None \
            or result.project_id is None or result.scanner is None:
        return None
    settings = ms.get_settings(app)
    scanner = platform_scanner_for(result.scanner, settings)
    environment = session.get(NativeEnvironment, result.environment_id)
    if scanner is None or environment is None:
        return None
    try:
        ms.resolve_scm_target(environment, settings=settings)
        repository = True
    except ms.ScmTargetError:
        repository = False
    token = None
    if can_manage_tokens(user):
        from services.api_token_service import is_usable, list_api_tokens, token_allows_project, token_has_scope
        token = any(is_usable(t) and token_has_scope(t, 'scan') and token_allows_project(t, result.project_id, 'scan')
                    for t in list_api_tokens())
    return ScanApi(scanner=scanner, service=settings.service_tag, enabled=bool(settings.enabled),
                   repository=repository, token=token)
