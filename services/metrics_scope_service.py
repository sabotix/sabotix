"""One normalized, authorized scope for every metrics dashboard.

Why this module exists
----------------------
MET-00 measured what the metrics routes do today and the numbers were unambiguous
(`internal review evidence`):

* Selecting a project narrows some cards and leaves others global. A project holding
  **zero** findings costs the same 53 SELECT and the same ~5.2 s as the global view over
  100,000 findings, because most queries never receive the selection at all.
* A non-admin and an admin saw **identical numbers on 18 of 18 comparable routes**. Scope
  is not bound to the user; `/metrics/secops` returns 403 and the other routes hand out
  the same organisation-wide figures to everyone who can log in.
* There is no Environment parameter anywhere: the routes parse only `type` (a portfolio
  *name*) and `product_id` (a project *id*).

Those three facts have one shared cause — the scope is re-derived ad hoc, per widget,
from `request.args`, and authorization is a separate `abort(403)` on one route rather than
a property of the data. This module makes the scope a single resolved object:
authorization first, validation next, then a value every query can be handed.

The naming trap, kept explicit
------------------------------
The UI vocabulary and the table names disagree, and the disagreement has already produced
one wrong fixture manifest during MET-00:

* **Product / portfolio** is `NativeProduct`, whose table is `n_product_type`. Its query parameter is
  `product_type_id`, carrying its *id* (SELECTOR-STD-01 P8). The old parameter `type`, carrying its *name*,
  is no longer read (ALIAS-CLEANUP-01).
* **Project** is `NativeProject`, whose table is `n_product`. The legacy query parameter
  for it is `product_id`, carrying its *id* — so `product_id` does not identify a Product.
* **Environment** is `NativeEnvironment`, joined by `NativeEnvironment.product_id`, which
  is a *project* id.

The names are translated here once instead of being re-interpreted at each call site.
"""

from dataclasses import dataclass, field
from datetime import date, timedelta

# The severities the application stores. A value outside this set is a typo or a probe;
# either way it must not silently widen the result to "no severity filter".
VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")

# Roles that see every project. Kept here so "who is unrestricted" has one definition
# instead of one per route. KC-03: the read-only manager role reads every project too.
from utils.roles import READ_ALL_ROLES as UNRESTRICTED_ROLES  # noqa: E402

# The board refuses unbounded date ranges: an unbounded `days` is a full-history scan
# wearing a filter's clothes. The ceiling is a default, overridable through
# SettingsService so it can be tuned without a deploy.
DEFAULT_MAX_DAYS = 365
MIN_DAYS = 1
DEFAULT_DAYS = 30


# Distinguishes "the caller passed nothing" from "the caller passed None, meaning
# unrestricted". Without it, an explicit None could not be told from an omitted argument.
_UNSET = object()


class ScopeError(Exception):
    """Base class for a scope that cannot be honoured."""


class ScopeValidationError(ScopeError):
    """The request asks for something malformed: a bad severity, an impossible period.

    Carries `field` so the route can say which input was rejected without echoing the
    value back into the page.
    """

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


class ScopeNotFound(ScopeError):
    """The requested scope does not exist *for this user*.

    Deliberately one exception for both "no such project" and "not yours": telling those
    apart is an enumeration oracle, and the id space here is small and sequential.
    """

    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


@dataclass(frozen=True)
class MetricsScope:
    """The resolved, authorized answer to "which data is this page about".

    `allowed_project_ids` is the authorization result and has three distinct states that
    every consumer must keep distinct:

    * ``None``  — unrestricted; the user may see every project.
    * a non-empty frozenset — exactly these projects.
    * ``frozenset()`` — the user has access to nothing. This is **not** the same as
      ``None``, and a query that treats an empty list as "no filter" turns a user with no
      access into an administrator. That confusion is the reason this is a distinct state
      with a name (`has_no_access`) rather than a bare falsy value.
    """

    allowed_project_ids: frozenset = None
    product_type: str = None          # portfolio NAME (from `product_type_id`)
    product_type_id: int = None       # portfolio id, `product_type_id`
    project_id: int = None            # project id, legacy `product_id`
    environment_id: int = None
    days: int = DEFAULT_DAYS
    start_date: date = None
    end_date: date = None
    severity: str = None
    role: str = None
    max_days: int = DEFAULT_MAX_DAYS
    # Scope dimensions the request asked for that today's data model cannot honour.
    # Recorded rather than dropped, so a page can say "not applied" instead of showing
    # an unfiltered number under a filter's label.
    unsupported: tuple = field(default_factory=tuple)

    @property
    def is_unrestricted(self):
        return self.allowed_project_ids is None

    @property
    def has_no_access(self):
        """True when the user may see nothing. Distinct from unrestricted."""
        return self.allowed_project_ids is not None and not self.allowed_project_ids

    @property
    def is_global(self):
        """True when no hierarchy selection narrows the view."""
        return (self.product_type is None
                and self.project_id is None
                and self.environment_id is None)

    def project_ids_for_query(self):
        """The project ids a query must be restricted to, or None for no restriction.

        This is the single place that combines *authorization* with *selection*, so a
        caller cannot accidentally apply one without the other. A selected project that
        the user may not see never reaches here — `resolve_metrics_scope` raises first —
        but the intersection is applied anyway rather than trusted.
        """
        if self.project_id is not None:
            if self.allowed_project_ids is not None and self.project_id not in self.allowed_project_ids:
                return frozenset()
            return frozenset({self.project_id})
        return self.allowed_project_ids

    def cache_key(self):
        """Identity of this scope for caching.

        The authorization set is part of the key. Caching a metrics result under the
        selection alone would let the first viewer's permissions answer the next
        viewer's request, which is the same defect as not scoping at all.
        """
        if self.allowed_project_ids is None:
            allowed = "all"
        else:
            allowed = ",".join(str(i) for i in sorted(self.allowed_project_ids)) or "none"
        return "|".join(str(part) for part in (
            allowed, self.product_type, self.project_id, self.environment_id,
            self.days, self.severity,
        ))


def _single_value(args, name):
    """One value for `name`, refusing contradictory repeats.

    `?product_id=1&product_id=2` has no correct answer. Werkzeug hands back the first
    silently, which would filter to project 1 while the URL claims both.
    """
    if args is None:
        return None
    getlist = getattr(args, "getlist", None)
    values = getlist(name) if getlist else ([args.get(name)] if args.get(name) is not None else [])
    values = [v for v in values if v is not None and v != ""]
    if not values:
        return None
    if len({v.strip() if isinstance(v, str) else v for v in values}) > 1:
        raise ScopeValidationError(
            f"`{name}` was given more than one value; a scope cannot be two things at once.",
            field=name,
        )
    value = values[0]
    return value.strip() if isinstance(value, str) else value


def _parse_int(args, name):
    raw = _single_value(args, name)
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ScopeValidationError(f"`{name}` must be a whole number.", field=name)


def resolve_days(args, max_days=DEFAULT_MAX_DAYS):
    """The period, bounded. Out-of-range is rejected, not quietly clamped.

    Clamping would answer a different question than the one asked and label the answer
    with the asked-for period — the same class of defect as an unscoped card under a
    scoped heading.
    """
    raw = _single_value(args, "days")
    if raw is None:
        return DEFAULT_DAYS
    try:
        days = int(raw)
    except (TypeError, ValueError):
        raise ScopeValidationError("`days` must be a whole number.", field="days")
    if days < MIN_DAYS:
        raise ScopeValidationError(
            f"`days` must be at least {MIN_DAYS}.", field="days")
    if days > max_days:
        raise ScopeValidationError(
            f"`days` must not exceed {max_days}; unbounded history is not served.",
            field="days")
    return days


def resolve_severity(args):
    raw = _single_value(args, "severity")
    if raw is None:
        return None
    # 'all' is not a typo or a probe -- it is the findings workbench's own spelling of
    # "no filter" (alongside tool=All, source=All), and the sidebar's Metrics sub-tabs
    # carry the CURRENT page's whole querystring into the metrics routes (templates/
    # base.html's `qs`), so severity=All reaches here on every click into Metrics from a
    # workbench page with severity cleared. Treating it as absent is recognising a second
    # spelling of the same thing, not the silent-widen-on-garbage MET-00 was guarding
    # against -- an actual typo (`severity=Criticl`) still 400s below.
    if isinstance(raw, str) and raw.strip().lower() == "all":
        return None
    for known in VALID_SEVERITIES:
        if raw.lower() == known.lower():
            return known
    raise ScopeValidationError(
        "`severity` is not one of the stored severities.", field="severity")


def resolve_allowed_project_ids(user, access_map_provider=None):
    """Authorization, resolved before anything else is read.

    Returns None for an unrestricted role and a frozenset otherwise — including an empty
    one, which means "nothing", not "everything".
    """
    role = getattr(user, "role", None)
    if role in UNRESTRICTED_ROLES:
        return None
    if access_map_provider is None:
        from services.access_service import get_user_project_access_map
        access_map_provider = get_user_project_access_map
    return frozenset(access_map_provider(user) or {})


class HierarchyLookup:
    """The hierarchy questions scope resolution needs, isolated for testing.

    Resolution has to verify that a project exists, that it sits under the selected
    portfolio and that an environment belongs to the selected project. Those are three
    small queries; keeping them behind this seam means the resolver's rules can be tested
    without a database, and the queries themselves stay in one place.
    """

    def project_product_type_name(self, project_id):
        """The portfolio name owning `project_id`, or None when the project is unknown."""
        from models.native import NativeProject, NativeProduct
        from models import db
        row = (db.session.query(NativeProduct.name)
               .join(NativeProject, NativeProject.prod_type_id == NativeProduct.id)
               .filter(NativeProject.id == project_id)
               .first())
        return row[0] if row else None

    def environment_project_id(self, environment_id):
        """The project owning `environment_id`, or None when the environment is unknown."""
        from models.native import NativeEnvironment
        from models import db
        row = (db.session.query(NativeEnvironment.product_id)
               .filter(NativeEnvironment.id == environment_id)
               .first())
        return row[0] if row else None

    def product_type_exists(self, name):
        return self.product_type_id(name) is not None

    def product_type_id(self, name):
        """The id of the Product called `name`, or None when there is none."""
        from models.native import NativeProduct
        from models import db
        row = db.session.query(NativeProduct.id).filter(NativeProduct.name == name).first()
        return row[0] if row else None

    def product_type_name(self, product_type_id, allowed=None):
        """The name of Product `product_type_id`, or None when it is unknown, or (with `allowed`, a set of Project ids)
        when none of its Projects is in that set: unknown and not-yours are one answer, one statement."""
        from models.native import NativeProduct, NativeProject
        from models import db
        query = db.session.query(NativeProduct.name).filter(NativeProduct.id == product_type_id)
        if allowed is not None:
            query = query.filter(db.session.query(NativeProject.id).filter(
                NativeProject.prod_type_id == NativeProduct.id,
                NativeProject.id.in_(sorted(allowed))).exists())
        row = query.first()
        return row[0] if row else None


def finding_scope_filter(scope, project_ids=_UNSET):
    """A SQLAlchemy condition restricting `NativeFinding` rows to `scope`.

    Returns None when the scope places no restriction, so a caller can skip the filter
    entirely rather than adding a no-op that the planner still has to reason about.

    Written as an `IN (subquery)` rather than a join because the queries this narrows
    already join their own tables; adding another join would risk changing their row
    multiplicity, and a wrong count is worse than a slow one. The hierarchy is
    `n_finding.test_id -> n_test.environment_id -> n_environment.product_id`, where
    `n_environment.product_id` is a **project** id (see this module's docstring).

    `project_ids` overrides the ids taken from the scope. Callers need this because a
    **portfolio** selection (`?type=`) narrows to a set of projects that the scope object
    alone cannot name: it knows the portfolio's name, not its members. The route already
    resolves that list while filtering its product list, so it passes the result here
    instead of every query re-deriving it. `None` means no restriction and `[]` means
    nothing is visible.
    """
    if scope is None and project_ids is _UNSET:
        return None

    from models.native import NativeFinding, NativeTest, NativeEnvironment
    from sqlalchemy import select, false

    if scope is not None and scope.environment_id is not None:
        return NativeFinding.test_id.in_(
            select(NativeTest.id).where(NativeTest.environment_id == scope.environment_id)
        )

    if project_ids is _UNSET:
        project_ids = scope.project_ids_for_query()
    if project_ids is None:
        return None
    if not project_ids:
        # The user may see nothing, or the selection matched nothing. This has to be an
        # impossible condition rather than an absent one: dropping the filter here would
        # answer "no access" with the organisation-wide number.
        return false()

    return NativeFinding.test_id.in_(
        select(NativeTest.id)
        .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        .where(NativeEnvironment.product_id.in_(sorted(project_ids)))
    )


def scoped_project_ids_or_none(scope):
    """Project ids for services that take a `product_ids` list, or None for unrestricted.

    Distinct from `MetricsScope.project_ids_for_query()` only in shape: several existing
    services accept a list and read `None` as "no restriction", so the empty case has to
    stay an empty list rather than collapsing to None.
    """
    if scope is None:
        return None
    ids = scope.project_ids_for_query()
    return None if ids is None else sorted(ids)


def resolve_metrics_scope(user, args, hierarchy=None, access_map_provider=None,
                          max_days=DEFAULT_MAX_DAYS, today=None):
    """Turn a request into one authorized, validated, self-consistent scope.

    Order matters and is the point: authorization is resolved *first*, so a selection can
    only ever narrow what the user is already allowed to see. A selection the user cannot
    see raises `ScopeNotFound` rather than falling back to the global view — a silent
    global fallback is how "filtered" pages end up showing organisation-wide numbers.
    """
    hierarchy = hierarchy or HierarchyLookup()
    allowed = resolve_allowed_project_ids(user, access_map_provider=access_map_provider)

    days = resolve_days(args, max_days=max_days)
    severity = resolve_severity(args)
    product_type_id = _parse_int(args, "product_type_id")
    # SELECTOR-STD-01 P8 (owner answer Q4): the Product is chosen by id; the old `type` (its name) is no longer read
    # (ALIAS-CLEANUP-01), so a saved link that carries it shows the unfiltered page.
    product_type = None
    project_id = _parse_int(args, "product_id")
    environment_id = _parse_int(args, "environment_id")

    if product_type_id is not None and project_id is None:
        # One statement, and the Product must hold a Project the person may see.
        name = hierarchy.product_type_name(product_type_id, allowed)
        if name is None:
            raise ScopeNotFound("No such Product in this scope.", field="product_type_id")
        product_type = name

    if project_id is not None:
        owning_portfolio = hierarchy.project_product_type_name(project_id)
        if owning_portfolio is None:
            # Unknown and not-permitted are the same answer on purpose.
            raise ScopeNotFound("No such project in this scope.", field="product_id")
        if allowed is not None and project_id not in allowed:
            raise ScopeNotFound("No such project in this scope.", field="product_id")
        if product_type_id is not None:
            # The id form names the same Product by id: the project's own Product must have that id (one statement,
            # only when both are given).
            name = hierarchy.product_type_name(product_type_id)
            if name is None or name != owning_portfolio:
                raise ScopeValidationError(
                    "The selected project does not belong to the selected Product.",
                    field="product_id")
            product_type = name

    if environment_id is not None:
        owning_project = hierarchy.environment_project_id(environment_id)
        if owning_project is None:
            raise ScopeNotFound("No such Environment in this scope.", field="environment_id")
        if allowed is not None and owning_project not in allowed:
            raise ScopeNotFound("No such Environment in this scope.", field="environment_id")
        if project_id is not None and owning_project != project_id:
            raise ScopeValidationError(
                "The selected Environment does not belong to the selected project.",
                field="environment_id")
        # An Environment selection implies its project, so every consumer that only knows
        # how to narrow by project still narrows correctly.
        project_id = project_id if project_id is not None else owning_project

    end_date = today or date.today()
    start_date = end_date - timedelta(days=days)

    return MetricsScope(
        allowed_project_ids=allowed,
        product_type=product_type,
        product_type_id=product_type_id,
        project_id=project_id,
        environment_id=environment_id,
        days=days,
        start_date=start_date,
        end_date=end_date,
        severity=severity,
        role=getattr(user, "role", None),
        max_days=max_days,
    )
