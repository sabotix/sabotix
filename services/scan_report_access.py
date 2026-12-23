"""RPT-08 part 4: who may request and open a scan report, for every kind of report (user decision K1, extended).

The one rule, read by the routes (`routes/reports.py`), the `scan_report` branch of `require_product_access`
(`utils/auth.py`), the report list, the verify page and the entry points (`action_capability_service`):

* `admin` and `sec_admin` may do everything (the decorator's short cut).
* A report with a project (`project_id` set: an environment report, a comparison, a project report) follows RPT-01's
  K1: an `owner` grant on that project, directly, through a team, or through the project's portfolio.
* A portfolio report (`kind='portfolio'`, `project_id` NULL) may be requested and opened by a person with an `owner`
  grant on the portfolio itself (directly or through a team), or by a person who is `owner` of **every** project the
  report covers: for a request, every project of the portfolio now; for a stored report, every project its request
  froze in `scope_json['project_ids']`. Owning some of them is never enough: the document names every covered project
  and its findings. An empty or unreadable project list is no.
* An audit evidence pack (AUD-01 part 5, K3 a; `kind='evidence_pack'`, no project, no single root) may be requested and
  opened by admin, sec_admin, or a person who is `owner` of **every** project its request froze in
  `scope_json['project_ids']`; a portfolio grant counts only through the projects it reaches (the one set rule, no
  shortcut). Owning some of them is never enough, and an empty or unreadable project list is no, for everyone. The
  read-only `manager` role neither requests nor opens a pack: it carries named people's decisions out of the
  organisation and K3 names no role for it.
* Roles carry no access of their own: `po` passes only through its grants, like everyone else.
* KC-03: the read-only `manager` role lists and opens every report (`may_open_report`, `list_scope`) and requests
  none (`may_request_portfolio`; the central guard refuses the POST anyway), except an evidence pack (above): `list_scope`
  still answers `None` for a manager, so a list asks `may_see_packs(user)` and leaves the packs out when it is False.

`None` is "no restriction" (admin and sec_admin) and an empty list "sees nothing"; the two are never collapsed.
"""
from dataclasses import dataclass, field

from sqlalchemy import and_, or_

from models import db
from models.native import (NativeProductMember, NativeProductTeam, NativeProject, NativeScanReport,
                           NativeTeamMember)

#: The grant K1 asks for, on a project or on a portfolio.
ACCESS_LEVEL = 'owner'
_SECURITY_ROLES = ('admin', 'sec_admin')


def _signed_in(user):
    return bool(user) and bool(getattr(user, 'is_authenticated', False))


def _security(user):
    return getattr(user, 'role', None) in _SECURITY_ROLES


def _reads_all(user):
    """Opening and listing, not requesting: admin, sec_admin and manager (KC-03)."""
    from utils.roles import reads_everything
    return reads_everything(user)


def owned_project_ids(user):
    """The projects `user` owns (`access_service.project_scope_at_level(user, 'owner')`): None for admin and
    sec_admin, else a sorted, possibly empty list."""
    from services.access_service import project_scope_at_level
    if not _signed_in(user):
        return []
    return project_scope_at_level(user, ACCESS_LEVEL)


def owned_portfolio_ids(user):
    """The portfolios on which `user` holds an `owner` grant of the portfolio itself, direct or through a team: None
    for admin and sec_admin, else a sorted, possibly empty list. One query. Owner is the highest level, so "some grant
    is owner" is the same answer as `get_product_access_level(...) == 'owner'`."""
    if not _signed_in(user):
        return []
    if _security(user):
        return None
    from utils.roles import is_read_only
    if is_read_only(user):
        return []   # KC-03: a manager's grants count for nothing (services/access_service.py reads them the same way)
    direct = (db.session.query(NativeProductMember.product_type_id)
              .filter(NativeProductMember.user_id == user.id, NativeProductMember.access_level == ACCESS_LEVEL))
    team = (db.session.query(NativeProductTeam.product_type_id)
            .join(NativeTeamMember, NativeTeamMember.team_id == NativeProductTeam.team_id)
            .filter(NativeTeamMember.user_id == user.id, NativeProductTeam.access_level == ACCESS_LEVEL))
    return sorted({row[0] for row in direct.union(team).all() if row[0] is not None})


def frozen_project_ids(report):
    """The project ids a project or portfolio report's request froze (`scope_json['project_ids']`); [] when the row
    has none or they cannot be read."""
    scope = getattr(report, 'scope_json', None)
    ids = scope.get('project_ids') if isinstance(scope, dict) else None
    if not isinstance(ids, list):
        return []
    try:
        return [int(i) for i in ids]
    except (TypeError, ValueError):
        return []


def portfolio_project_ids(portfolio_id):
    """The projects of a portfolio as the database holds them now."""
    return [row[0] for row in db.session.query(NativeProject.id).filter(NativeProject.prod_type_id == portfolio_id)]


def _covers(project_ids, owned_projects, portfolio_id, owned_portfolios):
    """The portfolio half of the rule, on sets the caller already read (None = admin or sec_admin)."""
    if owned_projects is None or owned_portfolios is None:
        return True
    if portfolio_id is not None and portfolio_id in owned_portfolios:
        return True
    ids = set(project_ids or ())
    return bool(ids) and ids <= set(owned_projects)


def may_request_portfolio(user, portfolio_id, project_ids=None):
    """Whether `user` may ask for a report of portfolio `portfolio_id` covering `project_ids` (default: the
    portfolio's projects now). An unknown portfolio has no project and no grant: no, except for admin and sec_admin
    (whose route then answers 404)."""
    if not _signed_in(user):
        return False
    if _security(user):
        return True
    owned_portfolios = owned_portfolio_ids(user)
    if portfolio_id in owned_portfolios:
        return True
    if project_ids is None:
        project_ids = portfolio_project_ids(portfolio_id)
    return _covers(project_ids, owned_project_ids(user), None, [])


def may_request_evidence_pack(user, project_ids):
    """Whether `user` may ask for, or open, an audit evidence pack covering `project_ids` (K3 a). The one rule of the
    pack: admin and sec_admin for any non-empty scope, anyone else only as `owner` of every project in it. An empty
    scope, a manager and a signed-out person are no."""
    if not _signed_in(user) or not project_ids:
        return False
    from utils.roles import is_read_only
    if is_read_only(user):
        return False
    if _security(user):
        return True
    owned = owned_project_ids(user)
    return owned is None or set(project_ids) <= set(owned)


def may_request_portfolio_pack(user, portfolio_id):
    """Whether `user` may ask for a pack of every project of portfolio `portfolio_id` (K3 a: the pack rule over the
    portfolio's projects now; an owner grant on the portfolio itself does not count, only owning each project does).
    The product page's entry point asks it; the form and the queue ask `may_request_evidence_pack` again."""
    if not _signed_in(user):
        return False
    return may_request_evidence_pack(user, portfolio_project_ids(portfolio_id))


def may_open_pack_form(user):
    """Whether the pack request form has anything to offer `user`: admin and sec_admin, or an owner of at least one
    project. A manager and a person who owns nothing get 403 on it. What the form lists is `requestable_project_ids`."""
    if not _signed_in(user):
        return False
    from utils.roles import is_read_only
    if is_read_only(user):
        return False
    if _security(user):
        return True
    return bool(owned_project_ids(user))


def requestable_project_ids(user):
    """The projects the pack form may list for `user`: None for admin and sec_admin (every project), else the owned
    ones (possibly empty); [] for a manager. A pack still needs every project of its scope to be in this set."""
    if not may_open_pack_form(user):
        return []
    return owned_project_ids(user)


def may_see_packs(user):
    """Whether a report list may include evidence packs the person's `ListScope` has not already decided: only admin
    and sec_admin (a manager's `list_scope` is `None`, which means "every report" for the other kinds)."""
    return _signed_in(user) and _security(user)


def may_open_report(user, report):
    """Whether `user` may open, download, regenerate or see the scope of stored report `report` (a `NativeScanReport`
    or a row with `project_id`, `kind`, `product_type_id` and `scope_json`). A row with neither a project nor a
    portfolio root is open to admin and sec_admin only."""
    from services.access_service import get_project_access_level
    if not _signed_in(user) or report is None:
        return False
    if report.kind == NativeScanReport.KIND_EVIDENCE_PACK:
        return may_request_evidence_pack(user, frozen_project_ids(report))   # K3: before the read-everything shortcut
    if _reads_all(user):
        return True
    if report.project_id is not None:
        return get_project_access_level(user, report.project_id) == ACCESS_LEVEL
    if report.kind == NativeScanReport.KIND_PORTFOLIO and report.product_type_id is not None:
        return _covers(frozen_project_ids(report), owned_project_ids(user), report.product_type_id,
                       owned_portfolio_ids(user))
    return False


@dataclass(frozen=True)
class ListScope:
    """The reports a list may show a person who is not admin or sec_admin: those of `project_ids`, and the portfolio
    reports `report_ids` (decided row by row with `may_open_report`'s rule). Empty: nothing, read without a query."""
    project_ids: list = field(default_factory=list)
    report_ids: list = field(default_factory=list)

    @property
    def empty(self):
        return not self.project_ids and not self.report_ids


def list_scope(user):
    """None for admin and sec_admin (every report), else a `ListScope`. Portfolio reports are few, so their rows are
    read once (id, portfolio, frozen projects) and decided here with the same rule as one report's page; a person
    who owns no project and no portfolio gets an empty scope without that read."""
    if not _signed_in(user):
        return ListScope()
    if _reads_all(user):
        return None
    owned_projects = owned_project_ids(user)
    if owned_projects is None:
        return None
    owned_portfolios = owned_portfolio_ids(user)
    if not owned_projects and not owned_portfolios:
        return ListScope()
    rows = (db.session.query(NativeScanReport.id, NativeScanReport.kind, NativeScanReport.product_type_id,
                             NativeScanReport.scope_json)
            .filter(NativeScanReport.project_id == None,                 # noqa: E711
                    or_(and_(NativeScanReport.kind == NativeScanReport.KIND_PORTFOLIO,
                             NativeScanReport.product_type_id != None),  # noqa: E711
                        NativeScanReport.kind == NativeScanReport.KIND_EVIDENCE_PACK))
            .all())
    report_ids = sorted(row.id for row in rows if _list_row_visible(row, owned_projects, owned_portfolios))
    return ListScope(project_ids=list(owned_projects), report_ids=report_ids)


def _list_row_visible(row, owned_projects, owned_portfolios):
    """The list's decision for one root-less report: a pack by the pack rule (every frozen project owned), a portfolio
    report by `_covers`."""
    if row.kind == NativeScanReport.KIND_EVIDENCE_PACK:
        ids = frozen_project_ids(row)
        return bool(ids) and set(ids) <= set(owned_projects)
    return _covers(frozen_project_ids(row), owned_projects, row.product_type_id, owned_portfolios)
