"""FPRA-LIST-01: who sees which bundle on the False Positives and Risk Acceptances lists, and how they filter them.

One reader for both pages, so the two lists agree:

- **Scope.** `access_service.granted_project_scope(user)`: admin, sec_admin and manager (the roles that read every
  Project) see all; everyone else sees the Projects they hold an explicit grant on, and a person with no grant sees
  nothing. `None` means "no restriction" and `[]` means "nothing"; the two are never collapsed.
- **Bundle visibility.** A bundle is listed when at least one of its findings is in a Project of the scope (and, with a
  filter, in a Project the filter keeps). The total, the pages and the tab counts all use that same rule. A bundle can
  span Projects the person may read and Projects they may not. Its row is listed, but its findings are only the ones in
  readable Projects: `visible_links` keeps those, and the page says "n of m findings" when some are hidden. A finding's
  title is information about a Project; the bundle's own name and justification are the bundle's, shared by every
  Project it covers.
- **Filters.** `product_id` is a Project (the name the Risk Acceptance list's links have always used) and
  `product_type_id` a Product (`prod_type_id`, `product_type` and `type` are older spellings of it). Both together
  narrow: the Project must be inside the Product. A Project the person may not read answers 404, as it always did on the
  Risk Acceptance list.
"""
from dataclasses import dataclass, field
from typing import Optional

from flask import abort
from sqlalchemy import false, select

from models import db
from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest)
from services.access_service import granted_project_scope
from services.scope_options_service import options_from_rows


@dataclass
class ListScope:
    #: Project ids the person may read; None = every Project.
    readable: Optional[frozenset]
    #: Project ids the bundles are selected by (readable and filtered); None = no restriction, empty = nothing.
    target_pids: Optional[list]
    project_id: Optional[int] = None
    product_type_id: Optional[int] = None
    selected_project: object = None
    selected_product: object = None
    #: [(project_id, project_name)] the person may read, narrowed to the selected Product; by name.
    project_choices: list = field(default_factory=list)
    #: [(product_id, product_name)] holding at least one readable Project; by name.
    product_choices: list = field(default_factory=list)
    #: SELECTOR-STD-01 P9: the same Projects (with their Products) as a `ScopeOptions` for `ui.scope_select`, built
    #: from the rows above (no statement of its own). Every readable Project, whatever the filters say: the control
    #: narrows its Project list by the chosen Product itself.
    options: object = None
    #: The filters as URL parameters, for the links that must carry them (status tabs, Clear).
    params: dict = field(default_factory=dict)

    @property
    def filtered(self):
        return bool(self.project_id or self.product_type_id or self.selected_product is not None)


def resolve_list_scope(user, args):
    """Read the scope and the Product/Project filters of a list request; aborts 404 for a Project that is not readable."""
    scope = granted_project_scope(user)
    readable = None if scope is None else frozenset(scope)

    project_id = args.get('product_id', type=int)
    product_type_id = args.get('product_type_id', type=int)
    if product_type_id is None:
        product_type_id = args.get('prod_type_id', type=int)
    product_type_name = args.get('product_type') or args.get('type')

    # One statement for both selectors: every readable Project with its Product.
    rows_q = (db.session.query(NativeProject.id, NativeProject.name, NativeProject.prod_type_id,
                               NativeProduct.name)
              .outerjoin(NativeProduct, NativeProduct.id == NativeProject.prod_type_id))
    if readable is not None:
        if not readable:
            rows_q = rows_q.filter(false())
        else:
            rows_q = rows_q.filter(NativeProject.id.in_(readable))
    rows = rows_q.order_by(NativeProject.name).all()
    by_id = {r[0]: r for r in rows}

    selected_project = None
    if project_id:
        if project_id not in by_id:
            # Not readable, or not there: the same answer, so an id cannot be probed.
            abort(404)
        selected_project = db.session.get(NativeProject, project_id)

    selected_product = None
    if product_type_id is not None:
        selected_product = db.session.get(NativeProduct, product_type_id)
    elif product_type_name:
        selected_product = db.session.query(NativeProduct).filter(NativeProduct.name == str(product_type_name)).first()
        if selected_product is not None:
            product_type_id = selected_product.id
    filter_by_product = product_type_id is not None or bool(product_type_name)
    product_pids = None
    if filter_by_product:
        product_pids = {r[0] for r in rows if product_type_id is not None and r[2] == product_type_id}

    if project_id:
        pids = {project_id}
        if product_pids is not None:
            pids &= product_pids
        target = sorted(pids)
    elif product_pids is not None:
        target = sorted(product_pids)
    else:
        target = None if readable is None else sorted(readable)

    products = {}
    for _pid, _name, ptid, pname in rows:
        if ptid is not None:
            products[ptid] = pname
    project_choices = [(r[0], r[1]) for r in rows
                       if product_type_id is None or r[2] == product_type_id]

    params = {}
    if project_id:
        params['product_id'] = project_id
    if product_type_id is not None:
        params['product_type_id'] = product_type_id

    return ListScope(
        readable=readable, target_pids=target, project_id=project_id or None,
        product_type_id=product_type_id, selected_project=selected_project, selected_product=selected_product,
        project_choices=project_choices,
        options=options_from_rows('view', 'project', projects=[(r[0], r[1], r[2], r[3]) for r in rows]),
        product_choices=sorted(products.items(), key=lambda item: (item[1] or '').lower()),
        params=params)


def bundle_ids_in(bundle_column, finding_column, target_pids):
    """The subquery of bundle ids with at least one finding in `target_pids`; None when there is no restriction.
    An empty list sees nothing, which `restrict_to_bundles` answers without running the subquery."""
    if target_pids is None:
        return None
    return (select(bundle_column)
            .join(NativeFinding, NativeFinding.id == finding_column)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeEnvironment.product_id.in_(target_pids))
            .distinct())


def restrict_to_bundles(query, bundle_id_column, subquery, target_pids):
    """`query` limited to the bundles of `subquery`; nothing at all for an empty `target_pids`; unchanged for None."""
    if target_pids is None:
        return query
    if not target_pids:
        return query.filter(false())
    return query.filter(bundle_id_column.in_(subquery))


def visible_links(readable, bundles, links_of, finding_id_of):
    """Set `visible_links` and `hidden_count` on each bundle: the links whose finding is in a readable Project.

    One query for the whole page. `readable` None (a role that reads every Project) keeps every link and runs none.
    """
    if readable is None:
        for bundle in bundles:
            links = list(links_of(bundle))
            bundle.visible_links = links
            bundle.hidden_count = 0
        return
    from utils.auth import resolve_findings_project_ids
    wanted = [finding_id_of(link) for bundle in bundles for link in links_of(bundle)]
    mapping = resolve_findings_project_ids(wanted, session=db.session)
    for bundle in bundles:
        links = list(links_of(bundle))
        kept = [link for link in links if mapping.get(finding_id_of(link)) in readable]
        bundle.visible_links = kept
        bundle.hidden_count = len(links) - len(kept)
