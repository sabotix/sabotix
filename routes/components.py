"""INV-01: the component inventory pages (internal plan INV-01).

Part 1: `/project/<id>/components`, the packages one project's environments list (`n_scan_component`), with the
environment scope the project page uses (`?environment_id=`). Access is the project page's: a viewer of the project
(`require_product_access`), an Environment id from the query string is kept only when it belongs to that project
(R12D-05, `routes/projects._environment_in_project`).

Part 2: the installation-wide pages. `/components/search` (where is this package installed), `/components/coverage`
(environments that should have an inventory and have none) and `/components/export.csv` (the search result as a file).
They list other projects' data across the installation, so they are the grant family, like `/reports/issues`: the rows
are narrowed to `access_service.granted_project_scope` (None: all, []: nothing, a list: those projects), and the
baseline "everyone is viewer" does not apply.

INV-04: without a search, `/components/search` opens with an overview of the same scope (tiles, one row per package,
`component_inventory_service.overview`), filtered by `eco`, `product_type_id`, `product_id` and `open`.

INV-02: `/project/<id>/environments/<env_id>/sbom.cdx.json`, one environment's CycloneDX 1.6 document (SBOM, with its
VEX statements unless `?vex=0`). A full dependency list maps the attack surface, so it asks for a `developer` grant on
the project (or admin / sec_admin), not the viewer baseline; the download is audited as `sbom_export`.

INV-05: `/project/<id>/environments/<env_id>/streams/<test_id>/sbom.cdx.json`, the same document for one scan stream
(scanner, title, service) of that environment; `test_id` is the stream's current list test (the menu's link) or any
test of the stream. The same access, the same audit action (`detail` names the stream).
"""
import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, jsonify, render_template, request
from flask_babel import gettext
from flask_login import current_user, login_required
from sqlalchemy.orm import joinedload

from models import db
from utils.auth import require_product_access
from utils.content_disposition import content_disposition

components_bp = Blueprint('components', __name__)

#: The CSV's header row. English and fixed: a file is read by other tools.
CSV_COLUMNS = ('Project', 'Environment', 'Ecosystem', 'Package', 'Version', 'Scanners', 'Last seen')
CSV_VERSION_COLUMN = 'Version in range'


@components_bp.route('/project/<int:project_id>/components')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def project_components(project_id):
    from models.native import NativeProject
    from routes.projects import _environment_in_project
    from services.component_inventory_service import ecosystem_choosable, environment_components
    from services.cyclonedx_export_service import stream_label
    from services.project_policy_service import ProjectPolicyService

    # The portfolio rides along in the same statement (the breadcrumb names it).
    project = _visible_project(project_id)
    environment_id = _environment_in_project(project_id, request.args.get('environment_id', type=int))
    # INV-06: `?eco=` narrows the table to one ecosystem (a language, `jdk` or an OS key such as `amazon:2023`); a value
    # that does not read is dropped.
    data = environment_components(db.session, project_id, environment_id=environment_id,
                                  page=request.args.get('page', type=int),
                                  ecosystem=ecosystem_choosable((request.args.get('eco') or '').strip()))
    selected = next((name for i, name in data['environments'] if i == environment_id), None)
    from services.scope_options_service import options_from_rows
    return render_template('components/project.html', project=project, portfolio=project.product, data=data,
                           environment_id=environment_id, selected_environment=selected,
                           environment_options=options_from_rows('read', 'environment', environments=data['environments'],
                                                                 project_id=project_id),
                           can_export_sbom=_may_export_sbom(project_id), stream_label=stream_label)


def _visible_project(project_id):
    """The project with its portfolio, or 404 when it does not exist or the exclusion policy hides it (the project
    page's own rule)."""
    from models.native import NativeProject
    from services.project_policy_service import ProjectPolicyService
    project = (db.session.query(NativeProject).options(joinedload(NativeProject.product))
               .filter(NativeProject.id == project_id).first())
    if project is None or ProjectPolicyService.evaluate_project(project).is_excluded:
        abort(404)
    return project


def _may_export_sbom(project_id):
    """Whether the signed-in user may download this project's SBOM: admin, sec_admin, or a grant of `developer` or
    higher (`project_scope_at_level`, which agrees with `require_product_access('developer', ...)` on every project)."""
    from services.access_service import project_scope_at_level
    scope = project_scope_at_level(current_user, 'developer')
    return scope is None or project_id in scope


# -- INV-02: the SBOM / VEX download -------------------------------------------------------------------------------------

@components_bp.route('/project/<int:project_id>/environments/<int:env_id>/sbom.cdx.json')
@login_required
@require_product_access('developer', resource='product_via_project_kwarg')
def environment_sbom(project_id, env_id):
    """One environment's CycloneDX 1.6 document. `?vex=0` leaves the `vulnerabilities` (VEX) section out. A refusal is
    JSON with a fixed reason (404 for an environment the project does not own, 413 for one too large to export whole);
    the audit row is committed before a byte is sent."""
    return _sbom_response(project_id, env_id)


@components_bp.route('/project/<int:project_id>/environments/<int:env_id>/streams/<int:test_id>/sbom.cdx.json')
@login_required
@require_product_access('developer', resource='product_via_project_kwarg')
def stream_sbom(project_id, env_id, test_id):
    """One scan stream's CycloneDX 1.6 document (INV-05): the stream of `test_id`, a test of this environment (404
    otherwise, and 404 for a stream with no list: an empty document is never handed out). Same `?vex=0`, access, audit
    and refusals as `environment_sbom`."""
    return _sbom_response(project_id, env_id, stream_test_id=test_id)


def _sbom_response(project_id, env_id, stream_test_id=None):
    from services.cyclonedx_export_service import ExportError, export_response
    from utils.audit import human_actor, log_action
    _visible_project(project_id)
    include_vex = request.args.get('vex', '1').strip().lower() not in ('0', 'false', 'no', 'off')
    try:
        result = export_response(env_id, include_vex=include_vex, project_id=project_id, session=db.session,
                                 stream_test_id=stream_test_id)
    except ExportError as refusal:
        return jsonify({'error': 'too_large' if refusal.status == 413 else 'not_found',
                        'detail': refusal.message}), refusal.status
    log_action('sbom_export', 'environment', env_id, detail=result.audit_detail, session=db.session, commit=False,
               actor=human_actor(current_user))
    db.session.commit()
    return Response(result.body, content_type=result.content_type, headers={
        'Content-Disposition': content_disposition(result.filename),
        'Content-Length': str(len(result.body)),
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
    })


# -- INV-01 part 2: search, coverage gap, CSV ----------------------------------------------------------------------------

def _scope():
    """`granted_project_scope` for the signed-in user: None every project, a list those, [] none. Never collapsed."""
    from services.access_service import granted_project_scope
    return granted_project_scope(current_user)


def _search_args():
    return (request.args.get('q', ''), request.args.get('ecosystem', ''), request.args.get('version', ''))


@components_bp.route('/components/search')
@login_required
def component_search():
    """Where a package is installed across the installation, in the projects the viewer holds a grant on. Without a
    search the page is the overview (INV-04: tiles and one row per package, `_overview_context`). An empty result says
    how many environments have no inventory: there a package's absence cannot be read, so the page never claims "not
    installed"."""
    from services.component_inventory_service import (SearchError, coverage_gap, ecosystems, read_query, search)
    name, ecosystem, version = _search_args()
    scope = _scope()
    context = {'q': name.strip(), 'ecosystem': ecosystem.strip(), 'version': version.strip(),
               'ecosystems': ecosystems(), 'result': None, 'error': None, 'gap_count': None, 'searched': False,
               'overview': None}
    status = 200
    if name.strip() or ecosystem.strip() or version.strip():
        context['searched'] = True
        # INV-06: the OS keys the viewer's lists hold join the choices (one SELECT DISTINCT; the overview takes them
        # from its tiles instead, `search.html`).
        context['ecosystems'] = ecosystems(db.session, scope)
        try:
            name, eco, spec = read_query(name, ecosystem, version)
        except SearchError as refusal:
            context['error'] = {'field': refusal.field, 'message': refusal.message}
            status = 400
        else:
            result = search(db.session, name=name, ecosystem=eco, version_spec=spec, project_ids=scope,
                            page=request.args.get('page', type=int))
            context['result'] = result
            context['ecosystem'] = eco or ''
            context['version'] = spec or ''
            if not result['rows']:
                context['gap_count'] = len(coverage_gap(db.session, scope))
    else:
        context.update(_overview_context(scope))
    return render_template('components/search.html', **context), status


def _overview_filters():
    """The overview's filters from the query string (INV-04): an ecosystem the inventory holds, a Product id, a Project
    id and "only with open findings". A value that does not read is dropped (the overview then shows more, never
    another scope: the viewer's scope is applied by the service whatever the ids say)."""
    from services.component_inventory_service import ecosystem_choosable
    return {'ecosystem': ecosystem_choosable((request.args.get('eco') or '').strip()),
            'product_type_id': request.args.get('product_type_id', type=int),
            'project_id': request.args.get('product_id', type=int),
            'open_only': (request.args.get('open') or '').strip().lower() in ('1', 'true', 'yes', 'on')}


def _overview_context(scope):
    """The overview the page opens with when nothing is searched (INV-04)."""
    from services.component_inventory_service import OVERVIEW_VERSIONS_SHOWN, overview
    filters = _overview_filters()
    data = overview(db.session, project_ids=scope, page=request.args.get('page', type=int), **filters)
    params = {'eco': filters['ecosystem'], 'product_type_id': filters['product_type_id'],
              'product_id': filters['project_id'], 'open': '1' if filters['open_only'] else None}
    from services.advisory_ecosystems import is_os_ecosystem
    from services.component_inventory_service import ecosystems
    # INV-06: the search box offers the OS keys the tiles already counted (no statement of its own).
    choices = ecosystems() + sorted(eco for eco, _count in data['tiles']['ecosystems'] if is_os_ecosystem(eco))
    # SELECTOR-STD-01 P9: the filter offers the Projects (and their Products) the overview holds an inventory for, from
    # the rows it already read; the scope was applied by the service, whatever the ids say.
    from services.scope_options_service import options_from_rows
    scope_options = options_from_rows('view', 'project', projects=data['project_rows'])
    return {'ecosystems': choices, 'overview': data, 'overview_filters': filters, 'overview_params': params,
            'overview_scope_options': scope_options,
            'overview_filtered': any(value for value in params.values()),
            'versions_shown': OVERVIEW_VERSIONS_SHOWN}


@components_bp.route('/components/coverage')
@login_required
def component_coverage():
    """The environments with a scan of a package-listing scanner in the last 30 days and no current list (K4 a; a list
    of a stream that stopped uploading is stale, INV-07, and does not count)."""
    from services.component_inventory_service import COVERAGE_WINDOW_DAYS, coverage_gap
    from services.scan_stream_service import DEFAULT_STALE_DAYS
    rows = coverage_gap(db.session, _scope())
    return render_template('components/coverage.html', rows=rows, window_days=COVERAGE_WINDOW_DAYS,
                           stale_days=DEFAULT_STALE_DAYS)


@components_bp.route('/components/export.csv')
@login_required
def component_export():
    """The search result as a CSV: the same inputs, scope and rows as `/components/search`. Refused whole above
    `EXPORT_MAX_ROWS` (413): a cut-off inventory export would pass for a complete one. Audited as
    `component_search_export`, committed before a byte is sent."""
    from services.component_inventory_service import (EXPORT_MAX_ROWS, SearchError, SearchTooLarge, export_rows,
                                                      read_query)
    from utils.audit import human_actor, log_action
    from utils.csv_safe import safe_cell
    name, ecosystem, version = _search_args()
    scope = _scope()
    try:
        name, eco, spec = read_query(name, ecosystem, version)
    except SearchError as refusal:
        return jsonify({'error': 'invalid', 'field': refusal.field, 'detail': refusal.message}), 400
    try:
        rows = export_rows(db.session, name=name, ecosystem=eco, version_spec=spec, project_ids=scope)
    except SearchTooLarge:
        return jsonify({'error': 'too_large', 'limit': EXPORT_MAX_ROWS,
                        'detail': gettext('This result has more than %(limit)s rows. Narrow the search (an ecosystem, a longer name or a version range) and export again.', limit=EXPORT_MAX_ROWS)}), 413

    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator='\r\n')
    header = list(CSV_COLUMNS) + ([CSV_VERSION_COLUMN] if spec else [])
    writer.writerow(header)
    for row in rows:
        line = [safe_cell(row['project']), safe_cell(row['environment']), safe_cell(row['ecosystem']),
                safe_cell(row['name']), safe_cell(row['version']), safe_cell('; '.join(row['scanners'])),
                row['scan_date'].isoformat() if row['scan_date'] else '']
        if spec:
            line.append('yes' if row['readable'] else 'unreadable')
        writer.writerow(line)
    payload = buffer.getvalue().encode('utf-8')

    criteria = f'name={name}' + (f', ecosystem={eco}' if eco else '') + (f', range={spec}' if spec else '')
    reach = 'all projects' if scope is None else f'{len(scope)} projects'
    log_action('component_search_export', 'component_search', None,
               detail=f'{criteria}; {len(rows)} rows; scope: {reach}', session=db.session, commit=False,
               actor=human_actor(current_user))
    db.session.commit()
    filename = f'components-{datetime.now(timezone.utc).strftime("%Y%m%d")}.csv'
    return Response(payload, content_type='text/csv; charset=utf-8', headers={
        'Content-Disposition': content_disposition(filename),
        'Content-Length': str(len(payload)),
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
    })
