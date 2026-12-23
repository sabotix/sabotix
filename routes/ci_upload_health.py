"""CIH-01: the pages for CI upload health (internal plan CIH-01).

`/operations/uploads` lists, per Project x scanner, the last successful upload, the last attempt, the refusals of the
last 7 and 30 days, the warnings of the last 7 and a status (`services/ci_upload_health_service`). It shows other
projects' data across the installation, so it follows the grant family like `/components/search` and
`/reports/issues`: the rows are narrowed to `access_service.granted_project_scope` (None: all projects, [] nothing, a
list those projects), never the viewer baseline. K1 a: the people who fix a CI template are mostly the project owners,
so they see their own projects here; this is deliberately wider than `/metrics/operations` (staff only). Refusals
whose project could not be resolved belong to no project and are shown only to the unrestricted scope.

`/operations/uploads.csv` is the same rows as a file (same scope, same filters; refused beyond `CSV_MAX_ROWS` with a
413, so a cut-off file never passes for a whole one) and writes the `ci_upload_health_export` audit row.
`/project/<id>/uploads` is one project's table, for everyone who can view the project (like its other sub-pages), with
`?environment_id=` kept only when it is that project's own. The pages read; only the CSV writes (the audit row).
"""
import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, render_template, request
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from utils.audit import human_actor, log_action
from utils.auth import require_product_access
from utils.content_disposition import content_disposition
from utils.csv_safe import safe_cell

ci_upload_health_bp = Blueprint('ci_upload_health', __name__)


def _filters():
    # The Project is `product_id`; the old `project` is no longer read (ALIAS-CLEANUP-01).
    return (request.args.get('product_id', type=int), request.args.get('scanner', type=int),
            request.args.get('problems') == '1')


def _context(health):
    from services.upload_rejection_service import warning_label
    return dict(windows=health.REJECTION_WINDOW_DAYS, warning_window=health.WARNING_WINDOW_DAYS,
                import_window=health.IMPORT_WINDOW_DAYS, warning_label=warning_label)


@ci_upload_health_bp.route('/operations/uploads')
@login_required
def uploads():
    from services import ci_upload_health_service as health
    from services.access_service import granted_project_scope

    scope = granted_project_scope(current_user)
    all_rows = health.rows(db.session, project_ids=scope)
    projects, scanners = health.options(all_rows)
    project_id, scan_tool_id, only_problems = _filters()
    filtered = health.filter_rows(all_rows, project_id=project_id, scan_tool_id=scan_tool_id,
                                  only_problems=only_problems)
    counts = {status: sum(1 for r in all_rows if r['status'] == status) for status in health.STATUS_ORDER}
    # SELECTOR-STD-01 P9: the Projects with a row in the viewer's scope, from the rows already read (no statement of
    # its own, so no Product to group them by: a flat list, as before).
    from services.scope_options_service import options_from_rows
    return render_template('ci_upload_health/index.html',
                           page=health.paginate(filtered, request.args.get('page', type=int)),
                           projects=projects, project_options=options_from_rows('view', 'project', projects=projects),
                           scanners=scanners, project_id=project_id, scan_tool_id=scan_tool_id,
                           only_problems=only_problems, counts=counts, total_rows=len(all_rows),
                           unrestricted=scope is None, **_context(health))


@ci_upload_health_bp.route('/operations/uploads.csv')
@login_required
def uploads_csv():
    from services import ci_upload_health_service as health
    from services.access_service import granted_project_scope

    scope = granted_project_scope(current_user)
    project_id, scan_tool_id, only_problems = _filters()
    filtered = health.filter_rows(health.rows(db.session, project_ids=scope), project_id=project_id,
                                  scan_tool_id=scan_tool_id, only_problems=only_problems)
    if len(filtered) > health.CSV_MAX_ROWS:
        abort(413, description=gettext('The export would have more than %(max)s rows; narrow it with a project or '
                                       'scanner filter.', max=health.CSV_MAX_ROWS))
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer, lineterminator='\r\n')
    writer.writerow(health.CSV_COLUMNS)
    for record in health.csv_records(filtered):
        writer.writerow([safe_cell(value) for value in record])
    filters = ', '.join(f'{name}={value}' for name, value in
                        (('product_id', project_id), ('scanner', scan_tool_id), ('problems', 1 if only_problems else None))
                        if value) or 'none'
    log_action('ci_upload_health_export', target_type='upload_health', target_id=None,
               detail=f'Exported {len(filtered)} CI upload health rows (filters: {filters})',
               actor=human_actor(current_user))
    filename = f"ci_upload_health_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(buffer.getvalue(), mimetype='text/csv',
                    headers={'Content-Disposition': content_disposition(filename),
                             'X-Export-Rows': str(len(filtered))})


@ci_upload_health_bp.route('/project/<int:project_id>/uploads')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def project_uploads(project_id):
    from models.native import NativeEnvironment, NativeProject
    from routes.projects import _environment_in_project
    from services import ci_upload_health_service as health

    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    environment_id = _environment_in_project(project_id, request.args.get('environment_id', type=int))
    environments = (db.session.query(NativeEnvironment.id, NativeEnvironment.name)
                    .filter(NativeEnvironment.product_id == project_id).order_by(NativeEnvironment.name).all())
    rows = health.rows(db.session, project_ids=[project_id], environment_id=environment_id)
    from services.scope_options_service import options_from_rows
    environment_pairs = [(e.id, e.name) for e in environments]
    return render_template('ci_upload_health/project.html', project_id=project_id, project_name=project.name,
                           environment_id=environment_id, environments=environment_pairs,
                           environment_options=options_from_rows('read', 'environment', environments=environment_pairs,
                                                                 project_id=project_id),
                           rows=rows, **_context(health))
