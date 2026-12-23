"""LIC-01 part 1: the open-source licence policy configuration page (allow / review / deny per licence).

Plan: internal plan LIC-01. Thin: the reads and the writes are
`services/oss_licence_policy_service.py`'s (which checks the role again and commits each change with its audit row).
NOT the product licence (PROD-05, `licence_*`): every name here is `oss_licence_`.

- `GET /config/oss-licence-policy` the list and the add form; `POST` the same address adds a row, or changes the row
  named by the form's `entry_id`; `POST /config/oss-licence-policy/<id>/delete` deletes one.

Who: staff (admin, sec_admin) only; anyone else is refused with 403, reads included. A refusal written for the person
is an `AdminInputError` shown as it is; any other failure is a fixed message with a reference
(`utils.errors.internal_error_flash`).

Part 2 (read only, the verdict is a view: no finding changes status, severity or SLA):
- `GET /project/<id>/licences` the packages of one project under each licence, with the policy's verdict (deny first).
  Access is the project page's: a viewer of the project (`require_product_access`), an Environment id from the query
  string is kept only when it belongs to that project, a project the exclusion policy hides is a 404.
- `GET /oss-licence-policy/packages` and `.csv` the packages under a deny or review licence across the installation.
  They list other projects' data, so they are the grant family (`access_service.granted_project_scope`: None every
  project, [] none), never the viewer baseline. A result above `EXPORT_MAX_ROWS` is refused whole (413), and the CSV is
  audited (`oss_licence_packages_export`) before a byte is sent.
"""
import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from utils.auth import require_product_access
from utils.content_disposition import content_disposition
from utils.errors import AdminInputError

#: The CSV's header row. English and fixed: a file is read by other tools.
CSV_COLUMNS = ('Project', 'Environment', 'Package', 'Version', 'Licence', 'Trivy category', 'Verdict', 'Policy note',
               'Scanner', 'Last seen')

oss_licence_policy_bp = Blueprint('oss_licence_policy', __name__)


def _require_staff():
    from utils.roles import STAFF_ROLES, role_of
    if role_of(current_user) not in STAFF_ROLES:
        abort(403)


def _page(*, draft=None, error=None, status=200):
    from services import oss_licence_policy_service as svc
    return render_template(
        'oss_licence_policy/config.html', entries=svc.list_entries(db.session), verdicts=svc.VERDICTS,
        licence_id_max=svc.LICENCE_ID_MAX, note_max=svc.NOTE_MAX,
        draft=draft or {'licence_id': '', 'verdict': '', 'note': ''}, error=error), status


@oss_licence_policy_bp.route('/config/oss-licence-policy', methods=['GET', 'POST'])
@login_required
def config():
    from services import oss_licence_policy_service as svc
    _require_staff()
    if request.method == 'GET':
        return _page()
    form = request.form
    draft = {'licence_id': form.get('licence_id', ''), 'verdict': form.get('verdict', ''), 'note': form.get('note', '')}
    raw_id = (form.get('entry_id') or '').strip()
    entry_id = None
    if raw_id:
        if not raw_id.isascii() or not raw_id.isdigit() or len(raw_id) > 9:
            abort(400)
        entry_id = int(raw_id)
    try:
        row = svc.set_entry(db.session, current_user, entry_id=entry_id, **draft)
    except AdminInputError as exc:
        db.session.rollback()
        return _page(draft=draft if entry_id is None else None, error=exc.user_message(), status=400)
    except LookupError:
        db.session.rollback()
        abort(404)
    except Exception as exc:  # noqa: BLE001 -- the text of an unexpected error never reaches the page (SEC-07)
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('oss_licence_policy_set', exc, gettext('The licence policy row could not be saved.'))
        return _page(draft=draft if entry_id is None else None, status=500)
    from services.locale_service import enum_label
    flash(gettext('%(id)s is saved as %(verdict)s.', id=row.licence_id,
                  verdict=enum_label(row.verdict, 'oss_licence_verdict')), 'success')
    return redirect(url_for('oss_licence_policy.config'))


@oss_licence_policy_bp.route('/config/oss-licence-policy/<int:entry_id>/delete', methods=['POST'])
@login_required
def delete(entry_id):
    from services import oss_licence_policy_service as svc
    _require_staff()
    try:
        svc.delete_entry(db.session, current_user, entry_id)
    except LookupError:
        db.session.rollback()
        abort(404)
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        from utils.errors import internal_error_flash
        internal_error_flash('oss_licence_policy_delete', exc, gettext('The licence policy row could not be deleted.'))
        return _page(status=500)
    flash(gettext('The licence policy row was deleted.'), 'success')
    return redirect(url_for('oss_licence_policy.config'))


# -- part 2: the views ---------------------------------------------------------------------------------------------------

def _is_staff():
    from utils.roles import STAFF_ROLES, role_of
    return role_of(current_user) in STAFF_ROLES


@oss_licence_policy_bp.route('/project/<int:project_id>/licences')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def project_licences(project_id):
    """The packages of one project under each licence and the policy's verdict on it. An empty policy says so (and the
    rows carry no verdict); a scope with no licence finding says so too, since nothing here tells "no licence scan ran"
    from "no package matched"."""
    from routes.components import _visible_project
    from routes.projects import _environment_in_project
    from services import oss_licence_policy_service as svc
    from services.component_inventory_service import project_environments
    project = _visible_project(project_id)
    environment_id = _environment_in_project(project_id, request.args.get('environment_id', type=int))
    environments = project_environments(db.session, project_id)
    status = 200
    try:
        data = svc.project_licences(db.session, project_id, environment_id=environment_id,
                                    page=request.args.get('page', 1, type=int))
    except svc.TooLarge:
        data, status = None, 413
    selected = next((name for i, name in environments if i == environment_id), None)
    from services.scope_options_service import options_from_rows
    return render_template('oss_licence_policy/project.html', project=project, portfolio=project.product, data=data,
                           environments=environments, environment_id=environment_id, selected_environment=selected,
                           environment_options=options_from_rows('read', 'environment', environments=environments,
                                                                 project_id=project_id),
                           too_large_limit=svc.EXPORT_MAX_ROWS, can_manage_policy=_is_staff()), status


def _verdicts_arg():
    """The verdicts the `verdict` query value names: both of deny and review when absent, one when it says so; any
    other value is a 400 (a filter that silently listed everything would read as a clean answer)."""
    from services import oss_licence_policy_service as svc
    value = (request.args.get('verdict') or '').strip().lower()
    if not value:
        return svc.ATTENTION, ''
    if value not in svc.ATTENTION:
        abort(400)
    return (value,), value


def _scope():
    """`granted_project_scope` for the signed-in user: None every project, a list those, [] none. Never collapsed."""
    from services.access_service import granted_project_scope
    return granted_project_scope(current_user)


@oss_licence_policy_bp.route('/oss-licence-policy/packages')
@login_required
def packages():
    """Packages under a deny or review licence across the projects the viewer holds a grant on (`?verdict=deny` or
    `review` narrows it). With no policy the page says that and lists nothing."""
    from services import oss_licence_policy_service as svc
    verdicts, verdict = _verdicts_arg()
    status = 200
    try:
        data = svc.denied_packages(db.session, _scope(), verdicts=verdicts,
                                   page=request.args.get('page', 1, type=int))
    except svc.TooLarge:
        data, status = None, 413
    return render_template('oss_licence_policy/packages.html', data=data, verdict=verdict,
                           too_large_limit=svc.EXPORT_MAX_ROWS, can_manage_policy=_is_staff()), status


@oss_licence_policy_bp.route('/oss-licence-policy/packages.csv')
@login_required
def packages_csv():
    """The list above as a file: the same verdicts, scope and rows. Refused whole above `EXPORT_MAX_ROWS` (413): a
    cut-off export would pass for a complete one. Audited, committed before a byte is sent."""
    from services import oss_licence_policy_service as svc
    from utils.audit import human_actor, log_action
    from utils.csv_safe import safe_cell
    verdicts, verdict = _verdicts_arg()
    scope = _scope()
    try:
        rows = svc.export_rows(db.session, scope, verdicts=verdicts)
    except svc.TooLarge:
        return jsonify({'error': 'too_large', 'limit': svc.EXPORT_MAX_ROWS,
                        'detail': gettext('This list has more than %(limit)s rows, so it is not exported.',
                                          limit=svc.EXPORT_MAX_ROWS)}), 413
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator='\r\n')
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        writer.writerow([safe_cell(row['project']), safe_cell(row['environment']), safe_cell(row['package']),
                         safe_cell(row['version']), safe_cell(row['licence']), safe_cell(row['category']),
                         safe_cell(row['verdict']), safe_cell(row['note']), safe_cell(row['scanner']),
                         row['scan_date'].isoformat() if row['scan_date'] else ''])
    payload = buffer.getvalue().encode('utf-8')
    reach = 'all projects' if scope is None else f'{len(scope)} projects'
    log_action(svc.ACTION_EXPORT, svc.TARGET_TYPE, None,
               detail=f'verdict={verdict or "deny,review"}; {len(rows)} rows; scope: {reach}', session=db.session,
               commit=False, actor=human_actor(current_user))
    db.session.commit()
    filename = f'oss-licence-packages-{datetime.now(timezone.utc).strftime("%Y%m%d")}.csv'
    return Response(payload, content_type='text/csv; charset=utf-8', headers={
        'Content-Disposition': content_disposition(filename),
        'Content-Length': str(len(payload)),
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
    })
