"""DAST-06: delete one scan (an upload, its imports and the findings first reported in it) from a Project.

`GET /project/<id>/scans/<test_id>/delete` is the preview (what goes, what the stream shows afterwards, which
issue links and acceptances are named); `POST` is the confirmed delete. Who may: `ActionCapabilityService.
can_project_delete_scan` (admin, sec_admin, the Project's maintainer and owner; the Environment delete's rule). The
work, its refusals and its audit row are `services/scan_deletion_service.py`; this module is the thin edge. A scan
that is not this Project's, or is not an upload (a DAST-02 move's twin, the manual assessment), answers 404.
"""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from utils.audit import human_actor
from utils.auth import require_product_access
from utils.errors import internal_error_flash

scan_deletion_bp = Blueprint('scan_deletion', __name__)


def _allowed_scan(project_id, test_id):
    """The scan, after the capability and scope checks; aborts 403 / 404 otherwise."""
    from services.action_capability_service import ActionCapabilityService
    from services.scan_deletion_service import load_scan

    if not ActionCapabilityService.can_project_delete_scan(db.session, current_user, project_id):
        abort(403)
    test = load_scan(db.session, project_id, test_id)
    if test is None:
        abort(404)
    return test


@scan_deletion_bp.route('/project/<int:project_id>/scans/<int:test_id>/delete', methods=['GET'])
@login_required
@require_product_access('maintainer', resource='product_via_project_kwarg')
def preview(project_id, test_id):
    from services.scan_deletion_service import preview as build_preview

    test = _allowed_scan(project_id, test_id)
    return render_template('scan_deletion/confirm.html', p=build_preview(db.session, test))


@scan_deletion_bp.route('/project/<int:project_id>/scans/<int:test_id>/delete', methods=['POST'])
@login_required
@require_product_access('maintainer', resource='product_via_project_kwarg')
def delete(project_id, test_id):
    from services.scan_deletion_service import ScanDeletionRefused, delete_scan

    test = _allowed_scan(project_id, test_id)
    back = redirect(url_for('scan_deletion.preview', project_id=project_id, test_id=test_id))
    try:
        done = delete_scan(db.session, test, actor=human_actor(current_user),
                           confirmed=request.form.get('confirm') == '1',
                           confirmed_linked=request.form.get('confirm_linked') == '1',
                           expected_findings=request.form.get('expected_findings', type=int))
    except ScanDeletionRefused as refusal:
        db.session.rollback()
        flash({
            'confirm': gettext('Tick the box to confirm that this scan and its findings are deleted.'),
            'confirm_linked': gettext('This scan has findings with an open issue or a risk acceptance in force. '
                                      'Tick the second box to confirm that their links and acceptances are removed.'),
            'changed': gettext('The scan changed since you opened this page. Check the numbers below, '
                               'then confirm again.'),
        }[refusal.code], 'warning')
        return back
    except Exception as exc:
        db.session.rollback()
        internal_error_flash('SCAN_DELETE', exc, gettext('The scan could not be deleted; nothing was changed.'))
        return back
    flash(gettext('Scan #%(id)s was deleted: %(findings)s findings and %(imports)s imports.',
                  id=done.test_id, findings=done.findings_total, imports=done.imports), 'success')
    return redirect(url_for('projects.project_page', project_id=project_id))
