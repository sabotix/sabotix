from flask import Blueprint, request, redirect, url_for, flash, current_app, abort
from flask_babel import gettext
from flask_login import login_required, current_user
from utils.audit import log_action
from utils.auth import require_product_access
import logging

notes_bp = Blueprint('notes', __name__)
logger = logging.getLogger(__name__)

def _is_note_owner_or_admin(findings_service, note_id, finding_id=None):
    """Check if the current user is the note author or an admin, and verify finding association."""
    note = findings_service.get_note_by_id(note_id)
    if not note:
        return False
    if finding_id is not None and getattr(note, 'finding_id', None) != finding_id:
        return False
    if current_user.role == 'admin':
        return True
    # Resolve current user's author ID and compare with note author
    author_id = findings_service.get_user_id_by_email(current_user.email)
    if not author_id:
        return False
    if hasattr(note, 'author_id') and note.author_id == author_id:
        return True
    return False

def _finding_exists(finding_id):
    from models import db
    from models.native import NativeFinding
    return db.session.get(NativeFinding, finding_id) is not None


# BUG-05: the note routes ask the finding page's own rule (`require_product_access('viewer', resource='finding')`),
# and `ActionCapabilityService.can_finding_add_note` shows the form by the same rule. A finding that does not exist is a
# 404 for admins; for everyone else the decorator already answers as the finding page does, without saying whether
# the id exists.
@notes_bp.route('/finding/<int:finding_id>/note', methods=['POST'])
@login_required
@require_product_access('viewer', resource='finding')
def add_finding_note_route(finding_id):
    if not _finding_exists(finding_id):
        abort(404)
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    entry = request.form.get('note')
    if entry and entry.strip():
        # LOGIN-07-F3: the author's own n_app_user row, created when missing. `get_user_id_by_email` answered 1 for a
        # person without one, and the note became user 1's; a row that cannot be resolved writes no note.
        user_uid = findings_service.resolve_auth_user_id(current_user.email, display_name=current_user.name)
        success = user_uid is not None and findings_service.add_finding_note(finding_id, entry, user_uid)
        if not success:
            flash(gettext("Database error: Could not add note. Check permissions."), "danger")
        else:
            flash(gettext("Note added successfully."), "success")
            log_action('note_add', target_type='finding', target_id=finding_id,
                       detail=f"Added note to finding #{finding_id}")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))

@notes_bp.route('/finding/<int:finding_id>/note/<int:note_id>/edit', methods=['GET', 'POST'])
@login_required
@require_product_access('viewer', resource='finding')
def edit_finding_note_route(finding_id, note_id):
    if request.method == 'GET':
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
        
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    
    # Authorization: only note author or admin can edit
    if not _is_note_owner_or_admin(findings_service, note_id, finding_id=finding_id):
        logger.warning(f"Unauthorized note edit attempt by {current_user.email} on note {note_id}")
        flash(gettext("You do not have permission to edit this note."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
    
    entry = request.form.get('note')
    if entry and entry.strip():
        success = findings_service.update_finding_note(note_id, entry)
        if not success:
            flash(gettext("Database error: Could not update note."), "danger")
        else:
            flash(gettext("Note updated successfully."), "success")
            log_action('note_edit', target_type='finding', target_id=finding_id,
                       detail=f"Edited note #{note_id} on finding #{finding_id}")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))

@notes_bp.route('/finding/<int:finding_id>/note/<int:note_id>/delete', methods=['GET', 'POST'])
@login_required
@require_product_access('viewer', resource='finding')
def delete_finding_note_route(finding_id, note_id):
    if request.method == 'GET':
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
        
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    
    # Authorization: only note author or admin can delete
    if not _is_note_owner_or_admin(findings_service, note_id, finding_id=finding_id):
        logger.warning(f"Unauthorized note delete attempt by {current_user.email} on note {note_id}")
        flash(gettext("You do not have permission to delete this note."), "danger")
        return redirect(url_for('projects.finding_details', finding_id=finding_id))
    
    success = findings_service.delete_finding_note(finding_id, note_id)
    if not success:
        flash(gettext("Database error: Permission denied to delete note."), "danger")
    else:
        flash(gettext("Note deleted successfully."), "success")
        log_action('note_delete', target_type='finding', target_id=finding_id,
                   detail=f"Deleted note #{note_id} from finding #{finding_id}")
    return redirect(url_for('projects.finding_details', finding_id=finding_id))
