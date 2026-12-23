"""The approved issue targets card (ISSUE-AUTOBIND-01 part D): Settings > Connected features > Automatic issues.

Administrators and the security team write the list a Project's owner chooses an issue target from (the other choices an
owner has are the Project's own repository and "use the default"; see `services/issue_target_approval_service.py` for
the whole rule). Everyone else, a Project's owner included, gets 403 here: approving a target is the decision that lets
a project's findings go to another board, so it stays with the people who set the defaults.

Three POST routes, plain forms (no script): **Validate** reads the tracker and says so, nothing stored; **Approve**
validates first (a definite refusal blocks, anything else is approved with a note of the doubt) and writes the entry and
its audit row in one transaction; **Remove** deletes the entry and its audit row in one transaction and changes no
binding (plan 6.4). Each answers with a flash and a redirect to the card.
"""
import logging

from flask import Blueprint, abort, flash, redirect, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from services import issue_binding_service as bindings
from services import issue_target_approval_service as approvals
from utils.audit import human_actor
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

issue_target_approvals_bp = Blueprint('issue_target_approvals', __name__, url_prefix='/config/issue-target-approvals')

ANCHOR = 'approved-targets'


def _refuse_unless_writer():
    if not approvals.may_write(current_user):
        abort(403)


def _back():
    return redirect(url_for('config.connected_features', _anchor=ANCHOR))


def _reason(validation):
    text = str(bindings.REASON_TEXT.get(validation.reason, bindings.REASON_TEXT['unknown']))
    if validation.reference:
        text = gettext('%(text)s (reference %(reference)s)', text=text, reference=validation.reference)
    return text


def _form():
    return (request.form.get('approval_connection_id') or '').strip(), (request.form.get('approval_target_ref') or '').strip()


@issue_target_approvals_bp.route('', methods=['POST'])
@login_required
def add():
    """Approve a target: validated first, written with its audit row."""
    _refuse_unless_writer()
    connection_id, ref = _form()
    try:
        entry, validation = approvals.add(connection_id, ref, request.form.get('approval_note'),
                                          actor=human_actor(current_user))
    except bindings.BindingInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except bindings.BindingRefused as exc:
        db.session.rollback()
        flash(gettext('Not approved: %(reason)s', reason=_reason(exc.validation)), 'danger')
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_TARGET_APPROVAL_ADD', exc)
        flash(gettext('The target could not be approved (reference %(reference)s).', reference=reference), 'danger')
    else:
        if validation.ok:
            flash(gettext('Target approved: project owners can now choose it.'), 'success')
        else:
            flash(gettext('Target approved, but it could not be fully validated: %(reason)s',
                          reason=_reason(validation)), 'warning')
    return _back()


@issue_target_approvals_bp.route('/validate', methods=['POST'])
@login_required
def validate():
    """Validate: ask the tracker about the target in the form. Nothing is stored and no audit row is written."""
    _refuse_unless_writer()
    connection_id, ref = _form()
    try:
        connection = bindings.saved_connection(connection_id)
        ref = bindings.clean_target_ref(connection.provider, ref)
        validation = bindings.validate_target(connection, ref)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_TARGET_APPROVAL_VALIDATE', exc)
        flash(gettext('The target could not be validated (reference %(reference)s).', reference=reference), 'danger')
    else:
        if validation.ok:
            flash(gettext('The target exists and takes issues.'), 'success')
        else:
            flash(_reason(validation), 'danger' if validation.blocking else 'warning')
    return _back()


@issue_target_approvals_bp.route('/<int:approval_id>/delete', methods=['POST'])
@login_required
def delete(approval_id):
    """Remove an entry. Bindings that name the target keep working; it is marked "Not on the approved list"."""
    _refuse_unless_writer()
    try:
        removed = approvals.remove(approval_id, actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_TARGET_APPROVAL_DELETE', exc)
        flash(gettext('The target could not be removed (reference %(reference)s).', reference=reference), 'danger')
    else:
        if removed:
            flash(gettext('Target removed from the approved list. Projects that use it keep it.'), 'success')
        else:
            flash(gettext('That target is not on the approved list.'), 'warning')
    return _back()


def approved_card(user):
    """The card's context for Settings > Connected features, or None for a reader who does not write the list (the
    card is not drawn for them): the entries with who uses each, and the connections an entry can be made on."""
    if not approvals.may_write(user):
        return None
    used = approvals.usage()
    rows = []
    for entry in approvals.approvals():
        rows.append({'entry': entry, 'used': used.get((entry.connection_id, bindings._norm(entry.target_ref)),
                                                      {'projects': 0, 'products': 0, 'installation': False})})
    choices = bindings.connection_choices()
    return {'rows': rows, 'choices': [c for c, selectable in choices if selectable],
            'ref_labels': {c.provider: str(bindings.ref_label(c.provider)) for c, _s in choices}}
