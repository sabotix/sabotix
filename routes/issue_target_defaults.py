"""The default issue target cards (ISSUE-AUTOBIND-01 part C, owner Q2 a): a Product's default and the installation's.

A Project that has no target of its own sends its issues to the default of its Product, else to the installation's,
else to the target its repository address gives (`services/issue_target_service.py`, the resolution). The defaults are
rows of `n_issue_tracker_binding` with `scope_type` `product` and `installation` (migration 260), so they carry
everything a Project's binding does: the connection, the target, the provider fields. Only administrators and the
security team write them (`issue_binding_service.DEFAULT_ROLES`): one default routes the details of every Project it
covers to one board, the weight of approving a target. Everyone else, a Project's owner included, gets 403.

Two cards, one save path:
- the installation default, on Settings › Connected features (`/config/issue-target-default/installation`);
- a Product's default, in the Product page's Settings window (`/config/issue-target-default/product/<id>`).

Both draw the same fields as the Project Settings section (`projects/_issue_binding_fields.html`), posted to a hidden
`#issueBindingForm` through the HTML `form` attribute, and `initIssueBindingSection` (static/js/secops.js) sends the
buttons with `fetch` and puts the card the server renders back in place; without script the routes answer with a flash
and a redirect. Saving is `issue_binding_service.save_binding(..., scope=)`: the target is validated first, a definite
refusal blocks, anything else saves with a warning, and the audit row commits with the change. A default has no Workflow
block (a Project that needs its own close path chooses its own target); Remove deletes the row, so the Projects it
covered fall back to the next layer. Linked issues never move (they name their connection).
"""
import logging

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required
from sqlalchemy import or_, select

from models import db
from routes.issue_bindings import (_ado_rows, _form_values, _jira_rows, _validation_message, _wants_json)
from services import issue_binding_service as bindings
from utils.audit import human_actor
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

issue_target_defaults_bp = Blueprint('issue_target_defaults', __name__, url_prefix='/config/issue-target-default')

CARD_TEMPLATE = 'issue_target_defaults/_card.html'
ANCHOR = 'issue-target-default'
#: How many Projects the card names before "and N more".
NAMED_PROJECTS = 5


def _refuse_unless_staff():
    """The 403 for anyone who does not write defaults (a Project's owner, a maintainer, a developer); None for those
    who do. JSON for the script, the plain 403 page otherwise."""
    if bindings.may_set_default(current_user):
        return None
    if _wants_json():
        return jsonify({'ok': False, 'message': gettext('Only administrators and the security team can change a '
                                                        'default issue target.')}), 403
    abort(403)


def _product_or_404(product_id):
    from models.native import NativeProduct
    product = db.session.get(NativeProduct, product_id)
    if product is None:
        abort(404)
    return product


def _urls(scope, product_id):
    if scope == bindings.SCOPE_PRODUCT:
        return {'save': url_for('issue_target_defaults.save_product', product_id=product_id),
                'validate': url_for('issue_target_defaults.validate_product', product_id=product_id),
                'delete': url_for('issue_target_defaults.delete_product', product_id=product_id)}
    return {'save': url_for('issue_target_defaults.save_installation'),
            'validate': url_for('issue_target_defaults.validate_installation'),
            'delete': url_for('issue_target_defaults.delete_installation')}


def _back(scope, product_id):
    """Where a no-script answer goes: the page that holds the card, at the card."""
    if scope == bindings.SCOPE_PRODUCT:
        return url_for('dashboard.product_detail', product_type_id=product_id, _anchor=ANCHOR)
    return url_for('config.connected_features', _anchor=ANCHOR)


def _inheritance(scope, product_id):
    """Who inherits the default today: (the Projects that have no row of their own and no nearer default, how many of
    them, how many Projects of the Product have a target of their own). Two grouped reads, no per-Project statement."""
    from models.native import NativeIssueTrackerBinding as Binding, NativeProject
    own = select(Binding.project_id).where(Binding.scope_type == bindings.SCOPE_PROJECT)
    query = db.session.query(NativeProject.name).filter(NativeProject.id.not_in(own))
    if scope == bindings.SCOPE_PRODUCT:
        query = query.filter(NativeProject.prod_type_id == product_id)
        with_own = (db.session.query(db.func.count(NativeProject.id))
                    .filter(NativeProject.prod_type_id == product_id, NativeProject.id.in_(own)).scalar() or 0)
    else:
        # The installation default covers the Projects whose Product has no default of its own.
        defaulted = select(Binding.product_type_id).where(Binding.scope_type == bindings.SCOPE_PRODUCT)
        query = query.filter(or_(NativeProject.prod_type_id.is_(None), NativeProject.prod_type_id.not_in(defaulted)))
        with_own = None
    names = [name for (name,) in query.order_by(db.func.lower(NativeProject.name)).all()]
    return {'count': len(names), 'names': names[:NAMED_PROJECTS], 'more': max(len(names) - NAMED_PROJECTS, 0),
            'with_own': with_own}


def default_context(scope, product_id, user, *, validation=None, notice=None, form=None):
    """What `issue_target_defaults/_card.html` renders: the default row (None when not set), the connections to choose
    from, the form values and the provider rows the shared fields draw, who inherits it, and the last button's outcome.
    The keys the shared partials read (`choices`, `form`, `ref_labels`, `jira`, `ado`, `class_label`, ...) are those of
    `routes.issue_bindings.section_context`."""
    product = _product_or_404(product_id) if scope == bindings.SCOPE_PRODUCT else None
    binding = bindings.default_binding_for(scope, product.id if product is not None else None)
    editable = bindings.may_set_default(user)
    choices = bindings.connection_choices() if editable else []
    if form is None:
        if binding is not None:
            form = {'connection_id': str(binding.connection_id), 'target_ref': binding.target_ref,
                    'enabled': bool(binding.enabled), 'labels': binding.labels or ''}
        else:
            first = next((c for c, selectable in choices if selectable), None)
            form = {'connection_id': str(first.id) if first is not None else '', 'target_ref': '', 'enabled': True,
                    'labels': ''}
    selected = next((c for c, _s in choices if str(c.id) == str(form.get('connection_id'))), None)
    if selected is None:
        selected = next((c for c, selectable in choices if selectable), None)
    connection = binding.connection if binding is not None else None
    return {
        'scope': scope,
        'product': product,
        'product_id': product.id if product is not None else None,
        'binding': binding,
        'connection': connection,
        'usable': binding is not None and binding.enabled and bindings.takes_issues(connection),
        'editable': editable,
        'choices': choices,
        'bitbucket_band': False,
        'form': form,
        'ref_labels': {c.provider: str(bindings.ref_label(c.provider)) for c, _s in choices},
        'selected_provider': selected.provider if selected is not None else None,
        'validation': validation,
        'notice': notice,
        'reason_text': bindings.REASON_TEXT,
        'warning_text': bindings.WARNING_TEXT,
        'class_label': bindings.CLASS_LABEL,
        'jira': _jira_rows(form, validation, binding),
        'ado': _ado_rows(form, validation, binding),
        'no_priority': bindings.NO_PRIORITY,
        'panel_check': False,
        'auto_check': False,
        'reason_label': {},
        'inheritance': _inheritance(scope, product.id if product is not None else None),
        'urls': _urls(scope, product.id if product is not None else None),
    }


def _answer(scope, product_id, *, ok, message, tone, validation=None, form=None, status=200):
    """JSON with the re-rendered card for the script; otherwise a flash and the page that holds the card."""
    if _wants_json():
        context = default_context(scope, product_id, current_user, validation=validation,
                                  notice={'tone': tone, 'text': message}, form=form)
        return jsonify({'ok': ok, 'message': message,
                        'html': render_template(CARD_TEMPLATE, section=context)}), status
    flash(message, 'success' if tone == 'success' else ('warning' if tone == 'warning' else 'danger'))
    return redirect(_back(scope, product_id))


def _scope_args(scope, product_id):
    """The subject of a request: a Product's id, or None for the installation. 404 for a Product that does not exist."""
    if scope == bindings.SCOPE_PRODUCT:
        return _product_or_404(product_id).id
    return None


def _save(scope, product_id):
    refused = _refuse_unless_staff()
    if refused is not None:
        return refused
    subject = _scope_args(scope, product_id)
    values = _form_values()
    try:
        jira = bindings.clean_jira_fields(values)
        binding, validation, created = bindings.save_binding(
            None, values['connection_id'], values['target_ref'], enabled=values['enabled'],
            actor=human_actor(current_user), labels=values['labels'], jira=jira,
            ado=bindings.clean_ado_fields(values), scope=scope, product_type_id=subject)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        return _answer(scope, subject, ok=False, message=exc.user_message(), tone='danger', form=values, status=400,
                       validation=getattr(exc, 'validation', None))
    except bindings.BindingRefused as exc:
        db.session.rollback()
        return _answer(scope, subject, ok=False, tone='danger', validation=exc.validation, form=values, status=422,
                       message=gettext('Not saved: %(reason)s', reason=_validation_message(exc.validation)))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_SAVE', exc)
        return _answer(scope, subject, ok=False, tone='danger', form=values, status=500,
                       message=gettext('The target could not be saved (reference %(reference)s).',
                                       reference=reference))
    if validation.ok:
        message = gettext('Default target saved and validated.') if not created else gettext(
            'Default target set and validated.')
        tone = 'success'
    else:
        message = gettext('Default target saved, but not validated: %(reason)s', reason=_validation_message(validation))
        tone = 'warning'
    return _answer(scope, subject, ok=True, message=message, tone=tone, validation=validation)


def _validate(scope, product_id):
    """Validate: ask the tracker about the target in the form. The saved default's own target is recorded and audited
    (`validate_saved`); any other is only checked."""
    refused = _refuse_unless_staff()
    if refused is not None:
        return refused
    subject = _scope_args(scope, product_id)
    values = _form_values()
    try:
        connection = bindings.saved_connection(values['connection_id'])
        ref = bindings.clean_target_ref(connection.provider, values['target_ref'])
        jira = bindings.clean_jira_fields(values)
        ado = bindings.clean_ado_fields(values)
        binding = bindings.default_binding_for(scope, subject)
        if (binding is not None and binding.connection_id == connection.id
                and binding.target_ref.casefold() == ref.casefold()
                and (connection.provider != 'jira' or bindings.same_jira_fields(binding, jira))
                and (connection.provider != 'azure_devops' or bindings.same_ado_fields(binding, ado))):
            validation = bindings.validate_saved(binding, actor=human_actor(current_user))
        elif connection.provider == 'jira':
            validation = bindings.validate_target(connection, ref, fields=jira)
        elif connection.provider == 'azure_devops':
            validation = bindings.validate_target(connection, ref, fields=ado)
        else:
            validation = bindings.validate_target(connection, ref)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        return _answer(scope, subject, ok=False, message=exc.user_message(), tone='danger', form=values, status=400)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_VALIDATE', exc)
        return _answer(scope, subject, ok=False, tone='danger', form=values, status=500,
                       message=gettext('The target could not be validated (reference %(reference)s).',
                                       reference=reference))
    if validation.ok:
        message, tone = gettext('The target exists and takes issues.'), 'success'
    else:
        message = _validation_message(validation)
        tone = 'danger' if validation.blocking else 'warning'
    return _answer(scope, subject, ok=validation.ok, message=message, tone=tone, validation=validation, form=values)


def _delete(scope, product_id):
    refused = _refuse_unless_staff()
    if refused is not None:
        return refused
    subject = _scope_args(scope, product_id)
    try:
        removed = bindings.delete_binding(None, actor=human_actor(current_user), scope=scope, product_type_id=subject)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_DELETE', exc)
        return _answer(scope, subject, ok=False, tone='danger', status=500,
                       message=gettext('The default target could not be removed (reference %(reference)s).',
                                       reference=reference))
    if not removed:
        return _answer(scope, subject, ok=False, tone='warning',
                       message=gettext('There is no default target to remove.'))
    return _answer(scope, subject, ok=True, tone='success',
                   message=gettext('Default target removed. Projects it covered use the next default or their '
                                   "repository's target."))


@issue_target_defaults_bp.route('/installation', methods=['POST'])
@login_required
def save_installation():
    """Save the installation default: validate, then create or change the one row."""
    return _save(bindings.SCOPE_INSTALLATION, None)


@issue_target_defaults_bp.route('/installation/validate', methods=['POST'])
@login_required
def validate_installation():
    return _validate(bindings.SCOPE_INSTALLATION, None)


@issue_target_defaults_bp.route('/installation/delete', methods=['POST'])
@login_required
def delete_installation():
    return _delete(bindings.SCOPE_INSTALLATION, None)


@issue_target_defaults_bp.route('/product/<int:product_id>', methods=['POST'])
@login_required
def save_product(product_id):
    """Save a Product's default: validate, then create or change the Product's one row."""
    return _save(bindings.SCOPE_PRODUCT, product_id)


@issue_target_defaults_bp.route('/product/<int:product_id>/validate', methods=['POST'])
@login_required
def validate_product(product_id):
    return _validate(bindings.SCOPE_PRODUCT, product_id)


@issue_target_defaults_bp.route('/product/<int:product_id>/delete', methods=['POST'])
@login_required
def delete_product(product_id):
    return _delete(bindings.SCOPE_PRODUCT, product_id)


def installation_card(user):
    """The installation default card's context for Settings › Connected features, or None for a reader who does not
    write defaults (the card is not drawn for them)."""
    if not bindings.may_set_default(user):
        return None
    return default_context(bindings.SCOPE_INSTALLATION, None, user)


def product_card(user, product_id):
    """A Product's default card context for the Product page's Settings window, or None for a reader who does not write
    defaults."""
    if not bindings.may_set_default(user):
        return None
    return default_context(bindings.SCOPE_PRODUCT, product_id, user)
