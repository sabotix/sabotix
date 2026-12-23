"""Issue rules: the pages (INTG-12 part B).

Rules that open tracker issues for the findings they match are written and run by `services/issue_rule_service.py`
(part A). This blueprint is their interface:

- ``/issue-rules/``: the list (Administration; administrators and the security team).
- ``/issue-rules/new`` and ``/<id>/edit``: the form, with Preview. The preview is a GET and writes nothing.
- ``/issue-rules/<id>``: the rule's page: the last runs, what it decided, what it will look at again.
- ``/<id>/mode``, ``/reset``, ``/delete``: going live (confirmed, audited), "Evaluate again", deleting. Each is a POST
  that needs its confirmation box ticked; none of them works from a link.
- ``/issue-rules/project/<id>/section``: the Project Settings window's "Automatic issues" section. A Project's owners
  write their rules there (K59 a); the window is one `<form>` of the Project's other settings, so the section's fields
  belong to a separate `<form id="ruleForm">` through the `form` attribute (INTG-05 part A's pattern), and
  `initIssueRulesSection` (static/js/secops.js) sends the buttons with `fetch` and puts the section the server renders
  back in place. Without script the same routes answer with a flash and a redirect.
- ``/issue-rules/finding/<id>/exclude`` and ``/allow``: the finding page's "Don't open issues automatically".

Who may do what is decided on the server, per rule (`issue_rule_view_service.rule_access`): the list is for
administrators and the security team; a Project's owner reaches their rules from the Project Settings window, and a
rule the person cannot see is a 404, not a 403. Every write goes through the service and commits with its audit row.
"""
import logging
from collections import Counter
from functools import wraps

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext, ngettext
from flask_login import current_user, login_required

from models import db
from services import issue_rule_service as engine
from services import issue_rule_view_service as view
from services.locale_service import enum_label
from utils.errors import log_internal_error
from utils.auth import require_product_access

logger = logging.getLogger(__name__)

issue_rules_bp = Blueprint('issue_rules', __name__, url_prefix='/issue-rules')

SECTION_TEMPLATE = 'projects/_issue_rules.html'
SECTION_ANCHOR = 'automatic-issues'
LIST_FIELDS = ('severities', 'risk_levels', 'categories', 'scanners', 'environments')


def staff_required(f):
    """The Administration pages: administrators and the security team."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if getattr(current_user, 'role', None) not in engine.PORTFOLIO_ROLES:
            abort(403)
        return f(*args, **kwargs)
    return decorated


app_sentence = issue_rules_bp.app_template_global('issue_rule_sentence')(view.sentence_of)


def _wants_json():
    return request.accept_mimetypes.best == 'application/json'


# -- the form's vocabulary -----------------------------------------------------------------------------------------------

def category_label(value):
    return {
        'package': gettext('Packages'), 'os': gettext('OS packages'), 'sast': gettext('Code'),
        'dast': gettext('Web'), 'secret': gettext('Secrets'), 'license': gettext('Licences'),
    }.get(value, value)


def form_options():
    """The choices the form draws, labelled in the reader's language (the values stay the stored ones)."""
    from models.native import NativeScanTool
    return {
        'severity_items': [(v, enum_label(v, 'severity')) for v in engine.SEVERITIES],
        'risk_items': [(v, enum_label(v, 'risk_level')) for v in engine.RISK_LEVELS]
                      + [(engine.UNSCORED, gettext('Unscored'))],
        'category_items': [(v, category_label(v)) for v in ('package', 'os', 'sast', 'dast', 'secret', 'license')],
        'scanner_names': [name for (name,) in db.session.query(NativeScanTool.name).order_by(NativeScanTool.name)],
    }


def environment_items(project_id):
    """[(id as text, name)] of a Project's environments, for the rule's environment chips."""
    from models.native import NativeEnvironment
    if not project_id:
        return []
    return [(str(i), n) for i, n in db.session.query(NativeEnvironment.id, NativeEnvironment.name)
            .filter(NativeEnvironment.product_id == project_id).order_by(NativeEnvironment.name)]


def values_from(mapping):
    """The rule's fields from a posted form or a query string (same names): a dict as `clean_rule` takes it, plus
    `enabled`. Nothing is validated here."""
    scope_type = (mapping.get('scope_type') or '').strip()
    scope_key = 'scope_project' if scope_type == engine.SCOPE_PROJECT else 'scope_portfolio'
    # The form's EPSS box is a percentage (ISSUE-RULES-02); the engine reads it as `epss_percent` and stores a fraction.
    # An installation rule has no scope id: whatever a select posted is not read.
    values = {
        'name': mapping.get('rule_name', ''), 'scope_type': scope_type,
        'scope_id': '' if scope_type == engine.SCOPE_INSTALLATION else mapping.get(scope_key, ''),
        'kev_only': mapping.get('kev_only') in ('on', '1', 'true'), 'epss_percent': mapping.get('epss_min', ''),
        'cwes': mapping.get('cwes', ''), 'cves': mapping.get('cves', ''), 'component_pattern': mapping.get('component_pattern', ''),
        'min_age_days': mapping.get('min_age_days', ''), 'grouping': mapping.get('grouping') or engine.GROUPING_NONE,
        'daily_cap': mapping.get('daily_cap', ''), 'enabled': mapping.get('enabled') in ('on', '1', 'true'),
    }
    for field in LIST_FIELDS:
        values[field] = mapping.getlist(field)
    return values


def _scope_id_text(rule):
    """A saved rule's scope id as the form carries it: '' for the installation's, which has none."""
    return '' if rule.scope_id is None else str(rule.scope_id)


def values_of(rule):
    """A saved rule as the form's values."""
    return {
        'name': rule.name, 'scope_type': rule.scope_type, 'scope_id': _scope_id_text(rule),
        'severities': list(rule.severities or []), 'risk_levels': list(rule.risk_levels or []),
        'kev_only': bool(rule.kev_only), 'epss_percent': engine.epss_percent_text(rule.epss_min),
        'scanners': list(rule.scanners or []), 'categories': list(rule.categories or []),
        'cwes': ', '.join(rule.cwes or []), 'cves': ', '.join(rule.cves or []), 'component_pattern': rule.component_pattern or '',
        'environments': [str(i) for i in (rule.environments or [])], 'min_age_days': rule.min_age_days,
        'grouping': rule.grouping, 'daily_cap': rule.daily_cap, 'enabled': bool(rule.enabled), 'mode': rule.mode,
    }


def default_values(scope_type='project', scope_id=''):
    return {
        'name': '', 'scope_type': scope_type, 'scope_id': str(scope_id or ''), 'severities': [], 'risk_levels': [],
        'kev_only': False, 'epss_percent': '', 'scanners': [], 'categories': [], 'cwes': '', 'cves': '',
        'component_pattern': '',
        'environments': [], 'min_age_days': engine.DEFAULT_MIN_AGE_DAYS, 'grouping': engine.GROUPING_NONE,
        'daily_cap': engine.DEFAULT_DAILY_CAP, 'enabled': True, 'mode': engine.MODE_DRY_RUN,
    }


#: Which form field an engine refusal belongs to, from the message's id and, for the shared "whole number" text, the
#: field's label. A refusal this table does not know is shown at the top of the form.
_FIELD_BY_MSGID = {
    'A rule needs a name.': 'name', 'The name is longer than %(max)s characters.': 'name',
    'The name must not contain control or direction characters.': 'name',
    'The EPSS minimum must be a percentage from 0 to 100.': 'epss_min',
    '"%(value)s" is not a CWE number. Write CWE-89 or 89.': 'cwes',
    '"%(value)s" is not a CVE id. Write CVE-2021-44228.': 'cves',
    'No scanner is called "%(value)s".': 'scanners',
    'The component pattern is longer than %(max)s characters.': 'component_pattern',
    'Group by must be one of: none, component and version.': 'grouping',
    'Grouping findings into one issue is not available yet.': 'grouping',
    'An environment does not belong to the Project.': 'environments',
    'Only a rule for one Project can name environments.': 'environments',
    'A rule applies to a Project, to a Product or to all projects.': 'scope', 'The Project does not exist.': 'scope',
    'The Product does not exist.': 'scope',
    engine.LIVE_CHANGE_NEEDS_CONFIRMATION: 'live_change',
}
_FIELD_BY_LABEL = {'Severity': 'severities', 'Risk level': 'risk_levels', 'Source': 'categories',
                   'Scanner': 'scanners', 'Environment': 'environments', 'CWE': 'cwes', 'CVE': 'cves', 'Scope': 'scope',
                   'Daily limit': 'daily_cap', 'Minimum age (days)': 'min_age_days'}


def field_of(exc):
    """The form field an engine refusal is about, or None."""
    msgid = getattr(exc, 'msgid', None)
    field = _FIELD_BY_MSGID.get(msgid)
    if field:
        return field
    params = getattr(exc, 'params', None) or {}
    return _FIELD_BY_LABEL.get(params.get('field'))


def errors_of(exc):
    """({field: message}, general message or None) for a refusal."""
    message = exc.user_message()
    field = field_of(exc)
    return ({field: message}, None) if field else ({}, message)


# -- the list ----------------------------------------------------------------------------------------------------------

@issue_rules_bp.route('/')
@login_required
@staff_required
def list_rules():
    from models.native import NativeIssueRule
    rules = db.session.query(NativeIssueRule).order_by(NativeIssueRule.id).all()
    rows = view.rule_rows(db.session, rules, current_user)
    counts = Counter('off' if not r['enabled'] else ('live' if r['mode'] == engine.MODE_LIVE else 'dry') for r in rows)
    return render_template('issue_rules/list.html', rows=rows, counts=counts, switch_on=engine.engine_enabled())


# -- the form ----------------------------------------------------------------------------------------------------------

def _scope_options():
    """The Projects and Products a rule can be written for, as the form's two `ui.scope_select`s offer them and the
    save asks them (SELECTOR-STD-01 P10, A4). Staff only: the fixed-Project forms of a Project owner offer nothing."""
    from services.scope_options_service import options_for
    return (options_for(current_user, 'manage', kind='project'), options_for(current_user, 'manage', kind='product'))


def _form_context(rule, values, *, errors=None, general=None, project_id=None):
    """What `issue_rules/form.html` renders. `project_id`: the Project when the scope is fixed (an owner's form, an
    edit of a Project rule, or `?project=`); the environment chips belong to it."""
    staff = getattr(current_user, 'role', None) in engine.PORTFOLIO_ROLES
    fixed_project = project_id if project_id else (
        rule.scope_id if rule is not None and rule.scope_type == engine.SCOPE_PROJECT else None)
    project_name = None
    if fixed_project:
        from models.native import NativeProject
        project = db.session.get(NativeProject, fixed_project)
        project_name = project.name if project is not None else None
    options = form_options()
    project_options, product_options = _scope_options() if staff and rule is None and not project_id else (None, None)
    scope = None
    if rule is not None:
        name, _count = view.scope_names(db.session, [rule]).get((rule.scope_type, rule.scope_id), (None, None))
        scope = (rule.scope_type, name or gettext('(deleted)'))
    return dict(rule=rule, form_values=values, errors=errors or {}, general=general,
                project_mode=bool(fixed_project), scope=scope,
                fixed_project=fixed_project, project_name=project_name, staff=staff,
                project_options=project_options, product_options=product_options,
                env_items=environment_items(fixed_project),
                switch_on=engine.engine_enabled(), editing=rule is not None, **options)


def _preview_for(values, rule=None):
    """The preview of the form's values (read only)."""
    return view.preview(db.session, current_user, values, rule=rule)


def _render_form(ctx, status=200):
    """The form page. `ctx` is also passed whole, for the fields macro."""
    return render_template('issue_rules/form.html', ctx=ctx, **ctx), status


def _rule_or_404(rule_id, need=None):
    """The rule, or 404 when the person cannot see it; 403 when they can see it but `need` is 'write' and they may not."""
    from models.native import NativeIssueRule
    rule = db.session.get(NativeIssueRule, rule_id)
    access = view.rule_access(current_user, rule) if rule is not None else None
    if access is None:
        abort(404)
    if need == 'write' and access != 'write':
        abort(403)
    return rule


@issue_rules_bp.route('/new', methods=['GET', 'POST'])
@login_required
def new_rule():
    project_arg = request.values.get('project', type=int) or request.form.get('return_project', type=int)
    staff = getattr(current_user, 'role', None) in engine.PORTFOLIO_ROLES
    if project_arg is not None:
        if not engine.may_write(current_user, engine.SCOPE_PROJECT, project_arg):
            abort(403)
    elif not staff:
        abort(403)
    if request.method == 'POST':
        return _save(None, project_arg)
    values = default_values('project' if project_arg else (request.args.get('scope') or 'project'), project_arg or '')
    values.update(view.identifier_prefill(request.args))
    return _render_form(_form_context(None, values, project_id=project_arg))


@issue_rules_bp.route('/<int:rule_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_rule(rule_id):
    rule = _rule_or_404(rule_id, need='write')
    if request.method == 'POST':
        return _save(rule, None)
    return _render_form(_form_context(rule, values_of(rule)))


def _return_project():
    """The Project whose window sent this request (a hidden field of the section's form), when the person may be
    there; else None."""
    project_id = request.form.get('return_project', type=int)
    if project_id and view.may_read_scope(current_user, engine.SCOPE_PROJECT, project_id):
        return project_id
    return None


def _answer(ok, message, *, rule=None, status=200, project_id=None, edit=None, values=None, errors=None):
    """The outcome of a write. From the Project Settings window: JSON with the section rendered again. Otherwise a flash
    and a redirect (to the rule, the list, or the project page)."""
    project_id = project_id or _return_project()
    tone = 'success' if ok else 'danger'
    if project_id and _wants_json():
        context = section_context(project_id, current_user, edit=edit, notice={'tone': tone, 'text': message},
                                  values=values, errors=errors)
        return jsonify({'ok': ok, 'message': message, 'html': render_template(SECTION_TEMPLATE, section=context)}), status
    flash(message, tone)
    if project_id:
        return redirect(url_for('projects.project_page', project_id=project_id, _anchor=SECTION_ANCHOR))
    if rule is not None and view.rule_access(current_user, rule) is not None:
        return redirect(url_for('issue_rules.rule_detail', rule_id=rule.id))
    return redirect(url_for('issue_rules.list_rules') if getattr(current_user, 'role', None) in engine.PORTFOLIO_ROLES
                    else url_for('dashboard.index'))


def _require_scope_offered(values):
    """SELECTOR-STD-01 P10 (A4): the Project or Product a staff member typed into the new-rule form is one the form
    offered: a malformed or unknown id is a 404, a real one outside the set a 403, before anything is written. An empty
    id is left to the engine, which refuses it with its own message at the field."""
    kind = {engine.SCOPE_PROJECT: 'project', engine.SCOPE_PORTFOLIO: 'product'}.get(values.get('scope_type'))
    posted = (values.get('scope_id') or '').strip()
    if kind is None or not posted:
        return
    from services.scope_options_service import options_for, require_offered
    require_offered(options_for(current_user, 'manage', kind=kind), kind, posted)


def _save(rule, project_arg):
    """Create (`rule` is None) or change a rule from the posted form."""
    values = values_from(request.form)
    return_project = _return_project()
    fixed = project_arg or return_project
    if rule is None and not fixed:
        _require_scope_offered(values)
    if rule is not None:
        values.update(scope_type=rule.scope_type, scope_id=_scope_id_text(rule))
    elif fixed:
        values.update(scope_type=engine.SCOPE_PROJECT, scope_id=str(fixed))
    enabled = values.pop('enabled')
    try:
        if rule is None:
            saved = engine.create_rule(values, current_user)
            message = gettext('Rule saved. It starts in dry run: it records what it would open and opens nothing.')
        else:
            saved = engine.update_rule(rule.id, values, current_user,
                                       confirmed_live_change=_confirmed('live_change'))
            message = gettext('Rule saved.')
        if bool(saved.enabled) != enabled:
            engine.set_enabled(saved.id, enabled, current_user)
    except engine.RuleInputError as exc:
        db.session.rollback()
        errors, general = errors_of(exc)
        values['enabled'] = enabled
        if rule is not None:
            values['mode'] = rule.mode
        return _refused(rule, values, errors, general, fixed, exc.user_message())
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_RULE_SAVE', exc)
        values['enabled'] = enabled
        return _answer(False, gettext('The rule could not be saved (reference %(reference)s).', reference=reference),
                       rule=rule, status=500, project_id=return_project, edit=str(rule.id) if rule else 'new',
                       values=values)
    return _answer(True, message, rule=saved, project_id=return_project)


def _refused(rule, values, errors, general, fixed_project, message):
    """A rule that did not pass: the form again with the refusal at its field (a 400), or the window's section."""
    return_project = _return_project()
    if return_project and _wants_json():
        return _answer(False, message, status=400, project_id=return_project,
                       edit=str(rule.id) if rule is not None else 'new', values=values, errors=errors)
    return _render_form(_form_context(rule, values, errors=errors, general=general or gettext('The rule was not saved.'),
                                      project_id=fixed_project), 400)


# -- the preview --------------------------------------------------------------------------------------------------------

@issue_rules_bp.route('/preview')
@login_required
def preview_rule():
    """The preview card for the form's values, as a fragment (the window's Preview button, JSON `{html}` when asked
    for) -- reads, never writes. `rule_id` names the saved rule being edited."""
    rule = None
    rule_id = request.args.get('rule_id', type=int)
    if rule_id:
        rule = _rule_or_404(rule_id)
    values = values_from(request.args)
    if rule is not None:
        values.update(scope_type=rule.scope_type, scope_id=_scope_id_text(rule))
    result = _preview_for(values, rule)
    if result.get('forbidden'):
        abort(403)
    html = render_template('issue_rules/_preview.html', preview=result, fragment=True)
    if _wants_json():
        return jsonify({'ok': 'error' not in result, 'html': html})
    return html


# -- the rule's page -----------------------------------------------------------------------------------------------------

@issue_rules_bp.route('/<int:rule_id>')
@login_required
def rule_detail(rule_id):
    rule = _rule_or_404(rule_id)
    access = view.rule_access(current_user, rule)
    from routes.dashboard import reader_product_scope
    scope = reader_product_scope(current_user)
    which = request.args.get('decisions', 'all')
    if which not in view.DECISION_FILTERS:
        which = 'all'
    page = min(max(1, request.args.get('page', 1, type=int) or 1), view.MAX_DECISIONS_PAGE)
    rows = view.rule_rows(db.session, [rule], current_user)[0]
    decisions, total = view.decision_rows(db.session, rule, scope, which, page)
    counts = view.decision_counts(db.session, rule.id, scope)
    totals = view.decision_totals(db.session, rule.id, scope) if rule.mode == engine.MODE_LIVE else None
    waiting = view.waiting_now(db.session, rule)
    return render_template(
        'issue_rules/detail.html', rule=rule, row=rows, may_write=access == 'write', decisions=decisions,
        total=total, counts=counts, totals=totals, which=which, page=page, page_size=view.DECISIONS_PAGE_SIZE,
        history=view.run_history(db.session, rule.id), waiting=waiting, switch_on=engine.engine_enabled(),
        run_cap=engine.RUN_STAGE_CAP, reason_name=view.reason_name,
        staff=getattr(current_user, 'role', None) in engine.PORTFOLIO_ROLES)


# -- mode, evaluate again, delete ---------------------------------------------------------------------------------------

def _confirmed(kind):
    """Whether the box of this action (`confirmed_<kind>`) was ticked: a box ticked for one action confirms no other."""
    return request.form.get(f'confirmed_{kind}') == '1'


@issue_rules_bp.route('/<int:rule_id>/mode', methods=['POST'])
@login_required
def set_mode(rule_id):
    rule = _rule_or_404(rule_id, need='write')
    mode = request.form.get('mode', '')
    try:
        engine.set_mode(rule.id, mode, current_user, confirmed=_confirmed('mode'))
    except engine.RuleInputError as exc:
        db.session.rollback()
        return _answer(False, exc.user_message(), rule=rule, status=400, edit=str(rule.id))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_RULE_MODE', exc)
        return _answer(False, gettext('The mode could not be changed (reference %(reference)s).', reference=reference),
                       rule=rule, status=500, edit=str(rule.id))
    if mode == engine.MODE_LIVE:
        message = gettext('The rule is live. It is evaluated again at the next run and opens each finding once.')
    else:
        message = gettext('The rule is back in dry run. It opens nothing.')
    return _answer(True, message, rule=rule, edit=str(rule.id))


@issue_rules_bp.route('/<int:rule_id>/reset', methods=['POST'])
@login_required
def reset_decisions(rule_id):
    rule = _rule_or_404(rule_id, need='write')
    if not _confirmed('reset'):
        return _answer(False, gettext('Tick the box to confirm.'), rule=rule, status=400, edit=str(rule.id))
    try:
        removed = engine.reset_decisions(rule.id, current_user)
    except engine.RuleInputError as exc:
        db.session.rollback()
        return _answer(False, exc.user_message(), rule=rule, status=400, edit=str(rule.id))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_RULE_RESET', exc)
        return _answer(False, gettext('The decisions could not be cleared (reference %(reference)s).',
                                      reference=reference), rule=rule, status=500, edit=str(rule.id))
    return _answer(True, ngettext('%(num)s decision cleared. The rule looks at its findings again at the next run.',
                                  '%(num)s decisions cleared. The rule looks at its findings again at the next run.',
                                  removed), rule=rule, edit=str(rule.id))


@issue_rules_bp.route('/<int:rule_id>/delete', methods=['POST'])
@login_required
def delete_rule(rule_id):
    rule = _rule_or_404(rule_id, need='write')
    if not _confirmed('delete'):
        return _answer(False, gettext('Tick the box to confirm.'), rule=rule, status=400, edit=str(rule.id))
    project_id = rule.scope_id if rule.scope_type == engine.SCOPE_PROJECT else None
    try:
        engine.delete_rule(rule.id, current_user)
    except engine.RuleInputError as exc:
        db.session.rollback()
        return _answer(False, exc.user_message(), rule=rule, status=400, edit=str(rule.id))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_RULE_DELETE', exc)
        return _answer(False, gettext('The rule could not be deleted (reference %(reference)s).', reference=reference),
                       rule=rule, status=500, edit=str(rule.id))
    message = gettext('Rule deleted. Issues it already opened stay where they are.')
    if _return_project():
        return _answer(True, message, project_id=_return_project())
    flash(message, 'success')
    if getattr(current_user, 'role', None) in engine.PORTFOLIO_ROLES:
        return redirect(url_for('issue_rules.list_rules'))
    return redirect(url_for('projects.project_page', project_id=project_id, _anchor=SECTION_ANCHOR)
                    if project_id else url_for('dashboard.index'))


# -- the Project Settings window ---------------------------------------------------------------------------------------

def section_context(project_id, user, *, edit=None, notice=None, values=None, errors=None):
    """What `projects/_issue_rules.html` renders: the Project's rules, the portfolio's rules that cover it (read only),
    whether the Project has a usable target, who may write, and, for `edit` ('new' or a rule id of this Project), the
    form with its `values` and `errors`."""
    base = view.project_section(db.session, user, project_id)
    own = base['own']
    rows = view.rule_rows(db.session, own + base['inherited'], user)
    by_id = {r['id']: r for r in rows}
    edited, form_values = None, None
    if edit and base['may_write']:
        if edit == 'new':
            form_values = values or default_values('project', project_id)
        else:
            try:
                edited = next((r for r in own if r.id == int(edit)), None)
            except ValueError:
                edited = None
            if edited is not None:
                form_values = values or values_of(edited)
    options = form_options() if form_values is not None else {}
    return dict(base, rows=[by_id[r.id] for r in own], inherited_rows=[by_id[r.id] for r in base['inherited']],
                project_id=project_id, notice=notice, edit=edit if form_values is not None else None,
                edited=edited, form_values=form_values, errors=errors or {},
                env_items=environment_items(project_id), switch_on=base['switch_on'],
                # What the fields macro reads (`issue_rules/_fields.html`): the scope is this Project's, fixed.
                project_mode=True, project_name=base['project'].name if base['project'] is not None else '',
                fixed_project=project_id, editing=edited is not None, scope=None, staff=False, project_options=None,
                product_options=None, **options)


@issue_rules_bp.route('/project/<int:project_id>/section')
@login_required
def project_section(project_id):
    """The section again, for its script: `?edit=new` or `?edit=<rule id>` opens the form."""
    if not view.may_read_scope(current_user, engine.SCOPE_PROJECT, project_id):
        abort(403)
    context = section_context(project_id, current_user, edit=request.args.get('edit'))
    html = render_template(SECTION_TEMPLATE, section=context)
    if _wants_json():
        return jsonify({'ok': True, 'html': html})
    return redirect(url_for('projects.project_page', project_id=project_id, _anchor=SECTION_ANCHOR))


# -- a finding's exclusion ----------------------------------------------------------------------------------------------

def _back_to_finding(finding_id):
    return redirect(url_for('projects.finding_details', finding_id=finding_id) + '#automatic-issues')


def _refused_unless_writer(finding_id):
    """ISSUE-EXCLUDE-ROLE-01: excluding or allowing a finding is for whoever may write its Project's issue rules, as the
    card's button is (`view.may_exclude`). A developer who gets here is told what the rule pages tell a refused writer;
    nothing is written. None when the person may."""
    from utils.auth import resolve_finding_project_id
    if view.may_exclude(current_user, resolve_finding_project_id(finding_id)):
        return None
    flash(engine.RuleInputError(engine._NOT_HERE).user_message(), 'danger')
    return _back_to_finding(finding_id)


@issue_rules_bp.route('/finding/<int:finding_id>/exclude', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def exclude_finding(finding_id):
    """"Don't open issues automatically": every rule leaves the finding alone from now on. An issue that exists stays."""
    refused = _refused_unless_writer(finding_id)
    if refused is not None:
        return refused
    try:
        added = engine.exclude_finding(finding_id, current_user)
    except engine.RuleInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return _back_to_finding(finding_id)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_RULE_EXCLUDE', exc)
        flash(gettext('This could not be saved (reference %(reference)s).', reference=reference), 'danger')
        return _back_to_finding(finding_id)
    flash(gettext('Rules will not open issues for this finding automatically.') if added
          else gettext('Automatic issues were already off for this finding.'), 'success' if added else 'info')
    return _back_to_finding(finding_id)


@issue_rules_bp.route('/finding/<int:finding_id>/allow', methods=['POST'])
@login_required
@require_product_access('developer', resource='finding')
def allow_finding(finding_id):
    refused = _refused_unless_writer(finding_id)
    if refused is not None:
        return refused
    try:
        removed = engine.allow_finding(finding_id, current_user)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_RULE_ALLOW', exc)
        flash(gettext('This could not be saved (reference %(reference)s).', reference=reference), 'danger')
        return _back_to_finding(finding_id)
    flash(gettext('Rules may open issues for this finding automatically again.') if removed
          else gettext('Automatic issues were not off for this finding.'), 'success' if removed else 'info')
    return _back_to_finding(finding_id)
