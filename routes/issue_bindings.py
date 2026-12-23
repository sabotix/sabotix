"""The "Issue tracker target" section of the Project Settings window (INTG-05 part A, K18 b).

The window is one `<form>` for the Project's other settings and opens for maintainers; binding is for administrators,
the security team and the Project's owners (K11). So the section has its own buttons and its own routes here, owner
or role checked: Validate, Save target, Remove target and, for a Project with a legacy project mapping, Convert to this
binding. Its fields belong to a separate `<form id="issueBindingForm">` through the HTML `form` attribute, so "Save
Changes" never carries them. `initIssueBindingSection` (static/js/secops.js) sends the buttons with `fetch` and puts
the section the server renders back in place; without script the same routes answer with a flash and a redirect to
the project page, whose `#issue-tracker` anchor reopens the window there.

The work is `services/issue_binding_service.py`: validation at save time (D4), the audit rows, the bridge.
"""
import logging
from datetime import datetime

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext, lazy_gettext, ngettext
from flask_login import current_user, login_required

from models import db
from services import issue_binding_service as bindings
from services import issue_target_approval_service as approvals
from services import issue_target_service as targets
from services.issue_tracker.jira_workflow import MAX_TRANSITION_HOPS
from utils.audit import human_actor
from utils.auth import require_product_access
from utils.errors import N_, log_internal_error

logger = logging.getLogger(__name__)

issue_bindings_bp = Blueprint('issue_bindings', __name__, url_prefix='/project/<int:project_id>/issue-tracker')

SECTION_TEMPLATE = 'projects/_issue_tracker_binding.html'
ANCHOR = 'issue-tracker'


def _project_or_404(project_id):
    from models.native import NativeProject
    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    return project


def _wants_json():
    return request.accept_mimetypes.best == 'application/json'


def _form_values():
    from services.issue_tracker.jira import SEVERITIES
    return {
        'connection_id': (request.form.get('binding_connection_id') or '').strip(),
        'target_ref': (request.form.get('binding_target_ref') or '').strip(),
        'enabled': request.form.get('binding_enabled') == '1',
        'labels': (request.form.get('binding_labels') or '').strip(),
        # INTG-05 part C: Jira's issue type, security level and severity -> priority rows.
        'issue_type_id': (request.form.get('binding_issue_type_id') or '').strip(),
        'security_level_id': (request.form.get('binding_security_level_id') or '').strip(),
        'priorities': {severity: request.form.get(f'binding_priority_{severity}') for severity in SEVERITIES
                       if request.form.get(f'binding_priority_{severity}') is not None},
        # INTG-05 part D: Azure Boards' work item type and area and iteration paths.
        'work_item_type': (request.form.get('binding_work_item_type') or '').strip(),
        'area_path': (request.form.get('binding_area_path') or '').strip(),
        'iteration_path': (request.form.get('binding_iteration_path') or '').strip(),
        # INTG-06 part A2: the Workflow block's fields; None for a form from a page without the block (the saved
        # policy is then left alone).
        'workflow': _workflow_form(),
    }


FIELD_PREFIX = 'binding_wf_field__'
KIND_PREFIX = 'binding_wf_kind__'
PICK_PREFIX = 'binding_wf_pick__'


def _workflow_fields(form):
    """The required-field values: a text or select field posts one string; a picker (marked by `PICK_PREFIX`) posts a
    list, which is kept a list so a name with a comma stays one value. A picker with nothing ticked posts only its
    marker, which still names the field."""
    ids = []
    for key in form:
        for prefix in (FIELD_PREFIX, PICK_PREFIX):
            if key.startswith(prefix) and key[len(prefix):] not in ids:
                ids.append(key[len(prefix):])
    fields = {}
    for field_id in ids:
        picked = (PICK_PREFIX + field_id) in form
        fields[field_id] = {'kind': form.get(KIND_PREFIX + field_id),
                            'value': form.getlist(FIELD_PREFIX + field_id) if picked
                            else (form.get(FIELD_PREFIX + field_id) or '')}
    return fields


def _workflow_form():
    """The Workflow block's posted values, as `issue_binding_service.workflow_document` takes them; None when the
    block's marker is not in the form."""
    if request.form.get('binding_wf_present') != '1':
        return None
    form = request.form
    return {
        'close_mode': (form.get('binding_wf_close_mode') or 'category').strip(),
        'close_transition': form.get('binding_wf_close_transition') or '',
        'reopen_mode': (form.get('binding_wf_reopen_mode') or 'category').strip(),
        'reopen_transition': form.get('binding_wf_reopen_transition') or '',
        'resolutions': {reason: form.get(f'binding_wf_resolution_{reason}') or ''
                        for reason in bindings.WORKFLOW_REASONS},
        'fields': _workflow_fields(form),
        'multi_step': form.get('binding_wf_multi_step') == '1',
        'reference_issue': (form.get('binding_wf_reference_issue') or '').strip(),
    }


def _jira_rows(form, validation, binding):
    """What the Jira block draws: the issue type, security level and priority options, and the selected values.
    Options come from the last validation (createmeta); without one, the saved values alone (validate to load the
    project's lists)."""
    from services.issue_tracker.jira import DEFAULT_PRIORITY_MAP, SEVERITIES, priority_for
    choices = (validation.choices if validation is not None else None) or {}
    stored_map = binding.priority_map if binding is not None and isinstance(binding.priority_map, dict) else None
    posted = form.get('priorities') or {}
    selected = {}
    for severity in SEVERITIES:
        if severity in posted:
            value = posted[severity]
            selected[severity] = None if value == bindings.NO_PRIORITY else value
        elif choices.get('priority_map') is not None or 'priorities' in choices:
            selected[severity] = priority_for(severity, choices.get('priority_map'))
        else:
            selected[severity] = priority_for(severity, stored_map)
    issue_type_id = form.get('issue_type_id') or choices.get('issue_type_id') or (
        binding.issue_type_id if binding is not None else None) or ''
    issue_type_name = choices.get('issue_type') or (binding.issue_type if binding is not None else None)
    return {
        'loaded': bool(choices.get('issue_types')),
        'issue_types': choices.get('issue_types') or [],
        'issue_type_id': str(issue_type_id),
        'issue_type_name': issue_type_name,
        'security_levels': choices.get('security_levels') if 'security_levels' in choices else None,
        'security_level_id': str(form.get('security_level_id') if 'security_level_id' in form else (
            binding.security_level_id if binding is not None else '') or ''),
        'priorities': choices.get('priorities'),
        'selected': selected,
        'defaults': DEFAULT_PRIORITY_MAP,
        'severities': SEVERITIES,
    }


#: What the block says beside each close reason's resolution.
REASON_LABEL = {
    'mitigated': lazy_gettext('Mitigated'),
    'false_p': lazy_gettext('False positive'),
    'duplicate': lazy_gettext('Duplicate'),
    'out_of_scope': lazy_gettext('Out of scope'),
    'risk_accepted': lazy_gettext('Risk accepted'),
    'inactive': lazy_gettext('Any other reason'),
}
REASON_NOTE = {
    'mitigated': lazy_gettext('the finding was fixed'),
    'false_p': lazy_gettext('not a real vulnerability'),
    'duplicate': lazy_gettext('another finding tracks it'),
    'out_of_scope': lazy_gettext("not this project's concern"),
    'risk_accepted': lazy_gettext('the risk was accepted'),
    'inactive': lazy_gettext('a close with none of the reasons above'),
}


def _ref_of(rule):
    """A step rule as the transition select's value: `"<id>|<name>"` (either part may be empty)."""
    return f"{rule.transition_id or ''}|{rule.transition_name or ''}" if rule.mode == 'transition' else ''


def _transition_label(item):
    label = f"{item['name']} ({item['id']})"
    if item.get('to'):
        label += f" → {item['to']}"
    return label


def _transition_options(transitions, goal, chosen_ref):
    """The select's options for one direction: the reference issue's transitions that lead where the direction goes
    (into Done to close, out of it to reopen), then the chosen one when the list lacks it. Value `"<id>|<name>"`."""
    options, seen = [], set()
    chosen_id = chosen_ref.partition('|')[0]
    chosen_name = chosen_ref.partition('|')[2]
    for item in transitions or []:
        into_done = item.get('category') == 'done'
        if into_done != (goal == 'close'):
            continue
        value = f"{item['id']}|{item['name']}"
        seen.add(item['id'])
        label = _transition_label(item)
        if item.get('available') is False:
            label += ' — ' + gettext("not offered to the connection's account")
        options.append({'value': value, 'label': label, 'selected': item['id'] == chosen_id or (
            not chosen_id and chosen_name and item['name'] == chosen_name)})
    if chosen_ref and chosen_ref != '|' and chosen_id not in seen and not any(o['selected'] for o in options):
        label = f'{chosen_name} ({chosen_id})' if chosen_id and chosen_name else (chosen_name or f'#{chosen_id}')
        options.insert(0, {'value': chosen_ref, 'label': label, 'selected': True})
    return options


def _rule_label(rule, category_text):
    """A step rule in words: the transition it names (`Name (id)`), else the category rule's own text."""
    if rule.mode != 'transition':
        return category_text
    if rule.transition_id and rule.transition_name:
        return f'{rule.transition_name} ({rule.transition_id})'
    return rule.transition_name or f'#{rule.transition_id}'


def _field_values(item, kind):
    """The values a required field holds in the form or the saved policy, as a list: a picker's and an array's own list,
    else the one text (an array typed as text is comma separated)."""
    value = item.get('value')
    if isinstance(value, list):
        return [str(part) for part in value if str(part).strip()]
    text = str(value if value is not None else '').strip()
    if not text:
        return []
    if kind == 'array':
        return [part.strip() for part in text.split(',') if part.strip()]
    return [text]


def _choice_options(allowed, values, kind):
    """INTG-06 part A3: the options of a field Jira listed values for: `value` (what is posted: the name, as the policy
    stores it; the id for a user, and for a name another value shares), `label`, `selected`, `stale`. A saved value that
    matches none of `allowed` comes first, selected and marked "(not offered by Jira any more)", so it is kept until
    the person changes it. A single choice selects at most one."""
    from collections import Counter
    from services.issue_tracker import jira_workflow as wf
    wanted = values if kind == 'array' else values[:1]
    shared = Counter(choice['name'].casefold() for choice in allowed)
    options = []
    for choice in allowed:
        by_id = kind == 'user' or not choice['name'] or shared[choice['name'].casefold()] > 1
        label = choice['name']
        if choice['id'] and choice['id'] != choice['name'] and by_id:
            label = f"{choice['name']} ({choice['id']})"
        options.append({'value': choice['id'] if by_id else choice['name'], 'label': label, 'stale': False,
                        'selected': any(wf.match_choice([choice], value) is not None for value in wanted)})
    stale = [{'value': value, 'selected': True, 'stale': True,
              'label': gettext('%(value)s (not offered by Jira any more)', value=value)}
             for value in wanted if wf.match_choice(allowed, value) is None]
    return stale + options


def _workflow_rows(form, validation, binding):
    """What the Workflow block draws (INTG-06 part A2): the chosen rules, the resolution per close reason, the
    other required fields, the switch and the reference issue -- from the posted form when there is one, else from
    the saved policy -- and the lists to choose from, which only a check (or a validation with a reference issue)
    brings: the reference issue's transitions, the project's resolutions, the required fields of their screens."""
    from services.issue_tracker import jira_workflow as wf
    jira_binding = binding is not None and binding.connection is not None and binding.connection.provider == 'jira'
    saved = bindings.jira_policy(binding) if jira_binding else wf.Policy()
    raw = form.get('workflow') if form else None
    if raw is not None:
        state = {'close_mode': raw['close_mode'], 'close_ref': raw['close_transition'],
                 'reopen_mode': raw['reopen_mode'], 'reopen_ref': raw['reopen_transition'],
                 'resolutions': raw['resolutions'], 'multi_step': raw['multi_step'],
                 'reference_issue': raw['reference_issue'],
                 'fields': {key: {'kind': item.get('kind'), 'value': item.get('value') or ''}
                            for key, item in raw['fields'].items()}}
    else:
        state = {'close_mode': saved.close.mode, 'close_ref': _ref_of(saved.close),
                 'reopen_mode': saved.reopen.mode, 'reopen_ref': _ref_of(saved.reopen),
                 'resolutions': dict(saved.resolutions), 'multi_step': saved.multi_step,
                 'reference_issue': saved.reference_issue or '',
                 'fields': {key: {'kind': item['kind'], 'value': item['value']} for key, item in saved.fields.items()}}
    listed = (validation.choices or {}).get('workflow') if validation is not None else None
    transitions = (listed or {}).get('transitions')
    names = {item['id']: item['name'] for item in transitions or []}
    close = _transition_options(transitions, 'close', state['close_ref'])
    reopen = _transition_options(transitions, 'reopen', state['reopen_ref'])

    known = (listed or {}).get('resolutions')
    reasons = []
    for reason in bindings.WORKFLOW_REASONS:
        chosen = state['resolutions'].get(reason) or ''
        options = list(known or [])
        if chosen and chosen not in options:
            options.insert(0, chosen)
        defaults = wf.DEFAULT_RESOLUTION_NAMES[reason]
        if known is not None:
            folded = {name.casefold(): name for name in known}
            first = next((folded[name.casefold()] for name in defaults if name.casefold() in folded), None)
            default = first or gettext('none of %(names)s', names=', '.join(defaults))
        else:
            default = gettext('the first of %(names)s the project has', names=', '.join(defaults))
        reasons.append({'reason': reason, 'label': REASON_LABEL[reason], 'note': REASON_NOTE[reason],
                        'value': chosen, 'options': options, 'default': default})

    rows, seen = [], {}
    for item in (listed or {}).get('required_fields') or []:
        row = seen.get(item['id'])
        if row is None:
            kind = bindings.FIELD_KIND_OF_TYPE.get(item['type'])
            row = {'id': item['id'], 'name': item['name'], 'type': item['type'], 'kind': kind, 'supported': kind is not None,
                   'required_by': [], 'checked': True, 'allowed': []}
            seen[item['id']] = row
            rows.append(row)
        # The same field on several transitions' screens: the values any of them offers (INTG-06 part A3).
        row['allowed'].extend(c for c in item.get('allowed') or [] if c not in row['allowed'])
        row['required_by'].append(f"{names.get(item['transition_id']) or '#' + item['transition_id']} "
                                  f"({item['transition_id']})")
    for field_id, item in state['fields'].items():
        if field_id not in seen:
            kind = item.get('kind') if item.get('kind') in wf.FIELD_KINDS else None
            rows.append({'id': field_id, 'name': field_id, 'type': kind or '', 'kind': kind, 'supported': kind is not None,
                         'required_by': [], 'checked': False, 'allowed': []})
        row = next(r for r in rows if r['id'] == field_id)
        row['values'] = _field_values(item, row['kind'])
    for row in rows:
        values = row.setdefault('values', [])
        row['value'] = ', '.join(values)
        # A field Jira listed values for is a choice (a select; a checkbox list for an array), the saved value
        # preselected, one Jira no longer offers kept and marked; any other field stays a text box.
        row['options'] = (_choice_options(row['allowed'], values, row['kind'])
                          if row['supported'] and row['allowed'] else None)

    checked_at = None
    stamp = (listed or {}).get('checked_at') or (saved.checked_at if raw is None else None)
    if stamp:
        try:
            checked_at = datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%SZ')
        except ValueError:
            checked_at = None
    key_changed = bool(
        jira_binding and not saved.is_default and form is not None and (
            str(form.get('target_ref') or '').strip().upper() != binding.target_ref.upper()
            or str(form.get('connection_id') or '') != str(binding.connection_id)))
    return {
        'policy': saved,
        'close_label': _rule_label(saved.close, gettext('first transition into Done')),
        'reopen_label': _rule_label(saved.reopen, gettext('first transition into To Do')),
        'close_mode': state['close_mode'], 'reopen_mode': state['reopen_mode'],
        'close_options': close, 'reopen_options': reopen, 'reasons': reasons, 'fields': rows,
        'multi_step': state['multi_step'], 'reference_issue': state['reference_issue'], 'checked_at': checked_at,
        'listed': listed is not None,
        'saved_key': binding.target_ref if jira_binding else '',
        'saved_connection': str(binding.connection_id) if jira_binding else '',
        'has_policy': not saved.is_default, 'key_changed': key_changed,
    }


def _ado_rows(form, validation, binding):
    """What the Azure Boards block draws (INTG-05 part D): the work item types from the last validation (else the
    saved type alone), the selected type, the paths, and the state names validation read."""
    choices = (validation.choices if validation is not None else None) or {}
    saved = binding if binding is not None and binding.connection is not None \
        and binding.connection.provider == 'azure_devops' else None
    work_item_type = form.get('work_item_type') or choices.get('issue_type') or (
        saved.issue_type if saved is not None else None) or ''
    state = choices.get('ado') or (saved.state_names.get('azure_devops')
                                   if saved is not None and isinstance(saved.state_names, dict) else None)
    return {
        'loaded': bool(choices.get('work_item_types')),
        'types': choices.get('work_item_types') or [],
        'work_item_type': str(work_item_type),
        'area_path': form['area_path'] if 'area_path' in form else (saved.area_path if saved is not None else '') or '',
        'iteration_path': form['iteration_path'] if 'iteration_path' in form else (
            saved.iteration_path if saved is not None else '') or '',
        'states': state if isinstance(state, dict) else None,
    }


def _inherited(project, resolved):
    """What the section says when a default answers (ISSUE-AUTOBIND-01 part C): the layer, the Product it came from
    (the Product's own default) and why it offers nothing when it does not; None for every other layer."""
    if resolved.layer not in (targets.LAYER_PRODUCT, targets.LAYER_INSTALLATION):
        return None
    from models.native import NativeProduct
    product = (db.session.get(NativeProduct, project.prod_type_id)
               if project is not None and project.prod_type_id else None)
    return {'layer': resolved.layer,
            'product_id': product.id if product is not None else None,
            'product_name': product.name if product is not None else '',
            'target': resolved.target,
            'problem_text': targets.problem_sentence(resolved.problem) if resolved.problem else ''}


def section_context(project_id, user, *, validation=None, notice=None, form=None, check=False, auto_check=False):
    """What `projects/_issue_tracker_binding.html` renders: the binding, the connections to choose from, the legacy
    targets and mapping, who may change it, and the outcome of the last button (`validation`, `notice`)."""
    from models.native import NativeProject
    project = db.session.get(NativeProject, project_id)
    binding = bindings.binding_for(project_id)
    editable = bindings.may_bind(user, project_id)
    choices = bindings.connection_choices() if editable else []
    # INTG-08 K31: a Project whose repositories are on Bitbucket (which opens no issues) and that has no binding.
    bitbucket_band = binding is None and project is not None and bindings.bitbucket_without_issues(project_id)
    if form is None:
        if binding is not None:
            form = {'connection_id': str(binding.connection_id), 'target_ref': binding.target_ref,
                    'enabled': bool(binding.enabled), 'labels': binding.labels or ''}
        elif bitbucket_band:
            # The one active Jira connection is preselected; with none or several nothing is (a blank row asks).
            jira = bindings.single_jira_choice(choices)
            form = {'connection_id': str(jira.id) if jira is not None else '', 'target_ref': '', 'enabled': True,
                    'labels': ''}
        else:
            first = next((c for c, selectable in choices if selectable), None)
            form = {'connection_id': str(first.id) if first is not None else '', 'target_ref': '', 'enabled': True,
                    'labels': ''}
    # The provider of the connection the select shows first: the server hides the other providers' blocks, so the
    # section reads right before (and without) the script.
    selected = next((c for c, _s in choices if str(c.id) == str(form.get('connection_id'))), None)
    blank = bitbucket_band and not form.get('connection_id')     # K31: the select starts on its blank row
    if selected is None and not blank:
        selected = next((c for c, selectable in choices if selectable), None)
    legacy, mapping, candidate = [], None, None
    if binding is None and project is not None:
        from services.issue_target_service import bound_targets
        legacy = bound_targets(project_id, 'gitlab')
        mapping = bindings.mapping_for_project(project)
        if mapping is not None and editable:
            candidate = bindings.mapping_candidate(mapping)
    connection = binding.connection if binding is not None else None
    # ISSUE-AUTOBIND-01: which layer answers, and why when none does. Computed for the page also while the automatic
    # layer is switched off (`preview`), so the owner sees what turning it on would do; nothing is stored.
    resolved = targets.resolve_target(project_id, preview=True)
    # ISSUE-AUTOBIND-01 part D: an owner who is not admin or sec_admin gets the picker (the repository, the approved list,
    # "use the default") instead of the full form; a Project row off the list is marked for everyone who sees the section.
    staff = approvals.is_staff_binder(user)
    pick = approvals.picker(project_id, binding) if editable and not staff else None
    off_list = pick['off_list'] if pick is not None else approvals.binding_is_off_list(project_id, binding)
    return {
        'project_id': project_id,
        'scope': bindings.SCOPE_PROJECT,
        'staff': staff,
        'picker': pick,
        'off_list': off_list,
        'resolved': resolved,
        'inherited': _inherited(project, resolved),
        'may_default': bindings.may_set_default(user),
        'problem_text': targets.problem_sentence(resolved.problem) if resolved.problem else '',
        'auto_active': resolved.layer == targets.LAYER_AUTOMATIC and resolved.offered() is not None,
        'auto_off': resolved.layer == targets.LAYER_AUTOMATIC and resolved.problem == targets.PROBLEM_SWITCHED_OFF,
        'may_switch': getattr(user, 'role', None) in ('admin', 'sec_admin'),
        'editable': editable,
        'binding': binding,
        'connection': connection,
        'usable': binding is not None and binding.enabled and bindings.takes_issues(connection),
        'choices': choices,
        'bitbucket_band': bitbucket_band,
        'form': form,
        'ref_labels': {c.provider: str(bindings.ref_label(c.provider)) for c, _s in choices},
        'ref_placeholders': {'gitlab': 'group/project', 'github': 'owner/repo', 'jira': 'SEC', 'azure_devops': 'Payments'},
        'selected_provider': selected.provider if selected is not None else None,
        'label_providers': bindings.LABEL_PROVIDERS,
        'validation': validation,
        'notice': notice,
        'legacy': legacy,
        'mapping': mapping,
        'candidate': candidate,
        'candidate_text': bindings.CANDIDATE_TEXT,
        'owners': [] if editable else bindings.project_owner_names(project_id),
        'linked_count': bindings.linked_issue_count(project_id),
        'reason_text': bindings.REASON_TEXT,
        'warning_text': bindings.WARNING_TEXT,
        'class_label': bindings.CLASS_LABEL,
        'jira': _jira_rows(form, validation, binding),
        'ado': _ado_rows(form, validation, binding),
        'no_priority': bindings.NO_PRIORITY,
        # INTG-06 part A2: the Workflow block, and what the result panel is called when a check made it.
        'wf': _workflow_rows(form, validation, binding),
        'panel_check': check,
        'auto_check': auto_check,
        'max_hops': MAX_TRANSITION_HOPS,
        'reason_label': REASON_LABEL,
    }


def _answer(project_id, *, ok, message, tone, validation=None, form=None, status=200, check=False, auto_check=False):
    """JSON with the re-rendered section for the script; otherwise a flash and the project page."""
    if _wants_json():
        context = section_context(project_id, current_user, validation=validation,
                                  notice={'tone': tone, 'text': message}, form=form, check=check,
                                  auto_check=auto_check)
        return jsonify({'ok': ok, 'message': message,
                        'html': render_template(SECTION_TEMPLATE, section=context)}), status
    flash(message, 'success' if tone == 'success' else ('warning' if tone == 'warning' else 'danger'))
    return redirect(url_for('projects.project_page', project_id=project_id, _anchor=ANCHOR))


def _refuse_unless_may_bind(project_id):
    if not bindings.may_bind(current_user, project_id):
        if _wants_json():
            return jsonify({'ok': False, 'message': gettext('Only administrators, the security team and the '
                                                            "project's owners can change its issue tracker "
                                                            'target.')}), 403
        abort(403)
    return None


def _gate_owner(project_id, connection, ref):
    """ISSUE-AUTOBIND-01 part D (plan 6.3): a Project's owner who is neither admin nor sec_admin binds this Project's own
    repository or an approved target, nothing else. The target is the cleaned one, so a malformed form is still the
    form's own error (400) and only a well-formed target outside the list is refused. Raises `OwnerNotAllowed`."""
    if approvals.is_staff_binder(current_user):
        return
    if not approvals.owner_may_target(project_id, connection, ref):
        raise approvals.OwnerNotAllowed('target outside the approved list')


def _not_allowed(project_id, values=None):
    """The 403 for an owner's target outside the list; nothing was written and the tracker was not asked."""
    return _answer(project_id, ok=False, tone='danger', status=403, form=values,
                   message=gettext("Not allowed: an owner can choose this project's repository or a target an "
                                   'administrator approved. Ask an administrator or the security team for another '
                                   'target.'))


def _validation_message(validation):
    text = str(bindings.REASON_TEXT.get(validation.reason, bindings.REASON_TEXT['unknown']))
    if validation.reference:
        text = gettext('%(text)s (reference %(reference)s)', text=text, reference=validation.reference)
    return text


@issue_bindings_bp.route('', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def save(project_id):
    """Save target: validate, then create or change the binding (D4)."""
    _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    values = _form_values()
    try:
        connection = bindings.saved_connection(values['connection_id'])
        ref = bindings.clean_target_ref(connection.provider, values['target_ref'])
        _gate_owner(project_id, connection, ref)
        if not approvals.is_staff_binder(current_user):
            # An owner chooses a target; the provider fields (labels, issue type, security level, workflow) are an
            # administrator's refinement, so a form that carries them is read for its connection and target only.
            binding, validation, created = bindings.save_binding(
                project_id, connection.id, ref, enabled=values['enabled'], actor=human_actor(current_user),
                detail='owner chose an allowed target')
        else:
            # INTG-06 part A2: the Workflow block's policy is parsed before anything is written, so a policy that does
            # not parse saves neither it nor the target.
            policy = bindings.policy_from_form(connection, values['workflow'])
            jira = bindings.clean_jira_fields(values)
            if policy is not None:
                jira['workflow'] = policy
            binding, validation, created = bindings.save_binding(
                project_id, values['connection_id'], values['target_ref'], enabled=values['enabled'],
                actor=human_actor(current_user), labels=values['labels'], jira=jira,
                ado=bindings.clean_ado_fields(values))
            if policy is not None:
                policy = bindings.stamped_policy(policy, bindings.jira_policy(binding), validation)
                if policy.to_json() != bindings.jira_policy(binding).to_json():
                    bindings.save_jira_policy(project_id, policy.to_json(), actor=human_actor(current_user))
    except approvals.OwnerNotAllowed:
        db.session.rollback()
        return _not_allowed(project_id, values)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        # A policy value Jira does not offer (INTG-06 part A3) brings the check that found it: the form is drawn again
        # with the lists, the value marked.
        return _answer(project_id, ok=False, message=exc.user_message(), tone='danger', form=values, status=400,
                       validation=getattr(exc, 'validation', None))
    except bindings.BindingRefused as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, tone='danger', validation=exc.validation, form=values, status=422,
                       message=gettext('Not saved: %(reason)s', reason=_validation_message(exc.validation)))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_SAVE', exc)
        return _answer(project_id, ok=False, tone='danger', form=values, status=500,
                       message=gettext('The target could not be saved (reference %(reference)s).',
                                       reference=reference))
    if validation.ok:
        message = gettext('Target saved and validated.') if not created else gettext('Target bound and validated.')
        tone = 'success'
    else:
        message = gettext('Target saved, but not validated: %(reason)s', reason=_validation_message(validation))
        tone = 'warning'
    return _answer(project_id, ok=True, message=message, tone=tone, validation=validation)


@issue_bindings_bp.route('/validate', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def validate(project_id):
    """Validate: ask the tracker about the target in the form. The saved binding's own target is recorded and
    audited; any other is only checked."""
    _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    values = _form_values()
    try:
        connection = bindings.saved_connection(values['connection_id'])
        ref = bindings.clean_target_ref(connection.provider, values['target_ref'])
        _gate_owner(project_id, connection, ref)
        jira = bindings.clean_jira_fields(values)
        ado = bindings.clean_ado_fields(values)
        binding = bindings.binding_for(project_id)
        # INTG-06 part A2: the Workflow block's policy (not saved here) is what a reference issue is checked with.
        policy = bindings.policy_from_form(connection, values['workflow'])
        if policy is not None:
            jira['workflow'] = policy
        if (binding is not None and binding.connection_id == connection.id
                and binding.target_ref.casefold() == ref.casefold()
                and (connection.provider != 'jira' or (bindings.same_jira_fields(binding, jira) and (
                    policy is None or bindings.same_policy(policy, bindings.jira_policy(binding)))))
                and (connection.provider != 'azure_devops' or bindings.same_ado_fields(binding, ado))):
            validation = bindings.validate_saved(binding, actor=human_actor(current_user))
        elif connection.provider == 'jira':
            # INTG-05 part C: the form's issue type, level or priorities differ from the saved ones: the check is
            # shown for them, and Save target records it.
            validation = bindings.validate_target(connection, ref, fields=jira)
        elif connection.provider == 'azure_devops':
            # INTG-05 part D: the same for the work item type and the paths.
            validation = bindings.validate_target(connection, ref, fields=ado)
        else:
            validation = bindings.validate_target(connection, ref)
    except approvals.OwnerNotAllowed:
        db.session.rollback()
        return _not_allowed(project_id, values)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, message=exc.user_message(), tone='danger', form=values, status=400)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_VALIDATE', exc)
        return _answer(project_id, ok=False, tone='danger', form=values, status=500,
                       message=gettext('The target could not be validated (reference %(reference)s).',
                                       reference=reference))
    if validation.ok:
        message, tone = gettext('The target exists and takes issues.'), 'success'
    else:
        message = _validation_message(validation)
        tone = 'danger' if validation.blocking else 'warning'
    return _answer(project_id, ok=validation.ok, message=message, tone=tone, validation=validation, form=values)


@issue_bindings_bp.route('/check-automatic', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def check_automatic(project_id):
    """Check (ISSUE-AUTOBIND-01 part A): ask the tracker about the target the repository address gives, now. It
    stores nothing: no binding, no validation stamp, no audit row. Works while the automatic switch is off, so the
    target can be looked at before the switch is turned on."""
    _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    resolved = targets.resolve_target(project_id, preview=True)
    target = resolved.target if resolved.layer == targets.LAYER_AUTOMATIC else None
    if target is None:
        if resolved.layer == targets.LAYER_PROJECT:
            message = gettext("This project has a target of its own, so there is no automatic target to check.")
        elif resolved.layer in targets.ROW_LAYERS:
            message = gettext('This project inherits a default target, so there is no automatic target to check.')
        else:
            message = gettext('This project has no automatic target to check. %(reason)s',
                              reason=targets.problem_sentence(resolved.problem))
        return _answer(project_id, ok=False, message=message, tone='warning', status=409)
    try:
        validation = bindings.validate_target(target.connection, target.ref)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_VALIDATE', exc)
        return _answer(project_id, ok=False, tone='danger', status=500,
                       message=gettext('The target could not be validated (reference %(reference)s).',
                                       reference=reference))
    if validation.ok:
        message, tone = gettext('The target exists and takes issues.'), 'success'
    else:
        message = _validation_message(validation)
        tone = 'danger' if validation.blocking else 'warning'
    return _answer(project_id, ok=validation.ok, message=message, tone=tone, validation=validation,
                   auto_check=True)


@issue_bindings_bp.route('/check-workflow', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def check_workflow(project_id):
    """Check workflow (INTG-06 part A2, D9): read the reference issue and its transitions and say what closing and
    reopening an issue like it would do under the form's own, unsaved policy. Nothing is posted to Jira and nothing
    is saved; the answer draws the lists the Workflow block chooses from."""
    _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    values = _form_values()
    try:
        connection = bindings.saved_connection(values['connection_id'])
        if connection.provider != 'jira':
            raise bindings.BindingInputError(N_('The workflow is checked for a Jira target only.'))
        ref = bindings.clean_target_ref(connection.provider, values['target_ref'])
        _gate_owner(project_id, connection, ref)
        binding = bindings.binding_for(project_id)
        policy = bindings.policy_from_form(connection, values['workflow'])
        if policy is None:
            policy = bindings.jira_policy(binding) if binding is not None else None
        issue_type_id = (bindings.clean_jira_fields(values)['issue_type_id']
                         or (binding.issue_type_id if binding is not None else None))
        validation = bindings.check_form_workflow(connection, ref, policy, issue_type_id=issue_type_id)
    except approvals.OwnerNotAllowed:
        db.session.rollback()
        return _not_allowed(project_id, values)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, message=exc.user_message(), tone='danger', form=values, status=400)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_CHECK_WORKFLOW', exc)
        return _answer(project_id, ok=False, tone='danger', form=values, status=500,
                       message=gettext('The workflow could not be checked (reference %(reference)s).',
                                       reference=reference))
    if not validation.ok:
        message, tone = _validation_message(validation), 'warning'
    elif validation.warnings:
        message = ngettext('Workflow checked, with %(num)s warning.', 'Workflow checked, with %(num)s warnings.',
                           len(validation.warnings))
        tone = 'warning'
    else:
        message, tone = gettext('Workflow checked: closing and reopening are ready.'), 'success'
    return _answer(project_id, ok=validation.ok, message=message, tone=tone, validation=validation, form=values,
                   check=True)


@issue_bindings_bp.route('/owner-pick', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def owner_pick(project_id):
    """The owner's select (ISSUE-AUTOBIND-01 part D, plan 6.3): this project's repository, an approved target, or "use
    the default for this project" (the Project's row is removed). The target comes from the server's own rows (the
    repository's address, the approval entry); a value the select does not offer for this Project is 403 and nothing is
    written. Admin and sec_admin may use it too; they also keep the full form."""
    _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    choice = (request.form.get('binding_pick') or '').strip()
    try:
        outcome, _binding, validation = approvals.owner_pick(project_id, choice, actor=human_actor(current_user))
    except approvals.OwnerNotAllowed:
        db.session.rollback()
        return _not_allowed(project_id)
    except bindings.BindingInputError as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, message=exc.user_message(), tone='danger', status=400)
    except bindings.BindingRefused as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, tone='danger', validation=exc.validation, status=422,
                       message=gettext('Not saved: %(reason)s', reason=_validation_message(exc.validation)))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_PICK', exc)
        return _answer(project_id, ok=False, tone='danger', status=500,
                       message=gettext('The target could not be saved (reference %(reference)s).',
                                       reference=reference))
    if outcome == 'removed':
        return _answer(project_id, ok=True, tone='success',
                       message=gettext('Target removed. This project now uses its default.'))
    if outcome == 'none':
        return _answer(project_id, ok=True, tone='warning',
                       message=gettext('This project already uses its default: it has no target of its own.'))
    if outcome == 'kept':
        return _answer(project_id, ok=True, tone='warning', message=gettext('Nothing changed: the target stays.'))
    if validation.ok:
        message, tone = gettext('Target saved and validated.'), 'success'
    else:
        message = gettext('Target saved, but not validated: %(reason)s', reason=_validation_message(validation))
        tone = 'warning'
    return _answer(project_id, ok=True, message=message, tone=tone, validation=validation)


@issue_bindings_bp.route('/delete', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def delete(project_id):
    """Remove target: the Project has no target until one is bound again; its linked issues stay (D19)."""
    _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    try:
        removed = bindings.delete_binding(project_id, actor=human_actor(current_user))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_DELETE', exc)
        return _answer(project_id, ok=False, tone='danger', status=500,
                       message=gettext('The target could not be removed (reference %(reference)s).',
                                       reference=reference))
    if not removed:
        return _answer(project_id, ok=False, tone='warning', message=gettext('This project has no target to remove.'))
    return _answer(project_id, ok=True, tone='success',
                   message=gettext('Target removed. Issues cannot be opened for this project until a target is '
                                   'bound again.'))


@issue_bindings_bp.route('/convert', methods=['POST'])
@login_required
@require_product_access('owner', resource='product_via_project_kwarg')
def convert(project_id):
    """Convert to this binding: the Project's legacy project mapping becomes its binding (D2), validated first."""
    project = _project_or_404(project_id)
    refused = _refuse_unless_may_bind(project_id)
    if refused is not None:
        return refused
    mapping = bindings.mapping_for_project(project)
    if mapping is None:
        return _answer(project_id, ok=False, tone='warning', status=400,
                       message=gettext('This project has no project mapping to convert.'))
    try:
        _binding, validation, _created = bindings.convert_mapping(mapping, actor=human_actor(current_user))
    except bindings.BindingInputError as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, message=exc.user_message(), tone='danger', status=400)
    except bindings.BindingRefused as exc:
        db.session.rollback()
        return _answer(project_id, ok=False, tone='danger', validation=exc.validation, status=422,
                       message=gettext('Not converted: %(reason)s', reason=_validation_message(exc.validation)))
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('ISSUE_BINDING_CONVERT', exc)
        return _answer(project_id, ok=False, tone='danger', status=500,
                       message=gettext('The mapping could not be converted (reference %(reference)s).',
                                       reference=reference))
    if validation.ok:
        return _answer(project_id, ok=True, tone='success', validation=validation,
                       message=gettext('The project mapping is now this project\'s binding.'))
    return _answer(project_id, ok=True, tone='warning', validation=validation,
                   message=gettext('The project mapping is now this project\'s binding, but it was not validated: '
                                   '%(reason)s', reason=_validation_message(validation)))
