"""SCANCFG-01 phase 4 and SCANCFG-02 part 2: scan definitions pages (internal plan SCANCFG-01,
internal plan SCANCFG-02).

`/project/<id>/scan-definitions` lists the saved scan definitions of one project and, for the people who may change
them, creates, edits, disables, enables and deletes them and shows each one's revision history. Thin by design: every
write goes through `services/scan_definition_service.py` (the one validator, the audit row, the revision), the form is
generated from the option catalogue by `services/scan_definition_form.py`.

Access: the list is the project page's own (a viewer of the project and up, a project the exclusion policy hides is a
404). Everything that changes a definition, the form pages and the revision history (it names who changed what) is
`scan_definition_service.can_manage`: the project's maintainers and owners, an admin or a sec_admin (K3). A refusal
there is a 403; the service checks the same rule again on every write.

SCANCFG-02: the same pages, one more owner. `/product/<id>/scan-templates` lists, creates, edits and shows the history
of a Product's templates with the same templates and handlers (a `_Scope` says whose definitions a page is about): a
viewer of the Product reads the list, `can_manage_template` (the Product's maintainers and owners, an admin or a
sec_admin) writes, a refusal is a 403. On the Project's page the templates its Product gives are listed apart
("Inherited from <Product>") with three actions, each one a service write with its audit row: "Override" (the new
definition form, filled from the template, the name locked), "Turn off here" (a turned-off Project row of the same
name, K2) and "Turn on again" (deletes that row).
"""
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required
from sqlalchemy.orm import joinedload

from models import db
from services import manual_scan_service as ms
from services import scan_definition_form as forms
from services import scan_definition_service as sds
from services.scope_options_service import options_from_rows
from utils.auth import require_product_access
from utils.errors import log_internal_error

scan_definitions_bp = Blueprint('scan_definitions', __name__)


class _Scope:
    """Whose definitions a page is about: one Project's rows, or one Product's templates (SCANCFG-02). It names the
    endpoints and the id they take, so the three templates (list, form, history) serve both."""

    _ENDPOINTS = {
        False: {
            'list': 'scan_definitions.project_definitions', 'new': 'scan_definitions.new_definition',
            'edit': 'scan_definitions.edit_definition', 'history': 'scan_definitions.definition_history',
            'enable': 'scan_definitions.enable_definition', 'disable': 'scan_definitions.disable_definition',
            'delete': 'scan_definitions.delete_definition'},
        True: {
            'list': 'scan_definitions.product_templates', 'new': 'scan_definitions.new_template',
            'edit': 'scan_definitions.edit_template', 'history': 'scan_definitions.template_history',
            'enable': 'scan_definitions.enable_template', 'disable': 'scan_definitions.disable_template',
            'delete': 'scan_definitions.delete_template'},
    }

    def __init__(self, *, project=None, product=None):
        self.project = project
        self.product = product if project is None else project.product
        self.is_template = project is None
        self._endpoints = self._ENDPOINTS[self.is_template]
        self.id = product.id if self.is_template else project.id
        self.owner_name = self.product.name if self.is_template else project.name
        self._access_level = None

    @property
    def access_level(self):
        """The current user's access level on the Project, resolved once per request (a template has none). Staff
        roles are answered by `can_manage` and `can_run_scans` before the level matters, so they cost no lookup."""
        if self._access_level is None:
            if getattr(current_user, 'role', None) in sds.STAFF_ROLES:
                self._access_level = 'owner'
            else:
                from services.access_service import get_project_access_level
                self._access_level = get_project_access_level(current_user, self.id) or ''
        return self._access_level

    def url(self, action, **values):
        key = 'product_type_id' if self.is_template else 'project_id'
        return url_for(self._endpoints[action], **{key: self.id}, **values)

    @property
    def can_manage(self):
        if self.is_template:
            return sds.can_manage_template(current_user, self.id)
        return sds.can_manage(current_user, self.id, level=self.access_level)

    def require_manager(self):
        if not self.can_manage:
            abort(403)

    @property
    def owner_kwargs(self):
        return {'product_type_id': self.id} if self.is_template else {'project_id': self.id}

    def environments(self):
        """(id, name) of the project's environments; a template is bound to none."""
        return [] if self.is_template else _environments(self.id)

    def definition_of(self, definition_id):
        """The live definition, 404 when it is missing or belongs to another owner (an id never crosses projects, and
        a Project's page never opens a template)."""
        try:
            definition = sds.get_definition(db.session, definition_id)
        except sds.ScanDefinitionNotFound:
            abort(404)
        owner_id = definition.product_type_id if self.is_template else definition.project_id
        if owner_id != self.id:
            abort(404)
        return definition


def _visible_project(project_id):
    """The project with its portfolio, or 404 when it does not exist or the exclusion policy hides it."""
    from models.native import NativeProject
    from services.project_policy_service import ProjectPolicyService
    project = (db.session.query(NativeProject).options(joinedload(NativeProject.product))
               .filter(NativeProject.id == project_id).first())
    if project is None or ProjectPolicyService.evaluate_project(project).is_excluded:
        abort(404)
    return project


def _project_scope(project_id):
    return _Scope(project=_visible_project(project_id))


def _product_scope(product_type_id):
    from models.native import NativeProduct
    product = db.session.get(NativeProduct, product_type_id)
    if product is None:
        abort(404)
    return _Scope(product=product)


def _environments(project_id):
    """(id, name) of the project's environments, resolved through `product_id` (never the engagement chain)."""
    from models.native import NativeEnvironment
    return (db.session.query(NativeEnvironment.id, NativeEnvironment.name)
            .filter(NativeEnvironment.product_id == project_id)
            .order_by(NativeEnvironment.name.asc(), NativeEnvironment.id.asc()).all())


def _template_to_override(scope):
    """The live template named by `from_template`, or None; 404 when it is not one of this Project's Product."""
    template_id = request.values.get('from_template', type=int)
    if template_id is None or scope.is_template:
        return None
    try:
        template = sds.get_definition(db.session, template_id)
    except sds.ScanDefinitionNotFound:
        abort(404)
    if not sds.is_template(template) or template.product_type_id != scope.project.prod_type_id:
        abort(404)
    return template


# -- list ----------------------------------------------------------------------------------------------------------------

def _rows(scope, definitions, activity=None):
    environment_names = dict(scope.environments())
    activity = activity or {}
    dast = None
    if any(definition.scanner in sds.DEFINITION_ONLY_SCANNERS for definition in definitions):
        # DAST-20: a ZAP definition is started and scheduled only by the people `dast_scan_service.can_start` names
        # (Q2: maintainer, owner, staff; not a developer, not a read-only role), and only while this installation runs
        # ZAP. Both buttons follow that one rule; when ZAP does not run, those people read why instead of the buttons.
        from services import dast_scan_service
        may_start = (not scope.is_template
                     and dast_scan_service.can_start(current_user, scope.id, level=scope.access_level))
        reason = dast_scan_service.not_running_reason() if may_start else None
        dast = {'may_start': may_start, 'runs': may_start and reason is None,
                'reason': reason.user_message() if reason is not None else None}
    return [{'definition': definition, 'summary': forms.summary_lines(definition.scanner, definition),
             'environment_name': environment_names.get(definition.environment_id),
             'dast': dast if definition.scanner in sds.DEFINITION_ONLY_SCANNERS else None,
             'runnable': (bool(dast and dast['runs']) if definition.scanner in sds.DEFINITION_ONLY_SCANNERS else True),
             'activity': activity.get(definition.id) or {}} for definition in definitions]


def can_run_scans(project, level=None):
    """SCANCFG-03: whether the current user may run (Run now) scans of `project`: the rule of the Run scan form (an
    admin or a sec_admin, the Project's developers, maintainers and owners; never a read-only role, MS-RUN-DEV-01).
    Schedule and Save as definition are `sds.can_manage` (maintainer and up), not this."""
    if project is None or not _not_read_only():
        return False
    if getattr(current_user, 'role', None) in sds.STAFF_ROLES:
        return True
    if level is None:
        from services.access_service import get_project_access_level
        level = get_project_access_level(current_user, project.id)
    return level in ms.SCAN_START_LEVELS


def _not_read_only():
    from utils.roles import is_read_only
    return not is_read_only(current_user)


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def project_definitions(project_id):
    from services import scan_definition_runs as runs
    scope = _project_scope(project_id)
    own, inherited = sds.inherited_view(db.session, scope.project)
    for entry in inherited:
        entry['summary'] = forms.summary_lines(entry['template'].scanner, entry['template'])
    # SCANCFG-03: each row's last run and next scheduled run, two statements for the whole list.
    activity = runs.activity(db.session, scope.project, list(own) + [entry['template'] for entry in inherited])
    for entry in inherited:
        entry['activity'] = activity.get(entry['template'].id) or {}
    can_manage = scope.can_manage
    return render_template('scan_definitions/list.html', scope=scope, project=scope.project, portfolio=scope.product,
                           rows=_rows(scope, own, activity), inherited=inherited, can_manage=can_manage,
                           # MS-RUN-DEV-01: the Run scan form's rule (developer and up), not the writers' `can_manage`.
                           can_run=can_run_scans(scope.project, scope.access_level), status_labels=ms.STATUS_LABELS,
                           status_tones=ms.STATUS_TONES)


@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates')
@login_required
@require_product_access('viewer', resource='product_type')
def product_templates(product_type_id):
    scope = _product_scope(product_type_id)
    return render_template('scan_definitions/list.html', scope=scope, project=None, portfolio=scope.product,
                           rows=_rows(scope, sds.list_templates(db.session, product_type_id)), inherited=[],
                           can_manage=scope.can_manage, can_run=False, status_labels=ms.STATUS_LABELS,
                           status_tones=ms.STATUS_TONES)


# -- form ----------------------------------------------------------------------------------------------------------------

def _registry_choices(scope):
    """MS-07C-SEL: the image registry logins a Trivy Image definition of this scope may keep (id, name, host): a
    Project's, those it may use; a Product's template, those open to every Project or bound to the Product."""
    if scope.is_template:
        return ms.image_registry_definition_choices(product_id=scope.product.id)
    return ms.image_registry_definition_choices(project_id=scope.project.id)


def _login_choices(scope):
    """DAST-20-D: the scan logins a ZAP definition of this Project may keep (its Product's, turned on: id, name, host).
    A Product's template has no ZAP definition, so none."""
    if scope.is_template:
        return []
    from services import dast_login_service
    return dast_login_service.choices_for_project(db.session, scope.project.id)


def _render_form(scope, *, scanner, definition=None, values=None, error=None, status=200, template=None):
    settings = ms.get_settings(current_app)
    source = definition if definition is not None else template
    if scanner is not None and values is None:
        values = forms.definition_values(scanner, source) if source is not None else {}
    name_locked = template is not None
    runs, schedules = [], []
    if definition is not None:
        # SCANCFG-03: what this definition ran and the schedules that run it (two statements). A Project's row runs in
        # that Project only; a template's runs are listed with their Project.
        from services import scan_definition_runs as definition_runs
        runs = definition_runs.recent_runs(db.session, definition.id,
                                           project_id=None if scope.is_template else scope.id)
        schedules = definition_runs.schedules_using(db.session, definition.id)
    return render_template(
        'scan_definitions/form.html', scope=scope, project=scope.project, portfolio=scope.product, scanner=scanner,
        definition=definition, template=template, name_locked=name_locked, values=values or {},
        runs=runs, schedules=schedules, status_labels=ms.STATUS_LABELS, status_tones=ms.STATUS_TONES,
        weekday_names=_weekday_names() if schedules else (),
        fields=forms.form_fields(scanner, settings, values,
                                 registry_choices=_registry_choices(scope) if scanner == 'Trivy Image' else None,
                                 login_choices=_login_choices(scope) if scanner == sds.ZAP else None)
        if scanner else [],
        extra_flags=forms.allowed_extra_flags(scanner) if scanner else [],
        scanners=forms.scanners(templates=scope.is_template),
        # SELECTOR-STD-01 A14: the Project's Environments (the rows `_environments` reads; a maintainer of the Project sees
        # them all) as the control's set. `sds._validate_environment` is the POST's check (the Environment is the Project's).
        environment_options=options_from_rows('manage', 'environment', environments=scope.environments(),
                                              project_id=None if scope.is_template else scope.id),
        error=error,
        zap_confirmation=_zap_confirmation(definition),
        name_value=template.name if name_locked else (values or {}).get('name', definition.name if definition else ''),
        environment_value=(values or {}).get('environment_id', definition.environment_id if definition else None),
        enabled_value=(values or {}).get('enabled', definition.enabled if definition else True),
        expected_version=definition.version if definition is not None else None), status


def _zap_confirmation(definition):
    """Who confirmed active mode on a stored ZAP definition, when and for which host (the service wrote it), or None."""
    options = (definition.options or {}) if definition is not None else {}
    if not options.get('active_confirmed_by'):
        return None
    return {'by': options.get('active_confirmed_by'), 'at': options.get('active_confirmed_at'),
            'host': options.get('active_confirmed_host')}


def _refusal(exc):
    """A page's text for a refused write: the service's own sentence, or a fixed one with a reference."""
    if isinstance(exc, ms.ManualScanError):
        return exc.user_message()
    reference = log_internal_error('SCAN_DEFINITION_SAVE', exc)
    return gettext('Could not save the scan definition (reference %(reference)s).', reference=reference)


def _posted_with_meta(scanner, form, template=None):
    values = forms.posted_values(scanner, form)
    values['name'] = template.name if template is not None else (form.get('name') or '')
    values['environment_id'] = form.get('environment_id', type=int)
    values['enabled'] = form.get('enabled') == 'on'
    return values


def _weekday_names():
    from routes.manual_scans import _weekday_names as names
    return names()


def _job_values(scope, scanner):
    """SCANCFG-03: the form values of a definition saved from a run without one (`?from_job=<id>`, the job page's
    "Save as definition"): the job's scope, its Semgrep rulesets and a suggested name. None without `from_job`; 404
    for a job of another Project, one that ran several scanners or another scanner than the form's."""
    from models.manual_scan import ManualScanJob
    from services import scan_definition_runs as runs
    job_id = request.args.get('from_job', type=int)
    if job_id is None or scope.is_template:
        return None
    job = db.session.get(ManualScanJob, job_id)
    if job is None or job.project_id != scope.id:
        abort(404)
    saved = runs.job_settings(job)
    if saved.get('scanner') != scanner:
        abort(404)
    values = {'name': saved['name'], 'scope': '\n'.join(saved['scope_paths'])}
    if saved['semgrep_rulesets']:
        values['opt_rulesets'] = saved['semgrep_rulesets']
    return values


def _saved_text(scope):
    return gettext('Scan template saved.') if scope.is_template else gettext('Scan definition saved.')


def _new(scope):
    scope.require_manager()
    template = _template_to_override(scope)
    # An override is a definition of the template's scanner, with the template's name.
    scanner = template.scanner if template is not None else (request.values.get('scanner') or '').strip()
    if scanner not in sds.SCANNER_OPTION_CATALOG or (scope.is_template and scanner == sds.ZAP):
        # The first step: pick the scanner, whose options make the form.
        return _render_form(scope, scanner=None)
    if request.method == 'GET':
        prefill = _job_values(scope, scanner) if template is None else None
        return _render_form(scope, scanner=scanner, template=template, values=prefill)
    arguments = forms.read_form(scanner, request.form)
    if template is not None:
        arguments['name'] = template.name
    try:
        sds.create_definition(db.session, current_user, scanner=scanner, settings=ms.get_settings(current_app),
                              **scope.owner_kwargs, **arguments)
    except Exception as exc:
        db.session.rollback()
        return _render_form(scope, scanner=scanner, values=_posted_with_meta(scanner, request.form, template),
                            error=_refusal(exc), status=getattr(exc, 'http_status', 500), template=template)
    flash(_saved_text(scope), 'success')
    return redirect(scope.url('list'))


def _edit(scope, definition_id):
    scope.require_manager()
    definition = scope.definition_of(definition_id)
    if request.method == 'GET':
        return _render_form(scope, scanner=definition.scanner, definition=definition)
    before = definition.version
    try:
        updated = sds.update_definition(
            db.session, current_user, definition_id, expected_version=request.form.get('expected_version', type=int),
            settings=ms.get_settings(current_app), **forms.read_form(definition.scanner, request.form))
    except Exception as exc:
        db.session.rollback()
        definition = scope.definition_of(definition_id)
        return _render_form(scope, scanner=definition.scanner, definition=definition,
                            values=_posted_with_meta(definition.scanner, request.form), error=_refusal(exc),
                            status=getattr(exc, 'http_status', 500))
    flash(_saved_text(scope) if updated.version != before else gettext('Nothing changed.'),
          'success' if updated.version != before else 'info')
    return redirect(scope.url('list'))


def _change_state(scope, definition_id, write):
    """Run one write (`enable`, `disable` or `delete`) of the service and go back to the list with its outcome."""
    scope.require_manager()
    scope.definition_of(definition_id)
    try:
        write(request.form.get('expected_version', type=int))
    except Exception as exc:
        db.session.rollback()
        flash(_refusal(exc), 'danger')
    return redirect(scope.url('list'))


def _enable(scope, definition_id):
    def write(expected):
        sds.update_definition(db.session, current_user, definition_id, expected_version=expected, enabled=True)
        flash(gettext('Scan template enabled.') if scope.is_template else gettext('Scan definition enabled.'),
              'success')
    return _change_state(scope, definition_id, write)


def _disable(scope, definition_id):
    def write(expected):
        sds.update_definition(db.session, current_user, definition_id, expected_version=expected, enabled=False)
        flash(gettext('Scan template disabled.') if scope.is_template else gettext('Scan definition disabled.'),
              'success')
    return _change_state(scope, definition_id, write)


def _delete(scope, definition_id):
    def write(expected):
        sds.delete_definition(db.session, current_user, definition_id, expected_version=expected)
        flash(gettext('Scan template deleted.') if scope.is_template else gettext('Scan definition deleted.'),
              'success')
    return _change_state(scope, definition_id, write)


def _history(scope, definition_id):
    scope.require_manager()
    definition = scope.definition_of(definition_id)
    environment_names = dict(scope.environments())
    rows = [{'revision': revision, 'summary': forms.summary_lines(definition.scanner, revision),
             'environment_name': environment_names.get(revision.environment_id)}
            for revision in reversed(sds.revisions(db.session, definition_id))]
    return render_template('scan_definitions/history.html', scope=scope, project=scope.project,
                           portfolio=scope.product, definition=definition, rows=rows)


# -- a Project's routes --------------------------------------------------------------------------------------------------

@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/new', methods=['GET', 'POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def new_definition(project_id):
    return _new(_project_scope(project_id))


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:definition_id>/edit',
                           methods=['GET', 'POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def edit_definition(project_id, definition_id):
    return _edit(_project_scope(project_id), definition_id)


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:definition_id>/enable', methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def enable_definition(project_id, definition_id):
    return _enable(_project_scope(project_id), definition_id)


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:definition_id>/disable', methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def disable_definition(project_id, definition_id):
    return _disable(_project_scope(project_id), definition_id)


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:definition_id>/delete', methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def delete_definition(project_id, definition_id):
    return _delete(_project_scope(project_id), definition_id)


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:definition_id>/history')
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def definition_history(project_id, definition_id):
    return _history(_project_scope(project_id), definition_id)


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:template_id>/turn-off', methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def turn_off_template(project_id, template_id):
    """K2: leave the Product's template in this Project (a turned-off Project row of the same name)."""
    scope = _project_scope(project_id)
    scope.require_manager()
    try:
        sds.opt_out_of_template(db.session, current_user, project_id, template_id)
        flash(gettext('The product template is turned off in this project.'), 'success')
    except sds.ScanDefinitionNotFound:
        abort(404)
    except Exception as exc:
        db.session.rollback()
        flash(_refusal(exc), 'danger')
    return redirect(scope.url('list'))


@scan_definitions_bp.route('/project/<int:project_id>/scan-definitions/<int:definition_id>/turn-on', methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_via_project_kwarg')
def turn_on_template(project_id, definition_id):
    """K2: take the template back: delete this Project's turned-off row of the template's name."""
    scope = _project_scope(project_id)
    scope.require_manager()
    try:
        sds.turn_on_template_again(db.session, current_user, project_id, definition_id,
                                   expected_version=request.form.get('expected_version', type=int))
        flash(gettext('The product template applies in this project again.'), 'success')
    except sds.ScanDefinitionNotFound:
        abort(404)
    except Exception as exc:
        db.session.rollback()
        flash(_refusal(exc), 'danger')
    return redirect(scope.url('list'))


# -- a Product's routes --------------------------------------------------------------------------------------------------

@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates/new', methods=['GET', 'POST'])
@login_required
@require_product_access('viewer', resource='product_type')
def new_template(product_type_id):
    return _new(_product_scope(product_type_id))


@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates/<int:definition_id>/edit',
                           methods=['GET', 'POST'])
@login_required
@require_product_access('viewer', resource='product_type')
def edit_template(product_type_id, definition_id):
    return _edit(_product_scope(product_type_id), definition_id)


@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates/<int:definition_id>/enable',
                           methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_type')
def enable_template(product_type_id, definition_id):
    return _enable(_product_scope(product_type_id), definition_id)


@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates/<int:definition_id>/disable',
                           methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_type')
def disable_template(product_type_id, definition_id):
    return _disable(_product_scope(product_type_id), definition_id)


@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates/<int:definition_id>/delete',
                           methods=['POST'])
@login_required
@require_product_access('viewer', resource='product_type')
def delete_template(product_type_id, definition_id):
    return _delete(_product_scope(product_type_id), definition_id)


@scan_definitions_bp.route('/product/<int:product_type_id>/scan-templates/<int:definition_id>/history')
@login_required
@require_product_access('viewer', resource='product_type')
def template_history(product_type_id, definition_id):
    return _history(_product_scope(product_type_id), definition_id)
