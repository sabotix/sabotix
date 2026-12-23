"""DAST routing (DAST-02): a Product's page for its DAST routing rules and the findings no rule takes.

- Part 1: the findings that stayed unrouted, grouped by host and path, and the rules with what they routed.
- Part 2: writing rules. A rule routes the uploads after it.
- Part 3: moving the findings a rule covers now, with a live preview (`preview`, JSON), and undoing a move
  (`services/dast_route_move_service`).
- DAST-07: moving a whole scan to another Project of the same Product without a rule (`scan_move`), the Product's
  recent scan moves and their undo (`scan_moves`). The right is the two Projects', not the Product's rules right.
- DAST-20-A: the Hosts tab, the DAST host allow-list (`services/dast_scan_host_service`): any signed-in user reads it;
  a Product's rows are written by the Product's owner, an admin or a sec_admin, the installation-wide rows by an admin
  only (a Product maintainer writes rules, not hosts). Every write is one commit with its audit row.
- DAST-04: the Suggestions tab (`services/dast_route_suggestion_service`), its dismissal memory, and the sources a
  person loads for it (`services/dast_route_sources`: an Ingress or HTTPRoute list, an OpenAPI document) or reads
  from a Project's repository on request (part 4, `fetch_source`). None of these endpoints writes a rule.

The work is in `services/dast_route_service`; who may do what is `ActionCapabilityService` (view: any signed-in user,
with the counts limited to the Projects the user can see; manage: admin, sec_admin or the Product's maintainer or
owner). Every write is one commit with its audit rows.
"""
from flask import Blueprint, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_babel import gettext, ngettext
from flask_login import current_user, login_required

from models import db
from models.native import NativeProduct, NativeProject
from services import dast_route_move_service as moves
from services import dast_route_service as routing
from services import dast_route_sources as sources
from services import dast_route_suggestion_service as suggestions
from services import dast_login_service as logins
from services import dast_scan_host_service as hosts
from services.action_capability_service import ActionCapabilityService
from services.scope_options_service import options_for, options_from_rows, require_offered
from utils.errors import AdminInputError

dast_routing_bp = Blueprint('dast_routing', __name__)

TABS = ('unrouted', 'rules', 'suggestions', 'hosts')


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing')
@login_required
def index(product_type_id):
    product = db.session.get(NativeProduct, product_type_id)
    if product is None:
        abort(404)
    if not ActionCapabilityService.can_product_view_dast_routes(db.session, current_user, product_type_id):
        abort(403)
    tab = request.args.get('tab', 'unrouted')
    if tab not in TABS:
        tab = 'unrouted'
    can_manage = bool(ActionCapabilityService.can_product_manage_dast_routes(db.session, current_user,
                                                                             product_type_id))
    # DAST-04 (K4 a): the Suggestions tab is for those who may write rules; a viewer gets neither the tab nor its
    # count, and asking for it by URL is refused.
    if tab == 'suggestions' and not can_manage:
        abort(403)
    scope = routing.visible_project_ids(current_user, product_type_id)
    # DAST-04 part 4: the Projects whose repository the Sources card can read from (manage only; reads nothing).
    repository_projects = (sources.repository_projects(db.session, product_type_id)
                           if can_manage and tab == 'suggestions' else [])
    # DAST-20-A: the Hosts tab is read by everyone who reads the page; its writes are the owners' (host_rights).
    host_view = _host_view(product_type_id) if tab == 'hosts' else None
    return render_template(
        'dast_routing/index.html',
        product=product,
        tab=tab,
        host_view=host_view,
        overview=routing.unrouted_overview(db.session, product_type_id, scope),
        rules=routing.rule_stats(db.session, product_type_id, scope),
        # Built only for the Suggestions tab (SEC-082b I10): it reads every unrouted and unmarked DAST finding and the
        # sources; the other tabs show the tab without its count.
        suggestions=(suggestions.build_suggestions(db.session, product_type_id, scope)
                     if can_manage and tab == 'suggestions' else None),
        can_manage=can_manage,
        source_retention_days=sources.DAST_SOURCE_RETENTION_DAYS,
        repository_projects=repository_projects,
        repository_options=_repository_options(repository_projects),
        repository_option_state=_repository_option_state(repository_projects),
        repository_max_files=sources.REPOSITORY_MAX_FILES,
    )


def _repository_options(entries):
    """SELECTOR-STD-01: the Sources card's Project picker and the fetch POST's `require_offered` are built from the same
    rows `sources.repository_projects` read (the Product's Projects with a repository address), wrapped without a new
    statement. A Project of the Product without an address is not in the set, so a POST naming it is a 403.
    `tests/test_scope_pickers_option_sets.py` holds these rows to `options_for(user, 'manage')` of the Product."""
    return options_from_rows('manage', 'project', projects=[(entry['id'], entry['name']) for entry in entries])


def _repository_option_state(entries) -> dict:
    """What each option of that picker adds to its name: the repository and the provider, and for a repository that
    cannot be read now, a disabled option with the reason as its title (`ui.scope_select`, `option_state`)."""
    state = {}
    for entry in entries:
        parts = [entry['repository']]
        if entry['provider_label']:
            parts.append(entry['provider_label'])
        if not entry['readable']:
            parts.append(gettext('cannot be read'))
        state[entry['id']] = {'suffix': ' · '.join(part for part in parts if part),
                              'disabled': not entry['readable'], 'title': entry['reason'] or ''}
    return state


def _host_view(product_type_id) -> dict:
    """What the Hosts tab shows (DAST-20-A): the Product's rows, the installation-wide rows, the hosts of the Product's
    routing rules that are not listed yet (one-click suggestions, for those who may write hosts) and who may write what."""
    can_product = bool(ActionCapabilityService.can_product_manage_dast_hosts(db.session, current_user,
                                                                             product_type_id))
    return {
        'rows': hosts.list_product_rows(db.session, product_type_id),
        'installation_rows': hosts.list_installation_rows(db.session),
        'suggested': hosts.suggest_from_rules(db.session, product_type_id) if can_product else [],
        'can_product': can_product,
        'can_installation': hosts.can_manage_installation_hosts(current_user),
        'schemes': hosts.SCHEMES,
        # DAST-20-D: the Product's scan logins (name, host, kind, client id; never the secret), written by the same
        # people as its hosts.
        'logins': logins.list_rows(db.session, product_type_id),
        'login_kinds': logins.KINDS,
    }


# -- part 2: writing rules ----------------------------------------------------------------------------------------------

def _managed_product(product_type_id):
    """The Product, when the current user may manage its rules: 404 for an unknown one, 403 otherwise."""
    product = db.session.get(NativeProduct, product_type_id)
    if product is None:
        abort(404)
    if not ActionCapabilityService.can_product_manage_dast_routes(db.session, current_user, product_type_id):
        abort(403)
    return product


def _rule_or_404(product_type_id, rule_id):
    try:
        return routing.get_route(db.session, product_type_id, rule_id)
    except routing.DastRouteError:
        abort(404)


def _rules_tab(product_type_id):
    return redirect(url_for('dast_routing.index', product_type_id=product_type_id, tab='rules'))


def _preview(product, values, rule_id=None) -> dict:
    """What moving the rule the form holds would do: the preview panel's HTML and the labels that follow its count.
    Reads only. The same `plan_move` the move runs, so the preview and the move count the same findings."""
    plan, error = None, None
    if values['host'] and values['target_project_id'] is not None:
        try:
            host, prefix = routing.validate_route(db.session, product_id=product.id, host=values['host'],
                                                  path_prefix=values['path_prefix'],
                                                  target_project_id=values['target_project_id'], route_id=rule_id)
            plan = moves.plan_move(db.session, product.id,
                                   moves.draft_rule(host, prefix, values['target_project_id'], rule_id))
        except routing.DastRouteError as exc:
            error = exc.user_message()
    count = plan.count if plan is not None else 0
    movable = plan is not None and count > 0 and not plan.target_excluded
    labels = {rule.id: moves.rule_label(rule) for rule in routing.routes_for_product(db.session, product.id)}
    html = render_template('dast_routing/_preview.html', plan=plan, error=error, rule_labels=labels,
                           sources=plan.sources() if plan is not None else [],
                           sample=plan.sample() if plan is not None else [])
    editing = rule_id is not None
    return {
        'ok': plan is not None, 'count': count, 'movable': movable, 'html': html,
        'move_label': ngettext('Move the %(num)s finding this rule covers now',
                               'Move the %(num)s findings this rule covers now', count),
        'submit_label': gettext('Save') if editing else gettext('Create rule'),
        'submit_move_label': (ngettext('Save and move %(num)s finding', 'Save and move %(num)s findings', count)
                              if editing else
                              ngettext('Create rule and move %(num)s finding', 'Create rule and move %(num)s findings',
                                       count)),
    }


def _target_options(product):
    """The Projects of this Product the person may send findings to: the Projects of the same Product they may manage
    (SELECTOR-STD-01 A18). A Product's maintainer or owner manages all of them; an admin or sec_admin too. The form draws
    exactly this set and `_save` asks `require_offered` over it, so a Project of another Product is refused for any
    caller (`validate_route` still checks the membership underneath)."""
    return options_for(current_user, 'manage', kind='project', product_id=product.id)


def _render_form(product, values, rule=None, status=200):
    project_options = _target_options(product)
    stats, rule_moves, suggestion = None, [], None
    if rule is not None:
        scope = routing.visible_project_ids(current_user, product.id)
        stats = next((row for row in routing.rule_stats(db.session, product.id, scope) if row['id'] == rule.id), None)
        rule_moves = [(move, moves.undo_blocker(db.session, move)) for move in moves.moves_for_route(db.session,
                                                                                                        rule.id)]
    elif values.get('via'):
        # DAST-04: the form opened from a suggestion's Accept link shows what it was prefilled from. Reads only.
        suggestion = suggestions.find_suggestion(db.session, product.id, values['host'], values['path_prefix'],
                                                 routing.visible_project_ids(current_user, product.id))
    return render_template('dast_routing/rule_form.html', product=product, values=values, rule=rule, stats=stats,
                           project_options=project_options, preview=_preview(product, values, rule.id if rule else None),
                           rule_moves=rule_moves, suggestion=suggestion), status


def _via(value):
    """The suggestion kind an Accept link or the form carries (`via`), or None for anything else."""
    return value if value in suggestions.VIA_KINDS else None


def _form_values():
    return {'host': request.form.get('host', '').strip(), 'path_prefix': request.form.get('path_prefix', '').strip(),
            'target_project_id': request.form.get('target_project_id', type=int),
            'enabled': request.form.get('enabled') == 'on', 'move': request.form.get('move') == 'on',
            'via': _via(request.form.get('via'))}


def _save(product, values, rule=None):
    """Save the form; a redirect to the rules tab, or the form again with the reason."""
    if values['target_project_id'] is not None:
        # 403 for a Project outside the offered set (another Product's, or one the person may not manage), 404 for an
        # unknown id: before anything is written. An empty choice is the form's own refusal below.
        require_offered(_target_options(product), 'project', values['target_project_id'])
    try:
        if values['target_project_id'] is None:
            raise routing.DastRouteError(gettext('Choose the Project the rule sends findings to.'))
        # With a move, its locks come before the rule row is written (dast_route_move_service.lock_move).
        saved, move = moves.save_rule(db.session, product.id, host=values['host'], path_prefix=values['path_prefix'],
                                      target_project_id=values['target_project_id'], enabled=values['enabled'],
                                      route_id=rule.id if rule is not None else None, move=values['move'],
                                      actor=current_user, via=values.get('via'))
        db.session.commit()
    except routing.DastRouteError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return _render_form(product, values, rule, status=400)
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST routing rule save failed; nothing was written.')
        flash(gettext('The rule could not be saved; nothing was changed.'), 'danger')
        return _render_form(product, values, rule, status=500)
    where = f'{saved.host}{saved.path_prefix or "/"}'
    if move is not None:
        flash(ngettext('Rule %(where)s saved and %(num)s finding moved to %(project)s. You can undo the move on the '
                       "rule's page until the next scan of %(project)s.",
                       'Rule %(where)s saved and %(num)s findings moved to %(project)s. You can undo the move on the '
                       "rule's page until the next scan of %(project)s.",
                       move.finding_count, where=where, project=move.target_project.name), 'success')
    elif rule is None:
        flash(gettext('Rule %(where)s created. It routes the next DAST uploads of this Product.', where=where),
              'success')
    else:
        flash(gettext('Rule %(where)s saved. The change applies to the next DAST uploads.', where=where), 'success')
    return _rules_tab(product.id)


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/rules/new')
@login_required
def new_rule(product_type_id):
    product = _managed_product(product_type_id)
    values = {'host': request.args.get('host', ''), 'path_prefix': request.args.get('prefix', ''),
              'target_project_id': request.args.get('target', type=int), 'enabled': True, 'move': True,
              'via': _via(request.args.get('via'))}
    return _render_form(product, values)


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/rules', methods=['POST'])
@login_required
def create_rule(product_type_id):
    return _save(_managed_product(product_type_id), _form_values())


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/rules/<int:rule_id>', methods=['GET', 'POST'])
@login_required
def edit_rule(product_type_id, rule_id):
    product = _managed_product(product_type_id)
    rule = _rule_or_404(product_type_id, rule_id)
    if request.method == 'POST':
        return _save(product, _form_values(), rule)
    values = {'host': rule.host, 'path_prefix': rule.path_prefix, 'target_project_id': rule.target_project_id,
              'enabled': bool(rule.enabled), 'move': False}
    return _render_form(product, values, rule)


def _write(product_type_id, action, success):
    """Run `action` (a service call) in one commit; flash `success` or why nothing was written."""
    try:
        action()
        db.session.commit()
    except routing.DastRouteError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST routing rule change failed; nothing was written.')
        flash(gettext('The rule could not be changed; nothing was written.'), 'danger')
    else:
        flash(success, 'success')
    return _rules_tab(product_type_id)


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/rules/<int:rule_id>/toggle', methods=['POST'])
@login_required
def toggle_rule(product_type_id, rule_id):
    _managed_product(product_type_id)
    rule = _rule_or_404(product_type_id, rule_id)
    enable = not rule.enabled
    where = f'{rule.host}{rule.path_prefix or "/"}'

    def action():
        routing.save_route(db.session, product_id=product_type_id, host=rule.host, path_prefix=rule.path_prefix,
                           target_project_id=rule.target_project_id, enabled=enable, route_id=rule.id,
                           actor=current_user)
    return _write(product_type_id, action,
                  gettext('Rule %(where)s enabled.', where=where) if enable
                  else gettext('Rule %(where)s disabled.', where=where))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/rules/<int:rule_id>/delete', methods=['POST'])
@login_required
def delete_rule(product_type_id, rule_id):
    _managed_product(product_type_id)
    rule = _rule_or_404(product_type_id, rule_id)
    where = f'{rule.host}{rule.path_prefix or "/"}'
    return _write(product_type_id, lambda: routing.delete_route(db.session, rule.id, actor=current_user),
                  gettext('Rule %(where)s deleted. The findings it routed stay where they are.', where=where))


# -- part 3: the move's preview and its undo ------------------------------------------------------------------------------

@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/preview')
@login_required
def preview(product_type_id):
    """The form's live preview, as the form is typed (static/js/secops.js `initDastRoutePreview`). Reads only."""
    product = _managed_product(product_type_id)
    rule_id = request.args.get('rule_id', type=int)
    if rule_id is not None:
        _rule_or_404(product_type_id, rule_id)
    values = {'host': request.args.get('host', '').strip(), 'path_prefix': request.args.get('path_prefix', '').strip(),
              'target_project_id': request.args.get('target_project_id', type=int)}
    return jsonify(_preview(product, values, rule_id))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/moves/<int:move_id>/undo', methods=['POST'])
@login_required
def undo_move(product_type_id, move_id):
    _managed_product(product_type_id)
    try:
        move = moves.undo_move(db.session, product_type_id, move_id, actor=current_user)
        db.session.commit()
    except routing.DastRouteError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST routing move undo failed; nothing was changed.')
        flash(gettext('The move could not be undone; nothing was changed.'), 'danger')
    else:
        flash(ngettext('Move undone: %(num)s finding is back where it was, and the rule is disabled.',
                       'Move undone: %(num)s findings are back where they were, and the rule is disabled.',
                       move.finding_count), 'success')
        if move.route_id is not None:
            return redirect(url_for('dast_routing.edit_rule', product_type_id=product_type_id, rule_id=move.route_id))
    return _rules_tab(product_type_id)


# -- DAST-07: move a whole scan to another Project of the same Product, without a rule ---------------------------------------
#
# The right is the Project's, not the Product's: whoever may manage (maintainer, owner, admin, sec_admin: the Project
# settings rule) BOTH the Project the scan is in and the Project it goes to. The service enforces "same Product" for
# every caller, so a posted id of another Product's Project is refused there, not only left out of the form.

def _may_manage_project(project_id) -> bool:
    return bool(ActionCapabilityService.can_project_edit_settings(db.session, current_user, project_id))


def _scan_or_404(project_id, test_id):
    """(Project, test) when the test is one of the Project's, and the person may manage the Project: 404 for an
    unknown or foreign one, 403 without the right."""
    from models.native import NativeTest
    project = db.session.get(NativeProject, project_id)
    test = db.session.get(NativeTest, test_id)
    if project is None or test is None or test.environment is None or test.environment.product_id != project.id:
        abort(404)
    if not _may_manage_project(project.id):
        abort(403)
    return project, test


def _scan_move_targets(project) -> list:
    """The Projects the person may move a scan of `project` to: its Product's other Projects (`scan_move_targets`) that
    they may manage. The page reads them once; the picker and the POST's `require_offered` are built from this list."""
    return [p for p in moves.scan_move_targets(db.session, project) if _may_manage_project(p.id)]


def _scan_move_project_options(targets):
    """SELECTOR-STD-01 (DAST-07): the target Project picker's set, wrapped from the rows the page already read (no
    statement). `tests/test_scope_pickers_option_sets.py` holds these rows to `options_for(user, 'manage')`."""
    return options_from_rows('manage', 'project', projects=[(p.id, p.name) for p in targets])


def _scan_move_environment_rows(target) -> list:
    """The target Project's Environments, by name: the one statement behind the Environment picker and its POST check."""
    from models.native import NativeEnvironment
    return (db.session.query(NativeEnvironment.id, NativeEnvironment.name)
            .filter(NativeEnvironment.product_id == target.id).order_by(NativeEnvironment.name).all())


def _scan_move_environment_options(target, rows):
    return options_from_rows('manage', 'environment', environments=rows, project_id=target.id)


def _scan_move_form(project, test, target_id, environment_id):
    """The scan-move page's context: the Projects the person may move to, and the preview for the chosen one."""
    from models.native import NativeScanTool
    targets = _scan_move_targets(project)
    plan, error, environments = None, None, []
    target = next((p for p in targets if p.id == target_id), None)
    if target_id is not None and target is None:
        # Another Product's Project, one the person may not manage, or the Project itself: one sentence naming none of
        # them, and nothing is previewed.
        error = gettext('Choose one of the Projects listed.')
    elif target is not None:
        environments = _scan_move_environment_rows(target)
        try:
            plan = moves.plan_scan_move(db.session, test, target.id, target_environment_id=environment_id)
        except routing.DastRouteError as exc:
            error = exc.user_message()
    tool = db.session.get(NativeScanTool, test.scan_tool_id) if test.scan_tool_id else None
    return {'project': project, 'test': test, 'stream': moves.stream_label(test), 'tool': tool, 'targets': targets,
            'project_options': _scan_move_project_options(targets),
            'environment_options': (_scan_move_environment_options(target, environments) if target is not None
                                    else None),
            'target': target, 'target_id': target_id, 'environment_id': environment_id,
            'plan': plan, 'error': error, 'is_dast': routing.is_routed_scanner(tool),
            'can_rules': bool(ActionCapabilityService.can_product_manage_dast_routes(db.session, current_user,
                                                                                     project.prod_type_id)),
            'sample': plan.sample() if plan is not None else [],
            'sources': plan.sources() if plan is not None else [],
            'open_count': sum(1 for c in plan.candidates if c.open) if plan is not None else 0}


@dast_routing_bp.route('/project/<int:project_id>/scans/<int:test_id>/move')
@login_required
def scan_move(project_id, test_id):
    project, test = _scan_or_404(project_id, test_id)
    context = _scan_move_form(project, test, request.args.get('target_project_id', type=int),
                              request.args.get('environment_id', type=int))
    return render_template('dast_routing/scan_move.html', **context)


@dast_routing_bp.route('/project/<int:project_id>/scans/<int:test_id>/move', methods=['POST'])
@login_required
def scan_move_submit(project_id, test_id):
    project, test = _scan_or_404(project_id, test_id)
    posted_target = (request.form.get('target_project_id') or '').strip()
    posted_environment = (request.form.get('environment_id') or '').strip()
    target_id = request.form.get('target_project_id', type=int)
    environment_id = request.form.get('environment_id', type=int)
    back = redirect(url_for('dast_routing.scan_move', project_id=project.id, test_id=test.id,
                            target_project_id=target_id, environment_id=environment_id))
    if not posted_target:
        flash(gettext('Choose the Project to move the scan to.'), 'danger')
        return back
    # SELECTOR-STD-01: both ids are asked of the sets the page drew, before anything is read of them or written. The
    # target is the Product's other Projects the person may manage on both sides (403 for another Product's Project, one
    # the person may not manage, or the source itself; 404 for an unknown or malformed id); the Environment is one of the
    # target's (403 for another Project's, 404 unknown). An empty Environment is the page's own "same name as now".
    target_id = require_offered(_scan_move_project_options(_scan_move_targets(project)), 'project', posted_target)
    target = db.session.get(NativeProject, target_id)
    if posted_environment:
        environment_id = require_offered(
            _scan_move_environment_options(target, _scan_move_environment_rows(target)), 'environment',
            posted_environment)
    else:
        environment_id = None
    try:
        move = moves.execute_scan_move(db.session, test.id, target.id, target_environment_id=environment_id,
                                       actor=current_user)
        db.session.commit()
    except routing.DastRouteError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
        return back
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST scan move failed; nothing was moved.')
        flash(gettext('The scan could not be moved; nothing was changed.'), 'danger')
        return back
    flash(ngettext('The scan was moved to %(project)s with its %(num)s finding. You can undo the move until the next '
                   'scan of either side.',
                   'The scan was moved to %(project)s with its %(num)s findings. You can undo the move until the next '
                   'scan of either side.', move.finding_count, project=target.name), 'success')
    return redirect(url_for('dast_routing.scan_moves', product_type_id=move.product_id))


@dast_routing_bp.route('/product/<int:product_type_id>/scan-moves')
@login_required
def scan_moves(product_type_id):
    """The Product's recent scan moves, with their undo. A row is listed to a person who may manage every Project it
    touched (the right the move needed), so the page names no Project they could not move a scan in."""
    product = db.session.get(NativeProduct, product_type_id)
    if product is None:
        abort(404)
    rows = []
    for move in moves.scan_moves_for_product(db.session, product_type_id):
        project_ids = moves.move_project_ids(db.session, move)
        if all(_may_manage_project(pid) for pid in project_ids):
            rows.append((move, moves.undo_blocker(db.session, move), _scan_move_origin(move)))
    return render_template('dast_routing/scan_moves.html', product=product, rows=rows,
                           can_manage=bool(ActionCapabilityService.can_product_manage_dast_routes(
                               db.session, current_user, product_type_id)))


def _scan_move_origin(move) -> str:
    """The Project the scan came from, by name, while its test exists."""
    item = move.items[0] if move.items else None
    test = None
    if item is not None and item.source_test_id is not None:
        from models.native import NativeTest
        test = db.session.get(NativeTest, item.source_test_id)
    return test.environment.product.name if test is not None and test.environment is not None else '—'


@dast_routing_bp.route('/product/<int:product_type_id>/scan-moves/<int:move_id>/undo', methods=['POST'])
@login_required
def undo_scan_move(product_type_id, move_id):
    from models.native import NativeDastRouteMove
    move = db.session.get(NativeDastRouteMove, move_id)
    if move is None or move.product_id != product_type_id or move.kind != moves.KIND_SCAN:
        abort(404)
    if not all(_may_manage_project(pid) for pid in moves.move_project_ids(db.session, move)):
        abort(403)
    try:
        moves.undo_move(db.session, product_type_id, move_id, actor=current_user, kind=moves.KIND_SCAN)
        db.session.commit()
    except routing.DastRouteError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST scan move undo failed; nothing was changed.')
        flash(gettext('The move could not be undone; nothing was changed.'), 'danger')
    else:
        flash(ngettext('Move undone: %(num)s finding is back where it was.',
                       'Move undone: %(num)s findings are back where they were.', move.finding_count), 'success')
    return redirect(url_for('dast_routing.scan_moves', product_type_id=product_type_id))


# -- DAST-04 part 1: the suggestions' dismissal memory ---------------------------------------------------------------------

def _suggestions_tab(product_type_id):
    return redirect(url_for('dast_routing.index', product_type_id=product_type_id, tab='suggestions'))


def _write_suggestion(product_type_id, action, success):
    """Run `action` (a service call) in one commit; flash `success`, or why nothing was written; back to the tab."""
    try:
        action()
        db.session.commit()
    except routing.DastRouteError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST routing suggestion change failed; nothing was written.')
        flash(gettext('The suggestion could not be changed; nothing was written.'), 'danger')
    else:
        flash(success, 'success')
    return _suggestions_tab(product_type_id)


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/suggestions/dismiss', methods=['POST'])
@login_required
def dismiss_suggestion(product_type_id):
    """Hide a host and path prefix from the suggestions until it is restored (K6 a). Writes no rule."""
    _managed_product(product_type_id)
    host, prefix = request.form.get('host', ''), request.form.get('prefix', '')
    where = f'{host.strip()}{prefix.strip() or "/"}'
    return _write_suggestion(
        product_type_id,
        lambda: suggestions.dismiss(db.session, product_type_id, host, prefix, actor=current_user,
                                    note=request.form.get('note')),
        gettext('Suggestion %(where)s dismissed. Restore it from the Dismissed card.', where=where))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/suggestions/<int:dismissal_id>/restore',
                       methods=['POST'])
@login_required
def restore_suggestion(product_type_id, dismissal_id):
    _managed_product(product_type_id)
    from models.native import NativeDastRouteSuggestionDismissal
    row = db.session.get(NativeDastRouteSuggestionDismissal, dismissal_id)
    if row is None or row.product_id != product_type_id:
        abort(404)
    where = f'{row.host}{row.path_prefix or "/"}'
    return _write_suggestion(
        product_type_id,
        lambda: suggestions.restore(db.session, product_type_id, dismissal_id, actor=current_user),
        gettext('Suggestion %(where)s restored.', where=where))


# -- DAST-04 part 2: the sources a person loads ------------------------------------------------------------------------------

@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/sources', methods=['POST'])
@login_required
def load_source(product_type_id):
    """Load an Ingress or HTTPRoute list or an OpenAPI document (multipart `file`). The rows it gives feed the
    suggestions; the file itself is not kept. Writes no rule."""
    product = _managed_product(product_type_id)
    try:
        # The declared length is refused and the body bounded before it is read (shared with the v3 submission).
        sources.limit_request(request)
        upload = request.files.get('file')
        if upload is None or not upload.filename:
            raise sources.DastRouteSourceError(gettext('Choose a file to load.'))
        data = sources.read_upload(upload)
        parsed = sources.parse_source(data, upload.filename)
        result = sources.store_source(db.session, product.id, parsed, label=sources.source_label(upload.filename),
                                      fingerprint=sources.fingerprint(data), actor=current_user)
        db.session.commit()
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST routing source load failed; nothing was written.')
        flash(gettext('The file could not be loaded; nothing was written.'), 'danger')
    else:
        label = f'{sources.kind_label(result.row.kind)} {result.row.label}'
        if result.already_loaded:
            flash(gettext('%(label)s is already loaded: the same content is current.', label=label), 'info')
        else:
            flash(ngettext('%(label)s loaded: %(num)s row, %(warnings)s warnings.',
                           '%(label)s loaded: %(num)s rows, %(warnings)s warnings.', result.row.entry_count,
                           label=label, warnings=len(result.row.warnings or []))
                  + (' ' + gettext('It replaces the previous load of the same name.') if result.superseded else ''),
                  'success')
    return _suggestions_tab(product_type_id)


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/sources/<int:source_id>/remove', methods=['POST'])
@login_required
def remove_source(product_type_id, source_id):
    """Close a source: its rows stop feeding the suggestions; rules already created stay."""
    _managed_product(product_type_id)
    from models.native import NativeDastRouteSource
    row = db.session.get(NativeDastRouteSource, source_id)
    if row is None or row.product_id != product_type_id:
        abort(404)
    label = f'{sources.kind_label(row.kind)} {row.label}'
    return _write_suggestion(
        product_type_id,
        lambda: sources.remove_source(db.session, product_type_id, source_id, actor=current_user),
        gettext('%(label)s removed. Its suggestions are gone; the rules already created stay.', label=label))


# -- DAST-04 part 4: reading a Project's repository on request -----------------------------------------------------------

#: How many skipped files the flash names before it counts the rest.
_SKIPPED_NAMED = 3


def _fetch_summary(result) -> str:
    """One flash for a fetch: what was stored, what was already current, what was skipped and why, and what the
    listing could not show."""
    where = f'{result.repository}@{result.ref}'
    new = sum(1 for stored in result.stored if not stored.already_loaded)
    already = len(result.stored) - new
    parts = []
    if new:
        parts.append(ngettext('%(where)s: %(num)s document loaded.', '%(where)s: %(num)s documents loaded.', new,
                              where=where))
    if already:
        parts.append(ngettext('%(num)s document is already loaded: the same content is current.',
                              '%(num)s documents are already loaded: the same content is current.', already))
    if not result.stored and not result.skipped:
        parts.append(gettext('%(where)s: no OpenAPI document or routing manifest found (%(num)s files listed).',
                             where=where, num=result.listed))
    for path, code, text in result.skipped[:_SKIPPED_NAMED]:
        if code == 'templated':
            parts.append(gettext('%(path)s is a template (it contains %(marker)s) and is not resolved; skipped.',
                                 path=path, marker=sources.TEMPLATE_MARKER))
        elif code == 'refused':
            parts.append(gettext('%(path)s skipped: %(reason)s', path=path, reason=text))
        else:
            parts.append(gettext('%(path)s could not be read; skipped.', path=path))
    if len(result.skipped) > _SKIPPED_NAMED:
        parts.append(ngettext('%(num)s more file skipped.', '%(num)s more files skipped.',
                              len(result.skipped) - _SKIPPED_NAMED))
    if result.truncated:
        parts.append(gettext('The repository listing was cut, so not every file was seen.'))
    if result.cut:
        parts.append(ngettext('%(num)s more matching file past the limit of %(max)s was not read.',
                              '%(num)s more matching files past the limit of %(max)s were not read.', result.cut,
                              max=sources.REPOSITORY_MAX_FILES))
    if result.helm:
        parts.append(ngettext('%(num)s Helm template skipped unread.', '%(num)s Helm templates skipped unread.',
                              result.helm))
    return ' '.join(parts)


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/sources/fetch', methods=['POST'])
@login_required
def fetch_source(product_type_id):
    """Read the OpenAPI documents and routing manifests of one Project's repository at a branch or tag (form
    `project_id`, `ref`) and store them as sources; on request only, through the repository's own connection. The
    Project must be one the Sources card offers: 404 for an unknown or malformed id, 403 for one it does not offer
    (another Product's, or one with no repository address). Writes no rule."""
    product = _managed_product(product_type_id)
    posted = (request.form.get('project_id') or '').strip()
    project = None
    if posted:
        # SELECTOR-STD-01: the id is asked of the set the picker drew (404 unknown or malformed, 403 for a Project that
        # is not among the Product's Projects with a repository address) before anything is read from a repository.
        entries = sources.repository_projects(db.session, product.id)
        project_id = require_offered(_repository_options(entries), 'project', posted)
        entry = next(row for row in entries if row['id'] == project_id)
        if not entry['readable']:
            # The option is drawn disabled with this reason; a POST that names it anyway is refused the same way.
            flash(entry['reason'], 'danger')
            return _suggestions_tab(product_type_id)
        project = db.session.get(NativeProject, project_id)
    try:
        if project is None:
            raise sources.DastRouteSourceError(gettext('Choose the Project whose repository to read.'))
        result = sources.fetch_from_repository(db.session, product.id, project.id, request.form.get('ref', ''),
                                               actor=current_user)
        db.session.commit()
    except AdminInputError as exc:
        db.session.rollback()
        flash(exc.user_message(), 'danger')
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST routing repository fetch failed; nothing was written.')
        flash(gettext('The repository could not be read; nothing was written.'), 'danger')
    else:
        flash(_fetch_summary(result), 'success' if result.stored else 'info')
    return _suggestions_tab(product_type_id)


# -- DAST-20-A: the host allow-list ----------------------------------------------------------------------------------------

def _hosts_tab(product_type_id):
    return redirect(url_for('dast_routing.index', product_type_id=product_type_id, tab='hosts'))


def _host_write(product_type_id, action, success):
    """Run `action` (a service write that commits with its audit row) and flash `success`, or the reason nothing was
    written; back to the Hosts tab. The service checks the writer's right again."""
    try:
        action()
    except (hosts.DastHostError, hosts.DastHostConflict, hosts.DastHostNotFound) as exc:
        flash(exc.user_message(), 'danger')
    except hosts.DastHostForbidden:
        abort(403)
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST host change failed; nothing was written.')
        flash(gettext('The host could not be changed; nothing was written.'), 'danger')
    else:
        flash(success, 'success')
    return _hosts_tab(product_type_id)


def _host_row_or_404(product_type_id, host_id):
    """The row, when it is this Product's or an installation-wide one (listed on this page); 404 otherwise."""
    try:
        row = hosts.get_row(db.session, host_id)
    except hosts.DastHostNotFound:
        abort(404)
    if row.product_type_id not in (None, product_type_id):
        abort(404)
    return row


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/hosts', methods=['POST'])
@login_required
def add_host(product_type_id):
    """List a host. `scope=installation` is the admin's installation-wide row (exact or `*.example.com`)."""
    if db.session.get(NativeProduct, product_type_id) is None:
        abort(404)
    installation = request.form.get('scope') == 'installation'
    allowed = (hosts.can_manage_installation_hosts(current_user) if installation
               else hosts.can_manage_product_hosts(current_user, product_type_id))
    if not allowed:
        abort(403)
    host_text = (request.form.get('host') or '').strip()
    return _host_write(
        product_type_id,
        lambda: hosts.add_host(
            db.session, current_user, product_type_id=None if installation else product_type_id, host=host_text,
            port=request.form.get('port'), schemes=hosts.SCHEMES_BOTH if request.form.get('http') == 'on'
            else hosts.SCHEMES_HTTPS, active_allowed=request.form.get('active_allowed') == 'on',
            note=request.form.get('note')),
        gettext('Host listed. Definitions of this product may now scan it.') if not installation
        else gettext('Installation-wide host listed. Every product may now scan it.'))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/hosts/<int:host_id>/remove', methods=['POST'])
@login_required
def remove_host(product_type_id, host_id):
    row = _host_row_or_404(product_type_id, host_id)
    label = hosts.row_label(row)
    return _host_write(product_type_id, lambda: hosts.remove_host(db.session, current_user, host_id),
                       gettext('Host %(host)s removed. A definition that relied on it is refused at its next save.',
                               host=label))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/hosts/<int:host_id>/toggle', methods=['POST'])
@login_required
def toggle_host(product_type_id, host_id):
    row = _host_row_or_404(product_type_id, host_id)
    label = hosts.row_label(row)
    disable = row.disabled_at is None
    return _host_write(product_type_id, lambda: hosts.set_disabled(db.session, current_user, host_id, disable),
                       gettext('Host %(host)s turned off.', host=label) if disable
                       else gettext('Host %(host)s turned on.', host=label))


# -- DAST-20-D: the scan logins (Hosts tab) --------------------------------------------------------------------------------

def _login_write(product_type_id, action, success):
    """Run `action` (a service write that commits with its audit row) and flash `success`, or the reason nothing was
    written; back to the Hosts tab. The service checks the writer's right again. No message carries the secret."""
    try:
        action()
    except (logins.DastLoginError, logins.DastLoginConflict, logins.DastLoginNotFound) as exc:
        flash(exc.user_message(), 'danger')
    except logins.DastLoginForbidden:
        abort(403)
    except Exception:
        db.session.rollback()
        current_app.logger.exception('DAST login change failed; nothing was written.')
        flash(gettext('The login could not be changed; nothing was written.'), 'danger')
    else:
        flash(success, 'success')
    return _hosts_tab(product_type_id)


def _managed_logins(product_type_id):
    if db.session.get(NativeProduct, product_type_id) is None:
        abort(404)
    if not logins.can_manage(current_user, product_type_id):
        abort(403)


def _login_row_or_404(product_type_id, login_id):
    try:
        row = logins.get_row(db.session, login_id)
    except logins.DastLoginNotFound:
        abort(404)
    if row.product_type_id != product_type_id:
        abort(404)
    return row


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/logins', methods=['POST'])
@login_required
def add_login(product_type_id):
    """Add a scan login. The secret is posted once and never shown again."""
    _managed_logins(product_type_id)
    form = request.form
    name = (form.get('name') or '').strip()
    return _login_write(
        product_type_id,
        lambda: logins.add_login(
            db.session, current_user, product_type_id=product_type_id, name=name, host=form.get('host'),
            kind=form.get('kind'), token_url=form.get('token_url'), client_id=form.get('client_id'),
            username=form.get('username'), scope=form.get('scope'), secret=form.get('secret')),
        gettext('Login %(name)s added. Its secret is stored and is not shown again.', name=name))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/logins/<int:login_id>/secret', methods=['POST'])
@login_required
def replace_login_secret(product_type_id, login_id):
    _managed_logins(product_type_id)
    row = _login_row_or_404(product_type_id, login_id)
    name = row.name
    return _login_write(product_type_id,
                        lambda: logins.replace_secret(db.session, current_user, product_type_id, login_id,
                                                      request.form.get('secret')),
                        gettext('The secret of login %(name)s was replaced.', name=name))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/logins/<int:login_id>/toggle', methods=['POST'])
@login_required
def toggle_login(product_type_id, login_id):
    _managed_logins(product_type_id)
    row = _login_row_or_404(product_type_id, login_id)
    name, disable = row.name, row.disabled_at is None
    return _login_write(product_type_id,
                        lambda: logins.set_disabled(db.session, current_user, product_type_id, login_id, disable),
                        gettext('Login %(name)s turned off.', name=name) if disable
                        else gettext('Login %(name)s turned on.', name=name))


@dast_routing_bp.route('/product/<int:product_type_id>/dast-routing/logins/<int:login_id>/remove', methods=['POST'])
@login_required
def remove_login(product_type_id, login_id):
    _managed_logins(product_type_id)
    row = _login_row_or_404(product_type_id, login_id)
    name = row.name
    return _login_write(product_type_id,
                        lambda: logins.remove_login(db.session, current_user, product_type_id, login_id),
                        gettext('Login %(name)s and its secret were removed. A definition that kept it is refused '
                                'at its next save and run.', name=name))
