"""ONB-01: the customer onboarding wizard (internal plan ONB-01).

`/onboarding` lists the Projects an onboarding was begun for and not finished and starts a new one; `/onboarding/product`
picks or creates the Product; `/onboarding/repository` finds one repository on a connection's host and writes Project,
Environment and the repository address in one transaction (part 1). `/onboarding/<project_id>/definitions` creates the
preset scan definitions, `/token` makes the Project's `scan` token and shows it once, `/ci` (and `/ci.yml`) writes the
GitLab CI job that starts the definitions on the platform (part 2). `/onboarding/<project_id>` is the result: the
checklist, computed from the data (nothing about the wizard's progress is stored), the first step that is missing, and
links to what the onboarding made.

Thin by design: every write is `services/onboarding_service.py` calling the service that owns it. Admin and security admin
only (K1 a); anyone else, a Project owner and a viewer included, gets 403. The repository address is read from the host,
never from the form (SEC-14), and every step writes its own audit row plus a best-effort `onboarding_step` row.
"""
from functools import wraps

from flask import Blueprint, abort, current_app, flash, make_response, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from services import onboarding_service as onboarding
from services import scm_discovery_service as discovery
from utils.errors import internal_error_flash, internal_error_flash_class_only
from utils.helpers import ascii_int

onboarding_bp = Blueprint('onboarding', __name__)

STAFF_ROLES = ('admin', 'sec_admin')


def staff_required(view):
    """403 for everyone but an admin or a security admin (K1 a). A signed-out request is sent to sign in first."""
    @wraps(view)
    @login_required
    def decorated(*args, **kwargs):
        if getattr(current_user, 'role', None) not in STAFF_ROLES:
            abort(403)
        return view(*args, **kwargs)
    return decorated


def _step_url(checklist, step_key):
    """Where a step is done: the wizard's own page for every step."""
    project = checklist.project
    if step_key == onboarding.STEP_PRODUCT:
        return url_for('onboarding.product')
    if step_key == onboarding.STEP_REPOSITORY:
        return url_for('onboarding.repository', product_id=project.prod_type_id, project_id=project.id)
    if step_key == onboarding.STEP_DEFINITIONS:
        return url_for('onboarding.definitions', project_id=project.id)
    if step_key == onboarding.STEP_TOKEN:
        return url_for('onboarding.token', project_id=project.id)
    if step_key == onboarding.STEP_CI:
        return url_for('onboarding.ci', project_id=project.id)
    return None


@onboarding_bp.route('/onboarding')
@staff_required
def index():
    from models.native import NativeProject
    project_id = request.args.get('project_id')
    if project_id:
        # Resume: the checklist says which step is next, from the data.
        pid = ascii_int(project_id, minimum=1)
        if pid is None or db.session.get(NativeProject, pid) is None:
            abort(404)
        return redirect(url_for('onboarding.result', project_id=pid))
    size = onboarding.UNFINISHED_PAGE_SIZE
    page = ascii_int(request.args.get('page'), minimum=1) or 1
    rows, total = onboarding.unfinished(db.session, limit=size, offset=(page - 1) * size)
    pages = max(1, -(-total // size))
    if page > pages:
        return redirect(url_for('onboarding.index', page=pages))
    return render_template('onboarding/index.html', rows=rows, total=total, page=page, pages=pages,
                           start=(page - 1) * size + 1 if total else 0, end=min(total, page * size))


@onboarding_bp.route('/onboarding/product', methods=['GET', 'POST'])
@staff_required
def product():
    from models.native import NativeProduct
    from services.scope_options_service import options_from_products, require_offered
    products = db.session.query(NativeProduct.id, NativeProduct.name).order_by(NativeProduct.name).all()
    # SELECTOR-STD-01 P10 (A11): the step's Product is `ui.scope_select` over options_for(user, 'manage'). The Products are
    # the rows read above, wrapped (no statement); tests/test_scope_pickers_option_sets.py holds them to options_for.
    product_options = options_from_products('manage', products)
    form = {'product_id': '', 'name': ''}
    status, error = 200, None
    if request.method == 'POST':
        form = {'product_id': (request.form.get('product_id') or '').strip(),
                'name': (request.form.get('name') or '').strip()}
        if form['product_id'] not in ('', 'new'):
            # Anything but "New product…" is a Product the picker offered: 404 for a malformed or unknown id, 403 for one
            # outside the set, before a Product is made or a step is recorded.
            require_offered(product_options, 'product', form['product_id'])
        try:
            choice = onboarding.choose_product(db.session, current_user, product_id=form['product_id'] or None,
                                               new_name=form['name'])
        except onboarding.OnboardingRefusal as exc:
            status, error = exc.status, exc.message
        except Exception as exc:
            db.session.rollback()
            internal_error_flash('ONBOARDING_PRODUCT', exc, gettext('Failed to create the product.'))
            status = 500
        else:
            if choice.created:
                from routes.dashboard import invalidate_products_cache
                invalidate_products_cache()
                flash(gettext("Product '%(name)s' created.", name=choice.product.name), 'success')
            onboarding.record_step(current_user, onboarding.STEP_PRODUCT, product_id=choice.product.id,
                                   note=f"{'created' if choice.created else 'chosen'} {choice.product.name}")
            return redirect(url_for('onboarding.repository', product_id=choice.product.id))
    return render_template('onboarding/step_product.html', product_options=product_options, form=form,
                           error=error), status


def _product_of(raw):
    from models.native import NativeProduct
    pid = ascii_int(raw, minimum=1)
    product = db.session.get(NativeProduct, pid) if pid else None
    if product is None:
        abort(404)
    return product


@onboarding_bp.route('/onboarding/repository', methods=['GET', 'POST'])
@staff_required
def repository():
    """Step 2. `product_id` (required) is the Product from step 1; `project_id` (optional) continues an existing
    Project of it. The form carries the connection and the address typed; every step re-reads the repository from the
    host, so the address written is the host's own. The full address of a public repository on a host without a
    connection is read without a token (ONBOARD-01-F1)."""
    from models.native import NativeProject
    from services.integrations import providers
    product = _product_of(request.values.get('product_id'))
    projects = (db.session.query(NativeProject.id, NativeProject.name).filter(NativeProject.prod_type_id == product.id)
                .order_by(NativeProject.name).all())
    chosen = ascii_int(request.values.get('project_id'), minimum=1)
    chosen_name = next((name for pid, name in projects if pid == chosen), '')
    page = {'product': product, 'projects': projects, 'project_name': chosen_name, 'environment_name': '',
            'value': (request.values.get('repository') or '').strip(), 'row': None, 'error': None,
            'context': None, 'provider_label': '', 'no_source': None, 'connection_key': None,
            'lookup_placeholder': None, 'update_scm': False}

    def render(status=200, **extra):
        page.update(extra)
        return render_template('onboarding/step_repository.html', **page), status

    try:
        context = onboarding.resolve_source(request.values.get('connection'), current_app.config.get('GITLAB_SERVICE'),
                                            page['value'])
    except onboarding.UnknownConnection as exc:
        return render(exc.status, error=exc.message)
    except onboarding.SourceUnavailable as exc:
        return render(200, no_source=exc.message)
    page.update(context=context, connection_key=context.connection_key,
                provider_label=providers.label_of(context.provider) if context.provider else '',
                lookup_placeholder=getattr(context.source, 'lookup_placeholder', None),
                # A connection that is there but has no token is still said, above the form for a public repository.
                no_source=(context.unavailable.message if context.unavailable is not None
                           and context.unavailable.token_missing else None))
    if request.method != 'POST':
        return render()

    step = request.form.get('step')
    page.update(project_name=(request.form.get('project') or chosen_name).strip(),
                environment_name=(request.form.get('environment') or '').strip(),
                update_scm=request.form.get('update_scm') == '1')
    try:
        repo = onboarding.lookup_repository(context, page['value'])
    except onboarding.OnboardingRefusal as exc:
        return render(exc.status, error=exc.message)
    except Exception as exc:
        # The exception text (hosts, URLs) goes to the log with a reference, never to the page.
        internal_error_flash('ONBOARDING_LOOKUP', exc, gettext('Could not look the repository up on %(provider)s.',
                                                               provider=page['provider_label']))
        return render(502)
    row = onboarding.plan_repository(db.session, context, repo, product, project_name=page['project_name'],
                                     environment_name=page['environment_name'], update_scm=page['update_scm'])
    page.update(project_name=row.project_name, environment_name=row.environment_name)
    if step != 'apply':
        return render(row=row)
    try:
        onboarding.apply_repository(db.session, current_user, context, row)
    except onboarding.OnboardingRefusal as exc:
        return render(exc.status, row=row, error=exc.message)
    except discovery.DiscoveryImportError as exc:
        from services.licence_usage_service import LicenceProjectLimit
        row = onboarding.plan_repository(db.session, context, repo, product, project_name=page['project_name'],
                                         environment_name=page['environment_name'], update_scm=page['update_scm'])
        if isinstance(exc.cause, LicenceProjectLimit):
            return render(403, row=row, error=gettext('Nothing was saved. %(reason)s', reason=exc.cause.user_message()))
        internal_error_flash('ONBOARDING_REPOSITORY', exc.cause,
                             gettext('Nothing was saved: the import stopped at %(where)s.',
                                     where=exc.row.repo.full_path if exc.row is not None else gettext('saving')))
        return render(500, row=row)
    from routes.dashboard import invalidate_products_cache
    invalidate_products_cache()
    flash(gettext('Project "%(project)s" and its repository are saved.', project=row.project_name), 'success')
    return redirect(url_for('onboarding.result', project_id=row.project_id))


def _project_of_id(project_id):
    from models.native import NativeProject
    project = db.session.get(NativeProject, project_id)
    if project is None:
        abort(404)
    return project


def _next_url(project_id):
    """The first derived step that is not done, from the data (K2 a); the result page when there is none."""
    checklist = onboarding.checklist(db.session, project_id)
    step = checklist.next_step if checklist is not None else None
    return (_step_url(checklist, step.key) if step is not None else None) or url_for('onboarding.result',
                                                                                    project_id=project_id)


# -- step 3: the scan definitions -------------------------------------------------------------------------------------

@onboarding_bp.route('/onboarding/<int:project_id>/definitions', methods=['GET', 'POST'])
@staff_required
def definitions(project_id):
    """Offer the presets of `scan_definition_presets` and create the ticked ones through `create_definition` (version 1,
    a revision and its `scan_definition_created` row each). A name the Project already has is shown as existing and
    never made again; a preset whose scanner this installation cannot run is greyed with the reason."""
    from services import manual_scan_service as ms
    from services import scan_definition_service as sds
    project = _project_of_id(project_id)
    settings = ms.ManualScanSettings()
    status, error = 200, None
    if request.method == 'POST':
        try:
            results = onboarding.create_presets(db.session, current_user, project.id,
                                                request.form.getlist('preset'), settings)
        except onboarding.OnboardingRefusal as exc:
            status, error = exc.status, exc.message
        except sds.ScanDefinitionError as exc:
            db.session.rollback()
            status, error = 400, exc.user_message()
        except Exception as exc:
            db.session.rollback()
            internal_error_flash('ONBOARDING_DEFINITIONS', exc, gettext('The scan definitions could not be created.'))
            status = 500
        else:
            created = [preset.name for preset, outcome, _definition in results if outcome == 'created']
            existing = [preset.name for preset, outcome, _definition in results if outcome == 'exists']
            inherited = [preset.name for preset, outcome, _definition in results if outcome == 'inherited']
            skipped = [preset.name for preset, outcome, _definition in results if outcome == 'unavailable']
            if created:
                flash(gettext('Created the scan definitions: %(names)s.', names=', '.join(created)), 'success')
            if existing:
                flash(gettext('Already there, not created again: %(names)s.', names=', '.join(existing)), 'info')
            if inherited:
                flash(gettext('Not created, the Product already has these templates and the Project inherits them: '
                              '%(names)s.', names=', '.join(inherited)), 'info')
            if skipped:
                flash(gettext('Not created, this installation cannot run their scanner: %(names)s.',
                              names=', '.join(skipped)), 'warning')
            if created:
                onboarding.record_step(current_user, onboarding.STEP_DEFINITIONS, project_id=project.id,
                                       note='created ' + ','.join(created))
            return redirect(_next_url(project.id))
    rows = onboarding.project_definition_rows(db.session, project.id)
    states = onboarding.preset_states(db.session, project.id, settings, rows)
    preset_names = {state['preset'].name.lower() for state in states}
    other_templates = [(template, overridden) for template, overridden in rows[1]
                       if template.name.lower() not in preset_names]
    return render_template('onboarding/step_definitions.html', project=project, states=states, error=error,
                           other_templates=other_templates,
                           manual_scan_enabled=settings.enabled), status


# -- step 4: the scan token -------------------------------------------------------------------------------------------

def _token_page(project, *, issued=None, error=None, name=None, status=200):
    """The token step's answer. With `issued` it carries the raw value, so it is never cacheable (`no_store`)."""
    from services.ci_scan_trigger import TOKEN_VARIABLE
    from utils.cache_headers import no_store
    covering = onboarding.covering_scan_tokens(db.session, project)
    suggested = name if name is not None else onboarding.suggest_token_name(db.session, project)
    response = make_response(render_template(
        'onboarding/step_token.html', project=project, issued=issued, error=error, name=suggested, covering=covering,
        token_variable=TOKEN_VARIABLE, next_url=url_for('onboarding.ci', project_id=project.id)), status)
    return no_store(response) if issued is not None else response


@onboarding_bp.route('/onboarding/<int:project_id>/token', methods=['GET', 'POST'])
@staff_required
def token(project_id):
    """Make the Project's CI token: scope `scan`, a row for this Project only (K4 a). The answer to the POST is the page
    itself with the raw value shown once: no redirect, no flash, no session, no URL, `Cache-Control: no-store`. A
    refresh asks the browser to send the form again, and the name is taken by then."""
    project = _project_of_id(project_id)
    if request.method != 'POST':
        return _token_page(project)
    name = (request.form.get('token_name') or '').strip()
    try:
        issued = onboarding.create_scan_token(db.session, current_user, project.id, name)
    except onboarding.OnboardingRefusal as exc:
        return _token_page(project, error=exc.message, name=name, status=exc.status)
    except Exception as exc:        # a database error's parameters can include the new token's hash
        db.session.rollback()
        internal_error_flash_class_only('ONBOARDING_TOKEN', exc, gettext('The token could not be created.'))
        return _token_page(project, name=name, status=500)
    onboarding.record_step(current_user, onboarding.STEP_TOKEN, project_id=project.id, note=f'created {issued.name}')
    return _token_page(project, issued=issued)


# -- step 5: the CI snippet -------------------------------------------------------------------------------------------

def _ci_plan(project_id):
    """(plan, refusal message): the snippet's plan from the query string (GET) or the form (POST). A refused
    Environment falls back to the Project's first one, with the refusal's sentence."""
    source = request.values
    env_id = ascii_int(source.get('environment_id'), minimum=1)
    selected = source.getlist('definition') if source.get('apply') == '1' else None
    try:
        plan = onboarding.ci_plan(db.session, project_id, env_id, selected)
        refusal = None
    except onboarding.OnboardingRefusal as exc:
        plan, refusal = onboarding.ci_plan(db.session, project_id), exc.message
    if plan is None:
        abort(404)
    return plan, refusal


@onboarding_bp.route('/onboarding/<int:project_id>/ci', methods=['GET', 'POST'])
@staff_required
def ci(project_id):
    """The GitLab CI job that starts the Project's definitions on the platform. Generated again on every visit, nothing is
    stored; the POST ("Done") only writes the step's audit row and goes to the result page."""
    from urllib.parse import urlencode
    from services import ci_scan_trigger
    from services.scope_options_service import options_from_rows, require_offered
    project = _project_of_id(project_id)
    plan, refusal = _ci_plan(project.id)
    # SELECTOR-STD-01 P10 (A11): the Environment is `ui.scope_select` over the Project's Environments with a repository
    # address (the rows the plan read, wrapped); the "Done" POST asks the same set for the id it carries.
    environment_options = options_from_rows('manage', 'environment', project_id=project.id,
                                            environments=[(env[0], env[1]) for env in plan.environments])
    if request.method == 'POST' and (request.form.get('environment_id') or '').strip():
        require_offered(environment_options, 'environment', request.form.get('environment_id'))
    if request.method == 'POST' and refusal is None and plan.snippet:
        chosen = ','.join(d.name for d in plan.definitions if d.selected)
        onboarding.record_step(current_user, onboarding.STEP_CI, project_id=project.id,
                               note=f'environment={plan.environment[0]} definitions={chosen}')
        return redirect(url_for('onboarding.result', project_id=project.id))
    download_href = None
    if plan.snippet:
        query = [('environment_id', plan.environment[0])] + [('definition', d.name) for d in plan.definitions
                                                              if d.selected] + [('apply', '1')]
        download_href = url_for('onboarding.ci_file', project_id=project.id) + '?' + urlencode(query)
    return render_template('onboarding/step_ci.html', project=project, plan=plan, refusal=refusal,
                           environment_options=environment_options,
                           download_href=download_href, filename=ci_scan_trigger.FILENAME,
                           token_variable=ci_scan_trigger.TOKEN_VARIABLE,
                           lines=plan.snippet.count('\n') if plan.snippet else None), (400 if refusal else 200)


@onboarding_bp.route('/onboarding/<int:project_id>/ci.yml')
@staff_required
def ci_file(project_id):
    """The same snippet as a download. The file holds no token."""
    from services import ci_scan_trigger
    project = _project_of_id(project_id)
    plan, refusal = _ci_plan(project.id)
    if refusal is not None or not plan.snippet:
        abort(409)
    onboarding.record_step(current_user, onboarding.STEP_CI, project_id=project.id,
                           note=f'downloaded environment={plan.environment[0]}')
    response = make_response(plan.snippet)
    response.headers['Content-Type'] = 'text/plain; charset=utf-8'
    response.headers['Content-Disposition'] = f'attachment; filename="{ci_scan_trigger.FILENAME}"'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


# -- the result -------------------------------------------------------------------------------------------------------

@onboarding_bp.route('/onboarding/<int:project_id>')
@staff_required
def result(project_id):
    """What the onboarding has made (from the data), the first step that is missing and where to go next. Read only:
    it writes no audit row."""
    checklist = onboarding.checklist(db.session, project_id)
    if checklist is None:
        abort(404)
    links = {step.key: _step_url(checklist, step.key) for step in checklist.steps}
    project = checklist.project
    addressed = next(((eid, ename) for eid, ename, uri in checklist.environments if (uri or '').strip()), None)
    follow = {
        'project': url_for('projects.project_page', project_id=project.id),
        'definitions': url_for('scan_definitions.project_definitions', project_id=project.id),
        'upload_health': url_for('ci_upload_health.uploads', product_id=project.id),
        'schedules': url_for('manual_scans.schedules', project_id=project.id),
        'tokens': url_for('config.api_tokens'),
        'run': (url_for('manual_scans.run_scan_form', environment_id=addressed[0], project_id=project.id)
                if addressed else None),
        # The upload pipeline (a scanner that runs in CI and uploads its report) is the CI wizard's recipe: step 2.
        'wizard': (url_for('integration.wizard', ci='gitlab', product_id=project.prod_type_id, project=project.name,
                           environment=addressed[1], step=2) if addressed and project.prod_type_id else None),
    }
    return render_template('onboarding/result.html', checklist=checklist, links=links, follow=follow)
