"""The CI integration wizard (CIGEN-03, part 2): pick a CI tool, pick a scanner, say where the findings go, get the
pipeline code with Copy and Download.

Thin by design: `services/integration_service.py` reads the query and answers with the step, the problems or the
generator's own text; this module turns that into a page, a file or a refusal. The state lives in the query string
(K4): every step is a GET form, the step bar, the browser's Back button, a bookmark and a deep link are one mechanism,
and nothing the person types is stored, logged or audited here.

* `GET /integration`           the wizard, one page; the step is the first selection that is missing or wrong, and
                               `step=N` shows an earlier one (never a later one).
* `GET /integration/download`  the same query, the generated text as an attachment named by the generator.
* `GET /integration/agent.md`  CIGEN-04 part 2: the instructions file for the person's coding agent, built from the same
                               query, by the same `build()`, so it knows what the wizard showed and nothing more.
* `GET /integration/streams`   CIGEN-03-F3: the scan streams step 3 lists for a Project, Environment and scanner, as
                               JSON with the choices already rendered (the script swaps them in when the selection
                               changes). Same visibility rule as the page: nothing for a project the user may not see.
* `GET /integration/scanners`, `/integration/scanners/<slug>`, `/integration/ci`, `/integration/ci/<target>`
                               the documentation pages and their directories (part 3): `services/ci_docs.py` builds
                               them from the same recipe records and the same generator the wizard uses.
* `POST /integration/token`    K1 (b): an admin or security admin makes the pipeline's upload token here; the raw
                               value is rendered in that one response and never redirected, flashed, put in the
                               session or in a URL.

Access (K2): every signed-in user. The Product list is the user's own (the service decides); a typed project or
environment name confers nothing, the token does. Creating a token and seeing which tokens already cover a project is
for admin and sec_admin, the API Tokens page's rule.
"""
from urllib.parse import urlencode

from flask import Blueprint, abort, current_app, flash, make_response, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import db
from services import agent_instructions, ci_docs, ci_recipes, ci_targets
from services import integration_service as svc
from services import self_service_token_service as self_tokens
from services.import_v3_service import SEVERITIES, TRIVY_FS_SCOPE_TOKENS
from utils.cache_headers import no_store
from utils.content_disposition import content_disposition
from utils.errors import AdminInputError, log_internal_error
from utils.helpers import ascii_int, get_app_version

integration_bp = Blueprint('integration', __name__, url_prefix='/integration')

#: Every recipe parameter name (scope, target, url, rules, requirements, ...): the wizard's query keys besides
#: `svc.QUERY_KEYS`. Only these are carried from one step's form to the next, so a crafted query cannot add a field.
_PARAM_KEYS = frozenset(p.name for recipe in ci_recipes.RECIPES.values() for p in recipe.params)
#: Page-only keys: `step` (which step to show), `streams_seen` (the Environment whose existing streams the person has
#: been shown), `stream` (the radio that chooses one; the names it fills travel as test_title and service).
_PAGE_KEYS = ('step', 'streams_seen', 'stream')
CARRIED_KEYS = frozenset(svc.QUERY_KEYS) | _PARAM_KEYS | set(_PAGE_KEYS)

#: The choices "Add another scanner" carries to step 2: where the findings go and how the pipeline behaves. The
#: scanner, its title, service, report and parameters belong to the scanner being replaced, so they stay behind.
_ADD_SCANNER_KEYS = ('ci', 'product_id', 'project', 'environment', 'project_id', 'environment_id', 'mode', 'severity',
                     'close', 'noreact', 'noblock', 'runner_tags')

#: What each step's form owns; a link back to a step drops what only makes sense once that step is passed again.
_RESET_ON_RETURN = ('go', 'streams_seen', 'step')


def _pairs(source, drop=(), only=None):
    """The carried (key, value) pairs of `source` (a MultiDict), in order, without `drop`, or only `only`."""
    pairs = []
    for key in source:
        if key not in CARRIED_KEYS or key in drop or (only is not None and key not in only):
            continue
        pairs.extend((key, value) for value in source.getlist(key))
    return pairs


def _int(value):
    return ascii_int(str(value or ''), minimum=1)


def _param_fields(result):
    """The scanner's parameters as form fields: label, kind, the value now (what was sent, else the default), the
    checkbox tokens for a scope, and whether it must be filled."""
    fields = []
    for param in result.scanner.recipe.params:
        sent = result.params.get(param.name)
        value = sent if sent is not None else (param.default or '')
        field = {'name': param.name, 'label': svc.param_label(param), 'kind': param.kind, 'value': value,
                 'required': param.default is None, 'placeholder': param.default or ''}
        if param.kind == 'scope':
            chosen = {t for t in value.replace(',', ' ').split() if t}
            field['options'] = [(token, token in chosen) for token in TRIVY_FS_SCOPE_TOKENS]
        fields.append(field)
    return fields


def _stream_choices(result):
    """The Environment's existing streams for the page: (stream, checked). Exactly one is checked when the names
    continue one; none when a new stream is started."""
    return [(stream, stream is result.continuing) for stream in result.streams]


def _site_name():
    """The installation's name as the generator wrote it into the code (the file's path B uses the same one)."""
    from services.branding_service import DEFAULT_SITE_NAME, BrandingService
    try:
        name = BrandingService.get_branding_context().get('site_name')
    except Exception:
        name = None
    return name or DEFAULT_SITE_NAME


def _agent_file(result, source):
    """(file, reference): the instructions file for `result`, or None and a log reference when it cannot be made.

    `streams_reviewed` is False when the Environment has streams for this scanner that the person has not been shown
    (a deep link without `streams_seen`), so the file asks them to look before the first upload. Path C is added when
    the platform scan API applies to this Environment (`svc.scan_api_for`); a failure there leaves it out, it does not
    take the file with it."""
    reviewed = not result.streams or source.get('streams_seen') == str(result.environment_id)
    scan_api = None
    try:
        scan_api = svc.scan_api_for(db.session, current_user, result, current_app)
    except Exception as exc:
        db.session.rollback()
        log_internal_error('INTEGRATION_AGENT_SCAN_API', exc)
    try:
        return agent_instructions.render(result, app_version=get_app_version(), site_name=_site_name(),
                                         streams_reviewed=reviewed, scan_api=scan_api), None
    except agent_instructions.AgentFileError as exc:
        return None, log_internal_error('INTEGRATION_AGENT_FILE', exc)


def _platform_context(result, source, download_pairs):
    """Step 4 of the platform-scan mode (ONB-01 K11): the Project's scan tokens (admin and security admin only, the API
    Tokens page's rule), a name for a new one, the lines of the code and the instructions file for the coding agent."""
    from models.native import NativeProject
    from services import ci_scan_trigger, onboarding_service
    extra = dict(token_variable=ci_scan_trigger.TOKEN_VARIABLE, lines=result.generated.text.count('\n'),
                 definitions_href=url_for('scan_definitions.project_definitions', project_id=result.project_id),
                 covering=None, token_name='')
    if svc.can_manage_tokens(current_user):
        project = db.session.get(NativeProject, result.project_id)
        extra['covering'] = onboarding_service.covering_scan_tokens(db.session, project)
        extra['token_name'] = onboarding_service.suggest_token_name(db.session, project)
    else:
        # TOK-SELF-01: a Project developer may make this Project's scan token while the switch is on.
        extra['self_token'] = svc.self_service_token_offer(current_user, None, result.project_id, platform=True)
        if extra['self_token']:
            project = db.session.get(NativeProject, result.project_id)
            extra['token_name'] = onboarding_service.suggest_token_name(db.session, project)
    agent, agent_error = _agent_file(result, source)
    extra.update(agent=agent, agent_error=agent_error, agent_lines=agent.text.count('\n') if agent else 0,
                 agent_href=url_for('integration.agent_file') + '?' + urlencode(download_pairs))
    return extra


def _page(source, *, issued=None, token_error=None, status=200):
    """Build the wizard's answer for `source` (a MultiDict) and render it."""
    result = svc.build(db.session, current_user, source)
    # `scanners()` writes the built-in catalog on first use, as the parsers page does: keep it.
    db.session.commit()

    step = result.step
    requested = _int(source.get('step'))
    if requested is not None and requested < step:
        step = max(1, requested)
    # An Environment that already has streams for this scanner is shown them once before the code: continuing the
    # wrong stream is the expensive mistake (K11). `streams_seen` names the Environment that was shown.
    review = False
    if step == 4 and result.environment_id and result.streams \
            and source.get('streams_seen') != str(result.environment_id):
        step, review = 3, True

    def link(target_step=None, drop=_RESET_ON_RETURN):
        pairs = _pairs(source, drop=drop)
        if target_step is not None:
            pairs.append(('step', str(target_step)))
        query = urlencode(pairs)
        return url_for('integration.wizard') + (f'?{query}' if query else '')

    links = {1: link(1), 2: link(2), 3: link(3)}
    download_pairs = _pairs(source, drop=('step',))
    platform = result.platform

    def keep(*keys):
        pairs = _pairs(source, only=keys)
        if step == 2:       # the scanner step is an upload pipeline's: picking a scanner leaves the platform mode
            pairs = [(k, v) for k, v in pairs if not (k == 'mode' and v in (svc.MODE_PLATFORM, svc.MODE_ZAP_DEFINITION))]
        return pairs

    context = dict(
        result=result, step=step, review_streams=review, links=links, link=link,
        carry=lambda drop=(): _pairs(source, drop=drop),
        keep=keep,
        errors={e.field: e.message for e in result.visible_errors},
        general_errors=[e.message for e in result.visible_errors if e.field in ('', 'ci', 'scanner', 'dashboard_url')],
        targets=svc.targets(), issued=issued, token_error=token_error, can_manage=svc.can_manage_tokens(current_user),
        severities=SEVERITIES, download_href=url_for('integration.download') + '?' + urlencode(download_pairs),
        page_href=link(None, drop=('step',)),
    )
    # ONB-01 K11: the platform-scan mode's own addresses. The band of saved definitions links into it (GitLab only);
    # the platform step links back to the upload pipelines (the scanner step).
    context['platform_reason'] = svc.platform_mode_reason(result.target)
    context['platform_href'] = None if context['platform_reason'] else (
        url_for('integration.wizard') + '?' + urlencode(
            _pairs(source, only=('ci', 'product_id', 'project', 'environment', 'project_id', 'environment_id',
                                 'runner_tags', 'noblock')) + [('mode', svc.MODE_PLATFORM)]))
    if platform:
        context['upload_href'] = url_for('integration.wizard') + '?' + urlencode(
            _pairs(source, drop=('mode', 'definition', 'go', 'step', 'scanner')) + [('step', '2')])
    zap = result.zap_definition
    if zap:
        # DAST-20-C: the way back to "run ZAP in the pipeline" is the same ZAP step 3, upload form.
        context['upload_href'] = url_for('integration.wizard') + '?' + urlencode(
            _pairs(source, drop=('mode', 'definition', 'go', 'step')) + [('step', '3')])
    elif result.scanner is not None and svc.zap_definition_offered(result.scanner):
        context['zap_reason'] = svc.zap_definition_reason(result.target, result.scanner)
    if step == 1:
        context['selected_ci'] = result.target.key if result.target else next(
            (t.key for t in context['targets'] if t.status == 'recommended'), context['targets'][0].key)
    if step == 2:
        context['groups'] = svc.scanners(db.session)
    if result.scanner is not None:
        context['summary'] = ci_docs.summary_for(result.scanner)
    if (platform or zap) and step == 3:
        context['tree'] = svc.target_options(db.session, current_user)
    if step >= 3 and result.scanner is not None and not platform and not zap:
        recipe = result.scanner.recipe
        context['modes'] = [m for m in recipe.modes if m in result.target.modes]
        context['param_fields'] = _param_fields(result)
        context['secrets'] = svc.secrets_for(recipe)
        context['close_locked'] = result.scanner.closing == 'never'
        context['close_on'] = False if context['close_locked'] else (result.close is not False)
        context['stream_choices'] = _stream_choices(result)
        context['new_checked'] = result.continuing is None
        context['stream_note'] = svc.stream_note(result.scanner, result.environment_id, result.streams)
        context['tree'] = svc.target_options(db.session, current_user)
        context['default_title'] = result.scanner.name
        context['default_service'] = svc.default_service(result.identity.product_name, result.identity.project_name)
    if step == 4 and result.ok and platform:
        context.update(_platform_context(result, source, download_pairs))
    elif step == 4 and result.ok and zap:
        from services import ci_scan_trigger
        context.update(token_variable=ci_scan_trigger.TOKEN_VARIABLE, lines=result.generated.text.count('\n'),
                       definitions_href=url_for('scan_definitions.project_definitions', project_id=result.project_id))
    elif step == 4 and result.ok:
        identity = result.identity
        context['landing'] = svc.landing_for(db.session, current_user, identity, result.scanner)
        context['coverage'] = svc.tokens_covering(db.session, current_user, identity.product_name,
                                                  identity.project_name)
        context['token_name'] = svc.suggest_token_name(db.session, result.target.key, identity.project_name)
        # TOK-SELF-01: the offer to a po or a Project developer while the self-service switch is on (None otherwise).
        context['self_token'] = svc.self_service_token_offer(
            current_user, result.product['id'] if result.product else None, result.project_id)
        context['lines'] = result.generated.text.count('\n')
        context['add_scanner_href'] = (url_for('integration.wizard') + '?'
                                       + urlencode(_pairs(source, only=_ADD_SCANNER_KEYS) + [('step', '2')]))
        context['health_href'] = (url_for('ci_upload_health.project_uploads', project_id=context['landing'].project_id)
                                  if context['landing'].project_id else url_for('ci_upload_health.uploads'))
        agent, agent_error = _agent_file(result, source)
        context.update(agent=agent, agent_error=agent_error, agent_lines=agent.text.count('\n') if agent else 0,
                       agent_href=url_for('integration.agent_file') + '?' + urlencode(download_pairs))
    if 'tree' in context:
        # SELECTOR-STD-01 P10 (A10): the Product control of step 3. The Products are the tree's own (read once above, no
        # statement more); tests/test_scope_pickers_option_sets.py holds them to options_for(user, 'upload').
        from services.scope_options_service import options_from_products
        context['product_options'] = options_from_products('upload', [(p['id'], p['name']) for p in context['tree']])
    response = make_response(render_template('integration/wizard.html', **context), status)
    if issued is not None:
        no_store(response)
    return response


@integration_bp.route('', methods=['GET'])
@login_required
def wizard():
    return _page(request.args)


@integration_bp.route('/streams', methods=['GET'])
@login_required
def streams():
    """The streams of the Environment the query names, for the scanner it names (CIGEN-03-F3): `{environment_id, count,
    default_title, default_service, html}`, the html being `_stream_choices.html` as step 3 draws it. The checked radio is the
    page's own: the stream the typed `test_title` and `service` continue, "Start a new stream" when they name none, the
    newest stream when nothing was typed (`svc.continued_stream`). Everything is read as `build()` reads it, so a project the user may not see answers exactly as a project
    that does not exist (count 0, the same words). A scanner the wizard does not offer is a 400."""
    listing = svc.stream_listing(db.session, current_user, request.args)
    db.session.commit()
    if listing is None:
        return make_response({'error': 'scanner'}, 400)
    choices = [(stream, stream is listing.continuing) for stream in listing.streams]
    html = render_template('integration/_stream_choices.html', scanner=listing.scanner, stream_choices=choices,
                           new_checked=listing.continuing is None, stream_note=listing.note, review_streams=False)
    response = make_response({'environment_id': listing.environment_id, 'count': len(choices),
                              'default_title': listing.default_title, 'default_service': listing.default_service,
                              'html': html})
    response.headers['Cache-Control'] = 'no-store'
    return response


@integration_bp.route('/download', methods=['GET'])
@login_required
def download():
    """The wizard's code as a file. The text is the generator's, byte for byte; the file name is the generator's
    (a slug), so nothing the person typed reaches a header. A selection that does not generate goes back to the
    wizard with the same query, where the problem is explained."""
    result = svc.build(db.session, current_user, request.args)
    db.session.commit()
    if not result.ok:
        query = urlencode(_pairs(request.args, drop=('step',)))
        return redirect(url_for('integration.wizard') + (f'?{query}' if query else ''))
    response = make_response(result.generated.text)
    response.headers['Content-Type'] = 'text/plain; charset=utf-8'
    response.headers['Content-Disposition'] = content_disposition(result.generated.filename)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cache-Control'] = 'no-store'
    return response


@integration_bp.route('/agent.md', methods=['GET'])
@login_required
def agent_file():
    """The instructions file for a coding agent (CIGEN-04 part 2), as an attachment. Same rules as the wizard: `build()`
    reads the query for this user, so a Project the person may not see answers as one that does not exist, and a
    selection that does not generate goes back to the wizard. The file never holds a token. A file that cannot be made
    (a value over its limit) is a fixed sentence and a log reference, never the exception."""
    result = svc.build(db.session, current_user, request.args)
    db.session.commit()
    if not result.ok or result.zap_definition:      # the file describes an upload or a platform job, not a ZAP trigger line
        query = urlencode(_pairs(request.args, drop=('step',)))
        return redirect(url_for('integration.wizard') + (f'?{query}' if query else ''))
    agent, reference = _agent_file(result, request.args)
    if agent is None:
        flash(gettext('The instructions file could not be generated (reference %(reference)s).', reference=reference),
              'danger')
        query = urlencode(_pairs(request.args))
        return redirect(url_for('integration.wizard') + (f'?{query}' if query else ''))
    response = make_response(agent.text)
    response.headers['Content-Type'] = 'text/markdown; charset=utf-8'
    response.headers['Content-Disposition'] = content_disposition(agent.filename)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Cache-Control'] = 'no-store'
    return response


@integration_bp.route('/token', methods=['POST'])
@login_required
def create_token():
    """K1 (b): make the pipeline's upload token (admin and security admin). The answer is the code page itself, with
    the raw value shown once: no redirect, no flash, no session, no URL, and `Cache-Control: no-store`. A page
    refresh asks the browser to send the form again, and the name is taken by then."""
    staff = svc.can_manage_tokens(current_user)
    if not staff and not self_tokens.may_self_serve(current_user):
        abort(403)
    form = request.form
    # SELECTOR-STD-01 P10 (A10): a Product id the form carries is one the wizard offered this person: 404 for a malformed
    # or unknown id, 403 for one outside the set, before a token is made. (No id posted: the Project's deep link names it.)
    posted_product = (form.get('product_id') or '').strip()
    if posted_product:
        from services.scope_options_service import options_for, require_offered
        require_offered(options_for(current_user, 'upload', kind='product'), 'product', posted_product)
    result = svc.build(db.session, current_user, form)
    if not result.ok or result.product is None:
        db.session.commit()
        return _page(form, status=400)
    if not staff:
        return _create_self_service_token(form, result)
    if result.platform:
        return _create_scan_token(form, result)
    try:
        issued = svc.create_pipeline_token(db.session, current_user, name=form.get('token_name', ''),
                                           product_id=result.product['id'], project_id=result.project_id)
    except AdminInputError as exc:
        return _page(form, token_error=exc.user_message(), status=400)
    except svc.TokenNotAllowed:
        abort(403)
    except Exception as exc:        # a database error's parameters can include the new token's hash
        db.session.rollback()
        from flask_babel import gettext
        reference = log_internal_error('INTEGRATION_TOKEN_CREATE', exc)
        return _page(form, token_error=gettext('The token could not be created (reference %(reference)s).',
                                               reference=reference), status=500)
    return _page(form, issued=issued)


def _create_self_service_token(form, result):
    """TOK-SELF-01: the token of a po or a Project developer while the self-service switch is on: the narrowest row they
    may have (`svc.create_self_service_pipeline_token`), the expiry they chose, audited. Shown once, like the others."""
    try:
        issued = svc.create_self_service_pipeline_token(
            db.session, current_user, name=form.get('token_name', ''), product_id=result.product['id'],
            project_id=result.project_id, expiry_days=form.get('expiry_days'), platform=bool(result.platform))
    except self_tokens.SelfServiceRefusal as exc:
        return _page(form, token_error=exc.message, status=exc.status)
    except Exception as exc:        # a database error's parameters can include the new token's hash
        db.session.rollback()
        reference = log_internal_error('INTEGRATION_SELF_SERVICE_TOKEN_CREATE', exc)
        return _page(form, token_error=gettext('The token could not be created (reference %(reference)s).',
                                               reference=reference), status=500)
    return _page(form, issued=issued)


def _create_scan_token(form, result):
    """ONB-01 K11: the platform-scan job's token. Scope `scan`, a row for the Project only, by the onboarding wizard's own
    writer (`onboarding_service.create_scan_token`: admin and security admin, audited, a taken name is refused). Shown
    once in this response (`no_store`), never redirected, flashed, put in the session or in a URL, and never logged."""
    from services import onboarding_service
    try:
        issued = onboarding_service.create_scan_token(db.session, current_user, result.project_id,
                                                      form.get('token_name', ''))
    except onboarding_service.OnboardingRefusal as exc:
        return _page(form, token_error=exc.message, status=exc.status)
    except Exception as exc:        # a database error's parameters can include the new token's hash
        db.session.rollback()
        reference = log_internal_error('INTEGRATION_SCAN_TOKEN_CREATE', exc)
        return _page(form, token_error=gettext('The token could not be created (reference %(reference)s).',
                                               reference=reference), status=500)
    onboarding_service.record_step(current_user, onboarding_service.STEP_TOKEN, project_id=result.project_id,
                                   note=f'created {issued.name}')
    return _page(form, issued=issued)


# ----------------------------------------------------------------------------------------------------------------
# Documentation pages (part 3). Every signed-in role, like /help/api/v3; the pages carry no tenant data: examples use
# the neutral names of `ci_docs` (K12) and the installation's own address and image mirror only.

def _commit_catalog():
    """`scanners()` writes the built-in catalog on first use (as the parsers page does): keep it."""
    db.session.commit()


@integration_bp.route('/scanners', methods=['GET'])
@login_required
def scanner_index():
    groups = svc.scanners(db.session)
    _commit_catalog()
    return render_template('integration/scanner_index.html', groups=groups)


@integration_bp.route('/scanners/<slug>', methods=['GET'])
@login_required
def scanner_doc(slug):
    page = ci_docs.scanner_page(slug, db.session)
    _commit_catalog()
    if page is None:
        abort(404)
    by_target = {}
    for example in page.examples:
        by_target.setdefault(example.target.key, []).append(example)
    return render_template('integration/scanner.html', page=page,
                           is_admin=getattr(current_user, 'role', None) == 'admin',
                           closing_text=ci_docs.closing_text(page.scanner), param_label=svc.param_label,
                           examples_by_target=list(by_target.items()), example_keys=list(by_target),
                           example_labels={t.key: str(t.label) for t in page.targets})


@integration_bp.route('/ci', methods=['GET'])
@login_required
def ci_index():
    return render_template('integration/ci_index.html', targets=ci_targets.REGISTRY)


@integration_bp.route('/ci/<target>', methods=['GET'])
@login_required
def ci_doc(target):
    page = ci_docs.ci_page(target, db.session)
    _commit_catalog()
    if page is None:
        abort(404)
    return render_template('integration/ci.html', page=page, example_scanner=svc.DEFAULT_SCANNER)
