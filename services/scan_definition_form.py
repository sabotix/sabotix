"""SCANCFG-01 phase 4: the typed form of a scan definition, generated from the option catalogue.

`services/scan_definition_service.SCANNER_OPTION_CATALOG` says which options a scanner has and of what kind; this module
turns that into form fields (`form_fields`), reads a posted form back into the arguments of the service's writes
(`read_form`), shows a stored definition or a posted form in the same field shapes (`definition_values`,
`posted_values`) and summarises a definition for the list (`summary_lines`). It validates nothing: the service is the one
validator (`validate_options`, `assert_extra_args_allowed`), so a form can never accept what the API or a dispatch would
refuse.

Field value shapes, one per kind, so a template prints a stored row and a rejected post alike: `bool` 'true', 'false'
or '' (not set: the installation's own setting applies); `int` and `enum` a string ('' not set); `enum_set` and
`semgrep_rulesets` a list of the chosen values; `list` and `paths` the text of a textarea, one entry per line.
"""

from __future__ import annotations

from flask_babel import gettext, lazy_gettext

from services import scan_definition_service as sds

#: Option name -> (label, help). Every catalogue option has one (`tests/test_scancfg_04_ui.py`); an option name belongs
#: to one meaning across the scanners that have it (Trivy and Trivy Image share three).
OPTION_TEXT = {
    'rulesets': (
        lazy_gettext('Rulesets'),
        lazy_gettext('The rule packs Semgrep runs. Leave all unticked to use the ones the installation selects.')),
    'exclude': (
        lazy_gettext('Excluded paths'),
        lazy_gettext('Files and directories Semgrep skips, as globs, one per line (for example docs or **/vendor/**).')),
    'exclude_rules': (
        lazy_gettext('Excluded rules'),
        lazy_gettext('Rule ids whose findings Semgrep does not report, one per line.')),
    'severity_min': (
        lazy_gettext('Lowest severity reported'),
        lazy_gettext('Semgrep reports this severity and every one above it.')),
    'skip_dirs': (
        lazy_gettext('Skipped directories'),
        lazy_gettext('Directories below the scope Trivy does not read, one per line.')),
    'severity': (
        lazy_gettext('Severities reported'),
        lazy_gettext('Trivy reports only the severities ticked. Tick none to use the installation default.')),
    'ignore_unfixed': (
        lazy_gettext('Ignore vulnerabilities without a fix'),
        lazy_gettext('When on, Trivy leaves out vulnerabilities no package version fixes yet.')),
    'timeout_minutes': (
        lazy_gettext('Time limit (minutes)'),
        lazy_gettext('How long Trivy may run before it stops. Blank uses the installation default.')),
    'exclude_paths': (
        lazy_gettext('Excluded directories'),
        lazy_gettext('Directory names Gitleaks skips wherever they occur below the scan target, one per line.')),
    'exclude_files': (
        lazy_gettext('Excluded files'),
        lazy_gettext('File names or globs Gitleaks skips, one per line (for example *.lock).')),
    'no_default_excludes': (
        lazy_gettext('Do not use the default exclusions'),
        lazy_gettext('Without excluded directories or files of your own, Gitleaks skips the default ones (docs, tests, '
                     'fixtures and the like). Tick this to scan them too.')),
    'honor_repo_config': (
        lazy_gettext("Extend the repository's .gitleaks.toml"),
        lazy_gettext("When on, the repository's own Gitleaks configuration is read and extended, not replaced.")),
    'target_url': (
        lazy_gettext('Web address to scan'),
        lazy_gettext('The address ZAP scans, http:// or https:// and a DNS name (no IP address, no localhost, no user name '
                     'or password, no query string). Its host must be on the DAST hosts of the product.')),
    'spider_minutes': (
        lazy_gettext('Spider time (minutes)'),
        lazy_gettext('How long ZAP follows links from the address before it reports, 1 to 30. Blank is 5.')),
    'mode': (
        lazy_gettext('Mode'),
        lazy_gettext('Passive only reads the responses ZAP sees. Active also sends attack requests, which can change '
                     'or delete data on the target, so it needs the host to allow it and your confirmation.')),
    'service': (
        lazy_gettext('Service'),
        lazy_gettext('The service name of the stream the findings are filed under. Blank is web.')),
    'stream_title': (
        lazy_gettext('Stream'),
        lazy_gettext('The title of the stream, DAST and the name of the definition. It is written when the definition '
                     'is created and does not change when the definition is renamed.')),
    'login': (
        lazy_gettext('Scan login'),
        lazy_gettext('Sign in before the scan: ZAP sends a bearer token of this login with every request to the '
                     "target's own address. The login must be for the target's host; logins are kept on the Hosts tab "
                     "of the product's DAST routing page. An active scan with a login changes data as that login's "
                     'user.')),
    'auth_check_url': (
        lazy_gettext('Check address'),
        lazy_gettext('An address on the target that answers 200 only when signed in (for example /api/me). It is asked '
                     'once with the token before the scan; any other answer stops the scan. Blank: not checked.')),
    # DAST-20-E: an API scan from an OpenAPI document.
    'api_source': (
        lazy_gettext('API document'),
        lazy_gettext('Scan an API from its OpenAPI (Swagger) document instead of following links: ZAP requests every '
                     'operation of the document once with generated values, then runs its passive rules (and its '
                     'active API rules in active mode). Spider time does not apply to an API scan.')),
    'api_spec_url': (
        lazy_gettext('Document address'),
        lazy_gettext('The address of the OpenAPI document, on the same scheme, host and port as the web address to '
                     'scan (for example /openapi.json). The scan runner fetches it when the scan starts.')),
    'api_spec_path': (
        lazy_gettext('Document path in the repository'),
        lazy_gettext("The OpenAPI document's path in the project's repository (for example docs/openapi.yaml). It is "
                     'read when a run is queued, through the connection of the repository host.')),
    'api_spec_ref': (
        lazy_gettext('Branch or tag'),
        lazy_gettext('The branch or tag the document is read at, for example main. Each run records the commit it '
                     'read.')),
    'api_writes': (
        lazy_gettext('Send operations that change data'),
        lazy_gettext('Without this, a passive scan sends only the GET, HEAD and OPTIONS operations of the document: '
                     'the others (POST, PUT, PATCH, DELETE) are removed before ZAP imports it. With it, ZAP sends every '
                     'operation, so the definition needs the confirmation below and the host must allow active '
                     'scans.')),
    'registry_login': (
        lazy_gettext('Registry login'),
        lazy_gettext('The private registry login the image is pulled with. Not set: the only login of the image\'s '
                     'registry this Project may use, if there is exactly one. A run fails when the login kept here is '
                     'deleted, disabled, moved to another registry or no longer open to the Project.')),
}

#: Bool options shown as one checkbox: ticked is true, unticked is "not set".
CHECKBOX_OPTIONS = ('no_default_excludes', 'api_writes')

#: DAST-20-E: example values in the empty API fields (paths and refs, not prose: not translated).
API_PLACEHOLDERS = {'api_spec_path': 'docs/openapi.yaml', 'api_spec_ref': 'main'}

#: DAST-20-E: how the definition's `api_source` values read on the form and in the summaries.
API_SOURCE_LABELS = {
    'none': lazy_gettext('None: follow links from the web address'),
    'url': lazy_gettext('An address on the target'),
    'repository': lazy_gettext("A file in the project's repository"),
}

#: Options the form shows and never posts (the service writes them): a ZAP definition's stream title.
READONLY_OPTIONS = ('stream_title',)

#: What an option of each kind looks like to the person: the textarea kinds take one entry per line.
_LINE_KINDS = ('list', 'paths')
_MULTI_KINDS = ('enum_set', 'semgrep_rulesets')


def scanners(templates=False) -> list:
    """The scanners that have a form, in catalogue order. A Product's template has no ZAP: a DAST target belongs to
    one Environment (`templates=True` leaves it out)."""
    return [name for name in sds.SCANNER_OPTION_CATALOG if not (templates and name == sds.ZAP)]


def allowed_extra_flags(scanner) -> list:
    """(flag, hint) of each flag the scanner's extra arguments may carry, for the form's help. The hint is a fixed code
    word (`<number>`, `<value>`, `<path>`, a choice list), never prose."""
    hints = []
    for flag, spec in sds.EXTRA_ARG_ALLOWLIST.get(scanner, {}).items():
        if spec.kind == 'bool':
            hint = ''
        elif spec.kind in ('enum', 'enum_list'):
            hint = '|'.join(spec.choices)
        elif spec.kind == 'int':
            hint = f'<{spec.minimum}-{spec.maximum}>'
        else:
            hint = {'path': '<path>', 'glob': '<glob>', 'rule_id': '<rule id>'}.get(spec.kind, '<value>')
        hints.append((flag, hint))
    return hints


def form_fields(scanner, settings=None, values=None, registry_choices=None, login_choices=None) -> list:
    """The fields of `scanner`'s form, one per catalogue option, as plain dicts for the template. `values` (what the
    form shows) keeps a ruleset a definition already holds even when the installation no longer offers it, so saving
    the form does not drop it unseen. MS-07C-SEL: `registry_choices` are the image registry logins the owner may keep
    (`manual_scan_service.image_registry_definition_choices`); a kept login no longer among them is still listed, by
    its id, so saving the form does not drop it unseen either."""
    from services import manual_scan_service as ms
    offered = ms.semgrep_ruleset_options(settings) if settings is not None else []
    fields = []
    for option, spec in sds.SCANNER_OPTION_CATALOG[scanner].items():
        label, help_text = OPTION_TEXT[option]
        field = {
            'option': option, 'name': f'opt_{option}', 'kind': spec.kind, 'label': label, 'help': help_text,
            'flags': spec.flags if any(flag.startswith('--') for flag in spec.flags) else (),
            'choices': list(spec.choices), 'minimum': spec.minimum, 'maximum': spec.maximum, 'default': spec.default,
            'multiple': spec.kind in _MULTI_KINDS, 'lines': spec.kind in _LINE_KINDS, 'notes': {},
            # A switch that only ever means "on" is a checkbox (unticked: not set), not the three-way select.
            'checkbox': option in CHECKBOX_OPTIONS,
            # DAST-20-A: the stream title is shown, never typed (written once by the service).
            'readonly': option in READONLY_OPTIONS,
        }
        if option == 'api_source':
            # DAST-20-E: the choices with their words (the stored values stay `none`, `url`, `repository`).
            field['choices'] = [{'value': value, 'label': API_SOURCE_LABELS[value]} for value in spec.choices]
        if option in API_PLACEHOLDERS:
            field['placeholder'] = API_PLACEHOLDERS[option]
        if spec.kind == 'semgrep_rulesets':
            field['choices'] = [item['value'] for item in offered]
            field['notes'] = {item['value']: item.get('focus') for item in offered}
            held = (values or {}).get(field['name']) or []
            field['choices'] += [value for value in held if value not in field['choices']]
        if spec.kind == 'registry_login':
            field['choices'] = [{'value': str(item['id']), 'label': f"{item['name']} ({item['host']})"}
                                for item in (registry_choices or [])]
            held = str((values or {}).get(field['name']) or '')
            if held.isdigit() and held not in [choice['value'] for choice in field['choices']]:
                field['choices'].append({'value': held, 'label': gettext('registry profile #%(id)s', id=held)})
        if spec.kind == 'dast_login':
            # DAST-20-D: the Product's logins that are on (name and host only); a kept login no longer among them is
            # still listed, by its id, so saving the form does not drop it unseen (the service refuses it then).
            field['choices'] = [{'value': str(item['id']), 'label': f"{item['name']} ({item['host']})"}
                                for item in (login_choices or [])]
            held = str((values or {}).get(field['name']) or '')
            if held.isdigit() and held not in [choice['value'] for choice in field['choices']]:
                field['choices'].append({'value': held, 'label': gettext('DAST login #%(id)s', id=held)})
        fields.append(field)
    return fields


def _lines(text) -> list:
    return [line.strip() for line in (text or '').splitlines() if line.strip()]


def _scalar(value) -> str:
    return '' if value is None else str(value)


def definition_values(scanner, definition) -> dict:
    """The form values of a stored definition (or a revision: anything with `options`, `extra_args`, `scope_paths`)."""
    options = dict(definition.options or {})
    values = {}
    for option, spec in sds.SCANNER_OPTION_CATALOG[scanner].items():
        value = options.get(option)
        name = f'opt_{option}'
        if spec.kind == 'bool':
            values[name] = '' if value is None else ('true' if value else 'false')
        elif spec.kind in _MULTI_KINDS:
            values[name] = list(value or [])
        elif spec.kind in _LINE_KINDS:
            values[name] = '\n'.join(value or [])
        else:
            values[name] = _scalar(value)
    values['extra_args'] = '\n'.join(definition.extra_args or [])
    values['scope'] = '\n'.join(definition.scope_paths or [])
    return values


def posted_values(scanner, form) -> dict:
    """The values of a posted form as the template prints them, so a refused post is shown as typed."""
    values = {}
    for option, spec in sds.SCANNER_OPTION_CATALOG[scanner].items():
        name = f'opt_{option}'
        if option in READONLY_OPTIONS:
            continue
        values[name] = form.getlist(name) if spec.kind in _MULTI_KINDS else (form.get(name) or '')
    values['extra_args'] = form.get('extra_args') or ''
    values['scope'] = form.get('scope') or ''
    return values


def read_form(scanner, form) -> dict:
    """The arguments of `create_definition` / `update_definition` a posted form stands for: `name`, `options`,
    `extra_args`, `scope_paths`, `environment_id` and `enabled`. Blank means "not set". Values are passed as typed;
    the service refuses what it does not take."""
    options = {}
    for option, spec in sds.SCANNER_OPTION_CATALOG[scanner].items():
        name = f'opt_{option}'
        if spec.kind == 'bool':
            raw = (form.get(name) or '').strip().lower()
            options[option] = {'true': True, 'false': False}.get(raw)
        elif spec.kind in _MULTI_KINDS:
            options[option] = [value for value in form.getlist(name) if value] or None
        elif spec.kind in _LINE_KINDS:
            options[option] = _lines(form.get(name)) or None
        else:
            options[option] = (form.get(name) or '').strip() or None
    environment_raw = (form.get('environment_id') or '').strip()
    extra = {}
    if scanner == sds.ZAP:
        # DAST-20-A: active mode is saved only with this explicit tick (the service records who and when).
        extra['confirm_active'] = form.get('confirm_active') == 'on'
    return {
        **extra,
        'name': form.get('name') or '',
        'options': {key: value for key, value in options.items() if value is not None},
        'extra_args': _lines(form.get('extra_args')),
        'scope_paths': _lines(form.get('scope')),
        # A value that is not a whole number stays a string: the service refuses it ("does not belong to this project").
        'environment_id': (int(environment_raw) if environment_raw.isdigit() else environment_raw) or None,
        'enabled': form.get('enabled') == 'on',
    }


SUMMARY_ITEMS = 3


def summary_lines(scanner, definition) -> list:
    """(label, text) of what a definition sets, for the list and the history: each set option, the extra arguments and
    the scope. Long lists show their first entries and a count. Nothing set gives an empty list."""
    lines = []
    options = dict(definition.options or {})
    catalog = sds.SCANNER_OPTION_CATALOG.get(scanner, {})
    for option, spec in catalog.items():
        if option not in options:
            continue
        value = options[option]
        label = OPTION_TEXT[option][0]
        if spec.kind == 'registry_login':
            # MS-07C-SEL: the profile by its id (the list reads no profile names); "none" is "No login".
            text = (gettext('No login') if value == 'none'
                    else gettext('registry profile #%(id)s', id=value))
        elif spec.kind == 'dast_login':
            text = gettext('DAST login #%(id)s', id=value)
        elif option == 'api_source':
            text = API_SOURCE_LABELS.get(value, str(value))
        elif isinstance(value, bool):
            text = lazy_gettext('On') if value else lazy_gettext('Off')
        elif isinstance(value, (list, tuple)):
            shown = ', '.join(str(item) for item in value[:SUMMARY_ITEMS])
            text = shown + (f' +{len(value) - SUMMARY_ITEMS}' if len(value) > SUMMARY_ITEMS else '')
        else:
            text = str(value)
        lines.append((label, text))
    if scanner == sds.ZAP and options.get('active_confirmed_by'):
        # DAST-20-A: who confirmed active mode, and when (written by the service, never by the form).
        lines.append((lazy_gettext('Active mode confirmed'),
                      f"{options['active_confirmed_by']} {options.get('active_confirmed_at') or ''}".strip()))
    if definition.extra_args:
        lines.append((lazy_gettext('Extra arguments'), ' '.join(definition.extra_args)))
    if definition.scope_paths:
        lines.append((lazy_gettext('Scope'), ', '.join(definition.scope_paths)))
    return lines
