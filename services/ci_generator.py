"""Upload scripts for the v3 import API, from a CI recipe (CIGEN-01, CIGEN-02).

The targets share one core (quoting, the field list, the checks), written for POSIX sh (`dash`), with curl, sed and
tr only: CI upload jobs run in a curl image with no bash and no jq (CIGEN-02 measurement, 2026-09-30).

* `shell`: a POSIX sh script. `upload` mode sends a report that already exists; `full` mode runs the scanner first and
  uploads only when its exit code means "clean" or "found something". With `close_old_findings=true` it runs the
  preflight first and stops before a new stream is created, unless `SECOPS_NEW_STREAM=true`.
* `curl`: one `curl` command that uploads an existing report, for a reader who has the report and wants the call.

Rules that keep a user's value from becoming code (plan, "Güvenlik"):

* every text field goes through `--form-string`, which sends the value as it is; `curl -F` would read a value that
  starts with `@` or `<` as a file and interpret `;type=`. `-F` carries only the report, whose path is checked here;
* every user value is written in POSIX single quotes (`'` becomes `'\\''`), and a value with a control character
  (a newline could end a script line; `services/name_safety.CONTROL` also holds NEL, LS, PS and C1, which YAML reads
  as line ends), an invisible or direction-changing character (`name_safety.INVISIBLE`) or the shape of a secret is
  refused. Script variables appear only inside double quotes;
* the token is never written: the script reads `$SECOPS_API_TOKEN` and passes it to curl on stdin (`-H @-`), so it
  is not on curl's command line either.

CI targets (GitLab, ...) are in `services/ci_pipelines.py`: they cut the script into `scan_lines` and `upload_lines`
and map their own variables onto `SECOPS_*`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from services import ci_content_index as content_index
from services import ci_recipes
from services import name_safety
from services import scanner_catalog_service as catalog
from services.import_v3_service import SEVERITIES, TRIVY_FS_SCOPE_TOKENS

SHELL, CURL = 'shell', 'curl'
GITLAB, GITHUB, AZURE, JENKINS, BITBUCKET = 'gitlab', 'github', 'azure', 'jenkins', 'bitbucket'
#: CIGEN-02: the CI targets live in services/ci_pipelines.py and reuse this module's shell sections.
CI_TARGETS = (GITLAB, GITHUB, AZURE, JENKINS, BITBUCKET)
TARGETS = (SHELL, CURL) + CI_TARGETS

IMPORT_PATH = '/api/v3/import-scan/'
PREFLIGHT_PATH = '/api/v3/import-scan/preflight/'
TOKEN_HINT = 'an API token with the import scope (Integrations > API tokens)'

#: CIGEN-04 review F1: C0, DEL, C1, LS and PS (`services/name_safety`), not only C0.
_CONTROL = name_safety.CONTROL
_REPORT = re.compile(r'[A-Za-z0-9_./][A-Za-z0-9_./-]*')
_URL = re.compile(r'https?://[^\s\x00-\x1f\x7f-\x9f]+')
# An image reference (host[:port]/path:tag@sha256:digest): written into scripts and YAML, so nothing a shell, YAML or
# `docker run` reads as syntax or an option (no leading "-", no quote, no `$`, no whitespace).
_IMAGE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/:@-]*')
# The dashboard address is written inside double quotes in the curl target, so it may not hold anything the shell
# reads there ($, `, ", \) or anything curl would read as a URL glob ([ ] { }).
_BASE_URL = re.compile(r'https?://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]*)?')

IDENTITY_FIELDS = ('product_name', 'project_name', 'environment', 'test_title', 'service')


class GeneratorError(ValueError):
    """An input the generator will not write into a script; the message names the field."""


@dataclass(frozen=True)
class Identity:
    product_name: str
    project_name: str
    environment: str
    test_title: str
    service: str


@dataclass
class Generated:
    text: str
    filename: str
    close_old_findings: bool
    warnings: list = field(default_factory=list)


def sq(value) -> str:
    """POSIX single-quoted: the shell reads every character literally."""
    return "'" + str(value).replace("'", "'\\''") + "'"


def _clean(name, value, *, max_length=255):
    text = '' if value is None else str(value).strip()
    if not text:
        raise GeneratorError(f'{name} is required.')
    if _CONTROL.search(text):
        raise GeneratorError(f'{name} may not contain a line break or another control character.')
    if name_safety.has_invisible(text):
        raise GeneratorError(f'{name} may not contain an invisible or direction-changing character.')
    if name_safety.looks_like_secret(text):
        raise GeneratorError(f'{name} looks like a secret (a token, a password or an address with credentials), '
                             f'and a secret is never written into generated code.')
    if len(text) > max_length:
        raise GeneratorError(f'{name} is longer than {max_length} characters.')
    return text


def _param_value(param, raw):
    if raw is None or str(raw).strip() == '':
        if param.default is None:
            raise GeneratorError(f'{param.label} ({param.name}) is required for this scanner.')
        raw = param.default
    text = _clean(param.name, raw, max_length=1024)
    if param.kind == 'url':
        if not _URL.fullmatch(text):
            raise GeneratorError(f'{param.name} must be an http:// or https:// URL.')
    elif param.kind == 'scope':
        tokens = [t for t in re.split(r'[,\s]+', text) if t]
        unknown = [t for t in tokens if t not in TRIVY_FS_SCOPE_TOKENS]
        if unknown or not tokens:
            raise GeneratorError(f'{param.name} accepts {", ".join(TRIVY_FS_SCOPE_TOKENS)}.')
        text = ','.join(tokens)
    elif text.startswith('-'):
        # A value the scanner would read as an option.
        raise GeneratorError(f'{param.name} may not start with "-".')
    return text


#: ONB-01 part 5: GitLab runner tags. A tag is what GitLab itself accepts in practice (letters, digits and `._:/+-`),
#: at most 63 characters, ten to a job; it is written as a single-quoted YAML scalar, so nothing else could reach the file.
RUNNER_TAGS_MAX = 10
_RUNNER_TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/+-]{0,62}')


def split_runner_tags(raw):
    """(tags, problem) of a comma-separated list typed for `runner_tags`: the tags, in order, without repeats, and None;
    or `()` and the problem's name: `control`, `invisible`, `secret`, `long` (the text), `count` (more than
    `RUNNER_TAGS_MAX`), `shape` (a tag outside the pattern). Empty is no tags. The wizard words each problem for the
    page from the same answer, so it cannot accept what the generator refuses."""
    if isinstance(raw, (list, tuple)):
        raw = ','.join(str(item) for item in raw)
    text = '' if raw is None else str(raw).strip()
    if not text:
        return (), None
    if _CONTROL.search(text):
        return (), 'control'
    if name_safety.has_invisible(text):
        return (), 'invisible'
    if name_safety.looks_like_secret(text):
        return (), 'secret'
    if len(text) > 1024:
        return (), 'long'
    tags = []
    for part in text.split(','):
        tag = part.strip()
        if tag and tag not in tags:
            tags.append(tag)
    if len(tags) > RUNNER_TAGS_MAX:
        return (), 'count'
    if any(not _RUNNER_TAG.fullmatch(tag) for tag in tags):
        return (), 'shape'
    return tuple(tags), None


def _runner_tags(value):
    tags, problem = split_runner_tags(value)
    if problem == 'count':
        raise GeneratorError(f'runner_tags takes at most {RUNNER_TAGS_MAX} tags.')
    if problem == 'shape':
        raise GeneratorError('runner_tags: each tag may hold letters, digits and ". _ : / + -" only, at most 63 '
                             'characters, and must start with a letter or digit.')
    if problem:
        raise GeneratorError(f'runner_tags is not usable ({problem}).')
    return tags


def _runner_image(value):
    """The scan-runner image reference for the content-index step, or '' when none was given (ADV-15 step d)."""
    text = '' if value is None else str(value).strip()
    if not text:
        return ''
    if len(text) > 255 or not _IMAGE.fullmatch(text):
        raise GeneratorError('runner_image must be an image reference such as registry.example/scan-runner:1.0 or '
                             'registry.example/scan-runner@sha256:<digest>.')
    return text


def _licence_aware(value):
    """PROD-05-C2: whether the script reads a licence refusal. None follows `SECOPS_LICENCE_REQUIRED`."""
    if value is not None:
        return bool(value)
    from services import licence_service
    return licence_service.licence_required()


def _base_url(dashboard_url):
    if dashboard_url is None:
        from services.settings_service import get_dashboard_url
        dashboard_url = get_dashboard_url()
    url = str(dashboard_url or '').strip().rstrip('/')
    if not _BASE_URL.fullmatch(url):
        raise GeneratorError('The dashboard URL (Settings > Application) must be a plain http(s) address to be '
                             'written into a script.')
    return url


def _site_name(site_name):
    if site_name is None:
        try:
            from services.branding_service import BrandingService
            site_name = BrandingService.get_branding_context().get('site_name')
        except Exception:
            site_name = None
        if not site_name:
            from services.branding_service import DEFAULT_SITE_NAME
            site_name = DEFAULT_SITE_NAME
    return _CONTROL.sub(' ', str(site_name)).strip()


def _slug(text):
    return re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')


def generate(recipe, *, identity, target=SHELL, mode=ci_recipes.UPLOAD, close_old_findings=None, params=None,
             minimum_severity=None, do_not_reactivate=False, report=None, dashboard_url=None, site_name=None,
             overrides=None, runner_image=None, licence_aware=None, allow_failure=False,
             runner_tags=None) -> Generated:
    """The upload script for `recipe`. Raises GeneratorError for an input it will not write.

    `runner_image`: the scan-runner image CI pulls (ADV-15 step d). Given, a software-composition recipe gets the
    optional content-index step (services/ci_content_index.py); without it the output is what it always was.

    `licence_aware` (PROD-05-C2): the upload script prints the reason and message of a `403 licence_not_valid`. None
    (the default) follows `SECOPS_LICENCE_REQUIRED`, so an installation that does not require a licence generates what it
    always generated; a test or a caller may say True or False.

    `allow_failure` (ONB-01 part 4, K7): the scan and upload steps never turn the pipeline red. The CI's own switch
    where it has one (GitLab `allow_failure`, GitHub `continue-on-error`, Azure `continueOnError`, Jenkins
    `catchError`), an EXIT trap that ends the step with 0 where it has none (Bitbucket, the shell target). Off by
    default: only the wizard turns it on, so every other caller generates what it always generated. The curl target
    is a single command and ignores it.

    `runner_tags` (ONB-01 part 5): a comma-separated list or a sequence; the GitLab target writes `tags:` into every job
    it makes, so a runner that takes only tagged jobs picks them up. Empty (the default) writes none; other targets
    ignore it, but a value they would not accept is still refused.
    """
    if target not in TARGETS:
        raise GeneratorError(f'target must be one of {", ".join(TARGETS)}.')
    if mode not in recipe.modes:
        raise GeneratorError(f'{recipe.scanner} supports {" and ".join(recipe.modes)} mode only.')
    if target == CURL and mode != ci_recipes.UPLOAD:
        raise GeneratorError('The curl target uploads an existing report; use the shell target to run the scanner.')
    ident = Identity(**{name: _clean(name, getattr(identity, name)) for name in IDENTITY_FIELDS})

    warnings = []
    capability = ci_recipes.closes(recipe)
    if close_old_findings is None:
        close_old_findings = capability != catalog.NEVER_CLOSES
    elif close_old_findings and capability == catalog.NEVER_CLOSES:
        close_old_findings = False
        warnings.append(f'{recipe.scanner} never closes findings, so close_old_findings is false.')
    if close_old_findings and capability == catalog.CLOSES_UNLESS_EMPTY:
        warnings.append(f'{recipe.scanner} closes only when the report has findings: a clean run closes nothing.')
    gate = bool(close_old_findings) and recipe is not ci_recipes.SARIF_RECIPE
    if close_old_findings and not gate:
        warnings.append('scan_type=SARIF cannot be preflighted, so this script has no new-stream check. Send the '
                        'registered scanner name as scan_type to keep it.')

    severity = None
    if minimum_severity:
        severity = next((s for s in SEVERITIES if s.lower() == str(minimum_severity).strip().lower()), None)
        if severity is None:
            raise GeneratorError(f'minimum_severity must be one of {", ".join(SEVERITIES)}.')

    report_path = recipe.report if report is None else _clean('report', report, max_length=1024)
    if not _REPORT.fullmatch(report_path):
        raise GeneratorError('report may hold letters, digits, ".", "_", "-" and "/" only, and may not start with "-".')

    values = {p.name: _param_value(p, (params or {}).get(p.name)) for p in recipe.params}
    base_url = _base_url(dashboard_url)
    tags = _runner_tags(runner_tags)
    image = ci_recipes.image_for(recipe, overrides) if recipe.image else ''
    ctx = _Context(recipe=recipe, ident=ident, mode=mode, close=bool(close_old_findings), gate=gate,
                   severity=severity, do_not_reactivate=bool(do_not_reactivate), report=report_path, values=values,
                   base_url=base_url, site=_site_name(site_name),
                   image=image,
                   ci_image=ci_recipes.ci_image_for(recipe, overrides) if recipe.image else '',
                   upload_image=ci_recipes.upload_image(overrides), runner_image=_runner_image(runner_image),
                   licence_aware=_licence_aware(licence_aware),
                   allow_failure=bool(allow_failure) and target != CURL,
                   runner_tags=tags if target == GITLAB else (),
                   scanner_version=_scanner_version(recipe, target, mode, image))
    if target == CURL:
        text, filename = _curl(ctx), f'secops-{_slug(recipe.scanner)}-{mode}.txt'
    elif target == SHELL:
        text, filename = _shell(ctx), f'secops-{_slug(recipe.scanner)}-{mode}.sh'
    else:
        from services import ci_pipelines
        text, filename = ci_pipelines.render(target, ctx)
    return Generated(text=text, filename=filename, close_old_findings=bool(close_old_findings), warnings=warnings)


@dataclass
class _Context:
    recipe: object
    ident: Identity
    mode: str
    close: bool
    gate: bool
    severity: str | None
    do_not_reactivate: bool
    report: str
    values: dict
    base_url: str
    site: str
    image: str
    ci_image: str = ''          # the image a CI job runs the scanner in (Recipe.ci_image, or image)
    upload_image: str = ''      # the image a CI upload job runs in (curl, sed, tr; POSIX sh)
    runner_image: str = ''      # the scan-runner image of the content-index step; '' = no such step (ADV-15 step d)
    licence_aware: bool = False  # the upload prints a 403 licence_not_valid's reason (PROD-05-C2); off: as before
    allow_failure: bool = False  # K7: the scan and upload steps never block the pipeline (see `generate`)
    runner_tags: tuple = ()     # ONB-01 part 5: GitLab runner tags for every job (see `generate`)
    scanner_version: str = ''   # ONB-01 part 5: the version the pinned image's tag names, sent as scanner_version
    quote: object = None        # how a user value becomes one shell word; a CI target may break its own syntax

    def __post_init__(self):
        if self.quote is None:
            self.quote = sq


def _scanner_version(recipe, target, mode, image):
    """The scanner's version for the upload's `scanner_version` field, or ''. Only where the pipeline runs the pinned
    image itself: a CI job in the image, or `docker run`. The shell target runs whatever is on PATH, and an upload of an
    existing report knows nothing about the scanner that wrote it. The report's own version wins on the server; this
    fills a gap, as the shared Trivy template does."""
    if mode != ci_recipes.FULL or target in (SHELL, CURL) or not recipe.image:
        return ''
    return recipe.version_from_image(image) or ''


def _scope_param(recipe):
    return next((p for p in recipe.params if p.kind == 'scope'), None)


def _fixed_fields(ctx, *, scope_value):
    """(name, shell word for the value) of every field this script always sends, in the contract's order."""
    ident = ctx.ident
    q = ctx.quote
    fields = [(name, q(f'{name}={getattr(ident, name)}')) for name in ('product_name', 'project_name', 'environment')]
    fields.append(('scan_type', q(f'scan_type={ctx.recipe.scanner}')))
    fields += [(name, q(f'{name}={getattr(ident, name)}')) for name in ('test_title', 'service')]
    fields.append(('close_old_findings', sq(f'close_old_findings={"true" if ctx.close else "false"}')))
    if scope_value is not None:
        fields.append(('scan_scope', scope_value))
    if ctx.scanner_version:
        fields.append(('scanner_version', sq(f'scanner_version={ctx.scanner_version}')))
    if ctx.severity:
        fields.append(('minimum_severity', sq(f'minimum_severity={ctx.severity}')))
    if ctx.do_not_reactivate:
        fields.append(('do_not_reactivate', sq('do_not_reactivate=true')))
    return fields


_OPTIONAL_ENV = (('SECOPS_BRANCH', 'branch_tag'), ('SECOPS_BUILD_ID', 'build_id'), ('SECOPS_COMMIT', 'commit_hash'))

# INTG-11: `repository_url`, from SECOPS_REPOSITORY_URL. Only the repository's web address may leave the CI, and CI
# systems hand out clone addresses that carry more (a job token as `user:token@`, an organisation as `org@`), so the
# value is cleaned on the way out, in POSIX sed (BRE), in this order:
#   1. the userinfo goes: everything between `scheme://` and the last `@` before the first `/`;
#   2. a line that still holds an `@` is dropped: an address with an `@` anywhere else is not one to guess at;
#   3. a query and a fragment go;
#   4. what is left must be `http(s)://<something>`: the server stores nothing else (`utils.safe_links.
#      http_repository_url`), so an SSH form (`git@host:group/repo.git`, `ssh://...`) is not sent either.
# An empty result is "not sent". A line break in the value is removed first, so it cannot make a second field.
_REPOSITORY_SED = ("-e 's|^\\([A-Za-z][A-Za-z0-9+.-]*://\\)[^/]*@|\\1|' -e '/@/d' -e 's/[?#].*$//' "
                   "-e '\\|^https\\{0,1\\}://[^/]|!d'")
_REPOSITORY_CLEAN = f"tr -d '\\r\\n' | sed {_REPOSITORY_SED}"
_REPOSITORY_REFUSED = ('SECOPS_REPOSITORY_URL is not a plain http(s) address; repository_url is not sent.')


def _header(ctx, how):
    recipe = ctx.recipe
    lines = [f'# Generated by the {ctx.site} CI generator: {recipe.scanner}, {how}.',
             f'# Report: {recipe.report_format}.']
    if recipe.source:
        lines.append(f'# Source: {recipe.source}')
    return lines


def _notes(recipe):
    return [f'# Note: {note}' for note in recipe.notes]


def never_block_lines() -> list:
    """K7, for a target whose CI has no allow-failure switch (Bitbucket, shell): the step ends with exit 0 whatever
    happened, after saying so on stderr. An EXIT trap, not `|| true` or a subshell: `set -e` stays in force for the
    body, which a subshell on the left of `||` would switch off. Goes right after `set -eu`."""
    return ['# Never block the pipeline: a failure below is printed and the step still ends with exit 0.',
            "trap 'step_rc=$?; [ \"$step_rc\" -eq 0 ] || echo \"SecOps: this step failed (exit $step_rc); "
            "the pipeline is not blocked.\" >&2; exit 0' EXIT"]


def history_comment(ctx, where) -> list:
    """For a history scanner (`Recipe.full_history`) in a CI the generator cannot give a full clone itself: say what
    the job must do. `where`: what to change, in that CI's words."""
    if not ctx.recipe.full_history:
        return []
    return [f'# {ctx.recipe.scanner} reads the history: run it in a full clone, not a shallow one ({where}).',
            '# A shallow clone shows it part of the history, and with close_old_findings a secret in an older commit',
            '# would then count as gone.']


def _curl(ctx):
    recipe = ctx.recipe
    scope = _scope_param(recipe)
    scope_word = sq(f'scan_scope={ctx.values[scope.name]}') if scope else None
    lines = _header(ctx, 'upload with curl')
    lines += _notes(recipe)
    lines += content_index.notes(ctx)
    lines += [
        f'# Set SECOPS_API_TOKEN to {TOKEN_HINT}. SECOPS_URL overrides the address below.',
        '# Optional: SECOPS_BRANCH (branch_tag), SECOPS_BUILD_ID and SECOPS_COMMIT; with both of the last two a',
        '# retried upload returns the earlier import instead of importing twice. SECOPS_REPOSITORY_URL is the',
        '# repository\'s web address (repository_url): any credentials in it are removed, and an address that is not',
        '# http(s) is sent empty, which the dashboard ignores.',
    ]
    if ctx.close:
        lines += [
            '# close_old_findings=true and this command has no new-stream check: send the same fields to',
            f'# {PREFLIGHT_PATH} first when the stream may be new (the shell target does it for you).',
        ]
    visits = recipe.visits_for(ctx.report)
    if visits:
        # One command cannot send a file only when it exists, and curl fails on a missing one: say it, do not send it.
        lines += [f'# When the scan wrote {visits} (the URLs it visited), add -F {sq("visited_urls=@" + visits)}',
                  '# before the address: a routed Project then closes only what was visited.']
    lines += content_index.curl_lines(ctx)
    lines += [
        'printf \'Authorization: Token %s\\n\' "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN}" \\',
        '  | curl --fail-with-body -sS -H @- \\',
    ]
    lines += [f'  --form-string {word} \\' for _name, word in _fixed_fields(ctx, scope_value=scope_word)]
    lines += [f'  ${{{env}:+--form-string "{name}=${{{env}}}"}} \\' for env, name in _OPTIONAL_ENV]
    lines.append('  ${SECOPS_REPOSITORY_URL:+--form-string "repository_url=$(printf \'%s\' "$SECOPS_REPOSITORY_URL" | '
                 + _REPOSITORY_CLEAN + ')"} \\')
    if recipe.writes_absolute_paths:
        lines.append('  --form-string "source_root=${SECOPS_SOURCE_ROOT:-$PWD}" \\')
    lines.append(f'  -F {sq("file=@" + ctx.report)} \\')
    lines.append(f'  "${{SECOPS_URL:-{ctx.base_url}}}{IMPORT_PATH}"')
    return '\n'.join(lines) + '\n'


def _command(ctx, *, in_image=False):
    """The recipe command with each placeholder replaced by a double-quoted variable (or the fixed report name).

    `in_image`: inside the recipe's own image, where the scanner may be off PATH, it is called by `Recipe.binary`.
    """
    recipe = ctx.recipe
    words = {'report': '"${REPORT}"', 'report_name': sq(recipe.report_file)}
    words.update({p.name: f'"${{{p.variable}}}"' for p in recipe.params})
    command = recipe.command.format(**words)
    if in_image and recipe.binary:
        command = recipe.binary + command[len(recipe.command.split()[0]):]
    return command


def _assignments(ctx, report=None):
    """REPORT and the recipe's parameter variables, each a single-quoted literal."""
    report = ctx.report if report is None else report
    lines = [f'REPORT={ctx.quote(report)}']
    visits = ctx.recipe.visits_for(report)
    if visits:
        lines.append(f'VISITS={ctx.quote(visits)}')
    lines += content_index.assignment(ctx)
    lines += [f'{p.variable}={ctx.quote(ctx.values[p.name])}' for p in ctx.recipe.params]
    return lines


def scan_lines(ctx, *, in_image=False, command=None):
    """Run the scanner and stop, without uploading, unless it exited clean or with a findings code.

    Expects REPORT and the parameter variables. `in_image`: the command runs inside the recipe's own image, where the
    scanner may not be on PATH (`Recipe.binary`). `command`: the line that runs the scanner, when a target runs it
    another way (`docker run`, services/ci_docker.py).
    """
    recipe = ctx.recipe
    codes = ('0',) + tuple(str(c) for c in recipe.findings_exit_codes)
    meaning = 'a clean run' + (f'; {", ".join(codes[1:])}: findings' if len(codes) > 1 else '')
    lines = list(recipe.setup)
    # Never-block mode: the step ends green, and the next step may still run. A partial report (or an older run's, in a
    # reused workspace) must not reach it: closing findings on it would be wrong.
    discard = 'rm -f "$REPORT"; ' if ctx.allow_failure else ''
    lines += [f'# Run the scanner. Exit {codes[0]}: {meaning}. Any other exit code is a failure, and a failed',
              '# run is not uploaded: a partial report must not close findings.',
              'set +e',
              command or _command(ctx, in_image=in_image),
              'rc=$?',
              'set -e',
              'case "$rc" in',
              f'  {"|".join(codes)}) ;;',
              f'  *) {discard}echo {sq(recipe.scanner + " failed")}" (exit $rc); nothing was uploaded." >&2; exit "$rc" ;;',
              'esac']
    if recipe.may_write_nothing:
        lines.append('[ -f "$REPORT" ] || : > "$REPORT"   # a clean run writes no file: upload it empty')
    lines += ['if [ ! -f "$REPORT" ]; then',
              '  echo "Report $REPORT not found; nothing was uploaded." >&2',
              '  exit 1',
              'fi']
    return lines


# IAV-11b: the report holds the build machine's absolute paths (gosec). The dashboard removes the checkout directory
# (`source_root`, IAV-11) where the parser reads each path, so the report is uploaded as it is. Quoted in double quotes:
# a path with a space stays one value.
_SOURCE_ROOT_FIELD = [
    '# The report holds absolute paths: send the checkout directory as source_root and the dashboard removes it,',
    '# so each finding keeps its identity when the build directory changes.',
    'SECOPS_SOURCE_ROOT="${SECOPS_SOURCE_ROOT:-$PWD}"',
    'set -- "$@" --form-string "source_root=${SECOPS_SOURCE_ROOT}"',
]

# INTG-11: the repository address, cleaned (see `_REPOSITORY_SED`). The refusal names the variable and not its value:
# what it held may have been a credential.
_REPOSITORY_FIELD = [
    '# The repository address, without credentials: only an http(s) address is sent.',
    'if [ -n "${SECOPS_REPOSITORY_URL:-}" ]; then',
    f"  secops_repository=$(printf '%s' \"$SECOPS_REPOSITORY_URL\" | {_REPOSITORY_CLEAN})",
    '  if [ -n "$secops_repository" ]; then',
    '    set -- "$@" --form-string "repository_url=${secops_repository}"',
    '  else',
    f'    echo "{_REPOSITORY_REFUSED}" >&2',
    '  fi',
    'fi',
]

# PROD-05-C2, behind SECOPS_LICENCE_REQUIRED: `generate` writes this only for an installation that requires a licence
# (`licence_aware`, read from `licence_service.licence_required()` unless a caller says); with the flag unset the output
# is exactly what it was. An installation that requires a licence and has none valid answers every machine with
# `403 {"error": "licence_not_valid", "reason": "<state>", "message": "<fixed sentence>"}` (services/licence_gate.py,
# `machine_body`). The body is printed as it came, as for any refusal; this adds one line that says why, taken from
# `reason` and `message` without jq (sed and tr only). Nothing in the body is run or evaluated: it is kept to printable
# characters (`tr -cd '[:print:]'` also makes it one line), `reason` to [a-z_], and both are printed through `printf
# '%s'`, so a backslash or a `$` in a message means nothing. Any other refusal prints nothing more. The script still
# fails: the caller exits 1 after the call.
_REFUSAL_FUNCTION = [
    'secops_refusal() {',
    '  # A 403 from an installation without a valid licence: say why in the log.',
    '  case "$1" in *\'"licence_not_valid"\'*) ;; *) return 0 ;; esac',
    '  secops_body=$(printf \'%s\' "$1" | tr -cd \'[:print:]\')',
    '  secops_reason=$(printf \'%s\' "$secops_body" | sed -n \'/"reason"/{s/.*"reason" *: *"//;s/".*//p;}\' | tr -cd \'a-z_\')',
    '  secops_message=$(printf \'%s\' "$secops_body" | sed -n \'/"message"/{s/.*"message" *: *"//;s/".*//p;}\')',
    '  printf \'%s\\n\' "The dashboard refused the upload: this installation has no valid licence'
    '${secops_reason:+ ($secops_reason)}.${secops_message:+ $secops_message}" >&2',
    '}',
]

_READ_WOULD_CREATE = ("  would_create=$(printf '%s' \"$preflight\" | tr -d ' \\t\\r\\n' "
                      "| sed -n 's/.*\"would_create\":{\\([^}]*\\)}.*/\\1/p')")


def upload_lines(ctx, *, check_token=True):
    """Check the report, send the preflight when closing, then upload. POSIX sh; curl, sed and tr, no jq.

    Expects REPORT and the parameter variables. The fields travel as positional parameters (`set --`), the one list a
    POSIX shell has, and are reused for the preflight and the upload.
    """
    recipe = ctx.recipe
    lines = []
    if check_token:
        lines.append(f': "${{SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to {TOKEN_HINT}.}}"')
    lines += [f'DEFAULT_SECOPS_URL={sq(ctx.base_url)}',
              'SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"',
              'secops_curl() {',
              '  # The token goes to curl on stdin, not on its command line.',
              '  printf \'Authorization: Token %s\\n\' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"',
              '}']
    if ctx.licence_aware:
        lines += _REFUSAL_FUNCTION
    lines += ['if [ ! -f "$REPORT" ]; then',
              '  echo "Report $REPORT not found; nothing was uploaded." >&2',
              '  exit 1',
              'fi']
    scope = _scope_param(recipe)
    scope_word = f'"scan_scope=${{{scope.variable}}}"' if scope else None
    fields = [word for _name, word in _fixed_fields(ctx, scope_value=scope_word)]
    lines.append('set -- \\')
    lines += [f'  --form-string {word} \\' for word in fields[:-1]]
    lines.append(f'  --form-string {fields[-1]}')
    lines += [f'if [ -n "${{{env}:-}}" ]; then set -- "$@" --form-string "{name}=${{{env}}}"; fi'
              for env, name in _OPTIONAL_ENV]
    lines += _REPOSITORY_FIELD
    if recipe.writes_absolute_paths:
        lines += _SOURCE_ROOT_FIELD

    if ctx.gate:
        lines += ['# close_old_findings=true: a changed test_title, service, scan_type or environment would start a',
                  '# new stream, and the old stream\'s findings would never be closed. The preflight says so first.',
                  'if [ "${SECOPS_NEW_STREAM:-}" != "true" ]; then',
                  f'  if ! preflight=$(secops_curl "$@" "${{SECOPS_URL%/}}{PREFLIGHT_PATH}"); then',
                  '    printf \'%s\\n\' "$preflight" >&2',
                  *(['    secops_refusal "$preflight"'] if ctx.licence_aware else []),
                  '    echo "The preflight refused these fields; nothing was uploaded." >&2',
                  '    exit 1',
                  '  fi',
                  _READ_WOULD_CREATE,
                  '  case ",$would_create," in',
                  '    *\',"stream":false,\'*) ;;',
                  '    *\',"stream":true,\'*)',
                  '      echo "This upload would start a new stream. Check test_title, service, scan_type and environment," >&2',
                  '      echo "or set SECOPS_NEW_STREAM=true for a genuinely new scan." >&2',
                  '      exit 1 ;;',
                  '    *)',
                  '      echo "The preflight answer could not be read, so the new-stream check cannot pass." >&2',
                  '      echo "Set SECOPS_NEW_STREAM=true to upload without it." >&2',
                  '      exit 1 ;;',
                  '  esac',
                  'fi']

    if recipe.visits_file:
        lines += ['# The URLs the scan visited, when it wrote them: a routed Project closes only what was visited.',
                  'if [ -f "$VISITS" ]; then set -- "$@" -F "visited_urls=@${VISITS}"; fi']
    lines += content_index.upload_field(ctx)
    lines += [f'if ! response=$(secops_curl "$@" -F "file=@${{REPORT}}" "${{SECOPS_URL%/}}{IMPORT_PATH}"); then',
              '  printf \'%s\\n\' "$response" >&2',
              *(['  secops_refusal "$response"'] if ctx.licence_aware else []),
              '  echo "The upload was refused; see the message above." >&2',
              '  exit 1',
              'fi',
              'if command -v jq >/dev/null 2>&1; then',
              '  printf \'%s\\n\' "$response" | jq \'{scanner, created, close, idempotent_replay, warnings}\'',
              'else',
              '  printf \'%s\\n\' "$response"',
              'fi']
    return lines


def environment_doc(ctx):
    lines = ['# Environment:',
             f'#   SECOPS_API_TOKEN    required: {TOKEN_HINT}',
             '#   SECOPS_URL          the dashboard address; default below',
             '#   SECOPS_BRANCH       recorded as branch_tag',
             '#   SECOPS_BUILD_ID     the CI run number (a positive integer)',
             '#   SECOPS_COMMIT       the commit hash; with SECOPS_BUILD_ID a retried upload returns the earlier import',
             '#   SECOPS_REPOSITORY_URL  the repository\'s web address, sent as repository_url; credentials are removed']
    if ctx.gate:
        lines.append('#   SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)')
    if ctx.recipe.writes_absolute_paths:
        lines.append('#   SECOPS_SOURCE_ROOT  the checkout directory, sent as source_root; default: the working directory')
    return lines


def _shell(ctx):
    recipe = ctx.recipe
    how = 'run the scanner, then upload' if ctx.mode == ci_recipes.FULL else 'upload an existing report'
    lines = ['#!/bin/sh'] + _header(ctx, how)
    if ctx.mode == ci_recipes.FULL:
        tool = recipe.command.split()[0]
        lines.append(f'# Runs {tool} from PATH. Container image: {ctx.image}'
                     + (f' ({recipe.install})' if recipe.install else ''))
    lines += _notes(recipe)
    lines += content_index.notes(ctx)
    lines += history_comment(ctx, 'unshallow a shallow clone before this script runs')
    lines += ['#', '# POSIX sh: needs curl, sed and tr; jq only pretty-prints the answer when it is there.']
    lines += environment_doc(ctx)
    lines += ['set -eu']
    if ctx.allow_failure:
        lines += never_block_lines()
    lines += ['',
              f': "${{SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to {TOKEN_HINT}.}}"']
    lines += _assignments(ctx)
    lines.append('')
    if ctx.mode == ci_recipes.FULL:
        lines += scan_lines(ctx) + ['']
    if content_index.kind(ctx) == content_index.STEP:
        lines += content_index.docker_lines(ctx) + ['']
    lines += upload_lines(ctx, check_token=False)
    return '\n'.join(lines) + '\n'


# -- DAST-04 part 5 (S3): the Kubernetes routing manifests recipe ------------------------------------------------------

ROUTE_SOURCES_PATH = '/api/v3/dast-route-sources/'
#: The targets the routing recipe is written for; Azure DevOps and Jenkins are not (yet).
ROUTING_TARGETS = (SHELL, CURL, GITLAB, GITHUB)


@dataclass
class RoutingContext:
    recipe: object
    product_name: str
    mode: str
    report: str
    base_url: str
    site: str
    image: str                  # the read job's image (GitLab)
    upload_image: str           # the upload job's image (GitLab)
    quote: object = None

    def __post_init__(self):
        if self.quote is None:
            self.quote = sq


def generate_routing(*, product_name, target=SHELL, mode=ci_recipes.FULL, report=None, dashboard_url=None,
                     site_name=None, overrides=None) -> Generated:
    """The routing recipe (`ci_recipes.ROUTING_RECIPE`) for `target`: read the cluster's Ingress and HTTPRoute objects
    with kubectl (`full`) or take an existing file (`upload`), and send it to the Product's DAST routing suggestions.
    Raises GeneratorError for an input it will not write."""
    recipe = ci_recipes.ROUTING_RECIPE
    if target not in ROUTING_TARGETS:
        raise GeneratorError(f'{recipe.name} is written for {", ".join(ROUTING_TARGETS)}.')
    if mode not in recipe.modes:
        raise GeneratorError(f'{recipe.name} supports {" and ".join(recipe.modes)} mode only.')
    if target == CURL and mode != ci_recipes.UPLOAD:
        raise GeneratorError('The curl target uploads an existing file; use the shell target to run kubectl.')
    product = _clean('product_name', product_name)
    report_path = recipe.report_file if report is None else _clean('report', report, max_length=1024)
    if not _REPORT.fullmatch(report_path):
        raise GeneratorError('report may hold letters, digits, ".", "_", "-" and "/" only, and may not start with "-".')
    ctx = RoutingContext(recipe=recipe, product_name=product, mode=mode, report=report_path,
                         base_url=_base_url(dashboard_url), site=_site_name(site_name),
                         image=ci_recipes.routing_image(overrides), upload_image=ci_recipes.upload_image(overrides))
    slug = _slug(recipe.name)
    if target == CURL:
        return Generated(text=_routing_curl(ctx), filename=f'secops-{slug}-{mode}.txt', close_old_findings=False)
    if target == SHELL:
        return Generated(text=_routing_shell(ctx), filename=f'secops-{slug}-{mode}.sh', close_old_findings=False)
    if target == GITLAB:
        from services import ci_pipelines
        return Generated(text=ci_pipelines.routing_gitlab(ctx), filename=f'secops-{slug}.gitlab-ci.yml',
                         close_old_findings=False)
    from services import ci_github
    return Generated(text=ci_github.routing_render(ctx), filename=f'secops-{slug}.yml', close_old_findings=False)


def routing_header(ctx, how) -> list:
    """The comment lines every routing output starts with."""
    recipe = ctx.recipe
    lines = [f'# Generated by the {ctx.site} CI generator: {recipe.name}, {how}.',
             f'# Sends the cluster\'s Ingress and HTTPRoute objects ({recipe.command}) to the DAST routing',
             '# suggestions of the Product named in product_name below. It writes no routing rule: the suggestions',
             '# are on the Product\'s DAST routing page, Suggestions tab, for the people who may write rules.']
    lines += [f'# Note: {note}' for note in recipe.notes]
    return lines


def routing_assignments(ctx) -> list:
    return [f'ROUTES={ctx.quote(ctx.report)}']


def routing_read_lines(ctx) -> list:
    """Read the routing objects into $ROUTES with kubectl; stop when kubectl cannot read them. Expects ROUTES."""
    recipe = ctx.recipe
    return ['# Which namespaces: every one (-A), or SECOPS_K8S_NAMESPACE only. SECOPS_K8S_CONTEXT picks the kubectl',
            '# context (the GitLab agent\'s, for example); without it the current one is used.',
            'if [ -n "${SECOPS_K8S_NAMESPACE:-}" ]; then set -- -n "$SECOPS_K8S_NAMESPACE"; else set -- -A; fi',
            'if [ -n "${SECOPS_K8S_CONTEXT:-}" ]; then kubectl config use-context "$SECOPS_K8S_CONTEXT"; fi',
            f'if ! kubectl get {recipe.resources} "$@" -o json > "$ROUTES"; then',
            '  # A cluster without the Gateway API has no HTTPRoute, and kubectl refuses the pair; anything else fails',
            '  # again below and stops the job, so nothing is sent.',
            '  echo "kubectl could not list HTTPRoutes; listing Ingresses only." >&2',
            f'  kubectl get {recipe.fallback_resources} "$@" -o json > "$ROUTES"',
            'fi']


def routing_upload_lines(ctx, *, check_token=True) -> list:
    """Send $ROUTES with the Product and `kind`. POSIX sh; curl only. Expects ROUTES."""
    q = ctx.quote
    lines = []
    if check_token:
        lines.append(f': "${{SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to {TOKEN_HINT}.}}"')
    lines += [f'DEFAULT_SECOPS_URL={sq(ctx.base_url)}',
              'SECOPS_URL="${SECOPS_URL:-$DEFAULT_SECOPS_URL}"',
              'secops_curl() {',
              '  # The token goes to curl on stdin, not on its command line.',
              '  printf \'Authorization: Token %s\\n\' "$SECOPS_API_TOKEN" | curl --fail-with-body -sS -H @- "$@"',
              '}',
              'if [ ! -f "$ROUTES" ]; then',
              '  echo "$ROUTES not found; nothing was sent." >&2',
              '  exit 1',
              'fi',
              '# The file name is the source\'s name: a later file of the same name replaces it.',
              f'if ! response=$(secops_curl --form-string {q("product_name=" + ctx.product_name)} '
              f'--form-string {sq("kind=" + ctx.recipe.kind)} \\',
              f'    -F "file=@${{ROUTES}}" "${{SECOPS_URL%/}}{ROUTE_SOURCES_PATH}"); then',
              '  printf \'%s\\n\' "$response" >&2',
              '  echo "The routing manifests were refused; see the message above." >&2',
              '  exit 1',
              'fi',
              'printf \'%s\\n\' "$response"']
    return lines


def routing_environment_doc(ctx) -> list:
    lines = ['# Environment:',
             f'#   SECOPS_API_TOKEN      required: {TOKEN_HINT}',
             '#   SECOPS_URL            the dashboard address; default below']
    if ctx.mode == ci_recipes.FULL:
        lines += ['#   SECOPS_K8S_NAMESPACE  read this namespace only; default: every namespace (-A)',
                  '#   SECOPS_K8S_CONTEXT    the kubectl context to use; default: the current one']
    return lines


def _routing_shell(ctx):
    how = 'read the cluster, then send' if ctx.mode == ci_recipes.FULL else 'send an existing file'
    lines = ['#!/bin/sh'] + routing_header(ctx, how)
    if ctx.mode == ci_recipes.FULL:
        lines.append(f'# Runs kubectl from PATH with its current configuration. Container image: {ctx.image}')
    lines += ['#', '# POSIX sh: needs ' + ('kubectl and curl.' if ctx.mode == ci_recipes.FULL else 'curl.')]
    lines += routing_environment_doc(ctx)
    lines += ['set -eu', '', f': "${{SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN to {TOKEN_HINT}.}}"']
    lines += routing_assignments(ctx) + ['']
    if ctx.mode == ci_recipes.FULL:
        lines += routing_read_lines(ctx) + ['']
    lines += routing_upload_lines(ctx, check_token=False)
    return '\n'.join(lines) + '\n'


def _routing_curl(ctx):
    lines = routing_header(ctx, 'send with curl')
    lines += [f'# Set SECOPS_API_TOKEN to {TOKEN_HINT}. SECOPS_URL overrides the address below.',
              f'# Write the file first: {ctx.recipe.command} > {ctx.report}',
              'printf \'Authorization: Token %s\\n\' "${SECOPS_API_TOKEN:?Set SECOPS_API_TOKEN}" \\',
              '  | curl --fail-with-body -sS -H @- \\',
              f'  --form-string {sq("product_name=" + ctx.product_name)} \\',
              f'  --form-string {sq("kind=" + ctx.recipe.kind)} \\',
              f'  -F {sq("file=@" + ctx.report)} \\',
              f'  "${{SECOPS_URL:-{ctx.base_url}}}{ROUTE_SOURCES_PATH}"']
    return '\n'.join(lines) + '\n'
