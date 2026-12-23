"""ONB-01 part 2 (K5 a): the GitLab CI job that starts a Project's saved scan definitions on the platform.

This is the other CI recipe. The generator in `ci_pipelines.py` writes a job that runs a scanner in the customer's CI
and uploads its report; this one writes a job that only asks the platform to scan: one `POST /api/v3/scans/` per
definition (`environment_id`, `ref`, `definition`), the scanner, its options and its scope staying in the saved
definition (docs/import-api-v3.md, "Scan definitions"). It borrows the upload job's image, rule and quoting from
`ci_pipelines` / `ci_recipes` instead of repeating them, so a change to the pinned curl image or to the default-branch
rule reaches both.

What the text promises, and the tests hold it to:

- **No secret in it.** The token is read from the masked CI/CD variable `SECOPS_SCAN_TOKEN` and handed to curl on
  stdin (`-H @-`), never on a command line and never as a value in the file. The generator takes no token argument.
- **Every value is checked before it is written.** The dashboard address goes through the generator's own
  `_base_url` (a plain http(s) address); a definition name is a slug that `scan_definition_service.validate_name`
  would accept and `name_safety` finds clean; the Environment id is a positive integer. Names are written as
  single-quoted shell words.
- **A refusal is loud and does not fail the pipeline.** Any answer but 201 prints the response's `detail` (or the
  status when there is none) on stderr and, after every definition was tried, the job exits 75. The job allows exit
  code 75 to fail (`allow_failure: exit_codes: [75]`), so the pipeline shows a warning and a real job error (a missing
  variable, exit 1) still fails it.
- **Default branch only,** the rule the upload job carries, for the same reason (a stream's identity ignores the
  branch).

DAST-20-C: a DAST (ZAP) definition scans a web address, so a call for it carries no `ref` (the platform refuses one,
400). `gitlab_ci_snippet(dast_definitions=...)` names the definitions that go through `start_dast_scan` (no `ref`;
it prints the host the platform scanned), and `zap_platform_run` writes the ZAP recipe's other variant: the
`secops_scan_trigger` line of the shared ci-cd-templates, for a pipeline that asks Sabotix to run the saved
definition instead of running ZAP in the runner.
"""
from __future__ import annotations

import re

from services import ci_generator as gen
from services import ci_pipelines, ci_recipes, name_safety

#: The masked CI/CD variable the token goes in. Named on the wizard's page and in the snippet's own comment.
TOKEN_VARIABLE = 'SECOPS_SCAN_TOKEN'
JOB_NAME = 'secops-platform-scan'
FILENAME = 'secops-platform-scan.gitlab-ci.yml'
#: The exit code of "the platform did not queue a scan" (the job's `allow_failure: exit_codes`).
REFUSED_EXIT_CODE = 75
#: One job calls the platform once per definition; more than this is a list nobody reads in a YAML file.
MAX_DEFINITIONS = 20

# `scan_definition_service._NAME`: starts with a letter or digit, then letters, digits, ".", "_" and "-".
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')
_NAME_MAX = 80

# The job's shell, written once as a raw text so no backslash is doubled by Python. `@TOKEN@`, `@URL@` and `@EXIT@`
# are the only placeholders; the definition calls are appended after it.
_SCRIPT = r'''set -u
: "${@TOKEN@:?Set @TOKEN@ (a masked CI/CD variable) to the API token with the scan scope.}"
SECOPS_URL="${SECOPS_URL:-@URL@}"
# A branch name may hold a quote or a backslash: escape both before it goes into the JSON body.
REF=$(printf '%s' "$CI_COMMIT_REF_NAME" | sed 's/\\/\\\\/g; s/"/\\"/g')
RESPONSE="${TMPDIR:-/tmp}/secops-scan-response.json"
FAILED=0
start_scan() {
  rm -f "$RESPONSE"
  STATUS=$(printf 'Authorization: Token %s\n' "$@TOKEN@" | curl -sS -H @- \
      -H 'Content-Type: application/json' \
      --data "{\"environment_id\": ${SECOPS_ENVIRONMENT_ID}, \"ref\": \"${REF}\", \"definition\": \"$1\"}" \
      -o "$RESPONSE" -w '%{http_code}' "${SECOPS_URL%/}/api/v3/scans/") || STATUS=000
  if [ "$STATUS" = 201 ]; then
    echo "Queued the scan definition $1."
  else
    DETAIL=$(sed -n 's/.*"detail": *"\([^"]*\)".*/\1/p' "$RESPONSE" 2>/dev/null | head -n 1)
    echo "The platform did not queue the scan definition $1 (HTTP $STATUS): ${DETAIL:-no detail in the answer}" >&2
    FAILED=1
  fi
}'''
# DAST-20-C: the call for a DAST definition. The body has no `ref`: the definition holds the address, and the answer
# names the host only. Added to the script only when a DAST definition is named, so the other jobs stay as they were.
_SCRIPT_DAST = r'''start_dast_scan() {
  rm -f "$RESPONSE"
  STATUS=$(printf 'Authorization: Token %s\n' "$@TOKEN@" | curl -sS -H @- \
      -H 'Content-Type: application/json' \
      --data "{\"environment_id\": ${SECOPS_ENVIRONMENT_ID}, \"definition\": \"$1\"}" \
      -o "$RESPONSE" -w '%{http_code}' "${SECOPS_URL%/}/api/v3/scans/") || STATUS=000
  if [ "$STATUS" = 201 ]; then
    HOST=$(sed -n 's/.*"target": *"\([^"]*\)".*/\1/p' "$RESPONSE" 2>/dev/null | head -n 1)
    echo "Queued the DAST scan definition $1 (host: ${HOST:-unknown})."
  else
    DETAIL=$(sed -n 's/.*"detail": *"\([^"]*\)".*/\1/p' "$RESPONSE" 2>/dev/null | head -n 1)
    echo "The platform did not queue the DAST scan definition $1 (HTTP $STATUS): ${DETAIL:-no detail in the answer}" >&2
    FAILED=1
  fi
}'''
_SCRIPT_END = r'''rm -f "$RESPONSE"
if [ "$FAILED" -ne 0 ]; then exit @EXIT@; fi'''


def _environment_id(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise gen.GeneratorError('The Environment id must be a positive whole number.')
    return value


def _definition_names(definitions):
    names = []
    for raw in definitions or ():
        name = str(raw or '').strip()
        if (not name or len(name) > _NAME_MAX or _NAME.fullmatch(name) is None
                or name_safety.problem(name) is not None):
            raise gen.GeneratorError('A scan definition name starts with a letter or a digit and holds only letters, '
                                     'digits, ".", "_" and "-".')
        if name.lower() not in {existing.lower() for existing in names}:
            names.append(name)
    if not names:
        raise gen.GeneratorError('Choose at least one scan definition.')
    if len(names) > MAX_DEFINITIONS:
        raise gen.GeneratorError(f'At most {MAX_DEFINITIONS} scan definitions in one job.')
    return names


def gitlab_ci_snippet(dashboard_url, environment_id, definitions, overrides=None, *, runner_tags=None,
                      allow_failure=True, dast_definitions=()) -> str:
    """The `.gitlab-ci.yml` text of the job that starts `definitions` (names) on Environment `environment_id`.

    `dashboard_url` None reads the Dashboard URL setting; either way it must be a plain http(s) address. `overrides`
    is the image-override dict (`ci_recipes.image_overrides()` when None). `runner_tags` (K11, the CI wizard's field:
    a comma-separated text or a list) becomes the job's `tags:`; the wizard's "never block the pipeline" switch is
    `allow_failure` (on by default, as the onboarding wizard's snippet): off drops the `allow_failure` block, so the
    refusal's exit code 75 fails the job like any other error. `dast_definitions` (DAST-20-C): the names, among
    `definitions`, that are DAST (ZAP) definitions; they are started without a `ref`. Raises
    `ci_generator.GeneratorError` for a value that may not be written into a script.
    """
    base_url = gen._base_url(dashboard_url)
    environment = _environment_id(environment_id)
    names = _definition_names(definitions)
    dast_names = {name.lower() for name in _definition_names(dast_definitions)} if dast_definitions else set()
    image = ci_recipes.upload_image(overrides)
    tags, tags_problem = gen.split_runner_tags(runner_tags)
    if tags_problem:
        raise gen.GeneratorError('The runner tags are not valid.')

    script = _SCRIPT.replace('@TOKEN@', TOKEN_VARIABLE).replace('@URL@', base_url).split('\n')
    if dast_names:
        script += _SCRIPT_DAST.replace('@TOKEN@', TOKEN_VARIABLE).split('\n')
    script += [f'{"start_dast_scan" if name.lower() in dast_names else "start_scan"} {gen.sq(name)}' for name in names]
    script += _SCRIPT_END.replace('@EXIT@', str(REFUSED_EXIT_CODE)).split('\n')

    lines = [
        '# Sabotix: start the saved scan definitions of this project on the platform.',
        f'# 1. Add a masked CI/CD variable named {TOKEN_VARIABLE} (Settings > CI/CD > Variables, "Mask variable")',
        '#    holding the API token with the scan scope that the onboarding wizard showed once.',
        '# 2. Add this job to .gitlab-ci.yml. It asks the platform to scan; the scanners run there, not here.',
        '# SECOPS_URL overrides the address below. Exit code 75 means the platform refused a scan (see the job log);',
        '# the pipeline shows a warning then, not a failure.' if allow_failure
        else '# the job fails then, and so does the pipeline.',
        '',
        f'{JOB_NAME}:',
        '  stage: test',
        '  image:',
        f'    name: {ci_pipelines._yaml_string(image)}',
        '    entrypoint: [""]',
    ]
    if tags:
        lines += ['  tags:'] + [f'    - {ci_pipelines._yaml_string(tag)}' for tag in tags]
    lines += ci_pipelines._RULES
    if allow_failure:
        lines += ['  allow_failure:', f'    exit_codes: [{REFUSED_EXIT_CODE}]']
    lines += ['  variables:',
              f'    SECOPS_ENVIRONMENT_ID: {ci_pipelines._yaml_string(environment)}',
              '  script:']
    lines += ci_pipelines._block(script)
    return '\n'.join(lines) + '\n'


def _dq(value) -> str:
    """A double-quoted shell word: a backslash, `"`, `$` and a backtick escaped, so the value is read literally."""
    text = str(value)
    for char in ('\\', '"', '$', '`'):
        text = text.replace(char, '\\' + char)
    return f'"{text}"'


def zap_platform_run(*, identity, definition, filename='secops-zap-platform.sh') -> gen.Generated:
    """DAST-20-C, the ZAP recipe's second variant: "ask Sabotix to run the saved definition", beside "run ZAP in
    CI" (`ci_generator.generate`). One `secops_scan_trigger` call of the shared ci-cd-templates
    that names the Environment and the definition and nothing else: the pipeline holds no web address, no login and no
    ref (the definition holds the address; the platform refuses a ref for a DAST definition). Every value is checked as
    the generator checks one (`_clean`: no control or invisible character, nothing that looks like a secret) and written
    as a literal double-quoted word.

    `identity` has `product_name`, `project_name` and `environment`; `definition` is the saved definition's name."""
    values = {name: gen._clean(name, getattr(identity, name, None))
              for name in ('product_name', 'project_name', 'environment')}
    name = _definition_names([definition])[0]
    words = ' '.join(_dq(f'{key}={value}') for key, value in (*values.items(), ('definition', name)))
    lines = [
        f'# Sabotix: ask the platform to run the saved DAST scan definition {name}. ZAP runs in Sabotix,',
        '# not in this pipeline: the web address, the scan mode and any login stay in the definition (Scan definitions).',
        '# Put the call in a job that runs after the deploy job, in a pipeline that includes the shared ci-cd-templates',
        '# and has the scan-scope API token that `secops_scan_trigger` reads. No ref is sent.',
        '# To run ZAP in the CI runner instead and upload its report, generate the ZAP Scan recipe in full mode.',
        f'secops_scan_trigger {words}',
    ]
    return gen.Generated(text='\n'.join(lines) + '\n', filename=filename, close_old_findings=False)


__all__ = ['zap_platform_run', 'gitlab_ci_snippet', 'TOKEN_VARIABLE', 'JOB_NAME', 'FILENAME', 'REFUSED_EXIT_CODE', 'MAX_DEFINITIONS']
