"""CI pipeline text for the v3 import API: GitLab first (CIGEN-02).

Every target is cut from the same POSIX sh sections as the `shell` target (`ci_generator.scan_lines`,
`ci_generator.upload_lines`); this module only places them in the CI's syntax and maps the CI's own variables onto
`SECOPS_*`. The measurement behind the shape (plan, 2026-09-30): no recipe image but Semgrep's and ZAP's carries
curl, bash and jq together, and CI upload jobs run in a curl image with neither bash nor jq.

GitLab: two jobs. The scan job runs in the recipe's image (`entrypoint: [""]`, so the runner's shell starts instead
of the scanner) and keeps the report as an artifact; it fails when the scanner exits with anything but a clean or a
findings code, and then the upload job does not run. The upload job runs in the curl image, needs the scan job and
holds the only reference to the token. User values stay single-quoted shell words inside the scripts: GitLab expands
`$` in `variables:` values, never in `script`.
"""
from __future__ import annotations

from services import ci_content_index as content_index
from services import ci_generator as gen
from services import ci_recipes

_INDENT = '      '


def render(target, ctx):
    """(text, suggested file name) of `target` for the context `ci_generator.generate` built."""
    if target == gen.GITLAB:
        return _gitlab(ctx), f'secops-{gen._slug(ctx.recipe.scanner)}.gitlab-ci.yml'
    if target == gen.GITHUB:
        from services.ci_github import render as github
        return github(ctx)
    if target == gen.AZURE:
        from services.ci_azure import render as azure
        return azure(ctx)
    if target == gen.JENKINS:
        from services.ci_jenkins import render as jenkins
        return jenkins(ctx)
    if target == gen.BITBUCKET:
        from services.ci_bitbucket import render as bitbucket
        return bitbucket(ctx)
    raise gen.GeneratorError(f'Unknown CI target {target!r}.')


def _block(lines):
    """A YAML block literal (`- |`) holding shell lines; empty lines carry no trailing spaces."""
    return ['    - |'] + [(_INDENT + line) if line else '' for line in lines]


def _yaml_string(value):
    """A single-quoted YAML scalar: images, and the report path in `artifacts: paths`.

    The report path can be the user's (`generate(report=…)`), but `_REPORT` allows letters, digits and `._/-` only,
    so no `$` (GitLab expands variables in `artifacts: paths`), no quote and no YAML syntax reaches it.
    """
    return "'" + str(value).replace("'", "''") + "'"


#: Both jobs run on the default branch only. Branches do not separate streams (docs/import-api-v3.md; stream
#: identity and closing ignore the branch in scan_stream_service): a merge request's or a feature branch's scan
#: would land in the default branch's stream and close its findings.
_RULES = ['  rules:',
          '    # Your default branch only: a scan of another branch would close the default branch\'s findings.',
          '    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH']

# (variable, GitLab's predefined variable). The repository address is `$CI_PROJECT_URL`, never `$CI_REPOSITORY_URL`:
# that one is the clone address with the job token in it (`https://gitlab-ci-token:$CI_JOB_TOKEN@...`).
GITLAB_VARIABLES = (('SECOPS_BUILD_ID', '$CI_PIPELINE_ID'), ('SECOPS_COMMIT', '$CI_COMMIT_SHA'),
                    ('SECOPS_BRANCH', '$CI_COMMIT_REF_NAME'), ('SECOPS_REPOSITORY_URL', '$CI_PROJECT_URL'))


def _allow_failure(ctx):
    """K7: the job is shown with a warning when it fails and the pipeline stays green."""
    if not ctx.allow_failure:
        return []
    return ['  # Never block the pipeline: a failed job is shown with a warning (orange); the pipeline stays green.',
            '  allow_failure: true']


def _tags(ctx):
    """ONB-01 part 5: `tags:` for a job, when the runner needs them (`runner_tags`). Each tag is a quoted scalar."""
    if not ctx.runner_tags:
        return []
    return ['  tags:'] + [f'    - {_yaml_string(tag)}' for tag in ctx.runner_tags]


def _gitlab_artifact(ctx):
    """Where the report sits for the upload job: inside the checkout, so it can be an artifact."""
    recipe = ctx.recipe
    if recipe.report_path and ctx.report == recipe.report_path:
        return recipe.report_file      # ZAP writes under /zap/wrk; the scan job copies it into the checkout
    return ctx.report


def _gitlab(ctx):
    recipe = ctx.recipe
    slug = gen._slug(recipe.scanner)
    full = ctx.mode == ci_recipes.FULL
    how = 'run the scanner, then upload' if full else 'upload an existing report'
    artifact = _gitlab_artifact(ctx)
    lines = gen._header(ctx, f'GitLab CI, {how}')
    lines += gen._notes(recipe)
    lines += content_index.notes(ctx)
    if not full:
        lines += gen.history_comment(ctx, 'in the job that writes the report: variables: GIT_DEPTH: "0"')
    lines += ['#',
              '# Add these jobs to .gitlab-ci.yml. CI/CD variables (Settings > CI/CD > Variables):',
              f'#   SECOPS_API_TOKEN    masked and protected: {gen.TOKEN_HINT}',
              f'#   SECOPS_URL          optional: the dashboard address, default {ctx.base_url}']
    if ctx.gate:
        lines.append('#   SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)')
    lines.append('# The build number, commit, branch and repository address come from GitLab ($CI_PIPELINE_ID, '
                 '$CI_COMMIT_SHA,')
    lines.append('# $CI_COMMIT_REF_NAME, $CI_PROJECT_URL).')
    lines += ['# The jobs use the `test` stage. If your .gitlab-ci.yml lists its own `stages:` without `test`, add it or',
              '# change the `stage:` lines: GitLab refuses a job whose stage is not listed.',
              '# A second scanner in the same file: add only its jobs. Job names carry the scanner\'s name, so two',
              '# scanners do not collide, and the CI/CD variables above are shared.']

    upload_job = f'secops-{slug}-upload'
    if full:
        scan_job = f'secops-{slug}-scan'
        scan_script = ['set -eu'] + gen._assignments(ctx)
        if recipe.install:
            scan_script.append(recipe.install)
        scan_script += gen.scan_lines(ctx, in_image=True)
        if artifact != ctx.report:
            scan_script.append(f'cp "$REPORT" {ctx.quote(artifact)}')
        visits_artifact = recipe.visits_for(artifact)
        if visits_artifact and visits_artifact != recipe.visits_for(ctx.report):
            scan_script.append(f'if [ -f "$VISITS" ]; then cp "$VISITS" {ctx.quote(visits_artifact)}; fi')
        lines += ['',
                  f'{scan_job}:',
                  '  stage: test',
                  '  image:',
                  f'    name: {_yaml_string(ctx.ci_image)}',
                  '    entrypoint: [""]']
        lines += _tags(ctx)
        lines += _RULES + _allow_failure(ctx)
        if recipe.full_history:
            lines += ['  variables:',
                      '    # The scanner reads the history: a full clone, not GitLab\'s shallow one.',
                      '    GIT_DEPTH: "0"']
        lines.append('  script:')
        lines += _block(scan_script)
        lines += ['  artifacts:',
                  '    when: always',
                  '    expire_in: 1 day',
                  '    paths:',
                  f'      - {_yaml_string(artifact)}']
        if visits_artifact:
            lines.append(f'      - {_yaml_string(visits_artifact)}')

    index_job = f'secops-{slug}-content-index'
    has_index = content_index.kind(ctx) == content_index.STEP
    if has_index:
        index_script = ['set -eu'] + gen._assignments(ctx, report=artifact) + content_index.gitlab_script(ctx)
        lines += ['',
                  f'{index_job}:',
                  '  stage: test',
                  '  image:',
                  f'    name: {_yaml_string(ctx.runner_image)}',
                  '    entrypoint: [""]']
        lines += _tags(ctx)
        lines += _RULES
        lines += ['  # Run it where the build cache is: add the job that wrote the report to `needs` (its artifacts carry',
                  '  # the report) and the build\'s `cache:` of the Maven repository, the Gradle home, node_modules or',
                  '  # the virtualenv. Variables SECOPS_M2_REPOSITORY, SECOPS_GRADLE_CACHE and SECOPS_SITE_PACKAGES name',
                  '  # cache directories that are not at the usual place. It never fails the pipeline: without an index',
                  '  # the report uploads without one.',
                  '  # needs: [<the job that wrote the report>]',
                  '  allow_failure: true',
                  '  script:']
        lines += _block(index_script)
        lines += ['  artifacts:',
                  '    when: always',
                  '    expire_in: 1 day',
                  '    paths:',
                  f'      - {_yaml_string(content_index.FILE)}']

    upload_script = ['set -eu'] + gen._assignments(ctx, report=artifact) + gen.upload_lines(ctx)
    lines += ['',
              f'{upload_job}:',
              '  stage: test',
              '  image:',
              f'    name: {_yaml_string(ctx.upload_image)}',
              '    entrypoint: [""]']
    lines += _tags(ctx)
    lines += _RULES + _allow_failure(ctx)
    if full:
        lines += ['  needs:',
                  f'    - job: {scan_job}',
                  '      artifacts: true']
    elif has_index:
        lines += ['  # The job that writes the report must come before this one: add it to `needs` below, or put it in',
                  '  # an earlier stage.',
                  '  needs:',
                  f'    - job: {index_job}',
                  '      artifacts: true',
                  '      optional: true']
    else:
        lines += ['  # The job that writes the report must come before this one: add',
                  '  #   needs: [<that job>]',
                  '  # or put it in an earlier stage.']
    lines.append('  variables:')
    lines += [f'    {name}: {value}' for name, value in GITLAB_VARIABLES]
    if recipe.writes_absolute_paths:
        lines.append('    SECOPS_SOURCE_ROOT: $CI_PROJECT_DIR')
    lines.append('  script:')
    lines += _block(upload_script)
    return '\n'.join(lines) + '\n'


def routing_gitlab(ctx):
    """DAST-04 part 5: the Kubernetes routing manifests recipe as GitLab jobs (`ci_generator.generate_routing`). The
    read job runs kubectl in the recipe's image and keeps the file as an artifact; the upload job sends it from the
    curl image and holds the only reference to the token. Upload mode has the upload job only."""
    full = ctx.mode == ci_recipes.FULL
    how = 'read the cluster, then send' if full else 'send an existing file'
    lines = gen.routing_header(ctx, f'GitLab CI, {how}')
    lines += ['#',
              '# Add these jobs to .gitlab-ci.yml, after the job that deploys. CI/CD variables (Settings > CI/CD >',
              '# Variables):',
              f'#   SECOPS_API_TOKEN      masked and protected: {gen.TOKEN_HINT}',
              f'#   SECOPS_URL            optional: the dashboard address, default {ctx.base_url}']
    if full:
        lines += ['#   KUBECONFIG            a file variable with access to the cluster, unless the GitLab agent gives it',
                  '#   SECOPS_K8S_CONTEXT    optional: the kubectl context, e.g. the agent\'s <project path>:<agent name>',
                  '#   SECOPS_K8S_NAMESPACE  optional: read this namespace only; default: every namespace (-A)']
    read_job, upload_job = 'secops-k8s-routes-read', 'secops-k8s-routes-upload'
    rules = ['  rules:',
             '    # The default branch only; give both jobs the rule of the job that deploys.',
             '    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH']
    if full:
        read_script = ['set -eu'] + gen.routing_assignments(ctx) + gen.routing_read_lines(ctx)
        lines += ['',
                  f'{read_job}:',
                  '  stage: deploy',
                  '  image:',
                  f'    name: {_yaml_string(ctx.image)}',
                  '    entrypoint: [""]']
        lines += rules
        lines += ['  # Run it after the deploy: add `needs: [<the deploy job>]`, or put it in a later stage.',
                  '  script:']
        lines += _block(read_script)
        lines += ['  artifacts:',
                  '    expire_in: 1 day',
                  '    paths:',
                  f'      - {_yaml_string(ctx.report)}']
    upload_script = ['set -eu'] + gen.routing_assignments(ctx) + gen.routing_upload_lines(ctx)
    lines += ['',
              f'{upload_job}:',
              '  stage: deploy',
              '  image:',
              f'    name: {_yaml_string(ctx.upload_image)}',
              '    entrypoint: [""]']
    lines += rules
    if full:
        lines += ['  needs:',
                  f'    - job: {read_job}',
                  '      artifacts: true']
    else:
        lines += ['  # The job that writes the file must come before this one: add',
                  '  #   needs: [<that job>]',
                  '  # or put it in an earlier stage.']
    lines.append('  script:')
    lines += _block(upload_script)
    return '\n'.join(lines) + '\n'
