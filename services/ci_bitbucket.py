"""Bitbucket Pipelines file for the v3 import API (INTG-11).

Shaped like the GitLab target, not like GitHub, Azure and Jenkins: the scanner runs in its own pinned image and the
upload in the curl image, with the report travelling as a step artifact. The `docker run` runner of services/
ci_docker.py needs a cache directory outside the checkout, and Bitbucket Cloud allows `docker run -v` only for paths
under the clone directory (support.atlassian.com, "Run Docker commands in Bitbucket Pipelines"); a cache inside the
checkout would be scanned too (Trivy, Gitleaks). So no step here uses the Docker service.

* `full`: step 1 runs the scanner in the recipe's image and keeps the report as an artifact; step 2 uploads from the
  curl image. A scan that fails stops the pipeline, so nothing is uploaded.
* `upload`: the upload step alone, after the step of yours that writes the report (and lists it under `artifacts`).
  With a runner image (ADV-15 step d) a recipe with a content index also gets a step in that image first.
* The file is a branch pipeline for `main` only: no `pull-requests`, no `tags`, no `default`. Branches do not separate
  streams, so another branch's scan would close the default branch's findings.
* The token is a secured repository variable; Bitbucket puts it in every step's environment, and only the upload step
  mentions it. The script names the variables it reads: `BITBUCKET_BUILD_NUMBER`, `BITBUCKET_COMMIT`,
  `BITBUCKET_BRANCH` (or `BITBUCKET_TAG` for a tag build), `BITBUCKET_CLONE_DIR` and `BITBUCKET_GIT_HTTP_ORIGIN`.
* User values stay single-quoted shell words inside the scripts: Bitbucket expands nothing in a `script` entry.

What no Bitbucket page says, so a real run has to settle it: whether the image's own ENTRYPOINT is bypassed for a step
(GitLab needs `entrypoint: [""]` for the same images) and which shell a step starts in an image without bash. The
target's status is therefore `untried` (services/ci_targets.py).
"""
from __future__ import annotations

from services import ci_content_index as content_index
from services import ci_generator as gen
from services import ci_pipelines
from services import ci_recipes

_STEP = '          '      # the keys of a step
_BODY = '              '  # the lines of a script block


def _yaml_string(value):
    return "'" + str(value).replace("'", "''") + "'"


def _block(lines):
    return [f'{_STEP}script:', f'{_STEP}  - |'] + [(_BODY + line) if line else '' for line in lines]


def _step(name, image, script, *, artifacts=(), caches=(), full_clone=False):
    lines = ['      - step:',
             f'{_STEP}name: {_yaml_string(name)}',
             f'{_STEP}image: {_yaml_string(image)}']
    if full_clone:
        lines += [f'{_STEP}clone:', f'{_STEP}  depth: full']
    if caches:
        lines += [f'{_STEP}caches:'] + [f'{_STEP}  - {cache}' for cache in caches]
    lines += _block(script)
    if artifacts:
        lines += [f'{_STEP}artifacts:'] + [f'{_STEP}  - {_yaml_string(path)}' for path in artifacts]
    return lines


def _relative(path):
    """An artifact path as Bitbucket reads it: relative to the clone directory, without a leading `./`."""
    while path.startswith('./'):
        path = path[2:]
    return path


def render(ctx):
    """(text, suggested file name): `bitbucket-pipelines-secops-<slug>.yml`."""
    recipe = ctx.recipe
    slug = gen._slug(recipe.scanner)
    full = ctx.mode == ci_recipes.FULL
    how = 'run the scanner, then upload' if full else 'upload an existing report'
    artifact = _relative(ci_pipelines._gitlab_artifact(ctx))
    label = f'SecOps {recipe.scanner}'
    lines = gen._header(ctx, f'Bitbucket Pipelines, {how}')
    lines += gen._notes(recipe)
    lines += content_index.notes(ctx)
    if not full:
        lines += gen.history_comment(ctx, 'in the step that writes the report: clone: depth: full')
    lines += ['#',
              f'# Save as bitbucket-pipelines-secops-{slug}.yml, or add its steps to your bitbucket-pipelines.yml.',
              '# A second scanner in the same file: add only its steps under the same branch list, and do not repeat',
              '# `pipelines:`; the repository variables below are shared.',
              '# Repository settings > Pipelines > Repository variables:',
              f'#   SECOPS_API_TOKEN    secured: {gen.TOKEN_HINT}',
              f'#   SECOPS_URL          optional: the dashboard address, default {ctx.base_url}']
    if ctx.gate:
        lines.append('#   SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)')
    lines += ['# The build number, commit, branch and repository address come from Bitbucket (BITBUCKET_BUILD_NUMBER,',
              '# BITBUCKET_COMMIT, BITBUCKET_BRANCH or BITBUCKET_TAG, BITBUCKET_GIT_HTTP_ORIGIN).',
              'pipelines:',
              '  branches:',
              '    # Your default branch only: branches do not separate streams, so a scan of another branch would',
              "    # close the default branch's findings. Pull requests and tags have no pipeline here.",
              '    main:']

    if full:
        scan = ['set -eu'] + (gen.never_block_lines() if ctx.allow_failure else []) + gen._assignments(ctx)
        if recipe.install:
            scan.append(recipe.install)
        scan += gen.scan_lines(ctx, in_image=True)
        if artifact != ctx.report:
            scan.append(f'cp "$REPORT" {ctx.quote(artifact)}')
        visits = recipe.visits_for(artifact)
        artifacts = [artifact]
        if visits:
            artifacts.append(visits)
            if visits != recipe.visits_for(ctx.report):
                scan.append(f'if [ -f "$VISITS" ]; then cp "$VISITS" {ctx.quote(visits)}; fi')
        lines += _step(f'{label}: scan', ctx.ci_image, scan, artifacts=artifacts, full_clone=recipe.full_history)
    else:
        lines += ['      # The step of yours that writes the report comes before these, and lists the report under',
                  '      # `artifacts:` so that the upload step finds it.']

    if content_index.kind(ctx) == content_index.STEP:
        index = ['set -eu'] + gen._assignments(ctx, report=artifact) + content_index.bitbucket_script(ctx)
        lines += ['      # Run it where the build cache is: Bitbucket restores the maven and gradle caches here. A cache of',
                  '      # your build that is not predefined (node_modules, a virtualenv) goes under `caches:` as well.',
                  '      # The step never fails the pipeline: without an index the report uploads without one.']
        lines += _step(f'{label}: content index', ctx.runner_image, index, artifacts=[content_index.FILE],
                       caches=('maven', 'gradle'))

    upload = ['set -eu'] + (gen.never_block_lines() if ctx.allow_failure else [])
    upload += [': "${SECOPS_BUILD_ID:=${BITBUCKET_BUILD_NUMBER:-}}"',
              ': "${SECOPS_COMMIT:=${BITBUCKET_COMMIT:-}}"',
              ': "${SECOPS_BRANCH:=${BITBUCKET_BRANCH:-${BITBUCKET_TAG:-}}}"',
              '# Bitbucket gives the origin as http://bitbucket.org/<workspace>/<repository>; Bitbucket Cloud answers',
              '# on https only, which is also what a browser opens.',
              'secops_origin="${BITBUCKET_GIT_HTTP_ORIGIN:-}"',
              'case "$secops_origin" in http://*) secops_origin="https://${secops_origin#http://}" ;; esac',
              ': "${SECOPS_REPOSITORY_URL:=$secops_origin}"']
    if recipe.writes_absolute_paths:
        upload.append(': "${SECOPS_SOURCE_ROOT:=$BITBUCKET_CLONE_DIR}"')
    upload += gen._assignments(ctx, report=artifact) + gen.upload_lines(ctx)
    lines += _step(f'{label}: upload', ctx.upload_image, upload)
    return '\n'.join(lines) + '\n', f'bitbucket-pipelines-secops-{slug}.yml'
