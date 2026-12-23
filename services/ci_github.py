"""GitHub Actions workflow for the v3 import API (CIGEN-02, second part).

One workflow file, one job on `ubuntu-latest`: check out, run the scanner with `docker run` (services/ci_docker.py),
upload from the runner's shell. The steps use `shell: sh`, so the scripts run under the runner's /bin/sh (dash on
Ubuntu), as the tests do.

Triggers: pushes to the default branch and manual runs, never pull requests or other branches. Branches do not
separate streams (docs/import-api-v3.md): a feature branch's scan would land in the default branch's stream and close
its findings.

Escaping: Actions evaluates `${{ … }}` anywhere in a `run:` script before the shell sees it, so a user value holding
`${{` could run an expression (and read `secrets`). Inside a single-quoted shell word the sequence is written as
`$''{{`: the shell joins it back to the same bytes, Actions no longer sees an expression. The generator's own
expressions (the token, two repository variables) are the only `${{` in the file.
"""
from __future__ import annotations

import dataclasses

from services import ci_content_index as content_index
from services import ci_docker
from services import ci_generator as gen
from services import ci_recipes

#: actions/checkout v7.0.1, pinned by commit (a tag can be moved). Checked on the GitHub API, 2026-09-30.
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
CHECKOUT_VERSION = 'v7.0.1'
CACHE_DEFAULT = '$RUNNER_TEMP/secops-cache'

_INDENT = '          '

#: INTG-11: the repository address is the server and the repository name put together; no variable holds it whole.
REPOSITORY_SOURCE = 'GITHUB_SERVER_URL/GITHUB_REPOSITORY'
# (variable, GitHub's default environment variable)
GITHUB_VARIABLES = (('SECOPS_BUILD_ID', 'GITHUB_RUN_ID'), ('SECOPS_COMMIT', 'GITHUB_SHA'),
                    ('SECOPS_BRANCH', 'GITHUB_REF_NAME'), ('SECOPS_REPOSITORY_URL', REPOSITORY_SOURCE))


def quote(value) -> str:
    """A single-quoted shell word in which Actions cannot find an expression."""
    return gen.sq(value).replace('${{', "$''{{")


def _block(lines):
    return ['        run: |'] + [(_INDENT + line) if line else '' for line in lines]


def _yaml_string(value):
    return "'" + str(value).replace("'", "''") + "'"


def _continue(ctx):
    """K7: a failed step is shown red, and the job and the workflow stay green."""
    if not ctx.allow_failure:
        return []
    return ['        # Never block the workflow: a failed step is shown, the job still succeeds.',
            '        continue-on-error: true']


def render(ctx):
    """(text, suggested file name): `.github/workflows/secops-<slug>.yml`."""
    ctx = dataclasses.replace(ctx, quote=quote)
    recipe = ctx.recipe
    slug = gen._slug(recipe.scanner)
    full = ctx.mode == ci_recipes.FULL
    how = 'run the scanner, then upload' if full else 'upload an existing report'
    report = ci_docker.host_report(ctx)
    lines = gen._header(ctx, f'GitHub Actions, {how}')
    lines += gen._notes(recipe)
    lines += content_index.notes(ctx)
    lines += ['#',
              f'# Save as .github/workflows/secops-{slug}.yml. Repository settings > Secrets and variables > Actions:',
              f'#   secret SECOPS_API_TOKEN      {gen.TOKEN_HINT}',
              f'#   variable SECOPS_URL          optional: the dashboard address, default {ctx.base_url}']
    if ctx.gate:
        lines.append('#   variable SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)')
    lines += ['# The build number, commit, branch and repository address come from GitHub (GITHUB_RUN_ID, GITHUB_SHA,',
              '# GITHUB_REF_NAME, GITHUB_SERVER_URL, GITHUB_REPOSITORY).',
              f'name: {_yaml_string("SecOps: " + recipe.scanner)}',
              'on:',
              '  push:',
              '    branches:',
              '      # Your default branch only: branches do not separate streams, so a scan of another branch',
              '      # would close the default branch\'s findings.',
              '      - main',
              '  workflow_dispatch: {}',
              'permissions:',
              '  contents: read',
              'jobs:',
              f'  secops-{slug}:',
              '    runs-on: ubuntu-latest',
              '    steps:',
              f'      - uses: {CHECKOUT}  # {CHECKOUT_VERSION}',
              '        with:',
              '          persist-credentials: false']
    if recipe.full_history:
        lines += ['          # The scanner reads the history: all of it, not the shallow clone of one commit.',
                  '          fetch-depth: 0']
    if full:
        scan = ['set -eu'] + gen._assignments(ctx, report=report) + ci_docker.scan_lines(ctx, CACHE_DEFAULT)
        lines += ['      - name: Scan'] + _continue(ctx) + ['        shell: sh']
        lines += _block(scan)
    else:
        lines += ['      # The step that writes the report comes before the upload.']
    if content_index.kind(ctx) == content_index.STEP:
        lines += ['      - name: Content index',
                  '        shell: sh']
        lines += _block(['set -eu'] + gen._assignments(ctx, report=report) + content_index.docker_lines(ctx))
    upload = ['set -eu']
    upload += [f': "${{{name}:=${source}}}"' for name, source in GITHUB_VARIABLES if source != REPOSITORY_SOURCE]
    upload.append('if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then '
                  ': "${SECOPS_REPOSITORY_URL:=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}}"; fi')
    if recipe.writes_absolute_paths:
        # The scanner ran in the container, where the checkout is the workdir.
        upload.append(f': "${{SECOPS_SOURCE_ROOT:={ci_docker.workdir(recipe) if full else "$GITHUB_WORKSPACE"}}}"')
    upload += gen._assignments(ctx, report=report) + gen.upload_lines(ctx)
    lines += ['      - name: Upload'] + _continue(ctx) + [
              '        shell: sh',
              '        env:',
              '          SECOPS_API_TOKEN: ${{ secrets.SECOPS_API_TOKEN }}',
              '          SECOPS_URL: ${{ vars.SECOPS_URL }}']
    if ctx.gate:
        lines.append('          SECOPS_NEW_STREAM: ${{ vars.SECOPS_NEW_STREAM }}')
    lines += _block(upload)
    return '\n'.join(lines) + '\n', f'secops-{slug}.yml'


def routing_render(ctx):
    """DAST-04 part 5: the Kubernetes routing manifests recipe as a GitHub Actions workflow
    (`ci_generator.generate_routing`): one job, kubectl on the runner (the step that gives it access to the cluster
    comes first), then the upload from the runner's shell. Upload mode has the upload step only."""
    ctx = dataclasses.replace(ctx, quote=quote)
    full = ctx.mode == ci_recipes.FULL
    how = 'read the cluster, then send' if full else 'send an existing file'
    lines = gen.routing_header(ctx, f'GitHub Actions, {how}')
    lines += ['#',
              f'# Save as .github/workflows/secops-{gen._slug(ctx.recipe.name)}.yml, or add its steps to the',
              '# workflow that deploys. Repository settings > Secrets and variables > Actions:',
              f'#   secret SECOPS_API_TOKEN      {gen.TOKEN_HINT}',
              f'#   variable SECOPS_URL          optional: the dashboard address, default {ctx.base_url}']
    if full:
        lines += ['#   variable SECOPS_K8S_NAMESPACE  optional: read this namespace only; default: every namespace',
                  '# kubectl is the runner\'s; the step that gives it access to the cluster (a kubeconfig from a',
                  '# secret, or your cloud\'s login action) comes before the read.']
    lines += [f'name: {_yaml_string("SecOps: " + ctx.recipe.name)}',
              'on:',
              '  push:',
              '    branches:',
              '      - main',
              '  workflow_dispatch: {}',
              'permissions:',
              '  contents: read',
              'jobs:',
              '  secops-k8s-routes:',
              '    runs-on: ubuntu-latest',
              '    steps:']
    if full:
        lines += ['      - name: Read the routing manifests',
                  '        shell: sh',
                  '        env:',
                  '          SECOPS_K8S_NAMESPACE: ${{ vars.SECOPS_K8S_NAMESPACE }}']
        lines += _block(['set -eu'] + gen.routing_assignments(ctx) + gen.routing_read_lines(ctx))
    else:
        lines += ['      # The step that writes the file comes before the upload.']
    lines += ['      - name: Upload',
              '        shell: sh',
              '        env:',
              '          SECOPS_API_TOKEN: ${{ secrets.SECOPS_API_TOKEN }}',
              '          SECOPS_URL: ${{ vars.SECOPS_URL }}']
    lines += _block(['set -eu'] + gen.routing_assignments(ctx) + gen.routing_upload_lines(ctx))
    return '\n'.join(lines) + '\n'
