"""Azure DevOps pipeline for the v3 import API (CIGEN-02, third part).

One pipeline file, one job on `ubuntu-latest`: check out, run the scanner with `docker run` (services/ci_docker.py),
upload from the agent's shell. Azure runs `script:` steps with bash on Linux; the scripts are POSIX sh, so bash runs
them as dash does (the tests run them under dash, and check them with `bash -n`).

Triggers: pushes to the default branch only (`trigger`), no pull request builds (`pr: none`): branches do not
separate streams, so another branch's scan would close the default branch's findings.

Escaping: Azure expands three syntaxes in a script's text before the shell sees it: `$(name)` macros, `${{ … }}`
template expressions and `$[ … ]` runtime expressions. In user values, inside single-quoted shell words, each is
written with an empty quote pair after the `$` (`$''(`), which the shell joins back to the same bytes. The
generator's own lines use `$(` only in command substitutions, whose contents hold a space, and a macro name cannot.
The secret is mapped into the upload step's environment explicitly, as Azure requires for secret variables.
"""
from __future__ import annotations

import dataclasses

from services import ci_content_index as content_index
from services import ci_docker
from services import ci_generator as gen
from services import ci_recipes

CACHE_DEFAULT = '$AGENT_TEMPDIRECTORY/secops-cache'
_INDENT = '      '


def quote(value) -> str:
    """A single-quoted shell word in which Azure finds no macro, template or runtime expression."""
    word = gen.sq(value)
    for opener in ('$(', '${{', '$['):
        word = word.replace(opener, "$''" + opener[1:])
    return word


def _block(lines):
    return ['  - script: |'] + [(_INDENT + line) if line else '' for line in lines]


def _continue(ctx):
    """K7: a failed step is "succeeded with issues"; the pipeline is not red."""
    if not ctx.allow_failure:
        return []
    return ['    # Never block the pipeline: a failed step ends the run as "succeeded with issues".',
            '    continueOnError: true']


def render(ctx):
    """(text, suggested file name): `azure-pipelines-secops-<slug>.yml`."""
    ctx = dataclasses.replace(ctx, quote=quote)
    recipe = ctx.recipe
    slug = gen._slug(recipe.scanner)
    full = ctx.mode == ci_recipes.FULL
    how = 'run the scanner, then upload' if full else 'upload an existing report'
    report = ci_docker.host_report(ctx)
    lines = gen._header(ctx, f'Azure DevOps, {how}')
    lines += gen._notes(recipe)
    lines += content_index.notes(ctx)
    lines += ['#',
              f'# Save as azure-pipelines-secops-{slug}.yml and create a pipeline from it. Pipeline variables:',
              f'#   SECOPS_API_TOKEN    secret: {gen.TOKEN_HINT}',
              f'#   SECOPS_URL          optional: the dashboard address, default {ctx.base_url}']
    if ctx.gate:
        lines.append('#   SECOPS_NEW_STREAM   true allows the first upload of a new stream (skips the check)')
    lines += ['# The build number, commit, branch and repository address come from Azure (Build.BuildId,',
              '# Build.SourceVersion, Build.SourceBranch, Build.Repository.Uri).',
              'trigger:',
              '  branches:',
              '    include:',
              '      # Your default branch only: branches do not separate streams, so a scan of another branch',
              '      # would close the default branch\'s findings.',
              '      - main',
              'pr: none',
              'pool:',
              '  vmImage: ubuntu-latest',
              'steps:',
              '  - checkout: self',
              '    persistCredentials: false']
    if recipe.full_history:
        lines += ['    # The scanner reads the history: all of it, not a shallow clone.',
                  '    fetchDepth: 0']
    if full:
        lines += _block(['set -eu'] + gen._assignments(ctx, report=report) + ci_docker.scan_lines(ctx, CACHE_DEFAULT))
        lines.append('    displayName: Scan')
        lines += _continue(ctx)
    else:
        lines.append('  # The step that writes the report comes before the upload.')
    if content_index.kind(ctx) == content_index.STEP:
        lines += _block(['set -eu'] + gen._assignments(ctx, report=report) + content_index.docker_lines(ctx))
        lines.append('    displayName: Content index')
    upload = ['set -eu',
              '# A secret variable that is not defined stays as its own macro text: say so instead of sending it.',
              'case "$SECOPS_API_TOKEN" in \\$\\(*) echo "Define the secret variable SECOPS_API_TOKEN." >&2; exit 1 ;; esac',
              ': "${SECOPS_BUILD_ID:=$BUILD_BUILDID}"',
              ': "${SECOPS_COMMIT:=$BUILD_SOURCEVERSION}"',
              ': "${SECOPS_BRANCH:=${BUILD_SOURCEBRANCH#refs/heads/}}"',
              '# Azure Repos gives the address as https://<organisation>@dev.azure.com/...: the upload removes the',
              '# organisation, which is not part of the address.',
              ': "${SECOPS_REPOSITORY_URL:=${BUILD_REPOSITORY_URI:-}}"']
    if recipe.writes_absolute_paths:
        upload.append(f': "${{SECOPS_SOURCE_ROOT:={ci_docker.workdir(recipe) if full else "$BUILD_SOURCESDIRECTORY"}}}"')
    upload += gen._assignments(ctx, report=report) + gen.upload_lines(ctx)
    lines += _block(upload)
    lines.append('    displayName: Upload')
    lines += _continue(ctx)
    lines += ['    env:',
              '      SECOPS_API_TOKEN: $(SECOPS_API_TOKEN)']
    return '\n'.join(lines) + '\n', f'azure-pipelines-secops-{slug}.yml'
