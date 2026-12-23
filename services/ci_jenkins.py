"""Jenkins declarative pipeline for the v3 import API (CIGEN-02, third part).

Two stages on one agent and workspace: Scan runs the scanner with `docker run` (services/ci_docker.py), Upload sends
the report with the token bound by `withCredentials`, in that stage only. The agent needs Docker and curl.

- Default branch only: `when { branch 'main' }` on both stages. That condition exists in Multibranch Pipelines; a
  single-branch Pipeline job has no branch and skips the stages, which a comment says (branches do not separate streams, so another
  branch's scan would close the default branch's findings).
- Each `sh` body starts with `#!/bin/sh`: Jenkins then runs it as it is, instead of `sh -xe`, whose trace would print
  the commands that carry the token.
- Groovy: the bodies are `'''…'''` strings, which interpolate nothing but still read `\\` escapes and end at `'''`.
  The shell text is written with every `\\` doubled and every `'''` split (`groovy_string`); Groovy reads back the
  exact script. User values are shell words already (`ci_generator.sq`), and Groovy adds no expansion of its own.
"""
from __future__ import annotations

from services import ci_content_index as content_index
from services import ci_docker
from services import ci_generator as gen
from services import ci_recipes

CREDENTIALS_ID = 'secops-api-token'
CACHE_DEFAULT = '${WORKSPACE_TMP:-$WORKSPACE@tmp}/secops-cache'


def groovy_string(text) -> str:
    """`text` as a Groovy triple-single-quoted string that reads back as exactly `text`."""
    return "'''" + text.replace('\\', '\\\\').replace("'''", "''\\'") + "'''"


def groovy_quote(value) -> str:
    """A Groovy single-quoted string (no interpolation): for stage names."""
    return "'" + str(value).replace('\\', '\\\\').replace("'", "\\'") + "'"


def _sh(lines, indent):
    body = '\n'.join(['#!/bin/sh'] + lines) + '\n'
    return f'{indent}sh {groovy_string(body)}'


def _catch(ctx, body, indent):
    """K7: `body` (the lines of a `steps` block) inside `catchError`: a failure marks the stage red and leaves the
    build result as it was (SUCCESS), and the pipeline goes on."""
    if not ctx.allow_failure:
        return body
    return ([f"{indent}// Never block the pipeline: a failure marks this stage, the build stays as it is.",
             f"{indent}catchError(buildResult: 'SUCCESS', stageResult: 'FAILURE') {{"]
            + ['  ' + line if line else line for line in body] + [f'{indent}}}'])


def render(ctx):
    """(text, suggested file name): `Jenkinsfile.secops-<slug>`."""
    recipe = ctx.recipe
    slug = gen._slug(recipe.scanner)
    full = ctx.mode == ci_recipes.FULL
    how = 'run the scanner, then upload' if full else 'upload an existing report'
    report = ci_docker.host_report(ctx)
    lines = ['// ' + line[2:] for line in gen._header(ctx, f'Jenkins, {how}')]
    lines += ['// ' + line[2:] for line in gen._notes(recipe)]
    lines += ['// ' + line[2:] for line in content_index.notes(ctx)]
    lines += ['// ' + line[2:] for line in gen.history_comment(
        ctx, 'turn "Shallow clone" off under "Advanced clone behaviours", or unshallow the clone first')]
    lines += ['//',
              '// Use as the Jenkinsfile of a Multibranch Pipeline, or copy the stages into yours. The agent needs',
              '// Docker and curl. Credentials: a "Secret text" with the id ' + CREDENTIALS_ID + ':',
              f'//   {gen.TOKEN_HINT}.',
              f'// Environment (optional): SECOPS_URL, default {ctx.base_url}']
    if ctx.gate:
        lines.append('//   SECOPS_NEW_STREAM=true allows the first upload of a new stream (skips the check)')
    lines += ['// The build number, commit, branch and repository address come from Jenkins (BUILD_NUMBER, GIT_COMMIT,',
              '// BRANCH_NAME, GIT_URL). An SSH remote is not an address a link can open, so it is not sent.',
              '// Both stages run on your default branch only: branches do not separate streams, so a scan of another',
              '// branch would close the default branch\'s findings. A single-branch Pipeline job has no branch and',
              '// skips them: remove the `when` blocks there.',
              'pipeline {',
              '  agent any',
              '  stages {']
    if full:
        scan = ['set -eu'] + gen._assignments(ctx, report=report) + ci_docker.scan_lines(ctx, CACHE_DEFAULT)
        lines += [f'    stage({groovy_quote("SecOps " + recipe.scanner + ": scan")}) {{',
                  "      when { branch 'main' }",
                  '      steps {']
        lines += _catch(ctx, [_sh(scan, '        ')], '        ')
        lines += ['      }',
                  '    }']
    else:
        lines.append('    // The stage that writes the report comes before this one.')
    if content_index.kind(ctx) == content_index.STEP:
        index = ['set -eu'] + gen._assignments(ctx, report=report) + content_index.docker_lines(ctx)
        lines += [f'    stage({groovy_quote("SecOps " + recipe.scanner + ": content index")}) {{',
                  "      when { branch 'main' }",
                  '      steps {',
                  _sh(index, '        '),
                  '      }',
                  '    }']
    upload = ['set -eu',
              ': "${SECOPS_BUILD_ID:=$BUILD_NUMBER}"',
              ': "${SECOPS_COMMIT:=${GIT_COMMIT:-}}"',
              'secops_branch="${BRANCH_NAME:-${GIT_BRANCH:-}}"',
              ': "${SECOPS_BRANCH:=${secops_branch#origin/}}"',
              ': "${SECOPS_REPOSITORY_URL:=${GIT_URL:-}}"']
    if recipe.writes_absolute_paths:
        upload.append(f': "${{SECOPS_SOURCE_ROOT:={ci_docker.workdir(recipe) if full else "$WORKSPACE"}}}"')
    upload += gen._assignments(ctx, report=report) + gen.upload_lines(ctx)
    lines += [f'    stage({groovy_quote("SecOps " + recipe.scanner + ": upload")}) {{',
              "      when { branch 'main' }",
              '      steps {']
    lines += _catch(ctx, [
        f"        withCredentials([string(credentialsId: '{CREDENTIALS_ID}', variable: 'SECOPS_API_TOKEN')]) {{",
        _sh(upload, '          '),
        '        }'], '        ')
    lines += ['      }',
              '    }',
              '  }',
              '}']
    return '\n'.join(lines) + '\n', f'Jenkinsfile.secops-{slug}'
