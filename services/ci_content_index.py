"""The optional content-index step of the CI recipes (ADV-15 step d).

The advisory content check compares the file lists of the artifacts a scan flagged with the lists of the artifacts an
advisory names. A dashboard without internet access finds the first kind in the scan upload: the job that built the
application holds the artifacts in its caches (`~/.m2`, the Gradle cache, site-packages, `node_modules`), and the
scan-runner image's `runner.py content-index` writes their lists for the packages the report names
(scan-runner/README.md). The upload carries the file as `content_index` (docs/import-api-v3.md, "Content index").

The step is opt-in twice. `generate(runner_image=...)` is what switches it on: the address CI pulls the runner image
from (the intel feed's, INT-08) is not settled, so a generator without one writes what it always wrote, byte for
byte. And only a recipe with `Recipe.content_index` (the software-composition scanners) has it.

Which mode gets what:

* `upload`: the report comes from a pipeline that built the application. The step runs where its cache is and the
  upload adds `-F content_index=@...` only when the file exists (the `visited_urls` pattern). The step never fails the
  job: it is optional, and a report uploaded without an index only leaves its package findings undecided.
* `full`: the generated job checks the source out and scans it. Nothing was built, so there is no cache to index; the
  recipe says that in plain words and has no step. The content check then stays undecided for those findings and
  closes nothing.

This module imports nothing from `ci_generator` at load time: the generator calls it.
"""
from __future__ import annotations

from services import ci_recipes

#: Where the step writes the index, in the checkout, and where the upload job finds it.
FILE = 'content-index.jsonl.gz'
#: The runner image's entry point: the image's own `ENTRYPOINT`, which is what `docker run <image> content-index` runs.
RUNNER_PATH = '/opt/scan-runner/runner.py'
#: The checkout's mount in the container, and the HOME the caches are mounted under (read-only).
SRC = '/src'
HOME = '/secops-home'
#: The caches a build leaves under the runner's HOME that the step mounts when the machine has them.
HOME_CACHES = ('.m2', '.gradle')

STEP, NOTE = 'step', 'note'


def kind(ctx):
    """STEP for an upload from a build job, NOTE for a scan of a checkout, None when the recipe has no such step or
    the generator was given no runner image."""
    if not ctx.runner_image or not ctx.recipe.content_index:
        return None
    return STEP if ctx.mode == ci_recipes.UPLOAD else NOTE


def notes(ctx) -> list:
    """Comment lines for the top of the file: what the step is, or why a scan job has none."""
    which = kind(ctx)
    if which == STEP:
        return ['# Content index: the content-index step runs the scan-runner image where the build cache is (~/.m2, the',
                '# Gradle cache, site-packages, node_modules) and sends the file lists of the report\'s packages with it',
                f'# ({FILE}), so the advisory content check needs no internet access.',
                '# There is no index without a build cache: a report from a job that did not build uploads without one,',
                '# and the content check then stays undecided for its package findings and closes none of them.',
                f'# Runner image: {ctx.runner_image}']
    if which == NOTE:
        return ['# Content index: this job checks the source out and scans it without building it, so there is',
                '# no build cache to index. The report uploads without a content index; the advisory content check then',
                '# stays undecided for its package findings and closes none of them. To send one, upload from the job',
                '# that built the application (upload mode of this recipe, with the runner image).']
    return []


def assignment(ctx) -> list:
    """The script variable that names the index file."""
    return [f'CONTENT_INDEX={ctx.quote(FILE)}'] if kind(ctx) == STEP else []


def upload_field(ctx) -> list:
    """The upload line: the field only when the file is there. Expects CONTENT_INDEX."""
    if kind(ctx) != STEP:
        return []
    return ['# The file lists of the build cache, when the content-index step wrote them.',
            'if [ -f "$CONTENT_INDEX" ]; then set -- "$@" -F "content_index=@${CONTENT_INDEX}"; fi']


def curl_lines(ctx) -> list:
    """For the curl target: one command cannot send a file only when it exists, and curl fails on a missing one, so it
    says when to add the field instead of sending it."""
    from services.ci_generator import sq
    if kind(ctx) != STEP:
        return []
    return [f'# When the build job wrote {FILE} (the scan-runner image: content-index --report <report> --output {FILE}),',
            f'# add -F {sq("content_index=@" + FILE)} before the address: the content check then needs no',
            '# internet access for these packages.']


def docker_lines(ctx) -> list:
    """The step as shell lines for a machine with Docker: the runner image on the checkout, as the runner's user, with
    the build caches the machine has mounted read-only. Expects REPORT and CONTENT_INDEX. Never fails the script."""
    from services.ci_generator import sq
    lines = ['# Content index: the file lists of the report\'s packages, from the build cache on this machine. Optional:',
             '# a failure here never stops the upload, and nothing is written when no package was found.',
             'rm -f "$CONTENT_INDEX"',
             f'set -- --rm --user "$(id -u):$(id -g)" -e HOME={HOME} -v "$PWD:{SRC}" -w {SRC}']
    for cache in HOME_CACHES:
        lines.append(f'if [ -d "$HOME/{cache}" ]; then set -- "$@" -v "$HOME/{cache}:{HOME}/{cache}:ro"; fi')
    lines += [f'if ! docker run "$@" {sq(ctx.runner_image)} content-index --report "$REPORT" --output "$CONTENT_INDEX"; then',
              '  echo "content-index failed; the report is uploaded without an index." >&2',
              '  rm -f "$CONTENT_INDEX"',
              'fi']
    return lines


def _runner_script(ctx, m2_default, gradle_default, intro) -> list:
    return [*intro,
            f'SECOPS_M2_REPOSITORY="${{SECOPS_M2_REPOSITORY:-{m2_default}}}"',
            f'SECOPS_GRADLE_CACHE="${{SECOPS_GRADLE_CACHE:-{gradle_default}}}"',
            'export SECOPS_M2_REPOSITORY SECOPS_GRADLE_CACHE',
            'rm -f "$CONTENT_INDEX"',
            f'if ! {RUNNER_PATH} content-index --report "$REPORT" --output "$CONTENT_INDEX" --root "$PWD"; then',
            '  echo "content-index failed; the report is uploaded without an index." >&2',
            '  rm -f "$CONTENT_INDEX"',
            'fi']


def gitlab_script(ctx) -> list:
    """The GitLab job's script: the runner image's own entry point, run in the checkout. Expects REPORT and
    CONTENT_INDEX. Python site-packages are searched under the checkout (a `.venv`), or named by SECOPS_SITE_PACKAGES."""
    return _runner_script(
        ctx, '$PWD/.m2/repository', '${GRADLE_USER_HOME:-$PWD/.gradle}/caches/modules-2/files-2.1',
        ['# GitLab caches only paths inside the project directory: the Maven repository and the Gradle home are',
         '# expected there, unless the job\'s variables say otherwise.'])


def bitbucket_script(ctx) -> list:
    """The Bitbucket step's script (INTG-11): the runner image's entry point, run in the clone directory. Bitbucket
    restores its predefined `maven` and `gradle` caches under the home directory, which is where the defaults look."""
    return _runner_script(
        ctx, '$HOME/.m2/repository', '${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1',
        ['# Bitbucket restores the maven and gradle caches under the home directory: the Maven repository and the',
         '# Gradle home are expected there, unless the step\'s variables say otherwise.'])
