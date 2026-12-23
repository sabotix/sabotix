"""Running a recipe's scanner with `docker run` on a CI runner: GitHub Actions, Azure DevOps, Jenkins (CIGEN-02 D3).

The runner's shell does the rest (the checks, the upload): these CIs run jobs on a machine with a shell, curl and
Docker, unlike GitLab, where a job runs inside the scanner's image.

What the command must do, measured with Docker on a volume owned by uid 1001 as a runner's workspace is (2026-09-30):

- run as the runner's user (`--user "$(id -u):$(id -g)"`), so the report belongs to it. The Dependency-Check, ZAP and
  Grype images do not run as root (tests/fixtures/cigen/image-probe.json); the others do and would leave root-owned
  files;
- give the scanner a writable home and temp directory outside the checkout. As uid 1001, Grype's scratch image has no
  writable /tmp: it could not update its database and wrote an empty report. Dependency-Check cannot write its data
  directory. Inside the checkout the cache would be scanned too (Trivy, Gitleaks), so it is a separate mount,
  `$SECOPS_CACHE` on the runner, `/secops-cache` in the container;
- mount the checkout where the scanner writes its report: `/src`, and `/zap/wrk` for ZAP.

Per-recipe differences are `Recipe` fields: `docker_workdir`, `docker_args`, `docker_root`.
"""
from __future__ import annotations

from services import ci_generator as gen

CACHE = '/secops-cache'
WORKDIR = '/src'


def workdir(recipe) -> str:
    return recipe.docker_workdir or WORKDIR


def host_report(ctx) -> str:
    """The report's path on the runner: the checkout, where the container's workdir is mounted."""
    recipe = ctx.recipe
    if recipe.report_path and ctx.report == recipe.report_path:
        return recipe.report_file      # ZAP writes /zap/wrk/zap.xml, which is the checkout's zap.xml
    return ctx.report


def docker_command(ctx, cache_var='SECOPS_CACHE') -> str:
    """One shell line: the recipe's scanner in its pinned image, on the checkout, as the runner's user."""
    recipe = ctx.recipe
    tool = recipe.command.split()[0]
    args = gen._command(ctx)[len(tool):]
    extra = ' '.join(recipe.docker_args)
    if extra:
        # Before a redirect (`> "${REPORT}"`), which the runner's shell applies to docker's output.
        head, sep, tail = args.partition(' > ')
        args = f'{head} {extra}' + (f' > {tail}' if sep else '')
    mount = workdir(recipe)
    # A root container's report is root-owned but readable; only the pip images need it (docker_root).
    user = '' if recipe.docker_root else '--user "$(id -u):$(id -g)" '
    base = (f'docker run --rm {user}-e HOME={CACHE} -e TMPDIR={CACHE}/tmp '
            f'-v "$PWD:{mount}" -w {mount} -v "${{{cache_var}}}:{CACHE}" ')
    image = gen.sq(ctx.image)
    if recipe.install:
        # The image does not ship the scanner: install it, then run it with the arguments exactly as given.
        inner = gen.sq(f'{recipe.install} >/dev/null && exec {tool} "$@"')
        return base + f'--entrypoint sh {image} -c {inner} sh' + args
    return base + f'--entrypoint {recipe.binary or tool} {image}' + args


def scan_lines(ctx, cache_default, cache_var='SECOPS_CACHE') -> list:
    """`ci_generator.scan_lines` with the scanner run by `docker_command`, after preparing the cache directory."""
    return ([f'{cache_var}="${{{cache_var}:-{cache_default}}}"', f'mkdir -p "${{{cache_var}}}/tmp"']
            + gen.scan_lines(ctx, command=docker_command(ctx, cache_var)))
