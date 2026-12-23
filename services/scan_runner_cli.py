"""RUNNER-01 part 2.3: `flask scan-runner create --name <name> [--tag <tag> ...] [--no-run-untagged] [--enable-scans <names> |
--add-scans <names>] --token-file <path>` (`--no-run-untagged`: part 3.1, the DAST runner of a Compose installation takes
only its tagged jobs; `--add-scans`: COMPOSE-01 K6, that runner adds ZAP to the scanner list when it is created).

The command is thin: `scan_runner_bootstrap_service.ensure_runner` does the work (see its docstring for every case).
It creates an instance runner (there is no scope option) with the audit actor `system_actor('scan_runner_bootstrap')`
and writes the runner's token to a file, mode 0600, written atomically. It is what a Compose installation's one-shot
`runner-init` service runs, and it is safe to run again: it does nothing when the file already holds the runner's token.

Output is for the operator, in English. The token is never printed (not to standard output, not to standard error, not
to the log). A refusal prints a fixed sentence (the registry's own for a name or tag it refuses); an unexpected failure
prints a correlation ID and the traceback goes to the log under it, never to the terminal.

Exit codes: 0 done (created, token written, or nothing to do); 1 refused (a name or tag the registry refuses, a token file
path or directory that cannot be used, a name shared by several runners); 2 a command line that is not valid (click's own
usage error); 3 an unexpected failure.

Run it where the application's environment is, with the scheduler and the startup migrations off (the CLI builds the whole
application): `DISABLE_SCHEDULER=1 SKIP_MIGRATIONS=1 flask --app app scan-runner create ...`, after the web service has
migrated the database.
"""
import logging
import sys

import click
from flask.cli import AppGroup

from services import scan_runner_bootstrap_service as bootstrap
from services.scan_runner_registry import RunnerValidationError
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

EXIT_REFUSED = 1
EXIT_FAILED = 3

scan_runner_cli = AppGroup('scan-runner', help='Create the first scan runner of this installation without a page.')

_DONE = {
    bootstrap.CREATED: "created runner '{name}' (id {id}); its token is in {path}",
    bootstrap.TOKEN_WRITTEN: "runner '{name}' (id {id}) has a new token; it is in {path}",
    bootstrap.UNCHANGED: "unchanged: runner '{name}' (id {id}) exists and {path} holds its token",
}


@scan_runner_cli.command('create')
@click.option('--name', required=True, help='The runner name (1 to 100 characters).')
@click.option('--tag', 'tags', multiple=True, help='A tag for the runner; repeat for several.')
@click.option('--token-file', required=True, help='Absolute path of the file that receives the token (mode 0600).')
@click.option('--run-untagged/--no-run-untagged', default=True, show_default=True,
              help='Whether the runner also takes jobs that carry no tag. A runner made with --no-run-untagged takes '
                   'only jobs whose tags it has (a DAST runner: --tag dast --no-run-untagged). Used when the runner '
                   'is created; an existing runner is not changed.')
@click.option('--enable-scans', 'enable_scans', default=None, metavar='NAMES',
              help='Also switch scanning on, with these scanners (comma-separated, for example Trivy,Semgrep,Gitleaks): '
                   'sets MANUAL_SCAN_ENABLED and MANUAL_SCAN_SCANNERS. Takes effect only in the call that creates the '
                   'runner; when the runner exists it does nothing, so a later choice on the Settings page stays.')
@click.option('--add-scans', 'add_scans', default=None, metavar='NAMES',
              help='Add these scanners (comma-separated, for example ZAP) to MANUAL_SCAN_SCANNERS, keeping the ones it '
                   'has; MANUAL_SCAN_ENABLED is not changed. Takes effect only in the call that creates the runner, '
                   'like --enable-scans, and is not given together with it.')
def create(name, tags, token_file, run_untagged, enable_scans, add_scans):
    """Create an instance runner and write its token to --token-file.

    Does nothing (exit 0) when a runner of that name exists and the file holds its token. When the runner exists and the
    file is missing, empty or holds another token, the runner gets a new token and the file is written. The token is
    never printed. --tag, --no-run-untagged, --enable-scans and --add-scans apply to a runner this command creates, never
    to one that exists.
    """
    from models import db
    try:
        result = bootstrap.ensure_runner(name=name, tags=list(tags), token_file=token_file,
                                         run_untagged=run_untagged, enable_scans=enable_scans, add_scans=add_scans)
    except (RunnerValidationError, bootstrap.BootstrapError) as exc:
        db.session.rollback()
        logger.info('[SCAN_RUNNER_BOOTSTRAP] refused: %s', exc)
        click.echo(str(exc), err=True)
        sys.exit(EXIT_REFUSED)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('SCAN_RUNNER_CLI_CREATE', exc)
        click.echo(f'The runner could not be created (correlation ID: {reference}).', err=True)
        sys.exit(EXIT_FAILED)
    click.echo(_DONE[result.status].format(name=result.name, id=result.runner_id, path=token_file.strip()))
    if result.scans_enabled:
        click.echo(f"scans are on: MANUAL_SCAN_ENABLED is true and MANUAL_SCAN_SCANNERS is "
                   f"{','.join(result.scans_enabled)}")
    if result.scans_added:
        click.echo(f"scanners added: {','.join(result.scans_added)}; MANUAL_SCAN_SCANNERS is "
                   f"{','.join(result.scanners_now)}")


def register(app):
    """`flask scan-runner ...`: add the group to the application's CLI."""
    app.cli.add_command(scan_runner_cli)
