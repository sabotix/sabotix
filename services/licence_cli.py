"""PROD-05-F2: `flask licence install <file>` and `flask licence status`, the operator's way to install a licence.

The command installs through `licence_service.install_licence`, the same call the licence page's upload makes
(`routes/licence.py::upload`): the same verification (the signature before any field is read), the same "newer
`issued_at` wins" rule, the same row and the same audit entry (`intel_licence_installed`, source `upload`), written
in one transaction. Only the actor differs: `system_actor('flask licence install')`, because nobody is signed in.

It works whether `SECOPS_LICENCE_REQUIRED` is set or not, like the page: installing a licence changes nothing for an
installation that does not require one, and an installation that is locked for want of a licence can be opened with
it when no one can sign in to the page (the licence gate leaves a CLI process alone, it is not a request).

Output is for the operator, in English, and carries nothing secret: a refusal prints its reason code and the fixed
sentence of `licence_service.REFUSAL_TEXTS`, never the exception's text (SEC-07); an unexpected failure prints a
correlation ID and the traceback goes to the log under it.

Exit codes: 0 done (installed, or the same licence was installed already) or, for `status`, any state that could be
read; 1 the licence file was refused; 2 the file could not be read (click's own usage error exit); 3 an unexpected
failure.
"""
import logging
import sys

import click
from flask.cli import AppGroup
from flask_babel import force_locale

from services import licence_service
from utils.audit import system_actor
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

ACTOR_NAME = 'flask licence install'
EXIT_REFUSED = 1
EXIT_FAILED = 3

licence_cli = AppGroup('licence', help='Install and show the licence of this installation.')


def _date(moment):
    return moment.strftime('%Y-%m-%d') if moment is not None else '-'


def _limits(limits) -> str:
    parts = []
    if 'projects' in (limits or {}):
        parts.append(f"projects {limits['projects']}")
    if 'ai_reviews' in (limits or {}):
        parts.append(f"ai_reviews {limits['ai_reviews']['count']}/{limits['ai_reviews']['period']}")
    return ', '.join(parts) or 'none'


def state_lines(state) -> list[str]:
    """The lines `install` and `status` print for a `licence_status` result: state, kind, not_after, limits, the
    reason for a state that is not active (a fixed sentence), and whether the installation requires a licence."""
    licence = state.get('licence')
    lines = [f"state: {state['status']}"]
    if licence is not None:
        lines += [f"kind: {licence['kind']}", f"not_after: {_date(licence['not_after'])}",
                  f"limits: {_limits(licence['limits'])}"]
    reason = state.get('reason')
    with force_locale('en'):
        if state['status'] == licence_service.INACTIVE:
            # The feed service's answer (a 402): its code when it gave a known one, and a fixed sentence.
            sentence = licence_service.SERVICE_REASON_TEXTS.get(reason, licence_service._SERVICE_REASON_OTHER)
            lines.append(f"reason: {reason or 'service'}: {sentence}")
        elif state['status'] == licence_service.INVALID and reason:
            lines.append(f"reason: {reason}: {licence_service.refusal_text(reason)}")
    lines.append('enforced: ' + ('yes' if state['required'] else 'no (SECOPS_LICENCE_REQUIRED is not set)'))
    return lines


def _print_state():
    for line in state_lines(licence_service.licence_status()):
        click.echo(line)


@licence_cli.command('install')
@click.argument('file', type=click.File('rb'))
def install(file):
    """Install the licence file FILE (use - for standard input).

    It goes through the same verification and audit entry as the licence page's upload, with the actor 'flask licence
    install'. It works with SECOPS_LICENCE_REQUIRED unset too: installing a licence changes nothing for an
    installation that does not require one. Exit 1 when the file is refused, 3 on an unexpected failure.
    """
    from models import db
    data = file.read(licence_service.MAX_FILE_BYTES + 1)             # one byte over: install_licence refuses it
    try:
        result = licence_service.install_licence(data, source=licence_service.SOURCE_UPLOAD,
                                                 actor=system_actor(ACTOR_NAME))
    except licence_service.LicenceRejected as exc:
        logger.info('[LICENCE] install by %s refused (%s): %s', ACTOR_NAME, exc.reason, exc)
        with force_locale('en'):
            sentence = licence_service.refusal_text(exc.reason)
        click.echo(f'refused: {exc.reason}: {sentence}', err=True)
        sys.exit(EXIT_REFUSED)
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('LICENCE_CLI_INSTALL', exc)
        click.echo(f'The licence file could not be installed (correlation ID: {reference}).', err=True)
        sys.exit(EXIT_FAILED)
    click.echo('installed' if result.status == licence_service.INSTALLED
               else 'unchanged: this licence is installed already')
    _print_state()


@licence_cli.command('status')
def status():
    """Show the state of the installed licence: state, kind, not_after and limits. Nothing secret is printed."""
    from models import db
    try:
        _print_state()
    except Exception as exc:
        db.session.rollback()
        reference = log_internal_error('LICENCE_CLI_STATUS', exc)
        click.echo(f'The licence could not be read (correlation ID: {reference}).', err=True)
        sys.exit(EXIT_FAILED)


def register(app):
    """`flask licence ...`: add the group to the application's CLI."""
    app.cli.add_command(licence_cli)
