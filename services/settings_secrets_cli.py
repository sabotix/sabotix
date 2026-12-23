"""SEC-24 part A3: `flask settings-secrets status | seal | unseal | forget`, the operator's commands for the secret rows of
`system_setting`. The work is in `services/settings_secrets_service.py`; the commands print its answer, and the ones
that write commit it with their audit row.

- `status`: the state of the key (present with its key identifier, absent, malformed; the previous key too) and the
  secret rows in numbers: encrypted and readable, of those with the previous key, stored as plain text (pending),
  cannot be read; then the names of the pending and the unreadable rows (with a reason code). When a setting that is
  not a secret holds text that starts with the sealed marker (typed before the forms refused it), one more line names
  it: it reads as not set and its own settings page corrects it. Writes nothing. It prints names and counts only, never
  a value, a stored text or any part of a key.
- `seal [--dry-run]`: encrypt the pending rows and re-encrypt the rows of the previous key with the current key. Needs a
  key. In release A nothing runs this by itself; release B's start-up pass calls the same service function.
- `unseal [--dry-run]`: write every encrypted row that opens as plain text again (the way back before a rollback to a
  version older than this feature). Needs the key that sealed them; a row that does not open stays as it is.
- `forget NAME [NAME ...]` or `forget --all-unreadable [--dry-run]`: delete encrypted rows that cannot be read, so that
  the secret can be entered again. A row that does open, a clear row, a row that does not exist and a setting that is
  not a secret are refused.

Each command that writes does it in one transaction with one audit row (`settings_secrets_sealed`,
`settings_secrets_unsealed`, `settings_secrets_forgotten`; the actor is `system_actor('flask settings-secrets <command>')`
because nobody is signed in; the detail lists row names and a count, never a value). Nothing changed, no audit row: a
second run leaves no trace. A dry run writes nothing and leaves no audit row. Each row is written in its own savepoint
with a compare-and-set, so a row that fails or was changed by someone else meanwhile is reported and the others stand.

Output is for the operator, in English. A refusal prints a fixed sentence; an unexpected failure prints a correlation ID
and the traceback goes to the log under it, never to the terminal.

Exit codes: 0 done, or nothing to do; 1 refused or incomplete (no key to seal with, a name that cannot be forgotten, a
row left unwritten or unreadable); 2 a command line that is not valid (click's own usage error); 3 an unexpected failure.

Run it where the application's environment is, with the scheduler and the startup migrations off (the CLI builds the
whole application): `DISABLE_SCHEDULER=1 SKIP_MIGRATIONS=1 flask --app app settings-secrets status`.
"""
import logging
import sys

import click
from flask.cli import AppGroup

from services import secret_seal
from services import settings_secrets_service as secrets_service
from utils.audit import commit_audited_transaction, system_actor
from utils.errors import log_internal_error

logger = logging.getLogger(__name__)

EXIT_REFUSED = 1
EXIT_FAILED = 3

#: Names listed in an audit detail and in `status`; the count is always complete.
NAME_LIMIT = 100

NO_KEY_SENTENCE = ('This installation has no settings encryption key (SETTINGS_ENCRYPTION_KEY is not set, or is not 64 '
                   'hexadecimal characters); nothing was changed.')
REFUSED_TEXTS = {
    secrets_service.NOT_FOUND: 'there is no such setting',
    secrets_service.NOT_SEALED: 'the setting is not encrypted',
    secrets_service.READABLE: 'the setting is encrypted and can be read; only a setting that cannot be read is forgotten',
    secrets_service.NOT_SECRET: 'the setting is not a secret; correct its value on its settings page',
}

settings_secrets_cli = AppGroup('settings-secrets', help='Show and change how the secret settings are stored.')


def actor_for(command):
    return system_actor(f'flask settings-secrets {command}')


def _names(names):
    names = list(names)
    shown = ', '.join(names[:NAME_LIMIT])
    return shown + (f' and {len(names) - NAME_LIMIT} more' if len(names) > NAME_LIMIT else '')


def _reasons(pairs):
    return [f'{name} ({reason})' for name, reason in pairs]


def _key_line(label, state, kid):
    return f'{label}: {state}' + (f' (key ID {kid})' if kid else '')


def status_lines(inv, marked_plain=()):
    """The lines `status` prints for an `Inventory`: names, counts and the key's identifier. `marked_plain` names the
    settings that are not secrets and hold text starting with the sealed marker (`settings_secrets_service.marked_plain`):
    a line for them only when there are any."""
    key = inv.key
    lines = [_key_line('settings encryption key', key.current, key.current_kid),
             _key_line('previous key', key.previous, key.previous_kid),
             f'encrypted and readable: {inv.sealed}',
             f'  of those, encrypted with the previous key: {inv.previous_key}',
             f'stored as plain text (pending): {len(inv.pending)}',
             f'cannot be read: {len(inv.unreadable)}']
    if inv.pending:
        lines.append(f'pending: {_names(inv.pending)}')
    if inv.unreadable:
        lines.append(f'cannot be read: {_names(_reasons(inv.unreadable))}')
    if marked_plain:
        lines.append(f'not secrets, hold a value that starts with "sealed:" and read as not set (correct each on its '
                     f'settings page): {_names(marked_plain)}')
    return lines


def _fail(tag, what, exc):
    from models import db
    db.session.rollback()
    reference = log_internal_error(tag, exc)
    click.echo(f'{what} (correlation ID: {reference}).', err=True)
    sys.exit(EXIT_FAILED)


def _commit(command, action, changed, summary):
    """One transaction: the rows already written in this session and their audit row. Names and a count, no value."""
    from models import db
    commit_audited_transaction(
        action, target_type='system_setting', target_id=None,
        detail=f'{summary} {len(changed)} secret setting(s) with `flask settings-secrets {command}`: {_names(changed)}',
        session=db.session, actor=actor_for(command))


def _leftovers(label, names):
    if names:
        click.echo(f'{label}: {_names(names)}', err=True)


@settings_secrets_cli.command('status')
def status():
    """Show the key and the secret rows in numbers and names. No value, no stored text, no key material is printed."""
    from models import db
    try:
        inv = secrets_service.inventory(db.session)
        marked_plain = secrets_service.marked_plain(db.session)
    except Exception as exc:
        _fail('SETTINGS_SECRETS_CLI_STATUS', 'The secret settings could not be read', exc)
    for line in status_lines(inv, marked_plain):
        click.echo(line)


@settings_secrets_cli.command('seal')
@click.option('--dry-run', is_flag=True, help='List what would be encrypted; change nothing.')
def seal(dry_run):
    """Encrypt the secret settings that are stored as plain text, and re-encrypt those of the previous key.

    Needs SETTINGS_ENCRYPTION_KEY. Safe to run twice: the second run finds nothing to do and writes no audit row. A row
    that fails or was changed meanwhile is reported and left as it was; run the command again for it.
    """
    from models import db
    try:
        result = secrets_service.seal_pending(db.session, dry_run=dry_run)
        if result.sealed and not dry_run:
            _commit('seal', 'settings_secrets_sealed', result.sealed, 'Encrypted')
        else:
            db.session.rollback()
    except secret_seal.SecretKeyUnavailable:
        db.session.rollback()
        click.echo(NO_KEY_SENTENCE, err=True)
        sys.exit(EXIT_REFUSED)
    except Exception as exc:
        _fail('SETTINGS_SECRETS_CLI_SEAL', 'The secret settings could not be encrypted', exc)
    verb = 'would be encrypted' if dry_run else 'encrypted'
    click.echo(f'{verb}: {len(result.sealed)}' + (f' ({_names(result.sealed)})' if result.sealed else ''))
    _leftovers('changed by someone else meanwhile, not touched', result.changed)
    _leftovers('failed, not touched', result.failed)
    _leftovers('cannot be read, not touched', _reasons(result.unreadable))
    if result.changed or result.failed:
        sys.exit(EXIT_REFUSED)


@settings_secrets_cli.command('unseal')
@click.option('--dry-run', is_flag=True, help='List what would be written as plain text; change nothing.')
def unseal(dry_run):
    """Write the encrypted secret settings that open back as plain text (before a rollback to a version without this
    feature). Needs the key that encrypted them. Prints no value.

    Safe to run twice. A row that cannot be opened stays as it is and the command exits 1.
    """
    from models import db
    try:
        result = secrets_service.unseal_all(db.session, dry_run=dry_run)
        if result.unsealed and not dry_run:
            _commit('unseal', 'settings_secrets_unsealed', result.unsealed, 'Wrote as plain text')
        else:
            db.session.rollback()
    except Exception as exc:
        _fail('SETTINGS_SECRETS_CLI_UNSEAL', 'The secret settings could not be written as plain text', exc)
    verb = 'would be written as plain text' if dry_run else 'written as plain text'
    click.echo(f'{verb}: {len(result.unsealed)}' + (f' ({_names(result.unsealed)})' if result.unsealed else ''))
    _leftovers('changed by someone else meanwhile, not touched', result.changed)
    _leftovers('failed, not touched', result.failed)
    _leftovers('cannot be read, not touched', _reasons(result.unreadable))
    if result.changed or result.failed or result.unreadable:
        sys.exit(EXIT_REFUSED)


@settings_secrets_cli.command('forget')
@click.argument('names', nargs=-1)
@click.option('--all-unreadable', is_flag=True, help='Forget every encrypted setting that cannot be read.')
@click.option('--dry-run', is_flag=True, help='List what would be deleted; change nothing.')
def forget(names, all_unreadable, dry_run):
    """Delete encrypted settings that cannot be read, so that the secret can be entered again.

    Give one or more setting names, or --all-unreadable (not both). Only a secret setting that is encrypted and does not
    open is deleted; a readable one, a plain one, an unknown name and a setting that is not a secret are refused. Safe
    to run twice.
    """
    from models import db
    if bool(names) == bool(all_unreadable):
        raise click.UsageError('give one or more setting names, or --all-unreadable, but not both and not neither.')
    try:
        result = secrets_service.forget_unreadable(db.session, names=None if all_unreadable else list(names),
                                                   dry_run=dry_run)
        if result.forgotten and not dry_run:
            _commit('forget', 'settings_secrets_forgotten', result.forgotten, 'Deleted')
        else:
            db.session.rollback()
    except Exception as exc:
        _fail('SETTINGS_SECRETS_CLI_FORGET', 'The secret settings could not be deleted', exc)
    verb = 'would be deleted' if dry_run else 'deleted'
    click.echo(f'{verb}: {len(result.forgotten)}' + (f' ({_names(result.forgotten)})' if result.forgotten else ''))
    for name, code in result.refused:
        click.echo(f'refused: {name}: {REFUSED_TEXTS[code]}', err=True)
    _leftovers('changed by someone else meanwhile, not touched', result.changed)
    _leftovers('failed, not touched', result.failed)
    if result.refused or result.changed or result.failed:
        sys.exit(EXIT_REFUSED)


def register(app):
    """`flask settings-secrets ...`: add the group to the application's CLI."""
    app.cli.add_command(settings_secrets_cli)
