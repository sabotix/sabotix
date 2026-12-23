"""RUNNER-01 part 2.3: the first runner of an installation, made without a page (`flask scan-runner create`).

The logic behind the command (`services/scan_runner_cli.py` is thin). A Compose installation has no administrator at the
moment it starts, so a one-shot service creates the instance runner and puts its token where the runner service reads it
(`SCAN_RUNNER_TOKEN_FILE`). The call is idempotent: a second start of the installation creates nothing.

What `ensure_runner` does, by what it finds:

* **No not-deleted runner has the name.** It creates one (`scan_runner_created`), writes the token file. Status `CREATED`.
* **One runner has the name and the token file holds that runner's token.** Nothing changes, no audit row, no write.
  Status `UNCHANGED`.
* **One runner has the name and the file is missing, empty, unreadable or holds anything else** (a token that resolves to
  no runner, a deleted runner, or another runner: a stale file from an earlier database). It gives that runner a new
  token (`scan_runner_token_reset`, the old one stops working) and writes the file. Status `TOKEN_WRITTEN`. This is wider
  than "the file is missing or empty": a file that holds a token which opens nothing would leave the runner service
  refused (403) forever while the command said "done".
* **More than one not-deleted runner has the name** (the registry does not make names unique). If the file holds the
  token of one of them, nothing changes (status `UNCHANGED`): the installation works and a person added a second runner
  of that name later. Otherwise the command refuses (`BootstrapError`), changes nothing and writes nothing: it cannot tell
  which one is meant, and a third would only make it worse. A person renames or deletes the extra ones.

**The order that survives a crash.** The directory is proven writable first, by creating the temporary file in it
(mode 0600, same directory so the final `rename` is atomic), before anything in the database changes: an unwritable
directory creates nothing. The database commit (the runner with its audit row, or the token reset with its audit row)
comes next, because the raw token exists only after the registry made it. The token is then written into the temporary
file, flushed to disk, and moved over the real name; the directory is flushed too. A crash or a full disk between the
commit and the move leaves a runner that no file holds a token for, and the next run repairs exactly that case (the file
is missing or does not hold the runner's token). The other order cannot be had without changing the registry, and it
would not be better: a file with a token nobody stored is repaired by the same rule. A reader of the token file never sees
half a token: it sees the old file or the whole new one.

**Switching scanning on (`enable_scans`, option `--enable-scans NAMES`).** A Compose installation starts with scanning off
(`MANUAL_SCAN_ENABLED` is a database row that migration 108 seeds `false`, and a row beats the environment), so the command
that makes its runner can also switch scanning on. It takes effect in the one call that creates the runner row, and only
there: `MANUAL_SCAN_ENABLED` becomes `true` and `MANUAL_SCAN_SCANNERS` the given list, staged in the transaction that
commits the runner and its audit row, with one `settings_update` audit row (the actor of the command) in it too. A call that
finds the runner (`UNCHANGED`, or a token reset) does nothing about scans, so an administrator's later choice is never
overwritten. A name that is not a scanner the application knows (`manual_scan_service.REPORT_KINDS_BY_SCANNER`, matched
without regard to case) is refused in every call, before anything is written.

**Adding scanners (`add_scans`, option `--add-scans NAMES`, COMPOSE-01 K6).** The Compose installation's DAST runner is
made only when the `dast` profile is first started, after `runner-init` has switched scanning on, so its command must not
replace the list (an administrator may have changed it in between): in the one call that creates the runner, and only
there, the names it lacks are appended to `MANUAL_SCAN_SCANNERS` as it stands (the application's own default, `Trivy`,
when the key has no value), with one `settings_update` audit row, in the runner's transaction. `MANUAL_SCAN_ENABLED` is
not touched: a DAST runner does not switch scanning on that an administrator switched off. A list that already holds every
name is left alone and no audit row is written. A call that finds the runner does nothing about scans, as with
`enable_scans`; the names are checked in every call. The two options are not given together.

**What is never done:** the token is not printed, not logged, not in an exception text, not in the audit row (the
registry writes its 12-character prefix there). Two runs of the command at the same moment can create two runners of the
name; the next run finds the file holding one of them and does nothing (`UNCHANGED`), and the other can be deleted on the
Runners page. Nothing here is a setting: the number of tags and the name are the registry's limits.
"""
import errno
import logging
import os
import re
import tempfile
from dataclasses import dataclass

from models import db
from models.manual_scan import ScanRunner
from services import scan_runner_registry as registry
from utils.audit import system_actor

logger = logging.getLogger(__name__)

#: The audit actor of the command (plan section 8): the installation's bootstrap, nobody is signed in.
ACTOR_NAME = 'scan_runner_bootstrap'

CREATED = 'created'
TOKEN_WRITTEN = 'token_written'
UNCHANGED = 'unchanged'

#: A token file is small (the agent refuses a larger one, `runner_agent.config.TOKEN_FILE_MAX_BYTES`).
TOKEN_FILE_MAX_BYTES = 4096

# Fixed sentences: shown on the terminal, they hold no path from the system and no exception text.
MSG_PATH_NOT_ABSOLUTE = 'The token file must be given as an absolute path.'
MSG_PATH_IS_DIRECTORY = 'The token file path is a directory, not a file.'
MSG_DIRECTORY_UNUSABLE = ('The token file cannot be written: its directory does not exist or is not writable. '
                          'No runner was created or changed.')
MSG_WRITE_FAILED = ('The runner was saved, but its token could not be written to the token file. Run the command '
                    'again: it writes a new token for this runner.')
MSG_DUPLICATE_NAME = ('More than one runner has this name, and the token file does not hold the token of any of them, '
                      'so it is not clear which one to use. Rename or delete the extra runners, or choose another '
                      'name. Nothing was changed.')


MSG_NO_SCANNER = 'Name at least one scanner after {option}.'
MSG_BOTH_SCAN_OPTIONS = 'Give --enable-scans or --add-scans, not both. Nothing was changed.'
MSG_UNKNOWN_SCANNER = 'Not a scanner this application knows: {names}. Nothing was changed. Known scanners: {known}.'

#: The keys the option sets, and the settings-page audit action it records them under.
SETTING_SCANS_ENABLED = 'MANUAL_SCAN_ENABLED'
SETTING_SCANNERS = 'MANUAL_SCAN_SCANNERS'
AUDIT_SETTINGS_UPDATE = 'settings_update'


class BootstrapError(Exception):
    """The command is refused or could not finish. The message is a fixed sentence, safe to show."""


@dataclass(frozen=True)
class BootstrapResult:
    status: str
    runner_id: int
    name: str
    #: The scanners this call switched on (empty unless the call created the runner and was given `enable_scans`).
    scans_enabled: tuple = ()
    #: The scanners this call added to MANUAL_SCAN_SCANNERS (`add_scans`; empty when the list already held them, or
    #: the call did not create the runner).
    scans_added: tuple = ()
    #: MANUAL_SCAN_SCANNERS after the names were added (empty unless `scans_added` is not).
    scanners_now: tuple = ()


def _checked_path(token_file):
    if not isinstance(token_file, str) or not token_file.strip():
        raise BootstrapError(MSG_PATH_NOT_ABSOLUTE)
    path = os.path.normpath(token_file.strip())
    if not os.path.isabs(path):
        raise BootstrapError(MSG_PATH_NOT_ABSOLUTE)
    if os.path.isdir(path):
        raise BootstrapError(MSG_PATH_IS_DIRECTORY)
    return path


def _held_token(path):
    """The token the file holds, or '' for a file that is missing, empty, unreadable, too large or not text."""
    try:
        with open(path, 'rb') as handle:
            data = handle.read(TOKEN_FILE_MAX_BYTES + 1)
    except OSError:
        return ''
    if len(data) > TOKEN_FILE_MAX_BYTES:
        return ''
    try:
        return data.decode('utf-8').strip()
    except UnicodeDecodeError:
        return ''


def _open_temporary(path):
    """Create the temporary file next to the token file (mode 0600): this proves the directory is writable. Returns
    `(open binary file, temporary path)`."""
    directory, base = os.path.split(path)
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=f'.{base}.', suffix='.tmp', dir=directory)
    except OSError:
        raise BootstrapError(MSG_DIRECTORY_UNUSABLE) from None
    return os.fdopen(descriptor, 'wb'), temporary


def _fsync_directory(directory):
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError as exc:
        # Some file systems cannot sync a directory; the rename has happened either way.
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EBADF):
            raise
    finally:
        os.close(descriptor)


def _install_token(handle, temporary, path, raw_token):
    """Write the token into the temporary file, flush it, and move it over the token file (atomic, mode stays 0600)."""
    try:
        with handle:
            handle.write(raw_token.encode('ascii'))
            handle.write(b'\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        _fsync_directory(os.path.dirname(path))
    except OSError:
        raise BootstrapError(MSG_WRITE_FAILED) from None


def _discard(handle, temporary):
    """Remove the temporary file if it is still there (a failure before the move). Never raises."""
    try:
        handle.close()
    except OSError:
        pass
    try:
        os.unlink(temporary)
    except OSError:
        pass


def _named(name):
    return (db.session.query(ScanRunner)
            .filter(ScanRunner.name == name, ScanRunner.deleted_at.is_(None))
            .order_by(ScanRunner.id).all())


def checked_scanners(names, option='--enable-scans'):
    """`names` (a comma-separated string or an iterable) as a tuple of scanner names in the spelling the application uses,
    without repeats. Raises `BootstrapError` for none at all (naming `option`) and for a name the application does not
    know."""
    from services.manual_scan_service import REPORT_KINDS_BY_SCANNER
    known = {scanner.lower(): scanner for scanner in REPORT_KINDS_BY_SCANNER}
    items = names.split(',') if isinstance(names, str) else list(names)
    picked, unknown = [], []
    for item in items:
        item = str(item).strip()
        if not item:
            continue
        canonical = known.get(item.lower())
        if canonical is None:
            unknown.append(re.sub(r'[^A-Za-z0-9 ._-]', '?', item)[:40])
        elif canonical not in picked:
            picked.append(canonical)
    if unknown:
        raise BootstrapError(MSG_UNKNOWN_SCANNER.format(names=', '.join(unknown), known=', '.join(REPORT_KINDS_BY_SCANNER)))
    if not picked:
        raise BootstrapError(MSG_NO_SCANNER.format(option=option))
    return tuple(picked)


def _stage_scans_on(scanners, actor):
    """Stage `MANUAL_SCAN_ENABLED=true` and `MANUAL_SCAN_SCANNERS` in the open transaction, with their audit row. Commits
    nothing: the caller's commit (the runner's) takes them, and a rollback takes them away."""
    from services.settings_service import SettingsService
    from utils.audit import log_action
    settings = SettingsService()
    wanted = ((SETTING_SCANS_ENABLED, 'true'), (SETTING_SCANNERS, ','.join(scanners)))
    changes = []
    for key, value in wanted:
        before = settings.get(key)
        settings.stage(key, value)
        changes.append(f"{key}: {'' if before is None else before} → {value}")
    log_action(AUDIT_SETTINGS_UPDATE, target_type='system_setting', session=db.session, commit=False, actor=actor,
               detail=f"Changed {len(changes)} setting(s) in scans: {'; '.join(changes)} "
                      f"(scan-runner create --enable-scans, runner creation)")


def _configured_scanners(value):
    """MANUAL_SCAN_SCANNERS as the application reads it (`ManualScanSettings.scanners`): comma-separated names, `Trivy`
    when there are none."""
    names = [part.strip() for part in str(value or '').split(',') if part.strip()]
    return tuple(names) or ('Trivy',)


def _stage_scans_added(scanners, actor, outcome):
    """Stage MANUAL_SCAN_SCANNERS with the names of `scanners` it lacks appended, with its audit row; stage nothing when
    it holds them all. Commits nothing (as `_stage_scans_on`). `outcome` receives what was added and the new list."""
    from services.settings_service import SettingsService
    from utils.audit import log_action
    settings = SettingsService()
    before = settings.get(SETTING_SCANNERS)
    current = _configured_scanners(before)
    known = {name.lower() for name in current}
    added = tuple(name for name in scanners if name.lower() not in known)
    if not added:
        return
    value = ','.join(current + added)
    settings.stage(SETTING_SCANNERS, value)
    outcome.update(added=added, now=current + added)
    log_action(AUDIT_SETTINGS_UPDATE, target_type='system_setting', session=db.session, commit=False, actor=actor,
               detail=f"Changed 1 setting(s) in scans: {SETTING_SCANNERS}: {'' if before is None else before} → "
                      f"{value} (scan-runner create --add-scans, runner creation)")


def ensure_runner(*, name, tags=(), token_file, actor=None, run_untagged=True, enable_scans=None, add_scans=None):
    """Make sure an instance runner called `name` exists and `token_file` holds its token. See the module docstring.

    `tags` and `run_untagged` (part 3.1: `False` for a runner that takes only tagged jobs, such as a Compose
    installation's DAST runner) are used when the runner is created, never applied to a runner that exists: a second
    run changes nothing, and a person's later change on the Runners page stays.

    `enable_scans` (scanner names, comma-separated or a list) switches scanning on, but only in the call that creates the
    runner (see "Switching scanning on" above); the names are checked in every call, before anything is written.
    `add_scans` appends names to the scanner list instead, under the same rule (see "Adding scanners" above); the two
    are not given together.

    Raises `registry.RunnerValidationError` for a name or tag the registry refuses (its fixed sentence) and
    `BootstrapError` for the cases above. Returns a `BootstrapResult`.
    """
    actor = actor or system_actor(ACTOR_NAME)
    name = registry.validate_name(name)
    tags = registry.validate_tags(tags)
    if enable_scans is not None and add_scans is not None:
        raise BootstrapError(MSG_BOTH_SCAN_OPTIONS)
    scanners = checked_scanners(enable_scans) if enable_scans is not None else ()
    additions = checked_scanners(add_scans, '--add-scans') if add_scans is not None else ()
    path = _checked_path(token_file)

    runners = _named(name)
    held = _held_token(path)
    holder = registry.resolve_runner_token(held) if held else None
    if holder is not None and any(runner.id == holder.id for runner in runners):
        return BootstrapResult(UNCHANGED, holder.id, name)
    if len(runners) > 1:
        raise BootstrapError(MSG_DUPLICATE_NAME)

    handle, temporary = _open_temporary(path)
    moved = False
    enabled = ()
    outcome = {}

    def stage():
        if scanners:
            _stage_scans_on(scanners, actor)
        else:
            _stage_scans_added(additions, actor, outcome)
    try:
        if runners:
            runner = runners[0]
            raw_token = registry.reset_token(runner, actor=actor)
            status = TOKEN_WRITTEN
        else:
            runner, raw_token = registry.create_runner(
                name=name, tags=tags, run_untagged=bool(run_untagged), actor=actor,
                before_commit=stage if scanners or additions else None)
            status = CREATED
            enabled = scanners
        runner_id = runner.id
        _install_token(handle, temporary, path, raw_token)
        moved = True
    finally:
        if not moved:
            _discard(handle, temporary)
    logger.info('[SCAN_RUNNER_BOOTSTRAP] runner %s (id %s): %s', name, runner_id, status)
    return BootstrapResult(status, runner_id, name, scans_enabled=enabled, scans_added=outcome.get('added', ()),
                           scanners_now=outcome.get('now', ()))
