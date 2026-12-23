"""The scanner data a runner keeps for itself (`scanner_data: cache`, design 7.1, RUNNER-01 part 2.4).

Standard library only. In `cache` mode the runner is the one writer of its `data_dir`: in the background, beside the
job requests, a component whose live generation is older than `DATA_REFRESH_HOURS` is refreshed with the runner's own
`trivy`, `grype` and `osv-scanner` binaries. The layout and the steps are the scanner database updater's
(`scanner_data_update.py`, loaded from next to the package; its `Volume`, `VolumeLock`, `promote`, `swap` and
`retention_plan` are used, not copied): a generation is built under `.stage/<run>/`, `.complete` lists its files and their
digests, one `rename` makes it `gen/<component>/<id>/`, and one atomic link replace points the component's link at it. A
refresh that fails, or is stopped, leaves the live generation and its link as they were.

    <data_dir>/osv            -> gen/osv/<id>              `osv-scalibr/<Ecosystem>/all.zip`
    <data_dir>/trivy/db       -> ../gen/trivy-db/<id>      `trivy.db`, `metadata.json`
    <data_dir>/trivy/java-db  -> ../gen/trivy-java-db/<id> `trivy-java.db`, `metadata.json`
    <data_dir>/grype          -> gen/grype/<id>            `<schema>/vulnerability.db` (Grype's own cache directory)

Who may write. The directory belongs to the agent's user and is not writable by anyone else (a directory another user may
write is refused before anything is built); every file and directory a generation holds is made `0644` / `0755`, so the
scanner user (65532) reads the data and cannot change it: a repository cannot alter the database of the next scan. Two
replicas sharing one volume: the updater's `flock` on `.lock/updater.lock` keeps one writer; the one that does not get
it takes the generation the other makes. The refresher keeps its own record in `.state/cache.json`, never in
`.state/status.json`: that file is the scanner data updater's, and while it exists the runner writes nothing and
announces `volume` instead of `cache` (a volume never has two writers).

When the dashboard says it is in intel feed mode, or says nothing, the refresher starts no process and sends no request:
the runner then takes its data from the feed's updater or from nowhere (plan 7.4 rule 4).

Which components. By default the cache keeps all of `COMPONENTS`. A runner that is meant to run only some scanners names
them (`data_scanners`, environment `SCAN_RUNNER_DATA_SCANNERS`; `components_for`) and the cache keeps only the components
those scanners read, in the order the scanners are named: nothing else is downloaded, refreshed, waited for, recorded,
pruned or announced. What is already on disk for a component out of scope stays there untouched, and is not read (a
scanner whose data is out of scope is not announced, and `resolve` finds nothing for its component).

When a scanner is announced (the rule `scanner_ready` states): only once every component it reads is in scope and has a complete live
generation. "Complete": the link points at a generation of that component, its `.complete` is readable and describes it,
every file it lists is there with the size it lists (a stat, not a digest: the digests were checked when the generation was
made), and the files the scanner opens are present and not empty.

A refresh stops within about a second of `should_stop()` turning true: the child process group gets SIGTERM, then SIGKILL
after `STOP_GRACE_SECONDS`, and the stage is deleted.

A refresh takes minutes (the first one downloads well over a gigabyte), so the agent runs it in a thread of its own, one at
a time, while it goes on asking for jobs (`loop.Agent._maintain`); `maintain` refuses to run twice at once. A scan may run
during a refresh. What it reads is safe: `resolve` turns a component's link into the concrete generation directory once,
when the job is planned, and the scan is bound to that directory, never to the link; a generation is never changed after
its single rename, the link switch is one atomic rename, and retention keeps the two newest generations and deletes none
younger than `MIN_GENERATION_AGE_HOURS`.

The download commands run as the agent's own user, in a session of their own (`start_new_session`). The executor's clean-up
after a job (the scanner user's processes, the steps' sessions and groups, the runner's re-parented orphans) is told about
them (`running_pids`, `spawn_lock`) and never signals or counts them.

What the runner announces of its data's age (part 4.3, `features.scanner_data_updated`): in `cache` mode the time in the
id of each complete live generation (`generation_dates`: a refresh makes a new generation, so that is when the data was
fetched); in `volume` mode what the scanner data updater recorded in `.state/status.json` (`updater_dates`: the time of
its last check of a component that ended `updated` or `unchanged`, else the time of the live generation it names; a
component it reports `disabled` or `nothing_to_do`, or no status file, gives nothing). `announced` turns either into the
wire form.
"""
import importlib.util
import json
import logging
import os
import shutil
import signal
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from . import protocol

log = logging.getLogger('runner_agent.datacache')

#: A component older than this is refreshed (design 7.1). A code constant, not a setting.
DATA_REFRESH_HOURS = 24
#: After a failed refresh of a component, the next attempt waits this long (the runner keeps taking jobs meanwhile).
FAILURE_RETRY_SECONDS = 30 * 60
#: One download command may run this long.
COMMAND_TIMEOUT_SECONDS = 2 * 3600
#: SIGTERM to SIGKILL, when a refresh is stopped.
STOP_GRACE_SECONDS = 5
POLL_SECONDS = 0.2
#: Older generations kept beside the live one, and how long after being replaced one may be deleted: a replica sharing the
#: volume may still be running a scan on it (the longest scan is bounded by the job timeout, 60 minutes by default).
KEEP_GENERATIONS = 2
MIN_GENERATION_AGE_HOURS = 6
STALE_STAGE_HOURS = 6
TAIL_BYTES = 2000

STATE_FILE = 'cache.json'
#: The scanner data updater's status file: its presence means the volume has another writer.
UPDATER_STATUS = os.path.join('.state', 'status.json')
#: Part 4.3: a status file larger than this is not read (the updater's is a few kilobytes).
UPDATER_STATUS_MAX_BYTES = 1024 * 1024
#: The updater's results after which a component's `checked_at` says the data is current; any other result but the two
#: below falls back to the time of the generation it names.
UPDATER_CURRENT_RESULTS = ('updated', 'unchanged')
#: The updater's results for a component it does not keep: nothing is announced for it.
UPDATER_SKIPPED_RESULTS = ('disabled', 'nothing_to_do')
PRIVATE_DIRECTORIES = ('.lock', '.state', '.stage', '.trash', '.cache')

COMPONENTS = ('osv', 'trivy-db', 'trivy-java-db', 'grype')
#: The binary that fills each component.
TOOLS = {'osv': 'osv-scanner', 'trivy-db': 'trivy', 'trivy-java-db': 'trivy', 'grype': 'grype'}
#: Which components a scanner reads (the scanners that keep no database are not here): the protocol's table
#: (`protocol.SCANNER_DATA_COMPONENTS`, the one the dashboard routes on, F9) limited to the scanners whose components
#: this cache keeps, so Dependency-Check (`depcheck`, only ever on a volume) is not here.
SCANNER_COMPONENTS = {scanner: components for scanner, components in protocol.SCANNER_DATA_COMPONENTS.items()
                      if set(components) <= set(COMPONENTS)}

def components_for(scanners):
    """The components the cache keeps for the scanners named (their spelling in `SCANNER_COMPONENTS`'s keys, or any
    scanner that keeps no database, which adds none), in the order the scanners are named, each once. The one place the
    scanner-to-component mapping is used (`SCANNER_COMPONENTS` is the one table)."""
    out = []
    for scanner in scanners:
        for component in SCANNER_COMPONENTS.get(scanner, ()):
            if component not in out:
                out.append(component)
    return tuple(out)


#: The sub-path of a job's `scanner-db` binding to the component it reads.
SUB_PATH_COMPONENTS = {'osv': 'osv', 'trivy/db': 'trivy-db', 'trivy/java-db': 'trivy-java-db', 'grype': 'grype'}
#: Files that must be there, and not empty, for a component's generation to hold data.
DATA_FILES = {'trivy-db': ('trivy.db', 'metadata.json'), 'trivy-java-db': ('trivy-java.db', 'metadata.json')}

#: The OSV ecosystems the cache holds, one probe file each (`PROBES`): `osv-scanner --download-offline-databases`
#: downloads the dump of an ecosystem it finds a package of, and there is no command that downloads them all. A
#: generation is made only when every one of these dumps arrived: a scan must not read a missing ecosystem as clean.
OSV_ECOSYSTEMS = ('Go', 'Maven', 'NuGet', 'Packagist', 'PyPI', 'RubyGems', 'crates.io', 'npm')
PROBES = {
    'package-lock.json': '{"name": "probe", "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": '
                         '{"": {"name": "probe", "version": "1.0.0"}, "node_modules/left-pad": {"version": "1.3.0"}}}\n',
    'requirements.txt': 'requests==2.32.0\n',
    'go.mod': 'module probe\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.1\n',
    'Cargo.lock': 'version = 3\n\n[[package]]\nname = "libc"\nversion = "0.2.150"\n'
                  'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
    'Gemfile.lock': 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n\n'
                    'DEPENDENCIES\n  rack\n',
    'composer.lock': '{"packages": [{"name": "monolog/monolog", "version": "3.0.0"}], "packages-dev": []}\n',
    'packages.lock.json': '{"version": 1, "dependencies": {"net8.0": {"Newtonsoft.Json": {"type": "Direct", '
                          '"requested": "[13.0.1, )", "resolved": "13.0.1"}}}}\n',
    'gradle.lockfile': 'com.google.guava:guava:32.0.0-jre=compileClasspath\n',
}

#: What a download command sees of the runner's environment: nothing else. The two Trivy mirror variables and Grype's
#: update address are how an installation behind a mirror tells its own runner where to download from.
PASSED_ENVIRONMENT = ('PATH', 'LANG', 'LC_ALL', 'TZ', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy',
                      'https_proxy', 'no_proxy', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE',
                      'TRIVY_DB_REPOSITORY', 'TRIVY_JAVA_DB_REPOSITORY', 'GRYPE_DB_UPDATE_URL', 'GRYPE_DB_CA_CERT')


def _parse_time(text):
    """`2026-12-20T08:00:00Z` (the updater's `checked_at`, the wire's `DATA_TIME_FORMAT`) as an aware UTC datetime;
    None for anything else."""
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, protocol.DATA_TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _generation_time(generation):
    """The time in a generation id (`20261220T080000Z-<label>`); None when it is not one."""
    if not isinstance(generation, str):
        return None
    try:
        return _updater().generation_time(generation)
    except (TypeError, ValueError, KeyError):
        return None


def updater_dates(data_dir):
    """`{component: aware datetime}` from the scanner data updater's `.state/status.json` under `data_dir` (part 4.3,
    an in-process runner in `volume` mode); `{}` when there is no such file or it cannot be read."""
    return updater_status_dates(os.path.join(data_dir, UPDATER_STATUS))


def updater_status_dates(path):
    """`updater_dates` from the status file at `path` (a Kubernetes runner mounts only the volume's `.state`). Read
    only: nothing is written. Never raises for a missing, oversized, linked or malformed file: `{}`."""
    try:
        if os.path.islink(path) or os.path.getsize(path) > UPDATER_STATUS_MAX_BYTES:
            return {}
        with open(path, encoding='utf-8') as handle:
            status = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return {}
    components = status.get('components') if isinstance(status, dict) else None
    if not isinstance(components, dict):
        return {}
    dates = {}
    for component in protocol.DATA_COMPONENTS:
        entry = components.get(component)
        if not isinstance(entry, dict) or entry.get('result') in UPDATER_SKIPPED_RESULTS:
            continue
        moment = None
        if entry.get('result') in UPDATER_CURRENT_RESULTS and not entry.get('drift'):
            moment = _parse_time(entry.get('checked_at'))
        if moment is None:
            moment = _generation_time(entry.get('generation'))
        if moment is not None:
            dates[component] = moment
    return dates


def announced(dates):
    """`features.scanner_data_updated`: `{component: 'YYYY-MM-DDTHH:MM:SSZ'}` for the known components, in UTC."""
    out = {}
    for component in protocol.DATA_COMPONENTS:
        moment = dates.get(component)
        if isinstance(moment, datetime):
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            out[component] = moment.astimezone(timezone.utc).strftime(protocol.DATA_TIME_FORMAT)
    return out


class Stopped(Exception):
    """A refresh was stopped (the agent is stopping); nothing is kept."""


class Failed(Exception):
    """One component's refresh failed; the message is a short fixed sentence for the log."""


_UPDATER = None


def _updater():
    """`scanner_data_update.py`, loaded by path from next to this package (as `runner.py` loads it)."""
    global _UPDATER
    if _UPDATER is None:
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scanner_data_update.py')
        spec = importlib.util.spec_from_file_location('scanner_data_update', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _UPDATER = module
    return _UPDATER


def _normalize(tree):
    """Every directory `0755` and every file `0644`, whatever umask the download ran under: the scanner user reads, and
    only the agent's user writes."""
    for current, names, files in os.walk(tree):
        for name in names:
            path = os.path.join(current, name)
            if not os.path.islink(path):
                os.chmod(path, 0o755)
        for name in files:
            path = os.path.join(current, name)
            if not os.path.islink(path):
                os.chmod(path, 0o644)
    os.chmod(tree, 0o755)


def _has_data(component, directory):
    """Whether `directory` (a generation of `component`) holds what the scanner opens, each file above zero bytes."""
    def filled(path):
        try:
            return os.path.isfile(path) and not os.path.islink(path) and os.path.getsize(path) > 0
        except OSError:
            return False
    if component in DATA_FILES:
        return all(filled(os.path.join(directory, name)) for name in DATA_FILES[component])
    if component == 'osv':
        return all(filled(os.path.join(directory, 'osv-scalibr', ecosystem, 'all.zip')) for ecosystem in OSV_ECOSYSTEMS)
    if component == 'grype':
        try:
            schemas = [name for name in os.listdir(directory) if name.isdigit()]
        except OSError:
            return False
        return any(filled(os.path.join(directory, name, 'vulnerability.db')) for name in schemas)
    return False


class DataCache:
    """The runner's own scanner data under `data_dir`. Thread-safe only in the sense the agent needs: one thread calls
    `maintain`, any may call the read-only questions."""

    def __init__(self, data_dir, *, environ=None, now=None, monotonic=time.monotonic, components=None):
        self.data_dir = os.path.abspath(data_dir)
        #: The components this cache keeps; None is all of `COMPONENTS` (today's behaviour). An empty tuple is a runner
        #: for scanners that keep no database: nothing is downloaded. An unknown name is a programming error here.
        if components is None:
            self.components = COMPONENTS
        else:
            self.components = tuple(dict.fromkeys(components))
            if any(component not in COMPONENTS for component in self.components):
                raise ValueError('components must be a choice of ' + ', '.join(COMPONENTS))
        self.environ = dict(os.environ if environ is None else environ)
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._monotonic = monotonic
        self._failed_at = {}
        #: One refresh at a time in this process (the agent also runs one thread; this is the guard behind it).
        self._running = threading.Lock()
        #: Held while a download command is started and entered in `_commands`, and by whoever lists processes to tell
        #: the job's from these: a command is never started in the middle of such a listing.
        # Re-entrant: the executor holds it across its process listing and calls `running_pids` inside.
        self.spawn_lock = threading.RLock()
        self._commands = {}
        self._settings = SimpleNamespace(keep_generations=KEEP_GENERATIONS,
                                         min_generation_age_hours=MIN_GENERATION_AGE_HOURS,
                                         stale_stage_hours=STALE_STAGE_HOURS)

    # -- what is there ---------------------------------------------------------------------------------------------------

    def external_writer(self):
        """True while the scanner data updater's status file is in `data_dir`: the volume has its own writer."""
        return os.path.lexists(os.path.join(self.data_dir, UPDATER_STATUS))

    def _live(self, component):
        """(volume, current generation id or None, its `.complete`); `(volume, None, None)` for anything unusable."""
        sdu = _updater()
        volume = sdu.Volume(self.data_dir)
        try:
            current = volume.current(component)
            if current is None:
                return volume, None, None
            return volume, current, volume.read_complete(component, current)
        except (sdu.StepFailed, OSError, ValueError):
            return volume, None, None

    def resolve(self, component):
        """The concrete directory of `component`'s live generation (`<data_dir>/gen/<component>/<id>`) when that generation
        is complete, else None. The link is read once: a scan bound to the returned directory reads that generation even if
        a refresh switches the link a moment later. A component out of scope has none: its data is not kept up to date, so it
        is not read."""
        if component not in self.components:
            return None
        volume, current, complete = self._live(component)
        if current is None or complete is None:
            return None
        generation = volume.generation_path(component, current)
        for relative, meta in complete['files'].items():
            path = os.path.join(generation, relative)
            try:
                if os.path.islink(path) or not isinstance(meta, dict) or os.path.getsize(path) != meta.get('size'):
                    return None
            except OSError:
                return None
        return generation if _has_data(component, generation) else None

    def component_ready(self, component):
        """A complete live generation of `component` (the module's docstring says what complete is)."""
        return self.resolve(component) is not None

    def generation_dates(self):
        """`{component: aware datetime}` of the components with a complete live generation: the time in its id, when it
        was made (part 4.3, `cache` mode)."""
        dates = {}
        for component in self.components:
            directory = self.resolve(component)
            moment = _generation_time(os.path.basename(directory)) if directory else None
            if moment is not None:
                dates[component] = moment
        return dates

    def running_pids(self):
        """The process ids of the download commands running now (each is the leader of its own session and group)."""
        with self.spawn_lock:
            return set(self._commands)

    def scanner_ready(self, scanner):
        """May a cache runner announce `scanner`? Only once every component it reads is complete (design 7.1, the rule of
        part 2.4); a scanner that keeps no database is always ready. A scanner that reads a component out of scope is never
        ready: nothing keeps that data up to date."""
        return all(self.component_ready(component) for component in SCANNER_COMPONENTS.get(scanner, ()))

    def _due(self, component):
        volume, current, complete = self._live(component)
        if current is None or complete is None or not self.component_ready(component):
            return True
        try:
            age = self._now() - _updater().generation_time(current)
        except (ValueError, KeyError):
            return True
        return age >= timedelta(hours=DATA_REFRESH_HOURS)

    def _tool(self, component):
        return shutil.which(TOOLS[component], path=self.environ.get('PATH', os.defpath))

    def _backing_off(self, component):
        failed = self._failed_at.get(component)
        return failed is not None and self._monotonic() - failed < FAILURE_RETRY_SECONDS

    # -- the refresh -----------------------------------------------------------------------------------------------------

    def maintain(self, feed_mode, should_stop):
        """Refresh what is older than `DATA_REFRESH_HOURS`, if this runner may. Returns `{component: result}` for the
        components it worked on (`updated`, `failed`, `stopped`); `{}` when it did nothing.

        Nothing is started, and nothing is requested, unless `feed_mode is False`: True means the installation is in feed
        mode, None that the dashboard has not said (read as on, the strict side). Nor while the updater's status file is
        there, nor while another process holds the lock."""
        due = self.due_components(feed_mode)
        if not due or not self._running.acquire(blocking=False):
            return {}
        try:
            return self._refresh(due, should_stop)
        finally:
            self._running.release()

    def due_components(self, feed_mode):
        """What `maintain` would refresh now (a few stats; nothing is started): `[]` unless `feed_mode is False`, while the
        updater's status file is there, and for a component with no binary, one backing off after a failure, or one not
        yet due."""
        if feed_mode is not False or self.external_writer():
            return []
        return [component for component in self.components
                if self._tool(component) and not self._backing_off(component) and self._due(component)]

    def refreshing(self):
        return self._running.locked()

    def _private(self):
        """The directory is the agent's, and nobody else may write it (else a scanner could change the next scan's data)."""
        try:
            info = os.stat(self.data_dir)
        except OSError:
            return False
        return info.st_uid == os.geteuid() and not info.st_mode & 0o022

    def _refresh(self, due, should_stop):
        sdu = _updater()
        if not self._private():
            log.warning('The data directory is missing, not owned by the runner\'s user or writable by others: the '
                        'scanner data is not refreshed.')
            return {}
        volume = sdu.Volume(self.data_dir)
        try:
            volume.check()
        except sdu.Refused as exc:
            log.warning('The scanner data directory cannot be written, so it is not refreshed (%s).', exc)
            return {}
        for name in PRIVATE_DIRECTORIES:
            os.chmod(volume.path(name), 0o700)
        os.chmod(volume.path('gen'), 0o755)
        run_id = sdu._new_run_id()
        lock = sdu.VolumeLock(volume, run_id)
        if not lock.acquire():
            log.info('Another process holds the scanner data lock; this runner refreshes nothing now.')
            return {}
        stage = volume.path('.stage', run_id)
        results = {}
        try:
            if self.external_writer():
                return {}
            sdu.housekeeping(volume, self._settings, run_id, sdu._now())
            os.makedirs(stage, mode=0o700)
            for component in due:
                if should_stop():
                    results[component] = 'stopped'
                    break
                if not self._due(component):
                    continue                    # another replica made it fresh while this one waited for the lock
                results[component] = self._one(volume, run_id, stage, component, should_stop)
                if results[component] == 'stopped':
                    break
            self._retention(volume, run_id)
            self._record(volume, results)
        finally:
            if os.path.isdir(stage):
                try:
                    volume.discard(stage, run_id)
                except OSError:
                    shutil.rmtree(stage, ignore_errors=True)
            lock.release()
        return results

    def _one(self, volume, run_id, stage, component, should_stop):
        sdu = _updater()
        directory = os.path.join(stage, component)
        work = os.path.join(stage, component + '.work')
        os.makedirs(work, mode=0o700)
        started = self._monotonic()
        try:
            try:
                self._build(component, work, directory, should_stop)
                _normalize(directory)
                generation = volume.promote(component, directory, 'cache',
                                            {'tool': TOOLS[component], 'origin': 'runner-cache'})
                # Readable by the scan's user whatever the umask was, writable by nobody else.
                os.chmod(volume.path('gen', component), 0o755)
                os.chmod(os.path.join(volume.generation_path(component, generation), '.complete'), 0o644)
                volume.swap(component, generation, run_id)
                if '/' in sdu.LINKS[component]:
                    os.chmod(volume.path(os.path.dirname(sdu.LINKS[component])), 0o755)
            except Stopped:
                log.info('%s: the refresh was stopped; the live generation stays.', component)
                return 'stopped'
            except (Failed, sdu.StepFailed, OSError) as exc:
                self._failed_at[component] = self._monotonic()
                log.warning('%s: the refresh failed (%s); the live generation stays. Trying again in %d minutes.',
                            component, sdu.scrub(str(exc))[:300], FAILURE_RETRY_SECONDS // 60)
                return 'failed'
        finally:
            shutil.rmtree(work, ignore_errors=True)
        self._failed_at.pop(component, None)
        log.info('%s: refreshed in %d seconds (generation %s).', component, int(self._monotonic() - started), generation)
        return 'updated'

    # -- the builders ----------------------------------------------------------------------------------------------------

    def _build(self, component, work, directory, should_stop):
        if component in ('trivy-db', 'trivy-java-db'):
            self._build_trivy(component, work, directory, should_stop)
        elif component == 'grype':
            self._build_grype(work, directory, should_stop)
        else:
            self._build_osv(work, directory, should_stop)
        if not _has_data(component, directory):
            raise Failed('the download left no usable data')

    def _build_trivy(self, component, work, directory, should_stop):
        cache = os.path.join(work, 'trivy-cache')
        os.makedirs(cache)
        java = component == 'trivy-java-db'
        self._run([self._tool(component), 'image', '--download-java-db-only' if java else '--download-db-only',
                   '--cache-dir', cache, '--quiet', '--skip-version-check', '--disable-telemetry'],
                  work, {}, should_stop)
        produced = os.path.join(cache, 'java-db' if java else 'db')
        if not os.path.isdir(produced) or os.path.islink(produced):
            raise Failed('Trivy wrote no database directory')
        os.rename(produced, directory)

    def _build_grype(self, work, directory, should_stop):
        os.makedirs(directory)
        env = {'GRYPE_DB_CACHE_DIR': directory, 'GRYPE_DB_AUTO_UPDATE': 'false', 'GRYPE_CHECK_FOR_APP_UPDATE': 'false'}
        binary = self._tool('grype')
        self._run([binary, 'db', 'update'], work, env, should_stop)
        self._run([binary, 'db', 'status'], work, env, should_stop)       # Grype's own check of what it just wrote

    def _build_osv(self, work, directory, should_stop):
        os.makedirs(directory)
        probe = os.path.join(work, 'probe')
        os.makedirs(probe)
        for name, content in PROBES.items():
            with open(os.path.join(probe, name), 'w', encoding='utf-8') as out:
                out.write(content)
        env = {'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': directory}
        # 1 is OSV-Scanner's "vulnerabilities found" code: the probe lists real packages, and the downloaded dumps are
        # what is checked.
        self._run([self._tool('osv'), '--offline-vulnerabilities', '--download-offline-databases', '--format', 'table',
                   '-r', probe], work, env, should_stop, ok=(0, 1))

    # -- running a download command --------------------------------------------------------------------------------------

    def _environment(self, work, extra):
        env = {name: self.environ[name] for name in PASSED_ENVIRONMENT if name in self.environ}
        env.update({'HOME': work, 'TMPDIR': work, 'LANG': env.get('LANG', 'C.UTF-8')})
        env.update(extra)
        return env

    def _run(self, argv, work, extra_env, should_stop, ok=(0,)):
        """Run one command in its own process group, wait for it in steps of `POLL_SECONDS`, and stop it (SIGTERM, then
        SIGKILL) the moment `should_stop()` says so. Raises Stopped, or Failed with a fixed sentence and the scrubbed tail
        of its output."""
        log_path = os.path.join(work, '.command.log')
        try:
            with open(log_path, 'wb') as out, self.spawn_lock:
                process = subprocess.Popen(argv, env=self._environment(work, extra_env), cwd=work, stdin=subprocess.DEVNULL,
                                           stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
                self._commands[process.pid] = process
        except OSError as exc:
            raise Failed(f'{os.path.basename(argv[0])} could not be started ({exc.strerror or type(exc).__name__})') from None
        try:
            self._wait_for(process, argv, log_path, should_stop, ok)
        finally:
            with self.spawn_lock:
                self._commands.pop(process.pid, None)

    def _wait_for(self, process, argv, log_path, should_stop, ok):
        deadline = self._monotonic() + COMMAND_TIMEOUT_SECONDS
        while True:
            try:
                code = process.wait(timeout=POLL_SECONDS)
                break
            except subprocess.TimeoutExpired:
                pass
            if should_stop():
                self._terminate(process)
                raise Stopped()
            if self._monotonic() > deadline:
                self._terminate(process)
                raise Failed(f'{os.path.basename(argv[0])} ran longer than {COMMAND_TIMEOUT_SECONDS // 60} minutes')
        if code not in ok:
            raise Failed(f'{os.path.basename(argv[0])} exited with {code}: {self._tail(log_path)}')

    @staticmethod
    def _tail(path):
        try:
            with open(path, 'rb') as handle:
                handle.seek(0, os.SEEK_END)
                handle.seek(max(0, handle.tell() - TAIL_BYTES))
                text = handle.read().decode('utf-8', errors='replace')
        except OSError:
            return ''
        return ' '.join(text.split())[-TAIL_BYTES:]

    @staticmethod
    def _terminate(process):
        for signum, wait in ((signal.SIGTERM, STOP_GRACE_SECONDS), (signal.SIGKILL, STOP_GRACE_SECONDS)):
            try:
                os.killpg(process.pid, signum)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                process.wait(timeout=wait)
                return
            except subprocess.TimeoutExpired:
                continue

    # -- upkeep ----------------------------------------------------------------------------------------------------------

    def _retention(self, volume, run_id):
        sdu = _updater()
        now = sdu._now()
        for component in self.components:
            for generation, _current, deletable in sdu.retention_plan(volume, component, self._settings, now):
                if deletable:
                    volume.discard(volume.generation_path(component, generation), run_id)
                    log.info('%s: removed the old generation %s.', component, generation)

    def _record(self, volume, results):
        """`.state/cache.json`: the last result per component. Never `.state/status.json` (the updater's marker)."""
        sdu = _updater()
        path = volume.path('.state', STATE_FILE)
        try:
            with open(path, encoding='utf-8') as handle:
                state = json.load(handle)
            if not isinstance(state, dict) or not isinstance(state.get('components'), dict):
                raise ValueError
        except (OSError, ValueError):
            state = {'schema': 1, 'components': {}}
        stamp = sdu._now().strftime('%Y-%m-%dT%H:%M:%SZ')
        for component, result in results.items():
            state['components'][component] = {'result': result, 'at': stamp,
                                              'generation': self._current(volume, component)}
        try:
            sdu._write_atomic(path, (json.dumps(state, indent=1, sort_keys=True) + '\n').encode())
        except OSError:
            log.warning('The scanner data record could not be written.')

    @staticmethod
    def _current(volume, component):
        try:
            return volume.current(component)
        except Exception:                      # noqa: BLE001 -- a record is never worth a failed refresh
            return None
