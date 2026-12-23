"""File-level impact tracer: which repository source files does each test file execute?

Enabled by `IMPACT_MAP=1` (see `tests/conftest.py`, `pytest_configure`); without it this module is never imported by
the suite. It exists to feed an impact selector (internal plan, section 3): given the
files a change touched, run only the test files whose map entry contains one of them.

How it works
------------
* Python 3.13 `sys.monitoring`, event `PY_START`, on a tool id that is free in this process. The callback looks at the
  code object's `co_filename`; when the file is under the repository root (and not under `tests/`, `site-packages`,
  `.venv` ...) it is added to the set of the test file that is current, and the callback returns
  `sys.monitoring.DISABLE`, so that code object costs nothing more until the next test file.
* At each new test file `restart_events()` re-enables every disabled code object, so a function the next file calls
  fires again for that file. Code that runs once per process (module bodies, executed on first import) is attributed to
  the file being collected or run at that moment; a module imported by many files but never *called* by most of them is
  therefore a weaker signal than a function that is called. That is the accepted precision of a file-level map.
* Jinja compiles a template to a code object whose `co_filename` is the template path, so a rendered template shows
  up as a source file with no extra work.
* Monitoring is process wide: a background thread the app started during a test counts as that test file's dependency.
* Under pytest-xdist each worker writes `<out stem>.<run>.<worker>.json` next to the output file at session end, and
  the controller merges this run's partial files into `{source path: [test file, ...]}` (both relative to the
  repository root, `/`-separated), checks that every worker's file was there with the pairs the worker reported, and
  deletes them. Without xdist the single process does both.
* One recording per run (impact-race, 2026-10-24). The recording process (controller or single run) names the run
  (`<run>`), exports it as `IMPACT_MAP_RUN` and hands it to each worker in `workerinput`. A pytest started by a test
  of that run (tests/test_harness_setup_failure_cleanup.py runs one in a subprocess, with this environment) finds the
  variable set and no `workerinput` of the run, and records nothing: it used to merge, as a "single" run, every
  partial file the workers that had already finished had written, and delete them, so the controller's merge lost
  whole workers (full0826c: 14 workers wrote 64,634 pairs, 11,864 were merged, 286 of 1,118 test files).

Output: `impact_map.json` at the repository root, or the path in `IMPACT_MAP_OUT`.
"""
import glob
import json
import os
import secrets
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENV_FLAG = 'IMPACT_MAP'
ENV_OUT = 'IMPACT_MAP_OUT'
#: Set by the recording process to its run name; a pytest that starts with it set (and is no worker of that run) is
#: nested inside a recording run and records nothing.
ENV_RUN = 'IMPACT_MAP_RUN'
#: The `workerinput` key that carries the run name to an xdist worker; a worker without it records nothing.
WORKERINPUT_RUN = 'impact_run'
TOOL_NAME = 'impact'

#: Path fragments that are never repository source (tests are the dependents, not the dependencies).
_EXCLUDED_PARTS = ('/site-packages/', '/dist-packages/', '/.venv/', '/venv/', '/node_modules/', '/.git/', '/__pycache__/')


def enabled():
    return os.environ.get(ENV_FLAG) == '1'


def output_path():
    return Path(os.environ.get(ENV_OUT) or ROOT / 'impact_map.json')


class Tracer:
    """Records, per named test file, the repository files whose code started while that file was current."""

    def __init__(self, root=ROOT):
        self.root = str(Path(root).resolve())
        self._prefix = self.root + os.sep
        self._tests_prefix = self._prefix + 'tests' + os.sep
        self.current = None
        self.map = {}  # test file -> set of source files
        self._tool = None
        self._names = {}  # co_filename -> relative path, or None when not repository source

    def _relative(self, filename):
        try:
            return self._names[filename]
        except KeyError:
            pass
        rel = None
        if filename and not filename.startswith('<'):
            path = filename if os.path.isabs(filename) else os.path.abspath(filename)
            if (path.startswith(self._prefix) and not path.startswith(self._tests_prefix)
                    and not any(part in path for part in _EXCLUDED_PARTS)):
                rel = path[len(self._prefix):].replace(os.sep, '/')
        self._names[filename] = rel
        return rel

    def _on_start(self, code, instruction_offset):
        # sys.monitoring hands a callback's exception to the monitored code, so this must never raise: a failure
        # here would fail whatever unrelated test (or background thread) happened to start a function.
        try:
            current = self.current
            if current is not None:
                rel = self._relative(code.co_filename)
                if rel is not None:
                    self.map[current].add(rel)
        except Exception:
            pass
        return sys.monitoring.DISABLE

    def start(self):
        monitoring = sys.monitoring
        for tool in (3, 4, 2, 1):  # 0 is the debugger, 5 the optimizer; coverage and profiling take 1 and 2
            try:
                monitoring.use_tool_id(tool, TOOL_NAME)
            except ValueError:
                continue
            self._tool = tool
            break
        else:
            raise RuntimeError('impact tracer: no free sys.monitoring tool id')
        monitoring.register_callback(self._tool, monitoring.events.PY_START, self._on_start)
        monitoring.set_events(self._tool, monitoring.events.PY_START)

    def stop(self):
        if self._tool is None:
            return
        monitoring = sys.monitoring
        monitoring.set_events(self._tool, 0)
        monitoring.register_callback(self._tool, monitoring.events.PY_START, None)
        monitoring.free_tool_id(self._tool)
        self._tool = None
        self.current = None

    def enter(self, test_file, restart=True):
        """Make `test_file` (relative path) current. `restart` re-arms every disabled code object for it."""
        if test_file == self.current:
            return
        # The map entry exists before `current` is published: a callback on another thread reads `current` first.
        self.map.setdefault(test_file, set())
        self.current = test_file
        if restart and self._tool is not None:
            sys.monitoring.restart_events()

    def inverted(self):
        """`{source file: sorted test files}`."""
        out = {}
        for test_file, sources in self.map.items():
            for source in sources:
                out.setdefault(source, []).append(test_file)
        return {source: sorted(tests) for source, tests in sorted(out.items())}


def merge_maps(maps):
    """Union several `{source: [tests]}` dicts."""
    merged = {}
    for one in maps:
        for source, tests in one.items():
            merged.setdefault(source, set()).update(tests)
    return {source: sorted(tests) for source, tests in sorted(merged.items())}


def new_run_name():
    """A file-name-safe name for one recording run."""
    return f'{os.getpid()}x{secrets.token_hex(4)}'


def partial_path(out, worker, run):
    return out.with_name(f'{out.stem}.{run}.{worker}{out.suffix}')


def merge_partials(out, run):
    """Merge run `run`'s `<stem>.<run>.<worker>.json` files next to `out` into `out` and delete them.

    Returns `(merged map, {worker: pairs its file held})`. Partial files of another run (a stale one, or a nested
    pytest's) are neither read nor deleted.
    """
    prefix = f'{out.stem}.{run}.'
    parts = sorted(out.parent.glob(glob.escape(prefix) + '*' + glob.escape(out.suffix)))
    maps, read = [], {}
    for path in parts:
        data = json.loads(path.read_text())
        read[path.name[len(prefix):len(path.name) - len(out.suffix)]] = sum(len(tests) for tests in data.values())
        maps.append(data)
    merged = merge_maps(maps)
    tmp = out.with_name(out.name + '.tmp')
    tmp.write_text(json.dumps(merged, indent=1, sort_keys=True) + '\n')
    os.replace(tmp, out)
    for path in parts:
        path.unlink()
    return merged, read


def merge_lines(merged, read, reports):
    """The controller's report: one line per worker (pairs written, pairs its file held), then the merged totals.

    `reports` is `{worker: {'pairs': n or None, 'error': text or None}}` from the workers' `workerfinished`. A worker
    whose file is missing, holds a different number of pairs, or that reported an error or nothing at all makes the
    last line say INCOMPLETE and name it: `vm_wait.sh` does not promote such a map to `impact/current.json`.
    """
    lines, incomplete = [], []
    for worker in sorted(set(reports) | set(read)):
        report = reports.get(worker) or {'pairs': None, 'error': 'no workerfinished report'}
        wrote, held = report.get('pairs'), read.get(worker)
        line = f'impact map: {worker} wrote {wrote} pairs, its file held {held}'
        if report.get('error'):
            line += f"; ERROR {report['error']}"
        if report.get('error') or wrote is None or held != wrote:
            incomplete.append(worker)
        lines.append(line)
    test_files = {test for tests in merged.values() for test in tests}
    last = (f'impact map: merged {sum(len(tests) for tests in merged.values())} pairs, {len(test_files)} test files, '
            f'from {len(read)} partial file(s) of {len(reports)} worker report(s)')
    if incomplete:
        last += f"; INCOMPLETE: {', '.join(incomplete)}"
    lines.append(last)
    return lines


def _partials_present(out, run):
    prefix = f'{out.stem}.{run}.'
    return sorted(path.name[len(prefix):len(path.name) - len(out.suffix)]
                  for path in out.parent.glob(glob.escape(prefix) + '*' + glob.escape(out.suffix)))


def nested_note_path(out, run, pid=None):
    return out.with_name(f'{out.stem}.{run}.nested-{pid or os.getpid()}.txt')


class NestedRun:
    """In a pytest started inside a recording run: records nothing, and at its end notes which of the run's partial
    files were already written. Those are the files such a pytest used to merge and delete (impact-race); the
    controller prints the note (`nested_lines`)."""

    def __init__(self, run):
        self.run = run
        self.out = output_path()

    def pytest_sessionfinish(self, session):
        try:
            nested_note_path(self.out, self.run).write_text(' '.join(_partials_present(self.out, self.run)) + '\n')
        except Exception:  # a witness only: it must never fail the pytest it watches
            pass


def nested_lines(out, run):
    """The controller's lines for the notes `NestedRun` left in this run (deleted once read)."""
    lines = []
    for path in sorted(out.parent.glob(glob.escape(f'{out.stem}.{run}.nested-') + '*.txt')):
        try:
            present = path.read_text().split()
            path.unlink()
        except OSError:
            continue
        pid = path.name[len(f'{out.stem}.{run}.nested-'):-len('.txt')]
        lines.append(f'impact map: a pytest started inside this run (pid {pid}) recorded nothing; at its end '
                     f'{len(present)} worker partial file(s) were already written: {" ".join(present) or "-"}')
    return lines


def maybe_install(config):
    """Register the pytest plugin when `IMPACT_MAP=1`; return it, or None (nothing is imported or recorded)."""
    if not enabled():
        return None
    manager = getattr(config, 'pluginmanager', None)
    if manager is None:  # a test calling conftest.pytest_configure with a stand-in config: nothing to record into
        return None
    existing = manager.get_plugin('impact_tracer')
    if existing is not None:  # one tracer per process; a second configure must not start another
        return existing
    workerinput = getattr(config, 'workerinput', None)
    if workerinput is not None:
        if not workerinput.get(WORKERINPUT_RUN):  # a worker of a run that does not record (a nested xdist run)
            return None
    elif os.environ.get(ENV_RUN):  # a pytest started by a test of a recording run: that run records, not this one
        if manager.get_plugin('impact_tracer_nested') is None:
            manager.register(NestedRun(os.environ[ENV_RUN]), 'impact_tracer_nested')
        return None
    plugin = ImpactPlugin(config)
    manager.register(plugin, 'impact_tracer')
    return plugin


class ImpactPlugin:
    def __init__(self, config):
        self.out = output_path()
        workerinput = getattr(config, 'workerinput', None)
        if workerinput is not None:
            self.role, self.worker = 'worker', workerinput['workerid']
            self.run = workerinput[WORKERINPUT_RUN]
        else:
            if getattr(config.option, 'numprocesses', None) and getattr(config.option, 'dist', 'no') != 'no':
                self.role, self.worker = 'controller', None
            else:
                self.role, self.worker = 'single', 'main'
            # Exported before any worker or test subprocess starts: both inherit it (see maybe_install).
            self.run = new_run_name()
            os.environ[ENV_RUN] = self.run
        self.tracer = Tracer() if self.role != 'controller' else None
        self.reports = {}  # controller: worker id -> what its partial file got (pytest_testnodedown)
        if self.tracer is not None:
            self.tracer.start()

    def _file_of(self, path):
        try:
            return Path(path).resolve().relative_to(ROOT).as_posix()
        except ValueError:
            return str(path)

    # Collecting a test file imports it, and with it whatever it imports for the first time in this process.
    @pytest.hookimpl(tryfirst=True)
    def pytest_collectstart(self, collector):
        if self.tracer is not None and isinstance(collector, pytest.Module):
            self.tracer.enter(self._file_of(collector.path), restart=False)

    # tryfirst: the autouse module fixtures (schema reset, create_app) run in setup and belong to this file.
    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_setup(self, item):
        if self.tracer is not None:
            self.tracer.enter(self._file_of(item.path))

    # The controller hands its run name to every worker before the worker configures (xdist calls this hook, then
    # sends `workerinput`).
    @pytest.hookimpl(optionalhook=True)  # an xdist hook
    def pytest_configure_node(self, node):
        if self.role == 'controller':
            node.workerinput[WORKERINPUT_RUN] = self.run

    # HARNESS-TPL (2026-10-24): a worker whose partial file is missing used to vanish from the map without a word (an
    # exception here, on a worker, reaches no log). Each worker now reports what it wrote, or the error, with its
    # `workerfinished` event, and the controller prints one line per worker before it merges.
    @pytest.hookimpl(optionalhook=True)  # an xdist hook
    def pytest_testnodedown(self, node, error):
        if self.role == 'controller':
            report = (getattr(node, 'workeroutput', None) or {}).get('impact_partial')
            worker = (getattr(node, 'workerinput', None) or {}).get('workerid') or getattr(
                getattr(node, 'gateway', None), 'id', '?')
            self.reports[worker] = report or {'pairs': None, 'error': f'no report ({error})'}

    # A worker writes its partial file before `yield`, so before xdist sends `workerfinished`; the controller merges
    # after `yield`, after xdist's node teardown, when every worker's `workerfinished` has arrived. Nothing needs to
    # wait: a file that is missing then was deleted, and the merged line says INCOMPLETE.
    @pytest.hookimpl(wrapper=True)
    def pytest_sessionfinish(self, session):
        if self.role == 'controller':
            result = yield
            merged, read = merge_partials(self.out, self.run)
            writer = session.config.pluginmanager.get_plugin('terminalreporter')
            for line in nested_lines(self.out, self.run) + merge_lines(merged, read, self.reports):
                if writer is not None:
                    writer.write_line(line)
                else:
                    print(line, file=sys.stderr)
            return result
        self._write_partial(session)
        return (yield)

    def _write_partial(self, session):
        report = {'pairs': None, 'error': None}
        try:
            self.tracer.stop()
            data = self.tracer.inverted()
            partial_path(self.out, self.worker, self.run).write_text(json.dumps(data))
            report['pairs'] = sum(len(tests) for tests in data.values())
        except Exception as exc:
            import traceback
            report['error'] = ''.join(traceback.format_exception(exc))[-1500:]
            raise
        finally:
            workeroutput = getattr(session.config, 'workeroutput', None)
            if workeroutput is not None:
                workeroutput['impact_partial'] = report
        if self.role == 'single':
            merge_partials(self.out, self.run)
