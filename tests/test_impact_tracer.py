"""Self-test of tests/impact_tracer.py on a tiny in-process map: no full run, no application."""
import importlib.util
import json
import os
import sys
import textwrap
from types import SimpleNamespace

import pytest

from tests import impact_tracer
from tests.impact_tracer import Tracer


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repo(tmp_path):
    root = tmp_path.resolve() / 'repo'
    (root / 'services').mkdir(parents=True)
    (root / 'templates').mkdir()
    (root / 'tests').mkdir()
    (root / 'services' / 'fake_service.py').write_text(textwrap.dedent('''
        def used():
            return 1

        def unused():
            return 2
    '''))
    (root / 'tests' / 'helper.py').write_text('def helper():\n    return 3\n')
    (root / 'templates' / 'page.html').write_text('<p>{{ value }}</p>')
    return root


@pytest.fixture
def tracer(repo):
    tracer = Tracer(root=repo)
    tracer.start()
    yield tracer
    tracer.stop()


def test_a_function_that_ran_is_mapped_to_the_current_test_file(repo, tracer):
    module = _load(repo / 'services' / 'fake_service.py', 'fake_service_a')
    tracer.enter('tests/test_a.py')
    module.used()
    tracer.stop()
    assert tracer.inverted() == {'services/fake_service.py': ['tests/test_a.py']}


def test_each_test_file_gets_its_own_entry_after_the_event_is_disabled(repo, tracer):
    module = _load(repo / 'services' / 'fake_service.py', 'fake_service_b')
    tracer.enter('tests/test_one.py')
    module.used()
    module.used()  # disabled after the first hit: still one entry
    tracer.enter('tests/test_two.py')  # re-arms the code object
    module.used()
    tracer.stop()
    assert tracer.inverted() == {'services/fake_service.py': ['tests/test_one.py', 'tests/test_two.py']}


def test_nothing_is_recorded_outside_a_test_file_or_for_tests_and_library_code(repo, tracer):
    module = _load(repo / 'services' / 'fake_service.py', 'fake_service_c')
    helper = _load(repo / 'tests' / 'helper.py', 'fake_helper_c')
    module.used()  # no current test file yet
    tracer.enter('tests/test_c.py')
    helper.helper()  # under tests/
    json.dumps({})  # standard library, outside the root
    tracer.stop()
    assert tracer.inverted() == {}


def test_a_rendered_template_is_mapped_by_its_template_path(repo, tracer):
    jinja2 = pytest.importorskip('jinja2')
    environment = jinja2.Environment(loader=jinja2.FileSystemLoader(str(repo / 'templates')))
    tracer.enter('tests/test_t.py')
    assert environment.get_template('page.html').render(value='x') == '<p>x</p>'
    tracer.stop()
    assert tracer.inverted() == {'templates/page.html': ['tests/test_t.py']}


def test_unset_flag_installs_nothing(monkeypatch):
    monkeypatch.delenv('IMPACT_MAP', raising=False)
    before = [sys.monitoring.get_tool(tool) for tool in range(6)]
    assert impact_tracer.enabled() is False
    assert impact_tracer.maybe_install(config=None) is None  # would raise on `config.pluginmanager` if it tried
    assert [sys.monitoring.get_tool(tool) for tool in range(6)] == before


def test_partial_maps_are_merged_and_removed(tmp_path):
    out = tmp_path / 'impact_map.json'
    impact_tracer.partial_path(out, 'gw0', 'r1').write_text(
        json.dumps({'app.py': ['tests/test_a.py'], 'x.py': ['tests/test_a.py']}))
    impact_tracer.partial_path(out, 'gw1', 'r1').write_text(json.dumps({'app.py': ['tests/test_b.py']}))
    merged, read = impact_tracer.merge_partials(out, 'r1')
    assert merged == {'app.py': ['tests/test_a.py', 'tests/test_b.py'], 'x.py': ['tests/test_a.py']}
    assert read == {'gw0': 2, 'gw1': 1}
    assert json.loads(out.read_text()) == merged
    assert [path.name for path in tmp_path.iterdir()] == ['impact_map.json']


def test_a_merge_reads_and_deletes_only_its_own_runs_partial_files(tmp_path):
    out = tmp_path / 'impact_map.json'
    mine = impact_tracer.partial_path(out, 'gw0', 'r1')
    mine.write_text(json.dumps({'app.py': ['tests/test_a.py']}))
    other = impact_tracer.partial_path(out, 'main', 'r2')
    other.write_text(json.dumps({'x.py': ['tests/harness_demos/next_module_resets.py']}))
    merged, read = impact_tracer.merge_partials(out, 'r2')
    assert merged == {'x.py': ['tests/harness_demos/next_module_resets.py']} and read == {'main': 1}
    assert mine.exists() and not other.exists()  # run r1's worker file is still there for r1's controller
    merged, read = impact_tracer.merge_partials(out, 'r1')
    assert merged == {'app.py': ['tests/test_a.py']} and read == {'gw0': 1}


class _Manager:
    """A plugin manager with nothing installed; `register` records what a configure installed."""

    def __init__(self, writer=None):
        self.registered = []
        self.writer = writer

    def get_plugin(self, name):
        if name == 'terminalreporter':
            return self.writer
        return dict(self.registered).get(name)

    def register(self, plugin, name):
        self.registered.append((name, plugin))


class _Writer:
    def __init__(self):
        self.lines = []

    def write_line(self, line):
        self.lines.append(line)


def _config(manager, workerinput=None, numprocesses=None, dist='no'):
    config = SimpleNamespace(pluginmanager=manager, option=SimpleNamespace(numprocesses=numprocesses, dist=dist))
    if workerinput is not None:
        config.workerinput = workerinput
        config.workeroutput = {}
    return config


def test_a_pytest_started_inside_a_recording_run_records_nothing(monkeypatch):
    """impact-race (full0826c): tests/test_harness_setup_failure_cleanup.py starts pytest in a subprocess with the run's
    environment. As a "single" run it merged, and deleted, every partial file the workers that had already finished
    had written; the controller then merged the rest (14 workers wrote 64,634 pairs, 11,864 were merged)."""
    monkeypatch.setenv('IMPACT_MAP', '1')
    monkeypatch.setenv(impact_tracer.ENV_RUN, 'outer')
    manager = _Manager()
    assert impact_tracer.maybe_install(_config(manager)) is None
    assert impact_tracer.maybe_install(_config(manager, numprocesses=2, dist='loadfile')) is None
    # Only the witness (NestedRun), once: no tracer, no partial file, no merge.
    assert [(name, type(plugin)) for name, plugin in manager.registered] == [
        ('impact_tracer_nested', impact_tracer.NestedRun)]
    assert manager.registered[0][1].run == 'outer'


def test_a_nested_pytest_leaves_the_partial_files_and_notes_which_were_written(monkeypatch, tmp_path):
    out = tmp_path / 'impact_map.json'
    monkeypatch.setenv(impact_tracer.ENV_OUT, str(out))
    for worker in ('gw0', 'gw1'):
        impact_tracer.partial_path(out, worker, 'outer').write_text(json.dumps({'app.py': [f'tests/test_{worker}.py']}))
    impact_tracer.NestedRun('outer').pytest_sessionfinish(session=None)
    assert impact_tracer.partial_path(out, 'gw0', 'outer').exists()
    assert impact_tracer.partial_path(out, 'gw1', 'outer').exists()
    assert not out.exists()  # it writes no map
    lines = impact_tracer.nested_lines(out, 'outer')
    assert lines == [f'impact map: a pytest started inside this run (pid {os.getpid()}) recorded nothing; at its end '
                     '2 worker partial file(s) were already written: gw0 gw1']
    assert not impact_tracer.nested_note_path(out, 'outer').exists()
    merged, read = impact_tracer.merge_partials(out, 'outer')
    assert read == {'gw0': 1, 'gw1': 1}


def test_a_worker_without_the_run_name_records_nothing(monkeypatch):
    # The workers of a nested xdist run: their controller recorded nothing and handed them no run name.
    monkeypatch.setenv('IMPACT_MAP', '1')
    monkeypatch.setenv(impact_tracer.ENV_RUN, 'outer')
    manager = _Manager()
    assert impact_tracer.maybe_install(_config(manager, workerinput={'workerid': 'gw0'})) is None
    assert manager.registered == []


def test_the_controller_names_the_run_exports_it_and_hands_it_to_each_worker(monkeypatch, tmp_path):
    monkeypatch.setenv('IMPACT_MAP', '1')
    monkeypatch.setenv(impact_tracer.ENV_OUT, str(tmp_path / 'impact_map.json'))
    monkeypatch.delenv(impact_tracer.ENV_RUN, raising=False)  # restored by monkeypatch, whatever the plugin sets
    manager = _Manager()
    plugin = impact_tracer.maybe_install(_config(manager, numprocesses=2, dist='loadfile'))
    assert manager.registered == [('impact_tracer', plugin)]
    assert plugin.role == 'controller' and plugin.tracer is None
    assert plugin.run and os.environ[impact_tracer.ENV_RUN] == plugin.run
    node = SimpleNamespace(workerinput={'workerid': 'gw3'})
    plugin.pytest_configure_node(node)
    assert node.workerinput == {'workerid': 'gw3', impact_tracer.WORKERINPUT_RUN: plugin.run}
    # A test of this run that starts pytest again: the exported name makes that pytest record nothing.
    assert impact_tracer.maybe_install(_config(_Manager())) is None


def _finish(plugin, session):
    """Drive the `pytest_sessionfinish` wrapper the way pluggy does: up to `yield`, then past it."""
    hook = plugin.pytest_sessionfinish(session)
    next(hook)
    with pytest.raises(StopIteration):
        hook.send(None)


def _node(worker, report):
    return SimpleNamespace(workerinput={'workerid': worker}, workeroutput={'impact_partial': report})


def test_the_controller_merges_every_worker_and_says_so(monkeypatch, tmp_path):
    out = tmp_path / 'impact_map.json'
    monkeypatch.setenv('IMPACT_MAP', '1')
    monkeypatch.setenv(impact_tracer.ENV_OUT, str(out))
    monkeypatch.delenv(impact_tracer.ENV_RUN, raising=False)
    writer = _Writer()
    plugin = impact_tracer.maybe_install(_config(_Manager(writer), numprocesses=2, dist='loadfile'))
    impact_tracer.partial_path(out, 'gw0', plugin.run).write_text(json.dumps({'app.py': ['tests/test_a.py']}))
    impact_tracer.partial_path(out, 'gw1', plugin.run).write_text(
        json.dumps({'app.py': ['tests/test_b.py'], 'x.py': ['tests/test_b.py']}))
    impact_tracer.partial_path(out, 'gw0', 'stale').write_text(json.dumps({'old.py': ['tests/test_old.py']}))
    plugin.pytest_testnodedown(_node('gw0', {'pairs': 1, 'error': None}), None)
    plugin.pytest_testnodedown(_node('gw1', {'pairs': 2, 'error': None}), None)
    _finish(plugin, SimpleNamespace(config=SimpleNamespace(pluginmanager=_Manager(writer))))
    assert json.loads(out.read_text()) == {'app.py': ['tests/test_a.py', 'tests/test_b.py'], 'x.py': ['tests/test_b.py']}
    assert writer.lines == [
        'impact map: gw0 wrote 1 pairs, its file held 1',
        'impact map: gw1 wrote 2 pairs, its file held 2',
        'impact map: merged 3 pairs, 2 test files, from 2 partial file(s) of 2 worker report(s)',
    ]
    assert sorted(path.name for path in tmp_path.iterdir()) == ['impact_map.json', 'impact_map.stale.gw0.json']


def test_a_missing_short_or_failed_partial_makes_the_merge_incomplete():
    reports = {
        'gw0': {'pairs': 2, 'error': None},     # complete
        'gw1': {'pairs': 3, 'error': None},     # its file was deleted before the merge
        'gw2': {'pairs': 4, 'error': None},     # its file held fewer pairs than it wrote
        'gw3': {'pairs': None, 'error': 'OSError: disk full'},
    }
    read = {'gw0': 2, 'gw2': 1, 'gw4': 1}       # gw4 sent no workerfinished report
    merged = {'app.py': ['tests/test_a.py', 'tests/test_b.py'], 'x.py': ['tests/test_a.py']}
    lines = impact_tracer.merge_lines(merged, read, reports)
    assert lines[0] == 'impact map: gw0 wrote 2 pairs, its file held 2'
    assert lines[1] == 'impact map: gw1 wrote 3 pairs, its file held None'
    assert lines[3] == 'impact map: gw3 wrote None pairs, its file held None; ERROR OSError: disk full'
    assert lines[4] == 'impact map: gw4 wrote None pairs, its file held 1; ERROR no workerfinished report'
    assert lines[-1] == ('impact map: merged 3 pairs, 2 test files, from 3 partial file(s) of 4 worker report(s); '
                         'INCOMPLETE: gw1, gw2, gw3, gw4')


def test_a_worker_writes_its_partial_under_the_run_name_and_reports_it(monkeypatch, tmp_path, repo):
    out = tmp_path / 'impact_map.json'
    monkeypatch.setenv('IMPACT_MAP', '1')
    monkeypatch.setenv(impact_tracer.ENV_OUT, str(out))
    config = _config(_Manager(), workerinput={'workerid': 'gw7', impact_tracer.WORKERINPUT_RUN: 'r9'})
    plugin = impact_tracer.maybe_install(config)
    assert plugin.role == 'worker' and plugin.run == 'r9'
    try:
        plugin.tracer.root = str(repo)  # this test's tiny repository, not the real one
        plugin.tracer._prefix, plugin.tracer._tests_prefix = str(repo) + os.sep, str(repo / 'tests') + os.sep
        module = _load(repo / 'services' / 'fake_service.py', 'fake_service_worker')
        plugin.tracer.enter('tests/test_w.py')
        module.used()
    finally:
        _finish(plugin, SimpleNamespace(config=config))  # stops the tracer, writes, reports
    assert json.loads(impact_tracer.partial_path(out, 'gw7', 'r9').read_text()) == {
        'services/fake_service.py': ['tests/test_w.py']}
    assert config.workeroutput == {'impact_partial': {'pairs': 1, 'error': None}}


def test_a_callback_with_a_current_file_that_has_no_entry_does_not_raise(repo):
    # The window `enter()` used to leave open: `current` published before its map entry existed.
    tracer = Tracer(root=repo)
    module = _load(repo / 'services' / 'fake_service.py', 'fake_service_race')
    tracer.current = 'tests/test_race.py'  # no entry in tracer.map
    code = module.used.__code__
    assert tracer._on_start(code, 0) is sys.monitoring.DISABLE
    assert tracer.inverted() == {}


def test_enter_creates_the_entry_before_it_publishes_current(repo):
    tracer = Tracer(root=repo)
    seen = []

    class Watching(dict):
        def setdefault(self, key, default=None):
            seen.append(tracer.current)  # what a callback on another thread would read at this moment
            return super().setdefault(key, default)

    tracer.map = Watching()
    tracer.enter('tests/test_order.py', restart=False)
    assert seen == [None]
    assert tracer.current == 'tests/test_order.py'


def test_a_stand_in_config_without_a_plugin_manager_installs_nothing(monkeypatch):
    """t0819-full2: a test calls `conftest.pytest_configure` with a stand-in config while IMPACT_MAP=1 is set."""
    monkeypatch.setenv('IMPACT_MAP', '1')

    class StandIn:
        def addinivalue_line(self, name, line):
            pass

    assert impact_tracer.maybe_install(StandIn()) is None


def test_a_second_configure_returns_the_installed_tracer(monkeypatch):
    monkeypatch.setenv('IMPACT_MAP', '1')
    installed = object()

    class Manager:
        def get_plugin(self, name):
            return installed if name == 'impact_tracer' else None

        def register(self, plugin, name):
            raise AssertionError('a second tracer was registered')

    class Config:
        pluginmanager = Manager()

    assert impact_tracer.maybe_install(Config()) is installed
