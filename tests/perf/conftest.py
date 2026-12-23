"""tests/perf: opt-in benchmarks, never part of the normal suite.

The files here seed production-scale data (millions of rows) and measure; a normal run must not pay for them, and a
deselected or ignored test must not read as green either. So this conftest refuses to *collect* them unless
``PERF_BENCH=1`` is set: without it, pytest does not see the files at all (no skip, no deselect, nothing in the
junit). With it, run one file alone, without xdist and with ``-s`` so the JSON result reaches the log:

    VM_ENV="PERF_BENCH=1" ~/projects/sand/ddvm/vm_pytest.sh --detach <wt> <label> \
        tests/perf/test_api_latency_bench.py -q -s -p no:xdist

The root ``tests/conftest.py`` still applies (test database target, schema isolation, socket guard).
"""
import os


def pytest_ignore_collect(collection_path, config):
    if os.environ.get('PERF_BENCH') == '1':
        return None
    if collection_path.name.startswith('test_') and collection_path.suffix == '.py':
        return True
    return None
