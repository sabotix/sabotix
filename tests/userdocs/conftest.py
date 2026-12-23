"""DOCS-INFRA-04: the screenshot capture is opt-in.

`tests/userdocs/test_shots.py::test_capture` carries the marker `docs_shots`. It starts a browser and rewrites images
under userdocs/content, so a plain run (`pytest tests/`, a bare file name, `-n 8`) leaves it out: it is deselected, not
skipped, unless `-m` names the marker (`-m docs_shots`). Nothing in pyproject or any other run's options changes.

The options below are read by the capture only; pytest accepts them when this folder is part of the run's arguments.
"""
import pytest


def pytest_addoption(parser):
    group = parser.getgroup('userdocs screenshots')
    group.addoption('--shots-out', default=None,
                    help='folder for <lang>/img/... instead of userdocs/content (test_capture)')
    group.addoption('--shots-file', default=None,
                    help='shot definitions other than userdocs/shots.yml (test_capture)')
    group.addoption('--shots-only', action='append', default=None, metavar='NAME',
                    help='take only this shot of userdocs/shots.yml (repeatable)')
    group.addoption('--shots-browser', default='webkit', choices=('webkit', 'chromium'),
                    help='webkit (the reference rendering) or chromium (where WebKit cannot be installed)')
    group.addoption('--shots-check', action='store_true', default=False,
                    help='retake into a temporary folder and fail when an image differs by more than 2 %%')


def pytest_configure(config):
    config.addinivalue_line('markers', 'docs_shots: takes the user guide screenshots (needs Playwright and a browser; '
                                       'rewrites userdocs/content/*/img; run with -m docs_shots)')


def pytest_collection_modifyitems(config, items):
    if 'docs_shots' in (config.getoption('markexpr') or ''):
        return
    left_out = [item for item in items if item.get_closest_marker('docs_shots')]
    if left_out:
        config.hook.pytest_deselected(items=left_out)
        items[:] = [item for item in items if item not in left_out]
