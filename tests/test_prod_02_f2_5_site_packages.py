"""PROD-02-F2-5: .docker/prune_site_packages.py, the final-stage step that makes site-packages say what is on disk.

The step runs in the image build with the builder's site-packages mounted as the reference. It is exercised here on
small directories: the stale dist-info of a package the builder replaced goes, the one the builder has stays, and an
ambiguous package stops the step instead of being guessed.
"""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location('prune_site_packages', ROOT / '.docker' / 'prune_site_packages.py')
prune = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prune)


def _site(tmp_path, name, dist_infos, files=()):
    site = tmp_path / name
    site.mkdir()
    for dist in dist_infos:
        (site / dist).mkdir()
        (site / dist / 'METADATA').write_text('Name: x\n')
    for file in files:
        (site / file).mkdir(parents=True, exist_ok=True)
    return site


def test_the_dist_info_the_builder_replaced_is_removed_and_the_builders_stays(tmp_path, capsys):
    builder = _site(tmp_path, 'builder', ['certifi-2026.7.22.dist-info', 'requests-2.34.2.dist-info', 'idna-3.20.dist-info'])
    final = _site(tmp_path, 'final', ['certifi-2026.7.22.dist-info', 'certifi-2025.1.1.dist-info',
                                      'requests-2.34.2.dist-info', 'requests-2.31.0.dist-info',
                                      'idna-3.20.dist-info', 'poetry-2.4.0.dist-info', 'typing_extensions-4.16.0.dist-info',
                                      'typing-extensions-4.9.0.dist-info'])
    builder_te = builder / 'typing_extensions-4.16.0.dist-info'
    builder_te.mkdir()
    assert prune.dedupe(final, builder) == 0
    left = sorted(p.name for p in final.glob('*.dist-info'))
    assert left == ['certifi-2026.7.22.dist-info', 'idna-3.20.dist-info', 'poetry-2.4.0.dist-info',
                    'requests-2.34.2.dist-info', 'typing_extensions-4.16.0.dist-info']
    assert 'removed stale certifi-2025.1.1.dist-info' in capsys.readouterr().out


def test_a_package_the_builder_does_not_settle_stops_the_step_and_nothing_is_removed(tmp_path, capsys):
    builder = _site(tmp_path, 'builder', ['other-1.0.dist-info'])
    final = _site(tmp_path, 'final', ['twice-1.0.dist-info', 'twice-2.0.dist-info', 'other-1.0.dist-info'])
    assert prune.dedupe(final, builder) == 1
    assert sorted(p.name for p in final.glob('*.dist-info')) == ['other-1.0.dist-info', 'twice-1.0.dist-info', 'twice-2.0.dist-info']
    assert 'twice: 2 directories' in capsys.readouterr().err


def test_a_missing_directory_is_an_error_not_a_pass(tmp_path):
    assert prune.dedupe(tmp_path / 'nope', tmp_path) == 1


def test_absent_fails_while_setuptools_or_wheel_or_their_helpers_are_still_there(tmp_path, capsys):
    site = _site(tmp_path, 'site', ['setuptools-84.0.0.dist-info', 'requests-2.34.2.dist-info'], files=['setuptools', '_distutils_hack'])
    (site / 'distutils-precedence.pth').write_text('x')
    assert prune.absent(site, ['setuptools', 'wheel']) == 1
    err = capsys.readouterr().err
    assert 'setuptools: setuptools-84.0.0.dist-info is still installed' in err
    assert 'setuptools is still in' in err and '_distutils_hack is still in' in err
    assert 'distutils-precedence.pth is still in' in err


def test_absent_passes_when_they_are_gone(tmp_path):
    site = _site(tmp_path, 'site', ['requests-2.34.2.dist-info'])
    assert prune.absent(site, ['setuptools', 'wheel']) == 0


def test_main_rejects_a_wrong_call(tmp_path):
    assert prune.main([]) == 2
    assert prune.main(['dedupe', str(tmp_path)]) == 2
