"""AIR-08 part 2: choosing the bundled open rules, and never reading them as a full scan.

- Online (no volume): the bundled rules are the default (PROD-02-F2-4); with the Semgrep Registry rules switched on,
  `p/default` is the default again and the bundled rules are one more catalogue option (K3a).
- With a rules volume (AIR-04): the volume and the bundled rules together by default; a scan may pick either (K2a).
- Only paths, no registry pack: `--metrics off`, nothing goes to semgrep.dev.
- Readiness: a `warning` when Semgrep would run on the bundled rules alone, and where to get more (K4a).
- The runner records `bundled@<manifest version>` first, then the other sources; without them AIR-04's value.
- The scan detail page marks a Semgrep task that ran on the bundled rules alone.
"""
import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests.test_air_04_semgrep_local_rules import _job, _settings

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((ROOT / 'scan-runner' / 'rules' / 'bundled-rules.json').read_text())
BUNDLED = ms.SEMGREP_BUNDLED_RULES_PATH
LOCAL = ms.SEMGREP_LOCAL_RULES_PATH
VOLUME = {'MANUAL_SCAN_SEMGREP_RULES_VOLUME': 'configmap/semgrep-rules'}
REGISTRY_ON = {'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED': 'true'}


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


def _values(options):
    return [(option['value'], option['selected']) for option in options]


# -- the manifest and the catalogue --------------------------------------------------------------------------------

def test_the_app_and_the_image_agree_on_the_path_and_the_set():
    assert BUNDLED == MANIFEST['path']
    info = ms.bundled_semgrep_rules()
    assert (info['version'], info['rules']) == (MANIFEST['version'], MANIFEST['rules'])
    assert 'generic' not in info['languages'] and 'regex' not in info['languages']
    assert {'C', 'C++', 'Java', 'Go'} <= set(info['languages'])


def test_online_with_the_registry_rules_on_the_default_is_unchanged_and_the_bundled_rules_are_opt_in(babel_context):
    settings = _settings(**REGISTRY_ON)
    assert settings.semgrep_rulesets == ('p/default',)
    options = ms.semgrep_ruleset_options(settings)
    assert (BUNDLED, False) in _values(options)
    assert ('p/default', True) in _values(options)
    bundled = next(option for option in options if option['value'] == BUNDLED)
    assert str(MANIFEST['rules']) in bundled['description'] and 'p/default' in bundled['description']
    assert ms.normalize_semgrep_rulesets([BUNDLED], settings) == (BUNDLED,)
    assert ms.normalize_semgrep_rulesets(['p/default', BUNDLED], settings) == ('p/default', BUNDLED)


def test_online_by_default_the_bundled_rules_run_and_the_registry_is_not_offered(babel_context):
    settings = _settings()
    assert settings.semgrep_rulesets == (BUNDLED,)
    assert _values(ms.semgrep_ruleset_options(settings)) == [(BUNDLED, True)]
    assert ms.normalize_semgrep_rulesets([BUNDLED], settings) == (BUNDLED,)


def test_an_admin_can_make_the_bundled_rules_the_instance_default(babel_context):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=BUNDLED)
    assert settings.semgrep_rulesets == (BUNDLED,)
    assert (BUNDLED, True) in _values(ms.semgrep_ruleset_options(settings))


def test_with_a_volume_both_run_by_default_and_either_may_be_picked(babel_context):
    settings = _settings(**VOLUME)
    assert settings.semgrep_rulesets == (LOCAL, BUNDLED)
    assert _values(ms.semgrep_ruleset_options(settings)) == [(LOCAL, True), (BUNDLED, True)]
    for pick in ([LOCAL], [BUNDLED], [LOCAL, BUNDLED]):
        assert ms.normalize_semgrep_rulesets(pick, settings) == tuple(pick)
    with pytest.raises(ms.ManualScanConflict):
        ms.normalize_semgrep_rulesets([BUNDLED, 'p/default'], settings)


# -- the argv -------------------------------------------------------------------------------------------------------

def _argv(snapshot, settings):
    return k8s._semgrep_argv('/reports/semgrep.sarif', [], settings=settings, job=_job(snapshot))


def _configs(argv):
    return [argv[i + 1] for i, arg in enumerate(argv) if arg == '--config']


def test_only_paths_means_no_metrics_and_a_registry_pack_keeps_today_s_argv():
    alone = _argv({'semgrep_ruleset': BUNDLED}, _settings())
    assert _configs(alone) == [BUNDLED] and ['--metrics', 'off'] == alone[alone.index('--metrics'):][:2]
    mixed = _argv({'semgrep_ruleset': f'p/default,{BUNDLED}'}, _settings(**REGISTRY_ON))
    assert _configs(mixed) == ['p/default', BUNDLED] and '--metrics' not in mixed
    local = _argv({'semgrep_ruleset': f'{LOCAL},{BUNDLED}', 'semgrep_rules_volume': 'configmap/semgrep-rules'},
                  _settings(**VOLUME))
    assert _configs(local) == [LOCAL, BUNDLED] and '--metrics' in local


# -- readiness ------------------------------------------------------------------------------------------------------

def _readiness(settings):
    from services.scan_readiness_service import _semgrep_rules_check
    return _semgrep_rules_check(settings)


def test_readiness_warns_when_only_the_bundled_rules_run(babel_context):
    row = _readiness(_settings(MANUAL_SCAN_SEMGREP_RULESET=BUNDLED))
    assert row['status'] == 'warning'
    assert f"{MANIFEST['rules']} rules" in row['detail']
    assert 'far narrower' in row['detail'] and 'not a clean bill' in row['detail']
    assert 'docs/semgrep-rules.md' in row['remediation']


def test_readiness_names_every_source_and_recommends_the_bundled_rules_offline(babel_context):
    online = _readiness(_settings(**REGISTRY_ON))
    assert online['status'] == 'ready' and 'p/default' in online['detail']
    assert 'bundled open rules' in online['remediation'] and 'docs/semgrep-rules.md' in online['remediation']
    both = _readiness(_settings(MANUAL_SCAN_SEMGREP_RULESET=f'p/default,{BUNDLED}', **REGISTRY_ON))
    assert both['status'] == 'ready' and f"Also the bundled open rules ({MANIFEST['rules']} rules" in both['detail']
    local = _readiness(_settings(**VOLUME))
    assert local['status'] == 'ready' and 'configmap/semgrep-rules' in local['detail']
    assert f"version {MANIFEST['version']}" in local['detail']


# -- the runner's record --------------------------------------------------------------------------------------------

def _runner():
    spec = importlib.util.spec_from_file_location('scan_runner', ROOT / 'scan-runner' / 'runner.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_runner_records_the_bundled_version_first(tmp_path):
    runner = _runner()
    assert runner.BUNDLED_RULES_PATH == BUNDLED
    env = {'SEMGREP_VERSION': '1.177.0'}
    version = MANIFEST['version']
    assert runner.semgrep_ruleset_version(['scan', '--config', BUNDLED], env) == f'bundled@{version}'
    assert (runner.semgrep_ruleset_version(['scan', '--config', 'p/default', '--config', BUNDLED], env)
            == f'bundled@{version}+p/default@semgrep-1.177.0')
    (tmp_path / 'r.yaml').write_text('rules: []\n')
    with_local = runner.semgrep_ruleset_version(['scan', '--config', str(tmp_path), '--config', BUNDLED], env)
    assert with_local.startswith(f'bundled@{version}+sha256:') and len(with_local) <= 100
    # Without the bundled rules the value is AIR-04's, unchanged.
    assert runner.semgrep_ruleset_version(['scan', '--config', 'p/default'], env) == 'p/default@semgrep-1.177.0'
    assert runner.semgrep_ruleset_version(['scan', '--config', str(tmp_path)], env).startswith('sha256:')


# -- the scan detail page -------------------------------------------------------------------------------------------

from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402

CHIP = 'Bundled open rules only: narrow coverage'


class ScanDetailChipTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep')

    def _page(self, rulesets):
        job = self.enqueue(scanners=['Semgrep'], semgrep_rulesets=rulesets)
        self.login(self.maintainer.id)
        response = self.client.get(f'/scans/{job.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_a_semgrep_task_on_the_bundled_rules_alone_is_marked(self):
        self.assertIn(CHIP, self._page([BUNDLED]))

    def test_a_semgrep_task_with_p_default_is_not(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Semgrep', **REGISTRY_ON)
        self.assertNotIn(CHIP, self._page(['p/default', BUNDLED]))

    def test_the_task_names_its_rule_source(self):
        page = self._page([BUNDLED])
        self.assertIn('Rule source: the bundled open rules (MIT) carried by the runner image.', page)


if __name__ == '__main__':
    unittest.main()
