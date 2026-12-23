"""PROD-02-F2-4 (user decision F24 a, 2026-10-11): the bundled MIT rules are the default Semgrep rule source.

- `MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED` is seeded off. With it off, no Registry pack (p/default, p/security-audit, a
  URL) is named: not by the setting, not by the run form or the API, and not by a rule set frozen into a job.
- An installation that ran p/default keeps scanning, with the bundled rules, and its pack stays in the setting, unused.
- With the switch on the behaviour is what it was (empty setting: p/default; the intel feed keeps the bundled rules).
- The Job manifest and the runner arguments follow; Scan readiness and the diagnostics name the rule source.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import setting_registry as registry
from tests.test_air_04_semgrep_local_rules import _DIGEST, _MANIFEST_SETTINGS, _Task, _job, _settings

BUNDLED = ms.SEMGREP_BUNDLED_RULES_PATH
LOCAL = ms.SEMGREP_LOCAL_RULES_PATH
ON = {'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED': 'true'}
VOLUME = {'MANUAL_SCAN_SEMGREP_RULES_VOLUME': 'configmap/semgrep-rules'}
FEED_ON = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.com/v1/',
           'INTEL_FEED_LICENCE_KEY': 'sfk_throwaway-test-key'}


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


def _configs(argv):
    return [argv[i + 1] for i, arg in enumerate(argv) if arg == '--config']


def _argv(snapshot, settings):
    return k8s._semgrep_argv('/reports/semgrep.sarif', [], settings=settings, job=_job(snapshot))


def _manifest(snapshot, **values):
    task = _Task(1, 'Semgrep', ('sarif',))
    return k8s.build_job_manifest(_job(snapshot), [task], callback_base_url='https://secops.example',
                                  callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                                  service_account='scan-runner',
                                  settings=_settings(**dict(_MANIFEST_SETTINGS, **values)))


# -- the setting ----------------------------------------------------------------------------------------------------

def test_the_switch_is_seeded_off_admin_only_and_confirmed_with_a_licence_warning(babel_context):
    spec = registry.spec_for('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED')
    assert spec is not None and spec.type == 'bool' and spec.default is False
    assert spec.edit_role == registry.ADMIN and spec.confirm is True and spec.effect == 'next_job'
    assert 'Semgrep Rules License v1.0' in str(spec.warning) and 'internal business purposes' in str(spec.warning)
    assert registry.default_of('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED') is False


# -- the rule source ------------------------------------------------------------------------------------------------

def test_every_installation_defaults_to_the_bundled_rules():
    settings = _settings()
    assert settings.semgrep_registry_enabled is False and settings.semgrep_registry_allowed is False
    assert settings.semgrep_rulesets == (BUNDLED,)
    assert settings.semgrep_ruleset == BUNDLED
    assert settings.semgrep_default_ruleset == BUNDLED
    assert settings.semgrep_registry_ignored == ()


def test_an_installation_that_ran_p_default_keeps_scanning_on_the_bundled_rules():
    for written in ('p/default', 'p/default,p/security-audit', 'https://semgrep.dev/c/p/default', 'r/python'):
        settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=written)
        assert settings.semgrep_rulesets == (BUNDLED,), written
        assert settings.semgrep_ruleset == BUNDLED, written
        assert not [config for config in settings.semgrep_rulesets if ms.is_registry_config(config)]
        assert settings.semgrep_registry_ignored == tuple(written.split(',')), written


def test_a_local_path_in_the_setting_survives_and_a_pack_beside_it_does_not():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default,/rules/mine')
    assert settings.semgrep_rulesets == ('/rules/mine',)
    assert settings.semgrep_registry_ignored == ('p/default',)


def test_a_rules_volume_still_means_local_and_bundled():
    assert _settings(**VOLUME).semgrep_rulesets == (LOCAL, BUNDLED)
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', **VOLUME).semgrep_rulesets == (LOCAL, BUNDLED)


def test_with_the_switch_on_the_old_behaviour_returns():
    assert _settings(**ON).semgrep_rulesets == ('p/default',)
    assert _settings(**ON).semgrep_default_ruleset == 'p/default'
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default,p/secrets', **ON).semgrep_rulesets == ('p/default', 'p/secrets')
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', **ON).semgrep_registry_ignored == ()
    assert _settings(**ON).semgrep_registry_allowed is True


@pytest.mark.parametrize('flag', ['false', 'False', '0', 'no', ''])
def test_anything_but_an_explicit_yes_keeps_the_switch_off(flag):
    assert _settings(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED=flag, MANUAL_SCAN_SEMGREP_RULESET='p/default'
                     ).semgrep_rulesets == (BUNDLED,)


def test_the_intel_feed_keeps_the_bundled_rules_even_with_the_switch_on_and_nothing_written():
    assert _settings(**ON, **FEED_ON).semgrep_rulesets == (BUNDLED,)
    assert _settings(**ON, **FEED_ON).semgrep_registry_allowed is False
    # an administrator's explicit pack is still the explicit choice INT-09 K3 asks for
    explicit = _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', **ON, **FEED_ON)
    assert explicit.semgrep_rulesets == ('p/default',) and explicit.semgrep_registry_allowed is True
    # and with the switch off the feed never sees one
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', **FEED_ON).semgrep_rulesets == (BUNDLED,)


# -- the run form and the API ---------------------------------------------------------------------------------------

def test_with_the_switch_off_the_run_form_offers_no_registry_pack(babel_context):
    options = ms.semgrep_ruleset_options(_settings())
    assert [option['value'] for option in options] == [BUNDLED]
    assert options[0]['selected'] is True
    on = ms.semgrep_ruleset_options(_settings(**ON))
    assert [option['value'] for option in on][:4] == [item['value'] for item in ms.SEMGREP_RULESET_CATALOG]
    assert dict((option['value'], option['selected']) for option in on)['p/default'] is True


def test_with_the_switch_off_a_requested_registry_pack_is_refused_by_name(babel_context):
    settings = _settings()
    assert ms.normalize_semgrep_rulesets(None, settings) == (BUNDLED,)
    assert ms.normalize_semgrep_rulesets([BUNDLED], settings) == (BUNDLED,)
    for requested in (['p/default'], ['p/security-audit', BUNDLED], 'p/default,p/secrets',
                      ['https://semgrep.dev/c/p/default']):
        with pytest.raises(ms.ManualScanConflict) as raised:
            ms.normalize_semgrep_rulesets(requested, settings)
        assert 'Registry rules are off' in str(raised.value)
        assert 'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED' in str(raised.value)
        assert raised.value.params['refused'] in ', '.join(requested if isinstance(requested, list) else [requested]) \
            or 'p/' in raised.value.params['refused']


def test_a_pack_already_named_in_the_setting_is_still_refused_without_the_switch(babel_context):
    with pytest.raises(ms.ManualScanConflict):
        ms.normalize_semgrep_rulesets(['p/default'], _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default'))


def test_with_the_switch_on_the_catalog_packs_may_be_chosen_again(babel_context):
    settings = _settings(**ON)
    assert ms.normalize_semgrep_rulesets(['p/default', 'p/security-audit'], settings) == ('p/default', 'p/security-audit')
    with pytest.raises(ms.ManualScanConflict) as raised:
        ms.normalize_semgrep_rulesets(['p/not-in-the-catalog'], settings)
    assert 'not allowed for this instance' in str(raised.value)


def test_the_feed_sentence_still_applies_once_the_switch_is_on(babel_context):
    with pytest.raises(ms.ManualScanConflict) as raised:
        ms.normalize_semgrep_rulesets(['p/default'], _settings(**ON, **FEED_ON))
    assert 'while the intel feed is on' in str(raised.value)


# -- the frozen snapshot and the Job --------------------------------------------------------------------------------

def test_a_new_scan_freezes_the_bundled_rules():
    from services import manual_scan_scm_service as scm
    snapshot = scm.build_config_snapshot(_settings(), ['Semgrep'])
    assert snapshot['semgrep_ruleset'] == BUNDLED and snapshot['semgrep_rulesets'] == [BUNDLED]
    assert 'semgrep_registry_enabled' not in snapshot       # the key set of a snapshot is what it was
    on = scm.build_config_snapshot(_settings(**ON), ['Semgrep'])
    assert on['semgrep_ruleset'] == 'p/default'


def test_the_queue_gate_refuses_a_frozen_pack_while_the_switch_is_off():
    ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': BUNDLED})
    ms.assert_semgrep_rules_allowed(_settings(), ['Trivy'], {'semgrep_ruleset': 'p/default'})     # not a Semgrep scan
    ms.assert_semgrep_rules_allowed(_settings(**ON), ['Semgrep'], {'semgrep_ruleset': 'p/default'})
    ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': 'p/default',
                                                               'semgrep_rules_volume': 'configmap/semgrep-rules'})
    for snapshot in ({'semgrep_ruleset': 'p/default'}, {'semgrep_ruleset': f'{BUNDLED},p/secrets'},
                     {'semgrep_ruleset': 'p/default', 'feed_mode': False}):
        with pytest.raises(ms.ManualScanConflict) as raised:
            ms.assert_semgrep_rules_allowed(_settings(), ['Trivy', 'Semgrep'], snapshot)
        assert 'Registry rules are off' in str(raised.value)
    # a snapshot with no rule set reads the live setting, which is the bundled rules unless the switch is on
    ms.assert_semgrep_rules_allowed(_settings(MANUAL_SCAN_SEMGREP_RULESET='p/default'), ['Semgrep'], {})


def test_with_the_switch_off_no_registry_pack_reaches_the_job():
    # the snapshot of a scan queued after the upgrade, and of one that named no rule set at all
    for snapshot in ({'semgrep_ruleset': BUNDLED}, {'semgrep_ruleset': ''}, {}):
        argv = _argv(snapshot, _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default'))
        assert _configs(argv) == [BUNDLED], snapshot
        assert ['--metrics', 'off'] == argv[argv.index('--metrics'):][:2]
        manifest = _manifest(snapshot, MANUAL_SCAN_SEMGREP_RULESET='p/default')
        text = json.dumps(manifest)
        assert BUNDLED in text
        for pack in ('p/default', 'p/security-audit', 'semgrep.dev'):
            assert pack not in text, (snapshot, pack)


def test_a_pack_frozen_before_the_switch_existed_is_refused_not_run_on_other_rules():
    for snapshot in ({'semgrep_ruleset': 'p/default'}, {'semgrep_ruleset': f'p/default,{BUNDLED}'}):
        with pytest.raises(ms.ManualScanConflict) as raised:
            _argv(snapshot, _settings())
        assert 'Registry rules are off' in str(raised.value)
        with pytest.raises(ms.ManualScanConflict):
            _manifest(snapshot)


def test_a_settings_object_that_does_not_say_reads_as_off():
    from types import SimpleNamespace
    with pytest.raises(ms.ManualScanConflict):
        _argv({'semgrep_ruleset': 'p/default'}, SimpleNamespace(semgrep_rules_volume=''))
    assert ms.registry_rules_enabled(SimpleNamespace()) is False


def test_with_the_switch_on_a_pack_runs_as_it_did():
    argv = _argv({'semgrep_ruleset': 'p/default'}, _settings(**ON))
    assert _configs(argv) == ['p/default'] and '--metrics' not in argv
    manifest = _manifest({'semgrep_ruleset': f'p/default,{BUNDLED}'}, **ON)
    assert 'p/default' in json.dumps(manifest)


def test_a_rules_volume_job_is_unchanged_by_the_switch():
    snapshot = {'semgrep_ruleset': f'{LOCAL},{BUNDLED}', 'semgrep_rules_volume': 'configmap/semgrep-rules'}
    assert _configs(_argv(snapshot, _settings(**VOLUME))) == [LOCAL, BUNDLED]
    with pytest.raises(ms.ManualScanConflict) as raised:
        _argv(dict(snapshot, semgrep_ruleset='p/default'), _settings(**VOLUME, **ON))
    assert 'local rules only' in str(raised.value)


# -- readiness ------------------------------------------------------------------------------------------------------

def _readiness(settings):
    from services.scan_readiness_service import _semgrep_rules_check
    return _semgrep_rules_check(settings)


def test_readiness_names_the_bundled_rules_as_the_default_source(babel_context):
    row = _readiness(_settings())
    assert row['status'] == 'warning'
    assert 'bundled open rules' in row['detail'] and 'not a clean bill' in row['detail']
    assert 'not used while Semgrep Registry rules are off' not in row['detail']
    assert 'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED' in row['remediation']
    assert 'Semgrep Rules License' in row['remediation']


def test_readiness_says_an_old_p_default_is_idle(babel_context):
    row = _readiness(_settings(MANUAL_SCAN_SEMGREP_RULESET='p/default,p/security-audit'))
    assert row['status'] == 'warning' and 'bundled open rules' in row['detail']
    assert 'p/default, p/security-audit' in row['detail'] and 'not used while Semgrep Registry rules are off' in row['detail']
    assert 'downloads' not in row['detail']


def test_readiness_names_the_registry_and_its_licence_once_it_is_on(babel_context):
    row = _readiness(_settings(**ON))
    assert row['status'] == 'ready' and 'p/default' in row['detail'] and 'Semgrep Registry' in row['detail']
    assert 'Semgrep Rules License v1.0' in row['detail']
    feed = _readiness(_settings(MANUAL_SCAN_SEMGREP_RULESET='p/default', **ON, **FEED_ON))
    assert feed['status'] == 'warning' and 'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED' in feed['remediation']


def test_connected_features_marks_the_rule_download_only_when_a_pack_would_run():
    from services import outbound_registry as outbound

    class Service:
        def __init__(self, values):
            self.values = values

        def get(self, key, default=None):
            return self.values.get(key, default)

        get_strict = get

    base = {'MANUAL_SCAN_ENABLED': 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep'}
    assert outbound._semgrep_rules_state(Service(base)) == outbound.OFF
    assert outbound._semgrep_rules_state(Service(dict(base, MANUAL_SCAN_SEMGREP_RULESET='p/default'))) == outbound.OFF
    assert outbound._semgrep_rules_state(Service(dict(base, **ON))) == outbound.ON
    assert outbound._semgrep_rules_state(Service(dict(base, MANUAL_SCAN_SEMGREP_RULESET='p/default', **ON))) \
        == outbound.ON
    assert outbound._semgrep_rules_state(Service(dict(base, **ON, **FEED_ON))) == outbound.OFF


# -- diagnostics ----------------------------------------------------------------------------------------------------

def test_diagnostics_default_to_the_bundled_rules_and_name_the_source():
    from types import SimpleNamespace
    from services import scan_diagnostics_service as diagnostics
    assert diagnostics.semgrep_configs_of(SimpleNamespace(config_snapshot={})) == [BUNDLED]
    only = diagnostics.semgrep_rule_source([BUNDLED])
    assert 'bundled open rules' in str(only) and 'MIT' in str(only)
    packs = diagnostics.semgrep_rule_source(['p/default', BUNDLED])
    assert 'Semgrep Registry rules (p/default)' in str(packs) and 'Semgrep Rules License v1.0' in str(packs)
    local = diagnostics.semgrep_rule_source([LOCAL, BUNDLED], 'configmap/semgrep-rules')
    assert 'configmap/semgrep-rules' in str(local) and 'bundled' in str(local)


def test_a_failed_semgrep_task_stores_its_rule_source_and_no_longer_advises_the_registry():
    from types import SimpleNamespace
    from services import scan_diagnostics_service as diagnostics
    job = SimpleNamespace(config_snapshot={'semgrep_ruleset': BUNDLED})
    task = SimpleNamespace(scanner='Semgrep', image='registry.example/scan-runner', image_digest=_DIGEST)
    errors = [str(error) for error in diagnostics.scanner_failure_errors(job, task, 7)]
    assert any('bundled open rules at' in error and 'not in the runner image' in error for error in errors)
    assert not any('choose Semgrep Registry rulesets' in error for error in errors)
    assert any('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED' in error for error in errors)
    assert errors[-1].startswith('Rule source: the bundled open rules')
    trivy = SimpleNamespace(scanner='Trivy', image='x', image_digest=None)
    assert not any(str(error).startswith('Rule source') for error in diagnostics.scanner_failure_errors(job, trivy, 2))


# -- what's new -----------------------------------------------------------------------------------------------------

def test_whats_new_tells_admin_and_only_admin():
    from services import whats_new
    entry = next(item for item in whats_new.ENTRIES if str(item.title) == 'Semgrep starts with open rules')
    assert entry.version == '0.8.15' and set(entry.roles) == {'admin'}
    body = str(entry.body)
    assert 'p/default' in body and 'bundled' in body and 'Semgrep Registry rules' in body
