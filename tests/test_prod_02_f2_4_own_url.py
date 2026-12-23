"""PROD-02-F2-4 rush review (owner decision): an organisation's own rules URL keeps working with the Registry switch off.

- `is_own_rules_url`: an http(s) URL whose host is not semgrep.dev or a subdomain of it. `is_semgrep_hosted_config`:
  every other network config (packs, `auto`, `r2c`, platform names, semgrep.dev URLs, anything we cannot read).
- The licence gates (the switch, the feed's pack gate, the settings note, readiness, diagnostics) ask the second; the
  network questions (`--metrics off`, local rules, Connected features) still ask `is_registry_config`.
- An own URL passes in every switch and feed combination, as it did on dev before PROD-02-F2-4.
"""
import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import services.manual_scan_service as ms  # noqa: E402
from tests.test_air_04_semgrep_local_rules import _settings  # noqa: E402
from tests.test_prod_02_f2_4_semgrep_default import BUNDLED, FEED_ON, ON, _argv, _configs, _manifest  # noqa: E402

URL = 'https://rules.internal/semgrep.yml'

HOSTED = [
    'p/default', 'r/python', 's/abc', 'P/default', 'auto', 'AUTO', 'r2c', 'code', 'Policy', 'SECRETS', 'supply-chain',
    'https://semgrep.dev/c/p/default', 'HTTPS://SEMGREP.DEV/c/p/default', 'https://app.semgrep.dev/x',
    'semgrep.dev/c/p/default', 'https://semgrep.dev./x', 'https://user:pw@semgrep.dev/x',
    'https://rules.internal@semgrep.dev/x', 'https://rules.internal\\@semgrep.dev/x', 'https://semgrep%2Edev/x',
    'https://semgrep。dev/x', 'https:///x', '//host/x', 'file:///x', 'ftp://host/x', 'rules/local', '',
]
OWN = [
    URL, 'Https://rules.example.com/semgrep.yml', 'http://x.example/r.yml', 'HTTP://x.example/r.yml',
    'https://semgrep.dev.evil.example/x', 'https://notsemgrep.dev/x', 'https://user:pw@rules.internal/x',
    'https://rules.internal:8443/r.yml', 'http://10.0.0.5/rules.yml',
]


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


# -- the predicates -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('value', HOSTED)
def test_a_semgrep_hosted_config_is_hosted_and_not_an_own_url(value):
    assert ms.is_semgrep_hosted_config(value) is True
    assert ms.is_own_rules_url(value) is False
    assert ms.is_registry_config(value) is True


@pytest.mark.parametrize('value', OWN)
def test_an_own_rules_url_is_remote_but_not_hosted(value):
    assert ms.is_own_rules_url(value) is True
    assert ms.is_semgrep_hosted_config(value) is False
    assert ms.is_registry_config(value) is True          # the network question is unchanged


def test_a_lookalike_host_is_not_semgrep_dev():
    """semgrep.dev.evil.example is a host of its own: it is an own URL, not a semgrep.dev subdomain."""
    assert ms.is_own_rules_url('https://semgrep.dev.evil.example/x') is True
    assert ms.is_semgrep_hosted_config('https://semgrep.dev.evil.example/x') is False


@pytest.mark.parametrize('value', ['/rules/semgrep', BUNDLED])
def test_a_pod_path_is_neither(value):
    assert ms.is_own_rules_url(value) is False
    assert ms.is_semgrep_hosted_config(value) is False


# -- switch off, feed off --------------------------------------------------------------------------------------------

def test_with_the_switch_off_an_own_url_in_the_setting_is_the_rule_source():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL)
    assert settings.semgrep_registry_enabled is False
    assert settings.semgrep_rulesets == (URL,)
    assert settings.semgrep_ruleset == URL
    assert settings.semgrep_registry_ignored == ()


def test_a_pack_beside_an_own_url_is_left_out_and_named_and_the_url_stays():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=f'p/default,{URL}')
    assert settings.semgrep_rulesets == (URL,)
    assert settings.semgrep_registry_ignored == ('p/default',)


def test_the_run_form_and_the_api_accept_the_own_url(babel_context):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL)
    options = {option['value']: option for option in ms.semgrep_ruleset_options(settings)}
    assert URL in options and options[URL]['selected'] is True
    assert 'p/default' not in options
    assert ms.normalize_semgrep_rulesets(None, settings) == (URL,)
    assert ms.normalize_semgrep_rulesets([URL], settings) == (URL,)
    # a URL nobody configured is still not this instance's to run
    with pytest.raises(ms.ManualScanConflict, match='not allowed for this instance'):
        ms.normalize_semgrep_rulesets(['https://other.example/r.yml'], settings)


def test_the_queue_gate_and_the_job_pass_the_own_url_without_metrics_off():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL)
    ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': URL})
    ms.assert_semgrep_rules_allowed(settings, ['Semgrep'], {})
    argv = _argv({'semgrep_ruleset': URL}, settings)
    assert _configs(argv) == [URL]
    assert '--metrics' not in argv              # Semgrep reaches the network for the URL: unchanged network semantics
    assert URL in json.dumps(_manifest({'semgrep_ruleset': URL}, MANUAL_SCAN_SEMGREP_RULESET=URL))


def test_with_the_switch_off_a_requested_pack_is_still_refused(babel_context):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL)
    with pytest.raises(ms.ManualScanConflict) as raised:
        ms.normalize_semgrep_rulesets(['p/default'], settings)
    assert 'Registry rules are off' in str(raised.value)
    with pytest.raises(ms.ManualScanConflict, match='Registry rules are off'):
        ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': f'{URL},p/default'})


# -- the intel feed ---------------------------------------------------------------------------------------------------

def test_switch_off_feed_on_the_default_scan_runs_the_own_url():
    from services import manual_scan_scm_service as scm
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL, **FEED_ON)
    assert settings.feed_mode is True and settings.semgrep_registry_allowed is False
    assert settings.semgrep_rulesets == (URL,)
    assert settings.semgrep_registry_ignored == ()
    assert ms.normalize_semgrep_rulesets(None, settings) == (URL,)
    snapshot = scm.build_config_snapshot(settings, ['Semgrep'])
    assert snapshot['semgrep_ruleset'] == URL
    ms.assert_scanner_data_allowed(settings, ['Semgrep'], snapshot)
    ms.assert_semgrep_rules_allowed(settings, ['Semgrep'], snapshot)
    assert _configs(_argv(snapshot, settings)) == [URL]


def test_switch_off_feed_on_a_requested_pack_gets_the_switch_sentence(babel_context):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL, **FEED_ON)
    with pytest.raises(ms.ManualScanConflict) as raised:
        ms.normalize_semgrep_rulesets(['p/default'], settings)
    assert 'Registry rules are off' in str(raised.value)
    assert 'while the intel feed is on' not in str(raised.value)


def test_switch_on_feed_on_an_own_url_alone_is_no_registry_choice_and_still_runs(babel_context):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=URL, **ON, **FEED_ON)
    assert settings.semgrep_registry_allowed is False          # the packs stay closed: an own URL chooses no pack
    assert settings.semgrep_rulesets == (URL,)
    assert 'p/default' not in [option['value'] for option in ms.semgrep_ruleset_options(settings)]
    assert ms.normalize_semgrep_rulesets(None, settings) == (URL,)
    with pytest.raises(ms.ManualScanConflict, match='while the intel feed is on'):
        ms.normalize_semgrep_rulesets(['p/default'], settings)


def test_the_feed_gate_refuses_only_hosted_configs_and_only_with_the_feed_on(babel_context):
    ms.refuse_registry_rules_in_feed_mode(SimpleNamespace(semgrep_registry_allowed=False), ['p/default'])
    ms.refuse_registry_rules_in_feed_mode(SimpleNamespace(semgrep_registry_allowed=False, feed_mode=False),
                                          ['p/default'])
    feed = SimpleNamespace(semgrep_registry_allowed=False, feed_mode=True)
    ms.refuse_registry_rules_in_feed_mode(feed, [URL, BUNDLED])
    with pytest.raises(ms.ManualScanConflict) as raised:
        ms.refuse_registry_rules_in_feed_mode(feed, [URL, 'p/default'])
    assert raised.value.params['refused'] == 'p/default'


# -- what the pages say -----------------------------------------------------------------------------------------------

def test_the_rule_source_of_an_own_url_is_the_plain_sentence():
    from services import scan_diagnostics_service as diagnostics
    sentence = str(diagnostics.semgrep_rule_source([URL]))
    assert sentence == f'Rule source: {URL}.'
    assert 'Semgrep Rules License' not in sentence and 'Registry' not in sentence


def test_readiness_says_the_scan_reads_the_own_url_and_needs_its_host(babel_context):
    from services.scan_readiness_service import _semgrep_rules_check
    row = _semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET=URL))
    assert row['status'] == 'ready'
    assert f'Semgrep reads rules from {URL} at scan time' in row['detail']
    assert 'network access to that host' in row['detail']
    assert 'Semgrep Rules License' not in row['detail'] and 'not used while' not in row['detail']
    mixed = _semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET=f'{URL},p/default'))
    assert mixed['status'] == 'ready' and 'p/default' in mixed['detail']
    assert 'not used while Semgrep Registry rules are off' in mixed['detail']


# -- Connected features: the destination follows the rule sets ----------------------------------------------------------

def _rules_row(**values):
    """The Semgrep rules row, from the same settings a scan would read (scans on, Semgrep enabled)."""
    from services import outbound_registry as outbound

    class Service:
        def __init__(self, values):
            self.values = values

        def get(self, key, default=None):
            return self.values.get(key, default)

        get_strict = get

    base = {'MANUAL_SCAN_ENABLED': 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep'}
    return next(row for row in outbound.evaluate(Service(dict(base, **values)), keys={'semgrep_rules'}))


def _rules_destination(**values):
    row = _rules_row(**values)
    return row['destination'], row['state']


def test_connected_features_names_only_the_own_host_for_an_own_url():
    destination, state = _rules_destination(MANUAL_SCAN_SEMGREP_RULESET='https://Rules.Example.com:8443/p.yml')
    assert destination == 'rules.example.com' and state == 'on'       # an own URL is fetched with the switch off too
    assert 'semgrep.dev' not in destination
    destination, state = _rules_destination(MANUAL_SCAN_SEMGREP_RULESET=URL, **ON)
    assert destination == 'rules.internal' and state == 'on'


def test_connected_features_names_semgrep_dev_for_a_pack_with_the_switch_on():
    destination, state = _rules_destination(MANUAL_SCAN_SEMGREP_RULESET='p/default', **ON)
    assert destination == 'semgrep.dev (Semgrep Registry)' and state == 'on'
    destination, _ = _rules_destination(MANUAL_SCAN_SEMGREP_RULESET='https://semgrep.dev/c/p/default', **ON)
    assert destination == 'semgrep.dev (Semgrep Registry)'


def test_connected_features_names_both_when_a_pack_and_own_urls_are_written():
    destination, state = _rules_destination(
        MANUAL_SCAN_SEMGREP_RULESET='https://b.example/r.yml,p/default\nhttps://a.example/r.yml,https://B.example/x',
        **ON)
    assert destination == 'semgrep.dev (Semgrep Registry), a.example, b.example' and state == 'on'


def test_connected_features_keeps_the_registry_text_for_the_bundled_rules():
    for values in ({}, ON, {'MANUAL_SCAN_SEMGREP_RULESET': 'p/default'}, {'MANUAL_SCAN_SEMGREP_RULESET': BUNDLED}):
        destination, state = _rules_destination(**values)
        assert destination == 'semgrep.dev (Semgrep Registry)', values
    assert _rules_destination()[1] == 'off'
    # a pack written with the switch off is left out of the rule sets, so an own URL beside it is the only host
    destination, _ = _rules_destination(MANUAL_SCAN_SEMGREP_RULESET=f'p/default,{URL}')
    assert destination == 'rules.internal'


# -- Connected features: the purpose says it is the installation's own rules host --------------------------------------

OWN_PURPOSE = "the installation's own rules host"


def test_the_purpose_names_the_own_rules_host_and_leaks_nothing_else(babel_context):
    row = _rules_row(MANUAL_SCAN_SEMGREP_RULESET='https://user:s3cret@Rules.Example.com:8443/p/x.yml?token=abc')
    assert row['destination'] == 'rules.example.com'
    assert OWN_PURPOSE in str(row['purpose']) and 'Registry is not contacted' in str(row['purpose'])
    for shown in (str(row['purpose']), row['destination']):
        for secret in ('s3cret', 'user', 'token', 'abc', '8443', '/p/x.yml', 'https'):
            assert secret not in shown, secret


def test_the_purpose_keeps_the_general_text_for_the_registry_the_bundled_rules_and_a_mix(babel_context):
    general = str(_rules_row()['purpose'])
    assert 'Each Semgrep scan fetches its rule sets.' in general and OWN_PURPOSE not in general
    for values in ({}, ON, {'MANUAL_SCAN_SEMGREP_RULESET': BUNDLED},
                   dict(ON, MANUAL_SCAN_SEMGREP_RULESET='p/default'),
                   dict(ON, MANUAL_SCAN_SEMGREP_RULESET='https://semgrep.dev/c/p/default'),
                   dict(ON, MANUAL_SCAN_SEMGREP_RULESET=f'p/default,{URL}')):
        row = _rules_row(**values)
        assert str(row['purpose']) == general, values
        assert row['destination'].startswith('semgrep.dev (Semgrep Registry)'), values
