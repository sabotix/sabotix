"""PROD-02-F2-4 review fixes (F0..F8 of cloud/review-semgrep-default/REPORT.md): the review's probe tests, moved into the
suite now that the findings are fixed, plus the allow-list predicate itself.

Tests whose name ends in `_holds` pin what the review checked and found fine.
"""
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import services.k8s_scan_job_service as k8s  # noqa: E402
import services.manual_scan_service as ms  # noqa: E402
from tests.test_air_04_semgrep_local_rules import _settings  # noqa: E402
from tests.test_prod_02_f2_4_semgrep_default import BUNDLED, ON, _argv, _manifest  # noqa: E402

#: What Semgrep 1.157 (the newest wheel this environment could download; the image pins 1.177.0)
#: `config_resolver.ConfigLoader` resolves over the network: `auto` and `r2c`, any `scheme://host` string
#: (`semgrep.util.is_url`: urlparse, so the scheme may be in any case), and the product names code, policy, secrets,
#: supply-chain (`is_product_names`, the Semgrep AppSec Platform). `is_registry_id` is the lower-case p/ r/ s/ only.
REMOTE_BUT_NOT_PREFIXED = [
    'auto', 'r2c',
    'HTTPS://semgrep.dev/c/p/default',
]
PRODUCT_NAMES = ['code', 'policy', 'secrets', 'supply-chain']
#: Owner decision (rush review): a URL to the organisation's own rules host is remote (`is_registry_config`) but not
#: Semgrep-hosted (`is_semgrep_hosted_config`), so the Registry switch does not gate it.
OWN_HOST_URLS = ['Https://rules.example.com/semgrep.yml', 'HTTP://x.example/r.yml', 'hTtPs://x.example/r.yml',
                 'http://x.example/r.yml', 'https://x.example/r.yml']


#: Every spelling the review lists, plus mixed case and the shapes an allow-list must not let through.
MIXED_CASE = ['P/default', 'R/python', 'S/abc', 'AUTO', 'Auto', 'R2C',
              'CODE', 'Policy', 'Secrets', 'Supply-Chain']
NOT_A_POD_PATH = ['p/default', 'r/python', 's/abc',
                  'rules/local', './rules', '../etc/rules', '~/rules', '//host/share/rules.yml', 'file:///rules',
                  'ftp://host/x', '/rules/../etc', '/..', '/a/../b', '\\rules', '', 'semgrep.dev/c/p/default']
POD_PATHS = ['/rules/semgrep', '/opt/scan-runner/rules/bundled', '/rules/semgrep/extra.yml', '/', '/a/b..c/d',
             '/a/.hidden/d', '/rules/semgrep/..foo']


@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + PRODUCT_NAMES + MIXED_CASE + NOT_A_POD_PATH + OWN_HOST_URLS)
def test_the_predicate_calls_everything_but_an_absolute_pod_path_remote(value):
    assert ms.is_registry_config(value) is True
    assert ms.is_local_rules_path(value) is False


@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + PRODUCT_NAMES + MIXED_CASE + NOT_A_POD_PATH)
def test_every_remote_config_but_an_own_host_url_is_semgrep_hosted(value):
    assert ms.is_semgrep_hosted_config(value) is True
    assert ms.is_own_rules_url(value) is False


@pytest.mark.parametrize('value', OWN_HOST_URLS)
def test_an_own_host_url_is_remote_but_not_semgrep_hosted(value):
    assert ms.is_own_rules_url(value) is True
    assert ms.is_semgrep_hosted_config(value) is False


@pytest.mark.parametrize('value', OWN_HOST_URLS)
def test_an_own_host_url_passes_the_switch_off_gates(value, babel_context):
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=value)
    assert settings.semgrep_rulesets == (value,)
    assert settings.semgrep_registry_ignored == ()
    assert ms.normalize_semgrep_rulesets(None, settings) == (value,)
    ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': value})
    argv = _argv({'semgrep_ruleset': value}, _settings())
    assert argv[argv.index('--config') + 1] == value and '--metrics' not in argv


@pytest.mark.parametrize('value', POD_PATHS)
def test_the_predicate_keeps_an_absolute_pod_path(value):
    assert ms.is_registry_config(value) is False
    assert ms.is_local_rules_path(value) is True


@pytest.mark.parametrize('value', MIXED_CASE + NOT_A_POD_PATH[:10])
def test_f1_the_gates_refuse_every_other_spelling_too(value, babel_context):
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET=value).semgrep_rulesets == (BUNDLED,)
    assert ms.normalize_semgrep_rulesets(None, _settings(MANUAL_SCAN_SEMGREP_RULESET=value)) == (BUNDLED,)
    with pytest.raises(ms.ManualScanConflict):
        ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': value})
    with pytest.raises(ms.ManualScanConflict):
        _argv({'semgrep_ruleset': value}, _settings())


def test_f1_a_pod_path_in_the_setting_still_runs_with_the_switch_off():
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET='/rules/semgrep').semgrep_rulesets == ('/rules/semgrep',)
    assert '--metrics' in _argv({'semgrep_ruleset': '/rules/semgrep'}, _settings())
    assert '--metrics' not in _argv({'semgrep_ruleset': 'p/default'}, _settings(**ON))


@pytest.mark.parametrize('value', ['auto', 'HTTPS://semgrep.dev/c/p/default', 'code'])
def test_f1_with_the_switch_on_a_remote_config_leaves_metrics_to_semgrep(value):
    assert '--metrics' not in _argv({'semgrep_ruleset': value}, _settings(**ON))


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


# -- F1: the Registry gate is a deny-list of four lower-case prefixes ---------------------------------------------------

@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + PRODUCT_NAMES)
def test_f1_the_setting_does_not_carry_a_remote_config_past_the_switch(value):
    """Switch off, `MANUAL_SCAN_SEMGREP_RULESET=<value>`: the rule sets a scan would use are the bundled rules."""
    assert _settings(MANUAL_SCAN_SEMGREP_RULESET=value).semgrep_rulesets == (BUNDLED,)


@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + PRODUCT_NAMES)
def test_f1_the_run_form_and_the_api_refuse_it_by_name(value, babel_context):
    """prepare_and_enqueue calls normalize_semgrep_rulesets(None, settings) for a scheduled scan, a webhook scan and an
    API call without `semgrep_rulesets`: with the switch off the answer must be the bundled rules, never the config."""
    chosen = ms.normalize_semgrep_rulesets(None, _settings(MANUAL_SCAN_SEMGREP_RULESET=value))
    assert chosen == (BUNDLED,)


@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + PRODUCT_NAMES)
def test_f1_a_frozen_remote_config_is_refused_at_the_queue_gate_and_at_the_argument_list(value, babel_context):
    with pytest.raises(ms.ManualScanConflict):
        ms.assert_semgrep_rules_allowed(_settings(), ['Semgrep'], {'semgrep_ruleset': value})
    with pytest.raises(ms.ManualScanConflict):
        _argv({'semgrep_ruleset': value}, _settings())
    with pytest.raises(ms.ManualScanConflict):
        _manifest({'semgrep_ruleset': value})


@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + OWN_HOST_URLS[:1])
def test_f1_is_registry_config_knows_what_semgrep_fetches(value):
    assert ms.is_registry_config(value)


@pytest.mark.parametrize('value', REMOTE_BUT_NOT_PREFIXED + OWN_HOST_URLS[:1])
def test_f1_connected_features_shows_the_download_when_the_switch_is_on(value):
    """With the switch on and the config written, Semgrep downloads it: the egress list must say so (today OFF)."""
    from services import outbound_registry as outbound

    class Service:
        def __init__(self, values):
            self.values = values

        def get(self, key, default=None):
            return self.values.get(key, default)

        get_strict = get

    values = {'MANUAL_SCAN_ENABLED': 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,Semgrep',
              'MANUAL_SCAN_SEMGREP_RULESET': value, **ON}
    assert outbound._semgrep_rules_state(Service(values)) == outbound.ON


@pytest.mark.parametrize('value', ['auto', 'HTTPS://semgrep.dev/c/p/default'])
def test_f1_readiness_says_an_idle_remote_config_is_idle(value, babel_context):
    from services.scan_readiness_service import _semgrep_rules_check
    row = _semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET=value))
    assert 'not used while Semgrep Registry rules are off' in row['detail']


def test_f1_a_sec_admin_can_write_the_setting_the_switch_does_not_guard_holds():
    """The reach of F1: the old settings page lets sec_admin write MANUAL_SCAN_SEMGREP_RULESET (inventory:
    editable_by admin, sec_admin) while the switch is admin only. Pins the premise, not a defect of its own."""
    from routes.config import SEC_ADMIN_SETTINGS_CATEGORIES, SETTINGS_KEY_CATEGORY
    from services import setting_registry
    assert SETTINGS_KEY_CATEGORY['MANUAL_SCAN_SEMGREP_RULESET'] in SEC_ADMIN_SETTINGS_CATEGORIES
    assert setting_registry.spec_for('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED').edit_role == 'admin'


# -- found fine: pins of what the review checked ---------------------------------------------------------------------

@pytest.mark.parametrize('value', ['p/default', 'P/default', 'r/python', 's/abc', 'https://semgrep.dev/c/p/default',
                                   'p/default,p/security-audit',
                                   'p/default\np/secrets', ' p/default ', '\xa0p/default'])
def test_prefixed_packs_never_reach_the_argument_list_holds(value):
    """Every spelling of a pack Semgrep resolves through is_registry_id/is_url that the application knows about. (The
    upper-case `P/default` is a local path for Semgrep, so it fetches nothing: it only fails with exit code 7.) A URL
    to an own rules host is not a pack and is pinned in tests/test_prod_02_f2_4_own_url.py."""
    parts = [part.strip() for part in value.replace('\n', ',').split(',') if part.strip()]
    expected_bundled = _settings(MANUAL_SCAN_SEMGREP_RULESET=value).semgrep_rulesets
    assert not any(ms.is_semgrep_hosted_config(part) for part in expected_bundled)
    if any(ms.is_semgrep_hosted_config(part) for part in parts):
        with pytest.raises(ms.ManualScanConflict):
            _argv({'semgrep_ruleset': value}, _settings())


def test_a_settings_object_that_cannot_be_read_reads_as_off_holds():
    class Broken:
        def get(self, key, default=None):
            raise RuntimeError('database unavailable')

        get_strict = get

    settings = ms.ManualScanSettings(service=Broken())
    assert settings.semgrep_registry_enabled is False
    assert settings.semgrep_rulesets == (BUNDLED,)


def test_a_job_queued_before_the_upgrade_is_refused_whole_holds():
    """Pins the behaviour F3 asks about: a Trivy + Semgrep job with p/default frozen is refused at Job build, so its
    Trivy task is lost with it."""
    from tests.test_air_04_semgrep_local_rules import _MANIFEST_SETTINGS, _Task, _job
    tasks = [_Task(1, 'Semgrep', ('sarif',)), _Task(2, 'Trivy', ('json',))]
    with pytest.raises(ms.ManualScanConflict):
        k8s.build_job_manifest(_job({'semgrep_ruleset': 'p/default'}), tasks,
                               callback_base_url='https://secops.example', callback_secret='cb', clone_secret='clone',
                               namespace='scan-runner', service_account='scan-runner',
                               settings=_settings(**_MANIFEST_SETTINGS))


# -- F2: the new registry key is missing from the SET-02 move-to-UI test's list of born-in-the-registry keys ------------


# -- F4: the generated user documentation still names p/default the default ---------------------------------------------

def test_f4_the_shown_default_of_the_rule_set_setting_is_not_the_registry_pack():
    """userdocs/tools/build_inventory.py reads SETTINGS_SHOWN_DEFAULTS, so the user guide's settings table says the
    default of MANUAL_SCAN_SEMGREP_RULESET is p/default, which is no longer what an empty setting means."""
    from routes.config import SETTINGS_SHOWN_DEFAULTS
    assert SETTINGS_SHOWN_DEFAULTS['MANUAL_SCAN_SEMGREP_RULESET'] == ms.SEMGREP_BUNDLED_RULES_PATH


# -- F5: a past job's page says an administrator turned the Registry rules on ------------------------------------------

def test_f5_a_job_that_ran_p_default_before_the_switch_existed_is_not_credited_to_an_administrator(babel_context):
    """The sentence reads the job's frozen configs only, and no job carries the switch. Every job frozen with p/default
    before 0.8.15 ran it as the code default; its page must not claim that an administrator turned anything on."""
    from services import scan_diagnostics_service as diagnostics
    sentence = str(diagnostics.semgrep_rule_source(['p/default']))
    assert 'administrator' not in sentence


# -- F6: What's new asks a role that cannot do it to do it -------------------------------------------------------------

def test_f6_the_whats_new_entry_is_for_the_role_that_can_turn_the_setting_on():
    from services import setting_registry, whats_new
    entry = next(item for item in whats_new.ENTRIES if str(item.title) == 'Semgrep starts with open rules')
    editors = {role for role in ('admin', 'sec_admin')
               if setting_registry.may_edit(setting_registry.spec_for('MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED'), role)}
    assert set(entry.roles) <= editors, 'the entry tells a role to turn on a setting it can only read'


# -- F7: the API contract says nothing about the new 409 -------------------------------------------------------------

def test_f7_the_api_contract_says_a_registry_pack_needs_the_switch():
    from services.api_v3_contract import _SCHEMAS
    text = _SCHEMAS['ScanRequest']['properties']['semgrep_rulesets']['description']
    assert 'Registry' in text


# -- F8: two texts still say that emptying the rules volume means the Registry ------------------------------------------

def test_f8_the_rules_volume_help_does_not_say_empty_means_the_registry(babel_context):
    from services import setting_registry
    help_text = str(setting_registry.spec_for('MANUAL_SCAN_SEMGREP_RULES_VOLUME').help)
    assert 'rules come from the registry at scan time' not in help_text


def test_f8_a_malformed_rules_volume_does_not_advise_clearing_it_for_the_registry(babel_context):
    from services.scan_readiness_service import _semgrep_rules_check
    row = _semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULES_VOLUME='nonsense'))
    assert row['status'] == 'blocked'
    assert 'clear it to use the Semgrep Registry' not in row['remediation']


# -- the switch itself: who, confirmation, audit (end to end, PostgreSQL) -----------------------------------------------

from tests.test_rpt_01_scan_report_routes import _Base  # noqa: E402

KEY = 'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED'
GROUP = 'scans|Runner'


class SwitchAndSettingEndToEnd(_Base):

    def stored(self, key):
        with self.app.app_context():
            from models import SystemSetting, db
            row = db.session.get(SystemSetting, key)
            return None if row is None else row.value

    def test_the_switch_needs_an_admin_a_confirmation_and_leaves_an_audit_row_holds(self):
        admin, sec_admin = self.client_as('rpt-admin'), self.client_as('rpt-secadmin')
        data = {'group': GROUP, KEY: 'true', f'original__{KEY}': 'false'}
        assert admin.post('/config/settings/registry/save', data=data).status_code == 302
        assert self.stored(KEY) is None, 'not saved without its confirmation'
        page = admin.get('/config/settings/scans').get_data(as_text=True)
        assert f'data-confirmation="{KEY}"' in page and 'Semgrep Rules License v1.0' in page
        confirmed = dict(data, **{f'confirm__{KEY}': 'yes'})
        sec_admin.post('/config/settings/registry/save', data=confirmed)
        assert self.stored(KEY) is None, 'a sec_admin cannot turn it on'
        admin.post('/config/settings/registry/save', data=confirmed)
        assert self.stored(KEY) == 'true'
        audits = [detail for *_, detail in self.audits('settings_update') if KEY in detail]
        assert audits and 'true' in audits[0]
        with self.app.app_context():
            assert ms.get_settings(self.app).semgrep_registry_enabled is True

    def test_the_switch_cannot_be_written_through_the_old_settings_page_holds(self):
        admin = self.client_as('rpt-admin')
        admin.post('/config/settings/update', data={'active_category': 'scans', KEY: 'true'})
        assert self.stored(KEY) is None

    def test_f1_a_sec_admin_writes_a_remote_config_and_scans_use_it_with_the_switch_off(self):
        sec_admin = self.client_as('rpt-secadmin')
        response = sec_admin.post('/config/settings/update', data={
            'active_category': 'scans', 'MANUAL_SCAN_SEMGREP_RULESET': 'auto'})
        assert response.status_code in (200, 302)
        assert self.stored('MANUAL_SCAN_SEMGREP_RULESET') == 'auto', 'premise: sec_admin may write the setting'
        assert self.stored(KEY) is None
        with self.app.app_context():
            settings = ms.get_settings(self.app)
            assert settings.semgrep_registry_enabled is False
            assert settings.semgrep_rulesets == (BUNDLED,)
            assert ms.normalize_semgrep_rulesets(None, settings) == (BUNDLED,)
