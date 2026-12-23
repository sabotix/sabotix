"""COMPOSE-TRUE-TEXTS: the readiness sentences about Semgrep rules and Grype's database are true in every dispatch mode.

`direct` mode builds Kubernetes Jobs itself: a ConfigMap or claim of rules and "the scan pod" are real there. In `runner`
mode the scan runner takes the scans, and a Docker Compose installation has no cluster, ConfigMap, claim or scan pod
(its in-process executor announces no volume), so the sentences there neither offer a rules volume nor name a pod.

Run with `vm_pytest.sh --guard-lite <wt> compose-texts tests/test_compose_true_readiness_texts.py -q -n 2`.
"""
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

import services.manual_scan_service as ms
from services.scan_readiness_service import _grype_db_check, _rules_volume_offered, _semgrep_rules_check
from tests.test_air_04_semgrep_local_rules import _settings

RUNNER = {'MANUAL_SCAN_DISPATCH_MODE': 'runner'}
BAD_VOLUME = {'MANUAL_SCAN_SEMGREP_RULES_VOLUME': 'claim-without-a-kind'}
KUBERNETES_WORDS = ('ConfigMap', 'claim', 'MANUAL_SCAN_SEMGREP_RULES_VOLUME', 'pod')


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


def _runner(volumes=None, paused=False, info=True):
    features = {} if volumes is None else {'volumes': volumes}
    return SimpleNamespace(paused=paused, info={'features': features} if info else None)


IN_PROCESS = _runner([])                                  # the Compose runner: it announces no volume
KUBERNETES = _runner(['semgrep-rules'])                   # a Kubernetes runner configured with a rules volume


def _no_kubernetes_words(text):
    return not any(word in text for word in KUBERNETES_WORDS)


# -- who can use a rules volume ---------------------------------------------------------------------------------------

def test_direct_mode_offers_the_volume_whatever_the_runners_say():
    assert _rules_volume_offered(_settings()) is True
    assert _rules_volume_offered(_settings(), [IN_PROCESS]) is True


def test_runner_mode_offers_it_only_when_an_unpaused_runner_announces_it():
    assert _rules_volume_offered(_settings(**RUNNER), []) is False
    assert _rules_volume_offered(_settings(**RUNNER), None) is False
    assert _rules_volume_offered(_settings(**RUNNER), [IN_PROCESS]) is False
    assert _rules_volume_offered(_settings(**RUNNER), [_runner(None), _runner(info=False)]) is False
    assert _rules_volume_offered(_settings(**RUNNER), [_runner(['semgrep-rules'], paused=True)]) is False
    assert _rules_volume_offered(_settings(**RUNNER), [IN_PROCESS, KUBERNETES]) is True


# -- the bundled rules sentence -------------------------------------------------------------------------------------

def test_direct_mode_keeps_the_configmap_sentence(babel_context):
    row = _semgrep_rules_check(_settings())
    assert row['status'] == 'warning'
    assert 'ConfigMap or claim (MANUAL_SCAN_SEMGREP_RULES_VOLUME)' in row['remediation']


def test_runner_mode_without_a_rules_volume_names_no_configmap_or_claim(babel_context):
    for runners in ([], [IN_PROCESS]):
        row = _semgrep_rules_check(_settings(**RUNNER), None, runners)
        assert row['status'] == 'warning' and 'bundled open rules' in row['detail']
        assert _no_kubernetes_words(row['remediation']), row['remediation']
        assert 'MANUAL_SCAN_SEMGREP_RULESET' in row['remediation']
        assert 'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED' in row['remediation']
        assert 'Semgrep Rules License' in row['remediation']


def test_runner_mode_with_a_rules_volume_runner_keeps_the_configmap_sentence(babel_context):
    row = _semgrep_rules_check(_settings(**RUNNER), None, [IN_PROCESS, KUBERNETES])
    assert 'ConfigMap or claim (MANUAL_SCAN_SEMGREP_RULES_VOLUME)' in row['remediation']


# -- a rules volume value nobody can read ---------------------------------------------------------------------------

def test_a_bad_volume_value_offers_a_claim_only_where_one_exists(babel_context):
    direct = _semgrep_rules_check(_settings(**BAD_VOLUME))
    assert direct['status'] == 'blocked' and 'ConfigMap or claim holding the rules' in direct['remediation']
    runner = _semgrep_rules_check(_settings(**RUNNER, **BAD_VOLUME), None, [IN_PROCESS])
    assert runner['status'] == 'blocked'
    assert runner['remediation'].startswith('Clear it to use the bundled open rules')
    assert 'ConfigMap' not in runner['remediation'] and 'claim' not in runner['remediation']
    supplied = _semgrep_rules_check(_settings(**RUNNER, **BAD_VOLUME), None, [KUBERNETES])
    assert 'ConfigMap or claim holding the rules' in supplied['remediation']


# -- Grype's database -----------------------------------------------------------------------------------------------

def test_the_grype_row_names_the_scan_pod_in_direct_mode_only(babel_context):
    direct = _grype_db_check(_settings(MANUAL_SCAN_SCANNERS='Grype'))
    assert direct['status'] == 'ready'
    assert 'scan pod' in direct['detail'] and 'grype.anchore.io' in direct['detail']
    runner = _grype_db_check(_settings(MANUAL_SCAN_SCANNERS='Grype', **RUNNER))
    assert runner['status'] == 'ready'
    assert 'grype.anchore.io' in runner['detail'] and 'port 443' in runner['detail']
    assert 'pod' not in runner['detail'] and 'volume' not in runner['detail'] and 'every scan' not in runner['detail']


def test_the_offline_refusal_row_is_the_same_in_both_modes(babel_context):
    for extra in ({}, RUNNER):
        row = _grype_db_check(_settings(MANUAL_SCAN_SCANNERS='Grype', MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db',
                                        **extra))
        assert row['status'] == 'warning' and ms.GRYPE_OFFLINE_REFUSAL in row['detail']


def test_the_settings_text_no_longer_says_a_scan_always_downloads_grypes_database():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'templates', 'settings.html')
    text = open(path, encoding='utf-8').read()
    assert 'which it downloads for every scan' not in text
    assert 'a scan runner that keeps its own scanner data keeps a copy and refreshes it' in text
