"""PROD-02-F2-4 rush review: a Semgrep config is shown masked wherever a page or a stored error prints it.

Ingest masks the runner's `ruleset_version` (`manual_scan_callback_service._stored_ruleset_version`), but the job page's
"Rule source" line, a failed task's stored error and Scan readiness printed the frozen configs as they were. They now go
through `scan_diagnostics_service._shown_config`: the URL login is dropped and the rest masked by `redact_log`.
"""
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import scan_diagnostics_service as diagnostics  # noqa: E402
from tests.test_air_04_semgrep_local_rules import _settings  # noqa: E402

LOGIN_URL = 'https://user:secret@rules.internal/x'
SHOWN = 'https://rules.internal/x'


@pytest.fixture
def babel_context():
    from flask import Flask
    from flask_babel import Babel
    app = Flask(__name__)
    Babel(app)
    with app.app_context():
        yield


@pytest.mark.parametrize('config, shown', [
    (LOGIN_URL, SHOWN),
    ('HTTPS://glpat-abcdefgh@rules.internal/x', SHOWN),                  # a token as the user name
    ('https://rules.internal/x?token=abc', 'https://rules.internal/x?token=[REDACTED]'),
    ('p/default', 'p/default'),
    ('/opt/scan-runner/rules/bundled', '/opt/scan-runner/rules/bundled'),
])
def test_the_shown_config_drops_the_login_and_masks_the_rest(config, shown):
    assert diagnostics._shown_config(config) == shown


def test_the_rule_source_sentence_never_carries_the_login():
    for configs in ([LOGIN_URL], ['https://user:secret@semgrep.dev/c/p/x'], [LOGIN_URL, 'p/default']):
        sentence = diagnostics.semgrep_rule_source(configs)
        assert 'secret' not in str(sentence) and 'secret' not in repr(sentence.params), configs
    assert str(diagnostics.semgrep_rule_source([LOGIN_URL])) == f'Rule source: {SHOWN}.'


def test_the_exit_code_7_sentence_never_carries_the_login():
    sentence = diagnostics.explain_exit_code('Semgrep', 7, configs=[LOGIN_URL])
    assert SHOWN in str(sentence) and 'secret' not in str(sentence)


def test_the_job_page_line_never_carries_the_login(babel_context):
    from routes.manual_scans import _semgrep_rule_source_text
    job = SimpleNamespace(config_snapshot={'scanners': ['Semgrep'], 'semgrep_ruleset': LOGIN_URL})
    text = _semgrep_rule_source_text(job)
    assert SHOWN in text and 'secret' not in text


def test_readiness_never_carries_the_login(babel_context):
    from services.scan_readiness_service import _semgrep_rules_check
    row = _semgrep_rules_check(_settings(MANUAL_SCAN_SEMGREP_RULESET=LOGIN_URL))
    assert SHOWN in row['detail'] and 'secret' not in row['detail']
