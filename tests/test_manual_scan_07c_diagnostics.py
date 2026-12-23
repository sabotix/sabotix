"""MS-07C part 3 (owner decision t58, K4 a): the failed image scan's sentence, written on the application side.

Plan: internal plan MANUAL-SCAN-07C, section 3.4.

- A failed Trivy Image run whose redacted last output shows the registry of the IMAGE refused it gets one fixed sentence
  with the registry host only: no log text, no exception text, the same sentence with a profile and without one.
- Output that names the vulnerability database keeps the database sentence; other scanners and other exit codes are
  not touched.
- The credential is masked wherever the scan page keeps scanner output.
"""
from types import SimpleNamespace

import pytest

from services import scan_diagnostics_service as diag

HOST = 'harbor.corp.example'
IMAGE = f'{HOST}/team/api@sha256:' + 'd' * 64
CREDENTIAL = 'oci-cred-3c4d5e-never-shown'
SENTENCE = ('The registry did not serve the image: it needs a credential this installation does not have for '
            f'{HOST}, or refused the one it has. Add or check the registry under Package Registries.')

PULL_FAILURES = [
    f'FATAL Fatal error image scan error: scan error: unable to initialize a scanner: remote error: GET '
    f'https://{HOST}/v2/team/api/manifests/sha256:dd: UNAUTHORIZED: authentication required',
    f'remote error: GET https://{HOST}/v2/team/api/manifests/sha256:dd: DENIED: requested access to the resource is denied',
    f'GET https://{HOST}/v2/token?scope=repository:team/api:pull: unexpected status code 401 Unauthorized',
    f'GET https://{HOST}/v2/team/api/manifests/sha256:dd: unexpected status code 403 Forbidden',
]
# `MANIFEST_UNKNOWN` / `NAME_UNKNOWN` are no refusal: the registry has no such image (tests/test_ms_image_not_in_registry.py).


def _job(**snapshot):
    return SimpleNamespace(config_snapshot=dict({'image_target': IMAGE}, **snapshot), tasks=[])


def _task(scanner='Trivy Image'):
    return SimpleNamespace(scanner=scanner, image=None, image_digest=None, scope_paths=[IMAGE] if scanner == 'Trivy Image' else [])


def _messages(errors):
    return [error.user_message() if hasattr(error, 'user_message') else str(error) for error in errors]


@pytest.mark.parametrize('output', PULL_FAILURES)
def test_a_refused_image_pull_gets_the_fixed_sentence_with_the_host_only(output):
    errors = diag.scanner_failure_errors(_job(), _task(), 1, output=output)
    messages = _messages(errors)
    assert SENTENCE in messages
    # the log text is not repeated on the page: the fixed sentence stands alone
    assert not any("scanner's last output" in message for message in messages)
    assert not any('UNAUTHORIZED' in message or 'manifests' in message for message in messages)


def test_the_sentence_is_the_same_with_a_profile_and_without_one():
    without = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=PULL_FAILURES[0]))
    with_profile = _messages(diag.scanner_failure_errors(
        _job(image_registry_profile='Harbor', image_registry_id=4, image_registry_host=HOST), _task(), 1,
        output=PULL_FAILURES[0]))
    assert without == with_profile
    assert SENTENCE in without


def test_the_host_comes_from_the_job_never_from_the_output():
    output = 'GET https://evil.example/v2/x/manifests/sha256:dd: UNAUTHORIZED'
    messages = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=output))
    assert SENTENCE in messages
    assert not any('evil.example' in message for message in messages)


def test_the_host_of_docker_hub_reads_docker_io_and_an_image_with_no_registry_is_docker_hub():
    job = SimpleNamespace(config_snapshot={'image_target': 'team/api@sha256:' + 'd' * 64}, tasks=[])
    (message,) = [m for m in _messages(diag.scanner_failure_errors(job, _task(), 1, output='UNAUTHORIZED'))
                  if m.startswith('The registry did not serve the image')]
    assert 'for docker.io,' in message


def test_the_sentence_is_a_msgid_with_its_host_so_the_page_can_translate_it():
    error = diag.image_registry_refusal(_job(), _task(), 1, PULL_FAILURES[0])
    assert error.i18n['msgid'] == diag.IMAGE_REGISTRY_REFUSAL
    assert error.i18n['params'] == {'host': HOST}
    assert str(error) == SENTENCE


@pytest.mark.parametrize('output', [
    'FATAL init error: DB error: failed to download vulnerability DB: OCI artifact error: GET '
    'https://ghcr.io/v2/token: unexpected status code 401 Unauthorized',
    'failed to download java DB: GET https://mirror.example/v2/trivy-java-db/manifests/1: UNAUTHORIZED',
])
def test_a_failure_that_names_the_vulnerability_database_keeps_its_own_sentence(output):
    errors = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=output))
    assert SENTENCE not in errors
    assert any('could not download its vulnerability database' in message for message in errors) or any(
        "scanner's last output" in message for message in errors)


@pytest.mark.parametrize('scanner, code, output', [
    ('Trivy', 1, PULL_FAILURES[0]),                                   # another scanner
    ('Trivy Image', 0, PULL_FAILURES[0]),                             # not a failure
    ('Trivy Image', None, PULL_FAILURES[0]),
    ('Trivy Image', 137, PULL_FAILURES[0]),                           # a signal has its own sentence
    ('Trivy Image', 143, PULL_FAILURES[0]),
    ('Trivy Image', 1, ''),                                           # nothing to read
    ('Trivy Image', 1, 'FATAL Fatal error: open /tmp/x: no space left on device'),
    ('Trivy Image', 1, 'FATAL open /tmp/trivy-cache/x: permission denied at line 401 of the cache'),
    ('Trivy Image', 1, 'FATAL line 403 of the log says nothing about a registry'),
])
def test_nothing_else_gets_the_registry_sentence(scanner, code, output):
    assert diag.image_registry_refusal(_job(), _task(scanner), code, output) is None
    assert SENTENCE not in _messages(diag.scanner_failure_errors(_job(), _task(scanner), code, output=output))


def test_an_output_that_is_not_a_pull_failure_still_shows_the_scanners_last_output_redacted():
    output = f'FATAL Fatal error: something else password={CREDENTIAL}'
    messages = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=output))
    assert any("scanner's last output" in message for message in messages)
    assert not any(CREDENTIAL in message for message in messages)


def test_the_sentence_carries_no_exception_or_log_text_and_no_credential_word():
    error = diag.image_registry_refusal(_job(), _task(), 1, f'UNAUTHORIZED password {CREDENTIAL} /v2/secret/path')
    text = str(error)
    for forbidden in (CREDENTIAL, '/v2/', 'secret/path', 'password', 'Traceback'):
        assert forbidden not in text
    assert text == SENTENCE


def test_a_missing_or_odd_host_still_gives_a_sentence_and_never_the_output():
    job = SimpleNamespace(config_snapshot={}, tasks=[])
    task = SimpleNamespace(scanner='Trivy Image', image=None, image_digest=None, scope_paths=[])
    error = diag.image_registry_refusal(job, task, 1, 'UNAUTHORIZED: bad_host/x')
    assert error is not None and 'for unknown,' in str(error)
    job = SimpleNamespace(config_snapshot={'image_target': 'bad_host.example/x@sha256:' + 'd' * 64}, tasks=[])
    assert 'for unknown,' in str(diag.image_registry_refusal(job, task, 1, 'UNAUTHORIZED'))


def test_the_existing_database_registry_sentences_are_what_they_were():
    paid = diag.trivy_registry_refusal('Trivy', 1, 'unexpected status code 402 Payment Required')
    assert 'HTTP 402' in paid.user_message()
    login = diag.trivy_registry_refusal('Trivy Image', 1, 'UNAUTHORIZED: authentication required')
    assert 'HTTP 401' in login.user_message()
