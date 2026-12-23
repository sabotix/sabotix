"""RUNNER-01 F6: a refused Kubernetes call says why, in the runner's log line, and only in it.

The API server's Status body names the admission policy and its rule (`message`) and the fields it refused
(`details.causes`). The runner's error text carries the message cut to MESSAGE_MAX_CHARS on one line without control
characters, and the `field` and `reason` of up to CAUSES_MAX causes. For a Secret or a ConfigMap it carries the cause
names only, never a message (a validation message can quote the value it refused). What the dashboard shows for the
attempt stays the fixed `executor_error` sentence: the protocol has no free text.
"""
import pytest

import services.runner_lease_service as lease
from tests.runner_01_k8s_support import RecordingSink, api_module, protocol
from tests.test_runner_01_k8s_executor import _setup

POLICY = ("ValidatingAdmissionPolicy 'scan-runner-build-sandbox' with binding 'k44-scan-runner-build-sandbox' denied "
          "request: Every container except the build sandbox runs the one runner image (rule 5).")


class _Refusing:
    """A transport that answers every call with one status and body, and remembers the calls."""

    def __init__(self, status, body):
        self.status, self.body, self.calls = status, body, []

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        return self.status, self.body


def _refused(path_kind, body, status=422):
    api = api_module.KubernetesApi('ns', _Refusing(status, body))
    with pytest.raises(api_module.ApiError) as caught:
        if path_kind == 'jobs':
            api.create_job({'metadata': {'name': 'mscan-1-1'}})
        elif path_kind == 'secrets':
            api.apply_secret({'metadata': {'name': 'cb'}, 'data': {'token': 'c2VjcmV0'}})
        else:
            api.apply_config_map({'metadata': {'name': 'cm'}, 'data': {'a': 'b'}})
    return caught.value


def test_a_refused_job_create_names_the_policy_and_the_rule():
    error = _refused('jobs', {'kind': 'Status', 'reason': 'Invalid', 'message': POLICY})
    assert str(error) == f'Kubernetes API POST jobs failed (422 Invalid): {POLICY}'
    assert error.status == 422


def test_without_a_message_the_sentence_is_what_it_was():
    assert str(_refused('jobs', {'reason': 'Invalid'})) == 'Kubernetes API POST jobs failed (422 Invalid).'
    assert str(_refused('jobs', None, 500)) == 'Kubernetes API POST jobs failed (500).'
    assert str(_refused('jobs', 'not an object', 500)) == 'Kubernetes API POST jobs failed (500).'
    assert str(_refused('jobs', {'message': 7, 'details': ['x']}, 500)) == 'Kubernetes API POST jobs failed (500).'


def test_the_message_is_one_line_without_control_characters_and_cut():
    nasty = 'first\nsecond\r\n\tthird\x00\x1b[31mred\x07 \u2028 line\u202e end'
    text = str(_refused('jobs', {'reason': 'Invalid', 'message': nasty}))
    assert '\n' not in text and '\r' not in text and '\t' not in text
    assert all(ch.isprintable() for ch in text)
    assert 'first second third' in text and '  ' not in text

    long_text = str(_refused('jobs', {'reason': 'Invalid', 'message': 'x' * 5000}))
    message = long_text.split('): ', 1)[1]
    assert len(message) == api_module.MESSAGE_MAX_CHARS and message.endswith('...')


def test_a_message_that_fits_is_not_cut():
    exactly = 'y' * api_module.MESSAGE_MAX_CHARS
    assert str(_refused('jobs', {'reason': 'Invalid', 'message': exactly})).endswith(exactly)


def test_the_reason_must_still_be_one_alphanumeric_word():
    assert str(_refused('jobs', {'reason': 'Not a word\n', 'message': 'm'})) == 'Kubernetes API POST jobs failed (422): m'


def test_the_causes_are_named_by_field_and_reason_and_bounded():
    causes = [{'field': f'spec.template.spec.containers[{i}].image', 'reason': 'FieldValueInvalid',
               'message': f'cause message {i}'} for i in range(9)]
    text = str(_refused('jobs', {'reason': 'Invalid', 'message': 'm', 'details': {'causes': causes}}))
    assert text.count('FieldValueInvalid') == api_module.CAUSES_MAX
    assert 'containers[4].image' in text and 'containers[5].image' not in text
    assert 'cause message' not in text
    cut = str(_refused('jobs', {'reason': 'Invalid', 'details': {'causes': [{'field': 'f' * 500, 'reason': 'r' * 500}]}}))
    assert cut == ('Kubernetes API POST jobs failed (422 Invalid): '
                   f"[causes: {'f' * (api_module.CAUSE_FIELD_MAX_CHARS - 3)}... "
                   f"{'r' * (api_module.CAUSE_REASON_MAX_CHARS - 3)}...]")


@pytest.mark.parametrize('kind', ['secrets', 'configmaps'])
def test_a_secret_or_config_map_refusal_never_carries_a_message(kind):
    quoted = 'data[token]: Invalid value: "c2VjcmV0LXZhbHVl"'
    body = {'reason': 'Invalid', 'message': f'Secret "cb" is invalid: {quoted}',
            'details': {'causes': [{'field': 'data[token]', 'reason': 'FieldValueInvalid', 'message': quoted}]}}
    text = str(_refused(kind, body))
    assert 'c2VjcmV0LXZhbHVl' not in text and 'Invalid value' not in text and 'is invalid' not in text
    assert text == f'Kubernetes API POST {kind} failed (422 Invalid): [causes: data[token] FieldValueInvalid]'


def test_the_replace_of_a_secret_is_held_to_the_same_rule():
    class Conflict(_Refusing):
        def request(self, method, path, body=None):
            self.calls.append((method, path))
            if method == 'POST':
                return 409, {'reason': 'AlreadyExists'}
            return 422, {'reason': 'Invalid', 'message': 'data[token]: Invalid value: "c2VjcmV0"'}
    api = api_module.KubernetesApi('ns', Conflict(0, None))
    with pytest.raises(api_module.ApiError) as caught:
        api.apply_secret({'metadata': {'name': 'cb'}, 'data': {}})
    assert str(caught.value) == 'Kubernetes API PUT secrets failed (422 Invalid).'


def test_a_refused_job_reaches_the_runner_log_and_the_dashboard_gets_only_the_fixed_reason():
    """The executor lets the error out; the agent loop's `log.exception` prints it (the text above), and the one thing it
    reports is `executor_error`, whose dashboard sentence is fixed."""
    answer, executor, fake, _direct = _setup('mixed/feed-off')
    original = fake.request

    def refuse_jobs(method, path, body=None):
        if method == 'POST' and path.rstrip('/').endswith('/jobs'):
            fake.calls.append((method, path))
            return 422, {'kind': 'Status', 'reason': 'Invalid', 'message': POLICY}
        return original(method, path, body)
    fake.request = refuse_jobs
    with pytest.raises(api_module.ApiError) as caught:
        executor.start(answer, RecordingSink())
    assert POLICY in str(caught.value)
    assert fake.objects['secrets'] == {} and fake.objects['jobs'] == {}       # what start wrote is deleted
    assert protocol.REASON_EXECUTOR_ERROR in protocol.FAILURE_REASONS
    sentence = lease.RUNNER_FAILURE_SENTENCES[protocol.REASON_EXECUTOR_ERROR]
    assert 'policy' not in str(sentence).lower() and 'admission' not in str(sentence).lower()
