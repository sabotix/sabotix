"""RUNNER-01 part 4.2b: the Kubernetes executor's own check of a job answer, before anything is created in the cluster
(scan-runner/runner_agent/executors/kubernetes/admission.py).

The answers are the real ones: `scan_job_plan.build_plan` for a runner whose executor is `kubernetes`, through JSON
(tests/test_runner_01_k8s_answer.py), and the runner is configured with the values the direct path renders with
(tests/runner_01_k8s_support.options_for). Locked here:

* every Job of the golden fixture and outside it (feed mode with the five `subPath`s, the `maven` mount and the feed
  registry Secret included) is admitted by a runner configured with the matching names;
* the isolation rules keep refusing what they refuse on the direct path: another mount of the scanner database volume
  (another `subPath`, none, a container that may not have it), a claim that is not read-only, a credential where it
  does not belong;
* the runner's own rules (design 9.1): an image that is not pinned (the runner's, ZAP's, the build sandbox's), a volume
  or Secret name the runner was not configured with, a provided volume it does not supply, an unknown command, a
  command in the wrong image, an upload step that names its dashboard address, a label of the runner's own, an answer
  without `pod`, or one the renderer cannot read;
* a refusal is `runner_refused` and its sentences carry no value of a credential.
"""
import copy
import logging

import pytest

from tests import test_runner_01_k8s_answer as answers
from tests import test_runner_01_render_parity as parity
from tests.runner_01_k8s_support import (RUNNER_ID, admission, base, cluster_module, environ_for, options_for,
                                         protocol)

ConfigError = cluster_module.ConfigError


def _setup(name, **option_changes):
    """(answer, settings) for a case: the dashboard's answer and a runner configured to match it."""
    job, tasks, kwargs, _ = answers._case(name)
    answer = answers._answer(job, kwargs)
    runner, _cluster = answers._runner_cluster(job, tasks, kwargs)
    options = options_for(answer, runner)
    for key, value in option_changes.items():
        if value is None:
            options.pop(key, None)
        else:
            options[key] = value
    return answer, cluster_module.ClusterSettings(options, environ=environ_for(runner))


def _pod_step(answer, name):
    return next(step for step in answer[protocol.JOB_POD][protocol.POD_STEPS] if step[protocol.POD_STEP_NAME] == name)


def _pod_volume(answer, name):
    return next(volume for volume in answer[protocol.JOB_POD][protocol.POD_VOLUMES] if volume['name'] == name)


def _refused(answer, settings):
    problems = admission.violations(answer, settings, RUNNER_ID)
    assert problems, 'the answer was admitted'
    with pytest.raises(base.Refusal) as caught:
        admission.prepare(answer, settings, RUNNER_ID)
    assert caught.value.reason == protocol.REASON_RUNNER_REFUSED
    return problems


@pytest.mark.parametrize('name', parity.CASES)
def test_every_job_is_admitted_by_a_runner_configured_with_its_names(name):
    answer, settings = _setup(name)
    assert admission.violations(answer, settings, RUNNER_ID) == []
    prepared = admission.prepare(answer, settings, RUNNER_ID)
    assert prepared.job_name == f'mscan-{answer["id"]}-{answer["attempt"]}'


def test_the_feed_mode_job_keeps_its_five_sub_paths_its_maven_mount_and_the_feed_login():
    answer, settings = _setup('feed-mode/five-sub-paths')
    manifest = admission.prepare(answer, settings, RUNNER_ID).manifest
    mounts = [(container['name'], mount) for container in manifest['spec']['template']['spec']['initContainers']
              for mount in container['volumeMounts'] if mount['name'] == 'scanner-db']
    assert sorted(mount['subPath'] for _name, mount in mounts) == ['depcheck', 'maven', 'osv', 'trivy/db',
                                                                   'trivy/java-db']
    assert all(mount['readOnly'] is True for _name, mount in mounts)
    assert ('scanner-trivy', {'name': 'scanner-db', 'mountPath': '/tmp/.m2/repository', 'subPath': 'maven',
                              'readOnly': True}) in mounts
    # A feed registry login is mounted only from the Secret the runner is configured with.
    answer, settings = _setup('trivy/feed-on-mirror-login')
    volumes = admission.prepare(answer, settings, RUNNER_ID).manifest['spec']['template']['spec']['volumes']
    feed = next(volume for volume in volumes if volume['name'] == 'feed-registry')
    assert feed == {'name': 'feed-registry', 'secret': {'secretName': 'feed-login', 'items': [
        {'key': '.dockerconfigjson', 'path': 'config.json'}], 'defaultMode': 0o440}}


# -- the isolation rules, unchanged -------------------------------------------------------------------------------------

def test_another_mount_of_the_scanner_database_is_refused():
    answer, settings = _setup('feed-mode/five-sub-paths')
    trivy = _pod_step(answer, 'scanner-trivy')

    other_sub_path = copy.deepcopy(answer)
    mount = next(m for m in _pod_step(other_sub_path, 'scanner-trivy')[protocol.POD_STEP_MOUNTS]
                 if m['volume'] == 'scanner-db')
    mount['sub_path'] = '.stage'
    assert any('scanner-db' in problem for problem in _refused(other_sub_path, settings))

    whole_volume = copy.deepcopy(answer)
    mount = next(m for m in _pod_step(whole_volume, 'scanner-trivy')[protocol.POD_STEP_MOUNTS]
                 if m['volume'] == 'scanner-db')
    del mount['sub_path']
    _refused(whole_volume, settings)

    writable = copy.deepcopy(answer)
    mount = next(m for m in _pod_step(writable, 'scanner-trivy')[protocol.POD_STEP_MOUNTS]
                 if m['volume'] == 'scanner-db')
    mount['read_only'] = False
    assert any('read-only' in problem for problem in _refused(writable, settings))

    root = copy.deepcopy(answer)
    _pod_step(root, 'uploader')[protocol.POD_STEP_MOUNTS].append(
        {'volume': 'scanner-db', 'path': '/db', 'read_only': True})
    _refused(root, settings)
    assert trivy is _pod_step(answer, 'scanner-trivy')
    assert admission.violations(answer, settings, RUNNER_ID) == []      # the original is untouched and admitted


def test_a_claim_that_is_not_read_only_is_refused():
    answer, settings = _setup('trivy/feed-on-volume')
    _pod_volume(answer, 'scanner-db')['read_only'] = False
    assert any('read-only' in problem for problem in _refused(answer, settings))


def test_a_credential_where_it_does_not_belong_is_refused():
    # The runner's own rule: the clone credential is the checkout's alone, the callback credential the upload's alone.
    answer, settings = _setup('mixed/feed-off')
    _pod_step(answer, 'scanner-trivy')[protocol.POD_STEP_MOUNTS].append(
        {'volume': 'clone-credential', 'path': '/var/run/secrets/secops-clone', 'read_only': True})
    assert any('clone credential' in problem for problem in _refused(answer, settings))
    answer, settings = _setup('mixed/feed-off')
    _pod_step(answer, 'scanner-semgrep')[protocol.POD_STEP_MOUNTS].append(
        {'volume': 'callback-credential', 'path': '/var/run/secrets/secops-callback', 'read_only': True})
    assert any('callback credential' in problem for problem in _refused(answer, settings))
    # The renderer's rule: the build sandbox mounts none of the scan's volumes (here the scanners' `tmp`).
    answer, settings = _setup('dependency-check/build-sandbox')
    _pod_step(answer, 'build-sandbox')[protocol.POD_STEP_MOUNTS].append({'volume': 'tmp', 'path': '/scan-tmp'})
    assert admission._answer_rules(answer, settings) == []
    _refused(answer, settings)


# -- the runner's own rules ---------------------------------------------------------------------------------------------

def test_an_unpinned_image_is_refused():
    answer, settings = _setup('dast/passive')
    answer[protocol.JOB_IMAGES][protocol.IMAGE_ZAP] = 'zaproxy/zap-stable:latest'
    assert any('pinned' in problem for problem in _refused(answer, settings))

    answer, settings = _setup('dependency-check/build-sandbox')
    answer[protocol.JOB_IMAGES][protocol.IMAGE_BUILD] = 'registry.example/scan-build-sandbox:1'
    _refused(answer, settings)

    # The runner's own image: the runner does not start with one that is not pinned (design 6.4).
    _answer, settings = _setup('trivy/feed-off')
    for image in ('registry.example/scan-runner:latest', 'registry.example/scan-runner@sha256:abc', ''):
        with pytest.raises(ConfigError):
            cluster_module.ClusterSettings({'namespace': 'scan-runner', 'image': image,
                                            'callback_url': 'https://dash.example'})


@pytest.mark.parametrize('name, option, value', [
    ('trivy/feed-on-volume', 'scanner_db_volume', 'pvc/another-claim'),
    ('trivy/feed-on-volume', 'scanner_db_volume', None),
    ('semgrep/feed-on-volume', 'semgrep_rules_volume', 'pvc/semgrep-rules'),
    ('semgrep/feed-on-volume', 'semgrep_rules_volume', 'configmap/other-rules'),
    ('semgrep/feed-on-volume', 'semgrep_rules_volume', None),
    ('trivy/feed-on-mirror-login', 'feed_credential_secret', 'another-login'),
    ('trivy/feed-on-mirror-login', 'feed_credential_secret', None),
])
def test_a_volume_or_secret_the_runner_was_not_configured_with_is_refused(name, option, value):
    answer, settings = _setup(name, **{option: value})
    problems = _refused(answer, settings)
    assert any('volume' in problem for problem in problems)


def test_a_provided_volume_the_runner_does_not_supply_is_refused():
    answer, settings = _setup('trivy/feed-on-volume')
    answer[protocol.JOB_POD][protocol.POD_VOLUMES].append(
        {'name': 'host-data', 'type': 'provided', 'source': {'kind': 'pvc', 'name': 'host-data'}, 'read_only': True})
    assert any('host-data' in problem for problem in _refused(answer, settings))


def test_an_unknown_command_or_a_command_in_the_wrong_image_is_refused():
    answer, settings = _setup('trivy/feed-off')
    answer[protocol.JOB_STEPS][1][protocol.STEP_COMMAND] = 'shell'
    assert any('unknown command' in problem for problem in _refused(answer, settings))

    answer, settings = _setup('trivy/feed-off')
    answer[protocol.JOB_STEPS][0][protocol.STEP_IMAGE] = protocol.IMAGE_ZAP
    _refused(answer, settings)


def test_an_upload_step_that_names_its_dashboard_is_refused():
    answer, settings = _setup('trivy/feed-off')
    uploader = next(step for step in answer[protocol.JOB_STEPS]
                    if step[protocol.STEP_COMMAND] == protocol.COMMAND_UPLOAD_REPORT)
    uploader[protocol.STEP_ARGS] = [protocol.UPLOAD_CALLBACK_FLAG, 'https://elsewhere.example'] + \
        uploader[protocol.STEP_ARGS]
    assert any('dashboard address' in problem for problem in _refused(answer, settings))


@pytest.mark.parametrize('label', ['secops.io/runner', 'secops.io/manual-scan-job', 'app.kubernetes.io/managed-by'])
def test_a_label_of_the_runners_own_is_refused(label):
    answer, settings = _setup('trivy/feed-off')
    answer[protocol.JOB_POD][protocol.POD_LABELS][label] = '8'
    assert any(label in problem for problem in _refused(answer, settings))


def test_an_answer_without_pod_or_one_that_cannot_be_rendered_is_refused():
    answer, settings = _setup('trivy/feed-off')
    no_pod = copy.deepcopy(answer)
    del no_pod[protocol.JOB_POD]
    assert _refused(no_pod, settings) == ['the job answer has no pod (it is not for a Kubernetes runner)']
    not_an_object = dict(copy.deepcopy(answer), **{protocol.JOB_POD: []})
    _refused(not_an_object, settings)
    out_of_order = copy.deepcopy(answer)
    out_of_order[protocol.JOB_POD][protocol.POD_STEPS].reverse()
    assert any('cannot be rendered' in problem for problem in _refused(out_of_order, settings))
    unknown_credential = copy.deepcopy(answer)
    unknown_credential[protocol.JOB_POD][protocol.POD_VOLUMES].append(
        {'name': 'other', 'type': 'credential', 'credential': 'other', 'mode': 0o400})
    _refused(unknown_credential, settings)


def test_a_refusal_names_no_credential_value(caplog):
    caplog.set_level(logging.DEBUG)
    texts = []
    answer, settings = _setup('trivy-image/registry-login-and-ca')
    answer[protocol.JOB_POD][protocol.POD_LABELS]['secops.io/runner'] = '8'           # the runner's own rule
    texts += _refused(answer, settings)
    answer, settings = _setup('trivy-image/registry-login-and-ca')
    _pod_volume(answer, 'callback-credential')['mode'] = 0o777                          # the renderer's rule
    texts += _refused(answer, settings)
    assert any('0440' in text for text in texts)
    text = '\n'.join(texts + [record.getMessage() for record in caplog.records])
    for value in answers.SECRET_VALUES + ('registry-ca-for-the-answer-test', 'image-login-value-for-the-answer-test'):
        assert value not in text


def test_the_settings_refuse_what_is_not_a_cluster_name():
    good = {'namespace': 'scan-runner', 'image': 'registry.example/scan-runner@sha256:' + 'b' * 64,
            'callback_url': 'https://dash.example'}
    cluster_module.ClusterSettings(good)
    for change in ({'namespace': 'Scan_Runner'}, {'namespace': None}, {'service_account': 'a/b'},
                   {'scanner_db_volume': 'configmap/scanner-db'}, {'scanner_db_volume': 'scanner-db'},
                   {'semgrep_rules_volume': 'secret/rules'}, {'feed_credential_secret': 'Feed Login'},
                   {'workspace_size_limit': 'two gigabytes'}, {'callback_url': 'ftp://dash.example'},
                   {'callback_url': 'https://user:pass@dash.example'}, {'unknown_key': 'x'}):
        options = dict(good, **change)
        options = {key: value for key, value in options.items() if value is not None}
        with pytest.raises(ConfigError):
            cluster_module.ClusterSettings(options)
