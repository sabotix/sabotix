"""RUNNER-01 part 4.2b: the `kubernetes` executor (scan-runner/runner_agent/executors/kubernetes/), against an in-memory
Kubernetes API (tests/runner_01_k8s_support.FakeCluster) and an injected clock. No cluster, no thread of its own, no
sleep; one test drives the agent loop against the fake dashboard on 127.0.0.1 (tests/runner_01_agent_support.py).

Locked here:
* the Job the runner creates is the direct path's (`k8s_scan_job_service.build_job_manifest`) byte for byte, in key
  order, for every case of tests/test_runner_01_render_parity.py, and the golden fixture's as the fixture writes it, but
  for one label: `secops.io/runner=<runner id>`;
* `start` writes the attempt's Secrets (keys, type, labels; the clone Secret of a Job without a checkout is empty) and
  ConfigMap, then the Job; a Job of the same name that is not this attempt's refuses the job before anything is
  written; what `start` wrote is deleted when the Job cannot be created;
* `poll` turns container states into stage records and image digests, pod logs into trace lines (each line once, a gap
  said when one second holds more than a read), and the Job's end into success, `timeout`, `step_failed` or
  `executor_error`; it asks the cluster at most every OBSERVE_SECONDS;
* `cancel` returns only once the Job is seen gone, raises otherwise, and the agent then reports no `cancelled`;
* `cleanup` deletes the attempt's Secrets and ConfigMap and leaves a finished Job to its TTL;
* `reap_orphans` deletes only what carries this runner's label: not another runner's objects, not the direct path's,
  not the scanner data updater's CronJob or Jobs;
* `features`: `scanner_data` `volume` or `none` (never `cache`), `pod` isolation; no answer without `pod` is run;
* the configuration from the environment, the in-cluster transport (the token read on every call, never shown, no
  proxy), and no secret value in any log record.
"""
import io
import json
import logging
import ssl
import urllib.error
import urllib.request

import pytest

import services.k8s_scan_job_service as k8s
from tests import manual_scan_golden_manifests as golden
from tests import test_runner_01_k8s_answer as answers
from tests import test_runner_01_render_parity as parity
from tests.runner_01_agent_support import AGENT, RUNNER_TOKEN, FakeDashboard, FakeTime, Response, make_agent
from tests.runner_01_k8s_support import (NAMESPACE, RUNNER_ID, FakeCluster, RecordingSink, admission, api_module,
                                         base, cluster_module, default_options, environ_for, executor_module,
                                         fixture_text, make_executor, options_for, protocol, runner_render, running,
                                         terminated, waiting, without_runner_label)

config = AGENT['config']
executors = AGENT['executors']
Status = base.Status
LINE = '2026-12-20T10:00:0{second}.{nanos:09d}Z {text}'


def _setup(name, fake=None, fake_time=None, runner_id=RUNNER_ID):
    """(answer, executor, fake cluster, the direct path's Job) for a case, the runner configured to match it."""
    job, tasks, kwargs, _ = answers._case(name)
    answer = answers._answer(job, kwargs)
    runner, _cluster = answers._runner_cluster(job, tasks, kwargs)
    fake = fake or FakeCluster(namespace=runner['namespace'])
    executor = make_executor(fake, options_for(answer, runner), environ=environ_for(runner), fake_time=fake_time,
                             runner_id=runner_id)
    return answer, executor, fake, k8s.build_job_manifest(job, list(tasks), **kwargs)


# -- the Job ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('name', parity.CASES)
def test_the_runners_job_is_the_direct_paths_but_for_its_label(name):
    answer, executor, _fake, direct = _setup(name)
    prepared = admission.prepare(answer, executor.settings, RUNNER_ID)
    assert prepared.manifest['metadata']['labels'][cluster_module.LABEL_RUNNER] == str(RUNNER_ID)
    # Key order included: json.dumps keeps it.
    assert json.dumps(without_runner_label(prepared.manifest)) == json.dumps(direct)


@pytest.mark.parametrize('name', sorted(golden.cases()))
def test_the_runners_job_is_the_golden_job_but_for_its_label(name):
    """The fixture was rendered with the Secret names `cb` and `clone`; with those, the runner's copy of the renderer
    gives the fixture's text (indent 1, sorted keys), feed mode included."""
    answer, executor, _fake, _direct = _setup(name)
    prepared = admission.prepare(answer, executor.settings, RUNNER_ID)
    cluster = dict(prepared.cluster, secret_names={protocol.CREDENTIAL_CLONE: 'clone', protocol.CREDENTIAL_CALLBACK: 'cb'})
    manifest = runner_render.render_job_manifest(prepared.plan, cluster)
    assert fixture_text(without_runner_label(manifest)) == fixture_text(parity._golden_fixture()[name])


def test_start_writes_the_attempts_secrets_then_the_job():
    answer, executor, fake, _direct = _setup('trivy-image/registry-login-and-ca')
    executor.start(answer, RecordingSink())
    labels = {'app.kubernetes.io/managed-by': 'secops-center', 'app.kubernetes.io/component': 'scan-runner',
              'secops.io/manual-scan-job': '41', 'secops.io/manual-scan-attempt': '2', 'secops.io/runner': '7'}
    secrets = fake.objects['secrets']
    assert sorted(secrets) == ['mscan-callback-41-2', 'mscan-clone-41-2', 'secops-image-registry-41-2',
                               'secops-registry-ca-41-2']
    for body in secrets.values():
        assert body['metadata']['labels'] == labels and body['metadata']['namespace'] == NAMESPACE
    assert fake.secret_data('mscan-callback-41-2') == {'token': answers.CALLBACK_TOKEN}
    assert secrets['secops-image-registry-41-2']['type'] == 'kubernetes.io/dockerconfigjson'
    assert fake.secret_data('secops-image-registry-41-2') == {'.dockerconfigjson': answers.IMAGE_LOGIN}
    assert fake.secret_data('secops-registry-ca-41-2') == {'ca.pem': answers.CA_PEM}
    # No step clones: the clone volume's Secret exists (the pod needs it) and holds nothing (decision of part 4.2b).
    assert secrets['mscan-clone-41-2']['data'] == {} and secrets['mscan-clone-41-2']['type'] == 'Opaque'
    assert list(fake.objects['jobs']) == ['mscan-41-2']
    posts = [path for method, path in fake.calls if method == 'POST']
    assert posts[-1].endswith('/jobs') and all('/secrets' in path for path in posts[:-1])


def test_start_writes_the_api_documents_config_map():
    answer, executor, fake, _direct = _setup('dast/openapi-repository')
    executor.start(answer, RecordingSink())
    job = answers._case('dast/openapi-repository')[0]
    api = k8s.dast_api_plan(job, job.attempt)
    assert list(fake.objects['configmaps']) == [api['config_map']]
    body = fake.objects['configmaps'][api['config_map']]
    assert body['data'] == {api['key']: answers.API_DOCUMENT}
    assert body['metadata']['labels']['secops.io/runner'] == '7'


def test_a_job_of_the_same_name_is_adopted_only_when_it_is_this_attempts():
    answer, executor, fake, _direct = _setup('trivy/feed-off')
    prepared = admission.prepare(answer, executor.settings, RUNNER_ID)
    fake.objects['jobs'][prepared.job_name] = {'metadata': {'name': prepared.job_name, 'labels': dict(prepared.labels)},
                                               'status': {'active': 1}}
    handle = executor.start(answer, RecordingSink())
    assert handle.prepared.job_name == prepared.job_name
    assert 'spec' not in fake.objects['jobs'][prepared.job_name]          # the create answered 409: adopted as it is

    answer, executor, fake, _direct = _setup('trivy/feed-off')
    fake.objects['jobs'][prepared.job_name] = {'metadata': {'name': prepared.job_name, 'labels': {
        **prepared.labels, 'secops.io/runner': '8'}}}
    with pytest.raises(base.Refusal) as caught:
        executor.start(answer, RecordingSink())
    assert caught.value.reason == protocol.REASON_EXECUTOR_ERROR
    assert fake.objects['secrets'] == {}                         # nothing written over another runner's Job


def test_what_start_wrote_is_deleted_when_the_job_cannot_be_created(caplog):
    caplog.set_level(logging.DEBUG)
    answer, executor, fake, _direct = _setup('mixed/feed-off')
    fake.fail[('POST', 'jobs')] = 500
    with pytest.raises(api_module.ApiError) as caught:
        executor.start(answer, RecordingSink())
    assert caught.value.status == 500
    # F6: the Status message of a refused Job create is in the error text (a Secret's never is: see the refusal tests).
    assert 'InternalError' in str(caught.value) and 'made-up failure with details' in str(caught.value)
    assert fake.objects['secrets'] == {} and fake.objects['jobs'] == {}
    _assert_no_secret_logged(caplog)


def test_an_answer_without_pod_or_a_runner_without_id_runs_nothing():
    answer, executor, fake, _direct = _setup('trivy/feed-off')
    del answer[protocol.JOB_POD]
    with pytest.raises(base.Refusal) as caught:
        executor.admit(answer)
    assert caught.value.reason == protocol.REASON_RUNNER_REFUSED
    answer, executor, fake, _direct = _setup('trivy/feed-off', runner_id=None)
    with pytest.raises(base.Refusal) as caught:
        executor.admit(answer)
    assert caught.value.reason == protocol.REASON_EXECUTOR_ERROR
    executor.bind(True)                                  # not an id
    assert executor.runner_id is None
    executor.reap_orphans()
    assert fake.calls == []


# -- poll: stages, images, logs, the end --------------------------------------------------------------------------------

def _started(name='mixed/feed-off'):
    fake_time = FakeTime()
    answer, executor, fake, _direct = _setup(name, fake_time=fake_time)
    sink = RecordingSink()
    handle = executor.start(answer, sink)
    return executor, fake, fake_time, sink, handle


def test_poll_reports_stages_images_and_each_log_line_once():
    executor, fake, fake_time, sink, handle = _started()
    labels = handle.prepared.labels
    pod = fake.add_pod('mscan-41-2', labels, init=[terminated('checkout'), running('scanner-osv'),
                                                    waiting('scanner-semgrep')],
                       main=[waiting('uploader')])
    fake.logs[(pod, 'checkout')] = [LINE.format(second=1, nanos=1, text='cloning'),
                                    LINE.format(second=2, nanos=0, text='done')]
    fake.logs[(pod, 'scanner-osv')] = [LINE.format(second=3, nanos=5, text='a'), LINE.format(second=3, nanos=5, text='b')]

    assert executor.poll(handle).state == Status.RUNNING
    assert sink.stages['checkout'] == {'started_at': '2026-12-20T10:00:01Z', 'finished_at': '2026-12-20T10:00:09Z',
                                       'reason': 'Completed', 'exit_code': 0}
    assert sink.stages['scanner-osv'] == {'started_at': '2026-12-20T10:00:10Z', 'reason': None}
    assert 'scanner-semgrep' not in sink.stages and 'uploader' not in sink.stages      # quiet waiting reasons
    assert sink.images['checkout'] == 'registry.example/scan-runner@sha256:' + 'c' * 64
    assert sink.logs['checkout'] == fake.logs[(pod, 'checkout')]
    assert [line.split(' ', 1)[1] for line in sink.logs['scanner-osv']] == ['a', 'b']

    # Within OBSERVE_SECONDS nothing is asked.
    calls = len(fake.calls)
    fake_time.sleep(1)
    assert executor.poll(handle).state == Status.RUNNING and len(fake.calls) == calls

    # New lines in the same second, one with the very time of the last two: only the new ones.
    fake.logs[(pod, 'scanner-osv')] += [LINE.format(second=3, nanos=5, text='c'), LINE.format(second=4, nanos=0, text='d')]
    fake.set_statuses(pod, init=[terminated('checkout'), running('scanner-osv'), waiting('scanner-semgrep', 'ErrImagePull')],
                      main=[waiting('uploader')])
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    executor.poll(handle)
    assert [line.split(' ', 1)[1] for line in sink.logs['scanner-osv']] == ['a', 'b', 'c', 'd']
    assert sink.stages['scanner-semgrep'] == {'reason': 'ErrImagePull'}
    assert sink.logs['checkout'] == fake.logs[(pod, 'checkout')]         # a finished container is not read again
    since = [path for path in fake.calls_to('GET', 'pods/') if 'container=scanner-osv' in path][-1]
    assert 'sinceTime=2026-12-20T10%3A00%3A03Z' in since


def test_a_second_that_holds_more_than_one_read_is_said_and_passed():
    executor, fake, fake_time, sink, handle = _started('trivy/feed-off')
    pod = fake.add_pod('mscan-41-2', handle.prepared.labels, init=[terminated('checkout')], main=[running('uploader')])
    many = [LINE.format(second=1, nanos=index, text='x' * 90) for index in range(2000)]
    fake.logs[(pod, 'checkout')] = many + [LINE.format(second=2, nanos=0, text='after')]
    executor.poll(handle)
    lines = sink.logs['checkout']
    assert lines[-1].endswith(' after') and lines[-2] == executor_module.LOG_GAP_NOTICE
    sent = lines[:-2]
    assert 0 < len(sent) < len(many) and sent == many[:len(sent)]          # in order, none twice
    assert handle.cursors[(pod, 'checkout')].done


@pytest.mark.parametrize('end, expected', [('complete', (Status.SUCCESS, None)),
                                           ('deadline', (Status.FAILED, protocol.REASON_TIMEOUT)),
                                           ('failed', (Status.FAILED, protocol.REASON_STEP_FAILED)),
                                           ('gone', (Status.FAILED, protocol.REASON_EXECUTOR_ERROR))])
def test_the_jobs_end_is_the_status(end, expected):
    executor, fake, fake_time, sink, handle = _started('trivy/feed-off')
    pod = fake.add_pod('mscan-41-2', handle.prepared.labels, init=[terminated('checkout'), running('scanner-trivy')],
                       main=[waiting('uploader')])
    fake.logs[(pod, 'scanner-trivy')] = [LINE.format(second=5, nanos=0, text='scanning')]
    assert executor.poll(handle).state == Status.RUNNING
    fake.logs[(pod, 'scanner-trivy')].append(LINE.format(second=6, nanos=0, text='last line'))
    fake.set_statuses(pod, init=[terminated('checkout'), terminated('scanner-trivy')], main=[terminated('uploader')])
    if end == 'complete':
        fake.complete('mscan-41-2')
    elif end == 'deadline':
        fake.fail_job('mscan-41-2', reason='DeadlineExceeded')
    elif end == 'failed':
        fake.fail_job('mscan-41-2')
    else:
        del fake.objects['jobs']['mscan-41-2']
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    status = executor.poll(handle)
    assert (status.state, status.reason) == expected
    if end != 'gone':
        assert sink.logs['scanner-trivy'][-1].endswith(' last line')        # the last lines before the end
    calls = len(fake.calls)
    assert executor.poll(handle) is status and len(fake.calls) == calls


def test_a_cluster_that_stops_answering_gives_the_job_up():
    executor, fake, fake_time, sink, handle = _started('trivy/feed-off')
    fake.fail[('GET', 'jobs')] = 503
    for _ in range(executor_module.API_FAILURES_TOLERATED - 1):
        fake_time.sleep(executor_module.OBSERVE_SECONDS)
        assert executor.poll(handle).state == Status.RUNNING
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    status = executor.poll(handle)
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    del fake.fail[('GET', 'jobs')]
    executor.cleanup(handle)
    assert fake.objects['jobs'] == {} and fake.objects['secrets'] == {}     # not seen finished: the Job goes too


# -- cancel and cleanup -------------------------------------------------------------------------------------------------

def test_cancel_returns_only_once_the_job_is_seen_gone():
    executor, fake, fake_time, sink, handle = _started('trivy/feed-off')
    fake.linger = 3
    before = len(fake.calls)
    executor.cancel(handle)
    calls = fake.calls[before:]
    assert calls[0] == ('DELETE', f'/apis/batch/v1/namespaces/{NAMESPACE}/jobs/mscan-41-2?propagationPolicy=Foreground')
    reads = [call for call in calls if call[0] == 'GET']
    assert len(reads) == 4 and 'mscan-41-2' not in fake.objects['jobs']   # three reads still found it
    assert handle.job_gone
    executor.cleanup(handle)
    assert fake.objects['secrets'] == {}
    assert len(fake.calls_to('DELETE', 'jobs')) == 1                     # not deleted twice


def test_cancel_that_is_not_confirmed_raises_and_cleanup_tries_again():
    executor, fake, fake_time, sink, handle = _started('trivy/feed-off')
    fake.never_gone = True
    started = fake_time.now
    with pytest.raises(executor_module.CancelUnconfirmed):
        executor.cancel(handle)
    assert fake_time.now - started >= executor_module.CANCEL_CONFIRM_SECONDS
    assert all(seconds <= 1 for seconds in fake_time.sleeps)
    assert not handle.job_gone
    executor.cleanup(handle)
    assert len(fake.calls_to('DELETE', 'jobs')) == 2 and fake.objects['secrets'] == {}


def test_cleanup_leaves_a_finished_job_and_retries_what_it_could_not_delete():
    executor, fake, fake_time, sink, handle = _started('dast/openapi-repository')
    job_name = handle.prepared.job_name
    fake.complete(job_name)
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    assert executor.poll(handle).state == Status.SUCCESS
    fake.fail[('DELETE', 'secrets')] = 503
    executor.cleanup(handle)
    assert fake.objects['configmaps'] == {} and job_name in fake.objects['jobs']
    assert sorted(fake.objects['secrets']) == sorted(name for name, _data, _type in handle.prepared.secrets)
    assert fake.objects['secrets']
    del fake.fail[('DELETE', 'secrets')]
    executor._retry_leftovers()
    assert fake.objects['secrets'] == {}


class _CancellingDashboard(FakeDashboard):
    """The fake dashboard, noting for every state report whether the Job was still in the cluster when it came."""

    def __init__(self, cluster):
        super().__init__()
        self.cluster = cluster
        self.reports = []

    def answer(self, recorded):
        if recorded.method == 'PUT':
            self.reports.append((recorded.json()['state'], 'mscan-41-2' in self.cluster.objects['jobs']))
        return super().answer(recorded)


@pytest.mark.parametrize('never_gone', [False, True])
def test_the_agent_reports_cancelled_only_after_the_job_is_gone(never_gone):
    fake_time = FakeTime()
    fake = FakeCluster()
    fake.linger, fake.never_gone = 2, never_gone
    answer, executor, fake, _direct = _setup('trivy/feed-off', fake=fake, fake_time=fake_time)
    dashboard = _CancellingDashboard(fake)
    try:
        dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(201, answer))
        original_poll = executor.poll

        def poll(handle):
            dashboard.job_status = protocol.JOB_STATUS_CANCELING     # the next state report answers `canceling`
            return original_poll(handle)

        executor.poll = poll
        agent = make_agent(dashboard, executor, fake_time)
        agent.run_once()
    finally:
        dashboard.close()
    states = [state for state, _present in dashboard.reports]
    if never_gone:
        assert protocol.STATE_CANCELLED not in states
        assert len(fake.calls_to('DELETE', 'jobs')) == 2               # the cancel, then the clean-up's own try
    else:
        assert dashboard.reports[-1] == (protocol.STATE_CANCELLED, False)
    assert fake.objects['secrets'] == {}


# -- orphans ------------------------------------------------------------------------------------------------------------

def _object(name, **labels):
    return {'metadata': {'name': name, 'labels': labels}}


def test_reap_orphans_deletes_only_what_carries_this_runners_label():
    fake = FakeCluster()
    base_labels = {'app.kubernetes.io/managed-by': 'secops-center', 'app.kubernetes.io/component': 'scan-runner'}
    mine = dict(base_labels, **{'secops.io/runner': '7', 'secops.io/manual-scan-job': '40'})
    other_runner = dict(base_labels, **{'secops.io/runner': '8'})
    direct = dict(base_labels, **{'secops.io/manual-scan-job': '38'})
    updater = {'app.kubernetes.io/name': 'scanner-data-updater', 'app.kubernetes.io/component': 'scanner-data-updater',
               'app.kubernetes.io/part-of': 'secops-center'}
    fake.objects['jobs'] = {'mscan-40-1': _object('mscan-40-1', **mine),
                            'mscan-39-1': _object('mscan-39-1', **other_runner),
                            'mscan-38-1': _object('mscan-38-1', **direct),
                            'scanner-data-updater-29000000': _object('scanner-data-updater-29000000', **updater)}
    fake.objects['cronjobs'] = {'scanner-data-updater': _object('scanner-data-updater', **updater)}
    fake.objects['secrets'] = {'mscan-callback-40-1': _object('mscan-callback-40-1', **mine),
                               'mscan-callback-39-1': _object('mscan-callback-39-1', **other_runner),
                               'mscan-callback-38-1': _object('mscan-callback-38-1', **direct),
                               'feed-login': _object('feed-login')}
    fake.objects['configmaps'] = {'secops-dast-spec-40-1': _object('secops-dast-spec-40-1', **mine),
                                  'scanner-data-updater': _object('scanner-data-updater', **updater)}
    executor = make_executor(fake, default_options())
    executor.reap_orphans()
    assert sorted(fake.objects['jobs']) == ['mscan-38-1', 'mscan-39-1', 'scanner-data-updater-29000000']
    assert sorted(fake.objects['secrets']) == ['feed-login', 'mscan-callback-38-1', 'mscan-callback-39-1']
    assert sorted(fake.objects['configmaps']) == ['scanner-data-updater']
    assert list(fake.objects['cronjobs']) == ['scanner-data-updater']
    assert not any('cronjobs' in path for _method, path in fake.calls)
    # Secrets are deleted by label, never listed (the runner needs no right to read them).
    assert not [path for path in fake.calls_to('GET', 'secrets')]
    selector = 'app.kubernetes.io%2Fcomponent%3Dscan-runner%2Capp.kubernetes.io%2Fmanaged-by%3Dsecops-center%2C' \
               'secops.io%2Frunner%3D7'
    assert all(selector in path for path in fake.calls_to('DELETE', 'secrets') + fake.calls_to('DELETE', 'configmaps'))


# -- features and configuration -----------------------------------------------------------------------------------------

def test_features_say_volume_or_none_never_cache(tmp_path):
    trivy = tmp_path / 'trivy'
    trivy.write_text('#!/bin/sh\n')
    trivy.chmod(0o755)
    environ = {'PATH': str(tmp_path), 'TRIVY_VERSION': '0.58.0'}
    plain = make_executor(FakeCluster(), default_options(), environ=environ).features()
    assert plain[protocol.FEATURE_SCANNER_DATA] == protocol.SCANNER_DATA_NONE
    assert plain[protocol.FEATURE_ISOLATION] == protocol.ISOLATION_POD
    assert plain[protocol.FEATURE_VOLUMES] == []
    assert plain[protocol.FEATURE_SCANNERS]['Trivy'] == '0.58.0' and 'Semgrep' not in plain[protocol.FEATURE_SCANNERS]
    assert 'ZAP' in plain[protocol.FEATURE_SCANNERS]
    assert sorted(plain[protocol.FEATURE_TAGS_SUPPORTED]) == ['build-sandbox', 'dast']
    full = make_executor(FakeCluster(), default_options(scanner_db_volume='pvc/scanner-db',
                                                        semgrep_rules_volume='configmap/semgrep-rules',
                                                        feed_credential_secret='feed-login'), environ=environ)
    features = full.features()
    assert features[protocol.FEATURE_SCANNER_DATA] == protocol.SCANNER_DATA_VOLUME
    assert features[protocol.FEATURE_VOLUMES] == ['feed-registry', 'semgrep-rules']
    assert full.name == protocol.EXECUTOR_KUBERNETES


def test_the_configuration_comes_from_the_environment(tmp_path, monkeypatch):
    token = tmp_path / 'token'
    token.write_text(RUNNER_TOKEN + '\n')
    environ = {'SCAN_RUNNER_URL': 'https://dash.example', 'SCAN_RUNNER_TOKEN_FILE': str(token),
               'SCAN_RUNNER_EXECUTOR': 'kubernetes', 'SCAN_RUNNER_NAMESPACE': 'scan-runner',
               'SCAN_RUNNER_IMAGE': 'registry.example/scan-runner@sha256:' + 'b' * 64,
               'SCAN_RUNNER_CALLBACK_URL': 'http://dashboard.devops.svc:5000', 'SCAN_RUNNER_TMP_SIZE_LIMIT': '4Gi',
               'SCAN_RUNNER_SCANNER_DB_VOLUME': 'pvc/scanner-db', 'SCAN_RUNNER_SCANNER_DATA': 'cache',
               'SCAN_RUNNER_SERVICE_ACCOUNT': ' '}
    cfg = config.load_environment(environ, config_path=str(tmp_path / 'config.toml'))
    assert cfg.executor == 'kubernetes'
    assert cfg.executor_options == {'namespace': 'scan-runner', 'image': environ['SCAN_RUNNER_IMAGE'],
                                    'callback_url': 'http://dashboard.devops.svc:5000', 'tmp_size_limit': '4Gi',
                                    'scanner_db_volume': 'pvc/scanner-db'}
    settings = cluster_module.ClusterSettings(cfg.executor_options, runner_url=cfg.url, environ={})
    assert settings.cluster_value(7) == {
        'namespace': 'scan-runner', 'service_account': 'scan-runner',
        'runner_image': environ['SCAN_RUNNER_IMAGE'], 'callback_base_url': 'http://dashboard.devops.svc:5000',
        'workspace_size_limit': '2Gi', 'tmp_size_limit': '4Gi', 'ttl_seconds_after_finished': 3600,
        'extra_labels': {'secops.io/runner': '7'}, 'proxy_env': []}
    # Outside a cluster the executor does not start (no API server to verify).
    monkeypatch.delenv('KUBERNETES_SERVICE_HOST', raising=False)
    with pytest.raises(config.ConfigError):
        executors.load('kubernetes', cfg.executor_options, runner=cfg)


def test_the_callback_address_defaults_to_the_runner_url_and_the_proxy_keeps_no_login(caplog):
    caplog.set_level(logging.WARNING)
    environ = {'HTTPS_PROXY': 'http://user:proxy-password@proxy.example:3128', 'http_proxy': 'http://proxy.example:3128',
               'NO_PROXY': '.svc,10.0.0.0/8'}
    settings = cluster_module.ClusterSettings({'namespace': 'scan-runner', 'image': default_options()['image']},
                                              runner_url='https://dash.example/', environ=environ,
                                              warn=executor_module._warn_proxy)
    assert settings.callback_url == 'https://dash.example'
    assert settings.proxy_env == [{'name': 'http_proxy', 'value': 'http://proxy.example:3128'},
                                  {'name': 'NO_PROXY', 'value': '.svc,10.0.0.0/8'}]
    assert 'HTTPS_PROXY' in caplog.text and 'proxy-password' not in caplog.text


# -- the in-cluster transport -------------------------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self, size=-1):
        return self._body if size < 0 else self._body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    def __init__(self, outcome):
        self.outcome = outcome
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def test_the_in_cluster_transport_reads_the_token_on_every_call_and_never_shows_it(tmp_path, monkeypatch):
    token = tmp_path / 'token'
    token.write_text('sa-token-first-value\n')
    ca = tmp_path / 'ca.crt'
    ca.write_text('not read: the context is replaced below\n')
    monkeypatch.setattr(api_module.ssl, 'create_default_context',
                        lambda cafile=None: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    environ = {'KUBERNETES_SERVICE_HOST': 'fd00::1', 'KUBERNETES_SERVICE_PORT': '6443'}
    transport = api_module.InClusterTransport(environ, token_path=str(token), ca_path=str(ca))
    assert transport.base == 'https://[fd00::1]:6443'
    # `ProxyHandler({})` takes the place of the default handler (which reads the environment) and, having no proxy
    # to offer, is not kept in the opener: no proxy handler at all is what "no proxy" looks like.
    assert not [handler for handler in transport._opener.handlers if isinstance(handler, urllib.request.ProxyHandler)]

    opener = transport._opener = _FakeOpener(_FakeResponse(200, b'{"items": []}'))
    assert transport.request('GET', '/api/v1/namespaces/ns/pods?labelSelector=a%3Db') == (200, {'items': []})
    token.write_text('sa-token-second-value\n')
    transport.request('GET', '/api/v1/namespaces/ns/pods')
    assert [r.get_header('Authorization') for r in opener.requests] == ['Bearer sa-token-first-value',
                                                                       'Bearer sa-token-second-value']

    transport._opener = _FakeOpener(urllib.error.URLError('connection to fd00::1 refused (sa-token-second-value)'))
    with pytest.raises(api_module.ApiError) as caught:
        transport.request('POST', '/api/v1/namespaces/ns/secrets', {'data': {'token': 'c2VjcmV0'}})
    assert 'sa-token' not in str(caught.value) and 'fd00' not in str(caught.value) and 'c2VjcmV0' not in str(caught.value)

    forbidden = urllib.error.HTTPError('https://[fd00::1]:6443/api', 403, 'Forbidden', {}, io.BytesIO(
        b'{"reason": "Forbidden", "message": "secrets is forbidden: User system:serviceaccount:x cannot create"}'))
    transport._opener = _FakeOpener(forbidden)
    api = api_module.KubernetesApi('ns', transport)
    with pytest.raises(api_module.ApiError) as caught:
        api.delete_secret('mscan-callback-41-2')
    assert str(caught.value) == 'Kubernetes API DELETE secrets failed (403 Forbidden).'
    assert caught.value.status == 403

    for broken in ({}, {'KUBERNETES_SERVICE_HOST': '10.0.0.1', 'KUBERNETES_SERVICE_PORT': 'https'}):
        with pytest.raises(config.ConfigError):
            api_module.InClusterTransport(broken, token_path=str(token), ca_path=str(ca))
    with pytest.raises(config.ConfigError):
        api_module.InClusterTransport(environ, token_path=str(tmp_path / 'missing'), ca_path=str(ca))


# -- secrets in logs ----------------------------------------------------------------------------------------------------

def _assert_no_secret_logged(caplog):
    text = '\n'.join(record.getMessage() + (record.exc_text or '') for record in caplog.records)
    for value in answers.SECRET_VALUES + ('clone-ca-for-the-answer-test', 'registry-ca-for-the-answer-test'):
        assert value not in text


def test_no_secret_value_reaches_a_log_record(caplog):
    caplog.set_level(logging.DEBUG)
    executor, fake, fake_time, sink, handle = _started('trivy-image/registry-login-and-ca')
    fake.fail[('GET', 'pods')] = 500
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    executor.poll(handle)
    fake.fail[('DELETE', 'secrets')] = 500
    executor.cleanup(handle)
    executor.reap_orphans()
    _assert_no_secret_logged(caplog)
    # A Job or pod answer's message is logged (F6); a Secret or ConfigMap call's never is.
    secret_lines = [r.getMessage() for r in caplog.records if ' secrets ' in r.getMessage()]
    assert secret_lines and not any('made-up failure' in line for line in secret_lines)
