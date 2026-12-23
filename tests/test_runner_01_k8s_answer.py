"""RUNNER-01 part 4.2a: the job answer carries everything a Kubernetes executor needs to render today's scan Job.

The answer is built by the real `scan_job_plan.build_plan` for a runner whose executor is `kubernetes`, passed through
JSON, turned back into the renderer's plan by `k8s_job_render.plan_from_answer` (standard library only, part of the
module part 4.2b moves into the runner), and rendered with a cluster value that holds only what the runner's own
configuration holds (namespace, service account, runner image, dashboard address, work directory sizes, proxy) plus the
attempt's Secret and ConfigMap names (`attempt_object_names`). The Job must be the direct path's, byte for byte: for
every golden case (`tests/fixtures/manual_scan_07_golden_manifests.json`, feed mode included) and for the Jobs outside
it (Gitleaks, Grype, the build sandbox, the NuGet sandbox, Trivy Image with a registry login and with a registry CA,
feed mode with the five `subPath`s, DAST passive, with a login, with an API document by address and from the
repository).

No database: the readers of live rows and secrets that `build_plan` calls (`clone_options`, `_build_sandbox_for`,
`_image_registry_for`, `_registry_ca_for`, `dast_login_service.dispatch_material`) are replaced by stand-ins that give
what they would give for these jobs (the frozen plans, made-up secret values); `_dast_spec_for` runs as it is.
"""
import copy
import json
from contextlib import ExitStack
from unittest.mock import patch

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import dast_login_service
from services import k8s_job_render as render
from services import runner_protocol as protocol
from services import scan_job_plan
from services import scan_runner_service as runner_service
from tests import manual_scan_golden_manifests as golden
from tests import test_runner_01_render_parity as parity

CALLBACK_TOKEN = 'mscan_41_callback-value-for-the-answer-test'
CLONE_TOKEN = 'clone-token-value-for-the-answer-test'
CLONE_CA = '-----BEGIN CERTIFICATE-----\nclone-ca-for-the-answer-test\n-----END CERTIFICATE-----\n'
IMAGE_LOGIN = '{"auths": {"registry.example": {"auth": "image-login-value-for-the-answer-test"}}}'
BUILD_LOGIN = 'build-login-value-for-the-answer-test'
CA_PEM = '-----BEGIN CERTIFICATE-----\nregistry-ca-for-the-answer-test\n-----END CERTIFICATE-----\n'
DAST_SECRET = 'dast-login-value-for-the-answer-test'
API_DOCUMENT = 'openapi: 3.0.0\ninfo: {title: t, version: "1"}\npaths: {}\n'
SECRET_VALUES = (CALLBACK_TOKEN, CLONE_TOKEN, CLONE_CA, IMAGE_LOGIN, BUILD_LOGIN, CA_PEM, DAST_SECRET)

#: What the cluster value of a Kubernetes runner holds besides the attempt's names: the runner's own configuration.
RUNNER_CONFIG_KEYS = {'namespace', 'service_account', 'runner_image', 'callback_base_url', 'workspace_size_limit',
                      'tmp_size_limit', 'ttl_seconds_after_finished', 'extra_labels', 'proxy_env'}
KUBERNETES = {protocol.INFO_EXECUTOR: protocol.EXECUTOR_KUBERNETES, protocol.INFO_CONTRACT: protocol.CONTRACT,
              protocol.INFO_FEATURES: {protocol.FEATURE_SCANNER_DATA: protocol.SCANNER_DATA_VOLUME}}
IN_PROCESS = {protocol.INFO_EXECUTOR: protocol.EXECUTOR_IN_PROCESS, protocol.INFO_CONTRACT: protocol.CONTRACT,
              protocol.INFO_FEATURES: {protocol.FEATURE_SCANNER_DATA: protocol.SCANNER_DATA_VOLUME}}


def _sorted(tasks):
    return sorted(tasks, key=lambda t: (t.scanner or '', t.id))


def _case(name):
    """(job with its tasks, tasks, the direct path's arguments with the attempt's own Secret names, the fixture's Job or
    None). The names are the ones `_submit` gives (`callback_secret_name`, ...), not the fixture's `cb` and `clone`."""
    job, tasks, kwargs, expected = parity._case(name)
    job = copy.copy(job)
    job.tasks = list(tasks)
    job.project_id = 5
    job.dast_api_document = API_DOCUMENT
    kwargs = dict(kwargs, callback_secret=k8s.callback_secret_name(job.id, job.attempt),
                  clone_secret=k8s.clone_secret_name(job.id, job.attempt))
    if kwargs.get('registry_ca_secret'):
        kwargs['registry_ca_secret'] = k8s.registry_ca_secret_name(job.id, job.attempt)
    return job, list(tasks), kwargs, expected


def _stand_ins(job, kwargs):
    """The live readers `build_plan` calls, replaced by what they give for this job (no database)."""
    settings = kwargs['settings']
    tasks = _sorted(job.tasks)

    def clone_options(_job):
        return {'username': kwargs.get('clone_username'), 'ca_pem': CLONE_CA if kwargs.get('clone_ca') else None,
                'uri': kwargs.get('clone_uri')}

    def build_sandbox_for(_job, _settings):
        if not any(task.scanner in ('Dependency-Check', 'Trivy') for task in tasks):
            return None, None
        sandbox = k8s.job_sandbox_plan(job, tasks, settings, attempt=job.attempt)
        if sandbox is None:
            return None, None
        return sandbox, ({'secret': BUILD_LOGIN} if sandbox['secret_name'] else None)

    def image_registry_for(_job, _settings):
        if not any(task.scanner == 'Trivy Image' for task in tasks):
            return None, None
        plan = k8s.image_registry_plan(job, attempt=job.attempt)
        return (None, None) if plan is None else (plan, {k8s.IMAGE_REGISTRY_SECRET_KEY: IMAGE_LOGIN})

    def registry_ca_for(_job, _sandbox, _image_registry):
        if not kwargs.get('registry_ca_secret'):
            return None, None
        return kwargs['registry_ca_secret'], {'ca.pem': CA_PEM}

    def dispatch_material(_session, _job):
        if not (job.config_snapshot or {}).get('dast_login'):
            return None
        return {'kind': 'client_credentials', 'token_url': 'https://app.example.com/token', 'client_id': 'scanner',
                'secret': DAST_SECRET}

    return [patch.object(runner_service, 'clone_options', clone_options),
            patch.object(runner_service, '_build_sandbox_for', build_sandbox_for),
            patch.object(runner_service, '_image_registry_for', image_registry_for),
            patch.object(runner_service, '_registry_ca_for', registry_ca_for),
            patch.object(dast_login_service, 'dispatch_material', dispatch_material)]


def _answer(job, kwargs, info=KUBERNETES):
    """The job answer `build_plan` gives this runner, as the runner reads it (through JSON)."""
    with ExitStack() as stack:
        for stand_in in _stand_ins(job, kwargs):
            stack.enter_context(stand_in)
        answer = scan_job_plan.build_plan(job, info, session=None, settings=kwargs['settings'],
                                          callback_token=CALLBACK_TOKEN,
                                          clone_token=None if k8s.is_dast_job(job) else CLONE_TOKEN,
                                          contract=protocol.CONTRACT)
    return json.loads(json.dumps(answer))


def _runner_cluster(job, tasks, kwargs):
    """The runner's own configuration as a cluster value: the direct path's cluster value without the attempt's names
    (an operator configures the runner with the values the settings hold today). It holds nothing the job decides."""
    _plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    runner = {key: value for key, value in cluster.items() if key not in ('secret_names', 'config_map_names')}
    assert set(runner) == RUNNER_CONFIG_KEYS
    return runner, cluster


@pytest.mark.parametrize('name', parity.CASES)
def test_the_answer_renders_the_direct_paths_job_byte_for_byte(name):
    job, tasks, kwargs, expected = _case(name)
    answer = _answer(job, kwargs)
    runner, direct_cluster = _runner_cluster(job, tasks, kwargs)

    plan = render.plan_from_answer(answer)
    names = render.attempt_object_names(answer)
    # The attempt's names follow from the job id and the attempt: the ones the direct path renders with.
    assert names == {'secret_names': direct_cluster['secret_names'],
                     'config_map_names': direct_cluster['config_map_names']}
    cluster = dict(runner, **names)
    manifest = render.render_job_manifest(plan, cluster)
    assert manifest == k8s.build_job_manifest(job, list(tasks), **kwargs)
    if expected is not None and name not in golden.cases():
        assert manifest == expected                          # DAST passive: its own golden Job
    # The Kubernetes runner checks its own Job with the plan and the cluster value it rendered from: nothing to refuse.
    assert render.admission_violations_for(manifest, plan, cluster) == []


@pytest.mark.parametrize('name', sorted(golden.cases()))
def test_the_answer_renders_the_golden_job(name):
    """The fixture was rendered with the Secret names `cb` and `clone`: with those names, the very same Job."""
    job, tasks, kwargs, _ = _case(name)
    answer = _answer(job, kwargs)
    runner, _ = _runner_cluster(job, tasks, kwargs)
    names = render.attempt_object_names(answer)
    names['secret_names'] = {protocol.CREDENTIAL_CLONE: 'clone', protocol.CREDENTIAL_CALLBACK: 'cb'}
    manifest = render.render_job_manifest(render.plan_from_answer(answer), dict(runner, **names))
    assert manifest == parity._golden_fixture()[name]


def test_the_feed_mode_answer_names_the_five_sub_paths_and_the_frozen_feed_login():
    job, tasks, kwargs, _ = _case('feed-mode/five-sub-paths')
    answer = _answer(job, kwargs)
    pod = answer[protocol.JOB_POD]
    sub_paths = sorted(mount['sub_path'] for step in pod[protocol.POD_STEPS] for mount in step[protocol.POD_STEP_MOUNTS]
                       if mount['volume'] == k8s.SCANNER_DB_VOLUME_NAME)
    assert sub_paths == sorted(k8s.SCANNER_DB_SUBPATHS)
    assert all(mount['read_only'] is True for step in pod[protocol.POD_STEPS] for mount in step[protocol.POD_STEP_MOUNTS]
               if mount['volume'] == k8s.SCANNER_DB_VOLUME_NAME)
    # The feed login Secret the job froze, mounted or not (here: none frozen), and the mirror login of a golden case.
    assert pod[protocol.POD_FEED_CREDENTIAL_SECRET] == job.config_snapshot.get('feed_credential_secret')
    job, _tasks, kwargs, _ = _case('trivy/feed-on-mirror-login')
    pod = _answer(job, kwargs)[protocol.JOB_POD]
    assert pod[protocol.POD_FEED_CREDENTIAL_SECRET] == 'feed-login'
    feed = next(v for v in pod[protocol.POD_VOLUMES] if v['name'] == k8s.FEED_REGISTRY_VOLUME_NAME)
    assert feed == {'name': 'feed-registry', 'type': 'provided', 'source': {'kind': 'secret', 'name': 'feed-login'},
                    'mode': 0o440, 'items': [{'key': '.dockerconfigjson', 'path': 'config.json'}]}
    # A Semgrep job keeps its frozen rules' ConfigMap mode.
    job, _tasks, kwargs, _ = _case('semgrep/feed-on-volume')
    pod = _answer(job, kwargs)[protocol.JOB_POD]
    rules = next(v for v in pod[protocol.POD_VOLUMES] if v['name'] == k8s.SEMGREP_RULES_VOLUME_NAME)
    assert rules == {'name': 'semgrep-rules', 'type': 'provided', 'source': {'kind': 'configmap', 'name': 'semgrep-rules'},
                     'mode': 0o444}


def test_the_resources_labels_and_the_build_size_come_in_the_answer():
    job, tasks, kwargs, _ = _case('dependency-check/build-sandbox')
    answer = _answer(job, kwargs)
    pod = answer[protocol.JOB_POD]
    settings = kwargs['settings']
    by_name = {step[protocol.POD_STEP_NAME]: step for step in pod[protocol.POD_STEPS]}
    assert by_name['scanner-depcheck'][protocol.POD_STEP_RESOURCES] == k8s._scanner_resources('Dependency-Check',
                                                                                              settings=settings)
    assert protocol.POD_STEP_RESOURCES in by_name[k8s.BUILD_SANDBOX_CONTAINER]
    # The steps without a setting of their own take the renderer's constants: nothing is sent for them.
    assert protocol.POD_STEP_RESOURCES not in by_name['checkout']
    assert protocol.POD_STEP_RESOURCES not in by_name['uploader']
    # One value for the build volume and the sandbox's own limit: the dashboard's, in the answer.
    build = next(v for v in pod[protocol.POD_VOLUMES] if v['name'] == k8s.BUILD_VOLUME_NAME)
    assert build == {'name': 'build', 'type': 'scratch', 'size_limit': k8s.build_size_limit(settings)}
    sandbox_args = next(step for step in answer[protocol.JOB_STEPS]
                        if step[protocol.STEP_NAME] == k8s.BUILD_SANDBOX_CONTAINER)[protocol.STEP_ARGS]
    assert sandbox_args[sandbox_args.index('--size-limit') + 1] == build['size_limit']
    # The network policy selectors are pod labels the job decides.
    assert pod[protocol.POD_LABELS][k8s.LABEL_BUILD_SANDBOX] == 'true'
    job, _tasks, kwargs, _ = _case('dast/login')
    pod = _answer(job, kwargs)[protocol.JOB_POD]
    assert pod[protocol.POD_LABELS] == {k8s.LABEL_KIND: 'dast'}
    assert set(pod[protocol.POD_ANNOTATIONS]) == {'secops.io/target-host', 'secops.io/environment-id'}
    # A step without variables has none in the pod either (`runner-tools`): the container has no `env` at all.
    steps = {step[protocol.POD_STEP_NAME]: step for step in pod[protocol.POD_STEPS]}
    assert protocol.POD_STEP_ENV not in steps[k8s.RUNNER_TOOLS_CONTAINER]
    assert steps['scanner-zap'][protocol.POD_STEP_ENV][0] == {'name': 'HOME', 'value': k8s.ZAP_HOME_PATH}


def test_the_secrets_and_the_config_map_are_rebuilt_with_their_own_keys_and_type():
    job, tasks, kwargs, _ = _case('trivy-image/registry-login-and-ca')
    answer = _answer(job, kwargs)
    data = render.credential_secret_data(answer)
    assert set(data) == set(render.attempt_object_names(answer)['secret_names'])
    # The image registry login: its own key back (`.dockerconfigjson`, mounted as `config.json`), a Docker config Secret.
    assert data[protocol.CREDENTIAL_IMAGE_REGISTRY] == {k8s.IMAGE_REGISTRY_SECRET_KEY: IMAGE_LOGIN}
    assert render.credential_secret_type(protocol.CREDENTIAL_IMAGE_REGISTRY) == k8s.IMAGE_REGISTRY_SECRET_TYPE
    assert render.credential_secret_type(protocol.CREDENTIAL_CALLBACK) == 'Opaque'
    assert data[protocol.CREDENTIAL_REGISTRY_CA] == {'ca.pem': CA_PEM}
    assert data[protocol.CREDENTIAL_CALLBACK] == {'token': CALLBACK_TOKEN}
    # A Job without a checkout has the clone volume and no step that mounts it: an empty Secret, no token.
    assert data[protocol.CREDENTIAL_CLONE] == {}

    job, tasks, kwargs, _ = _case('mixed/feed-off')
    data = render.credential_secret_data(_answer(job, kwargs))
    assert data[protocol.CREDENTIAL_CLONE] == k8s.clone_secret_data(CLONE_TOKEN, ca_pem=CLONE_CA)

    job, tasks, kwargs, _ = _case('dast/openapi-repository')
    answer = _answer(job, kwargs)
    api = k8s.dast_api_plan(job, job.attempt)
    assert render.file_config_map_data(answer) == {render.FILE_DAST_SPEC: {api['key']: API_DOCUMENT}}
    assert render.attempt_object_names(answer)['config_map_names'] == {render.FILE_DAST_SPEC: api['config_map']}
    assert set(render.credential_secret_data(answer)) == {protocol.CREDENTIAL_CALLBACK}     # no clone, no login

    job, tasks, kwargs, _ = _case('dast/login')
    data = render.credential_secret_data(_answer(job, kwargs))
    assert set(data) == {protocol.CREDENTIAL_CALLBACK, protocol.CREDENTIAL_DAST_LOGIN}
    assert DAST_SECRET in data[protocol.CREDENTIAL_DAST_LOGIN].values()


def test_the_pod_carries_no_secret_value_and_no_cluster_value():
    for name in ('mixed/feed-off', 'trivy-image/registry-login-and-ca', 'dependency-check/build-sandbox',
                 'trivy/nuget-sandbox', 'dast/login', 'dast/openapi-repository', 'trivy/feed-on-mirror-login'):
        job, tasks, kwargs, _ = _case(name)
        answer = _answer(job, kwargs)
        text = json.dumps(answer[protocol.JOB_POD])
        for value in SECRET_VALUES:
            assert value not in text, name
        assert golden.FEED_ON['INTEL_FEED_LICENCE_KEY'] not in json.dumps(answer), name
        # The runner's own values are not the dashboard's to send: no image of its own, no address, no namespace.
        runner, _ = _runner_cluster(job, tasks, kwargs)
        assert runner['runner_image'] not in json.dumps(answer), name
        assert scan_job_plan.PLACEHOLDER_RUNNER_IMAGE not in json.dumps(answer), name
        assert scan_job_plan.PLACEHOLDER_CALLBACK_BASE not in json.dumps(answer), name


def test_an_in_process_or_cache_runner_gets_the_answer_it_got_before():
    job, tasks, kwargs, _ = _case('trivy/feed-off')
    kubernetes = _answer(job, kwargs)
    in_process = _answer(job, kwargs, info=IN_PROCESS)
    assert protocol.JOB_POD not in in_process
    assert {key: value for key, value in kubernetes.items() if key != protocol.JOB_POD} == in_process
    # A `cache` runner's steps are the cache reading of the Job, which has no pod: not sent (the executor refuses).
    cache = dict(KUBERNETES, **{protocol.INFO_FEATURES: {protocol.FEATURE_SCANNER_DATA: protocol.SCANNER_DATA_CACHE}})
    assert protocol.JOB_POD not in _answer(job, kwargs, info=cache)
    assert protocol.JOB_POD not in _answer(job, kwargs, info=None)
    # The contract is unchanged: the field is additive and only a Kubernetes runner is sent it.
    assert protocol.CONTRACT == 2
    assert kubernetes[protocol.JOB_CONTRACT] == protocol.CONTRACT


def test_plan_from_answer_fails_closed():
    job, tasks, kwargs, _ = _case('trivy/feed-off')
    answer = _answer(job, kwargs)
    assert render.plan_from_answer(answer)['steps']
    broken = [
        ('no pod', lambda a: a.pop(protocol.JOB_POD)),
        ('pod not an object', lambda a: a.__setitem__(protocol.JOB_POD, [])),
        ('a step the pod does not name', lambda a: a[protocol.JOB_STEPS].insert(0, dict(a[protocol.JOB_STEPS][0],
                                                                                         name='scanner-extra'))),
        ('steps out of order', lambda a: a[protocol.JOB_POD][protocol.POD_STEPS].reverse()),
        ('no timeout', lambda a: a[protocol.JOB_RUNNER_INFO].pop(protocol.RUNNER_INFO_TIMEOUT)),
        ('no mounts', lambda a: a[protocol.JOB_POD][protocol.POD_STEPS][0].pop(protocol.POD_STEP_MOUNTS)),
        ('a timeout that is not a number', lambda a: a[protocol.JOB_RUNNER_INFO].__setitem__(
            protocol.RUNNER_INFO_TIMEOUT, 'soon')),
    ]
    for label, change in broken:
        changed = copy.deepcopy(answer)
        change(changed)
        with pytest.raises(render.RenderError):
            render.plan_from_answer(changed)
            pytest.fail(label)
    # A credential volume the renderer has no Secret name for is refused before anything is created.
    changed = copy.deepcopy(answer)
    changed[protocol.JOB_POD][protocol.POD_VOLUMES].append(
        {'name': 'other', 'type': 'credential', 'credential': 'other', 'mode': 0o400})
    with pytest.raises(render.RenderError):
        render.attempt_object_names(changed)
    # A file volume without its content in `files`.
    with pytest.raises(render.RenderError):
        render.file_config_map_data({protocol.JOB_POD: {protocol.POD_VOLUMES: [
            {'name': 'dast-spec', 'type': 'file', 'file': 'dast-spec', 'mode': 0o444}]}, protocol.JOB_FILES: []})


def test_the_renderers_answer_words_are_the_protocols():
    from importlib import util
    from pathlib import Path
    spec = util.spec_from_file_location(
        'runner_side_protocol', Path(__file__).resolve().parent.parent / 'scan-runner' / 'runner_agent' / 'protocol.py')
    runner_side = util.module_from_spec(spec)
    spec.loader.exec_module(runner_side)
    pairs = {
        'ANSWER_ID': 'JOB_ID', 'ANSWER_ATTEMPT': 'JOB_ATTEMPT', 'ANSWER_JOB_INFO': 'JOB_INFO',
        'ANSWER_JOB_INFO_KIND': 'JOB_INFO_KIND', 'ANSWER_RUNNER_INFO': 'JOB_RUNNER_INFO',
        'ANSWER_TIMEOUT': 'RUNNER_INFO_TIMEOUT', 'ANSWER_STEPS': 'JOB_STEPS', 'ANSWER_CREDENTIALS': 'JOB_CREDENTIALS',
        'ANSWER_FILES': 'JOB_FILES', 'ANSWER_IMAGES': 'JOB_IMAGES', 'ANSWER_STEP_NAME': 'STEP_NAME',
        'ANSWER_STEP_COMMAND': 'STEP_COMMAND', 'ANSWER_STEP_IMAGE': 'STEP_IMAGE', 'ANSWER_STEP_ARGS': 'STEP_ARGS',
        'ANSWER_STEP_WORKING_DIR': 'STEP_WORKING_DIR', 'ANSWER_STEP_USER': 'STEP_USER',
        'ANSWER_CREDENTIAL_NAME': 'CREDENTIAL_NAME', 'ANSWER_CREDENTIAL_FILES': 'CREDENTIAL_FILES',
        'ANSWER_POD': 'JOB_POD', 'POD_LABELS': 'POD_LABELS', 'POD_ANNOTATIONS': 'POD_ANNOTATIONS',
        'POD_VOLUMES': 'POD_VOLUMES', 'POD_STEPS': 'POD_STEPS', 'POD_FEED_CREDENTIAL_SECRET': 'POD_FEED_CREDENTIAL_SECRET',
        'POD_STEP_NAME': 'POD_STEP_NAME', 'POD_STEP_MOUNTS': 'POD_STEP_MOUNTS', 'POD_STEP_ENV': 'POD_STEP_ENV',
        'POD_STEP_RESOURCES': 'POD_STEP_RESOURCES',
    }
    for ours, theirs in pairs.items():
        assert getattr(render, ours) == getattr(protocol, theirs) == getattr(runner_side, theirs), ours
    # `files` entries are dashboard-only names in the runner's module (only a Kubernetes executor reads them).
    assert render.ANSWER_FILE_NAME == protocol.FILE_NAME
    assert render.ANSWER_FILE_FILES == protocol.FILE_FILES
    assert set(render.ATTEMPT_SECRET_NAMES) == {
        protocol.CREDENTIAL_CLONE, protocol.CREDENTIAL_CALLBACK, protocol.CREDENTIAL_IMAGE_REGISTRY,
        protocol.CREDENTIAL_REGISTRY_CA, protocol.CREDENTIAL_BUILD_REGISTRY, protocol.CREDENTIAL_DAST_LOGIN}


def test_the_direct_paths_secret_names_are_the_ones_the_answer_derives():
    """`_submit` names the attempt's Secrets with the same functions `attempt_object_names` uses."""
    assert render.ATTEMPT_SECRET_NAMES[protocol.CREDENTIAL_CALLBACK] is k8s.callback_secret_name
    assert render.ATTEMPT_SECRET_NAMES[protocol.CREDENTIAL_CLONE] is k8s.clone_secret_name
    job = golden._job({'feed_mode': False})
    assert k8s.image_registry_secret_name(job.id, job.attempt) == 'secops-image-registry-41-2'
    assert int(ms.RUNNER_CONTRACT_VERSION) == protocol.CONTRACT


# ---------------------------------------------------------------------------------------------------------------------
# One derivation of the names the admission check needs: `build_plan` and the direct path (`_submit`) ask
# `admission_violations_for` and get the same names for the same job. The real functions run; the spy only records.
# ---------------------------------------------------------------------------------------------------------------------
DAST_CASES = ('dast/passive', 'dast/login', 'dast/openapi-url', 'dast/openapi-repository')
SECURITY_RULES = 'The scan Job was not submitted: its manifest breaks the runner security rules (%(violations)s).'


def _recorded(call):
    """The names every `admission_violations` call made while `call()` ran was given (the real check still answers)."""
    real = render.admission_violations
    seen = []

    def spy(manifest, **names):
        seen.append(names)
        return real(manifest, **names)

    with patch.object(render, 'admission_violations', spy):
        call()
    return seen


def _plan_names(job, kwargs, info=KUBERNETES):
    return _recorded(lambda: _answer(job, kwargs, info=info))


def _direct_names(job, tasks, kwargs):
    """What `scan_runner_service._submit` does with the job: its two plain values, the Job rendered from them, the check."""
    def submit():
        plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
        manifest = k8s.render_job_manifest(plan, cluster)
        assert k8s.admission_violations_for(manifest, plan, cluster) == []
    return _recorded(submit)


@pytest.mark.parametrize('name', parity.CASES)
def test_build_plan_and_the_direct_path_check_the_job_with_the_same_names(name):
    job, tasks, kwargs, _ = _case(name)
    from_plan = _plan_names(job, kwargs)
    direct = _direct_names(job, tasks, kwargs)
    assert len(from_plan) == 1 and len(direct) == 1                # one check each, through `admission_violations_for`
    assert from_plan == direct
    names = from_plan[0]
    # Every name the check can be given is present, so a name left out of the derivation would show here.
    assert set(names) == {'feed_credential_secret', 'build_image', 'build_registry_secret', 'image_registry_secret',
                          'registry_ca_secret', 'zap_image_ref', 'dast_login_secret', 'dast_spec_config_map'}


def test_the_names_follow_the_kind_of_job():
    """The repository scan, the image scan, the build sandbox and the four DAST shapes, each with the names it should
    have (so two derivations agreeing on nothing would not pass)."""
    def names_of(name):
        job, _tasks, kwargs, _ = _case(name)
        return _plan_names(job, kwargs)[0]

    plain = names_of('gitleaks')
    assert plain['build_image'] is None and plain['image_registry_secret'] is None and plain['zap_image_ref'] is None
    assert plain['dast_login_secret'] is None and plain['dast_spec_config_map'] is None

    image = names_of('trivy-image/registry-login')
    assert image['image_registry_secret'] and image['build_image'] is None

    sandbox = names_of('dependency-check/build-sandbox')
    assert sandbox['build_image'] and sandbox['image_registry_secret'] is None

    sandbox_ca = names_of('dependency-check/build-sandbox-and-ca')
    assert sandbox_ca['build_image'] and sandbox_ca['registry_ca_secret']

    passive = names_of('dast/passive')
    assert passive['zap_image_ref'] and passive['dast_login_secret'] is None and passive['dast_spec_config_map'] is None
    assert names_of('dast/login')['dast_login_secret']
    assert names_of('dast/openapi-url')['dast_spec_config_map'] is None        # an address on the target: no ConfigMap
    assert names_of('dast/openapi-repository')['dast_spec_config_map']


@pytest.mark.parametrize('name', DAST_CASES)
def test_a_runner_with_its_own_zap_image_is_checked_against_the_placeholder_and_nothing_else_differs(name):
    """`own_zap_image=True`: the Job is rendered with `PLACEHOLDER_ZAP_IMAGE`, and that is the image the check names;
    every other name is the direct path's."""
    job, tasks, kwargs, _ = _case(name)
    own = _plan_names(job, kwargs, info=IN_PROCESS)
    direct = _direct_names(job, tasks, kwargs)
    assert len(own) == 1 and len(direct) == 1
    assert own[0]['zap_image_ref'] == scan_job_plan.PLACEHOLDER_ZAP_IMAGE
    assert direct[0]['zap_image_ref'] == k8s.zap_image(kwargs['settings'])
    assert {k: v for k, v in own[0].items() if k != 'zap_image_ref'} == {
        k: v for k, v in direct[0].items() if k != 'zap_image_ref'}


@pytest.mark.parametrize('name, weaken', [('dast/login', parity._weaken_login),
                                          ('dependency-check/build-sandbox', parity._weaken_sandbox),
                                          ('trivy-image/registry-login', parity._weaken_image_login)])
def test_build_plan_refuses_what_the_direct_path_refuses_with_the_same_sentence(name, weaken):
    job, tasks, kwargs, _ = _case(name)
    real = render.render_job_manifest

    def weakened_job(plan, cluster):
        manifest = copy.deepcopy(real(plan, cluster))
        weaken(manifest)
        return manifest

    with patch.object(render, 'render_job_manifest', weakened_job):
        with pytest.raises(ms.ManualScanConflict) as refused:
            _answer(job, kwargs)
    plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    direct = k8s.admission_violations_for(weakened_job(plan, cluster), plan, cluster)
    assert direct
    assert refused.value.msgid == SECURITY_RULES
    assert refused.value.params == {'violations': '; '.join(direct)}
    assert str(refused.value) == SECURITY_RULES % {'violations': '; '.join(direct)}
