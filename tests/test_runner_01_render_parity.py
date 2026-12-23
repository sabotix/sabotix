"""RUNNER-01 part 4.1: the Job manifest from two plain values, and the same Job as before (plan 6.4, part 4.1).

`k8s_scan_job_service.build_job_manifest` / `build_dast_job_manifest` became thin wrappers: `job_manifest_inputs` /
`dast_job_manifest_inputs` gather the plan (what runs) and the cluster value (how it runs) from the job, its snapshot and
the settings, and `k8s_job_render.render_job_manifest(plan, cluster)` renders the Job. What this file pins, without a
database or an application:

* for every golden case (`tests/fixtures/manual_scan_07_golden_manifests.json`) and for the Jobs outside it (Gitleaks,
  Grype, the build sandbox, the NuGet sandbox, Trivy Image with a registry login and with a registry CA, feed mode with
  the five `subPath`s of the scanner database, DAST passive, with a login and with an OpenAPI document by address and
  from the repository), the plan and the cluster value survive a JSON round trip unchanged (nothing but JSON values:
  no job, task or settings object is reachable from them), the renderer gives the wrapper's Job from the round-tripped
  copy, and the fixture's where there is one;
* admission from the manifest, the plan and the cluster value alone answers what today's check answers, for the Job and
  for a weakened one;
* `k8s_job_render` imports only the standard library and reads no environment, file or clock;
* the renderer fails closed on a plan or cluster value it cannot render; the Secret and ConfigMap bodies the client
  writes are the renderer's;
* part 4.2b: the runner carries its own copy (`scan-runner/runner_agent/executors/kubernetes/render.py`, the runner
  image cannot import `services/`). The copy is the dashboard's file byte for byte (one source: edit
  `services/k8s_job_render.py`, then copy it over), and the copy, loaded on its own, renders and checks every case as
  the dashboard's file does.
"""
import ast
import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import k8s_job_render as render
from services import runner_protocol as protocol
from tests import manual_scan_golden_manifests as golden

ROOT = Path(__file__).resolve().parent.parent
RENDER_PATH = ROOT / 'services' / 'k8s_job_render.py'
#: Part 4.2b: the runner's copy of the renderer (the runner image is built from scan-runner/ alone).
RUNNER_RENDER_PATH = ROOT / 'scan-runner' / 'runner_agent' / 'executors' / 'kubernetes' / 'render.py'
PROXY = [{'name': 'HTTPS_PROXY', 'value': 'http://proxy.example:3128'}]
JSON_TYPES = (dict, list, str, int, float, bool, type(None))


def _golden_fixture():
    return json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))


def _repo_kwargs(settings, **extra):
    kwargs = dict(callback_base_url='https://secops.example', callback_secret='cb', clone_secret='clone',
                  namespace='scan-runner', service_account='scan-runner', settings=settings)
    kwargs.update(extra)
    return kwargs


def _golden_case(name):
    job, tasks, values = golden.cases()[name]
    settings = ms.ManualScanSettings(service=golden._Service(values))
    kwargs = _repo_kwargs(settings, clone_username='x-access-token', clone_ca=True, proxy_env=PROXY)
    return job, tasks, kwargs, _golden_fixture()[name]


def _scanner_only(scanner):
    values = dict(golden.RUNNER_SETTINGS, MANUAL_SCAN_SCANNERS=scanner)
    job = golden._job({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''})
    task = SimpleNamespace(id=1, scanner=scanner, scope_paths=[],
                           expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))
    return job, [task], _repo_kwargs(ms.ManualScanSettings(service=golden._Service(values))), None


def _other_case(name):
    from tests import test_dast_20b_job_manifest as dast
    from tests import test_dast_20d_manifest as dast_login
    from tests import test_dast_20e_manifest as dast_api
    from tests import test_int_09_p9_depcheck_feed_mode as feed
    from tests import test_manual_scan_07_build_sandbox_manifest as sandbox
    from tests import test_manual_scan_07c_image_registry_manifest as image
    from tests import test_manual_scan_07n_nuget_manifest as nuget
    from tests import test_reg_ca_02_job_secret as reg_ca

    def dast_kwargs():
        return dict(callback_base_url='https://dash.example/', callback_secret='mscan-callback-41-2',
                    clone_secret='mscan-clone-41-2', settings=dast._settings())

    if name == 'gitleaks':
        return _scanner_only('Gitleaks')
    if name == 'grype':
        return _scanner_only('Grype')
    if name == 'dependency-check/build-sandbox':
        return (golden._job(sandbox._snapshot()), [sandbox._task(1, 'Dependency-Check')],
                _repo_kwargs(sandbox._settings()), None)
    if name == 'trivy/nuget-sandbox':
        return nuget._job(nuget._snapshot()), [nuget._task(1, 'Trivy')], _repo_kwargs(nuget._settings()), None
    if name == 'trivy-image/registry-login':
        return (golden._job(image._snapshot()), [image._task(1, 'Trivy Image', [image.IMAGE])],
                _repo_kwargs(image._settings()), None)
    if name == 'trivy-image/registry-login-and-ca':
        return (golden._job(reg_ca._image_snapshot()), [reg_ca._task(1, 'Trivy Image', [reg_ca.IMAGE])],
                _repo_kwargs(reg_ca._settings(), registry_ca_secret=reg_ca.CA_SECRET), None)
    if name == 'dependency-check/build-sandbox-and-ca':
        return (golden._job(reg_ca._sandbox_snapshot()), [reg_ca._task(1, 'Dependency-Check', ['backend'])],
                _repo_kwargs(reg_ca._settings(), registry_ca_secret=reg_ca.CA_SECRET), None)
    if name == 'feed-mode/five-sub-paths':
        job = feed._job({'scanner_db_volume': feed.VOLUME, 'feed_mode': True, 'build_registry_profile': 'corp-maven'})
        tasks = [feed.DC_TASK, feed._Task(2, 'OSV-Scanner', ['osv_report']), feed._Task(3, 'Trivy', ['trivy_report'])]
        return job, tasks, _repo_kwargs(feed._settings(profile='corp-maven')), None
    if name == 'dast/passive':
        return dast._job(), [dast._task()], dast_kwargs(), dast.GOLDEN
    if name == 'dast/login':
        return dast_login._login_job(), [dast._task()], dast_kwargs(), None
    if name == 'dast/openapi-url':
        return dast_api._url_job(), [dast_api._api_task()], dast_kwargs(), None
    if name == 'dast/openapi-repository':
        return dast_api._repo_job(), [dast_api._api_task()], dast_kwargs(), None
    raise AssertionError(name)


OTHER_CASES = ('gitleaks', 'grype', 'dependency-check/build-sandbox', 'trivy/nuget-sandbox', 'trivy-image/registry-login',
               'trivy-image/registry-login-and-ca', 'dependency-check/build-sandbox-and-ca', 'feed-mode/five-sub-paths',
               'dast/passive', 'dast/login', 'dast/openapi-url', 'dast/openapi-repository')
CASES = tuple(sorted(golden.cases())) + OTHER_CASES


def _case(name):
    return _other_case(name) if name in OTHER_CASES else _golden_case(name)


def _round_trip(value):
    return json.loads(json.dumps(value))


def _assert_plain(value, path='$'):
    assert isinstance(value, JSON_TYPES), f'{path} is a {type(value).__name__}'
    if isinstance(value, dict):
        for key, item in value.items():
            assert isinstance(key, str), f'{path} has a key that is a {type(key).__name__}'
            _assert_plain(item, f'{path}.{key}')
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _assert_plain(item, f'{path}[{index}]')


def _today_admission(job, tasks, kwargs, manifest):
    """`admission_violations` with the names derived the way `scan_runner_service._submit` derives them."""
    settings = kwargs['settings']
    snapshot = job.config_snapshot or {}
    if k8s.is_dast_job(job):
        login = k8s.dast_login_plan(job)
        api = k8s.dast_api_plan(job)
        return k8s.admission_violations(
            manifest, feed_credential_secret=snapshot.get('feed_credential_secret'),
            zap_image_ref=k8s.zap_image(settings), dast_login_secret=login['secret_name'] if login else None,
            dast_spec_config_map=api['config_map'] if api else None)
    sandbox = k8s.job_sandbox_plan(job, tasks, settings)
    image_registry = k8s.image_registry_plan(job) if any(t.scanner == 'Trivy Image' for t in tasks) else None
    return k8s.admission_violations(
        manifest, feed_credential_secret=snapshot.get('feed_credential_secret'),
        build_image=sandbox['image'] if sandbox else None,
        build_registry_secret=sandbox['secret_name'] if sandbox else None,
        image_registry_secret=image_registry['secret_name'] if image_registry else None,
        registry_ca_secret=kwargs.get('registry_ca_secret'))


def test_the_cases_cover_what_the_part_names():
    assert set(golden.cases()) == set(_golden_fixture())
    assert len(CASES) == len(set(CASES))


@pytest.mark.parametrize('name', CASES)
def test_the_renderer_gives_the_wrappers_job_from_plain_values_only(name):
    job, tasks, kwargs, expected = _case(name)
    built = k8s.build_job_manifest(job, list(tasks), **kwargs)
    plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    # Plain values only: a job, a task, a settings object, a tuple or a non-text key would not survive the round trip.
    _assert_plain(plan)
    _assert_plain(cluster)
    plan_copy, cluster_copy = _round_trip(plan), _round_trip(cluster)
    assert plan_copy == plan
    assert cluster_copy == cluster
    rendered = render.render_job_manifest(plan_copy, cluster_copy)
    assert rendered == built
    if expected is not None:
        assert rendered == expected                        # the fixture: today's Job, byte for byte
    # The renderer is a function of its two arguments: a second call gives the same Job, and the arguments are untouched.
    assert render.render_job_manifest(plan_copy, cluster_copy) == rendered
    assert plan_copy == plan and cluster_copy == cluster


@pytest.mark.parametrize('name', CASES)
def test_admission_from_the_plan_answers_what_todays_check_answers(name):
    job, tasks, kwargs, _ = _case(name)
    plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    plan, cluster = _round_trip(plan), _round_trip(cluster)
    manifest = render.render_job_manifest(plan, cluster)
    assert render.admission_violations_for(manifest, plan, cluster) == _today_admission(job, tasks, kwargs, manifest)
    assert render.admission_violations_for(manifest, plan, cluster) == []


def _weaken_login(manifest):
    for volume in manifest['spec']['template']['spec']['volumes']:
        if volume['name'] == k8s.DAST_LOGIN_VOLUME:
            volume['secret']['secretName'] = 'someone-elses-secret'


def _weaken_sandbox(manifest):
    for container in manifest['spec']['template']['spec']['initContainers']:
        if container['name'] == k8s.BUILD_SANDBOX_CONTAINER:
            container['volumeMounts'].append({'name': 'clone-credential', 'mountPath': '/clone', 'readOnly': True})


def _weaken_image_login(manifest):
    labels = manifest['spec']['template']['metadata']['labels']
    labels.pop(k8s.LABEL_IMAGE_REGISTRY)


@pytest.mark.parametrize('name, weaken', [('dast/login', _weaken_login),
                                          ('dependency-check/build-sandbox', _weaken_sandbox),
                                          ('trivy-image/registry-login', _weaken_image_login)])
def test_admission_from_the_plan_refuses_what_todays_check_refuses(name, weaken):
    job, tasks, kwargs, _ = _case(name)
    plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    weakened = copy.deepcopy(render.render_job_manifest(plan, cluster))
    weaken(weakened)
    found = render.admission_violations_for(weakened, plan, cluster)
    assert found
    assert found == _today_admission(job, tasks, kwargs, weakened)


def test_the_feed_mode_plan_names_the_five_sub_paths_and_the_cluster_no_secret_value():
    job, tasks, kwargs, _ = _case('feed-mode/five-sub-paths')
    plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    sub_paths = sorted(mount['sub_path'] for step in plan['steps'] for mount in step['mounts']
                       if mount['volume'] == k8s.SCANNER_DB_VOLUME_NAME)
    assert sub_paths == sorted(k8s.SCANNER_DB_SUBPATHS)
    assert all(mount.get('read_only') is True for step in plan['steps'] for mount in step['mounts']
               if mount['volume'] == k8s.SCANNER_DB_VOLUME_NAME)
    volume = next(v for v in plan['volumes'] if v['name'] == k8s.SCANNER_DB_VOLUME_NAME)
    assert volume == {'name': 'scanner-db', 'type': 'provided', 'source': {'kind': 'pvc', 'name': 'scanner-db'},
                      'read_only': True}
    # The cluster value names the attempt's Secrets; it holds no credential (none is read to build a Job).
    assert cluster['secret_names'] == {'clone': 'clone', 'callback': 'cb'}


def test_the_renderer_imports_only_the_standard_library_and_reads_nothing_else():
    tree = ast.parse(RENDER_PATH.read_text(encoding='utf-8'))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module, 'no relative import'
            modules.add(node.module.split('.')[0])
    assert modules, 'the module imports something'
    assert modules <= set(sys.stdlib_module_names), modules - set(sys.stdlib_module_names)
    assert not modules & {'os', 'datetime', 'time', 'random', 'socket', 'subprocess', 'importlib', 'pathlib', 'io'}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not names & {'open', '__import__', 'eval', 'exec', 'globals', 'input'}
    assert not attributes & {'environ', 'getenv', 'now', 'utcnow', 'today', 'time'}


def test_the_plan_words_are_the_job_answers():
    assert set(render.COMMANDS) == set(protocol.STEP_COMMANDS)
    assert (render.IMAGE_RUNNER, render.IMAGE_ZAP, render.IMAGE_BUILD) == protocol.STEP_IMAGES
    assert {render.CREDENTIAL_CLONE, render.CREDENTIAL_CALLBACK, render.CREDENTIAL_IMAGE_REGISTRY,
            render.CREDENTIAL_REGISTRY_CA, render.CREDENTIAL_BUILD_REGISTRY, render.CREDENTIAL_DAST_LOGIN} == {
        protocol.CREDENTIAL_CLONE, protocol.CREDENTIAL_CALLBACK, protocol.CREDENTIAL_IMAGE_REGISTRY,
        protocol.CREDENTIAL_REGISTRY_CA, protocol.CREDENTIAL_BUILD_REGISTRY, protocol.CREDENTIAL_DAST_LOGIN}
    assert render.UPLOAD_CALLBACK_FLAG == protocol.UPLOAD_CALLBACK_FLAG
    # One rule for a pinned build image, here and in manual_scan_service.
    assert render._PINNED_IMAGE.pattern == ms._PINNED_IMAGE.pattern


def _minimal():
    plan = {'job_id': 1, 'attempt': 1, 'timeout': 60, 'labels': {}, 'annotations': {}, 'images': {},
            'steps': [{'name': 'uploader', 'command': 'upload-report', 'image': 'runner', 'args': [], 'mounts': []}],
            'volumes': []}
    cluster = {'namespace': 'ns', 'service_account': 'sa', 'runner_image': 'runner@sha256:' + 'a' * 64,
               'callback_base_url': 'https://dash.example/'}
    return plan, cluster


def test_the_renderer_fails_closed():
    plan, cluster = _minimal()
    manifest = render.render_job_manifest(plan, cluster)
    assert manifest['spec']['template']['spec']['containers'][0]['args'] == ['--callback-base', 'https://dash.example']
    broken = [
        ('unknown command', lambda p, c: p['steps'].insert(0, {'name': 'x', 'command': 'shell', 'image': 'runner',
                                                               'args': [], 'mounts': []})),
        ('scanner without resources', lambda p, c: p['steps'].insert(0, {
            'name': 'scanner-trivy', 'command': 'run-scanner', 'image': 'runner', 'args': [], 'mounts': []})),
        ('no zap image', lambda p, c: p['steps'].insert(0, {
            'name': 'zap-home-seed', 'command': 'zap-home-seed', 'image': 'zap', 'args': [], 'mounts': []})),
        ('credential without a Secret name', lambda p, c: p['volumes'].append(
            {'name': 'callback-credential', 'type': 'credential', 'credential': 'callback', 'mode': 0o400})),
        ('unknown volume type', lambda p, c: p['volumes'].append({'name': 'host', 'type': 'hostPath'})),
        ('no main container', lambda p, c: p['steps'].clear()),
        ('no namespace', lambda p, c: c.pop('namespace')),
        ('no callback address', lambda p, c: c.pop('callback_base_url')),
    ]
    for label, change in broken:
        plan, cluster = _minimal()
        change(plan, cluster)
        with pytest.raises(render.RenderError):
            render.render_job_manifest(plan, cluster)
            pytest.fail(label)


def test_the_client_writes_the_renderers_secret_and_config_map():
    calls = []

    def transport(method, path, body):
        calls.append((method, path, body))
        return 201, {}

    client = k8s.K8sApiClient(namespace='scan-runner', transport=transport)
    client.apply_secret('mscan-callback-41-2', {'token': 'x'}, namespace='scan-runner', labels={'a': 'b'})
    client.apply_secret('secops-image-registry-41-2', {'.dockerconfigjson': '{}'}, namespace='scan-runner',
                        secret_type=k8s.IMAGE_REGISTRY_SECRET_TYPE)
    client.apply_config_map('secops-dast-spec-41-2', {'openapi.yaml': 'openapi: 3.0.0'}, namespace='scan-runner')
    assert calls[0] == ('POST', '/api/v1/namespaces/scan-runner/secrets', {
        'apiVersion': 'v1', 'kind': 'Secret',
        'metadata': {'name': 'mscan-callback-41-2', 'namespace': 'scan-runner', 'labels': {'a': 'b'}},
        'type': 'Opaque', 'data': {'token': 'eA=='}})
    assert calls[1][2]['type'] == 'kubernetes.io/dockerconfigjson'
    assert calls[1][2]['metadata']['labels'] == {}
    assert calls[2] == ('POST', '/api/v1/namespaces/scan-runner/configmaps', {
        'apiVersion': 'v1', 'kind': 'ConfigMap',
        'metadata': {'name': 'secops-dast-spec-41-2', 'namespace': 'scan-runner', 'labels': {}},
        'data': {'openapi.yaml': 'openapi: 3.0.0'}})
    assert calls[0][2] == render.render_secret('mscan-callback-41-2', {'token': 'x'}, namespace='scan-runner',
                                               labels={'a': 'b'})


# -- part 4.2b: the runner's copy -----------------------------------------------------------------------------------------

def _runner_copy():
    """The runner's copy of the renderer, loaded from its file on its own (it imports only the standard library)."""
    from importlib import util
    spec = util.spec_from_file_location('runner_side_k8s_job_render', RUNNER_RENDER_PATH)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_runners_copy_is_the_dashboards_renderer_byte_for_byte():
    assert RUNNER_RENDER_PATH.read_bytes() == RENDER_PATH.read_bytes(), (
        'The runner carries a copy of services/k8s_job_render.py; after changing it run '
        '`cp services/k8s_job_render.py scan-runner/runner_agent/executors/kubernetes/render.py` and commit both.')


@pytest.mark.parametrize('name', CASES)
def test_the_runners_copy_renders_and_checks_every_job_as_the_dashboard_does(name):
    runner_side = _runner_copy()
    assert runner_side is not render
    job, tasks, kwargs, expected = _case(name)
    plan, cluster = k8s.job_manifest_inputs(job, list(tasks), **kwargs)
    plan, cluster = _round_trip(plan), _round_trip(cluster)
    manifest = runner_side.render_job_manifest(plan, cluster)
    assert json.dumps(manifest) == json.dumps(k8s.build_job_manifest(job, list(tasks), **kwargs))
    if expected is not None:
        assert json.dumps(manifest, sort_keys=True) == json.dumps(expected, sort_keys=True)
    assert runner_side.admission_violations_for(manifest, plan, cluster) == []
    assert runner_side.admission_violations_for(manifest, plan, cluster) == render.admission_violations_for(
        manifest, plan, cluster)
