"""DAST-20-E: the Kubernetes Job of a DAST API scan (`zap-api-scan.py -f openapi`), built from the job's frozen snapshot.

Plan: internal plan DAST-20, section 4 and part E of section 9.

- without an API source the Job is part B's golden manifest, byte for byte;
- the argument list: `zap-api-scan.py -t <document> -f openapi -O <target origin>`, `-S` in passive mode only, `-T 15`,
  the reports and the hook; the document is the frozen address on the target, or the ConfigMap's file of a repository
  document (`openapi.json` or `openapi.yaml` by its format);
- run-scanner gets the report path of the scanned document and, only when the snapshot froze the permission,
  `--zap-api-writes`;
- a repository document is the attempt's ConfigMap `secops-dast-spec-<job>-<attempt>` as the volume `dast-spec`, mounted
  read-only at /var/run/secops-dast-spec in `scanner-zap` and nowhere else;
- an API scan copies the ZAP image's own `.ZAP` and `.ZAP_D` into the `zap-home` emptyDir first (`zap-home-seed`: the
  ZAP image, ZAP's user, only `zap-home` mounted), because zap-api-scan.py loads its scripts and its `API-Minimal`
  policy from there;
- a frozen document address off the target, or a repository document of an unknown format, builds nothing;
- admission: the API manifests pass; each way of weakening the ConfigMap or the seed container is refused.
No cluster, no database, no network: the manifest is a pure function. Not run on a laptop: the VM runs it.
"""
import copy
import json
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests.test_dast_20b_job_manifest import GOLDEN, REPORTS, ZAP_CONTEXT, ZAP_IMAGE, _container, _job, _settings

DOC_URL = 'https://app.example.com/openapi.json'
CONFIG_MAP = 'secops-dast-spec-41-2'
SPEC_REPORT = f'{REPORTS}/zap--zap-api-spec.json'


def _api_task():
    snapshot = {'zap_api_source': 'url'}
    return SimpleNamespace(id=7, scanner='ZAP', scope_paths=[],
                           expected_report_kinds=list(ms.job_report_kinds('ZAP', snapshot)))


def _url_job(**snapshot):
    snapshot.setdefault('zap_api_source', 'url')
    snapshot.setdefault('zap_api_spec_url', DOC_URL)
    return _job(**snapshot)


def _repo_job(**snapshot):
    snapshot.setdefault('zap_api_source', 'repository')
    snapshot.setdefault('zap_api_spec_format', 'yaml')
    snapshot.setdefault('zap_api_spec_path', 'docs/openapi.yaml')
    return _job(**snapshot)


def _manifest(job):
    return k8s.build_job_manifest(job, [_api_task()], callback_base_url='https://dash.example/',
                                  callback_secret='mscan-callback-41-2', clone_secret='mscan-clone-41-2',
                                  settings=_settings())


def _zap_argv(manifest):
    args = _container(manifest, 'scanner-zap')['args']
    return args[args.index('--') + 1:]


def _runner_flags(manifest):
    args = _container(manifest, 'scanner-zap')['args']
    return args[:args.index('--')]


def _violations(manifest, config_map=None):
    return k8s.admission_violations(manifest, zap_image_ref=ZAP_IMAGE, dast_spec_config_map=config_map)


# -- without an API source: part B -------------------------------------------------------------------------------------

def test_without_an_api_source_the_job_is_part_bs_golden_manifest():
    from tests.test_dast_20b_job_manifest import _manifest as web_manifest
    assert web_manifest() == GOLDEN
    assert k8s.dast_api_plan(_job()) is None
    assert k8s.dast_api_plan(_job(zap_api_source='none')) is None
    text = json.dumps(web_manifest())
    for word in ('zap-api-scan.py', 'dast-spec', 'zap-home-seed', '--zap-api'):
        assert word not in text
    # A web task delivers three kinds; an API task a fourth, artifact-only, before the report.
    assert ms.job_report_kinds('ZAP', {}) == ('zap_report', 'zap_html', 'zap_visited_urls')
    assert ms.job_report_kinds('ZAP', {'zap_api_source': 'repository'})[-1] == 'zap_api_spec'
    assert 'zap_api_spec' in ms.ARTIFACT_ONLY_REPORT_KINDS


# -- the argument list -----------------------------------------------------------------------------------------------

def test_a_passive_url_scan_runs_zap_api_scan_with_safe_mode_and_the_target_origin():
    manifest = _manifest(_url_job())
    assert _zap_argv(manifest) == [
        'zap-api-scan.py', '-t', DOC_URL, '-f', 'openapi', '-O', 'https://app.example.com', '-S',
        '-T', str(k8s.ZAP_API_WAIT_MINUTES), '-I', '-x', 'zap-report.xml', '-r', 'zap-report.html',
        '--hook=/zap/wrk/secops-zap-hook.py']
    flags = _runner_flags(manifest)
    assert f'--zap-api-spec={SPEC_REPORT}' in flags
    assert '--zap-api-writes' not in flags
    # No ConfigMap for an address: the runner fetches it.
    spec = manifest['spec']['template']['spec']
    assert 'dast-spec' not in [v['name'] for v in spec['volumes']]
    assert _violations(manifest) == []


def test_active_mode_drops_safe_mode_and_the_frozen_permission_adds_the_writes_flag():
    manifest = _manifest(_url_job(zap_mode='active', dast_active_allowed=True))
    argv = _zap_argv(manifest)
    assert '-S' not in argv and argv[0] == 'zap-api-scan.py'
    assert '--zap-api-writes' in _runner_flags(manifest)
    # Passive with the permission (the definition allows operations that change data): -S stays, the flag is given.
    manifest = _manifest(_url_job(dast_active_allowed=True))
    assert '-S' in _zap_argv(manifest)
    assert '--zap-api-writes' in _runner_flags(manifest)


def test_active_mode_without_its_frozen_permission_builds_nothing():
    with pytest.raises(ms.ManualScanConflict):
        _manifest(_url_job(zap_mode='active', dast_active_allowed=False))


def test_a_repository_document_is_the_configmaps_file_by_its_format():
    for fmt, name in (('yaml', 'openapi.yaml'), ('json', 'openapi.json')):
        manifest = _manifest(_repo_job(zap_api_spec_format=fmt))
        argv = _zap_argv(manifest)
        assert argv[argv.index('-t') + 1] == f'/var/run/secops-dast-spec/{name}'
        assert k8s.dast_api_plan(_repo_job(zap_api_spec_format=fmt))['key'] == name


@pytest.mark.parametrize('snapshot', [
    {'zap_api_spec_url': 'https://other.example.com/openapi.json'},
    {'zap_api_spec_url': 'https://app.example.com:8443/openapi.json'},
    {'zap_api_spec_url': 'http://app.example.com/openapi.json'},
    {'zap_api_spec_url': ''},
    {'zap_api_source': 'graphql'},
    {'zap_api_source': 'repository', 'zap_api_spec_format': 'xml'},
    {'zap_api_source': 'repository', 'zap_api_spec_format': None},
])
def test_a_frozen_document_that_does_not_fit_builds_nothing(snapshot):
    with pytest.raises(ms.ManualScanConflict):
        _manifest(_url_job(**snapshot))


# -- the ConfigMap and the home seed ---------------------------------------------------------------------------------

def test_the_configmap_is_mounted_into_scanner_zap_only():
    manifest = _manifest(_repo_job())
    assert k8s.dast_spec_config_map_name(41, 2) == CONFIG_MAP
    spec = manifest['spec']['template']['spec']
    volume = next(v for v in spec['volumes'] if v['name'] == 'dast-spec')
    assert volume == {'name': 'dast-spec', 'configMap': {'name': CONFIG_MAP, 'defaultMode': 0o444}}
    zap = _container(manifest, 'scanner-zap')
    assert {'name': 'dast-spec', 'mountPath': '/var/run/secops-dast-spec', 'readOnly': True} in zap['volumeMounts']
    for name in ('runner-tools', 'zap-home-seed', 'uploader'):
        assert 'dast-spec' not in [m['name'] for m in _container(manifest, name).get('volumeMounts') or []]
    assert [e['name'] for e in zap['env']] == ['HOME', 'IS_CONTAINERIZED']
    assert _violations(manifest, CONFIG_MAP) == []
    # The dispatcher did not expect a ConfigMap: refused. It expected one the manifest lacks: refused.
    assert any("attempt's API document ConfigMap" in v for v in _violations(manifest))
    assert any('has the dast-spec volume' in v for v in _violations(_manifest(_url_job()), CONFIG_MAP))


def test_an_api_scan_seeds_zaps_home_from_the_image_first():
    manifest = _manifest(_url_job())
    spec = manifest['spec']['template']['spec']
    assert [c['name'] for c in spec['initContainers']] == ['runner-tools', 'zap-home-seed', 'scanner-zap']
    seed = _container(manifest, 'zap-home-seed')
    assert seed == {
        'name': 'zap-home-seed', 'image': ZAP_IMAGE, 'command': ['/bin/cp'],
        'args': ['-R', '/home/zap/.ZAP', '/home/zap/.ZAP_D', '/zap-home-seed/'],
        'securityContext': ZAP_CONTEXT,
        'resources': {'requests': {'cpu': '10m', 'memory': '16Mi'}, 'limits': {'cpu': '200m', 'memory': '64Mi'}},
        'volumeMounts': [{'name': 'zap-home', 'mountPath': '/zap-home-seed'}],
    }
    # scanner-zap mounts the seeded emptyDir as its home, as in part B.
    assert {'name': 'zap-home', 'mountPath': '/home/zap'} in _container(manifest, 'scanner-zap')['volumeMounts']


def test_everything_else_of_a_url_scan_is_part_bs_job():
    manifest = copy.deepcopy(_manifest(_url_job()))
    spec = manifest['spec']['template']['spec']
    spec['initContainers'] = [c for c in spec['initContainers'] if c['name'] != 'zap-home-seed']
    golden_zap = next(c for c in GOLDEN['spec']['template']['spec']['initContainers'] if c['name'] == 'scanner-zap')
    zap = _container(manifest, 'scanner-zap')
    separator = zap['args'].index('--')
    zap['args'] = ([a for a in zap['args'][:separator] if not a.startswith('--zap-api')]
                   + golden_zap['args'][golden_zap['args'].index('--'):])
    uploader = _container(manifest, 'uploader')
    position = next(i for i, a in enumerate(uploader['args']) if ':zap_api_spec:' in a)
    assert uploader['args'][position - 1] == '--report'
    del uploader['args'][position - 1:position + 1]
    assert manifest == GOLDEN


def test_the_uploader_sends_the_scanned_document_before_the_report():
    uploader = _container(_manifest(_url_job()), 'uploader')
    kinds = [a.split(':')[2] for a in uploader['args'] if a.count(':') >= 5]
    assert kinds == ['zap_html', 'zap_visited_urls', 'zap_api_spec', 'zap_report']


# -- admission -------------------------------------------------------------------------------------------------------

def _weakened(change):
    manifest = copy.deepcopy(_manifest(_repo_job()))
    change(manifest['spec']['template'])
    return _violations(manifest, CONFIG_MAP)


def _named(template, name):
    spec = template['spec']
    return next(c for c in spec['initContainers'] + spec['containers'] if c['name'] == name)


def _spec_volume(template):
    return next(v for v in template['spec']['volumes'] if v['name'] == 'dast-spec')


@pytest.mark.parametrize('change, expected', [
    # the ConfigMap in another container
    (lambda t: _named(t, 'uploader')['volumeMounts'].append(
        {'name': 'dast-spec', 'mountPath': '/var/run/secops-dast-spec', 'readOnly': True}),
     'uploader: the API document may only be mounted in scanner-zap'),
    # writable, or elsewhere
    (lambda t: next(m for m in _named(t, 'scanner-zap')['volumeMounts'] if m['name'] == 'dast-spec').pop('readOnly'),
     'must be mounted read-only'),
    (lambda t: next(m for m in _named(t, 'scanner-zap')['volumeMounts'] if m['name'] == 'dast-spec').update(
        mountPath='/zap/wrk/openapi.yaml'),
     'must be mounted read-only at /var/run/secops-dast-spec'),
    # another ConfigMap, or part of it
    (lambda t: _spec_volume(t)['configMap'].update(name='kube-root-ca.crt'), "attempt's API document ConfigMap"),
    (lambda t: _spec_volume(t)['configMap'].update(items=[{'key': 'openapi.yaml', 'path': 'x'}]),
     "attempt's API document ConfigMap"),
    # the ConfigMap under another volume name
    (lambda t: t['spec']['volumes'].append({'name': 'extra', 'configMap': {'name': CONFIG_MAP}}),
     'may only be the dast-spec volume'),
    # the seed container: another image, another mount, root, a variable from a reference
    (lambda t: _named(t, 'zap-home-seed').update(image='registry.example/other@sha256:' + 'c' * 64),
     'zap-home-seed: image is not the configured ZAP image'),
    (lambda t: _named(t, 'zap-home-seed')['volumeMounts'].append(
        {'name': 'workspace', 'mountPath': '/workspace'}), 'zap-home-seed: mounts only zap-home'),
    (lambda t: _named(t, 'zap-home-seed')['securityContext'].update(runAsUser=0),
     'zap-home-seed: must run as a non-root user'),
    (lambda t: _named(t, 'zap-home-seed').update(env=[{'name': 'X', 'valueFrom': {'configMapKeyRef': {
        'name': CONFIG_MAP, 'key': 'openapi.yaml'}}}]), 'zap-home-seed: no variable from a reference'),
    (lambda t: t['spec']['initContainers'].insert(1, copy.deepcopy(_named(t, 'zap-home-seed'))),
     'at most one zap-home-seed'),
])
def test_admission_refuses_each_weakening(change, expected):
    violations = _weakened(change)
    assert any(expected in v for v in violations), violations


def test_the_configmap_and_the_seed_in_a_repository_pod_are_refused():
    manifest = copy.deepcopy(_manifest(_repo_job()))
    manifest['spec']['template']['metadata']['labels'].pop('secops.io/kind')
    violations = _violations(manifest, CONFIG_MAP)
    assert any('in a DAST pod' in v for v in violations)
    assert any('zap-home-seed: runs only in a pod labelled' in v for v in violations)
