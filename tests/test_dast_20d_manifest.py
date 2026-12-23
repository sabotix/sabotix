"""DAST-20-D: the Kubernetes Job of a DAST scan with a scan login, built from the job's frozen snapshot.

Plan: internal plan DAST-20, section 3 ("How it reaches the job") and part D of section 9.

- without a login the Job is part B's golden manifest, byte for byte;
- with one: the attempt's Secret `secops-dast-login-<job>-<attempt>` as the volume `dast-login` (the whole Secret, mode
  0440), mounted read-only at /var/run/secrets/secops-dast-login in `scanner-zap` and nowhere else; run-scanner gets the
  directory and the check address as flags; no secret, no token and no variable from a reference anywhere;
- the frozen check address must be on the target's origin, the frozen login on the target's host, or nothing is built;
- admission (`_dast_violations` rule 4): exactly that one Secret is allowed in `scanner-zap`; any other Secret there, the
  login volume in another container, another shape or another Secret's name, the login Secret under another volume, and a
  login volume the dispatcher did not expect are refused; the uploader keeps its callback Secret only.
No cluster, no database, no network: the manifest is a pure function. Not run on a laptop: the VM runs it.
"""
import copy
import json

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests.test_dast_20b_job_manifest import GOLDEN, ZAP_IMAGE, _container, _job, _manifest

LOGIN = {'id': 5, 'name': 'shop-scan-client', 'host': 'app.example.com', 'kind': 'client_credentials'}
CHECK = 'https://app.example.com/api/me'
SECRET_NAME = 'secops-dast-login-41-2'


def _login_job(**snapshot):
    snapshot.setdefault('dast_login', dict(LOGIN))
    snapshot.setdefault('zap_auth_check_url', CHECK)
    return _job(**snapshot)


def _login_manifest(**snapshot):
    return _manifest(_login_job(**snapshot))


def _violations(manifest, secret=SECRET_NAME):
    return k8s.admission_violations(manifest, zap_image_ref=ZAP_IMAGE, dast_login_secret=secret)


def test_without_a_login_the_job_is_part_bs_golden_manifest():
    assert _manifest() == GOLDEN
    assert k8s.dast_login_plan(_job()) is None
    assert 'dast-login' not in json.dumps(_manifest())


def test_the_secret_name_is_per_attempt():
    assert k8s.dast_login_secret_name(41, 2) == SECRET_NAME
    assert k8s.dast_login_plan(_login_job()) == {'secret_name': SECRET_NAME, 'check_url': CHECK}


def test_the_login_secret_is_mounted_into_scanner_zap_only():
    manifest = _login_manifest()
    spec = manifest['spec']['template']['spec']
    volume = next(v for v in spec['volumes'] if v['name'] == k8s.DAST_LOGIN_VOLUME)
    assert volume == {'name': 'dast-login', 'secret': {'secretName': SECRET_NAME, 'defaultMode': 0o440}}
    zap = _container(manifest, 'scanner-zap')
    assert {'name': 'dast-login', 'mountPath': '/var/run/secrets/secops-dast-login', 'readOnly': True} in \
        zap['volumeMounts']
    for name in ('runner-tools', 'uploader'):
        assert 'dast-login' not in [m['name'] for m in _container(manifest, name).get('volumeMounts') or []]
    args = zap['args']
    separator = args.index('--')
    assert '--zap-login-dir=/var/run/secrets/secops-dast-login' in args[:separator]
    assert f'--zap-auth-check={CHECK}' in args[:separator]
    assert not any(a.startswith('--zap-login') or a.startswith('--zap-auth') for a in args[separator:])
    assert [e['name'] for e in zap['env']] == ['HOME', 'IS_CONTAINERIZED']
    assert not zap.get('envFrom')
    # The uploader still holds its callback Secret and nothing else.
    uploader_secrets = {m['name'] for m in _container(manifest, 'uploader')['volumeMounts']
                        if 'secret' in next(v for v in spec['volumes'] if v['name'] == m['name'])}
    assert uploader_secrets == {'callback-credential'}


def test_everything_else_is_the_golden_manifest():
    with_login = _login_manifest()
    spec = with_login['spec']['template']['spec']
    spec['volumes'] = [v for v in spec['volumes'] if v['name'] != k8s.DAST_LOGIN_VOLUME]
    zap = _container(with_login, 'scanner-zap')
    zap['volumeMounts'] = [m for m in zap['volumeMounts'] if m['name'] != k8s.DAST_LOGIN_VOLUME]
    zap['args'] = [a for a in zap['args'] if not a.startswith(('--zap-login-dir=', '--zap-auth-check='))]
    assert with_login == GOLDEN


def test_without_a_check_address_only_the_directory_flag():
    zap = _container(_login_manifest(zap_auth_check_url=None), 'scanner-zap')
    assert '--zap-login-dir=/var/run/secrets/secops-dast-login' in zap['args']
    assert not any(a.startswith('--zap-auth-check') for a in zap['args'])


@pytest.mark.parametrize('snapshot', [
    {'zap_auth_check_url': 'https://other.example.com/api/me'},
    {'zap_auth_check_url': 'https://app.example.com:8443/api/me'},
    {'zap_auth_check_url': 'http://app.example.com/api/me'},
    {'dast_login': dict(LOGIN, host='other.example.com')},
    {'dast_login': dict(LOGIN, id='5')},
    {'dast_login': 'shop-scan-client'},
])
def test_a_frozen_login_that_does_not_fit_the_target_builds_nothing(snapshot):
    with pytest.raises(ms.ManualScanConflict):
        _login_manifest(**snapshot)


def test_admission_passes_the_login_manifest_with_its_secret_and_only_with_it():
    manifest = _login_manifest()
    assert _violations(manifest) == []
    # The dispatcher did not expect a login: the volume is refused.
    assert any('DAST login Secret' in v for v in _violations(manifest, secret=None))
    # A login was expected but the manifest lacks it.
    assert any('has the dast-login volume' in v for v in _violations(_manifest()))


def _weakened(change):
    manifest = copy.deepcopy(_login_manifest())
    change(manifest['spec']['template'])
    return _violations(manifest)


def _zap_of(template):
    return next(c for c in template['spec']['initContainers'] if c['name'] == 'scanner-zap')


def _uploader_of(template):
    return next(c for c in template['spec']['containers'] if c['name'] == 'uploader')


def _login_volume(template):
    return next(v for v in template['spec']['volumes'] if v['name'] == 'dast-login')


@pytest.mark.parametrize('change, expected', [
    # another Secret in scanner-zap, even with the login
    (lambda t: _zap_of(t)['volumeMounts'].append({'name': 'callback-credential', 'mountPath': '/x', 'readOnly': True}),
     'no Secret may be mounted'),
    # the login in another container
    (lambda t: _uploader_of(t)['volumeMounts'].append(
        {'name': 'dast-login', 'mountPath': '/var/run/secrets/secops-dast-login', 'readOnly': True}),
     'uploader: the DAST login may only be mounted in scanner-zap'),
    # writable, or elsewhere
    (lambda t: next(m for m in _zap_of(t)['volumeMounts'] if m['name'] == 'dast-login').pop('readOnly'),
     'must be mounted read-only'),
    (lambda t: next(m for m in _zap_of(t)['volumeMounts'] if m['name'] == 'dast-login').update(mountPath='/tmp/x'),
     'must be mounted read-only at /var/run/secrets/secops-dast-login'),
    # another Secret's name, part of it only, or a wider mode
    (lambda t: _login_volume(t)['secret'].update(secretName='mscan-callback-41-2'), "attempt's DAST login Secret"),
    (lambda t: _login_volume(t)['secret'].update(items=[{'key': 'secret', 'path': 'secret'}]),
     "attempt's DAST login Secret"),
    (lambda t: _login_volume(t)['secret'].update(defaultMode=0o644), 'defaultMode 0440 or narrower'),
    # the login Secret under another volume name
    (lambda t: t['spec']['volumes'].append({'name': 'extra', 'secret': {'secretName': SECRET_NAME,
                                                                         'defaultMode': 0o440}}),
     'may only be the dast-login volume'),
    # a variable from the Secret
    (lambda t: _zap_of(t)['env'].append({'name': 'TOKEN', 'valueFrom': {'secretKeyRef': {'name': SECRET_NAME,
                                                                                          'key': 'secret'}}}),
     'not env vars'),
])
def test_admission_refuses_each_weakening(change, expected):
    violations = _weakened(change)
    assert any(expected in v for v in violations), violations


def test_a_login_volume_in_a_repository_pod_is_refused():
    manifest = copy.deepcopy(_login_manifest())
    manifest['spec']['template']['metadata']['labels'].pop('secops.io/kind')
    assert any('in a DAST pod' in v for v in _violations(manifest))
