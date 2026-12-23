"""INT-08 part 4: the scan runner and the intel feed's OCI registry front (plan section 8.2).

- K7 a: Trivy's registry login is a `kubernetes.io/dockerconfigjson` Secret mounted as a file into the filesystem Trivy
  container only, with `DOCKER_CONFIG` as a plain value. No `secretKeyRef`, no argument; admission allows exactly that
  one Secret volume on exactly that container.
- K10 a: `MANUAL_SCAN_TRIVY_TIMEOUT` becomes `--timeout` only while it is set.
- The `registry_front` readiness row asks the front for a token with the application's own feed key (200, 402, 401,
  no answer), only when the runner image or Trivy's mirror is on the front, caches the raw answer, and never shows
  the key.
- With the feed off and no Secret, the Job is byte for byte what it was.
"""
import base64
import logging
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import intel_feed_client
from services import registry_front_service as front
from services import setting_registry as registry
from tests.intel_feed_http_support import FeedServer, free_port
from tests.test_air_04_semgrep_local_rules import _DIGEST, _Service, _Task, _Unavailable

KEY = 'sfk_int08-throwaway-key.AbC~+/='
SECRET = 'feed-registry'
FEED_ON = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.com/v1/',
           'INTEL_FEED_LICENCE_KEY': KEY}
FRONT_IMAGE = f'feed.example.com/secops-center/scan-runner@{_DIGEST}'
OTHER_IMAGE = f'registry.example/scan-runner@{_DIGEST}'
FRONT_TRIVY = 'feed.example.com/aquasecurity/trivy-db'
OTHER_TRIVY = 'mirror.example.com/aquasecurity/trivy-db'
TRIVY = _Task(1, 'Trivy', ['trivy_report'])
SEMGREP = _Task(2, 'Semgrep', ['semgrep_report'])
IMAGE = _Task(3, 'Trivy Image', ['trivy_image_report'])
IMAGE.scope_paths = ['registry.other.example/team/app@sha256:' + 'c' * 64]
LOGIN = {'trivy_db_repository': FRONT_TRIVY, 'feed_credential_secret': SECRET, 'scanner_db_volume': '',
         'semgrep_ruleset': ms.SEMGREP_BUNDLED_RULES_PATH, 'semgrep_rulesets': [ms.SEMGREP_BUNDLED_RULES_PATH]}


def _settings(feed=True, **values):
    merged = dict(FEED_ON if feed else {}, MANUAL_SCAN_AGENT_IMAGE=OTHER_IMAGE)
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _job(snapshot):
    return SimpleNamespace(
        id=7, attempt=1, config_snapshot=snapshot, scope_snapshot={}, k8s_namespace='scan-runner', deadline_at=None,
        scm_uri='https://gitlab.example/g/p.git', ref='main', commit_sha='a' * 40, scm_project_path='g/p',
        environment_id=3)


def _manifest(snapshot, tasks, **values):
    return k8s.build_job_manifest(_job(snapshot), tasks, callback_base_url='https://secops.example',
                                  callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                                  service_account='scan-runner', settings=_settings(**values))


def _containers(manifest):
    pod = manifest['spec']['template']['spec']
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _volumes(manifest):
    return manifest['spec']['template']['spec']['volumes']


# -- the Job: one Secret volume, one container ---------------------------------------------------------------------------

def test_the_filesystem_trivy_container_gets_the_docker_config_file_and_nothing_else_does():
    manifest = _manifest(dict(LOGIN), [TRIVY, SEMGREP], MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
    containers = _containers(manifest)
    trivy = containers['scanner-trivy']
    assert trivy['env'] == [{'name': 'HOME', 'value': '/tmp'}, {'name': 'DOCKER_CONFIG', 'value': '/etc/feed-registry'}]
    assert trivy['volumeMounts'][-1] == {'name': 'feed-registry', 'mountPath': '/etc/feed-registry', 'readOnly': True}
    assert [v for v in _volumes(manifest) if v['name'] == 'feed-registry'] == [
        {'name': 'feed-registry', 'secret': {'secretName': SECRET,
                                             'items': [{'key': '.dockerconfigjson', 'path': 'config.json'}],
                                             'defaultMode': 0o440}}]
    for name in ('checkout', 'scanner-semgrep', 'uploader'):
        assert all(e['name'] != 'DOCKER_CONFIG' and 'valueFrom' not in e for e in containers[name]['env']), name
        assert all(m['name'] != 'feed-registry' for m in containers[name]['volumeMounts']), name
    # No credential in any argument, and no environment variable names a Secret.
    for container in containers.values():
        assert SECRET not in ' '.join(container['args'])
        assert all('valueFrom' not in e for e in container['env'])
    assert k8s.admission_violations(manifest, feed_credential_secret=SECRET) == []


def test_the_image_scan_never_gets_the_login_and_its_refusal_stays():
    with pytest.raises(ms.ManualScanConflict, match='authenticated mirror'):
        _manifest(LOGIN, [IMAGE], MANUAL_SCAN_SCANNERS='Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
    manifest = _manifest(dict(LOGIN, scanner_db_volume='pvc/db'), [IMAGE], MANUAL_SCAN_SCANNERS='Trivy Image',
                         MANUAL_SCAN_IMAGE_SCAN_ENABLED='true', MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/db')
    image = _containers(manifest)['scanner-trivy-image']
    assert image['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    assert all(v['name'] != 'feed-registry' for v in _volumes(manifest))


def test_the_login_is_frozen_only_for_a_mirror_on_the_feeds_own_host_while_the_feed_is_on():
    from services import manual_scan_scm_service as scm
    on = scm.build_config_snapshot(_settings(MANUAL_SCAN_TRIVY_DB_REPOSITORY=FRONT_TRIVY,
                                             MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET), ['Trivy'])
    assert on['feed_credential_secret'] == SECRET
    for settings in (_settings(MANUAL_SCAN_TRIVY_DB_REPOSITORY=OTHER_TRIVY, MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET),
                     _settings(MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET),
                     _settings(feed=False, MANUAL_SCAN_TRIVY_DB_REPOSITORY=FRONT_TRIVY,
                               MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET)):
        assert scm.build_config_snapshot(settings, ['Trivy'])['feed_credential_secret'] == ''


def test_with_the_feed_off_and_no_secret_the_job_is_byte_for_byte_what_it_was():
    """Golden: the Trivy container and the Pod volumes as they were before INT-08 part 4."""
    tasks = [TRIVY, SEMGREP]
    snapshot = {'trivy_db_repository': OTHER_TRIVY, 'scanner_db_volume': '', 'semgrep_ruleset': 'p/default',
                'semgrep_rulesets': ['p/default']}
    # PROD-02-F2-4: the frozen p/default runs only on an installation that turned the Registry rules on
    registry_on = {'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED': 'true'}
    before = _manifest(snapshot, tasks, feed=False, **registry_on)
    after = _manifest(dict(snapshot, feed_mode=False, feed_credential_secret='', trivy_timeout=''), tasks,
                      feed=False, MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET, **registry_on)
    assert after == before
    trivy = _containers(before)['scanner-trivy']
    assert trivy['args'][trivy['args'].index('--') + 1:] == [
        'fs', '--format', 'json', '--output', '/workspace/.reports/trivy--trivy-report.json', '--scanners', 'vuln',
        '--no-progress', '--list-all-pkgs', '--skip-dirs', '/workspace/.reports',
        '--skip-dirs', '**/tests', '--skip-dirs', '**/test', '--skip-dirs', '**/*.Tests',
        '--cache-dir', '/tmp/trivy-cache',
        '--db-repository', OTHER_TRIVY, '--java-db-repository', 'mirror.example.com/aquasecurity/trivy-java-db:1',
        *k8s.TRIVY_ALWAYS_FLAGS,
        '/workspace/src']
    assert trivy['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    assert trivy['volumeMounts'] == [dict(k8s.WORKSPACE_MOUNT), dict(k8s.TMP_MOUNT)]
    assert [v['name'] for v in _volumes(before)] == ['workspace', 'tmp', 'clone-credential', 'callback-credential']
    assert k8s.admission_violations(before) == []


# -- admission ------------------------------------------------------------------------------------------------------------

def _broken(mutate):
    manifest = _manifest(dict(LOGIN), [TRIVY, SEMGREP], MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
    mutate(manifest)
    return k8s.admission_violations(manifest, feed_credential_secret=SECRET)


def _feed_volume(manifest):
    return next(v for v in _volumes(manifest) if v['name'] == 'feed-registry')


def test_a_secret_key_ref_is_still_refused_even_for_the_feed_secret():
    violations = _broken(lambda m: _containers(m)['scanner-trivy']['env'].append(
        {'name': 'TRIVY_PASSWORD', 'valueFrom': {'secretKeyRef': {'name': SECRET, 'key': 'password'}}}))
    assert 'scanner-trivy: secrets must be mounted as files, not env vars' in violations
    assert not hasattr(k8s, 'FEED_CREDENTIAL_ENV') and not hasattr(k8s, 'feed_credential_env')


@pytest.mark.parametrize('mutate, expected', [
    (lambda m: _containers(m)['scanner-trivy']['volumeMounts'][-1].pop('readOnly'),
     'scanner-trivy: volume feed-registry must be mounted read-only'),
    (lambda m: _feed_volume(m)['secret'].update(defaultMode=0o644),
     'volume feed-registry: a Secret volume must set defaultMode 0440 or narrower'),
    (lambda m: _feed_volume(m)['secret'].pop('defaultMode'),
     'volume feed-registry: a Secret volume must set defaultMode 0440 or narrower'),
    (lambda m: _feed_volume(m)['secret']['items'][0].update(mode=0o600),
     'volume feed-registry: a Secret volume must set defaultMode 0440 or narrower'),
    (lambda m: _feed_volume(m)['secret'].pop('items'),
     'volume feed-registry: must project only .dockerconfigjson as config.json'),
    (lambda m: _feed_volume(m)['secret'].update(secretName='another-secret'),
     'volume feed-registry: must be the Secret the scan froze for the feed login'),
    (lambda m: _containers(m)['scanner-semgrep']['volumeMounts'].append(dict(k8s.FEED_REGISTRY_MOUNT)),
     'scanner-semgrep: the feed login may only be mounted in scanner-trivy'),
    (lambda m: _containers(m)['scanner-trivy']['volumeMounts'][-1].update(mountPath='/tmp/.docker'),
     'scanner-trivy: the feed login must be mounted read-only at /etc/feed-registry'),
    (lambda m: _volumes(m).append({'name': 'other', 'secret': {'secretName': SECRET, 'defaultMode': 0o400}}),
     'volume other: the feed login Secret may only be the feed-registry volume'),
])
def test_admission_allows_exactly_one_feed_volume_on_exactly_one_container(mutate, expected):
    assert expected in _broken(mutate)


def test_admission_refuses_the_feed_volume_when_the_job_froze_no_secret():
    manifest = _manifest(dict(LOGIN), [TRIVY, SEMGREP], MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
    assert 'volume feed-registry: must be the Secret the scan froze for the feed login' in \
        k8s.admission_violations(manifest)


def test_the_existing_credential_volumes_still_pass_the_tightened_secret_rules():
    manifest = _manifest({}, [TRIVY], feed=False)
    assert k8s.admission_violations(manifest) == []
    assert {v['name']: v['secret']['defaultMode'] for v in _volumes(manifest) if 'secret' in v} == {
        'clone-credential': 0o400, 'callback-credential': 0o400}


# -- --timeout (K10 a) -------------------------------------------------------------------------------------------------------

def _argv(scanner, snapshot):
    scope = [f'reg/app@sha256:{"c" * 64}'] if scanner == 'Trivy Image' else []
    return k8s.scanner_argv(scanner, report_path='/reports/r.json', scope_paths=scope, job=_job(snapshot))


def test_trivy_gets_a_timeout_only_while_the_setting_is_set():
    for scanner in ('Trivy', 'Trivy Image'):
        assert '--timeout' not in _argv(scanner, {'trivy_timeout': ''})
        assert '--timeout' not in _argv(scanner, {})
        argv = _argv(scanner, {'trivy_timeout': '15m'})
        assert argv[argv.index('--timeout') + 1] == '15m'
    assert '--timeout' not in _argv('Semgrep', {'trivy_timeout': '15m'})
    with pytest.raises(ms.ManualScanConflict, match='MANUAL_SCAN_TRIVY_TIMEOUT'):
        _argv('Trivy', {'trivy_timeout': '15m; rm -rf /'})


def test_the_timeout_setting_is_a_validated_duration_frozen_with_the_job():
    spec = registry.spec_for('MANUAL_SCAN_TRIVY_TIMEOUT')
    assert spec.type == 'duration' and spec.default == '' and spec.group == registry.RUNNER_PAGE
    assert spec.edit_role == registry.ADMIN and spec.effect == 'next_job'
    for good in ('', '15m', '1h', '1h30m', '90s', '24h'):
        assert registry.parse(spec, good) == good
    for bad in ('5', '15', '0m', '59s', '25h', '15 m', '1d', '-5m', '15m;x'):
        with pytest.raises(registry.SettingValueError):
            registry.parse(spec, bad)
    assert _settings(MANUAL_SCAN_TRIVY_TIMEOUT='15m').trivy_timeout == '15m'
    assert _settings(MANUAL_SCAN_TRIVY_TIMEOUT='forever').trivy_timeout == ''     # an environment value, refused
    from services import manual_scan_scm_service as scm
    assert scm.build_config_snapshot(_settings(MANUAL_SCAN_TRIVY_TIMEOUT='20m'), ['Trivy'])['trivy_timeout'] == '20m'
    # Review F2: nothing set, no key (a feed-off snapshot has exactly the keys it had on the train).
    assert 'trivy_timeout' not in scm.build_config_snapshot(_settings(), ['Trivy'])


# -- the feed client's token request ---------------------------------------------------------------------------------------

def test_the_token_request_is_basic_on_the_front_host_and_the_key_stays_out_of_every_text(caplog):
    caplog.set_level(logging.DEBUG)
    with FeedServer(key=None) as server:
        server.answer(None, 200, body=b'{"token": "t", "access_token": "t", "expires_in": 300}')
        with intel_feed_client.FeedHttpClient(server.url, KEY, version='1.0') as client:
            assert client.registry_token('secops-center/scan-runner') is None
            assert KEY not in repr(client.__dict__)
        seen = server.seen[-1]
    assert seen.target == (f'/v2/token?service=127.0.0.1%3A{server.port}'
                           f'&scope=repository%3Asecops-center%2Fscan-runner%3Apull')
    assert seen.headers['authorization'] == 'Basic ' + base64.b64encode(f'licence:{KEY}'.encode()).decode()
    assert KEY not in caplog.text


@pytest.mark.parametrize('status, body, reason', [
    (402, b'{"status": "inactive", "reason": "unpaid", "since": "2026-09-01"}', intel_feed_client.LICENCE),
    (401, b'{"errors": [{"code": "UNAUTHORIZED"}]}', intel_feed_client.KEY),
    (302, b'', intel_feed_client.HTTP),
    (500, b'', intel_feed_client.HTTP),
])
def test_the_token_request_says_why_it_got_no_token(status, body, reason):
    with FeedServer(key=None) as server:
        server.answer(None, status, body=body, headers={'Location': 'https://elsewhere.example/'} if status == 302
                      else {'Content-Type': 'application/json'})
        with intel_feed_client.FeedHttpClient(server.url, KEY, version='1.0') as client:
            with pytest.raises(intel_feed_client.FeedHttpError) as refused:
                client.registry_token('secops-center/scan-runner')
        assert len(server.seen) == 1                      # one attempt, and a redirect is not followed
    assert refused.value.reason == reason and refused.value.status == status
    if status == 402:
        assert refused.value.verdict == {'reason': 'unpaid', 'since': '2026-09-01'}
    assert KEY not in refused.value.user_message()


def test_an_unreachable_front_is_a_network_answer_with_a_reference(caplog):
    url = f'http://127.0.0.1:{free_port()}/v1/'
    with intel_feed_client.FeedHttpClient(url, KEY, version='1.0') as client:
        with pytest.raises(intel_feed_client.FeedHttpError) as refused:
            client.registry_token('aquasecurity/trivy-db')
    assert refused.value.reason == intel_feed_client.NETWORK and refused.value.params['reference']
    assert KEY not in caplog.text


# -- readiness: the registry_front row ----------------------------------------------------------------------------------

class _Cache:
    def __init__(self):
        self.values, self.sets = {}, []

    def get(self, key):
        return self.values.get(key)

    def set(self, key, value, timeout=None):
        self.sets.append((key, timeout))
        self.values[key] = value


def _readiness(**values):
    from services.scan_readiness_service import check_readiness
    return check_readiness(None, settings=_settings(**values), client=_Unavailable())


def _front_row(**values):
    return next((row for row in _readiness(**values)['checks'] if row['key'] == 'registry_front'), None)


@pytest.fixture
def served(monkeypatch):
    """A front on 127.0.0.1 with the feed address on it; yields (server, settings that put the runner image there)."""
    cache = _Cache()
    monkeypatch.setattr(front, '_cache', lambda: cache)
    with FeedServer(key=None) as server:
        host = f'127.0.0.1:{server.port}'
        values = {'INTEL_FEED_URL': server.url, 'MANUAL_SCAN_AGENT_IMAGE': f'{host}/secops-center/scan-runner@{_DIGEST}',
                  'MANUAL_SCAN_SCANNERS': 'Semgrep'}
        yield server, values, cache


def test_the_row_is_ready_on_a_token_and_cached_raw(served):
    server, values, cache = served
    server.answer(None, 200, times=None, body=b'{"token": "t"}')
    row = _front_row(**values)
    assert row['status'] == 'ready' and f'127.0.0.1:{server.port}' in row['detail']
    assert 'is not checked' in row['detail']                         # the Secret in the runner namespace
    assert _front_row(**values)['status'] == 'ready'
    assert len(server.seen) == 1                                      # the second page view read the cache
    assert cache.sets == [(f'registry_front:token:127.0.0.1:{server.port}', front.TOKEN_CACHE_SECONDS)]
    assert list(cache.values.values()) == [{'outcome': 'ok', 'status': 200, 'since': None, 'reference': None}]
    assert server.seen[0].target.endswith('scope=repository%3Asecops-center%2Fscan-runner%3Apull')


def test_a_402_warns_and_never_blocks(served):
    server, values, _ = served
    server.licence_inactive(times=None)
    readiness = _readiness(**values)
    row = next(row for row in readiness['checks'] if row['key'] == 'registry_front')
    assert row['status'] == 'warning' and 'not active since 2026-09-01' in row['detail']
    assert 'already on the nodes' in row['detail'] and 'rotate' in row['remediation']
    assert 'registry_front' in readiness['warnings']
    assert all(r['status'] != 'blocked' for r in readiness['checks'] if r['key'] == 'registry_front')


def test_a_401_and_an_unreachable_front_warn(served, monkeypatch):
    server, values, _ = served
    server.answer(None, 401, times=None)
    row = _front_row(**values)
    assert row['status'] == 'warning' and 'HTTP 401' in row['detail']
    assert 'docs/feed-registry-setup.md' in row['remediation']
    unreachable = dict(values, INTEL_FEED_URL=f'http://127.0.0.1:{free_port()}/v1/')
    unreachable['MANUAL_SCAN_AGENT_IMAGE'] = unreachable['INTEL_FEED_URL'].split('/')[2] + \
        f'/secops-center/scan-runner@{_DIGEST}'
    row = _front_row(**unreachable)
    assert row['status'] == 'warning' and 'could not be reached (reference ' in row['detail']


def test_the_row_appears_only_for_references_on_the_front(served):
    server, values, _ = served
    server.answer(None, 200, times=None)
    assert _front_row(**dict(values, MANUAL_SCAN_AGENT_IMAGE=OTHER_IMAGE)) is None
    # Trivy's mirror alone puts the row there, unless an offline volume replaces the download.
    host = values['MANUAL_SCAN_AGENT_IMAGE'].split('/')[0]
    trivy = dict(values, MANUAL_SCAN_AGENT_IMAGE=OTHER_IMAGE, MANUAL_SCAN_SCANNERS='Trivy',
                 MANUAL_SCAN_TRIVY_DB_REPOSITORY=f'{host}/aquasecurity/trivy-db')
    row = _front_row(**trivy)
    assert row is not None and "Trivy's databases come from" in row['detail']
    assert server.seen[-1].target.endswith('scope=repository%3Aaquasecurity%2Ftrivy-db%3Apull')
    assert _front_row(**dict(trivy, MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/db', MANUAL_SCAN_SCANNERS='Trivy')) is None
    # No usable feed address: no front at all.
    assert _front_row(**dict(values, INTEL_FEED_URL='')) is None


def test_trivy_from_the_front_recommends_a_timeout_and_names_a_missing_login(served):
    server, values, _ = served
    server.answer(None, 200, times=None)
    host = values['MANUAL_SCAN_AGENT_IMAGE'].split('/')[0]
    trivy = dict(values, MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_TRIVY_DB_REPOSITORY=f'{host}/aquasecurity/trivy-db')
    row = _front_row(**trivy)
    assert row['status'] == 'warning'
    assert 'MANUAL_SCAN_TRIVY_TIMEOUT to 15m' in row['remediation']
    assert 'MANUAL_SCAN_FEED_CREDENTIAL_SECRET' in row['remediation']
    ready = _front_row(**dict(trivy, MANUAL_SCAN_TRIVY_TIMEOUT='15m', MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET))
    assert ready['status'] == 'ready' and ready.get('remediation') is None


def test_with_the_feed_off_the_front_is_not_asked(served):
    server, values, _ = served
    row = _front_row(**dict(values, INTEL_FEED_ENABLED='false'))
    assert row['status'] == 'warning' and 'does not check' in row['detail']
    assert server.seen == []


def test_the_key_is_in_no_row_cache_or_log(served, caplog):
    caplog.set_level(logging.DEBUG)
    server, values, cache = served
    server.licence_inactive(times=None)
    readiness = _readiness(**values)
    assert KEY not in repr(readiness) and KEY not in repr(cache.values) and KEY not in caplog.text


def test_a_probe_that_breaks_leaves_a_warning_and_the_page_open(served, monkeypatch):
    _, values, _ = served

    def broken(*args, **kwargs):
        raise RuntimeError(f'boom {KEY}')
    monkeypatch.setattr(front, 'token_probe', broken)
    row = _front_row(**values)
    assert row['status'] == 'warning' and KEY not in row['detail']


# -- references ----------------------------------------------------------------------------------------------------------

def test_reference_hosts_and_repositories():
    assert front.reference_host('feed.example.com/aquasecurity/trivy-db') == 'feed.example.com'
    assert front.reference_host('127.0.0.1:5000/a/b') == '127.0.0.1:5000'
    assert front.reference_host('localhost/a') == 'localhost'
    assert front.reference_host('secops-center/scan-runner:1.0.0') == 'docker.io'
    assert front.reference_host('') == ''
    assert front.reference_repository(FRONT_IMAGE) == 'secops-center/scan-runner'
    assert front.reference_repository('feed.example.com/aquasecurity/trivy-db:2') == 'aquasecurity/trivy-db'
    assert front.reference_repository('secops-center/scan-runner:1.0.0') == 'secops-center/scan-runner'
    assert front.on_front(FRONT_IMAGE, 'feed.example.com') and not front.on_front(OTHER_IMAGE, 'feed.example.com')
    assert not front.on_front(FRONT_IMAGE, None)
    assert front.front_host(_Service(FEED_ON)) == 'feed.example.com'
    assert front.front_host(_Service({'INTEL_FEED_URL': 'ftp://feed.example.com/'})) is None


# -- diagnostics ----------------------------------------------------------------------------------------------------------

def test_trivy_registry_refusals_get_a_fixed_sentence():
    from services import scan_diagnostics_service as diag
    paid = diag.trivy_registry_refusal(
        'Trivy', 1, 'FATAL init error: GET https://feed.example.com/v2/token: unexpected status code 402 Payment '
                    'Required: DENIED: licence inactive since 2026-09-01')
    assert 'HTTP 402' in paid.user_message() and 'feed licence is not active' in paid.user_message()
    login = diag.trivy_registry_refusal('Trivy Image', 1, 'UNAUTHORIZED: authentication required')
    assert 'HTTP 401' in login.user_message() and 'MANUAL_SCAN_FEED_CREDENTIAL_SECRET' in login.user_message()
    assert diag.trivy_registry_refusal('Trivy', 1, 'open /tmp/x: permission denied at line 402') is None
    assert diag.trivy_registry_refusal('Semgrep', 1, 'status code 402') is None
    assert diag.trivy_registry_refusal('Trivy', 0, 'status code 402') is None
    job = SimpleNamespace(config_snapshot={})
    task = SimpleNamespace(scanner='Trivy', image=OTHER_IMAGE, image_digest=None)
    errors = diag.scanner_failure_errors(job, task, 1, output='unexpected status code 402 Payment Required')
    assert any('HTTP 402' in error.user_message() for error in errors)


def test_an_image_pull_failure_names_the_feed_licence():
    from services import scan_diagnostics_service as diag
    failure = diag.ContainerFailure('checkout', reason='ImagePullBackOff', waiting=True)
    (sentence,) = failure.sentences(SimpleNamespace(config_snapshot={}, tasks=[]))
    assert 'feed licence is active' in sentence.user_message()
