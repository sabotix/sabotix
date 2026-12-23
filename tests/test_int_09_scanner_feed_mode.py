"""INT-09 part 6: what the scan runner may read while the intel feed is on.

With the feed on (`intel_feed_client.feed_enabled`: the switch, the address and the key) the runner takes its third-party
data from the feed or from the installation's own volumes, and a gate refuses what would leave the feed with a fixed,
translated sentence:

* OSV-Scanner needs the offline database volume (readiness `blocked`, queueing and dispatch refused);
* Semgrep defaults to the bundled open rules, and a Registry pack takes an administrator's explicit choice (K3 = 1);
* Dependency-Check needs the scanner database volume and the installation's own Maven registry profile (INT-09 part 9,
  K1 = a2 and K7; until part 9 it was refused outright, K5 = 1), and runs offline whenever the volume is set;
* Trivy keeps reading ghcr.io (K2 = 1), says so, and logs in to the feed's registry front with a Secret the
  installation names (INT-08 part 4: a mounted docker config), never to ghcr.io or another mirror; only the
  filesystem scan gets the login (the image scan pulls from any registry, so it is refused while the database comes
  only from the authenticated front).

With the feed off nothing changes: the Job arguments are byte for byte what they were.
"""
import copy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import outbound_registry as outbound
from tests.manual_scan_test_utils import ManualScanTestBase
from tests.test_air_04_semgrep_local_rules import _DIGEST, _Service, _Task, _Unavailable

BUNDLED = ms.SEMGREP_BUNDLED_RULES_PATH
LOCAL = ms.SEMGREP_LOCAL_RULES_PATH

FEED_ON = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.com/v1/',
           'INTEL_FEED_LICENCE_KEY': 'sfk_throwaway-test-key'}
#: Manual scan 07-2: a Dependency-Check Job brings the build sandbox, which runs its own pinned image.
BUILD_IMAGE = 'registry.example/scan-build-sandbox@sha256:' + 'c' * 64
RUNNER = {'MANUAL_SCAN_AGENT_IMAGE': f'registry.example/scan-runner@{_DIGEST}', 'MANUAL_SCAN_BUILD_IMAGE': BUILD_IMAGE}
#: The installation's own Maven registry profile, as a job freezes it (manual scan 07-2: `build_registry`).
CORP_MAVEN = {'id': 8, 'name': 'corp-maven', 'base_url': 'https://nexus.corp.example/repository/maven-public/',
              'auth_type': 'none', 'auth_header': None, 'username': None, 'secret_setting_key': None,
              'verify_tls': True}


@pytest.fixture(autouse=True)
def _registry_front_answers_without_a_request(monkeypatch):
    """INT-08 part 4: readiness asks the feed's registry front for a token when Trivy's mirror is on it (MIRROR is);
    these tests are not about that row, so the probe answers 200 without a request."""
    from services import registry_front_service
    monkeypatch.setattr(registry_front_service, 'token_probe',
                        lambda repository, settings=None: {'outcome': registry_front_service.OK, 'status': 200,
                                                           'since': None, 'reference': None})


#: PROD-02-F2-4: these tests are about what the intel feed changes for an installation that has the Semgrep Registry rules
#: on (the pre-0.8.15 behaviour). With the switch off the Registry is never contacted, feed or not
#: (tests/test_prod_02_f2_4_semgrep_default.py).
REGISTRY_ON = {'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED': 'true'}


def _settings(feed=True, **values):
    merged = dict(FEED_ON if feed else {}, **REGISTRY_ON)
    merged.update(values)
    return ms.ManualScanSettings(service=_Service(merged))


def _job(snapshot):
    return SimpleNamespace(
        id=7, attempt=1, config_snapshot=snapshot, scope_snapshot={}, k8s_namespace='scan-runner', deadline_at=None,
        scm_uri='https://gitlab.example/g/p.git', ref='main', commit_sha='a' * 40, scm_project_path='g/p',
        environment_id=3)


def _manifest(snapshot, tasks, **values):
    values = dict(RUNNER, **values)
    return k8s.build_job_manifest(_job(snapshot), tasks, callback_base_url='https://secops.example',
                                  callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                                  service_account='scan-runner', settings=_settings(**values))


def _containers(manifest):
    pod = manifest['spec']['template']['spec']
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _row(settings, key='scanner_db'):
    from services.scan_readiness_service import check_readiness
    rows = check_readiness(None, settings=settings, client=_Unavailable())['checks']
    return next((row for row in rows if row['key'] == key), None)


# -- feed mode, as the runner settings read it ----------------------------------------------------------------------------

def test_feed_mode_is_the_feed_clients_own_definition():
    assert _settings().feed_mode is True
    assert _settings(feed=False).feed_mode is False
    # The switch, the address and the key: any one missing and the feed is not on.
    for missing in FEED_ON:
        assert _settings(**{missing: ''}).feed_mode is False, missing
    assert _settings(INTEL_FEED_ENABLED='false').feed_mode is False


def test_unreadable_settings_read_as_feed_mode_so_nothing_leaves():
    class Broken:
        def get(self, key, default=None):
            raise RuntimeError('settings unavailable')
    assert ms.ManualScanSettings(service=Broken()).feed_mode is True


# -- OSV-Scanner: the offline volume is mandatory ---------------------------------------------------------------------------

def test_osv_scanner_without_the_volume_is_refused_while_the_feed_is_on():
    with pytest.raises(ms.ManualScanConflict, match='no offline database volume is set') as refused:
        ms.assert_scanner_data_allowed(_settings(), ['Trivy', 'OSV-Scanner'])
    assert refused.value.user_message()          # a sentence, not an exception's text
    ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db'), ['OSV-Scanner'])
    # Nothing else needs the volume (Semgrep with the frozen feed default; with no frozen rule set the Job would
    # pass the live setting's raw p/default, which the gate now judges as such).
    ms.assert_scanner_data_allowed(_settings(), ['Trivy', 'Semgrep'], {'semgrep_ruleset': BUNDLED})
    ms.assert_scanner_data_allowed(_settings(feed=False), ['OSV-Scanner'])   # the feed off: unchanged


def test_the_job_is_not_built_for_osv_scanner_without_its_frozen_volume():
    task = [_Task(1, 'OSV-Scanner', ['osv_report'])]
    with pytest.raises(ms.ManualScanConflict, match='offline database volume'):
        _manifest({}, task)
    # The job's frozen volume decides, not the live setting: an empty snapshot is refused even with the setting set.
    with pytest.raises(ms.ManualScanConflict, match='offline database volume'):
        _manifest({'scanner_db_volume': ''}, task, MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
    manifest = _manifest({'scanner_db_volume': 'pvc/scanner-db'}, task)
    assert '--offline' in _containers(manifest)['scanner-osv']['args']
    assert k8s.admission_violations(manifest) == []
    _manifest({}, task, INTEL_FEED_ENABLED='false')                           # feed off: queued as before


def test_readiness_blocks_osv_scanner_without_the_volume_only_in_feed_mode():
    blocked = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner'))
    assert blocked['status'] == 'blocked'
    assert 'osv.dev' in blocked['detail'] and 'MANUAL_SCAN_SCANNER_DB_VOLUME' in blocked['remediation']
    ready = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner', MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db'))
    assert ready['status'] == 'ready'
    off = _row(_settings(feed=False, MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner'))
    assert off['status'] == 'ready' and 'ghcr.io' in off['detail']
    # Trivy alone needs no volume: only OSV-Scanner is held to it.
    assert _row(_settings(MANUAL_SCAN_SCANNERS='Trivy'))['status'] == 'ready'


# -- Semgrep: the bundled rules by default, the Registry only by choice ------------------------------------------------------

def test_the_default_rule_set_is_the_bundled_open_rules_while_the_feed_is_on():
    settings = _settings()
    assert settings.semgrep_rulesets == (BUNDLED,)
    assert settings.semgrep_registry_allowed is False
    options = ms.semgrep_ruleset_options(settings)
    assert [option['value'] for option in options] == [BUNDLED]
    assert ms.normalize_semgrep_rulesets(None, settings) == (BUNDLED,)


def test_a_registry_pack_is_refused_for_a_scan_while_the_feed_is_on_and_nobody_chose_one():
    settings = _settings()
    for pack in ('p/default', 'r/python.lang.security', 'https://semgrep.dev/c/p/default'):
        with pytest.raises(ms.ManualScanConflict, match='refused while the intel feed is on') as refused:
            ms.normalize_semgrep_rulesets([pack], settings)
        assert pack in refused.value.user_message()
    # PROD-02-F2-4 (owner decision, rush review): an own rules host is not a pack, so the feed does not refuse it; a
    # URL nobody configured is still not offered for this instance.
    with pytest.raises(ms.ManualScanConflict, match='not allowed for this instance'):
        ms.normalize_semgrep_rulesets(['https://rules.example/r.yml'], settings)
    # The same pack is fine with the feed off.
    assert ms.normalize_semgrep_rulesets(['p/default'], _settings(feed=False)) == ('p/default',)


def test_a_registry_pack_the_administrator_wrote_is_an_explicit_choice():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET='p/default,p/secrets')
    assert settings.semgrep_registry_allowed is True
    assert settings.semgrep_rulesets == ('p/default', 'p/secrets')
    assert 'p/security-audit' in [option['value'] for option in ms.semgrep_ruleset_options(settings)]
    assert ms.normalize_semgrep_rulesets(['p/security-audit'], settings) == ('p/security-audit',)
    # Readiness warns that the scan leaves the feed, and why.
    row = _row(_settings(MANUAL_SCAN_SCANNERS='Semgrep', MANUAL_SCAN_SEMGREP_RULESET='p/default'), 'semgrep_rules')
    assert row['status'] == 'warning'
    assert 'outside the feed' in row['detail'] and 'Semgrep Rules License' in row['detail']


def test_a_rule_set_without_a_registry_pack_keeps_the_feed_default_nature():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULESET=BUNDLED)
    assert settings.semgrep_rulesets == (BUNDLED,)
    assert settings.semgrep_registry_allowed is False


def test_the_volume_still_wins_and_the_registry_stays_refused_with_local_rules():
    settings = _settings(MANUAL_SCAN_SEMGREP_RULES_VOLUME='configmap/rules')
    assert settings.semgrep_rulesets == (LOCAL, BUNDLED)
    with pytest.raises(ms.ManualScanConflict, match='local rules only'):
        ms.normalize_semgrep_rulesets(['p/default'], settings)


def test_the_feed_default_semgrep_job_contacts_nothing():
    from services import manual_scan_scm_service as scm
    snapshot = scm.build_config_snapshot(_settings(), ['Semgrep'])
    assert snapshot['semgrep_rulesets'] == [BUNDLED] and snapshot['semgrep_ruleset'] == BUNDLED
    argv = k8s.scanner_argv('Semgrep', report_path='/reports/s.sarif', scope_paths=[], job=_job(snapshot))
    assert [argv[i + 1] for i, arg in enumerate(argv) if arg == '--config'] == [BUNDLED]
    assert argv[argv.index('--metrics') + 1] == 'off'


def test_readiness_says_why_the_registry_is_not_contacted():
    row = _row(_settings(MANUAL_SCAN_SCANNERS='Semgrep'), 'semgrep_rules')
    assert row['status'] == 'warning'
    assert 'Registry is not contacted' in row['detail'] and 'bundled open rules' in row['detail']
    off = _row(_settings(feed=False, MANUAL_SCAN_SCANNERS='Semgrep'), 'semgrep_rules')
    assert off['status'] == 'ready' and 'p/default' in off['detail']


def test_a_job_queued_before_the_feed_was_switched_on_is_refused_a_registry_pack_at_dispatch():
    task = [_Task(1, 'Semgrep', ['semgrep_report'])]
    snapshot = {'semgrep_ruleset': 'p/default', 'semgrep_rulesets': ['p/default']}
    with pytest.raises(ms.ManualScanConflict, match='refused while the intel feed is on'):
        _manifest(snapshot, task)
    _manifest(snapshot, task, INTEL_FEED_ENABLED='false')                     # the feed off: as before
    _manifest(snapshot, task, MANUAL_SCAN_SEMGREP_RULESET='p/default')        # explicit choice
    _manifest({'semgrep_ruleset': BUNDLED, 'semgrep_rulesets': [BUNDLED]}, task)
    _manifest(dict(snapshot, semgrep_rules_volume='pvc/rules', semgrep_ruleset=LOCAL, semgrep_rulesets=[LOCAL]), task)


def test_a_job_with_no_frozen_rule_set_is_judged_by_what_its_arguments_would_fetch():
    """The gate reads the configs the Job really passes: `_semgrep_argv` falls back to the live setting's raw value.
    PROD-02-F2-4: where nobody chose, that is the bundled open rules (nothing is fetched), not `p/default`."""
    task = [_Task(1, 'Semgrep', ['semgrep_report'])]
    _manifest({}, task)                               # no chosen rule set: the bundled rules, nothing fetched
    ms.assert_scanner_data_allowed(_settings(), ['Semgrep'], {})
    _manifest({}, task, MANUAL_SCAN_SEMGREP_RULESET='p/default')   # an explicit pack, switch on: the person chose it
    _manifest({}, task, INTEL_FEED_ENABLED='false')


# -- Dependency-Check: only from the volume while the feed is on (INT-09 part 9) ---------------------------------------------

def test_dependency_check_is_refused_while_the_feed_is_on_without_the_volume_or_an_own_maven_registry():
    with pytest.raises(ms.ManualScanConflict, match='no scanner database volume is set'):
        ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_BUILD_SCA_ENABLED='true'), ['Dependency-Check'])
    task = [_Task(1, 'Dependency-Check', ['dependency_check_report'])]
    with pytest.raises(ms.ManualScanConflict, match='no scanner database volume is set'):
        _manifest({}, task, MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    # K7: the volume alone is not enough while no Maven registry profile of the installation's own was frozen.
    with pytest.raises(ms.ManualScanConflict, match='Maven registry profile'):
        _manifest({'scanner_db_volume': 'pvc/scanner-db', 'build_registry_profile': ''}, task,
                  MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    manifest = _manifest({'scanner_db_volume': 'pvc/scanner-db', 'build_registry_profile': 'corp-maven',
                          'build_registry': CORP_MAVEN, 'feed_mode': True}, task,
                         MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    assert '--noupdate' in _containers(manifest)['scanner-depcheck']['args']
    assert k8s.admission_violations(manifest, build_image=BUILD_IMAGE) == []
    _manifest({}, task, MANUAL_SCAN_BUILD_SCA_ENABLED='true', INTEL_FEED_ENABLED='false')   # feed off: unchanged


# -- Trivy: still ghcr.io (K2 = 1), and the feed login only to a mirror -----------------------------------------------------

#: On the feed address' host (FEED_ON): the feed's registry front (INT-08 part 4).
MIRROR = 'feed.example.com/aquasecurity/trivy-db'
OTHER_MIRROR = 'mirror.example.com/aquasecurity/trivy-db'
SECRET = 'feed-credential'


def _trivy(snapshot):
    return _containers(_manifest(snapshot, [_Task(1, 'Trivy', ['trivy_report'])]))['scanner-trivy']


def test_trivy_keeps_reading_ghcr_io_and_readiness_says_it_is_outside_the_feed():
    row = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy'))
    assert row['status'] == 'ready' and 'ghcr.io' in row['detail'] and 'outside the feed' in row['detail']
    argv = _trivy({'feed_mode': True})['args']
    assert '--db-repository' not in argv and '--skip-db-update' not in argv
    mirror = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR))
    assert mirror['status'] == 'ready' and 'outside the feed' not in mirror['detail']


def test_the_snapshot_freezes_the_feed_login_secret_only_for_the_feeds_own_registry():
    from services import manual_scan_scm_service as scm
    on = scm.build_config_snapshot(_settings(MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET,
                                             MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR), ['Trivy'])
    assert on['feed_mode'] is True and on['feed_credential_secret'] == SECRET
    off = scm.build_config_snapshot(_settings(feed=False, MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET,
                                              MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR), ['Trivy'])
    assert off['feed_mode'] is False and off['feed_credential_secret'] == ''
    # INT-08 part 4: no mirror, or a mirror on another host, gets no login.
    for values in ({}, {'MANUAL_SCAN_TRIVY_DB_REPOSITORY': OTHER_MIRROR}):
        other = scm.build_config_snapshot(_settings(MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET, **values), ['Trivy'])
        assert other['feed_credential_secret'] == '', values


def _feed_env(container):
    return [entry for entry in container['env'] if entry['name'] != 'HOME']


def test_a_mirror_job_reads_its_login_from_a_mounted_docker_config():
    container = _trivy({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET})
    assert _feed_env(container) == [{'name': 'DOCKER_CONFIG', 'value': k8s.FEED_REGISTRY_PATH}]
    assert container['env'][0] == {'name': 'HOME', 'value': '/tmp'}
    assert k8s.FEED_REGISTRY_MOUNT in container['volumeMounts']
    assert '--db-repository' in container['args']


def test_the_feed_login_never_reaches_ghcr_io_or_an_offline_volume():
    # No mirror: Trivy pulls from ghcr.io, and the credential would be sent there.
    assert _trivy({'feed_credential_secret': SECRET})['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    # An offline volume wins over the mirror: nothing is pulled at all.
    offline = _trivy({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET,
                      'scanner_db_volume': 'pvc/scanner-db'})
    assert offline['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    # No Secret frozen (the feed was off, or an older job): no login, whatever the live setting says.
    live = _containers(_manifest({'trivy_db_repository': MIRROR},
                                 [_Task(1, 'Trivy', ['trivy_report'])],
                                 MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET))['scanner-trivy']
    assert live['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    assert k8s.FEED_REGISTRY_MOUNT not in live['volumeMounts']


def test_only_the_trivy_containers_get_the_feed_login():
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'Semgrep', ['semgrep_report']),
             _Task(3, 'OSV-Scanner', ['osv_report'])]
    manifest = _manifest({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET,
                          'scanner_db_volume': '', 'semgrep_rulesets': [BUNDLED], 'semgrep_ruleset': BUNDLED},
                         tasks[:2], MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
    containers = _containers(manifest)
    assert _feed_env(containers['scanner-trivy']) == [dict(k8s.FEED_REGISTRY_ENV)]
    for name in ('scanner-semgrep', 'checkout', 'uploader'):
        assert not any('valueFrom' in e or e['name'] == 'DOCKER_CONFIG' for e in containers[name]['env']), name
        assert not any(m['name'] == k8s.FEED_REGISTRY_VOLUME_NAME for m in containers[name]['volumeMounts']), name


IMAGE_TASK = _Task(5, 'Trivy Image', ['trivy_image_report'])
IMAGE_TASK.scope_paths = ['registry.other.example/team/app@sha256:' + 'c' * 64]
AUTHENTICATED_MIRROR = {'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET}


def test_the_image_scan_container_never_gets_the_feed_login_and_the_filesystem_one_still_does():
    containers = _containers(_manifest(AUTHENTICATED_MIRROR, [_Task(1, 'Trivy', ['trivy_report'])]))
    assert _feed_env(containers['scanner-trivy']) == [dict(k8s.FEED_REGISTRY_ENV)]
    for snapshot in (AUTHENTICATED_MIRROR, dict(AUTHENTICATED_MIRROR, scanner_db_volume='pvc/scanner-db')):
        manifest = _manifest(snapshot, [IMAGE_TASK], MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db',
                             MANUAL_SCAN_SCANNERS='Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
        image = _containers(manifest)['scanner-trivy-image']
        assert not any(e['name'] in ('DOCKER_CONFIG', 'TRIVY_USERNAME', 'TRIVY_PASSWORD') or 'valueFrom' in e
                       for e in image['env'])
        assert not any(m['name'] == k8s.FEED_REGISTRY_VOLUME_NAME for m in image['volumeMounts'])
        assert not any(v['name'] == k8s.FEED_REGISTRY_VOLUME_NAME
                       for v in manifest['spec']['template']['spec']['volumes'])


def test_admission_refuses_the_feed_login_on_the_image_scan_container():
    manifest = _manifest(AUTHENTICATED_MIRROR, [_Task(1, 'Trivy', ['trivy_report'])])
    assert k8s.admission_violations(manifest, feed_credential_secret=SECRET) == []
    moved = copy.deepcopy(manifest)
    trivy = _containers(moved)['scanner-trivy']
    image = copy.deepcopy(trivy)
    image['name'] = 'scanner-trivy-image'
    moved['spec']['template']['spec']['initContainers'].append(image)
    assert any(v.startswith('scanner-trivy-image:') for v in k8s.admission_violations(moved, feed_credential_secret=SECRET))
    assert k8s.FEED_CREDENTIAL_CONTAINERS == ('scanner-trivy',)


def test_an_image_scan_with_an_authenticated_only_mirror_is_refused_while_the_feed_is_on():
    scanners = ['Trivy', 'Trivy Image']
    login = dict(MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR, MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET)
    with pytest.raises(ms.ManualScanConflict, match='authenticated mirror') as refused:
        ms.assert_scanner_data_allowed(_settings(**login), scanners)
    # Judged by the job's frozen snapshot at dispatch, not by the live settings.
    with pytest.raises(ms.ManualScanConflict, match='authenticated mirror'):
        ms.assert_scanner_data_allowed(_settings(), scanners, AUTHENTICATED_MIRROR)
    with pytest.raises(ms.ManualScanConflict, match='authenticated mirror'):
        k8s.build_job_manifest(_job(AUTHENTICATED_MIRROR), [IMAGE_TASK], callback_base_url='https://secops.example',
                               callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                               service_account='scan-runner',
                               settings=_settings(MANUAL_SCAN_SCANNERS='Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true',
                                                  **RUNNER))
    # Not refused: the offline volume, no login Secret, no mirror, a mirror on another host, or the feed off.
    ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db', **login), scanners)
    ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR), scanners)
    ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET), scanners)
    ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_TRIVY_DB_REPOSITORY=OTHER_MIRROR,
                                             MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET), scanners)
    ms.assert_scanner_data_allowed(_settings(feed=False, **login), scanners)
    ms.assert_scanner_data_allowed(_settings(**login), ['Trivy'])


def test_admission_allows_the_feed_login_volume_and_no_secret_in_the_environment():
    manifest = _manifest({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET},
                         [_Task(1, 'Trivy', ['trivy_report'])])
    assert k8s.admission_violations(manifest, feed_credential_secret=SECRET) == []
    # The volume has to be the Secret the job froze; with none frozen, the feed volume is refused.
    assert any(v.startswith('volume feed-registry:') for v in k8s.admission_violations(manifest))
    assert any(v.startswith('volume feed-registry:')
               for v in k8s.admission_violations(manifest, feed_credential_secret='another-secret'))
    # INT-08 part 4 (K7 a): no environment variable may name a Secret any more, not even the old feed login.
    old_route = copy.deepcopy(manifest)
    _containers(old_route)['scanner-trivy']['env'].append(
        {'name': 'TRIVY_PASSWORD', 'valueFrom': {'secretKeyRef': {'name': SECRET, 'key': 'password'}}})
    assert any('secrets must be mounted as files' in v
               for v in k8s.admission_violations(old_route, feed_credential_secret=SECRET))
    moved = copy.deepcopy(manifest)
    containers = _containers(moved)
    containers['uploader']['volumeMounts'].append(dict(k8s.FEED_REGISTRY_MOUNT))
    assert any(v.startswith('uploader:') for v in k8s.admission_violations(moved, feed_credential_secret=SECRET))


def test_readiness_names_the_feed_login_secret_for_the_feeds_registry_and_says_when_it_is_unused():
    used = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR,
                          MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET))
    assert SECRET in used['detail'] and 'kubernetes.io/dockerconfigjson' in used['detail']
    for values in ({}, {'MANUAL_SCAN_TRIVY_DB_REPOSITORY': OTHER_MIRROR}):
        unused = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET, **values))
        assert SECRET in unused['detail'] and 'goes to no other registry' in unused['detail'], values
    plain = _row(_settings(MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR))
    assert SECRET not in plain['detail']


def test_the_secret_setting_is_an_admin_name_with_no_default():
    from services import setting_registry as registry
    spec = registry.spec_for('MANUAL_SCAN_FEED_CREDENTIAL_SECRET')
    assert spec is not None and spec.default == '' and spec.edit_role == registry.ADMIN
    assert spec.group == registry.RUNNER_PAGE and not spec.secret      # a name, never the credential itself
    for good in ('', 'feed-credential', 'feed.credential2'):
        assert registry.parse(spec, good) == good
    for bad in ('Feed', 'feed credential', '-feed', 'feed-', 'a' * 254, 'secret/feed'):
        with pytest.raises(registry.SettingValueError):
            registry.parse(spec, bad)


# -- the feed off: the Job is what it was -----------------------------------------------------------------------------------

ALL_SCANNERS = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'Semgrep', ['semgrep_report']),
                _Task(3, 'OSV-Scanner', ['osv_report']), _Task(4, 'Trivy Image', ['trivy_image_report'])]


def test_with_the_feed_off_the_job_is_byte_for_byte_what_it_was():
    snapshot = {'scanner_db_volume': 'pvc/scanner-db', 'trivy_db_repository': MIRROR,
                'semgrep_ruleset': 'p/default', 'semgrep_rulesets': ['p/default']}
    tasks = [ALL_SCANNERS[0], ALL_SCANNERS[1], ALL_SCANNERS[2]]
    before = _manifest(snapshot, tasks, INTEL_FEED_ENABLED='false')
    # The new keys, and the new settings, change nothing while the feed is off.
    after = _manifest(dict(snapshot, feed_mode=False, feed_credential_secret=''), tasks, INTEL_FEED_ENABLED='false',
                      MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET)
    assert after == before
    assert all('valueFrom' not in e for c in _containers(before).values() for e in c['env'])
    assert k8s.admission_violations(before) == []


#: The Dependency-Check argv as it was before INT-09 part 9, pinned as a literal: with the feed off and no volume the
#: Job must keep it byte for byte, but for the build sandbox's output (manual scan 07-2: `--scan /build/deps`, the only
#: addition, plan section 3).
DEPCHECK_ARGV_BEFORE_P9 = ['--format', 'JSON', '--out', '/workspace/.reports/dependency-check--dependency-check-report.json',
                           '--data', '/tmp/depcheck-data', '--scan', '/workspace/src', '--scan', '/build/deps']


def test_with_the_feed_off_and_no_volume_dependency_check_is_byte_for_byte_what_it_was():
    tasks = [_Task(1, 'Dependency-Check', ['dependency_check_report']), _Task(2, 'Trivy', ['trivy_report'])]
    snapshot = {'scanner_db_volume': '', 'trivy_db_repository': ''}
    before = _manifest(snapshot, tasks, INTEL_FEED_ENABLED='false', MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    after = _manifest(dict(snapshot, feed_mode=False, feed_credential_secret='', build_registry_profile=''), tasks,
                      INTEL_FEED_ENABLED='false', MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                      MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET)
    assert after == before
    depcheck = _containers(before)['scanner-depcheck']
    assert depcheck['args'][depcheck['args'].index('--') + 1:] == DEPCHECK_ARGV_BEFORE_P9
    assert depcheck['volumeMounts'] == [dict(k8s.WORKSPACE_MOUNT), dict(k8s.TMP_MOUNT), dict(k8s.BUILD_DEPCHECK_MOUNT)]
    assert depcheck['env'] == [{'name': 'HOME', 'value': '/tmp'}]
    assert not any(volume['name'] == k8s.SCANNER_DB_VOLUME_NAME
                   for volume in before['spec']['template']['spec']['volumes'])


def test_with_the_feed_off_the_defaults_are_unchanged():
    settings = _settings(feed=False)
    assert settings.semgrep_rulesets == ('p/default',) and settings.semgrep_registry_allowed is True
    assert 'p/security-audit' in [option['value'] for option in ms.semgrep_ruleset_options(settings)]
    ms.assert_scanner_data_allowed(settings, ['Dependency-Check', 'OSV-Scanner', 'Semgrep', 'Trivy'])


def test_a_settings_stub_without_feed_mode_reads_as_off():
    ms.assert_scanner_data_allowed(SimpleNamespace(), ['OSV-Scanner', 'Dependency-Check'])


# -- Connected features -----------------------------------------------------------------------------------------------------

def _states(feed, **values):
    merged = dict(FEED_ON if feed else {}, MANUAL_SCAN_ENABLED='true', **REGISTRY_ON, **values)
    return {path.key: path.state(_Service(merged)) for path in outbound.PATHS
            if path.key in ('semgrep_rules', 'trivy_db', 'osv_scanner_db', 'nvd', 'container_images')}


def test_the_runner_rows_follow_the_feed():
    scanners = 'Trivy,Semgrep,OSV-Scanner,Dependency-Check'
    off = _states(False, MANUAL_SCAN_SCANNERS=scanners, MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    assert off['semgrep_rules'] == off['trivy_db'] == off['osv_scanner_db'] == off['nvd'] == outbound.ON
    on = _states(True, MANUAL_SCAN_SCANNERS=scanners, MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    # Semgrep fetches nothing by default, OSV-Scanner reads the volume, Dependency-Check is refused; Trivy still goes
    # out to ghcr.io (K2 = 1), and the clone and the images are the customer's.
    assert on['semgrep_rules'] == on['osv_scanner_db'] == on['nvd'] == outbound.OFF
    assert on['trivy_db'] == outbound.ON
    assert on['container_images'] == off['container_images']          # the customer's images: the feed changes nothing
    chosen = _states(True, MANUAL_SCAN_SCANNERS=scanners, MANUAL_SCAN_SEMGREP_RULESET='p/default')
    assert chosen['semgrep_rules'] == outbound.ON


def test_the_runner_rows_say_what_the_feed_changes():
    texts = {path.key: str(path.purpose) for path in outbound.PATHS if path.group == 'scanner_data'}
    assert 'bundled open rules' in texts['semgrep_rules'] and 'Semgrep Rules License' in texts['semgrep_rules']
    assert 'outside the feed' in texts['trivy_db']
    assert 'Off while the intel feed is on' in texts['osv_scanner_db']
    assert 'Off while the intel feed is on' in texts['nvd']


# -- the run form -----------------------------------------------------------------------------------------------------------

def test_the_run_form_gives_a_reason_for_each_scanner_the_feed_holds_back():
    from routes.manual_scans import _scanner_options
    settings = _settings(MANUAL_SCAN_SCANNERS='Trivy,Semgrep,OSV-Scanner,Dependency-Check',
                         MANUAL_SCAN_BUILD_SCA_ENABLED='true')
    reasons = {option['name']: option['disabled_reason'] for option in _scanner_options(settings)}
    assert reasons['Dependency-Check'] == 'needs the scanner database volume while the intel feed is on'
    assert reasons['OSV-Scanner'] == 'needs the offline database volume while the intel feed is on'
    assert reasons['Trivy'] is None and reasons['Semgrep'] is None
    with_volume = _settings(MANUAL_SCAN_SCANNERS='OSV-Scanner', MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
    assert {o['name']: o['disabled_reason'] for o in _scanner_options(with_volume)}['OSV-Scanner'] is None


# -- with a database: queueing, the settings page, the feed's Trivy reference ----------------------------------------------

class _Unreachable:
    @staticmethod
    def available():
        return False


class FeedModeDatabaseTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner,Semgrep', **REGISTRY_ON)

    def feed_on(self, **overrides):
        values = dict(FEED_ON, MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner,Semgrep', **REGISTRY_ON)
        values.update(overrides)
        self.enable_manual_scans(**values)

    def test_queueing_osv_scanner_without_the_volume_is_refused_with_a_sentence(self):
        self.feed_on()
        with self.assertRaises(ms.ManualScanConflict) as refused:
            self.enqueue(scanners=['OSV-Scanner'])
        self.assertIn('offline database volume', refused.exception.user_message())
        from models.manual_scan import ManualScanJob
        self.assertEqual(ManualScanJob.query.count(), 0)                          # nothing was queued

    def test_queueing_with_the_volume_freezes_the_feed_state_into_the_job(self):
        # INT-08 part 4: the Secret is frozen only for a Trivy mirror on the feed's own registry (MIRROR is).
        self.feed_on(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db', MANUAL_SCAN_FEED_CREDENTIAL_SECRET=SECRET,
                     MANUAL_SCAN_TRIVY_DB_REPOSITORY=MIRROR)
        job = self.enqueue(scanners=['OSV-Scanner', 'Semgrep'])
        snapshot = job.config_snapshot
        self.assertEqual((snapshot['feed_mode'], snapshot['feed_credential_secret']), (True, SECRET))
        self.assertEqual(snapshot['semgrep_rulesets'], [BUNDLED])

    def test_queueing_a_registry_pack_while_the_feed_is_on_is_refused_and_an_explicit_choice_is_not(self):
        self.feed_on()
        with self.assertRaises(ms.ManualScanConflict) as refused:
            self.enqueue(scanners=['Semgrep'], semgrep_rulesets=['p/default'])
        self.assertIn('refused while the intel feed is on', refused.exception.user_message())
        job = self.enqueue(scanners=['Semgrep'])
        self.assertEqual(job.config_snapshot['semgrep_rulesets'], [BUNDLED])

    def test_with_the_feed_off_queueing_is_what_it_was(self):
        job = self.enqueue(scanners=['OSV-Scanner', 'Semgrep'])
        self.assertEqual(job.config_snapshot['semgrep_rulesets'], ['p/default'])
        self.assertEqual((job.config_snapshot['feed_mode'], job.config_snapshot['feed_credential_secret']), (False, ''))

    def test_the_build_sca_switch_is_not_saved_while_the_feed_is_on_without_the_volume(self):
        from models import SystemSetting, db
        admin = self.make_user('admin-1', role='admin')
        self.feed_on(MANUAL_SCAN_BUILD_SCA_ENABLED='false')
        self.login(admin.id)
        response = self.client.post('/config/settings/update', data={
            'MANUAL_SCAN_BUILD_SCA_ENABLED': 'true', 'active_category': 'scans'}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('Build-required SCA cannot be switched on while the intel feed is on',
                      response.get_data(as_text=True))
        db.session.expire_all()
        self.assertEqual(db.session.get(SystemSetting, 'MANUAL_SCAN_BUILD_SCA_ENABLED').value, 'false')

    def test_the_settings_page_shows_the_feed_default_and_saving_it_writes_nothing(self):
        from models import SystemSetting, db
        admin = self.make_user('admin-2', role='admin')
        self.feed_on()
        self.login(admin.id)
        html = self.client.get('/config/settings/scans').get_data(as_text=True)
        self.assertIn(f'value="{BUNDLED}"', html)
        self.assertIn('Writing a Registry pack here is an explicit choice', html)
        self.assertNotIn('value="p/default"', html)

    def test_the_build_sca_switch_still_saves_with_the_feed_off(self):
        from models import SystemSetting, db
        admin = self.make_user('admin-3', role='admin')
        self.enable_manual_scans(MANUAL_SCAN_BUILD_SCA_ENABLED='false', MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)
        self.login(admin.id)
        self.client.post('/config/settings/update', data={
            'MANUAL_SCAN_BUILD_SCA_ENABLED': 'true', 'active_category': 'scans'}, follow_redirects=True)
        db.session.expire_all()
        self.assertEqual(db.session.get(SystemSetting, 'MANUAL_SCAN_BUILD_SCA_ENABLED').value, 'true')

    # -- the feed's Trivy reference -------------------------------------------------------------------------------------

    def trivy_task(self, moment):
        from models import db
        from models.manual_scan import ManualScanJob, ManualScanTask
        job = self.enqueue(scanners=['Trivy'])
        db.session.add(ManualScanTask(
            job_id=job.id, scanner='Trivy Image', db_version=f'trivy-db 2 {moment:%Y-%m-%dT%H:%M:%S}Z',
            status=ManualScanTask.STATUS_SUCCEEDED, expected_report_kinds=['r'], scope_paths=[],
            finished_at=datetime.now(timezone.utc)))
        db.session.commit()

    def record_feed_trivy(self, sequence, created):
        from models import db
        from models.native import NativeIntelFeedApply
        from services import intel_feed_service as feed
        db.session.add(NativeIntelFeedApply(
            sequence=sequence, kind='snapshot', status=feed.SUCCESS, started_at=datetime.now(timezone.utc),
            finished_at=datetime.now(timezone.utc), source='upload',
            sections={'trivy-db': {'status': feed.RECORDED, 'kind': 'oci', 'sequence': sequence,
                                   'db': {'repository': 'front.example.com/aquasecurity/trivy-db', 'tag': '2',
                                          'digest': 'sha256:' + 'c' * 64, 'created': f'{created:%Y-%m-%dT%H:%M:%SZ}'},
                                   'java': None}}))
        db.session.commit()

    def readiness_row(self):
        from models import db
        from services.scan_readiness_service import check_readiness
        readiness = check_readiness(db.session, settings=ms.get_settings(), client=_Unreachable())
        return next(row for row in readiness['checks'] if row['key'] == 'scanner_db')

    NOTE = 'The intel feed names a newer Trivy database'

    def test_a_newer_trivy_database_in_the_feed_is_a_note_while_the_installation_fills_it(self):
        self.feed_on(MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_TRIVY_DB_REPOSITORY='front.example.com/aquasecurity/trivy-db')
        used = datetime.now(timezone.utc) - timedelta(days=3)
        self.trivy_task(used)
        self.assertNotIn(self.NOTE, self.readiness_row()['detail'])                    # nothing applied yet
        self.record_feed_trivy(1, used + timedelta(minutes=20))                          # the image is made a little later
        self.assertNotIn(self.NOTE, self.readiness_row()['detail'])
        self.record_feed_trivy(2, used + timedelta(days=1))
        row = self.readiness_row()
        self.assertIn(self.NOTE, row['detail'])
        self.assertIn('package 2', row['detail'])
        self.assertEqual(row['status'], 'ready')                                         # advisory only

    def test_no_trivy_note_with_the_feed_off_or_without_a_mirror_or_volume(self):
        used = datetime.now(timezone.utc) - timedelta(days=3)
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy',
                                 MANUAL_SCAN_TRIVY_DB_REPOSITORY='front.example.com/aquasecurity/trivy-db')
        self.trivy_task(used)
        self.record_feed_trivy(1, used + timedelta(days=1))
        self.assertNotIn(self.NOTE, self.readiness_row()['detail'])                    # the feed is off
        self.feed_on(MANUAL_SCAN_SCANNERS='Trivy', MANUAL_SCAN_TRIVY_DB_REPOSITORY='')
        self.assertNotIn(self.NOTE, self.readiness_row()['detail'])                    # Trivy reads ghcr.io

    def test_the_reference_reader_takes_the_newest_applied_package(self):
        from models import db
        from services import intel_feed_service as feed
        self.assertIsNone(feed.trivy_db_reference(db.session))
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.record_feed_trivy(1, now - timedelta(days=2))
        self.record_feed_trivy(2, now - timedelta(days=1))
        reference = feed.trivy_db_reference(db.session)
        self.assertEqual((reference['sequence'], reference['created']), (2, now - timedelta(days=1)))

    def test_the_sentences_are_in_turkish_for_a_turkish_reader(self):
        from flask_babel import force_locale
        self.feed_on()
        with force_locale('tr'):
            row = self.readiness_row()
            osv = _row(_settings(MANUAL_SCAN_SCANNERS='OSV-Scanner'))
        self.assertIn('beslemesi açık', row['detail'])
        self.assertIn('volume', osv['detail'])
        self.assertIn('reddedilir', osv['detail'])
        self.assertNotIn('The intel feed is on', row['detail'] + osv['detail'])
