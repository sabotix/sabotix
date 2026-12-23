"""INT-09 review 087b: the credentialed Trivy container and the endpoints a feed-mode scan may still contact.

F1 (the feed login reaches the registry of a user-chosen image) was fixed on the feed branch before this work: the login
goes to the filesystem Trivy container only, and an image scan is refused while the Trivy database comes only from an
authenticated mirror. The two review tests are kept here, adapted to that behaviour.

F5 and the feed-mode endpoints were measured against the binaries `scan-runner/Dockerfile` pinned at the time (Trivy
0.74.0, Syft 1.52.0), run through a local proxy that logged the hosts they asked for, and re-verified against Trivy
0.77.0 source (`aquasecurity/trivy` `v0.77.0`):

* Trivy asks check.trivy.dev for its version notice (`--skip-version-check`) and, separately, for its usage ping
  (`--disable-telemetry`); with only one of the two the host is still contacted, with both nothing is
  (`pkg/notification/notice.go` `RunUpdateCheck`).
* Syft asks toolbox-data.anchore.io unless `SYFT_CHECK_FOR_APP_UPDATE=false`.
* Trivy reads `trivy.yaml` from the working directory, which is the cloned repository. `--config /dev/null` replaces
  that lookup with an empty file (`pkg/commands/app.go` `initConfig`; v0.75.0 also added `--config ""`). Moving the
  working directory and naming the ignore file (`--ignorefile <source>/.trivyignore`) does NOT work as a substitute:
  Trivy 0.77.0 still stops with "ignore file not found" when an explicit non-empty `--ignorefile` names a file the
  repository does not have (`pkg/flag/report_flags.go`), which is most of them.
"""
import copy

import pytest

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from tests.test_air_04_semgrep_local_rules import _Task
from tests.test_int_09_scanner_feed_mode import MIRROR, SECRET, _containers, _manifest, _trivy

DIGEST = 'sha256:' + 'c' * 64
OFFLINE = {'scanner_db_volume': 'pvc/scanner-db'}


class _ImageTask(_Task):
    def __init__(self, image):
        super().__init__(1, 'Trivy Image', ['trivy_image_report'])
        self.scope_paths = [image]


def _image_manifest(snapshot, image):
    return _manifest(snapshot, [_ImageTask(image)], MANUAL_SCAN_IMAGE_SCAN_ENABLED='true',
                     MANUAL_SCAN_SCANNERS='Trivy Image', MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')


# -- F1 (already fixed on the feed branch) ------------------------------------------------------------------------------

@pytest.mark.parametrize('image', [f'registry.attacker.example/app@{DIGEST}', f'nginx@{DIGEST}'])
def test_F1_the_feed_login_is_not_given_to_an_image_scan_of_any_registry(image):
    snapshot = {'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET}
    # An authenticated-only mirror: the image scan is refused, so no container exists to hold the login.
    with pytest.raises(ms.ManualScanConflict, match='authenticated mirror'):
        _manifest(snapshot, [_ImageTask(image)], MANUAL_SCAN_IMAGE_SCAN_ENABLED='true',
                  MANUAL_SCAN_SCANNERS='Trivy Image')
    # With the offline volume the scan runs, and the container carries no login at all.
    container = _containers(_image_manifest(dict(snapshot, **OFFLINE), image))['scanner-trivy-image']
    # INT-08 part 4: the login is a mounted docker config (DOCKER_CONFIG), never an environment Secret reference.
    assert not any(e['name'] in ('DOCKER_CONFIG', 'TRIVY_USERNAME', 'TRIVY_PASSWORD') or 'valueFrom' in e
                   for e in container['env'])
    assert not any(m['name'] == k8s.FEED_REGISTRY_VOLUME_NAME for m in container.get('volumeMounts') or [])


# -- F5: the credentialed container does not read the repository's config -------------------------------------------------

def test_F5_the_credentialed_trivy_container_runs_with_an_explicit_empty_config():
    argv = _trivy({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET})['args']
    assert argv[argv.index('--config') + 1] == '/dev/null'
    assert argv[-1] == '/workspace/src'                      # the source is still the explicit target


def test_F5_the_working_directory_stays_the_repository_so_its_trivyignore_keeps_working():
    container = _trivy({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET})
    assert container['workingDir'] == k8s.SOURCE_PATH
    assert '--ignorefile' not in container['args']           # Trivy refuses one the repository does not have


def test_F5_every_feed_mode_filesystem_trivy_run_gets_it_with_a_login_or_without_one():
    # Organizer answer Q1, 2026-10-10: with or without a login, mirror, offline volume or ghcr.io (Q2).
    for snapshot in ({'feed_mode': True},                                         # no mirror, no login
                     {'trivy_db_repository': MIRROR},                             # a mirror without a login
                     {'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET, **OFFLINE}):   # offline volume
        argv = _trivy(snapshot)['args']
        assert argv[argv.index('--config') + 1] == '/dev/null', snapshot
        assert argv.count('--config') == 1, snapshot


def test_F5_with_the_feed_off_the_trivy_argument_list_has_no_config():
    assert '--config' not in _trivy({'feed_mode': False})['args']


def test_F5_the_image_scan_gets_no_config_but_the_empty_one():
    # 087b: the image scan has no repository of its own, so it took no `--config`. MS-07C's security review then added
    # the empty config to it on purpose: in a mixed scan its working directory is the cloned repository, whose
    # trivy.yaml could switch TLS off or move the output. So the one `--config` it may carry is `/dev/null`; a
    # ruleset or any other file is still a failure here (07c's manifest test pins that `/dev/null` is there).
    argv = _containers(_image_manifest(OFFLINE, f'registry.example/app@{DIGEST}'))['scanner-trivy-image']['args']
    values = [argv[i + 1] for i, a in enumerate(argv) if a == '--config']
    assert values in ([], ['/dev/null']), argv


# -- the feed-mode endpoints: none but the feed's -----------------------------------------------------------------------

FEED_FLAGS = ['--skip-version-check', '--disable-telemetry', '--offline-scan']


@pytest.mark.parametrize('snapshot', [
    {'feed_mode': True},                                                                  # ghcr.io (K2)
    {'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET},                    # the mirror
    {'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET, **OFFLINE},         # the offline volume
])
def test_trivy_in_feed_mode_leaves_out_its_version_check_telemetry_and_dependency_lookups(snapshot):
    argv = _trivy(snapshot)['args']
    for flag in FEED_FLAGS:
        assert argv.count(flag) == 1, (flag, argv)


def test_the_image_scan_gets_the_same_flags_in_feed_mode():
    argv = _containers(_image_manifest(OFFLINE, f'registry.example/app@{DIGEST}'))['scanner-trivy-image']['args']
    for flag in FEED_FLAGS:
        assert argv.count(flag) == 1, (flag, argv)


def test_syft_in_feed_mode_does_not_check_for_a_new_release():
    task = [_Task(1, 'Syft', ['syft_report'])]
    env = _containers(_manifest({'feed_mode': True}, task, MANUAL_SCAN_SCANNERS='Syft'))['scanner-syft']['env']
    assert {'name': 'SYFT_CHECK_FOR_APP_UPDATE', 'value': 'false'} in env


def test_the_job_froze_feed_mode_wins_over_the_live_settings():
    task = [_Task(1, 'Syft', ['syft_report'])]
    # RUNSCAN-06a: the version check and telemetry are off whatever the frozen mode is; only `--offline-scan` follows it.
    assert {'name': 'SYFT_CHECK_FOR_APP_UPDATE', 'value': 'false'} in _containers(
        _manifest({'feed_mode': False}, task, MANUAL_SCAN_SCANNERS='Syft'))['scanner-syft']['env']
    off = _trivy({'feed_mode': False})['args']
    assert '--skip-version-check' in off and '--disable-telemetry' in off and '--offline-scan' not in off


def test_with_the_feed_off_only_the_offline_scan_flag_and_the_empty_config_are_missing():
    # RUNSCAN-06a: the always-on flags (version check, telemetry, Syft's update check) are the same with the feed off.
    snapshot = {'trivy_db_repository': MIRROR, 'feed_mode': False, 'feed_credential_secret': ''}
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'Syft', ['syft_report'])]
    containers = _containers(_manifest(snapshot, tasks, INTEL_FEED_ENABLED='false', MANUAL_SCAN_SCANNERS='Trivy,Syft'))
    trivy = containers['scanner-trivy']
    assert '--offline-scan' not in trivy['args'] and '--config' not in trivy['args']
    assert set(FEED_FLAGS) - {'--offline-scan'} <= set(trivy['args'])
    assert containers['scanner-syft']['env'] == [{'name': 'HOME', 'value': '/tmp'},
                                                 {'name': 'SYFT_CHECK_FOR_APP_UPDATE', 'value': 'false'}]
    # The same Job with the feed switched on differs in those two places only.
    on = _containers(_manifest(dict(snapshot, feed_mode=True), tasks, MANUAL_SCAN_SCANNERS='Trivy,Syft'))
    assert on['scanner-syft']['env'] == containers['scanner-syft']['env']
    assert set(on['scanner-trivy']['args']) - set(trivy['args']) == {'--config', '/dev/null', '--offline-scan'}


def test_admission_accepts_the_feed_mode_manifest():
    snapshot = {'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET}
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'Syft', ['syft_report'])]
    manifest = _manifest(snapshot, tasks, MANUAL_SCAN_SCANNERS='Trivy,Syft')
    assert k8s.admission_violations(manifest, feed_credential_secret=SECRET) == []
    assert copy.deepcopy(manifest) == manifest
