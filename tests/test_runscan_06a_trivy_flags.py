"""RUNSCAN-06a: Trivy's version check and telemetry and Syft's update check are off on every run, not only in feed mode.

Production scan jobs 31 and 32 (2026-12-10, feed off) ended with "Version 0.77.0 of Trivy is now available": the Trivy
container contacted check.trivy.dev. `--skip-version-check` and `--disable-telemetry` (both are needed, one alone still
contacts the host) and Syft's `SYFT_CHECK_FOR_APP_UPDATE=false` are now on every run; `--offline-scan` stays feed-mode
only (it costs Maven results, see the comment above `TRIVY_FEED_ONLY_FLAGS`).

Builders covered: `_trivy_argv` (filesystem), `_trivy_image_argv` (image), both through `_trivy_database_flags`, and the
Syft container's environment in `scanner_container`. The runner (`scan-runner/runner.py`) copies the arguments as they
are and `scan_definition_service._TRIVY_PROTECTED` already refuses both flags as a person's extra argument.
"""
import pytest

import services.k8s_scan_job_service as k8s
import services.scan_definition_service as sds
from tests import manual_scan_golden_manifests as golden
from tests.test_air_04_semgrep_local_rules import _Task
from tests.test_int_09_scanner_feed_mode import MIRROR, SECRET, _containers, _manifest, _trivy

REPORT = '/workspace/.reports/task-1.json'
ALWAYS = ['--skip-version-check', '--disable-telemetry']
OFFLINE = {'scanner_db_volume': 'pvc/scanner-db'}
SYFT_UPDATE_OFF = {'name': 'SYFT_CHECK_FOR_APP_UPDATE', 'value': 'false'}

#: (label, snapshot) for every database source with the feed off and on.
SNAPSHOTS = [
    ('off-default', {'feed_mode': False}),
    ('off-mirror', {'feed_mode': False, 'trivy_db_repository': MIRROR}),
    ('off-volume', {'feed_mode': False, **OFFLINE}),
    ('on-default', {'feed_mode': True}),
    ('on-mirror', {'feed_mode': True, 'trivy_db_repository': MIRROR}),
    ('on-volume', {'feed_mode': True, **OFFLINE}),
]


def test_the_constants_say_what_is_always_on_and_what_is_feed_only():
    assert list(k8s.TRIVY_ALWAYS_FLAGS) == ALWAYS
    assert list(k8s.TRIVY_FEED_ONLY_FLAGS) == ['--offline-scan']
    assert not set(k8s.TRIVY_ALWAYS_FLAGS) & set(k8s.TRIVY_FEED_ONLY_FLAGS)
    assert k8s.SYFT_ENV == SYFT_UPDATE_OFF


@pytest.mark.parametrize('label,snapshot', SNAPSHOTS, ids=[label for label, _ in SNAPSHOTS])
def test_the_filesystem_run_has_both_flags_once_whatever_the_feed_mode(label, snapshot):
    argv = k8s._trivy_argv(REPORT, ['app'], job=golden._job(snapshot))
    for flag in ALWAYS:
        assert argv.count(flag) == 1, (label, flag, argv)


@pytest.mark.parametrize('label,snapshot', SNAPSHOTS, ids=[label for label, _ in SNAPSHOTS])
def test_the_image_run_has_both_flags_once_whatever_the_feed_mode(label, snapshot):
    argv = k8s._trivy_image_argv(REPORT, [golden.IMAGE_TARGET], job=golden._job(snapshot))
    for flag in ALWAYS:
        assert argv.count(flag) == 1, (label, flag, argv)


@pytest.mark.parametrize('label,snapshot', SNAPSHOTS, ids=[label for label, _ in SNAPSHOTS])
def test_offline_scan_is_listed_once_in_feed_mode_or_with_the_volume_and_never_otherwise(label, snapshot):
    flags = k8s._trivy_database_flags(golden._job(snapshot), None)
    wanted = 1 if snapshot['feed_mode'] or snapshot.get('scanner_db_volume') else 0
    assert flags.count('--offline-scan') == wanted, (label, flags)
    assert len(flags) == len(set(flags)), (label, flags)                 # no flag twice, in any mode


def test_a_run_with_the_feed_off_and_no_mirror_or_volume_gets_the_cache_dir_and_the_two_flags_only():
    flags = k8s._trivy_database_flags(golden._job({'feed_mode': False}), None)
    assert flags == ['--cache-dir', k8s.TRIVY_CACHE_DIR, *ALWAYS]


def test_a_job_built_without_any_answer_is_feed_off_and_still_gets_the_two_flags():
    flags = k8s._trivy_database_flags(golden._job({}), None)
    assert flags == ['--cache-dir', k8s.TRIVY_CACHE_DIR, *ALWAYS]


def test_the_feed_mode_flag_order_is_what_it_was():
    # Golden manifests of the feed-on cases do not change: the always-on flags come before the feed-only one.
    mirror = k8s._trivy_database_flags(golden._job({'feed_mode': True, 'trivy_db_repository': MIRROR}), None)
    assert mirror[-3:] == [*ALWAYS, '--offline-scan']
    volume = k8s._trivy_database_flags(golden._job({'feed_mode': True, **OFFLINE}), None)
    assert volume == ['--cache-dir', k8s.TRIVY_CACHE_DIR, '--skip-db-update', '--skip-java-db-update', '--offline-scan',
                      *ALWAYS]


@pytest.mark.parametrize('flag', ALWAYS)
def test_a_saved_definition_cannot_add_them_a_second_time(flag):
    # `_TRIVY_PROTECTED` is the allow-list's refusal: a person's extra argument never duplicates what the builder writes.
    assert flag in sds._TRIVY_PROTECTED


@pytest.mark.parametrize('feed_mode', [False, True])
def test_the_manifest_carries_the_flags_on_both_trivy_containers_and_the_syft_variable(feed_mode):
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'Syft', ['syft_report'])]
    containers = _containers(_manifest({'feed_mode': feed_mode}, tasks, MANUAL_SCAN_SCANNERS='Trivy,Syft'))
    args = containers['scanner-trivy']['args']
    assert all(args.count(flag) == 1 for flag in ALWAYS)
    assert args.count('--offline-scan') == (1 if feed_mode else 0)
    assert SYFT_UPDATE_OFF in containers['scanner-syft']['env']
    assert containers['scanner-syft']['env'].count(SYFT_UPDATE_OFF) == 1


def test_only_the_syft_container_gets_the_update_variable():
    tasks = [_Task(1, 'Trivy', ['trivy_report']), _Task(2, 'Syft', ['syft_report'])]
    containers = _containers(_manifest({'feed_mode': False}, tasks, MANUAL_SCAN_SCANNERS='Trivy,Syft'))
    assert SYFT_UPDATE_OFF not in containers['scanner-trivy']['env']


def test_the_trivy_container_with_a_login_lists_each_flag_once():
    argv = _trivy({'trivy_db_repository': MIRROR, 'feed_credential_secret': SECRET})['args']
    for flag in (*ALWAYS, '--offline-scan'):
        assert argv.count(flag) == 1, (flag, argv)
