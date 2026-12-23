"""Review of the feed-opening branch (review/feed-opening, 856f7f2 on the 0.8.7 train 765cb40): the intel feed OFF must
stay byte for byte what the train had -- no job argument, mount or stored value differs.

Each test pins what the train (A) produced with the feed off and fails on the feed-opening branch (B):

* F1 -- with the feed off and the scanner database volume set (the volume Trivy and OSV-Scanner already used), B turns
  Dependency-Check offline (`--noupdate` and ten more switches), mounts `depcheck/` of the volume and so makes the scan
  depend on a directory nobody filled; A ran Dependency-Check online, with no mount.
* F2 -- with the feed off the frozen config snapshot gains two keys (`trivy_timeout`, `build_registry_profile`) that
  were not there.
"""
import services.k8s_scan_job_service as k8s
import services.manual_scan_scm_service as scm
from tests.test_int_09_p9_depcheck_feed_mode import (
    VOLUME, _containers, _manifest, _scanner_argv, _settings)

#: The keys a snapshot had on the 0.8.7 train (765cb40), measured by building one with the feed off.
TRAIN_SNAPSHOT_KEYS = {
    'contract_version', 'service', 'scanners', 'close_old_findings', 'verified', 'job_timeout_minutes', 'max_attempts',
    'namespace', 'scm_project_path', 'scm_host', 'environment_name', 'semgrep_ruleset', 'semgrep_rulesets',
    'semgrep_exclude', 'semgrep_exclude_rules', 'semgrep_rules_volume', 'scanner_db_volume', 'trivy_db_repository',
    'feed_mode', 'feed_credential_secret', 'images',
}


def test_f1_feed_off_with_the_volume_set_dependency_check_still_runs_as_the_train_ran_it():
    manifest = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': False}, feed=False)
    depcheck = _containers(manifest)['scanner-depcheck']
    argv = _scanner_argv(depcheck)
    assert not [flag for flag in k8s.DEPCHECK_OFFLINE_FLAGS if flag in argv], 'offline switches with the feed off'
    assert '--data' in argv and argv[argv.index('--data') + 1] == k8s.DEPCHECK_DATA_PATH
    assert [m for m in depcheck['volumeMounts'] if m['name'] == k8s.SCANNER_DB_VOLUME_NAME] == []


def test_f2_feed_off_the_snapshot_has_the_keys_it_had_on_the_train():
    snapshot = scm.build_config_snapshot(_settings(feed=False), ['Trivy', 'Semgrep'])
    assert set(snapshot) == TRAIN_SNAPSHOT_KEYS, sorted(set(snapshot) ^ TRAIN_SNAPSHOT_KEYS)
    # Manual scan 07-2: a scan with Dependency-Check also freezes its build sandbox (image and registry profile), and
    # nothing else is added. Dependency-Check was not dispatchable before the sandbox (Build SCA is off in production).
    with_depcheck = scm.build_config_snapshot(_settings(feed=False), ['Trivy', 'Dependency-Check'])
    assert set(with_depcheck) == TRAIN_SNAPSHOT_KEYS | {'build_image', 'build_registry'}, \
        sorted(set(with_depcheck) ^ TRAIN_SNAPSHOT_KEYS)
