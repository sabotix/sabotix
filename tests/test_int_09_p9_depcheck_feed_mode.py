"""INT-09 part 9, P9-4: Dependency-Check's Job, gates and readiness when its data comes from the scanner database volume.

- In feed mode Dependency-Check runs with `--noupdate`, its own copy of the database in /tmp (K5 = 2), every network
  switch of plan section 1 off, and the volume's `depcheck/` mounted read-only. No address of any kind is on its command
  line. With the feed off the Job is what it was on the 0.8.7 train, whatever MANUAL_SCAN_SCANNER_DB_VOLUME says (review
  F1; pinned here and in test_review_feed_opening_feed_off.py).
- While the feed is on, Dependency-Check needs the volume, and build-required SCA needs the installation's own Maven
  registry profile (K7, user decision 2026-10-10), frozen at queue time and checked again when the Job is built.
- Readiness has a `depcheck_db` row: blocked in feed mode without the volume or the profile; the age of the NVD data the
  last scan read (K4: a warning past 30 days, the scan still runs); a refused start is a warning.
- Connected features: the `nvd` path is covered by the three new sections and off in feed mode; the volume alone does
  not turn it off.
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

FEED_ON = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.com/v1/',
           'INTEL_FEED_LICENCE_KEY': 'sfk_throwaway-test-key'}
#: Manual scan 07-2: Dependency-Check comes with the build sandbox, which runs its own pinned image.
BUILD_IMAGE = 'registry.example/scan-build-sandbox@sha256:' + 'c' * 64
RUNNER = {'MANUAL_SCAN_AGENT_IMAGE': f'registry.example/scan-runner@{_DIGEST}',
          'MANUAL_SCAN_BUILD_SCA_ENABLED': 'true', 'MANUAL_SCAN_BUILD_IMAGE': BUILD_IMAGE}
VOLUME = 'pvc/scanner-db'
DC_TASK = _Task(1, 'Dependency-Check', ['dependency_check_report'])


class _ProfileSettings(ms.ManualScanSettings):
    """Manual scan settings with a fixed answer for the installation's own Maven registry profile (no database)."""

    def __init__(self, service, profile=''):
        super().__init__(service=service)
        self._profile = profile

    @property
    def build_registry_profile(self):
        return self._profile

    @property
    def build_registry(self):
        # Manual scan 07-2: the same profile as the build sandbox reads it (no credential).
        if not self._profile:
            return None
        return {'id': 9, 'name': self._profile, 'base_url': 'https://nexus.corp.example/repository/maven-public/',
                'auth_type': 'none', 'auth_header': None, 'username': None, 'secret_setting_key': None,
                'verify_tls': True}


def _settings(feed=True, profile='', **values):
    merged = dict(FEED_ON if feed else {}, **RUNNER)
    merged.update(values)
    return _ProfileSettings(_Service(merged), profile)


def _job(snapshot):
    return SimpleNamespace(
        id=7, attempt=1, config_snapshot=snapshot, scope_snapshot={}, k8s_namespace='scan-runner', deadline_at=None,
        scm_uri='https://gitlab.example/g/p.git', ref='main', commit_sha='a' * 40, scm_project_path='g/p',
        environment_id=3)


def _manifest(snapshot, tasks=(DC_TASK,), **kwargs):
    return k8s.build_job_manifest(_job(snapshot), list(tasks), callback_base_url='https://secops.example',
                                  callback_secret='cb', clone_secret='clone', namespace='scan-runner',
                                  service_account='scan-runner', settings=_settings(**kwargs))


def _containers(manifest):
    pod = manifest['spec']['template']['spec']
    return {c['name']: c for c in pod['initContainers'] + pod['containers']}


def _scanner_argv(container):
    return container['args'][container['args'].index('--') + 1:]


# -- the Job ------------------------------------------------------------------------------------------------------------

def test_in_feed_mode_with_the_volume_dependency_check_asks_nobody_and_reads_the_volume_read_only():
    manifest = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': True, 'build_registry_profile': 'corp-maven'},
                         profile='corp-maven')              # manual scan 07-2: the sandbox reads the live profile
    depcheck = _containers(manifest)['scanner-depcheck']
    argv = _scanner_argv(depcheck)
    for flag in k8s.DEPCHECK_OFFLINE_FLAGS:
        assert argv.count(flag) == 1, flag
    assert argv[argv.index('--data') + 1] == k8s.DEPCHECK_DATA_PATH == '/tmp/depcheck-data'
    # Plan section 6.1: not one address on the command line, and none of the switches that would fetch something.
    assert not [arg for arg in depcheck['args'] if 'http' in arg.lower() or 'file:' in arg.lower()]
    for flag in ('--nvdDatafeed', '--nvdApiKey', '--kevURL', '--retireJsUrl', '--hostedSuppressionsUrl',
                 '--retireJsForceUpdate', '--hostedSuppressionsForceUpdate', '--updateonly', '--proxyserver',
                 '--disableKnownExploited', '--enableNexus', '--enableArtifactory'):
        assert flag not in argv, flag
    assert argv[-4:] == ['--scan', k8s.SOURCE_PATH, '--scan', k8s.BUILD_DEPS_PATH]     # manual scan 07-2
    mount = [m for m in depcheck['volumeMounts'] if m['name'] == k8s.SCANNER_DB_VOLUME_NAME]
    assert mount == [{'name': 'scanner-db', 'mountPath': '/db/depcheck', 'subPath': 'depcheck', 'readOnly': True}]
    assert depcheck['env'] == [{'name': 'HOME', 'value': '/tmp'}]          # no environment, no Secret
    volumes = [v for v in manifest['spec']['template']['spec']['volumes'] if v['name'] == 'scanner-db']
    assert volumes == [{'name': 'scanner-db', 'persistentVolumeClaim': {'claimName': 'scanner-db', 'readOnly': True}}]
    assert k8s.admission_violations(manifest, build_image=BUILD_IMAGE) == []


def test_in_feed_mode_dependency_check_is_a_database_scanner_with_its_own_subpath():
    assert k8s.uses_scanner_db_volume('Dependency-Check', _job({'feed_mode': True}))
    assert not k8s.uses_scanner_db_volume('Dependency-Check', _job({'feed_mode': False}))
    manifest = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': True, 'build_registry_profile': 'corp-maven'},
                         tasks=[DC_TASK, _Task(2, 'OSV-Scanner', ['osv_report']), _Task(3, 'Trivy', ['trivy_report'])],
                         profile='corp-maven')
    containers = _containers(manifest)
    sub_paths = {name: sorted(m['subPath'] for m in c['volumeMounts'] if m['name'] == 'scanner-db')
                 for name, c in containers.items()}
    assert sub_paths['scanner-depcheck'] == ['depcheck']
    assert sub_paths['scanner-osv'] == ['osv']
    assert sub_paths['scanner-trivy'] == ['maven', 'trivy/db', 'trivy/java-db']     # INT-09-MVN-B: the POM repository
    assert sub_paths['checkout'] == sub_paths['uploader'] == []
    # One volume in the pod, however many scanners mount it.
    assert [v['name'] for v in manifest['spec']['template']['spec']['volumes']].count('scanner-db') == 1


def test_in_feed_mode_the_argv_is_offline_even_without_the_volume():
    """The gate refuses such a scan first; were it not, the scan fails on an empty database instead of going out."""
    argv = k8s.scanner_argv('Dependency-Check', report_path='/r.json', scope_paths=[],
                            job=_job({'feed_mode': True, 'scanner_db_volume': ''}))
    assert '--noupdate' in argv and '--disableCentral' in argv
    online = k8s.scanner_argv('Dependency-Check', report_path='/r.json', scope_paths=[],
                              job=_job({'feed_mode': False, 'scanner_db_volume': ''}))
    assert online == ['--format', 'JSON', '--out', '/r.json', '--data', '/tmp/depcheck-data', '--scan', k8s.SOURCE_PATH,
                      '--scan', '/build/deps']                                   # manual scan 07-2: the sandbox's output


def test_with_the_feed_off_the_volume_does_not_change_dependency_check():
    """Review F1 (organizer decision): MANUAL_SCAN_SCANNER_DB_VOLUME is Trivy's and OSV-Scanner's; with the feed off
    Dependency-Check runs online with no mount and no pod volume of its own, exactly as on the 0.8.7 train."""
    off = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': False}, feed=False)
    depcheck = _containers(off)['scanner-depcheck']
    assert _scanner_argv(depcheck) == ['--format', 'JSON', '--out', k8s.report_path_for(DC_TASK, 'dependency_check_report'),
                                       '--data', k8s.DEPCHECK_DATA_PATH, '--scan', k8s.SOURCE_PATH,
                                       '--scan', k8s.BUILD_DEPS_PATH]     # manual scan 07-2: the sandbox's output
    assert [m for m in depcheck['volumeMounts'] if m['name'] == k8s.SCANNER_DB_VOLUME_NAME] == []
    # Dependency-Check alone: the pod does not even carry the volume. With Trivy beside it the volume is there, for Trivy.
    assert 'scanner-db' not in [v['name'] for v in off['spec']['template']['spec']['volumes']]
    both = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': False}, tasks=[DC_TASK, _Task(3, 'Trivy', ['trivy_report'])],
                     feed=False)
    assert [m for m in _containers(both)['scanner-depcheck']['volumeMounts'] if m['name'] == 'scanner-db'] == []
    assert [m['subPath'] for m in _containers(both)['scanner-trivy']['volumeMounts'] if m['name'] == 'scanner-db']
    # The live setting does not matter either, for a job without the keys.
    live = _scanner_argv(_containers(_manifest({}, feed=False, MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME))['scanner-depcheck'])
    assert '--noupdate' not in live


def test_the_frozen_feed_state_decides_not_the_live_settings():
    # A job queued in feed mode keeps its offline argv after the feed was switched off.
    frozen = _scanner_argv(_containers(_manifest({'scanner_db_volume': VOLUME, 'feed_mode': True,
                                                  'build_registry_profile': 'corp-maven'}, feed=False,
                                                 profile='corp-maven'))['scanner-depcheck'])
    assert '--noupdate' in frozen


def test_admission_refuses_a_writable_depcheck_mount():
    manifest = _manifest({'scanner_db_volume': VOLUME, 'feed_mode': True, 'build_registry_profile': 'corp-maven'},
                         profile='corp-maven')
    broken = copy.deepcopy(manifest)
    for mount in _containers(broken)['scanner-depcheck']['volumeMounts']:
        if mount['name'] == 'scanner-db':
            mount['readOnly'] = False
    assert any('must be mounted read-only' in v for v in k8s.admission_violations(broken))


# -- the gates (queue time and Job build time) -------------------------------------------------------------------------

def test_in_feed_mode_dependency_check_needs_the_volume_and_an_own_maven_registry_profile():
    with pytest.raises(ms.ManualScanConflict, match='no scanner database volume is set') as refused:
        ms.assert_scanner_data_allowed(_settings(profile='corp-maven'), ['Dependency-Check'])
    assert 'MANUAL_SCAN_SCANNER_DB_VOLUME' in refused.value.user_message()
    with pytest.raises(ms.ManualScanConflict, match='Maven registry profile') as refused:
        ms.assert_scanner_data_allowed(_settings(MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME), ['Dependency-Check'])
    assert 'public Maven Central' in refused.value.user_message()
    ms.assert_scanner_data_allowed(_settings(profile='corp-maven', MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME),
                                   ['Dependency-Check'])
    # The feed off: nothing applies, with or without either.
    ms.assert_scanner_data_allowed(_settings(feed=False), ['Dependency-Check'])


def test_the_job_build_reads_the_frozen_volume_and_profile():
    # Frozen empty: refused even though the live settings have both now.
    with pytest.raises(ms.ManualScanConflict, match='no scanner database volume is set'):
        _manifest({'scanner_db_volume': '', 'build_registry_profile': 'corp-maven'}, profile='corp-maven',
                  MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)
    with pytest.raises(ms.ManualScanConflict, match='Maven registry profile'):
        _manifest({'scanner_db_volume': VOLUME, 'build_registry_profile': ''}, profile='corp-maven')
    # A job queued with the feed off, dispatched after it was switched on: refused, nothing was frozen for it.
    with pytest.raises(ms.ManualScanConflict, match='Maven registry profile'):
        _manifest({'scanner_db_volume': VOLUME, 'feed_mode': False, 'build_registry_profile': ''}, profile='corp-maven')
    # Manual scan 07-2: the build sandbox needs the profile itself (its address), not only its name: a snapshot from before
    # 07-2 has no `build_registry`, so the live profile is read.
    manifest = _manifest({'scanner_db_volume': VOLUME, 'build_registry_profile': 'corp-maven', 'feed_mode': True},
                         profile='corp-maven')
    assert '--noupdate' in _containers(manifest)['scanner-depcheck']['args']
    # An older job without the keys reads the live settings.
    _manifest({}, profile='corp-maven', MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)


def test_the_snapshot_freezes_the_profile_only_in_feed_mode_with_dependency_check():
    from services import manual_scan_scm_service as scm
    on = scm.build_config_snapshot(_settings(profile='corp-maven'), ['Dependency-Check', 'Trivy'])
    assert on['build_registry_profile'] == 'corp-maven'
    # Review F2: absent, not empty, when nothing is frozen, so a feed-off snapshot has the train's keys.
    assert 'build_registry_profile' not in scm.build_config_snapshot(_settings(profile='corp-maven'), ['Trivy'])
    assert 'build_registry_profile' not in scm.build_config_snapshot(_settings(feed=False, profile='corp-maven'),
                                                                     ['Dependency-Check'])


@pytest.mark.parametrize('url, public', [
    ('https://repo1.maven.org/maven2', True),
    ('https://repo.maven.apache.org/maven2/', True),
    ('https://search.maven.org/', True),
    ('https://central.sonatype.com/repository/maven-snapshots/', True),
    ('https://plugins.gradle.org/m2/', True),
    ('https://REPO1.MAVEN.ORG./maven2', True),
    ('https://Maven.Google.com./', True),                # review F3: case and a trailing dot
    ('https://eu.jitpack.io/', True),                    # a subdomain of a listed domain
    ('https://repo.spring.io/release/', True),
    ('https://nexus.jitpack.io.corp.example/', False),
    ('', True),
    ('not a url', True),
    ('https://nexus.corp.example/repository/maven-public/', False),
    ('https://artifactory.example.com/artifactory/maven', False),
    ('https://maven.org.corp.example/repo', False),
])
def test_public_build_registries(url, public):
    assert ms.is_public_build_registry(url) is public


def test_outside_an_application_context_there_is_no_own_registry():
    assert ms.own_build_registry_profile() == ''


# -- readiness without a database ---------------------------------------------------------------------------------------

def _row(settings):
    from services.scan_readiness_service import check_readiness
    rows = check_readiness(None, settings=settings, client=_Unavailable())['checks']
    return next((row for row in rows if row['key'] == 'depcheck_db'), None)


def test_readiness_blocks_dependency_check_in_feed_mode_without_the_volume_or_the_profile():
    scanners = dict(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check')
    blocked = _row(_settings(profile='corp-maven', **scanners))
    assert blocked['status'] == 'blocked' and 'MANUAL_SCAN_SCANNER_DB_VOLUME' in blocked['remediation']
    assert 'download its NVD data' in blocked['detail']
    no_profile = _row(_settings(MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME, **scanners))
    assert no_profile['status'] == 'blocked' and 'public Maven Central' in no_profile['detail']
    assert 'Package Registries' in no_profile['remediation']
    ready = _row(_settings(profile='corp-maven', MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME, **scanners))
    assert ready['status'] == 'ready' and VOLUME in ready['detail'] and 'asks no other host' in ready['detail']


def test_readiness_has_no_dependency_check_row_with_the_feed_off_and_no_volume_or_build_sca_off():
    assert _row(_settings(feed=False, MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check')) is None
    assert _row(_settings(MANUAL_SCAN_SCANNERS='Trivy,Dependency-Check', MANUAL_SCAN_BUILD_SCA_ENABLED='false')) is None
    assert _row(_settings(MANUAL_SCAN_SCANNERS='Trivy')) is None
    # Review F1: the feed off with the volume is still no Dependency-Check row; the volume is Trivy's and OSV-Scanner's.
    assert _row(_settings(feed=False, MANUAL_SCAN_SCANNERS='Dependency-Check',
                          MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)) is None


def test_the_scanner_db_row_does_not_speak_for_dependency_check_alone():
    from services.scan_readiness_service import check_readiness
    rows = check_readiness(None, settings=_settings(profile='corp-maven', MANUAL_SCAN_SCANNERS='Dependency-Check',
                                                    MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME),
                           client=_Unavailable())['checks']
    assert 'scanner_db' not in [row['key'] for row in rows]


# -- Connected features -------------------------------------------------------------------------------------------------

def _nvd(feed, **values):
    merged = dict(FEED_ON if feed else {}, MANUAL_SCAN_ENABLED='true', MANUAL_SCAN_BUILD_SCA_ENABLED='true', **values)
    path = next(path for path in outbound.PATHS if path.key == 'nvd')
    return path, path.state(_Service(merged))


def test_the_nvd_path_is_covered_by_the_three_sections_and_off_only_in_feed_mode():
    path, state = _nvd(False)
    assert state == outbound.ON
    assert path.feed.kind == outbound.COVERED
    assert path.feed.sections == ('nvd-datafeed', 'retirejs', 'dc-suppressions')
    # Review F1: the volume alone does not turn the path off, because it does not turn Dependency-Check offline.
    assert _nvd(False, MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)[1] == outbound.ON
    assert _nvd(True)[1] == outbound.OFF
    assert 'MANUAL_SCAN_SCANNER_DB_VOLUME' in path.switches
    from services import intel_feed_service as feed
    assert set(path.feed.sections) <= set(feed.SECTION_ORDER)


# -- with a database: the profile, queueing, readiness, the settings page -------------------------------------------------

class _Unreachable:
    @staticmethod
    def available():
        return False


class DependencyCheckFeedModeDatabaseTestCase(ManualScanTestBase):

    SCANNERS = 'Trivy,Dependency-Check'

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS=self.SCANNERS, MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                                 MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)

    def feed_on(self, **overrides):
        values = dict(FEED_ON, MANUAL_SCAN_SCANNERS=self.SCANNERS, MANUAL_SCAN_BUILD_SCA_ENABLED='true',
                      MANUAL_SCAN_BUILD_IMAGE=BUILD_IMAGE)
        values.update(overrides)
        self.enable_manual_scans(**values)

    def feed_ready(self):
        """The feed on, the volume set and an own Maven registry profile: the state in which the readiness row speaks."""
        self.feed_on(MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)
        self.registry('corp-maven', 'https://nexus.corp.example/repository/maven-public/')

    def registry(self, name, base_url, *, ecosystem='maven', enabled=True):
        from models import db
        from models.native import NativePackageRegistry
        protocol = {'maven': 'maven_layout', 'npm': 'npm_registry'}[ecosystem]
        db.session.add(NativePackageRegistry(name=name, ecosystem=ecosystem, protocol=protocol, base_url=base_url,
                                             enabled=enabled))
        db.session.commit()

    # -- the installation's own registry profile (K7) --------------------------------------------------------------------

    def test_the_own_profile_is_the_first_enabled_maven_profile_not_on_public_central(self):
        self.assertEqual(ms.own_build_registry_profile(), '')
        self.registry('central', 'https://repo1.maven.org/maven2')
        self.registry('npm-corp', 'https://npm.corp.example/', ecosystem='npm')
        self.registry('maven-off', 'https://nexus.corp.example/old/', enabled=False)
        self.assertEqual(ms.own_build_registry_profile(), '')
        self.registry('corp-maven', 'https://nexus.corp.example/repository/maven-public/')
        self.registry('corp-maven-2', 'https://artifactory.corp.example/maven/')
        self.assertEqual(ms.own_build_registry_profile(), 'corp-maven')
        self.assertEqual(ms.get_settings().build_registry_profile, 'corp-maven')

    # -- queueing ------------------------------------------------------------------------------------------------------

    def test_queueing_in_feed_mode_without_an_own_registry_is_refused_and_nothing_is_queued(self):
        from models.manual_scan import ManualScanJob
        self.feed_on(MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)
        self.registry('central', 'https://repo.maven.apache.org/maven2/')
        with self.assertRaises(ms.ManualScanConflict) as refused:
            self.enqueue(scanners=['Dependency-Check'])
        self.assertIn('Maven registry profile', refused.exception.user_message())
        self.assertEqual(ManualScanJob.query.count(), 0)

    def test_queueing_in_feed_mode_without_the_volume_is_refused(self):
        self.feed_on()
        self.registry('corp-maven', 'https://nexus.corp.example/repository/maven-public/')
        with self.assertRaises(ms.ManualScanConflict) as refused:
            self.enqueue(scanners=['Dependency-Check'])
        self.assertIn('no scanner database volume is set', refused.exception.user_message())

    def test_queueing_in_feed_mode_with_both_freezes_the_profile_and_builds_an_offline_job(self):
        self.feed_on(MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)
        self.registry('corp-maven', 'https://nexus.corp.example/repository/maven-public/')
        job = self.enqueue(scanners=['Dependency-Check'])
        self.assertEqual(job.config_snapshot['build_registry_profile'], 'corp-maven')
        self.assertEqual(job.config_snapshot['scanner_db_volume'], VOLUME)
        manifest = k8s.build_job_manifest(job, job.tasks, callback_base_url='https://secops.example',
                                          callback_secret='cb', clone_secret='clone',
                                          settings=ms.get_settings())
        depcheck = _containers(manifest)['scanner-depcheck']
        self.assertIn('--noupdate', depcheck['args'])
        self.assertFalse([arg for arg in depcheck['args'] if 'http' in arg.lower()])

    def test_with_the_feed_off_queueing_freezes_no_profile(self):
        job = self.enqueue(scanners=['Dependency-Check'])
        self.assertNotIn('build_registry_profile', job.config_snapshot)
        self.assertFalse(job.config_snapshot['feed_mode'])

    # -- the settings page --------------------------------------------------------------------------------------------

    def switch_build_sca_on(self, uid):
        from models import SystemSetting, db
        admin = self.make_user(uid, role='admin')
        self.login(admin.id)
        response = self.client.post('/config/settings/update', data={
            'MANUAL_SCAN_BUILD_SCA_ENABLED': 'true', 'active_category': 'scans'}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        db.session.expire_all()
        return response.get_data(as_text=True), db.session.get(SystemSetting, 'MANUAL_SCAN_BUILD_SCA_ENABLED').value

    def test_the_build_sca_switch_needs_an_own_registry_in_feed_mode(self):
        self.feed_on(MANUAL_SCAN_BUILD_SCA_ENABLED='false', MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)
        html, value = self.switch_build_sca_on('dc-admin-1')
        self.assertIn('no Maven registry profile of your own is enabled', html)
        self.assertEqual(value, 'false')

    def test_the_build_sca_switch_saves_in_feed_mode_with_the_volume_and_an_own_registry(self):
        self.feed_on(MANUAL_SCAN_BUILD_SCA_ENABLED='false', MANUAL_SCAN_SCANNER_DB_VOLUME=VOLUME)
        self.registry('corp-maven', 'https://nexus.corp.example/repository/maven-public/')
        _html, value = self.switch_build_sca_on('dc-admin-2')
        self.assertEqual(value, 'true')

    # -- readiness: the age of the NVD data the last scan read ------------------------------------------------------------

    def depcheck_task(self, db_version, *, status=None, finished=None):
        """A finished job with one Dependency-Check task that recorded `db_version` (one task per scanner and job, one
        active job per Environment: the job is finished and its slot released, so the next one can be queued)."""
        from models import db
        from models.manual_scan import ManualScanTask
        job = self.enqueue(scanners=['Trivy'])
        job.status = ms.SUCCEEDED
        ms.release_active_slot(db.session, self.environment.id, job_id=job.id)
        db.session.add(ManualScanTask(
            job_id=job.id, scanner='Dependency-Check', db_version=db_version,
            status=status or ManualScanTask.STATUS_SUCCEEDED, expected_report_kinds=['r'], scope_paths=[],
            finished_at=finished or datetime.now(timezone.utc)))
        db.session.commit()

    def record_feed_nvd(self, sequence, as_of):
        from models import db
        from models.native import NativeIntelFeedApply
        from services import intel_feed_service as feed
        db.session.add(NativeIntelFeedApply(
            sequence=sequence, kind='snapshot', status=feed.SUCCESS, started_at=datetime.now(timezone.utc),
            finished_at=datetime.now(timezone.utc), source='upload',
            sections={'nvd-datafeed': {'status': feed.RECORDED, 'kind': 'full', 'sequence': sequence,
                                       'as_of': f'{as_of:%Y-%m-%dT%H:%M:%SZ}', 'files': {}}}))
        db.session.commit()

    def readiness(self):
        from models import db
        from services.scan_readiness_service import check_readiness
        return check_readiness(db.session, settings=ms.get_settings(), client=_Unreachable())

    def readiness_row(self):
        return next(row for row in self.readiness()['checks'] if row['key'] == 'depcheck_db')

    def stamp(self, days):
        return (datetime.now(timezone.utc) - timedelta(days=days)).replace(microsecond=0)

    def test_no_scan_yet_is_ready_with_a_sentence(self):
        self.feed_ready()
        row = self.readiness_row()
        self.assertEqual(row['status'], 'ready')
        self.assertIn('No Dependency-Check scan has recorded a database date yet', row['detail'])

    def test_a_database_older_than_thirty_days_is_a_warning_and_the_scan_still_runs(self):
        self.feed_ready()
        self.depcheck_task(f'depcheck {self.stamp(29):%Y-%m-%dT%H:%M:%S} (dc 12.2.2, feed 3)')
        row = self.readiness_row()
        self.assertEqual(row['status'], 'ready')
        self.assertIn('(29 days old)', row['detail'])
        self.depcheck_task(f'depcheck {self.stamp(40):%Y-%m-%dT%H:%M:%S} (dc 12.2.2, feed 3)',
                           finished=datetime.now(timezone.utc) + timedelta(minutes=1))
        row = self.readiness_row()
        self.assertEqual(row['status'], 'warning')
        self.assertIn('(40 days old)', row['detail'])
        self.assertIn('30 days', row['remediation'])
        # K4: a warning, never a block, so the scan control stays (only a blocked row hides it).
        readiness = self.readiness()
        self.assertNotEqual(readiness['status'], 'blocked')
        self.assertIn('depcheck_db', readiness['warnings'])

    def test_a_refused_start_is_a_warning_naming_the_updater(self):
        from models.manual_scan import ManualScanTask
        self.feed_ready()
        self.depcheck_task('depcheck db_version_mismatch: 12.1.0 != 12.2.2', status=ManualScanTask.STATUS_FAILED)
        row = self.readiness_row()
        self.assertEqual(row['status'], 'warning')
        self.assertIn('another Dependency-Check version', row['detail'])
        self.assertIn('updater', row['remediation'])
        self.depcheck_task('depcheck no_database', status=ManualScanTask.STATUS_FAILED,
                           finished=datetime.now(timezone.utc) + timedelta(minutes=1))
        self.assertIn('holds no Dependency-Check database yet', self.readiness_row()['detail'])

    def test_newer_nvd_data_in_the_feed_is_a_note(self):
        self.feed_ready()
        used = self.stamp(3)
        self.depcheck_task(f'depcheck {used:%Y-%m-%dT%H:%M:%S} (dc 12.2.2, feed 3)')
        self.record_feed_nvd(3, used)
        self.assertNotIn('newer NVD data', self.readiness_row()['detail'])
        self.record_feed_nvd(4, used + timedelta(days=1))
        row = self.readiness_row()
        self.assertIn('newer NVD data than that database', row['detail'])
        self.assertIn('package 4', row['detail'])
        self.assertEqual(row['status'], 'ready')                                         # advisory only
        from models import db
        from services import intel_feed_service as feed
        self.assertEqual(feed.depcheck_reference(db.session)['sequence'], 4)

    def test_the_data_sources_page_dates_the_nvd_row_from_the_last_scan(self):
        from models import db
        from services.scan_readiness_service import depcheck_database_date
        self.assertIsNone(depcheck_database_date(db.session))
        used = self.stamp(5)
        self.depcheck_task(f'depcheck {used:%Y-%m-%dT%H:%M:%S} (dc 12.2.2, feed 3)')
        self.depcheck_task('osv offline 2026-01-01T00:00:00 (1 ecosystem)')            # not the runner's DC format
        self.assertEqual(depcheck_database_date(db.session), used)

    def test_the_sentences_are_in_turkish_for_a_turkish_reader(self):
        from flask_babel import force_locale
        self.feed_on()
        with force_locale('tr'):
            row = self.readiness_row()
        self.assertEqual(row['status'], 'blocked')
        self.assertNotIn('The intel feed is on', row['detail'])
        self.assertIn('MANUAL_SCAN_SCANNER_DB_VOLUME', row['remediation'])
