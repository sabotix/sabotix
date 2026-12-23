"""INT-02 part 3: applying an intel feed package (services/intel_feed_service.apply_feed), against PostgreSQL.

Checked here:
- a snapshot bundle goes through today's ingest functions with mode='feed' (ingest_kev_file, ingest_advisory_file,
  ingest_content_index, ingest_epss_file): n_vuln_intel, n_advisory_intel and n_package_versions fill, each section
  is recorded on n_intel_feed_apply, the run is audited and feed_status shows it;
- ADV-15's test package, embedded unchanged, gives the 18 research pairs the same outcome as loading it directly;
- a KEV catalog the ingest refuses fails the kev section only (the run is partial); so does a blob with the wrong
  digest or size, or a missing one;
- the same bundle twice is refused as not newer; forced, it changes nothing and skips the unchanged KEV and EPSS;
- an older package is refused unless forced, and a forced older one is audited as a rollback;
- a delta without its snapshot is refused ("snapshot needed"); an unknown section is skipped with a warning; an
  attribution file without a section's entry refuses the package before anything is applied;
- two applies at once (two threads, two sessions): the second cannot take the lock; a run a dead process left
  running is closed by the next apply;
- the advisory sweeps run after the advisory sections and before EPSS (mocked);
- INT-03 part 3: a blob a download source cannot deliver (BlobUnavailable at open(), or a read that breaks off
  carrying one) fails its own section, named by its logical path, with nothing recorded as a refusal; an attribution
  file it cannot deliver makes apply_feed raise with nothing recorded; no transaction is open while a blob is
  fetched; a bundle's own read error keeps its text;
- migration 181 runs again safely.

Every key is made by the test (tests/intel_feed_support.py).
"""
import json
import os
import sys
import threading
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_service as feed
from tests import pg_support
from tests import test_adv_15_content_index_package as adv15
from tests.intel_feed_support import FeedBuilder, FeedSigner, epss_csv, kev_catalog, osv_record, osv_zip

KEV_CVES = [f'CVE-2026-{number:04d}' for number in range(1, 31)]
ADVISORIES = {'GHSA-mvn1-aaaa-bbbb', 'GHSA-npm1-aaaa-bbbb', 'GHSA-ghsa-aaaa-bbbb'}


def _snapshot(sequence=1, *, kev=None):
    builder = FeedBuilder(sequence=sequence)
    builder.kev(kev_catalog(kev or KEV_CVES[:3]))
    builder.osv('Maven', osv_zip([osv_record('GHSA-mvn1-aaaa-bbbb', 'CVE-2026-1001', 'Maven', 'org.example:lib',
                                             '1.2.0')]), records=1)
    builder.osv('npm', osv_zip([osv_record('GHSA-npm1-aaaa-bbbb', 'CVE-2026-1002', 'npm', 'left-pad', '2.0.0')]))
    builder.ghsa(osv_zip([osv_record('GHSA-ghsa-aaaa-bbbb', 'CVE-2026-1003', 'PyPI', 'requests', '2.31.0')],
                         prefix='advisories/github-reviewed/2026/09/GHSA-ghsa-aaaa-bbbb/'))
    builder.content_index(adv15._package({'maven': [{'package': 'org.example:lib', 'versions': ['1.0', '1.2.0']}]},
                                         snapshot=f'feed-{sequence}').getvalue())
    builder.epss(epss_csv([('CVE-2026-0001', 0.42), ('CVE-2026-1001', 0.07)]))
    builder.osv_scanner()
    builder.trivy_db()
    return builder


def _blob(builder, path):
    return builder.blobs[next(entry['sha256'] for entry in builder.files if entry['path'] == path)]


class _FeedCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)
        cls.signer = FeedSigner()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        self.sweeps = [mock.patch('services.advisory_verdict_service.run_advisory_verdict_sweep'),
                       mock.patch('services.advisory_content_service.run_advisory_content_sweep')]
        self.verdict_sweep, self.content_sweep = (patcher.start() for patcher in self.sweeps)

    def tearDown(self):
        for patcher in self.sweeps:
            patcher.stop()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog
        from models.native import (NativeAdvisoryIntel, NativeArtifactContentIndex, NativeCveSourceRecord,
                                   NativeIntelFeedApply, NativePackageVersions, NativeVulnIntel,
                                   NativeVulnIntelIngestLog)
        for model in (NativeIntelFeedApply, NativeVulnIntelIngestLog, NativeVulnIntel, NativeAdvisoryIntel,
                      NativeCveSourceRecord, NativePackageVersions, NativeArtifactContentIndex, AuditLog):
            self.db.session.query(model).delete()
        self.db.session.commit()

    def apply(self, builder, *, bundle=None, ecosystems=('Maven', 'npm'), **kwargs):
        bundle = bundle if bundle is not None else builder.bundle(self.signer)
        with feed.BundleBlobSource(bundle) as source:
            manifest = feed.verify_bundle(source, keys=(self.signer.key,))
            return feed.apply_feed(manifest, source, self.db.session, source=kwargs.pop('source', 'upload'),
                                   ecosystems=None if ecosystems is None else list(ecosystems), **kwargs)

    def query(self, model):
        return self.db.session.query(model)

    def counts(self):
        from models.native import (NativeAdvisoryIntel, NativeArtifactContentIndex, NativeCveSourceRecord,
                                   NativePackageVersions, NativeVulnIntel)
        return {model.__tablename__: self.query(model).count()
                for model in (NativeVulnIntel, NativeAdvisoryIntel, NativePackageVersions,
                              NativeArtifactContentIndex, NativeCveSourceRecord)}

    def listed(self):
        from models.native import NativeVulnIntel
        return {row.cve for row in self.query(NativeVulnIntel).filter_by(kev_listed=True)}

    def audits(self, action):
        from models import AuditLog
        return self.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


class ApplySnapshotTestCase(_FeedCase):

    def _people(self):
        from models import User
        from models.native import NativeAppUser
        user = self.db.session.get(User, 'int02-admin')
        if user is None:
            user = User(id='int02-admin', name='Feed Admin', email='int02-admin@example.com')
            user.role = 'admin'
            self.db.session.add(user)
        app_user = self.query(NativeAppUser).filter_by(username='int02-admin').first()
        if app_user is None:
            app_user = NativeAppUser(username='int02-admin', email='int02-admin@example.com', first_name='Feed',
                                     last_name='Admin')
            self.db.session.add(app_user)
        self.db.session.commit()
        return user, app_user

    def test_a_snapshot_goes_through_todays_ingest_functions(self):
        from models.native import (NativeAdvisoryIntel, NativeIntelFeedApply, NativePackageVersions,
                                   NativeVulnIntel, NativeVulnIntelIngestLog)
        user, app_user = self._people()
        result = self.apply(_snapshot(), actor=user, uploaded_by_id=app_user.id)

        self.assertEqual(result.status, 'success')
        self.assertEqual({name: entry['status'] for name, entry in result.sections.items()}, {
            'kev': 'applied', 'osv/Maven': 'applied', 'osv/npm': 'applied', 'ghsa': 'applied',
            'content-index': 'applied', 'epss': 'applied', 'osv-scanner': 'recorded', 'trivy-db': 'recorded'})
        self.assertEqual((result.succeeded, result.failed), (8, 0))

        logs = self.query(NativeVulnIntelIngestLog).all()
        self.assertEqual({(log.mode, log.uploaded_by_id) for log in logs}, {('feed', app_user.id)})
        self.assertEqual(sorted(log.source for log in logs),
                         ['advisory', 'advisory', 'advisory', 'content_index', 'epss', 'kev'])
        self.assertEqual(self.listed(), set(KEV_CVES[:3]))
        self.assertAlmostEqual(self.db.session.get(NativeVulnIntel, 'CVE-2026-0001').epss_score, 0.42)
        self.assertEqual({row.advisory_id for row in self.query(NativeAdvisoryIntel)}, ADVISORIES)
        versions = self.query(NativePackageVersions).filter_by(ecosystem='maven', package='org.example:lib').one()
        self.assertEqual((versions.versions, versions.source), (['1.0', '1.2.0'], 'feed:feed-1'))

        run = self.query(NativeIntelFeedApply).one()
        self.assertEqual((run.status, run.sequence, run.kind, run.key_id, run.source, run.forced),
                         ('success', 1, 'snapshot', self.signer.key_id, 'upload', False))
        self.assertEqual((run.uploaded_by_id, run.manifest['sequence'], run.error), (app_user.id, 1, None))
        self.assertIsNotNone(run.finished_at)
        self.assertEqual(len(run.attribution['sources']), 7)

        audit = self.audits('intel_feed_applied')
        self.assertEqual(len(audit), 1)
        self.assertEqual((audit[0].actor_type, audit[0].user_id, audit[0].target_type, audit[0].target_id),
                         ('human', 'int02-admin', 'intel_feed', '1'))
        self.assertIn('Intel feed snapshot 1 applied from upload: success', audit[0].detail)

        status = feed.feed_status(self.db.session)
        self.assertEqual((status['applied']['sequence'], status['applied']['snapshot_sequence']), (1, 1))
        self.assertIsNone(status['running'])
        self.assertIsNone(status['last_failure'])
        self.assertEqual(status['sections']['kev']['applied']['source_version'], '2026.09.29')
        self.assertEqual(status['sections']['osv/Maven']['applied']['records'], 1)
        self.assertEqual(status['scanner_refs']['osv-scanner']['layout'],
                         {'osv/osv-scalibr/Maven/all.zip': 'osv/Maven/all.zip',
                          'osv/osv-scalibr/npm/all.zip': 'osv/npm/all.zip'})
        self.assertEqual(status['scanner_refs']['trivy-db']['db']['digest'], 'sha256:' + '1' * 64)
        self.assertEqual({source['section'] for source in status['attribution']},
                         {'kev', 'osv/Maven', 'osv/npm', 'ghsa', 'content-index', 'epss', 'trivy-db'})

    def test_an_ecosystem_this_installation_does_not_sync_is_skipped(self):
        from models.native import NativeAdvisoryIntel
        result = self.apply(_snapshot(), ecosystems=['maven'])
        self.assertEqual(result.sections['osv/npm'], {'status': 'skipped', 'reason': 'not_selected', 'kind': 'full',
                                                      'sequence': 1, 'as_of': result.sections['osv/npm']['as_of'],
                                                      'source_version': 'etag-npm'})
        self.assertEqual(result.status, 'success')
        self.assertEqual({row.advisory_id for row in self.query(NativeAdvisoryIntel)},
                         ADVISORIES - {'GHSA-npm1-aaaa-bbbb'})

    def test_without_a_list_the_installations_ecosystem_setting_decides(self):
        from services.settings_service import SettingsService
        SettingsService().set('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm,PyPI')
        try:
            result = self.apply(_snapshot(), ecosystems=None)
        finally:
            SettingsService().set('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm,PyPI,Maven,NuGet,Go')
        self.assertEqual((result.sections['osv/Maven']['status'], result.sections['osv/npm']['status']),
                         ('skipped', 'applied'))


class ScannerDumpDatesTestCase(_FeedCase):
    """INT-02-F6: the recorded `osv-scanner` section keeps the date of each dump (`dumps`, from
    `osv.ecosystems.<Eco>.as_of`), so readiness can tell one stale ecosystem from a fresh one. Fields are only added: a
    record without them reads as before."""

    OLD, NEW, PACKAGE = '2026-09-20T04:00:00Z', '2026-09-29T08:00:00Z', '2026-09-30T06:30:00.250000Z'

    def _dumped(self, sequence=1, *, npm=OLD, maven=NEW, package_as_of=None):
        builder = _snapshot(sequence)
        for name, stamp in (('npm', npm), ('Maven', maven)):
            if stamp is None:
                del builder.sections['osv']['ecosystems'][name]['as_of']
            else:
                builder.sections['osv']['ecosystems'][name]['as_of'] = stamp
        if package_as_of:
            builder.sections['osv-scanner']['as_of'] = package_as_of
        return builder

    def test_a_snapshot_records_each_dumps_own_date(self):
        result = self.apply(self._dumped(package_as_of=self.NEW))
        recorded = result.sections['osv-scanner']
        self.assertEqual(recorded['dumps'], {'Maven': self.NEW, 'npm': self.OLD})
        self.assertEqual(recorded['as_of'], self.NEW)                      # the package-level date is unchanged
        reference = feed.osv_scanner_reference(self.db.session)
        self.assertEqual({eco: f'{when:%Y-%m-%dT%H:%M:%S}Z' for eco, when in reference['dumps'].items()},
                         {'Maven': self.NEW, 'npm': self.OLD})
        self.assertEqual(f"{reference['as_of']:%Y-%m-%d}", '2026-09-29')

    def test_a_dump_without_a_date_of_its_own_takes_the_packages(self):
        result = self.apply(self._dumped(npm=None, package_as_of=self.PACKAGE))
        self.assertEqual(result.sections['osv-scanner']['dumps'], {'Maven': self.NEW, 'npm': self.PACKAGE})

    def test_no_date_anywhere_stores_no_dumps_and_the_record_reads_as_before(self):
        result = self.apply(self._dumped(npm=None, maven='not a date'))
        recorded = result.sections['osv-scanner']
        self.assertEqual(recorded['status'], 'recorded')
        self.assertNotIn('dumps', recorded)
        self.assertEqual(recorded['layout'], {'osv/osv-scalibr/Maven/all.zip': 'osv/Maven/all.zip',
                                              'osv/osv-scalibr/npm/all.zip': 'osv/npm/all.zip'})

    def test_a_record_without_dumps_gives_an_empty_per_dump_map(self):
        from models.native import NativeIntelFeedApply
        self.apply(self._dumped(package_as_of=self.NEW))
        row = self.query(NativeIntelFeedApply).one()
        sections = dict(row.sections)
        sections['osv-scanner'] = {key: value for key, value in sections['osv-scanner'].items() if key != 'dumps'}
        row.sections = sections                                   # what a record written before INT-02-F6 looks like
        self.db.session.commit()
        reference = feed.osv_scanner_reference(self.db.session)
        self.assertEqual((reference['dumps'], f"{reference['as_of']:%Y-%m-%d}"), ({}, '2026-09-29'))

    def _delta(self, sequence=2, *, maven_as_of=None):
        snapshot = _snapshot(1)
        delta = FeedBuilder(sequence=sequence, kind='delta', base_sequence=1)
        for ecosystem in ('Maven', 'npm'):                        # a delta lists the base's dumps and does not carry them
            delta.add_file(f'osv/{ecosystem}/all.zip', _blob(snapshot, f'osv/{ecosystem}/all.zip'), 'application/zip')
        if maven_as_of:
            delta.osv('Maven', osv_zip([osv_record('GHSA-mvn3-aaaa-bbbb', 'CVE-2026-3001', 'Maven', 'org.example:lib',
                                                   '1.3.0')]))
            delta.sections['osv']['ecosystems']['Maven']['as_of'] = maven_as_of
        delta.osv_scanner(layout={f'osv/osv-scalibr/{eco}/all.zip': f'osv/{eco}/all.zip' for eco in ('Maven', 'npm')})
        return delta

    def test_a_delta_dates_the_dumps_by_its_base_and_the_newer_date_of_what_it_touched(self):
        self.apply(self._dumped(package_as_of=self.NEW))
        newest = '2026-10-01T09:00:00Z'
        result = self.apply(self._delta(maven_as_of=newest))
        self.assertEqual(result.sections['osv-scanner']['dumps'], {'Maven': newest, 'npm': self.OLD})
        untouched = self.apply(self._delta(sequence=3))
        self.assertEqual(untouched.sections['osv-scanner']['dumps'], {'Maven': self.NEW, 'npm': self.OLD})

    def test_a_delta_whose_base_recorded_no_dates_records_none(self):
        self.apply(_snapshot(1))
        from models.native import NativeIntelFeedApply
        row = self.query(NativeIntelFeedApply).one()
        sections = dict(row.sections)
        sections['osv-scanner'] = {key: value for key, value in sections['osv-scanner'].items() if key != 'dumps'}
        row.sections = sections
        self.db.session.commit()
        result = self.apply(self._delta())
        self.assertEqual(result.sections['osv-scanner']['status'], 'recorded')
        self.assertNotIn('dumps', result.sections['osv-scanner'])


class ContentIndexThroughTheFeedTestCase(adv15._PackageCase):
    """ADV-15's own test package, embedded in a feed package unchanged, gives the research pairs their outcome."""

    def test_the_research_pairs_give_their_outcome_from_the_feed_alone(self):
        acs = adv15.acs
        signer = FeedSigner()
        versions, paths = adv15._fixture_records()
        builder = FeedBuilder(sequence=1)
        builder.content_index(adv15._package(versions, paths, snapshot='feed-1').getvalue())
        with mock.patch('services.advisory_verdict_service.run_advisory_verdict_sweep'), \
                mock.patch('services.advisory_content_service.run_advisory_content_sweep'), \
                feed.BundleBlobSource(builder.bundle(signer)) as source:
            manifest = feed.verify_bundle(source, keys=(signer.key,))
            result = feed.apply_feed(manifest, source, self.db.session, source='upload', ecosystems=[])
        self.assertEqual(result.status, 'success')
        counts = result.sections['content-index']['content_index']
        self.assertEqual((counts['versions'], counts['paths_added'], counts['rejected'], counts['source']),
                         (sum(len(v) for v in versions.values()), sum(len(v) for v in paths.values()), 0,
                          'feed:feed-1'))

        self.assertEqual(len(adv15.EXAMPLES), 18)
        refuse = {e: adv15._refuse for e in acs.SUPPORTED_ECOSYSTEMS}
        with mock.patch.dict(acs._FETCHERS, refuse), mock.patch.dict(acs._VERSION_LISTERS, refuse):
            for ex in adv15.EXAMPLES:
                with self.subTest(finding=ex['finding_package'], advisory=ex['advisory_package']):
                    evidence = acs.check_pair(self._local(), ex['ecosystem'], ex['finding_package'],
                                              ex['finding_version'], ex['advisory_package'],
                                              ex['vulnerable_version_ranges'])
                    if ex['expected_outcome'] == acs.NO_CODE:
                        self.assertEqual(evidence['outcome'], acs.NO_CODE)
                        continue
                    if adv15._versions(ex['ecosystem'], ex['advisory_package']) is None:
                        self.assertEqual((evidence['outcome'], evidence.get('reason')), (acs.UNAVAILABLE, 'no_index'))
                        continue
                    self.assertEqual(evidence['outcome'], ex['expected_outcome'])
                    self.assertEqual(evidence['advisory_version'], ex['advisory_version_chosen'])
                    self.assertEqual({evidence['finding_source'], evidence['advisory_source'],
                                      evidence['versions_source']}, {'feed:feed-1'})


class SectionFailureTestCase(_FeedCase):

    def test_a_kev_catalog_the_ingest_refuses_fails_its_section_only(self):
        from models.native import NativeAdvisoryIntel, NativeIntelFeedApply
        self.assertEqual(self.apply(_snapshot(1, kev=KEV_CVES)).status, 'success')
        self.assertEqual(len(self.listed()), 30)

        shrunk = FeedBuilder(sequence=2)           # a catalog that would unlist 28 of 30 at once: fail-closed
        shrunk.kev(kev_catalog(KEV_CVES[:2], version='2026.09.30'))
        shrunk.osv('Maven', osv_zip([osv_record('GHSA-mvn2-aaaa-bbbb', 'CVE-2026-2001', 'Maven', 'org.example:other',
                                                '3.0')]))
        result = self.apply(shrunk)
        self.assertEqual(result.status, 'partial')
        self.assertEqual((result.sections['kev']['status'], result.sections['osv/Maven']['status']),
                         ('failed', 'applied'))
        self.assertIn('it would unlist 28 of 30 listed CVEs', result.sections['kev']['error'])
        self.assertEqual(result.sections['kev']['error_i18n']['msgid'],
                         'The KEV catalog was not applied: %(reason)s')
        self.assertEqual(len(self.listed()), 30)
        self.assertEqual(self.query(NativeAdvisoryIntel).filter_by(advisory_id='GHSA-mvn2-aaaa-bbbb').count(), 1)
        run = self.query(NativeIntelFeedApply).filter_by(sequence=2).one()
        self.assertEqual((run.status, run.error), ('partial', 'Sections that failed: kev (1 of 2).'))

        cut = FeedBuilder(sequence=3)              # cut short in production, digest taken of the cut file
        cut.kev(kev_catalog(KEV_CVES)[:-40])
        result = self.apply(cut)
        self.assertEqual((result.status, result.sections['kev']['status']), ('failed', 'failed'))
        self.assertIn('not valid JSON', result.sections['kev']['error'])
        self.assertEqual(len(self.listed()), 30)
        self.assertEqual(feed.feed_status(self.db.session)['applied']['sequence'], 2)
        # Audited for what happened: sequence 2 applied in part, sequence 3 applied nothing.
        self.assertEqual([audit.target_id for audit in self.audits('intel_feed_applied')], ['1', '2'])
        [failed] = self.audits('intel_feed_failed')
        self.assertEqual(failed.target_id, '3')
        self.assertIn('nothing applied; kev failed', failed.detail)

    def test_a_blob_with_the_wrong_digest_size_or_missing_fails_its_section_only(self):
        from models.native import NativeAdvisoryIntel, NativeVulnIntel
        builder = _snapshot()
        maven = builder.sections['osv']['ecosystems']['Maven']['files'][0]
        ghsa = builder.sections['ghsa']['files'][0]
        epss = builder.sections['epss']['files'][0]
        bundle = builder.bundle(self.signer, omit=(epss,), replace={
            maven: b'X' * len(_blob(builder, maven)),          # same size, other bytes
            ghsa: _blob(builder, ghsa) + b'trailing'})           # longer than the manifest says
        result = self.apply(builder, bundle=bundle)
        self.assertEqual(result.status, 'partial')
        failed = {name: entry['error'] for name, entry in result.sections.items() if entry['status'] == 'failed'}
        self.assertEqual(failed, {
            'osv/Maven': 'osv/Maven/all.zip does not match its digest in the manifest.',
            'ghsa': 'ghsa/github-reviewed.zip is not the size the manifest gives.',
            'epss': 'epss/epss_scores.csv.gz is not in the package.'})
        self.assertEqual({row.advisory_id for row in self.query(NativeAdvisoryIntel)}, {'GHSA-npm1-aaaa-bbbb'})
        self.assertIsNone(self.query(NativeVulnIntel).filter(NativeVulnIntel.epss_score.isnot(None)).first())
        self.assertEqual(self.listed(), set(KEV_CVES[:3]))

    def test_an_unknown_section_is_skipped_with_a_warning(self):
        builder = FeedBuilder(sequence=1)
        builder.kev(kev_catalog(KEV_CVES[:2]))
        builder.section('future-thing', {'kind': 'full', 'files': ['kev/known_exploited_vulnerabilities.json']})
        with self.assertLogs('services.intel_feed_service', level='WARNING') as logs:
            result = self.apply(builder)
        self.assertEqual(result.sections['future-thing'],
                         {'status': 'skipped', 'reason': 'unknown_section', 'sequence': 1})
        self.assertEqual((result.status, result.sections['kev']['status']), ('success', 'applied'))
        self.assertTrue(any("unknown section 'future-thing'" in line for line in logs.output))

    def test_a_malformed_section_fails_on_its_own(self):
        builder = _snapshot()
        builder.sections['epss']['kind'] = 'delta'                       # EPSS is always the full file
        builder.sections['osv-scanner']['layout'] = {'osv/osv-scalibr/Go/all.zip': 'osv/Go/all.zip'}
        result = self.apply(builder)
        self.assertEqual(result.sections['epss']['error'],
                         'The epss section has kind delta, which is not allowed here.')
        self.assertEqual(result.sections['osv-scanner']['error'],
                         'The osv-scanner section names osv/Go/all.zip, which the manifest does not list.')
        self.assertEqual((result.status, result.sections['kev']['status']), ('partial', 'applied'))


class _BreakingStream:
    """A blob stream that hands out a few bytes, then raises an OSError: with `unavailable` set, the way INT-03's
    download stream reports a body it could not resume; without, a plain read error."""

    def __init__(self, stream, unavailable=None):
        self.stream, self.unavailable, self.reads = stream, unavailable, 0

    def read(self, amount=-1):
        self.reads += 1
        if self.reads > 1:
            error = OSError('connection reset by peer')
            if self.unavailable is not None:
                error.unavailable = self.unavailable
            raise error
        return self.stream.read(min(amount, 10))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stream.close()


class _DownloadLikeSource:
    """The bundle's blobs, as a download source would deliver them: some are unavailable at open(), some break off
    while read. It notes whether the session had a transaction open at each open()."""

    UNAVAILABLE = '%(path)s could not be downloaded (%(problem)s, reference %(reference)s).'

    def __init__(self, bundle, session, *, unavailable=(), broken=(), damaged=()):
        self.bundle, self.session = bundle, session
        self.unavailable, self.broken, self.damaged = set(unavailable), set(broken), set(damaged)
        self.in_transaction = []

    def error(self, sha256):
        return feed.BlobUnavailable('network', self.UNAVAILABLE, path=f'blobs/sha256/{sha256}',
                                    problem='ConnectTimeout', reference='0123456789ab')

    def open(self, sha256, size):
        self.in_transaction.append(self.session().in_transaction())    # the thread's Session, not the proxy
        if sha256 in self.unavailable:
            raise self.error(sha256)
        stream = self.bundle.open(sha256, size)
        if sha256 in self.broken:
            return _BreakingStream(stream, self.error(sha256))
        if sha256 in self.damaged:
            return _BreakingStream(stream)
        return stream


class BlobUnavailableTestCase(_FeedCase):
    """INT-03 part 3: a download source that cannot deliver a blob now. Its section fails on its own, naming the blob
    by its logical path, and nothing is recorded as a refusal: the package is not at fault. An attribution file that
    cannot be delivered makes apply_feed raise with nothing recorded, for the download run to record. A transaction is
    never open while a blob is fetched. A bundle's own read error keeps today's text."""

    def download(self, builder, *, ecosystems=('Maven', 'npm'), **faults):
        bundle = builder.bundle(self.signer)                # adds attribution.json to the builder's files
        digests = {entry['path']: entry['sha256'] for entry in builder.files}
        with feed.BundleBlobSource(bundle) as source:
            manifest = feed.verify_bundle(source, keys=(self.signer.key,))
            self.blobs = _DownloadLikeSource(source, self.db.session, **{
                name: {digests[path] for path in paths} for name, paths in faults.items()})
            return feed.apply_feed(manifest, self.blobs, self.db.session, source='download',
                                   ecosystems=list(ecosystems))

    def test_a_blob_unavailable_at_open_fails_its_section_only(self):
        from models.native import NativeIntelFeedApply
        result = self.download(_snapshot(), unavailable=['osv/Maven/all.zip'])
        self.assertEqual(result.status, 'partial')
        failed = {name: entry for name, entry in result.sections.items() if entry['status'] == 'failed'}
        self.assertEqual(list(failed), ['osv/Maven'])
        self.assertEqual(failed['osv/Maven']['error'],
                         'osv/Maven/all.zip could not be downloaded (ConnectTimeout, reference 0123456789ab).')
        self.assertEqual(failed['osv/Maven']['error_i18n'], {'msgid': _DownloadLikeSource.UNAVAILABLE, 'params': {
            'path': 'osv/Maven/all.zip', 'problem': 'ConnectTimeout', 'reference': '0123456789ab'}})
        self.assertEqual(result.sections['osv/npm']['status'], 'applied')
        self.assertEqual(self.query(NativeIntelFeedApply).one().status, 'partial')
        self.assertEqual(self.audits('intel_feed_rejected'), [])

    def test_a_download_that_breaks_off_fails_its_section_with_its_reason(self):
        result = self.download(_snapshot(), broken=['epss/epss_scores.csv.gz'])
        self.assertEqual((result.status, result.sections['epss']['status']), ('partial', 'failed'))
        self.assertEqual(result.sections['epss']['error'], 'epss/epss_scores.csv.gz could not be downloaded '
                                                           '(ConnectTimeout, reference 0123456789ab).')

    def test_a_bundle_read_error_keeps_todays_text(self):
        result = self.download(_snapshot(), damaged=['kev/known_exploited_vulnerabilities.json'])
        self.assertEqual(result.sections['kev']['error'],
                         'kev/known_exploited_vulnerabilities.json could not be read from the package.')
        self.assertEqual(result.sections['kev']['error_i18n']['msgid'], '%(path)s could not be read from the package.')

    def test_an_attribution_file_that_cannot_be_delivered_records_nothing(self):
        from models.native import NativeIntelFeedApply
        with self.assertRaises(feed.BlobUnavailable) as caught:
            self.download(_snapshot(), unavailable=['attribution.json'])
        self.assertEqual((caught.exception.reason, caught.exception.params['path']), ('network', 'attribution.json'))
        self.assertEqual(self.query(NativeIntelFeedApply).count(), 0)
        self.assertEqual((self.audits('intel_feed_rejected'), self.audits('intel_feed_failed')), ([], []))
        self.assertEqual(self.apply(_snapshot()).status, 'success')             # and the lock was released

    def test_no_transaction_is_open_while_a_blob_is_fetched(self):
        self.assertEqual(self.download(_snapshot()).status, 'success')
        # attribution, kev, osv/Maven, osv/npm (after the Maven ingest), ghsa, content-index, epss
        self.assertEqual(self.blobs.in_transaction, [False] * 7)


class OrderTestCase(_FeedCase):

    def test_the_same_bundle_twice_is_refused_and_forced_changes_nothing(self):
        from models.native import NativeIntelFeedApply
        builder = _snapshot()
        self.assertEqual(self.apply(builder).status, 'success')
        before = self.counts()

        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(builder)
        self.assertEqual((caught.exception.reason, caught.exception.params), ('not_newer', {'sequence': 1,
                                                                                            'applied': 1}))
        self.assertEqual(self.counts(), before)
        refused = self.query(NativeIntelFeedApply).filter_by(status='failed').one()
        self.assertEqual((refused.sequence, refused.error), (1, 'Package 1 is not newer than the applied package 1.'))
        self.assertEqual(refused.error_i18n['params'], {'sequence': 1, 'applied': 1})
        self.assertEqual(len(self.audits('intel_feed_rejected')), 1)
        self.assertIn('not_newer', self.audits('intel_feed_rejected')[0].detail)

        # Forced, every section runs again (KEV and EPSS too) and the tables end up exactly as they were.
        forced = self.apply(builder, force=True)
        self.assertEqual((forced.status, forced.forced, forced.rollback), ('success', True, False))
        self.assertEqual({entry['status'] for entry in forced.sections.values()}, {'applied', 'recorded'})
        self.assertEqual(self.counts(), before)
        self.assertIn('(forced)', self.audits('intel_feed_applied')[-1].detail)

        # A newer package carrying the same KEV and EPSS files skips them; the rest is applied again.
        newer = self.apply(_snapshot(2))
        self.assertEqual({name: entry.get('reason') for name, entry in newer.sections.items()
                          if entry['status'] == 'skipped'}, {'kev': 'unchanged', 'epss': 'unchanged'})
        self.assertEqual((newer.status, newer.sections['osv/Maven']['status']), ('success', 'applied'))
        self.assertEqual(self.counts(), before)

    def test_an_older_package_is_refused_unless_forced_and_the_rollback_is_audited(self):
        self.apply(_snapshot(5))
        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(_snapshot(3))
        self.assertEqual(caught.exception.reason, 'not_newer')

        with self.assertRaises(ValueError):                  # a download never goes backwards
            self.apply(_snapshot(3), force=True, source='download')
        result = self.apply(_snapshot(3), force=True)
        self.assertEqual((result.rollback, result.previous_sequence, result.status), (True, 5, 'success'))
        rollback = self.audits('intel_feed_rollback')
        self.assertEqual(len(rollback), 1)
        self.assertIn('Intel feed rolled back from 5 to 3', rollback[0].detail)
        self.assertEqual(feed.feed_status(self.db.session)['applied']['sequence'], 3)
        # Forward again without forcing: 4 is newer than the applied 3.
        self.assertEqual(self.apply(_snapshot(4)).status, 'success')

    def test_a_delta_needs_its_snapshot(self):
        from models.native import NativeVulnIntelIngestLog
        delta = FeedBuilder(sequence=2, kind='delta', base_sequence=1)
        delta.kev(kev_catalog(KEV_CVES[:4], version='2026.09.30'))
        delta.osv('Maven', osv_zip([osv_record('GHSA-mvn3-aaaa-bbbb', 'CVE-2026-3001', 'Maven', 'org.example:lib',
                                               '1.3.0')]))
        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(delta)
        self.assertEqual((caught.exception.reason, caught.exception.params), ('snapshot_needed', {'base': 1}))
        self.assertEqual((self.query(NativeVulnIntelIngestLog).count(), self.listed()), (0, set()))

        self.apply(_snapshot(1))
        result = self.apply(delta)
        self.assertEqual((result.status, result.sections['osv/Maven']['kind']), ('success', 'delta'))
        self.assertEqual(len(self.listed()), 4)
        state = feed.feed_status(self.db.session)['applied']
        self.assertEqual((state['sequence'], state['kind'], state['snapshot_sequence']), (2, 'delta', 1))

        later = FeedBuilder(sequence=5, kind='delta', base_sequence=3)
        later.kev(kev_catalog(KEV_CVES[:4], version='2026.09.30'))
        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(later)
        self.assertEqual(caught.exception.params, {'base': 3})
        self.assertIn('Apply snapshot 3 first.', str(caught.exception))

    def test_attribution_without_a_sections_entry_refuses_the_package(self):
        from models.native import NativeIntelFeedApply, NativeVulnIntelIngestLog
        builder = _snapshot()
        builder.attribution_sources = [source for source in json.loads(builder.attribution())['sources']
                                       if source['section'] != 'osv/npm']
        with self.assertRaises(feed.FeedRejected) as caught:
            self.apply(builder)
        self.assertEqual((caught.exception.reason, caught.exception.params), ('attribution', {'section': 'osv/npm'}))
        self.assertEqual(self.query(NativeVulnIntelIngestLog).count(), 0)
        self.assertEqual(self.query(NativeIntelFeedApply).one().status, 'failed')
        self.assertEqual(len(self.audits('intel_feed_rejected')), 1)


class LockTestCase(_FeedCase):

    def test_a_second_apply_cannot_take_the_lock_while_one_runs(self):
        from models.native import NativeIntelFeedApply
        from services import vuln_intel_service
        real = vuln_intel_service.ingest_kev_file
        entered, release = threading.Event(), threading.Event()
        outcome = {}

        def slow_kev(*args, **kwargs):
            entered.set()
            release.wait(20)
            return real(*args, **kwargs)

        first_bundle = _snapshot(1).bundle(self.signer)

        def first_apply():
            with self.app.app_context():
                from models import db
                try:
                    with feed.BundleBlobSource(first_bundle) as source:
                        manifest = feed.verify_bundle(source, keys=(self.signer.key,))
                        outcome['result'] = feed.apply_feed(manifest, source, db.session, source='download',
                                                            ecosystems=['Maven'])
                except Exception as exc:  # reported below
                    outcome['error'] = exc
                finally:
                    db.session.remove()

        with mock.patch.object(vuln_intel_service, 'ingest_kev_file', slow_kev):
            thread = threading.Thread(target=first_apply, name='int02-first-apply')
            thread.start()
            try:
                self.assertTrue(entered.wait(20), 'the first apply never reached the KEV section')
                with self.assertRaises(feed.FeedBusy):
                    self.apply(_snapshot(2))
            finally:
                release.set()
                thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertNotIn('error', outcome)
        self.assertEqual(outcome['result'].status, 'success')
        rows = self.query(NativeIntelFeedApply).all()
        self.assertEqual([(row.sequence, row.source, row.status) for row in rows], [(1, 'download', 'success')])
        self.assertEqual(self.apply(_snapshot(2)).status, 'success')

    def test_the_lock_belongs_to_the_schema(self):
        """Test workers share one database, a schema each: another schema's apply lock does not block this one, and
        this schema's does."""
        from sqlalchemy import text
        with self.db.engine.connect() as other:
            other.execute(text('SELECT pg_advisory_lock(hashtext(:key))'), {'key': 'dbtest_elsewhere:intel_feed_apply'})
            self.assertEqual(self.apply(_snapshot(1)).status, 'success')
            other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                          {'key': ':intel_feed_apply'})
            try:
                with self.assertRaises(feed.FeedBusy):
                    self.apply(_snapshot(2))
            finally:
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()
        self.assertEqual(self.apply(_snapshot(2)).status, 'success')

    def test_a_run_a_dead_process_left_running_is_closed_by_the_next_apply(self):
        from models.native import NativeIntelFeedApply
        stale = NativeIntelFeedApply(sequence=4, kind='snapshot', source='download', status='running',
                                     started_at=datetime(2026, 9, 29, 8, 0), sections={})
        self.db.session.add(stale)
        self.db.session.commit()
        stale_id = stale.id
        self.assertEqual(self.apply(_snapshot(1)).status, 'success')
        stale = self.db.session.get(NativeIntelFeedApply, stale_id)
        self.assertEqual(stale.status, 'failed')
        self.assertEqual(stale.error, 'The apply stopped before it finished (the process ended).')
        self.assertIsNotNone(stale.finished_at)


class SweepAndStatusTestCase(_FeedCase):

    def test_the_advisory_sweeps_run_after_the_advisory_sections(self):
        from models.native import NativeAdvisoryIntel, NativeVulnIntelIngestLog
        calls = []

        def verdict_sweep(*args, **kwargs):
            calls.append(('verdict', self.query(NativeAdvisoryIntel).count(),
                          self.query(NativeVulnIntelIngestLog).filter_by(source='content_index').count(),
                          self.query(NativeVulnIntelIngestLog).filter_by(source='epss').count()))

        self.verdict_sweep.side_effect = verdict_sweep
        self.content_sweep.side_effect = lambda *args, **kwargs: calls.append(('content',))
        result = self.apply(_snapshot())
        self.assertTrue(result.swept)
        # After the three advisory files and the content index, before EPSS; verdicts first, as the daily job.
        self.assertEqual(calls, [('verdict', 3, 1, 0), ('content',)])

        calls.clear()
        kev_only = FeedBuilder(sequence=2)
        kev_only.kev(kev_catalog(KEV_CVES[:5], version='2026.09.30'))
        self.assertFalse(self.apply(kev_only).swept)
        self.assertEqual(calls, [])

    def test_feed_status_reports_the_state_and_the_last_failure(self):
        from models.native import NativeIntelFeedApply
        self.apply(_snapshot(1))
        broken = FeedBuilder(sequence=2)
        broken.kev(b'{"vulnerabilities": [')
        self.assertEqual(self.apply(broken).status, 'failed')

        status = feed.feed_status(self.db.session)
        self.assertEqual(status['applied']['sequence'], 1)
        self.assertEqual((status['last_failure']['sequence'], status['last_failure']['error']),
                         (2, 'Sections that failed: kev (1 of 1).'))
        self.assertEqual(status['sections']['kev']['last']['status'], 'failed')
        self.assertEqual(status['sections']['kev']['applied']['sequence'], 1)

        # A package refused before its manifest could be trusted is recorded by its caller.
        with self.assertRaises(feed.FeedRejected) as caught:
            feed.verify_manifest(b'{}', b'not a signature', keys=(self.signer.key,))
        row = feed.record_rejection(self.db.session, caught.exception, source='upload')
        with self.assertRaises(TypeError):                   # another exception's text never reaches the card
            feed.record_rejection(self.db.session, ValueError('SELECT secret FROM somewhere'), source='upload')
        self.assertEqual((row.sequence, row.status, row.error_i18n['msgid']),
                         (None, 'failed', 'The feed signature file (manifest.json.minisig) is not a minisign '
                                          'signature.'))
        self.assertEqual(feed.feed_status(self.db.session)['last_failure']['id'], row.id)
        self.assertIn('malformed_signature', self.audits('intel_feed_rejected')[-1].detail)
        self.assertEqual(self.query(NativeIntelFeedApply).filter_by(status='failed').count(), 2)

    def test_migration_181_runs_again_safely(self):
        from sqlalchemy import inspect
        from services.migration_service import _migrate_181_create_intel_feed_apply
        _migrate_181_create_intel_feed_apply(self.app)
        _migrate_181_create_intel_feed_apply(self.app)
        inspector = inspect(self.db.engine)
        indexes = {index['name']: index['column_names'] for index in inspector.get_indexes('n_intel_feed_apply')}
        self.assertEqual({name: columns for name, columns in indexes.items() if name.startswith('ix_')}, {
            'ix_n_intel_feed_apply_sequence': ['sequence'], 'ix_n_intel_feed_apply_started_at': ['started_at'],
            'ix_n_intel_feed_apply_uploaded_by_id': ['uploaded_by_id']})
        [foreign_key] = inspector.get_foreign_keys('n_intel_feed_apply')
        self.assertEqual((foreign_key['referred_table'], foreign_key['constrained_columns'],
                          foreign_key['options'].get('ondelete')), ('n_app_user', ['uploaded_by_id'], 'SET NULL'))


if __name__ == '__main__':
    unittest.main()
