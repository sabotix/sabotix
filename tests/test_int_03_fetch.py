"""INT-03 part 4: the download run (services/intel_feed_client._run_fetch) and its record, n_intel_feed_fetch,
against a local feed service (tests/intel_feed_http_support.FeedServer) and PostgreSQL.

Checked here (plan, sections 1, 6, 7 and 8; user decisions K1 = 2, K3 = 1, K5 = 1):
- the catch-up: a fresh installation applies the base snapshot and then the delta (two packages, one run); an
  installation on the delta's snapshot applies only the delta; a snapshot as latest is applied alone; an installation
  at or past latest is up to date, with no blob asked for, no apply row and no refusal recorded (also when an admin
  uploaded a newer package by hand); a missing base snapshot; a base that is not the base;
- a refused latest is recorded on n_intel_feed_apply (source download, the key id it claims) and audited; when the
  two files of latest/ do not belong together the run waits 30 s and fetches once more;
- the licence: the service's licence is installed when newer (audited as renewed) and passed over when the same, not
  a licence, or absent (404); a licence in force that is not active closes the gate before latest/ is asked (missing
  with the flag on, expired, without the right); a 402 on the manifest or on a blob ends the run licence_inactive
  with the service's verdict, which licence_status then reads (inactive) until a newer 200 or 404; the change of
  standing is audited once each way, not every day; while the verdict stands and the service cannot be reached,
  nothing but the licence is asked for;
- the answers: 401 is key_rejected; a service that keeps answering 503 is network after the retries; a section that
  fails makes the run partial; a package whose every section fails is nothing_applied; the run's deadline between
  the two packages;
- the configuration: no address, an http address to another host, and a release without a feed key each end the run
  with no request made;
- the locks and rows: a busy apply lock (an upload in progress) skips with a row; a busy download lock skips with no
  row; a run a dead process left running is closed by the next run; the key is in no row, audit entry or log line;
- feed_client_status: last, last successful, failing since and how many, the newest verdict, the recent runs; the
  cache is dropped when a row opens and closes; migration 185 runs again safely.

Every key is made by the test (tests/intel_feed_support.py).
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_client as client_module
from services import intel_feed_keys, intel_feed_service as feed, licence_keys, licence_service as ls
from services.intel_feed_client import _run_fetch, feed_client_status
from tests import test_int_02_feed_apply as int02
from tests.intel_feed_http_support import KEY, FeedServer
from tests.intel_feed_support import FeedBuilder, FeedSigner, LicenceBuilder, epss_csv, kev_catalog, osv_record, osv_zip
from tests import sql_counter

UTC = timezone.utc
_ENVIRONMENT = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
                'no_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'NETRC', ls.REQUIRED_ENV, 'INTEL_FEED_URL',
                'INTEL_FEED_LICENCE_KEY')
_LOOPBACK = '127.0.0.1,localhost,::1'
FETCH = 'services.intel_feed_client'


def _quiet_environment():
    """No proxy, CA bundle, netrc, licence flag or feed setting from the shell running the tests."""
    environment = {name: value for name, value in os.environ.items() if name not in _ENVIRONMENT}
    environment['NO_PROXY'] = _LOOPBACK
    return environment


def _snapshot(sequence=1, **kwargs):
    return int02._snapshot(sequence, **kwargs)


def _delta(sequence, base):
    """A delta on `base`: a KEV catalog (always full), a Maven OSV delta and an EPSS file."""
    builder = FeedBuilder(sequence=sequence, kind='delta', base_sequence=base)
    builder.kev(kev_catalog(int02.KEV_CVES[:4], version='2026.09.30'))
    builder.osv('Maven', osv_zip([osv_record('GHSA-mvn2-aaaa-bbbb', 'CVE-2026-1004', 'Maven', 'org.example:other',
                                             '2.0.0')]), records=1)
    builder.epss(epss_csv([('CVE-2026-0002', 0.31)], score_date='2026-09-30'))
    return builder


def _one_section_snapshot(sequence=1):
    builder = FeedBuilder(sequence=sequence)
    builder.kev(kev_catalog(int02.KEV_CVES[:2]))
    return builder


class _FetchCase(int02._FeedCase):
    """A migrated PostgreSQL schema, a feed server, the feed and licence keys made here, the settings that point the
    run at the server, and every limit shrunk."""

    def setUp(self):
        super().setUp()
        environment = mock.patch.dict(os.environ, _quiet_environment(), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        for name, value in (('CONNECT_TIMEOUT', 2), ('READ_TIMEOUT', 2), ('SMALL_FILE_DEADLINE', 5),
                            ('BLOB_DEADLINE_BASE', 5)):
            patcher = mock.patch.object(client_module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.licence_signer = FeedSigner()
        for module, name, value in ((intel_feed_keys, 'TRUSTED_KEYS', (self.signer.key,)),
                                    (licence_keys, 'LICENCE_KEYS', (self.licence_signer.key,))):
            patcher = mock.patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server = FeedServer()
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self._clean_runs()
        self.settings('INTEL_FEED_URL', self.server.url)
        self.settings('INTEL_FEED_LICENCE_KEY', KEY)
        self.settings('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'Maven,npm')
        self.sleeps = []

    def tearDown(self):
        client_module.invalidate_client_cache()
        ls.invalidate_cache()
        super().tearDown()

    def _clean_runs(self):
        from models import ScheduledJobClaim, SystemSetting
        from models.native import NativeIntelFeedFetch
        self.db.session.query(NativeIntelFeedFetch).delete()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_((
            ls.SETTING_KEY, 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY', 'VULN_INTEL_ADVISORY_ECOSYSTEMS'))).delete(
            synchronize_session=False)
        self.db.session.query(ScheduledJobClaim).filter_by(job_name=client_module.FETCH_CLAIM_NAME).delete()
        self.db.session.commit()
        client_module.invalidate_client_cache()
        ls.invalidate_cache()

    # -- helpers ----------------------------------------------------------------------------------------------------

    def settings(self, key, value):
        from services.settings_service import SettingsService
        if value is None:
            SettingsService().delete(key)
        else:
            SettingsService().set(key, value)

    def run_fetch(self, **kwargs):
        kwargs.setdefault('sleep', self.sleeps.append)
        kwargs.setdefault('jitter', lambda: 1.0)
        return _run_fetch(self.db.session, **kwargs)

    def rows(self):
        from models.native import NativeIntelFeedFetch
        self.db.session.expire_all()
        return self.db.session.query(NativeIntelFeedFetch).order_by(NativeIntelFeedFetch.id).all()

    def row(self, result):
        from models.native import NativeIntelFeedFetch
        self.db.session.expire_all()
        return self.db.session.get(NativeIntelFeedFetch, result.row_id)

    def apply_rows(self):
        from models.native import NativeIntelFeedApply
        return self.db.session.query(NativeIntelFeedApply).order_by(NativeIntelFeedApply.id).all()

    def blobs_asked(self):
        return [path for path in self.server.paths() if path.startswith('blobs/')]

    def publish(self, builder, **kwargs):
        return self.server.publish(builder, self.signer, **kwargs)

    def admin(self):
        from models import User
        from utils.audit import human_actor
        user = self.db.session.get(User, 'int03-fetch-admin')
        if user is None:
            user = User(id='int03-fetch-admin', name='Fetch Admin', email='fetch-admin@example.com')
            user.role = 'admin'
            self.db.session.add(user)
            self.db.session.commit()
        return human_actor(user)

    def app_user(self):
        from models.native import NativeAppUser
        app_user = self.query(NativeAppUser).filter_by(username='int03-fetch-admin').first()
        if app_user is None:
            app_user = NativeAppUser(username='int03-fetch-admin', email='fetch-admin@example.com',
                                     first_name='Fetch', last_name='Admin')
            self.db.session.add(app_user)
            self.db.session.commit()
        return app_user

    def install(self, builder=None, **kwargs):
        builder = builder or LicenceBuilder()
        return ls.install_licence(builder.file(self.licence_signer), source='upload', actor=self.admin(), **kwargs)

    def assertRun(self, result, status, reason=None):
        self.assertEqual((result.status, result.reason), (status, reason), str(result.error))
        row = self.row(result)
        self.assertEqual((row.status, row.reason), (status, reason))
        self.assertIsNotNone(row.finished_at)
        return row


# ---------------------------------------------------------------------------
# The catch-up (section 7)
# ---------------------------------------------------------------------------

class CatchUpTestCase(_FetchCase):

    def test_a_fresh_installation_applies_the_base_snapshot_and_then_the_delta(self):
        snapshot, delta = _snapshot(1), _delta(2, base=1)
        self.publish(snapshot, latest=False)
        self.publish(delta)
        result = self.run_fetch()
        row = self.assertRun(result, 'applied')
        self.assertEqual([(a.sequence, a.kind, a.status) for a in result.applies],
                         [(1, 'snapshot', 'success'), (2, 'delta', 'success')])
        self.assertEqual(row.applies, [{'apply_id': a.apply_id, 'sequence': a.sequence, 'kind': a.kind,
                                        'status': a.status} for a in result.applies])
        self.assertEqual((row.latest_sequence, row.http_status, row.trigger), (2, 200, 'schedule'))
        self.assertGreater(row.bytes_downloaded, 0)
        self.assertEqual(row.bytes_downloaded, result.bytes_downloaded)
        self.assertIsNone(row.error)
        paths = self.server.paths()
        self.assertEqual(paths[:3], ['licence', 'latest/manifest.json', 'latest/manifest.json.minisig'])
        self.assertEqual(paths[3:5], ['snapshots/1/manifest.json', 'snapshots/1/manifest.json.minisig'])
        self.assertEqual(len(self.blobs_asked()), len(set(self.blobs_asked())))
        applied = feed.feed_status(self.db.session)['applied']
        self.assertEqual((applied['sequence'], applied['kind'], applied['source']), (2, 'delta', 'download'))
        self.assertEqual(result.succeeded, sum(a.succeeded for a in result.applies))
        self.assertEqual(result.failed, 0)
        self.assertTrue(result.ok)
        self.assertEqual([a.action for a in self.audits('intel_feed_applied')], ['intel_feed_applied'] * 2)

    def test_an_installation_on_the_deltas_snapshot_applies_only_the_delta(self):
        self.apply(_snapshot(1))                            # uploaded by hand: the applied snapshot is 1
        self.publish(_snapshot(1), latest=False)
        self.publish(_delta(2, base=1))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual([(a.sequence, a.kind) for a in result.applies], [(2, 'delta')])
        self.assertNotIn('snapshots/1/manifest.json', self.server.paths())
        self.assertEqual(feed.feed_status(self.db.session)['applied']['sequence'], 2)

    def test_a_snapshot_as_latest_is_applied_alone(self):
        self.apply(_snapshot(1))
        self.publish(_snapshot(3))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual([(a.sequence, a.kind) for a in result.applies], [(3, 'snapshot')])
        self.assertEqual([p for p in self.server.paths() if p.startswith('snapshots/')], [])

    def test_up_to_date_asks_for_no_blob_and_makes_no_apply_row(self):
        self.apply(_snapshot(2))
        self.publish(_snapshot(2))
        result = self.run_fetch()
        row = self.assertRun(result, 'up_to_date')
        self.assertEqual((row.latest_sequence, row.http_status, row.applies), (2, 200, []))
        self.assertEqual(self.blobs_asked(), [])
        self.assertEqual(len(self.apply_rows()), 1)
        self.assertEqual(self.audits('intel_feed_rejected'), [])
        self.assertIsNone(result.error)
        self.assertTrue(result.ok)

    def test_a_package_uploaded_by_hand_past_latest_is_up_to_date_and_never_rolled_back(self):
        self.apply(_snapshot(3))
        self.publish(_snapshot(2))
        result = self.run_fetch()
        self.assertRun(result, 'up_to_date')
        self.assertEqual(self.blobs_asked(), [])
        self.assertEqual(self.audits('intel_feed_rejected'), [])           # apply_feed was never asked (not_newer)
        self.assertEqual(feed.feed_status(self.db.session)['applied']['sequence'], 3)

    def test_a_missing_base_snapshot(self):
        self.publish(_delta(2, base=1))
        result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'snapshot_missing')
        self.assertEqual(str(result.error), 'Delta 2 builds on snapshot 1, which the feed service no longer serves.')
        self.assertEqual((row.error, row.error_i18n['params']), (str(result.error), {'sequence': 2, 'base': 1}))
        self.assertEqual((row.http_status, row.latest_sequence, row.applies), (404, 2, []))
        self.assertEqual(self.blobs_asked(), [])
        self.assertEqual(self.apply_rows(), [])

    def test_a_base_that_is_not_the_base_is_refused_and_recorded(self):
        other = _snapshot(5)
        manifest, signature = other.signed(self.signer)
        self.server.put('snapshots/1/manifest.json', manifest)
        self.server.put('snapshots/1/manifest.json.minisig', signature)
        self.publish(_delta(2, base=1))
        result = self.run_fetch()
        self.assertRun(result, 'failed', 'rejected')
        self.assertEqual(result.error.reason, 'not_the_base')
        self.assertEqual(str(result.error), 'snapshots/1/ holds snapshot 5, not snapshot 1.')
        [refused] = self.apply_rows()
        self.assertEqual((refused.source, refused.status, refused.sequence, refused.key_id),
                         ('download', 'failed', 5, self.signer.key_id))
        self.assertEqual(len(self.audits('intel_feed_rejected')), 1)
        self.assertEqual(self.blobs_asked(), [])

    def test_a_snapshot_that_applies_nothing_leaves_the_delta_for_the_next_run(self):
        snapshot = _one_section_snapshot(1)
        self.publish(snapshot, latest=False)
        self.publish(_delta(2, base=1))
        self.server.answer(self.server.blob_of(snapshot, 'kev/known_exploited_vulnerabilities.json'), 200,
                           times=None, body=b'not the catalog')
        result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'nothing_applied')
        self.assertEqual([(a.sequence, a.status) for a in result.applies], [(1, 'failed')])
        self.assertEqual(str(result.error), 'Package 1 was downloaded, but none of its sections could be applied.')
        self.assertEqual(row.applies[0]['status'], 'failed')
        self.assertEqual([r.sequence for r in self.apply_rows()], [1])            # the delta was not tried
        self.assertEqual(result.failed, 1)

    def test_a_failed_section_makes_the_run_partial(self):
        snapshot = _snapshot(1)
        self.publish(snapshot)
        self.server.answer(self.server.blob_of(snapshot, 'kev/known_exploited_vulnerabilities.json'), 200,
                           times=None, body=b'not the catalog')
        result = self.run_fetch()
        row = self.assertRun(result, 'partial')
        self.assertEqual([(a.sequence, a.status) for a in result.applies], [(1, 'partial')])
        self.assertEqual(result.applies[0].sections['kev']['status'], 'failed')
        self.assertEqual((result.failed, row.error), (1, None))
        self.assertGreater(result.succeeded, 0)
        self.assertTrue(result.ok)

    def test_the_runs_deadline_between_the_two_packages(self):
        self.publish(_snapshot(1), latest=False)
        self.publish(_delta(2, base=1))
        clock = {'now': 0.0}
        real = feed.apply_feed

        def apply_then_run_out_of_time(*args, **kwargs):
            result = real(*args, **kwargs)
            clock['now'] = client_module.RUN_DEADLINE + 1
            return result

        with mock.patch.object(feed, 'apply_feed', apply_then_run_out_of_time):
            result = self.run_fetch(clock=lambda: clock['now'])
        row = self.assertRun(result, 'partial', 'deadline')
        self.assertEqual([(a.sequence, a.status) for a in result.applies], [(1, 'success')])
        self.assertEqual(str(result.error), 'Snapshot 1 was applied, but delta 2 was not: the download ran out of '
                                            'time.')
        self.assertEqual(row.error_i18n['params'], {'base': 1, 'sequence': 2})
        self.assertEqual([r.sequence for r in self.apply_rows()], [1])

    def test_only_the_selected_ecosystems_blobs_are_asked_for(self):
        self.settings('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'Maven')
        snapshot = _snapshot(1)
        self.publish(snapshot)
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual(result.applies[0].sections['osv/npm']['reason'], 'not_selected')
        self.assertNotIn(self.server.blob_of(snapshot, 'osv/npm/all.zip'), self.blobs_asked())
        self.assertIn(self.server.blob_of(snapshot, 'osv/Maven/all.zip'), self.blobs_asked())


# ---------------------------------------------------------------------------
# latest/: refusals and the publication race (section 7.6)
# ---------------------------------------------------------------------------

class LatestTestCase(_FetchCase):

    def test_a_refused_latest_is_recorded_with_the_key_it_claims(self):
        stranger = FeedSigner()
        self.server.publish(_snapshot(1), stranger)
        result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'rejected')
        self.assertEqual(result.error.reason, 'unknown_key')
        self.assertEqual(row.error, str(result.error))
        self.assertEqual(row.error_i18n['params']['key_id'], stranger.key_id)
        [refused] = self.apply_rows()
        self.assertEqual((refused.source, refused.status, refused.sequence, refused.key_id, refused.uploaded_by_id),
                         ('download', 'failed', None, stranger.key_id, None))
        [audit] = self.audits('intel_feed_rejected')
        self.assertIn('unknown_key', audit.detail)
        self.assertEqual((row.latest_sequence, self.blobs_asked()), (None, []))
        self.assertEqual(self.sleeps, [])

    def test_when_the_two_files_of_latest_do_not_belong_together_it_is_fetched_once_more(self):
        snapshot = _snapshot(1)
        self.publish(snapshot)
        _other_manifest, other_signature = _snapshot(2).signed(self.signer)
        self.server.answer('latest/manifest.json.minisig', 200, times=1, body=other_signature)
        with self.assertLogs(FETCH, level='INFO') as logs:
            result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual(self.sleeps, [client_module.LATEST_RETRY_WAIT])
        self.assertEqual(self.server.paths().count('latest/manifest.json.minisig'), 2)
        self.assertEqual(self.apply_rows()[0].status, 'success')
        self.assertEqual(self.audits('intel_feed_rejected'), [])
        self.assertTrue(any('once more' in record.getMessage() for record in logs.records))

    def test_a_mismatch_that_stays_is_recorded_after_the_second_fetch(self):
        self.publish(_snapshot(1))
        _other_manifest, other_signature = _snapshot(2).signed(self.signer)
        self.server.answer('latest/manifest.json.minisig', 200, times=None, body=other_signature)
        result = self.run_fetch()
        self.assertRun(result, 'failed', 'rejected')
        self.assertEqual(result.error.reason, 'bad_signature')
        self.assertEqual(self.sleeps, [client_module.LATEST_RETRY_WAIT])
        self.assertEqual(len(self.apply_rows()), 1)
        self.assertEqual(len(self.audits('intel_feed_rejected')), 1)

    def test_an_expired_manifest_is_refused_without_a_second_fetch(self):
        stale = FeedBuilder(sequence=1, created_at=datetime.now(UTC) - timedelta(days=70))
        stale.kev(kev_catalog(int02.KEV_CVES[:2]))
        self.publish(stale)
        result = self.run_fetch()
        self.assertRun(result, 'failed', 'rejected')
        self.assertEqual(result.error.reason, 'expired')
        self.assertEqual(self.server.paths().count('latest/manifest.json'), 1)


# ---------------------------------------------------------------------------
# The licence: renewal (K5), the gate (K1, K3) and the 402 verdict (K6, K7)
# ---------------------------------------------------------------------------

class LicenceTestCase(_FetchCase):

    def test_a_newer_licence_from_the_service_is_installed_and_audited_as_renewed(self):
        self.install(LicenceBuilder(issued_at=datetime.now(UTC).replace(microsecond=0) - timedelta(days=2)))
        renewed = LicenceBuilder(licence_id='LIC-2026-0008')
        self.server.put_licence(renewed.file(self.licence_signer))
        self.publish(_snapshot(1))
        result = self.run_fetch()
        row = self.assertRun(result, 'applied')
        state = ls.licence_status()
        self.assertEqual((state['status'], state['licence']['licence_id'], state['installed_source']),
                         ('active', 'LIC-2026-0008', 'feed_service'))
        [audit] = self.audits('intel_licence_renewed')
        self.assertEqual((audit.target_id, audit.actor_type, audit.user_name), ('LIC-2026-0008', 'system',
                                                                                 'intel_feed_fetch'))
        self.assertEqual((row.licence_id, row.customer_id), ('LIC-2026-0008', 'acme'))
        self.assertEqual(self.server.requests_for('latest/manifest.json')[0].headers['x-customer-id'], 'acme')
        # The same licence again changes nothing and writes nothing.
        self.publish(_snapshot(2))
        self.assertRun(self.run_fetch(), 'applied')
        self.assertEqual(len(self.audits('intel_licence_renewed')), 1)

    def test_a_licence_the_service_sends_that_does_not_verify_is_logged_and_passed_over(self):
        self.install()
        self.server.put_licence(LicenceBuilder(licence_id='LIC-2026-0009').file(FeedSigner()))
        self.publish(_snapshot(1))
        with self.assertLogs(FETCH, level='WARNING') as logs:
            result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertTrue(any('was not installed: unknown_key' in r.getMessage() for r in logs.records))
        self.assertEqual(ls.licence_status()['licence']['licence_id'], 'LIC-2026-0007')
        self.assertEqual(self.audits('intel_licence_renewed'), [])

    def test_no_licence_on_the_service_is_not_an_error(self):
        self.publish(_snapshot(1))
        result = self.run_fetch()
        row = self.assertRun(result, 'applied')
        self.assertEqual(self.server.paths()[0], 'licence')
        self.assertEqual((row.licence_id, row.customer_id), (None, None))
        self.assertNotIn('x-customer-id', self.server.requests_for('latest/manifest.json')[0].headers)
        self.assertEqual(ls.licence_status()['status'], 'not_installed')

    def test_the_flag_without_a_licence_closes_the_gate_before_latest_is_asked(self):
        os.environ[ls.REQUIRED_ENV] = 'true'
        self.publish(_snapshot(1))
        result = self.run_fetch()
        row = self.assertRun(result, 'licence_inactive', 'licence_missing')
        self.assertEqual(self.server.paths(), ['licence'])
        self.assertEqual(str(result.error), 'This installation requires a licence and none is installed; the intel '
                                            'feed is not downloaded.')
        self.assertEqual((row.http_status, row.latest_sequence, row.service_verdict), (404, None, None))
        self.assertEqual(self.apply_rows(), [])
        [audit] = self.audits('intel_licence_inactive')
        self.assertIn('licence_missing', audit.detail)

    def test_an_expired_licence_closes_the_gate(self):
        issued = datetime.now(UTC).replace(microsecond=0) - timedelta(days=400)
        builder = LicenceBuilder(issued_at=issued, not_after=issued + timedelta(days=30))
        self.install(builder, now=issued + timedelta(hours=1))
        self.publish(_snapshot(1))
        result = self.run_fetch()
        row = self.assertRun(result, 'licence_inactive', 'licence_expired')
        self.assertEqual(self.server.paths(), ['licence'])
        self.assertEqual(str(result.error), f'Licence LIC-2026-0007 expired on {builder.not_after:%Y-%m-%d}; the '
                                            f'intel feed is not downloaded.')
        self.assertEqual((row.licence_id, row.customer_id), ('LIC-2026-0007', 'acme'))
        # A renewal from the service reopens it in the same run.
        self.server.put_licence(LicenceBuilder(licence_id='LIC-2026-0010').file(self.licence_signer))
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual(ls.licence_status()['licence']['licence_id'], 'LIC-2026-0010')
        self.assertEqual([a.action for a in self.audits('intel_licence_active')], ['intel_licence_active'])

    def test_a_licence_without_the_right_closes_the_gate(self):
        self.install(LicenceBuilder(rights=['ai_review']))
        self.publish(_snapshot(1))
        result = self.run_fetch()
        self.assertRun(result, 'licence_inactive', 'no_right')
        self.assertEqual(str(result.error), 'Licence LIC-2026-0007 does not include the intel feed.')
        self.assertEqual(self.server.paths(), ['licence'])
        self.assertTrue(ls.allows('ai_review'))               # the licence is active; only the feed is not in it

    def test_a_402_on_the_manifest_is_the_verdict_until_a_newer_answer_and_is_audited_once(self):
        self.install()
        self.publish(_snapshot(1))
        self.server.licence_inactive(times=1)
        result = self.run_fetch()
        row = self.assertRun(result, 'licence_inactive', 'payment_required')
        self.assertEqual(self.server.paths(), ['licence'])
        self.assertEqual((row.http_status, row.service_verdict), (402, {'reason': 'unpaid', 'since': '2026-09-01'}))
        self.assertEqual(result.service_verdict, {'reason': 'unpaid', 'since': '2026-09-01'})
        self.assertEqual(str(result.error), 'licence was not downloaded: the feed service says the licence is not '
                                            'active.')
        state = ls.licence_status()
        self.assertEqual((state['status'], state['reason'], state['since']),
                         ('inactive', 'unpaid', datetime(2026, 9, 1, tzinfo=UTC)))
        self.assertFalse(ls.allows('ai_review'))
        self.assertFalse(ls.allows('intel_feed'))
        [audit] = self.audits('intel_licence_inactive')
        self.assertIn('payment_required', audit.detail)
        self.assertEqual((audit.target_type, audit.target_id), ('intel_licence', 'LIC-2026-0007'))
        # The next day the verdict still stands while the service cannot be reached: only the licence is asked.
        self.server.answer('licence', 503, times=None)
        result = self.run_fetch()
        self.assertRun(result, 'licence_inactive', 'payment_required')
        self.assertEqual(self.server.paths().count('latest/manifest.json'), 0)
        self.assertEqual(len(self.audits('intel_licence_inactive')), 1)             # not written again
        self.assertEqual(ls.licence_status()['status'], 'inactive')
        # A 404 for the licence is the service's newer word: the feed is asked, and the standing is audited back.
        self.server._rules.clear()
        result = self.run_fetch()
        self.assertRun(result, 'applied')
        self.assertEqual(ls.licence_status()['status'], 'active')
        self.assertTrue(ls.allows('ai_review'))
        [audit] = self.audits('intel_licence_active')
        self.assertEqual(audit.target_id, 'LIC-2026-0007')
        self.assertEqual(len(self.audits('intel_licence_inactive')), 1)
        self.assertRun(self.run_fetch(), 'up_to_date')
        self.assertEqual(len(self.audits('intel_licence_active')), 1)

    def test_a_402_on_a_blob_ends_the_run_after_the_package_it_interrupted(self):
        self.install()
        snapshot = _snapshot(1)
        self.publish(snapshot)
        maven = self.server.blob_of(snapshot, 'osv/Maven/all.zip')
        self.server.licence_inactive(path=maven)
        result = self.run_fetch()
        row = self.assertRun(result, 'licence_inactive', 'payment_required')
        self.assertEqual([(a.sequence, a.status) for a in result.applies], [(1, 'partial')])
        self.assertEqual(result.applies[0].sections['kev']['status'], 'applied')
        self.assertEqual(row.applies[0]['status'], 'partial')
        self.assertEqual((row.http_status, row.service_verdict), (402, {'reason': 'unpaid', 'since': '2026-09-01'}))
        self.assertEqual(self.server.paths()[-1], maven)
        self.assertEqual(ls.licence_status()['status'], 'inactive')
        self.assertEqual(len(self.audits('intel_licence_inactive')), 1)

    def test_without_a_licence_in_force_a_402_stops_the_feed_but_not_the_rest(self):
        self.publish(_snapshot(1))
        self.server.licence_inactive()
        result = self.run_fetch()
        self.assertRun(result, 'licence_inactive', 'payment_required')
        self.assertEqual(ls.licence_status()['status'], 'not_installed')
        self.assertTrue(ls.allows('ai_review'))                     # no licence, no flag: as before (K1 = 2)
        self.assertEqual(feed_client_status()['service_verdict'], {'reason': 'unpaid', 'since': '2026-09-01'})


# ---------------------------------------------------------------------------
# Answers, configuration, locks and rows
# ---------------------------------------------------------------------------

class AnswersTestCase(_FetchCase):

    def test_401_is_the_key(self):
        self.settings('INTEL_FEED_LICENCE_KEY', 'sfk_not-the-servers-key')
        self.publish(_snapshot(1))
        result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'key_rejected')
        self.assertEqual((row.http_status, self.server.paths()), (401, ['licence']))
        self.assertEqual(str(result.error), 'licence was not downloaded: the feed service did not accept the licence '
                                            'key (HTTP 401).')
        self.assertEqual(self.audits('intel_licence_inactive'), [])

    def test_a_service_that_keeps_failing_is_network_after_the_retries(self):
        self.publish(_snapshot(1))
        self.server.answer('latest/manifest.json', 503, times=None)
        result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'network')
        self.assertEqual(row.http_status, 503)
        self.assertEqual(self.sleeps, list(client_module.BACKOFF))
        self.assertEqual(self.server.paths().count('latest/manifest.json'), client_module.ATTEMPTS)
        self.assertEqual(row.error_i18n['params']['problem'], 'HTTP 503')
        self.assertFalse(result.ok)

    def test_no_address_makes_no_request(self):
        self.settings('INTEL_FEED_URL', None)
        result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'not_configured')
        self.assertEqual((row.http_status, row.bytes_downloaded, self.server.paths()), (None, None, []))
        self.assertEqual(str(result.error), 'The intel feed address is not a usable https address.')

    def test_an_http_address_to_another_host_makes_no_request(self):
        self.settings('INTEL_FEED_URL', 'http://feed.example/v1/')
        result = self.run_fetch()
        self.assertRun(result, 'failed', 'insecure_url')
        self.assertEqual(self.server.paths(), [])

    def test_a_release_without_a_feed_key_makes_no_request(self):
        self.publish(_snapshot(1))
        with mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', ()):
            result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'no_feed_key')
        self.assertEqual((row.http_status, row.bytes_downloaded, self.server.paths()), (None, 0, []))
        self.assertEqual(str(result.error), 'This version of the application trusts no feed key, so no package could '
                                            'be verified. Update the application.')

    def test_a_busy_apply_lock_skips_with_a_row(self):
        from sqlalchemy import text
        self.publish(_snapshot(1))
        with self.db.engine.connect() as other:
            other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                          {'key': ':' + feed.LOCK_NAME})
            try:
                result = self.run_fetch()
            finally:
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()
        row = self.assertRun(result, 'skipped', 'busy')
        self.assertIsInstance(result.error, feed.FeedBusy)
        self.assertEqual((row.latest_sequence, row.applies, row.http_status), (1, [], 200))
        self.assertEqual(self.apply_rows(), [])
        self.assertEqual(feed_client_status()['failing_count'], 0)          # skipped is not failing
        self.assertRun(self.run_fetch(), 'applied')

    def test_a_busy_download_lock_skips_with_no_row(self):
        from sqlalchemy import text
        self.publish(_snapshot(1))
        with self.db.engine.connect() as other:
            other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                          {'key': ':' + client_module.FETCH_LOCK_NAME})
            try:
                result = self.run_fetch(trigger='manual')
            finally:
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()
        self.assertEqual((result.status, result.reason, result.row_id, result.trigger),
                         ('skipped', 'busy', None, 'manual'))
        self.assertEqual(str(result.error), 'Another intel feed check is running. Try again when it has finished.')
        self.assertEqual((self.rows(), self.server.paths()), ([], []))
        self.assertRun(self.run_fetch(), 'applied')

    def test_a_run_a_dead_process_left_running_is_closed_by_the_next_run(self):
        from models.native import NativeIntelFeedFetch
        stale = NativeIntelFeedFetch(trigger='schedule', status='running', started_at=datetime(2026, 9, 29, 4, 0))
        self.db.session.add(stale)
        self.db.session.commit()
        stale_id = stale.id
        self.publish(_snapshot(1))
        with self.assertLogs(FETCH, level='WARNING') as logs:
            result = self.run_fetch(trigger='manual', requested_by_id=None)
        self.assertRun(result, 'applied')
        stale = self.db.session.get(NativeIntelFeedFetch, stale_id)
        self.assertEqual((stale.status, stale.reason), ('failed', 'interrupted'))
        self.assertEqual(stale.error, 'The intel feed check stopped before it finished (the process ended).')
        self.assertIsNotNone(stale.finished_at)
        self.assertTrue(any('interrupted' in r.getMessage() for r in logs.records))

    def test_a_manual_run_records_who_asked(self):
        app_user = self.app_user()
        self.publish(_snapshot(1))
        result = self.run_fetch(trigger='manual', actor=self.admin(), requested_by_id=app_user.id)
        row = self.assertRun(result, 'applied')
        self.assertEqual((row.trigger, row.requested_by_id), ('manual', app_user.id))
        [audit] = self.audits('intel_feed_applied')
        self.assertEqual(audit.user_name, 'Fetch Admin')
        with self.assertRaises(ValueError):
            self.run_fetch(trigger='cron')

    def test_the_key_is_in_no_row_audit_entry_or_log_line(self):
        from models import AuditLog
        self.install()
        self.server.put_licence(LicenceBuilder(licence_id='LIC-2026-0011').file(self.licence_signer))
        self.publish(_snapshot(1))
        self.server.answer('latest/manifest.json', 503, times=1)
        with self.assertLogs('services', level='DEBUG') as logs:
            result = self.run_fetch()
        self.assertRun(result, 'applied')
        for record in logs.records:
            self.assertNotIn(KEY, record.getMessage())
        for row in self.rows() + self.apply_rows() + self.db.session.query(AuditLog).all():
            for column in row.__table__.columns:
                self.assertNotIn(KEY, str(getattr(row, column.name)), column.name)

    def test_an_unexpected_exception_closes_the_row_under_a_reference(self):
        self.publish(_snapshot(1))
        with mock.patch.object(feed, 'feed_status', side_effect=RuntimeError('boom')), \
                self.assertLogs('utils.errors', level='ERROR'):
            result = self.run_fetch()
        row = self.assertRun(result, 'failed', 'unexpected')
        self.assertRegex(str(result.error), r'^The intel feed check failed unexpectedly \(reference [0-9a-f]{12}\)\.$')
        self.assertNotIn('boom', row.error)
        self.assertRun(self.run_fetch(), 'applied')


# ---------------------------------------------------------------------------
# feed_client_status, the cache and the migration (section 8)
# ---------------------------------------------------------------------------

class StatusTestCase(_FetchCase):

    def cached(self):
        return self.app.config['CACHE'].get(client_module.CLIENT_CACHE_KEY)

    def test_the_state_of_the_runs(self):
        self.assertEqual(feed_client_status(), {'last': None, 'running': None, 'last_success': None,
                                                'failing_since': None, 'failing_count': 0, 'service_verdict': None,
                                                'recent': []})
        self.publish(_snapshot(1))
        first = self.run_fetch()
        self.assertIsNone(self.cached())                                    # dropped when the row closed
        state = feed_client_status()
        self.assertEqual((state['last']['id'], state['last']['status'], state['last_success']['id']),
                         (first.row_id, 'applied', first.row_id))
        self.assertEqual(state['last']['started_at'].tzinfo, UTC)
        self.assertLessEqual(state['last']['started_at'], state['last']['finished_at'])
        self.assertIsNotNone(self.cached())
        self.settings('INTEL_FEED_LICENCE_KEY', 'sfk_wrong')
        failed = [self.run_fetch() for _ in range(3)]
        with self.db.engine.connect() as other:
            from sqlalchemy import text
            other.execute(text('SELECT pg_advisory_lock(hashtext(current_schema() || :key))'),
                          {'key': ':' + feed.LOCK_NAME})
            try:
                self.settings('INTEL_FEED_LICENCE_KEY', KEY)
                self.publish(_snapshot(2))
                skipped = self.run_fetch()
            finally:
                other.execute(text('SELECT pg_advisory_unlock_all()'))
                other.commit()
        self.assertEqual(skipped.status, 'skipped')
        state = feed_client_status()
        self.assertEqual((state['last']['id'], state['last_success']['id']), (skipped.row_id, first.row_id))
        self.assertEqual((state['failing_since'], state['failing_count']),
                         (self.row(failed[0]).started_at.replace(tzinfo=UTC), 3))
        self.assertEqual([run['id'] for run in state['recent']],
                         [skipped.row_id] + [run.row_id for run in reversed(failed)] + [first.row_id])
        self.assertEqual([run['reason'] for run in state['recent']], ['busy', 'key_rejected', 'key_rejected',
                                                                      'key_rejected', None])
        self.assertIsNone(state['service_verdict'])
        again = self.run_fetch()
        self.assertEqual(again.status, 'applied')
        state = feed_client_status()
        self.assertEqual((state['last_success']['id'], state['failing_since'], state['failing_count']),
                         (again.row_id, None, 0))
        self.assertEqual(len(state['recent']), client_module.RECENT_RUNS)

    def test_a_running_row_shows_at_once(self):
        from models.native import NativeIntelFeedFetch
        feed_client_status()
        self.assertIsNotNone(self.cached())
        running = NativeIntelFeedFetch(trigger='manual', status='running', started_at=feed._now())
        self.db.session.add(running)
        self.db.session.commit()
        self.assertIsNone(feed_client_status()['running'])                  # the cache still says nothing runs
        client_module.invalidate_client_cache()
        self.assertEqual(feed_client_status()['running']['id'], running.id)
        self.assertIsNone(feed_client_status()['last'])

    def test_the_cache_holds_raw_values_only(self):
        self.install()
        self.publish(_snapshot(1))
        self.server.licence_inactive(path=self.server.blob_of(_snapshot(1), 'epss/epss_scores.csv.gz'))
        self.run_fetch()
        feed_client_status()
        cached = self.cached()

        def walk(value, path='cached'):
            self.assertIn(type(value), (dict, list, str, int, bool, type(None)), path)
            if isinstance(value, dict):
                for key, item in value.items():
                    self.assertIs(type(key), str, path)
                    walk(item, f'{path}.{key}')
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    walk(item, f'{path}[{index}]')

        walk(cached)
        self.assertEqual(cached['service_verdict'], {'reason': 'unpaid', 'since': '2026-09-01'})
        self.assertEqual(cached['last']['status'], 'licence_inactive')

    def test_a_filled_cache_saves_the_query_for_the_licence_too(self):
        self.install()
        self.publish(_snapshot(1))
        self.run_fetch()
        ls.licence_status()
        with sql_counter.statements(self.db.engine) as statements:
            for _ in range(3):
                self.assertTrue(ls.allows('ai_review'))
                feed_client_status()
        self.assertEqual(statements, [])

    def test_a_cache_that_fails_is_not_the_runs_problem(self):
        self.publish(_snapshot(1))
        broken = mock.Mock()
        broken.get.side_effect = broken.set.side_effect = broken.delete.side_effect = ConnectionError('valkey down')
        with mock.patch.dict(self.app.config, {'CACHE': broken}), self.assertLogs(FETCH, level='WARNING'):
            result = self.run_fetch()
            self.assertEqual(feed_client_status()['last']['id'], result.row_id)
        self.assertRun(result, 'applied')
        with mock.patch.dict(self.app.config, {'CACHE': None}):
            self.assertEqual(feed_client_status()['last']['id'], result.row_id)
            client_module.invalidate_client_cache()

    def test_migration_185_runs_again_safely(self):
        from sqlalchemy import inspect
        from services.migration_service import _migrate_185_create_intel_feed_fetch
        _migrate_185_create_intel_feed_fetch(self.app)
        _migrate_185_create_intel_feed_fetch(self.app)
        inspector = inspect(self.db.engine)
        indexes = {index['name']: index['column_names'] for index in inspector.get_indexes('n_intel_feed_fetch')}
        self.assertEqual({name: columns for name, columns in indexes.items() if name.startswith('ix_')}, {
            'ix_n_intel_feed_fetch_started_at': ['started_at'],
            'ix_n_intel_feed_fetch_requested_by_id': ['requested_by_id']})
        [foreign_key] = inspector.get_foreign_keys('n_intel_feed_fetch')
        self.assertEqual((foreign_key['referred_table'], foreign_key['constrained_columns'],
                          foreign_key['options'].get('ondelete')), ('n_app_user', ['requested_by_id'], 'SET NULL'))
        columns = {column['name'] for column in inspector.get_columns('n_intel_feed_fetch')}
        from models.native import NativeIntelFeedFetch
        self.assertEqual(columns, {column.name for column in NativeIntelFeedFetch.__table__.columns})

    def test_the_verdict_rule(self):
        """The newest 402 with a body stands until a newer 2xx or 404; 401, 403, 5xx and a bodiless 402 say
        nothing about the licence (newest first, as the rows are read)."""
        verdict = {'reason': 'suspended', 'since': '2026-09-15', 'message': 'not kept'}
        kept = {'reason': 'suspended', 'since': '2026-09-15'}
        rule = client_module._verdict_of
        self.assertEqual(rule([(402, verdict)]), kept)
        self.assertEqual(rule([(401, None), (402, verdict)]), kept)
        self.assertEqual(rule([(503, None), (403, None), (402, None), (402, verdict)]), kept)
        self.assertIsNone(rule([(200, None), (402, verdict)]))
        self.assertIsNone(rule([(404, None), (402, verdict)]))
        self.assertIsNone(rule([(206, None), (402, verdict)]))
        self.assertIsNone(rule([(402, None)]))
        self.assertIsNone(rule([]))
        self.assertEqual(rule([(402, {'reason': 'made up', 'since': 'yesterday'})]), {'reason': None, 'since': None})

    def test_every_reason_the_run_gives_is_listed(self):
        import ast
        with open(client_module.__file__, encoding='utf-8') as handle:
            tree = ast.parse(handle.read())
        given = set()
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'FetchFailed' and node.args
                    and isinstance(node.args[0], ast.Name)):
                given.add(getattr(client_module, node.args[0].id))
        self.assertTrue(given)
        self.assertEqual(given - set(client_module.REASONS), set())
        self.assertEqual(set(client_module._RUN_REASON.values()) - set(client_module.REASONS), set())
        self.assertEqual(set(client_module._LICENCE_REASON.values()) - set(client_module.REASONS), set())


if __name__ == '__main__':
    unittest.main()
