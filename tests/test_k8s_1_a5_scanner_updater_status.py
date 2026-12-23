"""K8S-1 A5: the scanner data updater CronJob's `status.lastSuccessfulTime` in scan readiness and on Job Health.

The Kubernetes API is a fake transport. What is pinned: a recent success is `ready`, an old or missing one is a
`warning`, and every way of not being able to tell (no CronJob, 403, API unreachable, unreadable time, no volume,
suspended) leaves readiness exactly what it was: no row, no change to `status`/`ready`, no exception text on a page.
"""
import re
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from models import db
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services import scanner_updater_status as updater
from services.scan_readiness_service import check_readiness
from tests.manual_scan_test_utils import ManualScanTestBase

#: A marker that must never reach a page: it stands for the exception text (a URL, a user name, a message).
LEAK = 'LEAKED-EXC-TEXT-77'


#: A fixed "now" for the deterministic cases: no time-of-day effects, no second ticking over between stamp and read.
NOW = datetime(2026, 10, 17, 12, 0, 0, tzinfo=timezone.utc)


def _stamp(hours_ago):
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime('%Y-%m-%dT%H:%M:%SZ')


def _stamp_at(delta_before_now):
    return (NOW - delta_before_now).strftime('%Y-%m-%dT%H:%M:%SZ')


class FakeCronJobApi:
    """Answers the CronJob GET; Jobs list (the readiness probe) always works."""

    def __init__(self, *, cronjob=None, status=200, raises=None):
        self.cronjob = cronjob
        self.status = status
        self.raises = raises
        self.calls = []

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        if self.raises:
            raise self.raises
        if path.split('?')[0].endswith('/jobs'):
            return 200, {'items': []}
        if '/cronjobs/' in path:
            if self.status == 403:
                return 403, {'message': f'cronjobs is forbidden: {LEAK}'}
            if self.status >= 500:
                return self.status, {'message': LEAK}
            if self.cronjob is None:
                return 404, {'message': 'not found'}
            return 200, self.cronjob
        return 404, {'message': 'unhandled'}


def _cronjob(last_success=None, *, suspend=False):
    body = {'metadata': {'name': updater.CRONJOB_NAME}, 'spec': {'suspend': suspend}, 'status': {}}
    if last_success is not None:
        body['status']['lastSuccessfulTime'] = last_success
    return body


def _client(api):
    return k8s.K8sApiClient(transport=api, namespace='scan-runner')


class UpdaterStatusTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')

    def _status(self, api, now=None):
        return updater.read_status(ms.get_settings(), client=_client(api), now=now)

    def test_constants(self):
        self.assertEqual(updater.CRONJOB_NAME, 'scanner-data-updater')
        self.assertEqual(updater.MAX_SUCCESS_AGE, timedelta(hours=36))

    def test_a_recent_success_is_fresh_and_reads_the_named_cronjob_in_the_runner_namespace(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp_at(timedelta(hours=5))))
        status = self._status(api, now=NOW)
        self.assertEqual(status['state'], updater.FRESH)
        self.assertEqual(status['age'].days, 0)
        self.assertEqual(api.calls, [('GET', '/apis/batch/v1/namespaces/scan-runner/cronjobs/scanner-data-updater')])

    def test_the_36_hour_boundary(self):
        def state(delta):
            return self._status(FakeCronJobApi(cronjob=_cronjob(_stamp_at(delta))), now=NOW)['state']
        self.assertEqual(state(timedelta(hours=35)), updater.FRESH)
        self.assertEqual(state(updater.MAX_SUCCESS_AGE), updater.FRESH)                       # exactly 36 h
        self.assertEqual(state(updater.MAX_SUCCESS_AGE + timedelta(seconds=1)), updater.STALE)
        self.assertEqual(state(timedelta(hours=37)), updater.STALE)

    def test_a_stamp_ahead_of_the_apps_clock_is_fresh_with_age_zero_not_negative(self):
        """Clock skew between the cluster and the app must not read "last succeeded -1 hours ago"."""
        for ahead in (timedelta(seconds=1), timedelta(minutes=5), timedelta(hours=2)):
            with self.subTest(ahead=ahead):
                status = self._status(FakeCronJobApi(cronjob=_cronjob((NOW + ahead).strftime('%Y-%m-%dT%H:%M:%SZ'))),
                                      now=NOW)
                self.assertEqual(status['state'], updater.FRESH)
                self.assertEqual(status['age'], timedelta(0))
                with self.app.test_request_context():
                    _, tone, sentence = updater.describe(status)
                self.assertEqual(tone, 'ok')
                self.assertIn('last succeeded 0 hours ago', sentence)
                self.assertNotIn('succeeded -', sentence)

    def test_an_offset_stamp_is_normalised_to_utc(self):
        # 13:30+03:00 is 10:30 UTC: 1 h 30 min before NOW (12:00 UTC), not 1 h 30 min after it.
        status = self._status(FakeCronJobApi(cronjob=_cronjob('2026-10-17T13:30:00+03:00')), now=NOW)
        self.assertEqual(status['last_success'], datetime(2026, 10, 17, 10, 30, tzinfo=timezone.utc))
        self.assertEqual(status['age'], timedelta(hours=1, minutes=30))
        self.assertEqual(status['state'], updater.FRESH)
        # 36 h 1 s before NOW expressed at +03:00 is still stale.
        stale = (NOW - updater.MAX_SUCCESS_AGE - timedelta(seconds=1)).astimezone(timezone(timedelta(hours=3)))
        self.assertEqual(self._status(FakeCronJobApi(cronjob=_cronjob(stale.isoformat())), now=NOW)['state'],
                         updater.STALE)

    def test_a_cronjob_that_never_succeeded(self):
        self.assertEqual(self._status(FakeCronJobApi(cronjob=_cronjob()))['state'], updater.NEVER)

    def test_a_suspended_cronjob_that_never_ran_is_a_rollout_not_a_failure(self):
        self.assertEqual(self._status(FakeCronJobApi(cronjob=_cronjob(suspend=True)))['state'], updater.SUSPENDED)

    def test_absent_cronjob(self):
        self.assertEqual(self._status(FakeCronJobApi(cronjob=None))['state'], updater.NOT_FOUND)

    def test_forbidden(self):
        self.assertEqual(self._status(FakeCronJobApi(status=403))['state'], updater.FORBIDDEN)

    def test_server_error_and_unreachable_api_are_unknown(self):
        self.assertEqual(self._status(FakeCronJobApi(status=500))['state'], updater.UNKNOWN)
        self.assertEqual(self._status(FakeCronJobApi(raises=OSError(LEAK)))['state'], updater.UNKNOWN)
        self.assertEqual(self._status(FakeCronJobApi(raises=k8s.K8sError(LEAK)))['state'], updater.UNKNOWN)

    def test_an_unreadable_time_is_unknown(self):
        self.assertEqual(self._status(FakeCronJobApi(cronjob=_cronjob('not-a-time')))['state'], updater.UNKNOWN)

    def test_a_client_without_get_cronjob_does_not_raise(self):
        class OldClient:
            @staticmethod
            def available():
                return True
        status = updater.read_status(ms.get_settings(), client=OldClient())
        self.assertEqual(status['state'], updater.UNKNOWN)

    def test_an_injected_clients_timeout_is_restored_after_the_probe(self):
        """The probe's short timeout is for its own call: a shared client keeps its own (pre-release review N3)."""
        cases = [('success', FakeCronJobApi(cronjob=_cronjob(_stamp(5)))),
                 ('404', FakeCronJobApi(cronjob=None)),
                 ('403', FakeCronJobApi(status=403)),
                 ('500', FakeCronJobApi(status=500)),
                 ('exception', FakeCronJobApi(raises=OSError(LEAK)))]
        for label, api in cases:
            with self.subTest(label):
                client = _client(api)
                client.timeout = 20
                seen = []
                original = client.get_cronjob

                def spy(name, *, namespace=None, _original=original, _client=client, _seen=seen):
                    _seen.append(_client.timeout)
                    return _original(name, namespace=namespace)
                client.get_cronjob = spy
                updater.read_status(ms.get_settings(), client=client)
                self.assertEqual(seen, [updater.PROBE_TIMEOUT_SECONDS])   # lowered during the call
                self.assertEqual(client.timeout, 20)                      # and given back

    def test_a_probe_that_raises_past_the_client_still_restores_the_timeout(self):
        client = _client(FakeCronJobApi(cronjob=_cronjob(_stamp(5))))
        client.timeout = 20
        with patch.object(client, 'get_cronjob', side_effect=RuntimeError(LEAK)):
            self.assertEqual(updater.read_status(ms.get_settings(), client=client)['state'], updater.UNKNOWN)
        self.assertEqual(client.timeout, 20)

    def test_no_credential_is_unknown(self):
        with patch.object(k8s, 'default_client', side_effect=ms.ManualScanConflict('token file ' + LEAK)):
            self.assertEqual(updater.read_status(ms.get_settings())['state'], updater.UNKNOWN)

    def test_no_volume_is_not_configured_and_asks_nothing(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='')
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(1)))
        self.assertEqual(self._status(api)['state'], updater.NOT_CONFIGURED)
        self.assertEqual(api.calls, [])

    def test_every_state_has_a_fixed_sentence_without_exception_text(self):
        for api in (FakeCronJobApi(cronjob=_cronjob(_stamp(1))), FakeCronJobApi(cronjob=_cronjob(_stamp(50))),
                    FakeCronJobApi(cronjob=_cronjob()), FakeCronJobApi(cronjob=_cronjob(suspend=True)),
                    FakeCronJobApi(cronjob=None), FakeCronJobApi(status=403), FakeCronJobApi(status=500),
                    FakeCronJobApi(raises=OSError(LEAK))):
            label, tone, sentence = updater.describe(self._status(api))
            self.assertTrue(label and sentence)
            self.assertIn(tone, ('ok', 'warn', 'muted'))
            self.assertNotIn(LEAK, label + sentence)


class ReadinessRowTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')

    def _readiness(self, api):
        return check_readiness(db.session, settings=ms.get_settings(), client=_client(api))

    @staticmethod
    def _row(readiness):
        return next((row for row in readiness['checks'] if row['key'] == 'scanner_updater'), None)

    def test_a_recent_success_is_a_ready_row(self):
        row = self._row(self._readiness(FakeCronJobApi(cronjob=_cronjob(_stamp(3)))))
        self.assertEqual(row['status'], 'ready')
        self.assertIn('scanner-data-updater', row['detail'])

    def test_a_stale_success_warns_without_changing_the_overall_answer(self):
        baseline = self._readiness(FakeCronJobApi(cronjob=None))
        stale = self._readiness(FakeCronJobApi(cronjob=_cronjob(_stamp(60))))
        row = self._row(stale)
        self.assertEqual(row['status'], 'warning')
        self.assertTrue(row['remediation'])
        self.assertIn('scanner_updater', stale['warnings'])
        self.assertEqual((stale['status'], stale['ready']), (baseline['status'], baseline['ready']))

    def test_never_succeeded_warns(self):
        self.assertEqual(self._row(self._readiness(FakeCronJobApi(cronjob=_cronjob())))['status'], 'warning')

    def test_cannot_tell_gives_no_row_and_the_same_answer_as_without_the_probe(self):
        baseline = self._readiness(FakeCronJobApi(cronjob=None))
        for api in (FakeCronJobApi(cronjob=None), FakeCronJobApi(status=403), FakeCronJobApi(status=500),
                    FakeCronJobApi(cronjob=_cronjob(suspend=True)), FakeCronJobApi(cronjob=_cronjob('garbage'))):
            readiness = self._readiness(api)
            self.assertIsNone(self._row(readiness))
            self.assertEqual((readiness['status'], readiness['ready'], readiness['warnings']),
                             (baseline['status'], baseline['ready'], baseline['warnings']))
            self.assertNotIn(LEAK, repr(readiness))

    def test_the_age_rule_on_the_volume_database_stays(self):
        keys = [row['key'] for row in self._readiness(FakeCronJobApi(cronjob=_cronjob(_stamp(3))))['checks']]
        self.assertIn('scanner_db', keys)
        self.assertIn('kubernetes', keys)

    def test_without_a_volume_there_is_no_row_and_no_cronjob_call(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='')
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        readiness = self._readiness(api)
        self.assertIsNone(self._row(readiness))
        self.assertFalse([call for call in api.calls if '/cronjobs/' in call[1]])

    def test_an_unavailable_client_gives_no_row(self):
        class Unavailable:
            @staticmethod
            def available():
                return False
        readiness = check_readiness(db.session, settings=ms.get_settings(), client=Unavailable())
        self.assertIsNone(self._row(readiness))


class JobHealthCardTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.admin = self.make_user('admin-a5', role='admin')
        self.login(self.admin.id)

    def _page(self, api=None, *, volume='pvc/scanner-db'):
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME=volume)
        # Each call is a different cluster answer; the probe cache (ProbeCacheTest) would serve the first one.
        updater.clear_cache()
        with patch.object(k8s, 'default_client', return_value=_client(api or FakeCronJobApi())):
            response = self.client.get('/config/job-health')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_card_shows_a_fresh_update(self):
        page = self._page(FakeCronJobApi(cronjob=_cronjob(_stamp(4))))
        self.assertIn('data-scanner-updater="fresh"', page)
        self.assertIn('Scanner data updater', page)

    def test_card_says_stale(self):
        self.assertIn('data-scanner-updater="stale"', self._page(FakeCronJobApi(cronjob=_cronjob(_stamp(80)))))

    def test_card_says_unknown_or_not_configured_in_fixed_words(self):
        for api, state in ((FakeCronJobApi(cronjob=None), 'not_found'), (FakeCronJobApi(status=403), 'forbidden'),
                           (FakeCronJobApi(raises=OSError(LEAK)), 'unknown'), (FakeCronJobApi(status=500), 'unknown')):
            page = self._page(api)
            self.assertIn(f'data-scanner-updater="{state}"', page)
            self.assertNotIn(LEAK, page)
        self.assertIn('data-scanner-updater="not_configured"', self._page(volume=''))


class FixedClock:
    """A monotonic clock the test moves by hand: nothing sleeps."""

    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def _cronjob_calls(api):
    return [call for call in api.calls if '/cronjobs/' in call[1]]


class ProbeCacheTest(ManualScanTestBase):
    """Job Health keeps the probe's answer per process (api-latency report 5.10): 60 s, 10 s for `unknown`."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        self.clock = FixedClock()

    def _cached(self, api, now=None):
        return updater.read_status_cached(ms.get_settings(), client=_client(api), now=now, clock=self.clock)

    def test_the_ttls_are_constants(self):
        self.assertEqual((updater.CACHE_TTL_SECONDS, updater.FAILURE_CACHE_TTL_SECONDS), (60, 10))

    def test_two_loads_within_a_minute_probe_once(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        first = self._cached(api)
        self.clock.t += 59.9
        second = self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 1)
        self.assertEqual((first['state'], second['state']), (updater.FRESH, updater.FRESH))
        self.clock.t += 0.1
        self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 2)

    def test_a_failure_is_kept_only_ten_seconds_so_a_recovery_shows(self):
        broken = FakeCronJobApi(status=500)
        self.assertEqual(self._cached(broken)['state'], updater.UNKNOWN)
        self.clock.t += 9.9
        self.assertEqual(self._cached(broken)['state'], updater.UNKNOWN)
        self.assertEqual(len(_cronjob_calls(broken)), 1)
        self.clock.t += 0.1
        healthy = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        self.assertEqual(self._cached(healthy)['state'], updater.FRESH)
        self.assertEqual(len(_cronjob_calls(healthy)), 1)
        # The recovered answer is now kept the long time.
        self.clock.t += 59.0
        self._cached(healthy)
        self.assertEqual(len(_cronjob_calls(healthy)), 1)

    def test_an_unreachable_api_is_a_failure_entry_too(self):
        api = FakeCronJobApi(raises=OSError(LEAK))
        self.assertEqual(self._cached(api)['state'], updater.UNKNOWN)
        self.clock.t += 10
        self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 2)

    def test_a_definite_answer_that_is_not_unknown_is_kept_the_long_time(self):
        for api in (FakeCronJobApi(cronjob=None), FakeCronJobApi(status=403)):
            self.clock.t += 1000
            self._cached(api)
            self.clock.t += 30
            self._cached(api)
            self.assertEqual(len(_cronjob_calls(api)), 1)

    def test_different_settings_use_different_entries(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        self._cached(api)
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='other-ns')
        other = self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 2)
        self.assertEqual(other['namespace'], 'other-ns')
        # Both entries are still held: going back is a hit, not a probe.
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='scan-runner')
        self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 2)
        # The volume decides whether the updater matters at all: no volume is its own entry and its own answer.
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='')
        self.assertEqual(self._cached(api)['state'], updater.NOT_CONFIGURED)
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        self.assertEqual(self._cached(api)['state'], updater.FRESH)

    def test_the_api_address_is_part_of_the_key(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        self._cached(api)
        self.enable_manual_scans(MANUAL_SCAN_K8S_API_URL='https://other.invalid:6443',
                                 MANUAL_SCAN_K8S_TOKEN_FILE='/nonexistent/token')
        self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 2)

    def test_checked_at_is_the_time_of_the_probe_not_of_the_load(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp_at(timedelta(hours=3))))
        probed = self._cached(api, now=NOW)
        self.clock.t += 40
        later = self._cached(api, now=NOW + timedelta(seconds=40))
        self.assertEqual(probed['checked_at'], NOW)
        self.assertEqual(later['checked_at'], NOW)

    def test_a_caller_changing_its_answer_does_not_change_the_kept_one(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        self._cached(api)['state'] = 'tampered'
        self.assertEqual(self._cached(api)['state'], updater.FRESH)

    def test_expired_entries_are_dropped_when_the_cache_is_full(self):
        cache = updater._cache()
        for n in range(updater.CACHE_MAX_ENTRIES):
            cache.entries[('stale', n)] = (self.clock.t - 1, {})
        self._cached(FakeCronJobApi(cronjob=_cronjob(_stamp(3))))
        self.assertEqual(len(cache.entries), 1)

    def test_clear_cache_forces_a_new_probe(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        self._cached(api)
        updater.clear_cache()
        self._cached(api)
        self.assertEqual(len(_cronjob_calls(api)), 2)

    def test_readiness_reads_the_cronjob_live(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(3)))
        for _ in range(2):
            check_readiness(db.session, settings=ms.get_settings(), client=_client(api))
        self.assertEqual(len(_cronjob_calls(api)), 2)


class JobHealthProbeCacheTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.admin = self.make_user('admin-a5c', role='admin')
        self.login(self.admin.id)
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')

    def test_two_page_loads_probe_once_and_show_the_probe_time(self):
        api = FakeCronJobApi(cronjob=_cronjob(_stamp(4)))
        with patch.object(k8s, 'default_client', return_value=_client(api)):
            first = self.client.get('/config/job-health')
            second = self.client.get('/config/job-health')
        self.assertEqual((first.status_code, second.status_code), (200, 200))
        self.assertEqual(len(_cronjob_calls(api)), 1)
        pages = [r.get_data(as_text=True) for r in (first, second)]
        for page in pages:
            self.assertIn('data-scanner-updater="fresh"', page)
            self.assertIn('data-scanner-updater-checked="', page)
        stamps = [re.search(r'data-scanner-updater-checked="([^"]+)"', page).group(1) for page in pages]
        self.assertEqual(stamps[0], stamps[1])
