"""CPE-02 part 4 — the NVD CVE sync: the API client, the window and the bootstrap, the chain step.

Plan: internal plan CPE-02, §2 (1), K5 = a. No network: the client is tested against a
fake `requests.Session`, the sync against a fake client that answers like NVD's documented API.
"""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import nvd_cve_service as nvd  # noqa: E402
from tests import pg_support  # noqa: E402
from tests.test_cpe_02_nvd_store import _StoreCase, _record  # noqa: E402

KEY = 'nvd-test-api-key'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Response:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body if isinstance(body, bytes) else json.dumps(body or {}).encode()

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _page(records, *, start=0, total=None):
    return {'resultsPerPage': len(records), 'startIndex': start,
            'totalResults': len(records) if total is None else total, 'format': 'NVD_CVE', 'version': '2.0',
            'timestamp': '2026-10-04T05:15:00.000', 'vulnerabilities': [{'cve': r} for r in records]}


class ClientTestCase(unittest.TestCase):

    def _client(self, responses, **kwargs):
        session = mock.Mock()
        session.get.side_effect = list(responses)
        sleeps = []
        clock = iter(float(i) for i in range(1000))
        with mock.patch.object(nvd.requests, 'Session', return_value=session):
            client = nvd.NvdClient(sleep=sleeps.append, clock=lambda: next(clock), **kwargs)
        return client, session, sleeps

    def test_a_request_with_a_key(self):
        client, session, _sleeps = self._client([_Response(body=_page([_record()]))], api_key=KEY)
        data = client.by_ids(['CVE-2026-94398', 'CVE-2021-24028'])
        self.assertEqual(data['totalResults'], 1)
        args, kwargs = session.get.call_args
        self.assertEqual(args, (nvd.NVD_CVE_API,))
        self.assertEqual(kwargs['params'], {'cveIds': 'CVE-2026-94398,CVE-2021-24028'})
        self.assertEqual(kwargs['headers']['apiKey'], KEY)
        self.assertIs(kwargs['allow_redirects'], False)
        self.assertNotIn('verify', kwargs, 'TLS verification stays at its default, on')

    def test_without_a_key_no_header_and_the_public_pace(self):
        client, session, sleeps = self._client([_Response(body=_page([]))] * 3)
        for _ in range(3):
            client.by_ids(['CVE-2026-94398'])
        self.assertNotIn('apiKey', session.get.call_args.kwargs['headers'])
        self.assertEqual(len(sleeps), 2, 'no wait before the first request')
        self.assertTrue(all(0 < s <= nvd.PACE_SECONDS_PUBLIC for s in sleeps))
        self.assertEqual(client.max_requests, nvd.MAX_REQUESTS_PUBLIC)

    def test_the_budget(self):
        client, _session, _sleeps = self._client([_Response(body=_page([]))] * 3, max_requests=2)
        client.by_ids(['CVE-2026-94398'])
        client.by_ids(['CVE-2026-94398'])
        with self.assertRaises(nvd.RequestBudgetSpent):
            client.by_ids(['CVE-2026-94398'])

    def test_every_answer_that_is_not_a_usable_200_fails(self):
        cases = [
            (_Response(404, b'', {'message': 'Invalid cveId parameter'}), 'http_404', 'Invalid cveId parameter'),
            (_Response(403, b'Forbidden'), 'http_403', ''),
            (_Response(503, b''), 'http_503', ''),
            (_Response(301, b'', {'Location': 'https://elsewhere.test/'}), 'http_301', ''),
            (_Response(200, b'<html>maintenance</html>'), 'not_json', None),
            (_Response(200, {'vulnerabilities': []}), 'unexpected_shape', None),
        ]
        for response, code, message in cases:
            with self.subTest(code=code):
                client, _session, _sleeps = self._client([response], api_key=KEY)
                with self.assertRaises(nvd.NvdApiError) as caught:
                    client.by_ids(['CVE-2026-94398'])
                self.assertEqual(caught.exception.code, code)
                if message is not None:
                    self.assertEqual(caught.exception.message, message)
                self.assertNotIn(KEY, repr(caught.exception.args) + str(caught.exception.message))

    def test_a_network_error(self):
        client, _session, _sleeps = self._client([nvd.requests.ConnectionError('x')])
        with self.assertRaises(nvd.NvdApiError) as caught:
            client.by_ids(['CVE-2026-94398'])
        self.assertEqual((caught.exception.code, caught.exception.message), ('network_error', 'ConnectionError'))

    def test_the_window_parameters(self):
        client, session, _sleeps = self._client([_Response(body=_page([]))])
        client.modified_between(datetime(2026, 10, 3, 5, 15), datetime(2026, 10, 4, 5, 15), 2000)
        self.assertEqual(session.get.call_args.kwargs['params'], {
            'lastModStartDate': '2026-10-03T05:15:00.000+00:00', 'lastModEndDate': '2026-10-04T05:15:00.000+00:00',
            'resultsPerPage': 2000, 'startIndex': 2000})


class FakeClient:
    """Answers like NVD: `records` by id; `window` (start, end) -> records changed then; optional failures."""

    def __init__(self, records=(), *, window=(), refuse=(), fail=None, totals=None, gap=False):
        self.records = {r['id']: r for r in records}
        self.window = list(window)
        self.refuse, self.fail, self.totals, self.gap = set(refuse), fail, totals, gap
        self.id_calls, self.window_calls = [], []

    def by_ids(self, ids):
        self.id_calls.append(list(ids))
        if self.fail:
            raise nvd.NvdApiError(self.fail, int(self.fail.split('_')[1]))
        if self.refuse & set(ids):
            raise nvd.NvdApiError('http_404', 404, 'Invalid cveIds parameter')
        return _page([self.records[i] for i in ids if i in self.records])

    def modified_between(self, start, end, start_index=0):
        self.window_calls.append((start, end, start_index))
        if self.totals is not None:
            total = self.totals(start, end)
            if total > nvd.MAX_WINDOW_PAGES * nvd.PAGE_SIZE:
                return _page([], total=total)
        records = self.window[start_index:start_index + 2]   # two per page, to page
        if self.gap and start_index:
            return _page(records, start=start_index + 1, total=len(self.window))
        return _page(records, start=start_index, total=len(self.window))


class SyncTestCase(_StoreCase):

    def _held(self, cve, checked):
        from models.native import NativeNvdCve
        nvd.write_rows(self.db.session, [nvd.reduce_nvd_record(_record(cve=cve))], source=nvd.SOURCE_API)
        self.db.session.query(NativeNvdCve).filter_by(cve=cve).update({'checked_at': checked})
        self.db.session.commit()

    def test_cves_not_held_are_fetched_in_batches_of_one_hundred(self):
        ids = [f'CVE-2026-{i:05d}' for i in range(150)]
        for cve in ids:
            self._in_scope(cve)
        client = FakeClient([_record(cve=c) for c in ids[:140]])
        stats = nvd.sync(self.db.session, client)
        self.assertEqual([len(c) for c in client.id_calls], [100, 50])
        self.assertEqual((stats['written'], stats['missing'], stats['ok_requests']), (140, 10, 2))
        self.assertEqual(self._stored('CVE-2026-00000').source, 'api')
        self.assertIsNone(self._stored('CVE-2026-00145'), 'missing from NVD is not written as "nothing"')
        self.assertEqual(client.window_calls, [], 'nothing held yet: no window')

    def test_an_id_nvd_refuses_is_isolated_and_counted(self):
        ids = [f'CVE-2026-{i:05d}' for i in range(8)]
        for cve in ids:
            self._in_scope(cve)
        client = FakeClient([_record(cve=c) for c in ids], refuse={'CVE-2026-00005'})
        stats = nvd.sync(self.db.session, client)
        self.assertEqual((stats['refused'], stats['written']), (1, 7))
        self.assertGreater(stats['failed_requests'], 0)
        self.assertIsNone(self._stored('CVE-2026-00005'))

    def test_a_rate_limit_ends_the_run_and_the_step_fails_in_job_health(self):
        from models.dashboard import ScheduledJobRun
        self._in_scope('CVE-2026-94398')
        client = FakeClient([_record()], fail='http_403')
        with mock.patch.object(nvd, 'nvd_fetch_enabled', return_value=True), \
                self.assertRaises(nvd.NvdSyncFailed):
            nvd.run_cpe_nvd_sync(self.app, client=client)
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name=nvd.JOB_NAME).one()
        self.assertEqual(run.status, 'failed')
        self.assertIsNone(self._stored())

    def test_the_window_replaces_what_changed_and_marks_the_rest_checked(self):
        now = _now()
        two_days = now - timedelta(days=2)
        for cve in ('CVE-2026-94398', 'CVE-2026-82294'):
            self._in_scope(cve)
            self._held(cve, two_days)
        changed = _record(cve='CVE-2026-94398', modified=(now - timedelta(hours=3)).isoformat(),
                          nodes=[{'operator': 'OR', 'negate': False, 'cpeMatch': [
                              {'vulnerable': True, 'criteria': 'cpe:2.3:a:elastic:kibana:*:*:*:*:*:*:*:*'}]}])
        client = FakeClient(window=[changed, _record(cve='CVE-2020-00001'), _record(cve='CVE-2020-00002')])
        stats = nvd.sync(self.db.session, client, now=now)
        start, end, _index = client.window_calls[0]
        self.assertEqual((start, end), (two_days - nvd.WINDOW_OVERLAP, now))
        self.assertEqual([c[2] for c in client.window_calls], [0, 2], 'paged by startIndex')
        self.assertEqual(stats['window'], 'complete')
        self.assertEqual(self._stored('CVE-2026-94398').app_products, ['elastic:kibana'])
        self.assertEqual(self._stored('CVE-2026-82294').checked_at, now)
        self.assertIsNone(self._stored('CVE-2020-00001'), 'a CVE out of scope is not kept')
        self.assertEqual(client.id_calls, [])

    def test_a_page_gap_marks_nothing_checked(self):
        now = _now()
        three_days = now - timedelta(days=3)
        self._in_scope('CVE-2026-82294')
        self._held('CVE-2026-82294', three_days)
        client = FakeClient(window=[_record(cve=f'CVE-2020-{i:05d}') for i in range(5)], gap=True)
        stats = nvd.sync(self.db.session, client, now=now)
        self.assertEqual(stats['window'], 'failed')
        self.assertEqual(stats['failed_requests'], 1)
        self.assertEqual(self._stored('CVE-2026-82294').checked_at, three_days)

    def test_a_window_too_wide_is_halved_and_checked_up_to_its_end(self):
        now = _now()
        old = now - timedelta(days=100)
        self._in_scope('CVE-2026-82294')
        self._held('CVE-2026-82294', old)
        client = FakeClient(window=[], totals=lambda s, e: 30000 if (e - s) > timedelta(days=30) else 0)
        stats = nvd.sync(self.db.session, client, now=now)
        self.assertEqual(stats['window'], 'partial')
        checked = self._stored('CVE-2026-82294').checked_at
        self.assertLess(checked, now)
        self.assertLessEqual(checked - (old - nvd.WINDOW_OVERLAP), timedelta(days=30))
        self.assertGreater(checked, old)

    def test_a_row_held_longer_than_the_window_reaches_is_fetched_again_by_id(self):
        now = _now()
        self._in_scope('CVE-2026-82294')
        self._held('CVE-2026-82294', now - timedelta(days=nvd.WINDOW_MAX_DAYS + 5))
        client = FakeClient([_record(cve='CVE-2026-82294')])
        nvd.sync(self.db.session, client, now=now)
        self.assertEqual(client.id_calls, [['CVE-2026-82294']])
        self.assertEqual(client.window_calls, [])

    def test_a_scanner_row_does_not_count_as_held(self):
        matches = {'cve': 'CVE-2026-94398', 'entries': [{'vendor': 'elastic', 'product': 'elasticsearch',
                                                         'version': '*'}]}
        nvd.write_rows(self.db.session, [nvd.scanner_row(matches, [])], source=nvd.SOURCE_SCANNER_DC)
        self.db.session.commit()
        self._in_scope('CVE-2026-94398')
        client = FakeClient([_record()])
        nvd.sync(self.db.session, client)
        self.assertEqual(client.id_calls, [['CVE-2026-94398']])
        self.assertEqual(self._stored().source, 'api')


class StepTestCase(_StoreCase):

    def setUp(self):
        super().setUp()
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        self.db.session.query(ScheduledJobClaim).filter_by(job_name=nvd.JOB_NAME).delete()
        self.db.session.query(ScheduledJobRun).filter_by(job_name=nvd.JOB_NAME).delete()
        self.db.session.commit()

    def test_off_by_default_it_does_nothing(self):
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        from services.intel_chain_service import step_is_switched_off
        self._in_scope('CVE-2026-94398')
        client = FakeClient([_record()])
        self.assertIsNone(nvd.run_cpe_nvd_sync(self.app, client=client))
        self.assertEqual(client.id_calls, [])
        self.assertIsNone(self.db.session.query(ScheduledJobClaim).filter_by(job_name=nvd.JOB_NAME).first())
        self.assertIsNone(self.db.session.query(ScheduledJobRun).filter_by(job_name=nvd.JOB_NAME).first())
        self.assertTrue(step_is_switched_off('cpe_nvd_sync', self.app.config.get('SETTINGS_SERVICE'),
                                             self.db.session))

    def test_on_it_claims_the_day_and_job_run_wraps_the_run(self):
        from models.dashboard import ScheduledJobRun
        self._in_scope('CVE-2026-94398')
        client = FakeClient([_record()])
        with mock.patch.object(nvd, 'nvd_fetch_enabled', return_value=True):
            first = nvd.run_cpe_nvd_sync(self.app, client=client)
            second = nvd.run_cpe_nvd_sync(self.app, client=client)
        self.assertEqual(first['written'], 1)
        self.assertIsNone(second, 'the day is claimed once')
        runs = self.db.session.query(ScheduledJobRun).filter_by(job_name=nvd.JOB_NAME).all()
        self.assertEqual([(r.status, r.items_processed) for r in runs], [('success', 1)])

    def test_it_steps_aside_while_the_feed_carries_the_records(self):
        from models.dashboard import ScheduledJobRun
        self._in_scope('CVE-2026-94398')
        client = FakeClient([_record()])
        with mock.patch.object(nvd, 'nvd_fetch_enabled', return_value=True), \
                mock.patch('services.intel_feed_service.SECTION_ORDER', ('kev', 'nvd-cve')), \
                mock.patch('services.intel_feed_client.feed_enabled', return_value=True):
            nvd.run_cpe_nvd_sync(self.app, client=client)
        self.assertEqual(client.id_calls, [])
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name=nvd.JOB_NAME).one()
        self.assertEqual(run.status, 'success', 'a skipped run says the step is alive')

    def test_it_is_the_chain_step_after_the_advisory_sweeps(self):
        from services import intel_chain_service as chain
        names = [name for name, _step in chain._steps()]
        # After the advisory download and its sweeps (ADV-25's kernel header rule sits between them, on the train);
        # before the CPE check that reads its records, and before No-Fix.
        self.assertLess(names.index('advisory_intel_fetch'), names.index('cpe_nvd_sync'))
        self.assertEqual(names.index('cpe_check_sweep'), names.index('cpe_nvd_sync') + 1)
        self.assertLess(names.index('cpe_nvd_sync'), names.index('no_fix_auto_ra'))


if __name__ == '__main__':
    unittest.main()
