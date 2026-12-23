"""INT-02-F5 follow-up: a failed OSV ecosystem is visible.

`fetch_and_ingest_advisories` keeps going when one ecosystem fails, and now says which one and why (a fixed class, never
the exception's text). The chain step records the run as `partial` (some ecosystems ingested) or `failed` (none), with the
ecosystem names in the run's error, which is the text Job Health shows. All ecosystems fine: the run is a plain success
with no error, as before.

Review F-03 / F-08: a body that is not a readable archive (truncated, an HTML page with status 200, a corrupt member, no
record at all, over the size bound) is a failed ecosystem of class `unreadable`, from the real `ingest_advisory_file`;
when every ecosystem failed the advisory sweeps wait for tomorrow's data, when only some did they run.
"""
import io
import json
import zipfile
import unittest
from unittest import mock

import requests
from sqlalchemy.exc import OperationalError

from app import create_app
from models import db, ScheduledJobClaim, ScheduledJobRun
from services import intel_chain_service as chain
from services import vuln_intel_service as vis
from tests.intel_feed_support import osv_record, osv_zip

KEY = 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'
SECRET_URL_PART = 'secret-host-token-123'


def _response(status=200, raise_for_status=None):
    response = mock.MagicMock(status_code=status)
    response.__enter__.return_value = response
    response.iter_content.return_value = [b'zip']
    if raise_for_status is not None:
        response.raise_for_status.side_effect = raise_for_status
    return response


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

    @classmethod
    def tearDownClass(cls):
        db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        db.create_all()
        db.session.query(ScheduledJobRun).filter_by(job_name='advisory_intel_fetch').delete()
        db.session.query(ScheduledJobClaim).filter_by(job_name=vis.ADVISORY_INTEL_JOB_NAME).delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()


class FetchResultTestCase(_Base):

    def _fetch(self, by_ecosystem):
        """by_ecosystem: name -> a response, or an exception to raise from requests.get."""
        asked = []

        def get(url, **_kw):
            name = url.rsplit('/', 2)[1]
            asked.append(name)
            outcome = by_ecosystem.get(name, _response())
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with mock.patch('requests.get', side_effect=get), \
                mock.patch.object(vis, 'ingest_advisory_file', return_value={'processed': 2}):
            result = vis.fetch_and_ingest_advisories(db.session, ecosystems=['npm', 'PyPI', 'Maven'])
        return asked, result

    def test_all_succeed_nothing_failed(self):
        asked, result = self._fetch({})
        self.assertEqual(asked, ['npm', 'PyPI', 'Maven'])
        self.assertEqual(result, {'processed': 6, 'ecosystems': {'npm': 2, 'PyPI': 2, 'Maven': 2}, 'failed': {}})

    def test_one_fails_the_others_still_ingest_and_the_reason_is_a_fixed_class(self):
        error = requests.HTTPError(f'503 Server Error for url: https://x/{SECRET_URL_PART}/npm/all.zip')
        asked, result = self._fetch({'npm': _response(503, raise_for_status=error)})
        self.assertEqual(asked, ['npm', 'PyPI', 'Maven'])
        self.assertEqual(result['processed'], 4)
        self.assertEqual(result['ecosystems'], {'PyPI': 2, 'Maven': 2})
        self.assertEqual(result['failed'], {'npm': 'http_status'})
        self.assertNotIn(SECRET_URL_PART, repr(result))

    def test_failure_classes(self):
        cases = {
            'npm': requests.ConnectTimeout('slow'),
            'PyPI': requests.ConnectionError('refused'),
            'Maven': OperationalError('INSERT', {'p': 'v'}, Exception('connection lost')),
        }
        _, result = self._fetch(cases)
        self.assertEqual(result['failed'], {'npm': 'timeout', 'PyPI': 'network', 'Maven': 'database'})
        self.assertEqual(result['processed'], 0)
        self.assertTrue(set(result['failed'].values()) <= set(vis.ECOSYSTEM_FAILURE_CLASSES))

    def test_an_unreadable_dump_and_an_unexpected_error(self):
        import zipfile
        with mock.patch('requests.get', return_value=_response()), \
                mock.patch.object(vis, 'ingest_advisory_file',
                                  side_effect=[zipfile.BadZipFile('bad'), RuntimeError('boom')]):
            result = vis.fetch_and_ingest_advisories(db.session, ecosystems=['npm', 'PyPI'])
        self.assertEqual(result['failed'], {'npm': 'unreadable', 'PyPI': 'other'})

    def test_a_404_is_still_skipped_not_failed(self):
        _, result = self._fetch({'npm': _response(404)})
        self.assertEqual(result['failed'], {})
        self.assertEqual(sorted(result['ecosystems']), ['Maven', 'PyPI'])


class UnreadableDownloadTestCase(_Base):
    """The real `ingest_advisory_file` behind the download: nothing mocked but the HTTP call."""

    def _body(self, *chunks):
        response = mock.MagicMock(status_code=200)
        response.__enter__.return_value = response
        response.iter_content.return_value = list(chunks)
        return response

    def _fetch(self, body, ecosystems=('npm',)):
        with mock.patch('requests.get', return_value=body):
            return vis.fetch_and_ingest_advisories(db.session, ecosystems=list(ecosystems))

    def test_a_truncated_zip_is_a_failed_ecosystem(self):
        result = self._fetch(self._body(b'PK\x03\x04' + b'\x00' * 40))
        self.assertEqual(result, {'processed': 0, 'ecosystems': {}, 'failed': {'npm': 'unreadable'}})

    def test_an_html_error_page_with_status_200_is_a_failed_ecosystem(self):
        result = self._fetch(self._body(b'<html><body>502 Bad Gateway</body></html>'))
        self.assertEqual(result['failed'], {'npm': 'unreadable'})
        self.assertEqual(result['ecosystems'], {})

    def test_a_zip_with_a_corrupt_member_is_a_failed_ecosystem(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_STORED) as zf:
            zf.writestr('GHSA-f5hh-0000-aaaa.json', json.dumps(osv_record('GHSA-f5hh-0000-aaaa', 'CVE-2026-7300',
                                                                          'npm', 'pkg', '1.0.0')))
        data = bytearray(buffer.getvalue())
        data[data.index(b'"modified"') + 3] ^= 0x01
        result = self._fetch(self._body(bytes(data)))
        self.assertEqual(result['failed'], {'npm': 'unreadable'})

    def test_a_valid_archive_with_no_package_mapping_is_a_failed_ecosystem(self):
        result = self._fetch(self._body(osv_zip([])))
        self.assertEqual(result['failed'], {'npm': 'unreadable'})
        result = self._fetch(self._body(json.dumps({'not': 'a list of advisories'}).encode()))
        self.assertEqual(result['failed'], {'npm': 'unreadable'})

    def test_a_download_over_the_total_bound_is_a_failed_ecosystem(self):
        with mock.patch.object(vis, 'ADVISORY_INPUT_MAX_BYTES', 10):
            result = self._fetch(self._body(b'x' * 8, b'x' * 8))
        self.assertEqual(result['failed'], {'npm': 'unreadable'})

    def test_a_readable_archive_is_an_ingested_ecosystem_and_the_next_one_still_runs(self):
        good = osv_zip([osv_record('GHSA-f5hh-0001-aaaa', 'CVE-2026-7301', 'npm', 'pkg', '1.0.0')])
        bodies = iter([self._body(b'<html>502</html>'), self._body(good)])
        with mock.patch('requests.get', side_effect=lambda *_a, **_k: next(bodies)):
            result = vis.fetch_and_ingest_advisories(db.session, ecosystems=['npm', 'PyPI'])
        self.assertEqual(result['failed'], {'npm': 'unreadable'})
        self.assertEqual(result['ecosystems'], {'PyPI': 1})
        self.assertEqual(result['processed'], 1)


class ChainStepTestCase(_Base):

    def _step(self, result):
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set(KEY, 'true')
        self.addCleanup(settings.delete, KEY)
        with mock.patch('services.vuln_intel_service.fetch_and_ingest_advisories', return_value=result), \
                mock.patch('services.advisory_verdict_service.run_advisory_verdict_sweep') as verdicts, \
                mock.patch('services.advisory_content_service.run_advisory_content_sweep') as content:
            chain.run_advisory_intel_fetch(self.app)
        db.session.expire_all()
        run = db.session.query(ScheduledJobRun).filter_by(job_name='advisory_intel_fetch').one()
        return run, (verdicts.call_count, content.call_count)

    def test_one_ecosystem_failed_the_run_is_partial_and_names_it(self):
        run, sweeps = self._step({'processed': 4, 'ecosystems': {'PyPI': 2, 'Maven': 2},
                                  'failed': {'npm': 'http_status'}})
        self.assertEqual(run.status, 'partial')
        self.assertIn('npm (http_status)', run.error)
        self.assertNotIn('PyPI', run.error)
        self.assertEqual(run.items_processed, 4)
        self.assertEqual(sweeps, (1, 1))          # the data that did arrive is still swept

    def test_every_ecosystem_failed_the_run_is_failed_names_them_and_the_sweeps_wait(self):
        run, sweeps = self._step({'processed': 0, 'ecosystems': {},
                                  'failed': {'npm': 'timeout', 'PyPI': 'network'}})
        self.assertEqual(run.status, 'failed')
        self.assertIn('failed ecosystems: PyPI (network), npm (timeout)', run.error)
        self.assertEqual(sweeps, (0, 0))          # no new data: as when the whole download failed, they wait

    def test_all_succeeded_the_run_is_a_plain_success(self):
        run, sweeps = self._step({'processed': 6, 'ecosystems': {'npm': 6}, 'failed': {}})
        self.assertEqual((run.status, run.error), ('success', None))
        self.assertEqual(sweeps, (1, 1))

    def test_a_result_without_the_failed_key_is_a_success(self):
        run, _ = self._step({'processed': 3})
        self.assertEqual((run.status, run.error), ('success', None))

    def test_the_panel_shows_the_partial_run_with_its_error(self):
        from services.job_health_service import get_scheduled_jobs_health
        self._step({'processed': 4, 'ecosystems': {'PyPI': 4}, 'failed': {'npm': 'http_status'}})
        item = next(i for i in get_scheduled_jobs_health() if i['job_name'] == 'advisory_intel_fetch')
        self.assertEqual(item['last_run'].status, 'partial')
        self.assertIn('npm (http_status)', item['last_run'].error)


if __name__ == '__main__':
    unittest.main()
