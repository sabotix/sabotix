"""RUNNER-01 part 1.4: the trace `PATCH /api/runner/v1/jobs/<id>/trace?stage=<step>` (plan 3.3, 4.5) and the log
readers of a runner job.

What this file pins (plan section 10, part 1.4, acceptance):

* the offset rules: 202 on append with `Range: 0-<bytes held>`, 202 without effect on a repeat, 416 with `Range` on
  any other offset; `received_bytes` is the offset and keeps counting while the stored text is cut at 256 KiB;
* masking before a line is stored (the job's clone credential, the job token, the known shapes);
* the per-request limit (413) and the per-stage limit of 4 MiB (202, nothing stored, the offset moves on);
* only the job's own stage names; the archive rows of section 3.3 (`pod_uid` and `source` `runner`);
* `log_since` reads a runner job from the archive with no cluster client, incrementally by cursor.
"""
import os
import sys
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob, ManualScanLogArchive
from services import runner_protocol as protocol
from services import scan_log_service as logs
from services import scan_runner_registry as registry
from services import scan_runner_service as runner_service
from tests.manual_scan_test_utils import ManualScanTestBase
from utils.audit import system_actor

URL = protocol.API_PREFIX
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
CLONE_SECRET = 'plain-clone-value-0123456789'


def info():
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': 'in-process', 'contract': 2,
            'features': {'scanners': {'Trivy': '1.0'}, 'scanner_data': 'none'}}


def line(text, second=0):
    return f'2026-12-20T10:00:{second:02d}.000000Z {text}\n'


class _FailingClient:
    """A Kubernetes client that fails the test when anything is asked of it."""

    def __getattr__(self, name):
        raise AssertionError(f'the cluster client was used: {name}')


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.runner_row, self.runner_token = registry.create_runner(name='runner-a', actor=system_actor('test'))
        patcher = patch.object(runner_service, 'PROCESS_STARTED_AT', datetime(2000, 1, 1, tzinfo=timezone.utc))
        patcher.start()
        self.addCleanup(patcher.stop)
        job = self.enqueue()
        # The clone credential of this Project: the trace masks it (`scan_log_service._masking_secrets`).
        self.enable_manual_scans(**dict(RUNNER_MODE, **{f'CLONE_TOKEN_PROJECT_{self.project.id}': CLONE_SECRET}))
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': self.runner_token, 'system_id': 'host-1', 'info': info()})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        body = response.get_json()
        self.assertEqual(body['id'], job.id)
        self.job_id, self.token = body['id'], body['token']
        self.assertEqual(self.client.put(f'{URL}/jobs/{self.job_id}',
                                         json={'token': self.token, 'state': 'running'}).status_code, 200)

    def send(self, data, first, stage='checkout', token=None, content_range=None):
        if isinstance(data, str):
            data = data.encode('utf-8')
        headers = {protocol.HEADER_JOB_TOKEN: self.token if token is None else token,
                   protocol.HEADER_CONTENT_RANGE: content_range or protocol.content_range_value(
                       first, first + len(data) - 1)}
        return self.client.patch(f'{URL}/jobs/{self.job_id}/trace?{protocol.TRACE_STAGE_PARAM}={stage}',
                                 data=data, headers=headers, content_type='text/plain; charset=utf-8')

    def row(self, stage='checkout'):
        db.session.expire_all()
        return (db.session.query(ManualScanLogArchive)
                .filter_by(job_id=self.job_id, container_name=stage).one_or_none())

    def job(self):
        db.session.expire_all()
        return db.session.get(ManualScanJob, self.job_id)


class OffsetTestCase(_Base):

    def test_append_repeat_and_mismatch(self):
        first = line('Cloning the repository') + line('Checked out main', 1)
        size = len(first.encode())
        response = self.send(first, 0)
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        self.assertEqual(response.headers[protocol.HEADER_RANGE], f'0-{size}')
        self.assertEqual(response.headers[protocol.HEADER_JOB_STATUS], protocol.JOB_STATUS_RUNNING)
        self.assertEqual(response.headers[protocol.HEADER_TRACE_INTERVAL], '3')
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        row = self.row()
        self.assertEqual((row.pod_uid, row.source, row.received_bytes, row.attempt),
                         (logs.RUNNER_POD_UID, logs.SOURCE_RUNNER, size, 1))
        self.assertEqual(row.text, first)

        # The same chunk again (a lost answer): 202, nothing changes.
        repeat = self.send(first, 0)
        self.assertEqual(repeat.status_code, 202)
        self.assertEqual(repeat.headers[protocol.HEADER_RANGE], f'0-{size}')
        self.assertEqual((self.row().text, self.row().received_bytes), (first, size))

        # A gap, and a chunk that starts inside what was received and runs past it: 416 and where to resume.
        for start in (size + 10, size - 5):
            mismatch = self.send(line('more', 2), start)
            self.assertEqual(mismatch.status_code, 416, start)
            self.assertEqual(mismatch.headers[protocol.HEADER_RANGE], f'0-{size}')
            self.assertEqual(mismatch.headers[protocol.HEADER_JOB_STATUS], protocol.JOB_STATUS_RUNNING)
        self.assertEqual(self.row().received_bytes, size)

        second = line('Done', 3)
        follow = self.send(second, size)
        self.assertEqual(follow.status_code, 202)
        self.assertEqual(follow.headers[protocol.HEADER_RANGE], f'0-{size + len(second.encode())}')
        self.assertEqual(self.row().text, first + second)

    def test_each_stage_has_its_own_offset(self):
        self.send(line('checkout'), 0)
        response = self.send(line('trivy'), 0, stage='scanner-trivy')
        self.assertEqual(response.status_code, 202)
        self.assertEqual(self.row('scanner-trivy').received_bytes, len(line('trivy').encode()))

    def test_a_call_moves_the_lease(self):
        job = self.job()
        before = job.lease_expires_at
        job.lease_expires_at = before.replace(year=before.year - 1)
        db.session.commit()
        self.send(line('x'), 0)
        self.assertGreater(self.job().lease_expires_at, before.replace(year=before.year - 1))


class MaskingTestCase(_Base):

    def test_lines_are_masked_before_they_are_stored(self):
        text = (line(f'git clone https://oauth2:{CLONE_SECRET}@gitlab.example.com/secops/demo-service')
                + line(f'clone credential {CLONE_SECRET} was used', 1)
                + line(f'upload with {self.token}', 2)
                + line('export GITLAB_TOKEN=glpat-abcdefghijklmnop', 3))
        self.assertEqual(self.send(text, 0).status_code, 202)
        stored = self.row().text
        self.assertNotIn(CLONE_SECRET, stored)
        self.assertNotIn(self.token, stored)
        self.assertNotIn('glpat-abcdefghijklmnop', stored)
        self.assertGreaterEqual(stored.count('[REDACTED]'), 4)
        # The offset counts the bytes the runner sent, not the masked text.
        self.assertEqual(self.row().received_bytes, len(text.encode()))


class LimitTestCase(_Base):

    def test_a_chunk_over_the_request_limit_is_413(self):
        response = self.send(b'x' * (protocol.TRACE_PATCH_MAX_BYTES + 1), 0)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json(), {'error': protocol.ERROR_TOO_LARGE})
        self.assertEqual(response.headers[protocol.HEADER_JOB_STATUS], protocol.JOB_STATUS_RUNNING)
        self.assertIsNone(self.row())

    def test_past_four_mib_the_chunk_is_counted_and_not_stored(self):
        self.send(line('start'), 0)
        row = self.row()
        held = protocol.TRACE_STAGE_MAX_BYTES - 10
        row.received_bytes = held
        db.session.commit()
        chunk = line('past the limit', 5)
        response = self.send(chunk, held)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.headers[protocol.HEADER_RANGE], f'0-{held + len(chunk.encode())}')
        row = self.row()
        self.assertEqual(row.text, line('start'))
        self.assertEqual(row.received_bytes, held + len(chunk.encode()))

    def test_the_stored_text_keeps_the_last_256_kib_while_the_offset_counts_on(self):
        payload = ''.join(line('y' * 200, second % 60) for second in range(280))   # 64,120 bytes a chunk
        data = payload.encode()
        offset = 0
        for _ in range(6):
            self.assertEqual(self.send(data, offset).status_code, 202)
            offset += len(data)
        row = self.row()
        self.assertEqual(row.received_bytes, offset)
        self.assertTrue(row.truncated)
        self.assertLessEqual(len(row.text.encode()), logs.LOG_ARCHIVE_MAX_BYTES)


class RefusalTestCase(_Base):

    def test_only_the_stages_of_the_job(self):
        for stage in ('scanner-semgrep', 'unknown', ''):
            response = self.send(line('x'), 0, stage=stage)
            self.assertEqual(response.status_code, 400, stage)
            self.assertEqual(response.get_json(), {'error': protocol.ERROR_INVALID_STAGE})
        self.assertEqual(db.session.query(ManualScanLogArchive).count(), 0)

    def test_a_malformed_or_wrong_length_range_is_400(self):
        for value in ('abc', '5-2', '0-1', '-1-4', '0-9999999999999999'):
            response = self.send(line('x'), 0, content_range=value)
            self.assertEqual(response.status_code, 400, value)
            self.assertEqual(response.get_json(), {'error': protocol.ERROR_INVALID_RANGE})

    def test_another_token_is_403_and_nothing_is_stored(self):
        for token in ('mscan_1_unknown', ''):
            response = self.send(line('x'), 0, token=token)
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.get_json(), {'error': protocol.ERROR_FORBIDDEN})
        self.assertIsNone(self.row())


class LogReaderTestCase(_Base):

    def test_log_since_reads_the_archive_without_a_cluster_client(self):
        self.send(line('cloning') + line('cloned', 1), 0)
        self.send(line('trivy starts', 2), 0, stage='scanner-trivy')
        job = self.job()
        with patch.object(logs.k8s, 'default_client', side_effect=AssertionError('no cluster client')):
            answer = logs.log_since(db.session, job, None, client=_FailingClient())
        self.assertTrue(answer['available'])
        self.assertEqual([entry['stage'] for entry in answer['entries']], ['checkout', 'scanner-trivy'])
        self.assertEqual(answer['entries'][0]['text'], line('cloning') + line('cloned', 1))
        self.assertEqual(answer['complete'], [])            # the attempt still runs
        self.assertEqual(answer['message'], 'Following the running stage.')

        again = logs.log_since(db.session, job, answer['cursor'], client=_FailingClient())
        self.assertEqual(again['entries'], [])

        size = len((line('cloning') + line('cloned', 1)).encode())
        self.send(line('checkout done', 3), size)
        later = logs.log_since(db.session, self.job(), answer['cursor'], client=_FailingClient())
        self.assertEqual(later['entries'], [{'stage': 'checkout', 'text': line('checkout done', 3)}])

    def test_no_log_yet_says_so(self):
        answer = logs.log_since(db.session, self.job(), None, client=_FailingClient())
        self.assertFalse(answer['available'])
        self.assertEqual(answer['message'], 'The runner has not sent any log yet.')

    def test_the_whole_attempt_text_is_read_from_the_archive(self):
        self.send(line('cloning'), 0)
        with patch.object(logs.k8s, 'default_client', side_effect=AssertionError('no cluster client')):
            text, attempt = logs.attempt_log_text(db.session, self.job(), client=_FailingClient())
        self.assertEqual(attempt, 1)
        self.assertIn('===== Checkout (checkout)', text)
        self.assertIn('cloning', text)
