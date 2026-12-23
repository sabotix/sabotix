"""SCAN-DETAIL-01 part 2: the incremental runner-log stream (`scan_log_service.log_since`), its cursor and bounds, the
archive that grows with it, the whole-attempt download and the stage timeline (migration 256)."""
import base64
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from sqlalchemy import text as sql

from models import db
from models.manual_scan import ManualScanLogArchive
from services import k8s_scan_job_service as k8s
from services import scan_log_service as logs
from tests.manual_scan_test_utils import ManualScanTestBase

BASE = datetime(2026, 10, 24, 10, 0, 0, tzinfo=timezone.utc)


def stamp(millis, extra_ns=0):
    """An RFC 3339 nano time `millis` milliseconds after BASE, the way the kubelet writes it (nine digits)."""
    moment = BASE + timedelta(milliseconds=millis)
    return f'{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond * 1000 + extra_ns:09d}Z'


def line(millis, text='scanning', extra_ns=0):
    return f'{stamp(millis, extra_ns)} {text}\n'


class FakeCluster:
    """A cluster whose pod has per-container logs. `pod_logs` behaves like the API server: `sinceTime` has second
    resolution (the line at the cursor's second is returned again), no `sinceTime` means the last 200 lines, and the
    answer is cut at `limitBytes`."""

    def __init__(self):
        self.logs = {'checkout': [], 'scanner-trivy': [], 'scanner-semgrep': [], 'uploader': []}
        self.states = {'checkout': {'terminated': {'exitCode': 0}}, 'scanner-trivy': {'running': {}},
                       'scanner-semgrep': {'waiting': {'reason': 'PodInitializing'}},
                       'uploader': {'waiting': {'reason': 'PodInitializing'}}}
        self.pod_present = True
        self.fail = None
        self.calls = []
        self.get_job = Mock(side_effect=lambda *a, **k: {'metadata': {'uid': 'job-uid'}})
        self.list_calls = 0

    def available(self):
        return True

    def pod(self):
        """Every container in `states` but the uploader is an init container, in the order of the dict."""
        init = [name for name in self.states if name != 'uploader']
        main = [name for name in self.states if name == 'uploader']
        return {'metadata': {'name': 'runner-pod', 'uid': 'pod-uid', 'creationTimestamp': '2026-10-24T10:00:00Z',
                             'ownerReferences': [{'uid': 'job-uid', 'kind': 'Job', 'controller': True}]},
                'spec': {'initContainers': [{'name': name} for name in init],
                         'containers': [{'name': name} for name in main]},
                'status': {'initContainerStatuses': [{'name': n, 'state': self.states[n]} for n in init],
                           'containerStatuses': [{'name': n, 'state': self.states[n]} for n in main]}}

    def list_job_pods(self, job_id, attempt, *, namespace):
        self.list_calls += 1
        return [self.pod()] if self.pod_present else []

    def pod_logs(self, pod_name, container, *, namespace, since_time=None, limit_bytes=65536):
        self.calls.append((container, since_time, limit_bytes))
        if self.fail:
            raise self.fail
        lines = self.logs.get(container, [])
        if since_time:
            lines = [item for item in lines if item[:19] >= since_time[:19]]
        else:
            lines = lines[-200:]
        return ''.join(lines).encode()[:limit_bytes].decode('utf-8', errors='replace')


class ScanLogStreamTest(ManualScanTestBase):
    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.job.k8s_job_name = 'mscan-1-1'
        self.job.attempt = 1
        self.job.k8s_submitted_at = logs.ms._now().replace(tzinfo=None)
        db.session.commit()
        self.cluster = FakeCluster()

    # -- helpers -----------------------------------------------------------------------------------------------------
    def read(self, cursor=None, **kwargs):
        return logs.log_since(db.session, self.job, cursor, client=self.cluster, **kwargs)

    @staticmethod
    def text_of(answer, stage):
        return ''.join(entry['text'] for entry in answer['entries'] if entry['stage'] == stage)

    def drain(self, cursor=None, limit=30):
        """Poll until `more` is False; return (text per stage, answers, last cursor)."""
        out, answers = {}, []
        for _ in range(limit):
            answer = self.read(cursor)
            answers.append(answer)
            cursor = answer['cursor']
            for entry in answer['entries']:
                out[entry['stage']] = out.get(entry['stage'], '') + entry['text']
            if not answer['more']:
                break
        return out, answers, cursor

    def seed_archive(self, rows, source=logs.SOURCE_CAPTURE):
        for index, (container, text) in enumerate(rows):
            db.session.add(ManualScanLogArchive(
                job_id=self.job.id, attempt=1, pod_name='runner-pod', pod_uid='pod-uid', container_name=container,
                text=text, checksum_sha256='x' * 64, source=source,
                captured_at=datetime(2026, 10, 24, 10, 5, 0) - timedelta(seconds=index)))
        db.session.commit()

    def archive_row(self, container):
        return ManualScanLogArchive.query.filter_by(job_id=self.job.id, container_name=container).one()

    # -- cursor, increments, same-second overlap -------------------------------------------------------------------
    def test_only_new_lines_arrive_after_the_cursor(self):
        self.cluster.logs['checkout'] = [line(0, 'clone'), line(10, 'done')]
        self.cluster.logs['scanner-trivy'] = [line(20, 'a'), line(30, 'b')]
        first = self.read()
        self.assertEqual([entry['stage'] for entry in first['entries']], ['checkout', 'scanner-trivy'])
        self.assertEqual(self.text_of(first, 'scanner-trivy'), line(20, 'a') + line(30, 'b'))
        self.assertEqual(first['complete'], ['checkout'])
        self.assertFalse(first['more'])
        quiet = self.read(first['cursor'])
        self.assertEqual(quiet['entries'], [])
        self.assertEqual(quiet['cursor'], first['cursor'])
        self.cluster.logs['scanner-trivy'].append(line(40, 'c'))
        later = self.read(quiet['cursor'])
        self.assertEqual([(e['stage'], e['text']) for e in later['entries']], [('scanner-trivy', line(40, 'c'))])
        # A finished container is never read again once delivered whole.
        asked = [call[0] for call in self.cluster.calls[2:]]
        self.assertNotIn('checkout', asked)

    def test_lines_in_the_same_second_are_neither_repeated_nor_lost(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(1000, 'one'), line(1100, 'two'), line(1200, 'three')]
        got = [self.read()]
        trivy.append(line(1300, 'four'))                      # the same second, later
        got.append(self.read(got[-1]['cursor']))
        trivy.append(line(1300, 'five', extra_ns=0))          # the same nanosecond as the last delivered line
        trivy.append(line(1900, 'six'))
        got.append(self.read(got[-1]['cursor']))
        trivy.append(line(2000, 'seven'))                     # the next second
        got.append(self.read(got[-1]['cursor']))
        seen = ''.join(self.text_of(answer, 'scanner-trivy') for answer in got)
        self.assertEqual(seen, ''.join(trivy))
        self.assertEqual(seen.count('\n'), 7)
        # The second read asked from the cursor's second, not from the start.
        self.assertEqual(self.cluster.calls[-1][1], stamp(1900)[:19] + 'Z')

    def test_same_nanosecond_lines_are_counted_not_dropped(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(500, 'a'), line(500, 'b')]
        first = self.read()
        trivy.append(line(500, 'c'))                         # a third line with the very same time
        second = self.read(first['cursor'])
        self.assertEqual(self.text_of(first, 'scanner-trivy'), line(500, 'a') + line(500, 'b'))
        self.assertEqual(self.text_of(second, 'scanner-trivy'), line(500, 'c'))

    def test_a_line_still_being_written_is_held_back_until_it_ends(self):
        self.cluster.logs['scanner-trivy'] = [line(0, 'complete')]
        partial = stamp(10) + ' half a li'                  # no newline yet
        original = self.cluster.pod_logs
        self.cluster.pod_logs = lambda pod, container, **k: original(pod, container, **k) + (
            partial if container == 'scanner-trivy' else '')
        first = self.read()
        self.assertEqual(self.text_of(first, 'scanner-trivy'), line(0, 'complete'))
        self.cluster.pod_logs = original
        self.cluster.logs['scanner-trivy'].append(line(10, 'half a line'))
        second = self.read(first['cursor'])
        self.assertEqual(self.text_of(second, 'scanner-trivy'), line(10, 'half a line'))

    def test_a_finished_containers_last_unterminated_line_is_delivered(self):
        self.cluster.states['scanner-trivy'] = {'terminated': {'exitCode': 0}}
        original = self.cluster.pod_logs
        self.cluster.pod_logs = lambda pod, container, **k: original(pod, container, **k) + (
            stamp(9) + ' no newline at the end' if container == 'scanner-trivy' else '')
        answer = self.read()
        self.assertTrue(self.text_of(answer, 'scanner-trivy').endswith('no newline at the end\n'))
        self.assertIn('scanner-trivy', answer['complete'])

    def test_malformed_foreign_or_oversized_cursors_start_fresh(self):
        self.cluster.logs['scanner-trivy'] = [line(0, 'a')]
        good = self.read()['cursor']
        other_attempt = base64.urlsafe_b64encode(json.dumps(
            {'a': 7, 'u': 'pod-uid', 'c': {'scanner-trivy': [10 ** 18, 1]}, 'd': []}).encode()).decode()
        other_pod = base64.urlsafe_b64encode(json.dumps(
            {'a': 1, 'u': 'old-pod', 'c': {'scanner-trivy': [10 ** 19, 1]}, 'd': ['checkout']}).encode()).decode()
        for bad in ('not-base64!!', 'e30', other_attempt, other_pod, 'A' * 2000, 42):
            answer = self.read(bad)
            self.assertEqual(self.text_of(answer, 'scanner-trivy'), line(0, 'a'), bad)
        self.assertLessEqual(len(good), logs.CURSOR_MAX_CHARS)
        decoded = logs.decode_cursor(good, 1)
        self.assertEqual(decoded['u'], 'pod-uid')
        self.assertEqual(decoded['d'], {'checkout'})

    def test_cursor_stays_small_for_many_containers(self):
        positions = {f'scanner-{index}-' + 'x' * 40: (int(BASE.timestamp()) * 10 ** 9, 3) for index in range(40)}
        token = logs.encode_cursor(1, 'u' * 36, positions, set())
        self.assertLessEqual(len(token), logs.CURSOR_MAX_CHARS)

    # -- bounds ------------------------------------------------------------------------------------------------------
    def test_an_answer_carries_at_most_64_kib_and_chained_reads_lose_nothing(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy.append(line(0, 'first'))
        first = self.read()
        trivy += [line(index * 10, 'x' * 90) for index in range(1, 3001)]       # ~300 KB, 100 lines a second
        out, answers, _ = self.drain(first['cursor'])
        self.assertGreater(len(answers), 4)
        for answer in answers:
            self.assertLessEqual(sum(len(e['text'].encode()) for e in answer['entries']), logs.LOG_ANSWER_MAX_BYTES)
        self.assertEqual(out['scanner-trivy'], ''.join(trivy[1:]))
        self.assertFalse(answers[-1]['more'])
        self.assertTrue(all(answer['more'] for answer in answers[:-1]))

    def test_at_most_four_reads_an_answer_and_the_rest_waits(self):
        done = {'terminated': {'exitCode': 0}}
        self.cluster.states = {'checkout': done, 'scanner-trivy': done, 'scanner-semgrep': done, 'extra-1': done,
                               'extra-2': done, 'uploader': done}
        for name in self.cluster.states:
            self.cluster.logs[name] = [line(0, name)]
        first = self.read()
        self.assertEqual(len(self.cluster.calls), logs.LOG_ANSWER_MAX_READS)
        self.assertTrue(first['more'])
        second = self.read(first['cursor'])
        self.assertEqual(len(self.cluster.calls), logs.LOG_ANSWER_MAX_READS + 2)
        self.assertFalse(second['more'])
        got = {e['stage'] for e in first['entries'] + second['entries']}
        self.assertEqual(got, set(self.cluster.states))
        self.assertEqual(self.cluster.get_job.call_count, 2)
        self.assertEqual(self.cluster.list_calls, 2)

    def test_statements_per_answer_are_bounded(self):
        """The job is loaded and `settings` handed in, as the route does. A quiet answer touches the database not at
        all; one with new lines pays for masking (`_masking_secrets` alone is 10 statements: product, connection and
        the credential settings), one archive read, one write and the retention setting."""
        from services import manual_scan_service as ms
        from tests import sql_counter
        settings = ms.get_settings()
        trivy = self.cluster.logs['scanner-trivy']
        trivy.append(line(0, 'a'))
        first = self.read()
        trivy.append(line(10, 'b'))
        db.session.expire_all()
        db.session.refresh(self.job)
        with sql_counter.statements(db.engine) as seen:
            answer = self.read(first['cursor'], settings=settings)
        self.assertEqual(self.text_of(answer, 'scanner-trivy'), line(10, 'b'))
        # SEC-24: 13 -> 14. The clone credential order asks whether the connection's secret can be read
        # (`connections.secret_state`) before it reads it; here, outside a request, that is a second statement for the
        # same row (inside a request the settings memo answers it).
        self.assertLessEqual(len(seen), 14, list(seen))
        self.assertEqual(len([s for s in seen if s.lstrip().startswith('UPDATE')]), 1, list(seen))
        db.session.expire_all()
        db.session.refresh(self.job)
        with sql_counter.statements(db.engine) as quiet:
            self.read(answer['cursor'], settings=settings)
        self.assertEqual(len(quiet), 0, list(quiet))

    def test_the_first_look_asks_for_the_tail_and_says_the_head_may_be_gone(self):
        self.cluster.logs['scanner-trivy'] = [line(index * 10, f'n{index}') for index in range(250)]
        answer = self.read()
        self.assertEqual(self.cluster.calls[-1][1], None)                       # no sinceTime
        self.assertEqual(self.text_of(answer, 'scanner-trivy').count('\n'), 200)
        self.assertTrue(answer['truncated']['scanner-trivy'])
        self.assertTrue(self.archive_row('scanner-trivy').truncated)

    def test_a_container_that_has_not_started_is_not_read(self):
        self.read()
        self.assertEqual({call[0] for call in self.cluster.calls}, {'checkout', 'scanner-trivy'})

    # -- archive: append, cap, no-op ---------------------------------------------------------------------------------
    def test_the_archive_grows_with_the_stream_and_holds_each_line_once(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(0, 'a'), line(1000, 'b')]
        first = self.read()
        trivy += [line(1000, 'b2'), line(2000, 'c')]
        self.read(first['cursor'])
        self.assertEqual(self.archive_row('scanner-trivy').text, ''.join(trivy))
        self.assertEqual(self.archive_row('scanner-trivy').source, logs.SOURCE_VIEWER)

    def test_a_reload_without_a_cursor_does_not_duplicate_the_archive(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(0, 'a'), line(5, 'b'), line(5, 'b2')]
        self.read()
        again = self.read(None)                                  # the page was reloaded: no cursor, a tail read
        self.assertEqual(self.text_of(again, 'scanner-trivy'), ''.join(trivy))
        self.assertEqual(self.archive_row('scanner-trivy').text, ''.join(trivy))

    def test_nothing_new_writes_nothing(self):
        self.cluster.logs['scanner-trivy'] = [line(0, 'a')]
        first = self.read()
        row_before = (self.archive_row('scanner-trivy').id, self.archive_row('scanner-trivy').checksum_sha256)
        with patch.object(logs, '_commit_quietly') as commit, patch.object(logs, '_append_text') as append:
            quiet = self.read(first['cursor'])
        commit.assert_not_called()
        append.assert_not_called()
        self.assertEqual(quiet['entries'], [])
        row = self.archive_row('scanner-trivy')
        self.assertEqual((row.id, row.checksum_sha256), row_before)

    def test_the_viewers_old_style_tail_never_shrinks_a_longer_row(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(index * 10, f'n{index}') for index in range(300)]
        self.read()                                                              # 200-line first look
        full = self.archive_row('scanner-trivy').text
        # logs.json's reader hands `_archive` its own 200-line tail: nothing is replaced, nothing duplicated.
        logs.get_job_logs(db.session, self.job, container='scanner-trivy', client=Mock(
            available=Mock(return_value=True), get_job=self.cluster.get_job, list_job_pods=self.cluster.list_job_pods,
            pod_logs=lambda *a, **k: ''.join(trivy[-50:])))
        self.assertEqual(self.archive_row('scanner-trivy').text, full)

    def test_the_cap_drops_the_oldest_lines_and_marks_the_row_truncated(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy.append(line(0, 'the very first line'))
        cursor = self.read()['cursor']
        trivy += [line(index * 10, f'{index:05d} ' + 'y' * 90) for index in range(1, 4001)]     # ~400 KB
        out, _, _ = self.drain(cursor)
        self.assertEqual(out['scanner-trivy'], ''.join(trivy[1:]))               # the stream itself lost nothing
        row = self.archive_row('scanner-trivy')
        self.assertLessEqual(len(row.text.encode()), logs.LOG_ARCHIVE_MAX_BYTES)
        self.assertGreater(len(row.text.encode()), logs.LOG_ARCHIVE_MAX_BYTES - 200)
        self.assertTrue(row.truncated)
        self.assertNotIn('the very first line', row.text)
        self.assertTrue(row.text.endswith(trivy[-1]))
        self.assertRegex(row.text.split('\n', 1)[0], r'^\d{4}-\d\d-\d\dT[\d:.]+Z \d{5} y+$')

    def test_append_text_is_idempotent_for_a_repeated_tail(self):
        pod = self.cluster.pod()
        for _ in range(3):
            logs._append_text(db.session, self.job, attempt=1, pod=pod, container='checkout',
                              text=line(0, 'a') + line(5, 'b'), settings=logs.ms.get_settings(), overlap=True)
            db.session.commit()
        self.assertEqual(self.archive_row('checkout').text, line(0, 'a') + line(5, 'b'))

    # -- masking -----------------------------------------------------------------------------------------------------
    def test_every_line_is_masked_before_it_is_returned_or_stored(self):
        self.cluster.logs['scanner-trivy'] = [
            line(0, 'clone https://user:supersecret@example.com/repo'),
            line(10, 'glpat-read-only-repo-scoped password=hunter2 \x1b[31mred\x1b[0m')]
        answer = self.read()
        stored = self.archive_row('scanner-trivy').text
        for text in (self.text_of(answer, 'scanner-trivy'), stored):
            for secret in ('supersecret', 'glpat-read-only-repo-scoped', 'hunter2', '\x1b'):
                self.assertNotIn(secret, text)
            self.assertIn('red', text)
        self.assertEqual(self.text_of(answer, 'scanner-trivy'), stored)

    # -- the pod goes away ---------------------------------------------------------------------------------------------
    def test_pod_gone_mid_stream_switches_to_the_archive_for_the_rest(self):
        self.cluster.logs['checkout'] = [line(0, 'clone')]
        self.cluster.logs['scanner-trivy'] = [line(10, 'a')]
        first = self.read()
        self.cluster.pod_present = False
        calls_before = len(self.cluster.calls)
        gone = self.read(first['cursor'])
        self.assertEqual(len(self.cluster.calls), calls_before)                   # no log read for a pod that is gone
        self.assertTrue(gone['archived'])
        self.assertEqual(gone['message'], 'Runner pod is gone; showing archived output.')
        self.assertEqual(gone['entries'], [])                                    # the client already has all of it
        self.assertEqual(set(gone['complete']), {'checkout', 'scanner-trivy'})
        # A client that never saw the stream gets everything the archive holds, in order.
        fresh = self.read(None)
        self.assertEqual([e['stage'] for e in fresh['entries']], ['checkout', 'scanner-trivy'])

    def test_a_failing_read_changes_nothing_and_says_so_without_exception_text(self):
        self.cluster.logs['scanner-trivy'] = [line(0, 'a')]
        first = self.read()
        self.cluster.fail = k8s.K8sError('internal upstream detail 10.0.0.7', status=500)
        failed = self.read(first['cursor'])
        self.assertEqual(failed['entries'], [])
        self.assertEqual(failed['cursor'], first['cursor'])
        self.assertIn('temporarily unavailable', failed['message'])
        self.assertNotIn('10.0.0.7', str(failed))
        self.cluster.fail = k8s.K8sError('forbidden', status=403)
        self.assertIn('permissions', self.read(first['cursor'])['message'])

    def test_job_object_gone_without_archive_says_so(self):
        self.cluster.get_job.side_effect = None
        self.cluster.get_job.return_value = None
        answer = self.read()
        self.assertIn('no longer available', answer['message'])
        self.assertFalse(answer['available'])

    # -- a finished attempt --------------------------------------------------------------------------------------------
    def test_terminal_job_is_answered_from_the_archive_with_no_cluster_call(self):
        """D7: every captured container, in container order, not the one `.first()` row."""
        self.job.status = 'succeeded'
        db.session.commit()
        self.seed_archive([('uploader', line(30, 'imported')), ('scanner-trivy', line(20, 'trivy')),
                           ('checkout', line(10, 'clone'))])
        cluster = Mock()
        answer = logs.log_since(db.session, self.job, None, client=cluster)
        self.assertEqual([e['stage'] for e in answer['entries']], ['checkout', 'scanner-trivy', 'uploader'])
        self.assertEqual(answer['complete'], ['checkout', 'scanner-trivy', 'uploader'])
        self.assertTrue(answer['archived'])
        self.assertEqual(answer['message'], 'Showing archived runner output.')
        self.assertFalse(answer['more'])
        self.assertEqual({call[0] for call in cluster.method_calls} - {'available'}, set())
        cluster.get_job.assert_not_called()
        cluster.pod_logs.assert_not_called()
        # The client that already has everything gets nothing the next time; one that had checkout gets the rest.
        again = logs.log_since(db.session, self.job, answer['cursor'], client=cluster)
        self.assertEqual(again['entries'], [])
        partial = logs.encode_cursor(1, 'pod-uid', {}, {'checkout'})
        rest = logs.log_since(db.session, self.job, partial, client=cluster)
        self.assertEqual([e['stage'] for e in rest['entries']], ['scanner-trivy', 'uploader'])

    def test_scanner_containers_are_ordered_like_the_manifest(self):
        self.job.status = 'succeeded'
        db.session.commit()
        self.seed_archive([('uploader', 'u\n'), ('scanner-trivy', 't\n'), ('scanner-semgrep', 's\n'),
                           ('checkout', 'c\n')])
        answer = logs.log_since(db.session, self.job, None, client=Mock())
        # The job's own scanner (Trivy) sits right after checkout, a container no task names after it, the uploader last.
        self.assertEqual([e['stage'] for e in answer['entries']],
                         ['checkout', 'scanner-trivy', 'scanner-semgrep', 'uploader'])

    def test_terminal_job_with_only_a_viewers_rows_is_captured_once_then_served_from_the_archive(self):
        self.cluster.states = {name: {'terminated': {'exitCode': 0}} for name in self.cluster.states}
        for name in self.cluster.logs:
            self.cluster.logs[name] = [line(0, f'{name} one'), line(10, f'{name} two')]
        trivy = self.cluster.logs['scanner-trivy']
        self.read()                                                  # a viewer archived the tail
        trivy.append(line(20, 'late line after the viewer left'))
        self.job.status = 'succeeded'
        db.session.commit()
        answer = self.read()
        self.assertIn('late line after the viewer left', self.archive_row('scanner-trivy').text)
        self.assertEqual(self.archive_row('scanner-trivy').source, logs.SOURCE_CAPTURE)
        self.assertEqual([e['stage'] for e in answer['entries']],
                         ['checkout', 'scanner-trivy', 'scanner-semgrep', 'uploader'])
        calls = len(self.cluster.calls)
        self.read()
        self.assertEqual(len(self.cluster.calls), calls)             # captured: no further cluster read

    def test_capture_appends_after_a_viewer_instead_of_replacing(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(index * 10, f'n{index}') for index in range(300)]
        self.read()                                                  # viewer: last 200 lines
        self.cluster.states['scanner-trivy'] = {'terminated': {'exitCode': 0}}
        trivy.append(line(5000, 'after'))
        logs.capture_job_logs(db.session, self.job, client=self.cluster)
        text = self.archive_row('scanner-trivy').text
        self.assertEqual(text, ''.join(trivy[100:]))
        self.assertEqual(text.count('after'), 1)

    # -- the whole attempt ---------------------------------------------------------------------------------------------
    def test_attempt_text_has_every_container_in_order_under_a_header(self):
        self.job.status = 'succeeded'
        self.job.stage_timeline = {'checkout': {'started_at': '2026-10-24T10:00:00Z',
                                                'finished_at': '2026-10-24T10:00:20Z', 'exit_code': 0,
                                                'reason': 'Completed'}}
        db.session.commit()
        self.seed_archive([('uploader', line(30, 'imported')), ('scanner-trivy', line(20, 'trivy')),
                           ('checkout', line(10, 'clone'))])
        row = self.archive_row('scanner-trivy')
        row.truncated = True
        db.session.commit()
        text, attempt = logs.attempt_log_text(db.session, self.job, client=Mock())
        self.assertEqual(attempt, 1)
        order = [text.index(marker) for marker in ('===== Checkout (checkout)', '===== Trivy (scanner-trivy)',
                                                   '===== Upload & import (uploader)')]
        self.assertEqual(order, sorted(order))
        self.assertIn('started 2026-10-24T10:00:00Z · finished 2026-10-24T10:00:20Z · exit 0 =====', text)
        self.assertIn('[earlier output was dropped', text)
        for marker in ('clone', 'trivy', 'imported'):
            self.assertIn(marker, text)

    def test_attempt_text_of_a_running_job_walks_the_pod_from_its_first_line(self):
        trivy = self.cluster.logs['scanner-trivy']
        trivy += [line(index * 10, f'n{index:04d}') for index in range(400)]     # more than the 200-line first look
        self.cluster.logs['checkout'] = [line(0, 'clone')]
        text, _ = logs.attempt_log_text(db.session, self.job, client=self.cluster)
        self.assertIn('n0000', text)
        self.assertIn('n0399', text)
        self.assertEqual(text.count('n0100'), 1)
        self.assertLess(text.index('===== Checkout'), text.index('===== Trivy'))

    def test_logs_txt_all_is_served_to_maintainers_only_and_plain_logs_txt_is_unchanged(self):
        self.job.status = 'succeeded'
        db.session.commit()
        self.seed_archive([('scanner-trivy', line(20, 'trivy')), ('checkout', line(10, 'clone'))])
        viewer = self.make_user('viewer')
        self.login(viewer.id)
        self.assertEqual(self.client.get(f'/scans/{self.job.id}/logs.txt?all=1').status_code, 403)
        self.login(self.maintainer.id)
        with patch.object(k8s, 'default_client', return_value=Mock()):
            response = self.client.get(f'/scans/{self.job.id}/logs.txt?all=1')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertIn('scan-%d-attempt-1.log' % self.job.id, response.headers['Content-Disposition'])
        body = response.get_data(as_text=True)
        self.assertLess(body.index('===== Checkout'), body.index('===== Trivy'))
        with patch.object(logs, 'get_job_logs', return_value={'text': 'single container', 'attempt': 1}) as reader:
            plain = self.client.get(f'/scans/{self.job.id}/logs.txt')
        reader.assert_called_once()
        self.assertEqual(plain.get_data(as_text=True), 'single container')
        with patch.object(k8s, 'default_client', return_value=Mock()):
            self.assertEqual(self.client.get(f'/scans/{self.job.id}/logs.txt?all=1&attempt=9').status_code, 404)

    # -- stage timeline (migration 256) --------------------------------------------------------------------------------
    def timed_pod(self):
        pod = FakeCluster.pod(self.cluster)
        pod['status']['initContainerStatuses'] = [
            {'name': 'checkout', 'state': {'terminated': {
                'startedAt': '2026-10-24T10:00:00Z', 'finishedAt': '2026-10-24T10:00:20Z', 'exitCode': 0,
                'reason': 'Completed'}}},
            {'name': 'scanner-trivy', 'state': {'running': {'startedAt': '2026-10-24T10:00:21Z'}}},
            {'name': 'scanner-semgrep', 'state': {'waiting': {'reason': 'PodInitializing'}}}]
        return pod

    def test_stage_timeline_from_pod_skips_waiting_containers_and_masks_the_reason(self):
        pod = self.timed_pod()
        pod['status']['initContainerStatuses'][0]['state']['terminated']['reason'] = 'token=abcdef123456'
        timeline = logs.stage_timeline_from_pod(pod)
        self.assertEqual(set(timeline), {'checkout', 'scanner-trivy'})
        self.assertEqual(timeline['scanner-trivy'], {'started_at': '2026-10-24T10:00:21Z', 'finished_at': None,
                                                     'exit_code': None, 'reason': None})
        self.assertNotIn('abcdef123456', timeline['checkout']['reason'])

    def test_capture_writes_the_stage_timeline_for_the_current_attempt(self):
        self.cluster.pod = self.timed_pod
        self.cluster.logs['checkout'] = [line(0, 'clone')]
        logs.capture_job_logs(db.session, self.job, client=self.cluster)
        db.session.refresh(self.job)
        self.assertEqual(self.job.stage_timeline['checkout']['exit_code'], 0)
        self.assertEqual(self.job.stage_timeline['checkout']['finished_at'], '2026-10-24T10:00:20Z')
        self.assertIsNone(self.job.stage_timeline['scanner-trivy']['finished_at'])

    def test_capture_of_an_earlier_attempt_leaves_the_timeline_alone(self):
        self.job.attempt = 2
        db.session.commit()
        self.cluster.pod = self.timed_pod
        self.cluster.logs['checkout'] = [line(0, 'clone')]
        logs.capture_job_logs(db.session, self.job, attempt=1, client=self.cluster)
        db.session.refresh(self.job)
        self.assertIsNone(self.job.stage_timeline)

    def test_the_reconcile_sweep_records_the_stage_timeline_while_the_pod_exists(self):
        from services import scan_runner_service as runner
        self.job.status = 'running'
        self.job.deadline_at = logs.ms._now().replace(tzinfo=None) + timedelta(hours=1)
        db.session.commit()
        self.cluster.pod = self.timed_pod
        self.cluster.get_job.side_effect = None
        self.cluster.get_job.return_value = {'metadata': {'uid': 'job-uid'}, 'status': {'active': 1}}
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.cluster), 'running')
        db.session.refresh(self.job)
        self.assertEqual(set(self.job.stage_timeline), {'checkout', 'scanner-trivy'})

    def test_the_sweep_survives_a_pod_it_cannot_read(self):
        from services import scan_runner_service as runner
        self.job.status = 'running'
        self.job.deadline_at = logs.ms._now().replace(tzinfo=None) + timedelta(hours=1)
        db.session.commit()
        self.cluster.get_job.side_effect = None
        self.cluster.get_job.return_value = {'metadata': {'uid': 'job-uid'}, 'status': {'active': 1}}
        self.cluster.list_job_pods = Mock(side_effect=k8s.K8sError('boom', status=500))
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.cluster), 'running')
        db.session.refresh(self.job)
        self.assertIsNone(self.job.stage_timeline)

    # -- the client and the migration ----------------------------------------------------------------------------------
    def test_pod_logs_sends_since_time_instead_of_a_tail_and_never_asks_for_more_than_64_kib(self):
        from urllib.parse import parse_qs, urlsplit
        transport = Mock()
        transport.request.return_value = (200, {'raw': 'x' * 70000})
        client = k8s.K8sApiClient(transport=transport)
        text = client.pod_logs('runner', 'scanner-trivy', namespace='scan-runner',
                               since_time='2026-10-24T10:00:01Z', limit_bytes=10 ** 9)
        self.assertEqual(len(text), 65536)
        query = parse_qs(urlsplit(transport.request.call_args.args[1]).query)
        self.assertEqual(query['sinceTime'], ['2026-10-24T10:00:01Z'])
        self.assertNotIn('tailLines', query)
        self.assertEqual(query['limitBytes'], ['65536'])
        self.assertEqual(query['timestamps'], ['true'])
        client.pod_logs('runner', 'scanner-trivy', namespace='scan-runner', limit_bytes=5000)
        query = parse_qs(urlsplit(transport.request.call_args.args[1]).query)
        self.assertEqual((query['tailLines'], query['limitBytes']), (['200'], ['5000']))
        self.assertNotIn('sinceTime', query)

    def test_migration_256_is_registered_and_adds_the_column_once(self):
        import inspect
        import services.migration_service as migration_service
        from services.migration_service import _migrate_256_manual_scan_job_stage_timeline as m256
        self.assertIn("'256_manual_scan_job_stage_timeline'", inspect.getsource(migration_service))

        def columns():
            with db.engine.connect() as conn:
                return {row[0] for row in conn.execute(sql(
                    "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('manual_scan_job') "
                    "AND attnum > 0 AND NOT attisdropped")).all()}

        self.assertIn('stage_timeline', columns())
        self.assertFalse(m256(self.app), 'the model built the column already')
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(sql('ALTER TABLE manual_scan_job DROP COLUMN stage_timeline'))
        self.assertTrue(m256(self.app))
        self.assertIn('stage_timeline', columns())
        self.assertFalse(m256(self.app), 'a second run changes nothing')
        with db.engine.connect() as conn:
            self.assertEqual(conn.execute(sql(
                'SELECT COUNT(*) FROM manual_scan_job WHERE stage_timeline IS NOT NULL')).scalar(), 0)
