"""Job-bound, bounded runner logs and maintainer access."""
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from models import db
from services import k8s_scan_job_service as k8s
from services import scan_log_service as logs
from tests.manual_scan_test_utils import ManualScanTestBase


class ScanLogsTest(ManualScanTestBase):
    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.job.k8s_job_name = 'mscan-1-1'
        self.job.attempt = 1
        # A job that owns a Kubernetes Job name was submitted; the capture
        # sweep bounds its candidates to one pod TTL of history, so leaving
        # this null would describe a job that cannot exist.
        self.job.k8s_submitted_at = logs.ms._now().replace(tzinfo=None)
        db.session.commit()
        self.cluster = Mock()
        self.cluster.available.return_value = True
        self.cluster.get_job.return_value = {'metadata': {'uid': 'job-uid'}}
        self.pod = {
            'metadata': {'name': 'runner-pod', 'uid': 'pod-uid',
                         'creationTimestamp': '2026-09-22T00:00:00Z',
                         'ownerReferences': [{'uid': 'job-uid', 'kind': 'Job', 'controller': True}]},
            'spec': {'initContainers': [{'name': 'checkout'}, {'name': 'scanner-trivy'}],
                     'containers': [{'name': 'uploader'}]},
            'status': {'initContainerStatuses': [
                {'name': 'checkout', 'state': {'terminated': {'exitCode': 0}}},
                {'name': 'scanner-trivy', 'state': {'running': {}}}],
                'containerStatuses': [{'name': 'uploader', 'state': {'waiting': {'reason': 'PodInitializing'}}}]}}
        self.cluster.list_job_pods.return_value = [self.pod]
        self.cluster.pod_logs.return_value = '2026-09-22 scanning repository\n<script>alert(1)</script>\n'

    def test_active_container_selected_and_text_preserved_as_data(self):
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        self.assertEqual(result['container'], 'scanner-trivy')
        self.assertIn('<script>', result['text'])
        self.cluster.pod_logs.assert_called_once_with('runner-pod', 'scanner-trivy',
                                                      namespace=self.job.k8s_namespace)

    def test_foreign_owner_never_read_even_if_label_selector_matched(self):
        self.pod['metadata']['ownerReferences'][0]['uid'] = 'other-job'
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        self.assertEqual(result['containers'], [])
        self.cluster.pod_logs.assert_not_called()

    def test_cannot_read_arbitrary_container(self):
        with self.assertRaises(logs.ms.ManualScanConflict):
            logs.get_job_logs(db.session, self.job, container='database', client=self.cluster)
        self.cluster.pod_logs.assert_not_called()

    def test_waiting_and_expired_states_are_explicit(self):
        result = logs.get_job_logs(db.session, self.job, container='uploader', client=self.cluster)
        self.assertIn('PodInitializing', result['message'])
        self.cluster.pod_logs.assert_not_called()
        self.cluster.get_job.return_value = None
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        self.assertIn('no longer available', result['message'])

    def test_known_credentials_and_terminal_control_sequences_are_removed(self):
        self.cluster.pod_logs.return_value = (
            'glpat-read-only-repo-scoped\nAuthorization: Bearer abcdefghijklmnop\n'
            'https://user:supersecret@example.com/repo password=hunter2 '
            '\x1b[31mhello\x1b[0m\n')
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        for secret in ('glpat-read-only-repo-scoped', 'abcdefghijklmnop', 'supersecret', 'hunter2', '\x1b'):
            self.assertNotIn(secret, result['text'])
        self.assertIn('hello', result['text'])

    # -- Capture without a viewer (SCANS-01 terminal-transition collection) ----

    def test_capture_archives_every_started_container_without_a_viewer(self):
        """Archiving used to happen only as a side effect of somebody opening
        the log view, and then only for the container they were looking at.
        On the dev cluster that left job #7 (clean run, never opened) and both
        failed jobs with no logs at all once the pod TTL expired."""
        from models.manual_scan import ManualScanLogArchive

        written = logs.capture_job_logs(db.session, self.job, client=self.cluster)

        rows = ManualScanLogArchive.query.filter_by(job_id=self.job.id).all()
        archived = sorted(r.container_name for r in rows)
        # checkout terminated and scanner-trivy is running -> both readable.
        # uploader is still waiting, so there is no log to ask for.
        self.assertEqual(archived, ['checkout', 'scanner-trivy'])
        self.assertEqual(written, 2)
        for row in rows:
            self.assertEqual(row.pod_uid, 'pod-uid')
            self.assertEqual(row.attempt, 1)

    def test_capture_skips_waiting_containers_instead_of_asking_for_logs(self):
        logs.capture_job_logs(db.session, self.job, client=self.cluster)
        asked = [call.args[1] for call in self.cluster.pod_logs.call_args_list]
        self.assertNotIn('uploader', asked)

    def test_capture_never_reads_a_pod_owned_by_another_job(self):
        self.pod['metadata']['ownerReferences'][0]['uid'] = 'other-job'
        self.assertEqual(logs.capture_job_logs(db.session, self.job, client=self.cluster), 0)
        self.cluster.pod_logs.assert_not_called()

    def test_capture_swallows_cluster_errors(self):
        """It runs inside cleanup; it must never be the reason a live
        credential is left behind in the cluster."""
        self.cluster.get_job.side_effect = k8s.K8sError('boom', status=500)
        self.assertEqual(logs.capture_job_logs(db.session, self.job, client=self.cluster), 0)

    def test_cleanup_captures_logs_before_deleting_the_secrets(self):
        """Ordering is the point: the masking pass needs the clone credential
        that the same function is about to delete, and the pod outlives this
        call only until its TTL."""
        from services import scan_runner_service as runner

        order = []
        self.cluster.delete_secret.side_effect = lambda *a, **k: order.append('secret') or True
        real_capture = logs.capture_job_logs

        def tracking_capture(*args, **kwargs):
            order.append('capture')
            return real_capture(*args, **kwargs)

        with patch('services.scan_log_service.capture_job_logs', side_effect=tracking_capture):
            runner.cleanup_job_resources(db.session, self.job, client=self.cluster)

        self.assertEqual(order[0], 'capture',
                         'secrets were deleted before the logs were archived')
        self.assertIn('secret', order)

    def test_cleanup_still_removes_secrets_when_capture_fails(self):
        from services import scan_runner_service as runner

        self.cluster.delete_secret.return_value = True
        with patch('services.scan_log_service.capture_job_logs',
                   side_effect=RuntimeError('capture exploded')):
            cleaned = runner.cleanup_job_resources(db.session, self.job, client=self.cluster)

        self.assertEqual(len(cleaned), 2, 'a capture failure blocked Secret cleanup')

    def test_terminal_capture_does_not_wait_for_the_credential_to_expire(self):
        """The reason this is a separate sweep pass and not part of cleanup.

        A successful job keeps its callback credential so a lost HTTP response
        can be replayed, and secret cleanup waits for that credential to
        expire. On the dev cluster job #10 finished at 05:34:22 with a pod TTL
        of 3600s (reclaimed 06:34:22) and a credential that lived until
        06:48:02 -- cleanup would have run a quarter of an hour after the pod,
        and the logs, were gone. So the capture has to run while the job is
        merely terminal, regardless of credential state.
        """
        from models.manual_scan import ManualScanLogArchive
        from services import scan_runner_service as runner

        self.job.status = 'succeeded'
        db.session.commit()
        # Every credential on this job is still live and unrevoked, which is
        # exactly the state that holds secret cleanup back.
        self.assertTrue(any(c.revoked_at is None for c in self.job.credentials)
                        or not self.job.credentials)

        captured = runner.capture_terminal_job_logs(db.session, client=self.cluster)

        self.assertGreater(captured, 0, 'terminal job logs were not captured')
        rows = ManualScanLogArchive.query.filter_by(job_id=self.job.id).all()
        self.assertEqual(sorted(r.container_name for r in rows),
                         ['checkout', 'scanner-trivy'])

    def test_terminal_capture_skips_jobs_that_already_have_an_archive(self):
        from services import scan_runner_service as runner

        self.job.status = 'succeeded'
        db.session.commit()
        runner.capture_terminal_job_logs(db.session, client=self.cluster)
        self.cluster.pod_logs.reset_mock()

        runner.capture_terminal_job_logs(db.session, client=self.cluster)
        self.cluster.pod_logs.assert_not_called()

    def test_terminal_capture_collects_a_retry_whose_earlier_attempt_is_archived(self):
        """Selecting on job_id alone would reintroduce the original defect.

        Attempt 1 fails, somebody opens the log view to see why -- the read
        path archives that attempt -- and the job retries. If the sweep
        excluded every job that has *any* archive row, that click would decide
        that attempt 2 is never collected, and its logs would die with the pod.
        """
        from models.manual_scan import ManualScanLogArchive
        from services import scan_runner_service as runner

        # Attempt 1, archived the old way: a viewer opened the log panel.
        logs.get_job_logs(db.session, self.job, client=self.cluster)
        self.assertTrue(ManualScanLogArchive.query.filter_by(
            job_id=self.job.id, attempt=1).count())

        self.job.attempt = 2
        self.job.k8s_job_name = 'mscan-1-2'
        self.job.status = 'dead_letter'
        self.job.finished_at = logs.ms._now().replace(tzinfo=None)
        db.session.commit()
        self.cluster.pod_logs.reset_mock()

        captured = runner.capture_terminal_job_logs(db.session, client=self.cluster)

        self.assertGreater(captured, 0, 'the retried attempt was never captured')
        rows = ManualScanLogArchive.query.filter_by(job_id=self.job.id, attempt=2).all()
        self.assertEqual(sorted(r.container_name for r in rows),
                         ['checkout', 'scanner-trivy'])

    def test_terminal_capture_collects_an_earlier_attempt_nobody_ever_opened(self):
        """The "before retry" half of SCANS-01's collection rule.

        A retry does not delete the previous attempt's Kubernetes Job -- the
        names are per-attempt -- so attempt 1's pod keeps the reason it failed
        until its own TTL. Looking only at `job.attempt` walks straight past
        it. Live evidence: job #1 timed out on attempt 2 and archived nothing,
        though its pod was still there.
        """
        from models.manual_scan import ManualScanLogArchive
        from services import scan_runner_service as runner

        self.job.attempt = 2
        self.job.k8s_job_name = 'mscan-1-2'
        self.job.status = 'timed_out'
        self.job.finished_at = logs.ms._now().replace(tzinfo=None)
        db.session.commit()

        runner.capture_terminal_job_logs(db.session, client=self.cluster)

        first = ManualScanLogArchive.query.filter_by(job_id=self.job.id, attempt=1).all()
        self.assertEqual(sorted(r.container_name for r in first),
                         ['checkout', 'scanner-trivy'],
                         "the failed attempt's logs were never collected")
        self.assertTrue(ManualScanLogArchive.query.filter_by(
            job_id=self.job.id, attempt=2).count())

    def test_terminal_capture_completes_an_attempt_the_viewer_only_partly_archived(self):
        """One click must not decide that the rest of the attempt is skipped.

        The read path archives the single container the viewer had open, so an
        attempt can hold a row and still be missing the containers that say
        why the scan failed.
        """
        from models.manual_scan import ManualScanLogArchive
        from services import scan_runner_service as runner

        logs.get_job_logs(db.session, self.job, client=self.cluster)
        rows = ManualScanLogArchive.query.filter_by(job_id=self.job.id, attempt=1).all()
        self.assertEqual([r.container_name for r in rows], ['scanner-trivy'])
        self.assertEqual(rows[0].source, logs.SOURCE_VIEWER)

        self.job.status = 'succeeded'
        db.session.commit()
        runner.capture_terminal_job_logs(db.session, client=self.cluster)

        rows = ManualScanLogArchive.query.filter_by(job_id=self.job.id, attempt=1).all()
        self.assertEqual(sorted(r.container_name for r in rows),
                         ['checkout', 'scanner-trivy'],
                         'the partly archived attempt was treated as finished')
        self.assertEqual({r.source for r in rows}, {logs.SOURCE_CAPTURE},
                         'a completed attempt stayed marked as unswept')

    def test_terminal_capture_ignores_jobs_older_than_the_pod_ttl(self):
        """Past the pod TTL no attempt can still have a pod to read.

        Without this bound a job that can never be archived -- #3 never
        created a pod at all -- would cost an API round trip on every 120s
        sweep for as long as the row exists.
        """
        from datetime import timedelta
        from services import scan_runner_service as runner

        self.job.status = 'dead_letter'
        self.job.k8s_submitted_at = (logs.ms._now() - timedelta(seconds=7200)).replace(tzinfo=None)
        db.session.commit()

        captured = runner.capture_terminal_job_logs(db.session, client=self.cluster)

        self.assertEqual(captured, 0)
        self.cluster.get_job.assert_not_called()

    def test_viewer_cannot_fetch_logs(self):
        viewer = self.make_user('viewer')
        self.login(viewer.id)
        with patch.object(logs, 'get_job_logs') as reader:
            self.assertEqual(self.client.get(f'/scans/{self.job.id}/logs.json').status_code, 403)
            reader.assert_not_called()

    def test_maintainer_endpoint_is_not_cached(self):
        self.login(self.maintainer.id)
        with patch.object(k8s, 'default_client', return_value=self.cluster):
            response = self.client.get(f'/scans/{self.job.id}/logs.json')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertEqual(response.json['container'], 'scanner-trivy')

    def test_client_encodes_and_bounds_log_request(self):
        transport = Mock()
        transport.request.return_value = (200, {'raw': 'x' * 70000})
        client = k8s.K8sApiClient(transport=transport)
        text = client.pod_logs('runner', 'scanner-trivy', namespace='scan-runner')
        self.assertEqual(len(text), 65536)
        method, path, body = transport.request.call_args.args
        self.assertEqual(method, 'GET')
        query = parse_qs(urlsplit(path).query)
        self.assertEqual(query['tailLines'], ['200'])
        self.assertEqual(query['limitBytes'], ['65536'])
        self.assertEqual(query['timestamps'], ['true'])

    def test_no_runner_reports_dispatch_error_without_cluster_read(self):
        self.job.k8s_job_name = None
        self.job.error = 'Callback address is missing.'
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        self.assertIn('not started', result['message'])
        self.assertIn('Callback address', result['text'])
        self.cluster.get_job.assert_not_called()

    def test_rbac_failure_does_not_expose_api_response(self):
        self.cluster.list_job_pods.side_effect = k8s.K8sError('sensitive upstream details', status=403)
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        self.assertIn('permissions', result['message'])
        self.assertNotIn('sensitive', str(result))

    def test_http_log_stream_is_bounded_and_closed_even_on_disconnect(self):
        client = k8s.K8sApiClient(host='https://cluster.example', token='test-token')
        response = Mock(status_code=200)
        response.raw.read.return_value = b'x' * 6000
        with patch('requests.request', return_value=response) as request:
            result = client.pod_logs('runner', 'checkout', namespace='scan-runner')
        self.assertEqual(len(result), 6000)  # JSON error fallback must not truncate at 2000.
        self.assertTrue(request.call_args.kwargs['stream'])
        response.raw.read.assert_called_once_with(65536, decode_content=True)
        response.close.assert_called_once()
        response.reset_mock()
        response.raw.read.side_effect = OSError('connection reset')
        with patch('requests.request', return_value=response):
            with self.assertRaises(k8s.K8sError):
                client.pod_logs('runner', 'checkout', namespace='scan-runner')
        response.close.assert_called_once()

    # -- SCAN-DETAIL-01 part 2: what the older readers still get --------------------------------------------------------

    def test_logs_json_answer_keeps_its_shape_and_container_choice(self):
        """The page's old poller and API v2/v3 read these keys; the stream work must not move them."""
        result = logs.get_job_logs(db.session, self.job, client=self.cluster)
        for key in ('job_id', 'attempt', 'pod', 'containers', 'container', 'text', 'message', 'active', 'tail_lines',
                    'limit_bytes', 'archived', 'truncated'):
            self.assertIn(key, result)
        self.assertEqual((result['tail_lines'], result['limit_bytes']), (200, 65536))
        self.assertEqual([c['name'] for c in result['containers']], ['checkout', 'scanner-trivy', 'uploader'])
        # No since_time and no limit_bytes: the call is what it always was.
        self.cluster.pod_logs.assert_called_once_with('runner-pod', 'scanner-trivy',
                                                      namespace=self.job.k8s_namespace)

    def test_logs_txt_without_all_is_still_the_single_container_text(self):
        self.login(self.maintainer.id)
        with patch.object(k8s, 'default_client', return_value=self.cluster):
            response = self.client.get(f'/scans/{self.job.id}/logs.txt')
        self.assertEqual(response.status_code, 200)
        self.assertIn('scanning repository', response.get_data(as_text=True))
        self.assertNotIn('=====', response.get_data(as_text=True))

    def test_viewer_tail_is_appended_to_the_archive_not_written_over_it(self):
        """The old reader hands `_archive` the last 200 lines every poll; a row the stream built longer stays."""
        from models.manual_scan import ManualScanLogArchive
        stamped = ''.join(f'2026-10-24T10:00:{second:02d}.000000000Z line {second}\n' for second in range(10))
        self.cluster.pod_logs.return_value = stamped
        logs.get_job_logs(db.session, self.job, container='scanner-trivy', client=self.cluster)
        row = ManualScanLogArchive.query.filter_by(job_id=self.job.id, container_name='scanner-trivy').one()
        self.assertEqual(row.text, stamped)
        self.cluster.pod_logs.return_value = ''.join(stamped.splitlines(True)[-3:]) + \
            '2026-10-24T10:00:10.000000000Z line 10\n'
        logs.get_job_logs(db.session, self.job, container='scanner-trivy', client=self.cluster)
        db.session.refresh(row)
        self.assertEqual(row.text, stamped + '2026-10-24T10:00:10.000000000Z line 10\n')

    def test_capture_resumes_where_the_archive_ends(self):
        from models.manual_scan import ManualScanLogArchive
        stamped = ''.join(f'2026-10-24T10:00:{second:02d}.000000000Z line {second}\n' for second in range(5))
        self.cluster.pod_logs.return_value = stamped
        logs.get_job_logs(db.session, self.job, container='scanner-trivy', client=self.cluster)
        self.cluster.pod_logs.reset_mock()
        self.cluster.pod_logs.return_value = stamped + '2026-10-24T10:00:05.000000000Z line 5\n'
        logs.capture_job_logs(db.session, self.job, client=self.cluster)
        trivy_calls = [c for c in self.cluster.pod_logs.call_args_list if c.args[1] == 'scanner-trivy']
        self.assertEqual(trivy_calls[0].kwargs['since_time'], '2026-10-24T10:00:04Z')
        row = ManualScanLogArchive.query.filter_by(job_id=self.job.id, container_name='scanner-trivy').one()
        self.assertEqual(row.text.count('line 5'), 1)
        self.assertEqual(row.text.count('\n'), 6)
