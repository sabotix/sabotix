"""SCAN-DETAIL-01 part 1: `GET /scans/<id>/live.json` and `services/scan_live_service.live_view`.

Locked here: the stage states (pod while it exists, database when it does not, the database winning over a stale pod),
the reasons masked on the way out, the cadence the server decides, the permission split (the rail for anyone with
access; the `log` key, part 3, only for maintainers, owners and admins, null and unread for everyone else), no cluster
call for a job that has ended and nobody may read the log of, and the bounds: at most two cluster calls and ten SQL
statements per answer without the log.
"""
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from models import db
from models.manual_scan import ManualScanJob, ManualScanLogArchive, ManualScanReport, ManualScanTask
from models.native import (NativeFinding, NativeFindingObservation, NativeProjectMember, NativeTest,
                           NativeTestImport)
from services import manual_scan_service as ms
from services import scan_live_service as live
from tests import sql_counter
from tests.manual_scan_test_utils import ManualScanTestBase

SHA = 'a' * 40
SECRET = 'glpat-live-view-secret-token'
T0 = datetime(2026, 10, 24, 10, 0, 0)


def _z(offset_seconds):
    return (T0 + timedelta(seconds=offset_seconds)).strftime('%Y-%m-%dT%H:%M:%SZ')


def terminated(code, start, end, reason=None):
    return {'terminated': {'exitCode': code, 'startedAt': _z(start), 'finishedAt': _z(end),
                           **({'reason': reason} if reason else {})}}


def running(start):
    return {'running': {'startedAt': _z(start)}}


class LiveBase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()

    # -- seeding -----------------------------------------------------------
    def make_job(self, status=ms.RUNNING, tasks=(('Semgrep', 'pending'), ('Trivy', 'pending')), **fields):
        fields.setdefault('k8s_job_name', 'mscan-1-1')
        fields.setdefault('started_at', T0)
        job = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id, status=status,
                            requested_by_id=self.maintainer.id, ref='main', commit_sha=SHA, attempt=1,
                            k8s_namespace='example-dev', queued_at=T0 - timedelta(seconds=30), **fields)
        db.session.add(job)
        db.session.flush()
        for scanner, task_status in tasks:
            db.session.add(ManualScanTask(job_id=job.id, scanner=scanner, status=task_status, attempt=1))
        db.session.commit()
        return job

    def task(self, job, scanner):
        return next(t for t in job.tasks if t.scanner == scanner)

    def pod(self, init=(), main=None):
        statuses = [{'name': name, 'state': state} for name, state in init]
        return {'metadata': {'name': 'mscan-1-1-x7k2p', 'uid': 'pod-uid', 'creationTimestamp': _z(0),
                             'ownerReferences': [{'uid': 'job-uid', 'kind': 'Job', 'controller': True}]},
                'status': {'initContainerStatuses': statuses,
                           'containerStatuses': [{'name': 'uploader', 'state': main or {'waiting': {}}}]}}

    def cluster(self, *pods):
        cluster = Mock()
        cluster.available.return_value = True
        cluster.get_job.return_value = {'metadata': {'uid': 'job-uid'}}
        cluster.list_job_pods.return_value = list(pods)
        return cluster

    def view(self, job, client=None):
        with self.app.test_request_context():
            return live.live_view(db.session, live.load_job(db.session, job.id),
                                  settings=ms.get_settings(self.app), client=client)

    def states(self, answer):
        return {stage['key']: stage['state'] for stage in answer['stages']}


class StageStatesTest(LiveBase):

    def test_a_running_scan_reads_its_stages_from_the_pod(self):
        job = self.make_job()
        client = self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                             ('scanner-semgrep', terminated(1, 20, 60)),
                                             ('scanner-trivy', running(60))]))
        answer = self.view(job, client)
        self.assertEqual(self.states(answer), {'checkout': 'succeeded', 'scanner-semgrep': 'succeeded',
                                               'scanner-trivy': 'running', 'uploader': 'queued'})
        self.assertEqual([s['key'] for s in answer['stages']],
                         ['checkout', 'scanner-semgrep', 'scanner-trivy', 'uploader'])
        checkout, semgrep, trivy = answer['stages'][:3]
        self.assertEqual((checkout['started_at'], checkout['finished_at'], checkout['duration_s'], checkout['exit_code']),
                         (_z(0), _z(20), 20, 0))
        # Semgrep exits 1 when it found something: that is a delivered scan, not a failure.
        self.assertEqual((semgrep['state'], semgrep['exit_code'], semgrep['reason']), ('succeeded', 1, None))
        self.assertEqual((trivy['finished_at'], trivy['exit_code']), (None, None))
        self.assertEqual(trivy['kind'], 'scanner')
        self.assertEqual(trivy['label'], 'Trivy')
        self.assertEqual(trivy['container'], 'scanner-trivy')
        self.assertEqual(trivy['task_id'], self.task(job, 'Trivy').id)
        self.assertGreater(trivy['duration_s'], 0)            # ticking: now minus the container's start
        self.assertEqual(answer['poll_after_ms'], 2000)

    def test_a_scanner_that_exited_with_an_error_code_failed_with_kubernetes_own_word(self):
        job = self.make_job()
        client = self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                             ('scanner-semgrep', terminated(137, 20, 40, 'OOMKilled'))]))
        answer = self.view(job, client)
        semgrep = next(s for s in answer['stages'] if s['key'] == 'scanner-semgrep')
        self.assertEqual((semgrep['state'], semgrep['exit_code'], semgrep['reason']), ('failed', 137, 'OOMKilled'))

    def test_a_task_row_the_database_ended_wins_over_a_stale_pod(self):
        job = self.make_job(tasks=(('Semgrep', 'succeeded'), ('Trivy', 'failed')))
        self.task(job, 'Trivy').error = 'Trivy could not read the database.'
        db.session.commit()
        client = self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                             ('scanner-semgrep', running(20)),
                                             ('scanner-trivy', running(40))]))
        answer = self.view(job, client)
        states = self.states(answer)
        self.assertEqual((states['scanner-semgrep'], states['scanner-trivy']), ('succeeded', 'failed'))
        trivy = next(s for s in answer['stages'] if s['key'] == 'scanner-trivy')
        self.assertEqual(trivy['reason'], 'Trivy could not read the database.')

    def test_the_pod_is_gone_and_the_task_rows_and_timeline_say_it_all(self):
        job = self.make_job(status=ms.IMPORTING, tasks=(('Semgrep', 'succeeded'), ('Trivy', 'importing')))
        self.task(job, 'Semgrep').started_at = T0 + timedelta(seconds=20)
        self.task(job, 'Semgrep').finished_at = T0 + timedelta(seconds=60)
        db.session.commit()
        # `stage_timeline` is part 2's column; the view reads it with getattr, so a plain attribute stands in here.
        job = live.load_job(db.session, job.id)
        job.stage_timeline = {'checkout': {'started_at': _z(0), 'finished_at': _z(19), 'exit_code': 0}}
        with self.app.test_request_context():
            answer = live.live_view(db.session, job, settings=ms.get_settings(self.app), client=None)
        self.assertEqual(self.states(answer), {'checkout': 'succeeded', 'scanner-semgrep': 'succeeded',
                                               'scanner-trivy': 'succeeded', 'uploader': 'running'})
        checkout = answer['stages'][0]
        self.assertEqual((checkout['started_at'], checkout['finished_at'], checkout['duration_s']), (_z(0), _z(19), 19))
        self.assertEqual(answer['stages'][1]['duration_s'], 40)    # the task's own times when no pod speaks
        self.assertEqual(answer['poll_after_ms'], 2000)

    def test_without_a_stage_timeline_attribute_the_view_still_answers(self):
        job = self.make_job(tasks=(('Trivy', 'running'),))
        answer = self.view(job)
        self.assertEqual(self.states(answer)['scanner-trivy'], 'running')

    def test_a_failed_job_reports_the_masked_reason_and_what_never_ran(self):
        job = self.make_job(status=ms.DEAD_LETTER, tasks=(('Semgrep', 'failed'), ('Trivy', 'pending')),
                            finished_at=T0 + timedelta(seconds=90),
                            error=f'The scanner stopped while cloning with {SECRET} in the URL.')
        self.task(job, 'Semgrep').error = 'Semgrep ran out of memory.'
        db.session.commit()
        answer = self.view(job)
        self.assertEqual(self.states(answer), {'checkout': 'succeeded', 'scanner-semgrep': 'failed',
                                               'scanner-trivy': 'skipped', 'uploader': 'skipped'})
        self.assertNotIn(SECRET, str(answer))
        self.assertIn('[REDACTED]', answer['job']['reason'])
        trivy = next(s for s in answer['stages'] if s['key'] == 'scanner-trivy')
        self.assertTrue(trivy['reason'])
        self.assertEqual(answer['job']['status'], 'dead_letter')
        self.assertFalse(answer['job']['is_active'])
        self.assertEqual(answer['poll_after_ms'], 0)

    def test_a_cancelled_job_stopped_the_stage_that_was_running(self):
        job = self.make_job(status=ms.CANCELLED, tasks=(('Semgrep', 'succeeded'), ('Trivy', 'running')),
                            finished_at=T0 + timedelta(seconds=100), cancel_requested_at=T0 + timedelta(seconds=95),
                            cancelled_by_email='a@b.example', cancel_reason='wrong ref')
        answer = self.view(job)
        self.assertEqual(self.states(answer), {'checkout': 'succeeded', 'scanner-semgrep': 'succeeded',
                                               'scanner-trivy': 'stopped', 'uploader': 'skipped'})
        self.assertEqual(answer['job']['cancel'], {'requested_at': _z(95), 'by': 'a@b.example', 'reason': 'wrong ref'})
        self.assertEqual(answer['poll_after_ms'], 0)

    def test_a_queued_job_has_only_waiting_stages(self):
        job = self.make_job(status=ms.QUEUED, k8s_job_name=None, started_at=None)
        answer = self.view(job)
        self.assertEqual(set(self.states(answer).values()), {'queued'})
        self.assertIsNone(answer['stages'][0]['started_at'])

    def test_a_succeeded_job_is_all_green_with_its_imports(self):
        job = self.make_job(status=ms.SUCCEEDED, tasks=(('Trivy', 'succeeded'),), finished_at=T0 + timedelta(seconds=120))
        test = NativeTest(environment_id=self.environment.id, title='Manual Scan (Trivy)', service='manual-scan')
        db.session.add(test)
        db.session.flush()
        imp = NativeTestImport(test_id=test.id, status='ok')
        db.session.add(imp)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title='CVE-1', severity='High', unique_id_from_tool='x',
                                date=T0.date())
        db.session.add(finding)
        db.session.flush()
        db.session.add(NativeFindingObservation(test_import_id=imp.id, finding_id=finding.id, test_id=test.id,
                                                environment_id=self.environment.id, outcome='new',
                                                observed_at=T0))
        db.session.add(ManualScanReport(job_id=job.id, task_id=self.task(job, 'Trivy').id, report_kind='trivy',
                                        attempt=1, checksum_sha256='b' * 64, status='imported',
                                        result_test_import_id=imp.id, findings_new=1, findings_closed=2,
                                        findings_reactivated=3))
        db.session.commit()
        answer = self.view(job)
        self.assertEqual(set(self.states(answer).values()), {'succeeded'})
        self.assertEqual(answer['outcome'], {
            'findings_new': 1, 'by_severity': [['High', 1]], 'reopened': 3, 'closed': 2,
            'imports': [{'id': imp.id, 'scanner': 'Trivy', 'url': answer['outcome']['imports'][0]['url']}]})
        self.assertIn(f'/project/{self.project.id}', answer['outcome']['imports'][0]['url'])
        report = answer['stages'][1]['reports'][0]
        self.assertEqual((report['kind'], report['status'], report['import_id'], report['findings_new']),
                         ('trivy', 'imported', imp.id, 1))
        self.assertEqual(answer['job']['attempts'], [1])
        self.assertEqual(answer['poll_after_ms'], 0)

    def test_the_answer_has_a_log_key_that_is_null_unless_asked_for(self):
        answer = self.view(self.make_job())
        self.assertEqual(set(answer), {'version', 'sections', 'job', 'stages', 'outcome', 'log', 'poll_after_ms'})
        self.assertIsNone(answer['log'])

    def test_the_sections_number_follows_the_stored_rows_and_not_the_pod(self):
        job = self.make_job()
        first = self.view(job, self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                                           ('scanner-semgrep', running(20))])))
        pod_moved = self.view(job, self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                                               ('scanner-semgrep', terminated(1, 20, 50))])))
        self.assertNotEqual(first['version'], pod_moved['version'])
        self.assertEqual(first['sections'], pod_moved['sections'])
        self.task(job, 'Semgrep').status = 'succeeded'
        db.session.commit()
        self.assertNotEqual(first['sections'], self.view(job)['sections'])

    def test_the_version_ignores_ticking_durations_and_follows_real_changes(self):
        job = self.make_job()
        client = self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)), ('scanner-semgrep', running(20))]))
        first = self.view(job, client)
        again = self.view(job, client)
        self.assertEqual(first['version'], again['version'])
        client = self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                             ('scanner-semgrep', terminated(1, 20, 50))]))
        self.assertNotEqual(first['version'], self.view(job, client)['version'])


class CadenceTest(LiveBase):

    def test_the_server_decides_when_to_ask_again(self):
        cases = ((ms.QUEUED, 5000), (ms.DISPATCHING, 5000), (ms.RUNNING, 2000), (ms.IMPORTING, 2000),
                 (ms.SUCCEEDED, 0), (ms.PARTIAL_SUCCESS, 0), (ms.TIMED_OUT, 0), (ms.CANCELLED, 0),
                 (ms.DEAD_LETTER, 0))
        for status, expected in cases:
            with self.subTest(status=status):
                job = self.make_job(status=status)
                self.assertEqual(self.view(job)['poll_after_ms'], expected)
                db.session.delete(job)
                db.session.commit()

    def test_a_parked_failed_job_with_retry_budget_is_still_watched(self):
        job = self.make_job(status=ms.FAILED, max_attempts=2)
        self.assertEqual(self.view(job)['poll_after_ms'], 5000)
        job.attempt = 2
        db.session.commit()
        self.assertEqual(self.view(job)['poll_after_ms'], 0)


class ClusterCallsTest(LiveBase):

    def test_a_running_job_makes_two_cluster_calls_and_reads_no_log(self):
        job = self.make_job()
        client = self.cluster(self.pod(init=[('checkout', running(0))]))
        self.view(job, client)
        self.assertEqual([call[0] for call in client.method_calls], ['get_job', 'list_job_pods'])

    def test_a_terminal_job_makes_no_cluster_call_even_when_given_a_client(self):
        for status in (ms.SUCCEEDED, ms.PARTIAL_SUCCESS, ms.FAILED, ms.TIMED_OUT, ms.CANCELLED, ms.DEAD_LETTER):
            with self.subTest(status=status):
                job = self.make_job(status=status)
                client = self.cluster(self.pod(init=[('checkout', running(0))]))
                self.view(job, client)
                self.assertEqual(client.method_calls, [])
                db.session.delete(job)
                db.session.commit()

    def test_the_route_builds_no_client_for_a_terminal_job_nobody_may_read_the_log_of(self):
        job = self.make_job(status=ms.SUCCEEDED)
        self.make_user('viewer-9')
        self.login('viewer-9')
        with patch('services.k8s_scan_job_service.default_client', side_effect=AssertionError('cluster')) as made:
            resp = self.client.get(f'/scans/{job.id}/live.json')
        self.assertEqual(resp.status_code, 200)
        made.assert_not_called()

    def test_a_pod_that_does_not_belong_to_the_job_is_not_read(self):
        job = self.make_job()
        foreign = self.pod(init=[('checkout', running(0))])
        foreign['metadata']['ownerReferences'][0]['uid'] = 'someone-elses-job'
        answer = self.view(job, self.cluster(foreign))
        self.assertEqual(answer['stages'][0]['started_at'], _z(0))          # from job.started_at, not the pod
        self.assertEqual(self.states(answer)['scanner-trivy'], 'queued')

    def test_a_job_the_cluster_does_not_know_falls_back_to_the_database(self):
        job = self.make_job(tasks=(('Trivy', 'running'),))
        client = self.cluster()
        client.get_job.return_value = None
        answer = self.view(job, client)
        client.list_job_pods.assert_not_called()
        self.assertEqual(self.states(answer)['scanner-trivy'], 'running')

    def test_a_cluster_error_is_not_shown(self):
        from services import k8s_scan_job_service as k8s
        job = self.make_job(tasks=(('Trivy', 'running'),))
        client = self.cluster()
        client.get_job.side_effect = k8s.K8sError('secret internals', status=500)
        answer = self.view(job, client)
        self.assertNotIn('secret internals', str(answer))
        self.assertEqual(self.states(answer)['scanner-trivy'], 'running')


class RouteTest(LiveBase):

    def setUp(self):
        super().setUp()
        self.job = self.make_job(tasks=(('Semgrep', 'running'), ('Trivy', 'pending')))

    def grant(self, user_id, level, role='user'):
        self.make_user(user_id, role=role)
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id=user_id, access_level=level))
        db.session.commit()

    def test_anyone_with_access_gets_the_rail(self):
        self.grant('viewer-1', 'viewer')
        for user_id in ('viewer-1', self.maintainer.id):
            with self.subTest(user=user_id):
                self.login(user_id)
                resp = self.client.get(f'/scans/{self.job.id}/live.json')
                self.assertEqual(resp.status_code, 200)
                body = resp.get_json()
                self.assertEqual(resp.headers['Cache-Control'], 'no-store')
                self.assertEqual(body['job']['id'], self.job.id)
                self.assertEqual(len(body['stages']), 4)

    def test_an_admin_without_membership_may_read_it(self):
        self.make_user('adm', role='admin')
        self.login('adm')
        self.assertEqual(self.client.get(f'/scans/{self.job.id}/live.json').status_code, 200)

    def test_any_signed_in_user_is_at_least_a_viewer(self):
        # services/access_service.get_project_access_level: no grant is the read-only baseline, not a refusal.
        self.make_user('outsider')
        self.login('outsider')
        self.assertEqual(self.client.get(f'/scans/{self.job.id}/live.json').status_code, 200)

    def test_a_user_the_access_check_refuses_is_refused_like_the_other_json_endpoints(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._access_level', return_value=None):
            self.assertEqual(self.client.get(f'/scans/{self.job.id}/live.json').status_code, 403)
            self.assertEqual(self.client.get(f'/scans/{self.job.id}/status.json').status_code, 403)

    def test_a_missing_job_is_404(self):
        self.login(self.maintainer.id)
        self.assertEqual(self.client.get('/scans/99999/live.json').status_code, 404)

    def test_a_signed_out_request_is_answered_like_status_json(self):
        live_resp = self.client.get(f'/scans/{self.job.id}/live.json')
        status_resp = self.client.get(f'/scans/{self.job.id}/status.json')
        self.assertEqual(live_resp.status_code, status_resp.status_code)
        self.assertIn(live_resp.status_code, (401, 302))
        self.assertNotIn('stages', live_resp.get_data(as_text=True))

    def test_status_json_is_unchanged(self):
        self.login(self.maintainer.id)
        body = self.client.get(f'/scans/{self.job.id}/status.json').get_json()
        for key in ('id', 'status', 'stage', 'stage_label', 'stage_progress', 'tasks', 'attempts'):
            self.assertIn(key, body)
        self.assertNotIn('stages', body)


class BoundsTest(LiveBase):

    def test_one_answer_costs_at_most_ten_statements_and_two_cluster_calls(self):
        job = self.make_job(tasks=(('Semgrep', 'succeeded'), ('Trivy', 'running')))
        test = NativeTest(environment_id=self.environment.id, title='Manual Scan (Semgrep)', service='manual-scan')
        db.session.add(test)
        db.session.flush()
        imp = NativeTestImport(test_id=test.id, status='ok')
        db.session.add(imp)
        db.session.flush()
        db.session.add(ManualScanReport(job_id=job.id, task_id=self.task(job, 'Semgrep').id, report_kind='semgrep',
                                        attempt=1, checksum_sha256='c' * 64, status='imported',
                                        result_test_import_id=imp.id, findings_new=0))
        db.session.commit()
        client = self.cluster(self.pod(init=[('checkout', terminated(0, 0, 20)),
                                             ('scanner-semgrep', terminated(0, 20, 60)),
                                             ('scanner-trivy', running(60))]))
        self.make_user('viewer-3')          # the log is the maintainers'; a viewer's answer is the rail alone
        self.login('viewer-3')
        url = f'/scans/{job.id}/live.json'          # read before counting: the commit above expired `job`
        with patch('services.scan_live_service.cluster_client', return_value=client):
            with sql_counter.statements(db.engine) as seen:
                resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertLessEqual(len(seen), 10, '\n'.join(seen))
        self.assertEqual([call[0] for call in client.method_calls], ['get_job', 'list_job_pods'])

    def test_a_maintainers_answer_with_new_log_lines_stays_within_its_ceiling(self):
        job = self.make_job(tasks=(('Trivy', 'running'),))
        pod = self.pod(init=[('checkout', terminated(0, 0, 20)), ('scanner-trivy', running(20))])
        pod['spec'] = {'initContainers': [{'name': 'checkout'}, {'name': 'scanner-trivy'}],
                       'containers': [{'name': 'uploader'}]}
        client = self.cluster(pod)
        client.pod_logs.return_value = '2026-10-24T10:01:05Z INFO Detected OS family=alpine\n'
        self.login(self.maintainer.id)
        url = f'/scans/{job.id}/live.json'
        with patch('services.scan_live_service.cluster_client', return_value=client):
            with sql_counter.statements(db.engine) as seen:
                resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()['log']['entries'])
        # The rail's own statements (9) plus the stream's (13, ten of them the masking secrets), with room.
        self.assertLessEqual(len(seen), 26, '\n'.join(seen))
        names = [call[0] for call in client.method_calls]
        self.assertEqual((names.count('get_job'), names.count('list_job_pods')), (1, 1))
        self.assertLessEqual(names.count('pod_logs'), 4)


class LogKeyTest(LiveBase):
    """Part 3: `live.json` carries the incremental runner log, for the people `logs.json` serves."""

    CHECKOUT_LINE = '2026-10-24T10:00:05Z Cloning into /workspace/src\n'
    TRIVY_LINE = '2026-10-24T10:01:05Z INFO Detected OS family=alpine\n'

    def setUp(self):
        super().setUp()
        self.job = self.make_job(tasks=(('Trivy', 'running'),))

    def log_cluster(self):
        pod = self.pod(init=[('checkout', terminated(0, 0, 20)), ('scanner-trivy', running(20))])
        pod['spec'] = {'initContainers': [{'name': 'checkout'}, {'name': 'scanner-trivy'}],
                       'containers': [{'name': 'uploader'}]}
        client = self.cluster(pod)
        lines = {'checkout': self.CHECKOUT_LINE, 'scanner-trivy': self.TRIVY_LINE}
        client.pod_logs.side_effect = lambda pod_name, container, **kwargs: lines.get(container, '')
        return client

    def fetch(self, client, user_id=None, query=''):
        self.login(user_id or self.maintainer.id)
        with patch('services.scan_live_service.cluster_client', return_value=client):
            return self.client.get(f'/scans/{self.job.id}/live.json{query}')

    def test_a_maintainer_gets_the_log_lines_in_pod_order_and_a_cursor(self):
        body = self.fetch(self.log_cluster()).get_json()
        log = body['log']
        self.assertTrue(log['available'])
        self.assertEqual([(e['stage'], e['text']) for e in log['entries']],
                         [('checkout', self.CHECKOUT_LINE), ('scanner-trivy', self.TRIVY_LINE)])
        self.assertEqual(log['complete'], ['checkout'])
        self.assertTrue(log['cursor'])
        self.assertEqual(log['message'], 'Following the running stage.')
        self.assertNotIn('message_i18n', log)
        self.assertEqual(body['poll_after_ms'], 2000)

    def test_the_next_answer_from_the_cursor_repeats_nothing_and_skips_the_finished_stage(self):
        first = self.fetch(self.log_cluster()).get_json()['log']
        client = self.log_cluster()
        again = self.fetch(client, query=f"?cursor={first['cursor']}").get_json()['log']
        self.assertEqual(again['entries'], [])
        asked = [(call.args[1], call.kwargs.get('since_time')) for call in client.pod_logs.call_args_list]
        self.assertEqual([container for container, _ in asked], ['scanner-trivy'])      # checkout is delivered whole
        self.assertTrue(asked[0][1])                                                      # and trivy is read from a time

    def test_the_log_is_for_maintainers_owners_and_admins_only(self):
        self.make_user('viewer-2')
        db.session.add(NativeProjectMember(product_id=self.project.id, user_id='viewer-2', access_level='viewer'))
        self.make_user('adm-2', role='admin')
        db.session.commit()
        for user_id, may_read in (('viewer-2', False), (self.maintainer.id, True), ('adm-2', True)):
            with self.subTest(user=user_id):
                client = self.log_cluster()
                resp = self.fetch(client, user_id)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.get_json()['log'] is not None, may_read)
                self.assertEqual(bool(client.pod_logs.call_args_list), may_read)
                self.assertEqual(len(resp.get_json()['stages']), 3)          # the rail is for everyone

    def test_the_job_and_its_pods_are_read_once_for_the_rail_and_the_log(self):
        client = self.log_cluster()
        self.fetch(client)
        names = [call[0] for call in client.method_calls]
        self.assertEqual(names.count('get_job'), 1)
        self.assertEqual(names.count('list_job_pods'), 1)

    def test_an_unreadable_log_is_a_fixed_sentence_and_the_rail_still_answers(self):
        with patch('services.scan_log_service.log_since', side_effect=RuntimeError('internal detail 10.0.0.7')):
            resp = self.fetch(self.log_cluster())
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertFalse(body['log']['available'])
        self.assertEqual(body['log']['message'], 'Kubernetes logs are temporarily unavailable. Try refreshing.')
        self.assertNotIn('internal detail', resp.get_data(as_text=True))
        self.assertEqual(len(body['stages']), 3)

    def test_an_attempt_the_job_never_had_reads_the_current_one(self):
        empty = {'available': False, 'attempt': 1, 'pod': None, 'entries': [], 'complete': [], 'truncated': {},
                 'cursor': '', 'more': False, 'archived': False, 'message': '', 'message_i18n': None}
        with patch('services.scan_log_service.log_since', return_value=empty) as read:
            self.fetch(self.log_cluster(), query='?attempt=9')
            self.assertIsNone(read.call_args.kwargs['attempt'])
            self.fetch(self.log_cluster(), query='?attempt=1')
            self.assertEqual(read.call_args.kwargs['attempt'], 1)

    def test_a_terminal_job_with_a_capture_is_answered_from_the_archive_without_a_cluster_call(self):
        job = self.make_job(status=ms.SUCCEEDED, tasks=(('Trivy', 'succeeded'),), k8s_job_name='mscan-2-1')
        db.session.add(ManualScanLogArchive(job_id=job.id, attempt=1, pod_name='p', pod_uid='pod-uid',
                                            container_name='scanner-trivy', text=self.TRIVY_LINE,
                                            checksum_sha256='x' * 64, source='capture'))
        db.session.commit()
        client = self.log_cluster()
        self.login(self.maintainer.id)
        with patch('services.k8s_scan_job_service.default_client', return_value=client):
            resp = self.client.get(f'/scans/{job.id}/live.json')
        body = resp.get_json()
        self.assertEqual(body['poll_after_ms'], 0)
        self.assertTrue(body['log']['archived'])
        self.assertEqual([e['stage'] for e in body['log']['entries']], ['scanner-trivy'])
        self.assertEqual([call[0] for call in client.method_calls if call[0] != 'available'], [])
