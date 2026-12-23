"""RUNNER-01 part 1.3: the lease (`runner_lease_service.request_job`) and the runner endpoints 1 to 3.

What this file pins (plan section 10, part 1.3, acceptance):

* `direct` mode (the default): every job request answers 204 and the direct sweep still sends the Job;
* `runner` mode: the direct sweep and the inline dispatch send nothing, and a job is leased on an installation with no
  runner namespace, no callback address setting and no Kubernetes client;
* two concurrent requests never get the same job (two real PostgreSQL sessions, and two threads);
* a paused runner, the contract range, tags, scanners and the data mode (a table);
* a refused candidate gets today's result and the next candidate is tried; a request looks at no more than 10 jobs;
* the answer's secrets appear in no log record, no stored snapshot and no audit detail;
* feed and licence (plan 7.4): the feed header reads "on" when the feed state cannot be read, a feed-mode job goes only
  to a `volume` runner, the Grype and `assert_scanner_data_allowed` refusals run on the lease path, a locked
  installation hands out no job;
* the endpoints: fixed bodies, `no-store`, the token in the body only, 403/400/413, first contact audited once, the
  token reset.
"""
import json
import logging
import os
import sys
import threading
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import PropertyMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from models import AuditLog, db
from models.manual_scan import ManualScanCredential, ManualScanJob, ManualScanTask, ScanRunner
from models.native import NativeEnvironment
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_job_plan
from services import scan_runner_registry as registry
from services import scan_runner_service as runner_service
from tests.manual_scan_test_utils import ENABLED_SETTINGS, FakeK8sTransport, ManualScanTestBase
from utils.audit import system_actor

URL = protocol.API_PREFIX
CLONE_TOKEN = ENABLED_SETTINGS['MANUAL_SCAN_CLONE_TOKEN']
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}


def info(scanners=('Trivy',), *, data='none', contract=2, executor='in-process', **extra):
    value = {'name': 'test-runner', 'version': '0.1.0', 'executor': executor,
             'features': {'scanners': {name: '1.0' for name in scanners}, 'scanner_data': data}}
    if contract is not None:
        value['contract'] = contract
    value.update(extra)
    return value


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self._environments = 0

    def new_environment(self):
        self._environments += 1
        env = NativeEnvironment(name=f'Lease {self._environments}', product_id=self.project.id,
                                source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(env)
        db.session.commit()
        return env

    def jobs(self, count):
        return [self.enqueue(environment=self.new_environment()) for _ in range(count)]

    def runner(self, name='runner-a', **kwargs):
        return registry.create_runner(name=name, actor=system_actor('test'), **kwargs)

    def runner_mode(self, **overrides):
        self.enable_manual_scans(**dict(RUNNER_MODE, **overrides))

    def ask(self, raw_token, body_info=None, system_id='host-1'):
        return self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                json={'token': raw_token, 'system_id': system_id,
                                      'info': info() if body_info is None else body_info})

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanJob, job_id)


class ModeTestCase(_Base):

    def test_direct_mode_gives_204_and_the_direct_sweep_still_sends(self):
        job = self.enqueue()
        _, raw = self.runner()
        response = self.ask(raw)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.headers[protocol.HEADER_FEED_MODE], '0')
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertIsNone(self.fresh(job.id).runner_id)
        self.assertEqual(self.fresh(job.id).status, ms.QUEUED)

        results = runner_service.dispatch_pending_jobs(db.session, k8s_client=self.k8s)
        self.assertEqual([r['dispatched'] for r in results], [True])
        self.assertEqual(len(self.transport.jobs), 1)

    def test_runner_mode_the_direct_paths_send_nothing(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='runner')          # namespace still set
        self.assertEqual(runner_service.dispatch_pending_jobs(db.session, k8s_client=self.k8s), [])
        result = runner_service.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertEqual(result['reason'], 'scans are handed to runners')
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(self.fresh(job.id).status, ms.QUEUED)

    def test_an_unknown_mode_reads_as_direct(self):
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='sideways')
        self.assertEqual(ms.get_settings().dispatch_mode, ms.DISPATCH_MODE_DIRECT)

    def test_runner_mode_leases_with_no_namespace_no_callback_setting_and_no_cluster_client(self):
        job = self.enqueue()
        runner, raw = self.runner()
        self.runner_mode()
        with patch.object(runner_service.k8s, 'default_client', side_effect=AssertionError('no client')):
            response = self.ask(raw, system_id='host-1')
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertEqual(response.headers[protocol.HEADER_FEED_MODE], '0')
        body = response.get_json()
        self.assertEqual((body['id'], body['attempt'], body['contract']), (job.id, 1, 2))
        self.assertTrue(body['token'].startswith(f'mscan_{job.id}_'))
        self.assertEqual([step['name'] for step in body['steps']], ['checkout', 'scanner-trivy', 'uploader'])
        self.assertEqual(body['job_info']['kind'], 'repository')
        self.assertEqual(body['job_info'], {'kind': 'repository', 'project_id': job.project_id,
                                            'environment_id': job.environment_id})
        self.assertEqual(set(body), {'id', 'token', 'attempt', 'contract', 'job_info', 'runner_info', 'steps',
                                     'credentials', 'volumes', 'files', 'images'})
        self.assertEqual(self.transport.calls, [])

        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.DISPATCHING)
        self.assertEqual((job.runner_id, job.runner_system_id, job.runner_state), (runner.id, 'host-1', 'leased'))
        self.assertEqual(job.lease_owner, f'runner:{runner.id}:host-1')
        self.assertIsNotNone(job.runner_leased_at)
        self.assertLessEqual(job.lease_expires_at - job.runner_leased_at,
                             timedelta(seconds=lease.RUNNER_ACK_SECONDS + 1))
        self.assertIsNone(job.k8s_job_name)
        credentials = db.session.query(ManualScanCredential).filter_by(job_id=job.id).all()
        self.assertEqual([c.attempt for c in credentials], [1])
        self.assertEqual(credentials[0].token_hash, ms.hash_callback_token(body['token']))
        audit = db.session.query(AuditLog).filter_by(action=lease.ACTION_LEASED).one()
        self.assertEqual(audit.target_id, str(job.id))
        self.assertIn(f'runner={runner.id} ', audit.detail)
        self.assertIn('system_id=host-1', audit.detail)
        self.assertIn('attempt=1', audit.detail)


class SecretsTestCase(_Base):

    class _Collect(logging.Handler):
        def __init__(self):
            super().__init__(logging.DEBUG)
            self.texts = []

        def emit(self, record):
            self.texts.append(record.getMessage() + (record.exc_text or ''))

    def test_the_answers_secrets_are_in_no_log_record_snapshot_or_audit_detail(self):
        job = self.enqueue()
        _, raw = self.runner()
        self.runner_mode()
        collect = self._Collect()
        root = logging.getLogger()
        # Our own modules at DEBUG (not the root: SQLAlchemy would then log result rows, settings values included).
        names = ('services.runner_lease_service', 'services.scan_runner_service', 'services.scan_job_plan',
                 'services.manual_scan_service', 'services.scan_runner_registry', 'routes.runner_api', 'utils.audit')
        levels = {name: logging.getLogger(name).level for name in names}
        root.addHandler(collect)
        for name in names:
            logging.getLogger(name).setLevel(logging.DEBUG)
        try:
            response = self.ask(raw)
        finally:
            root.removeHandler(collect)
            for name, level in levels.items():
                logging.getLogger(name).setLevel(level)
        self.assertEqual(response.status_code, 201)
        body = response.get_json()
        credentials = {c['name']: c for c in body['credentials']}
        self.assertEqual(credentials['clone']['files']['token'], CLONE_TOKEN)    # the answer does carry them
        self.assertEqual(credentials['callback']['files']['token'], body['token'])
        secrets = (CLONE_TOKEN, body['token'], raw)
        stored = json.dumps(self.fresh(job.id).config_snapshot)
        details = ' '.join(row.detail or '' for row in db.session.query(AuditLog).all())
        logged = '\n'.join(collect.texts)
        for secret in secrets:
            self.assertNotIn(secret, stored)
            self.assertNotIn(secret, details)
            self.assertNotIn(secret, logged)
        for step in body['steps']:
            self.assertNotIn(CLONE_TOKEN, json.dumps(step))
        self.assertNotIn(body['token'][:20], repr(lease.LeaseAnswer(201, 'x', {}, body=body)))


class ConcurrencyTestCase(_Base):

    def test_a_row_another_session_holds_is_skipped_not_waited_for(self):
        first, second = self.jobs(2)
        runner_a, _ = self.runner('runner-a')
        runner_b, _ = self.runner('runner-b')
        self.runner_mode()
        other = Session(bind=db.engine)
        self.addCleanup(other.close)
        other.execute(select(ManualScanJob.id).where(ManualScanJob.id == first.id).with_for_update())
        answer = lease.request_job(db.session.get(ScanRunner, runner_a.id), info(), system_id='a',
                                   remote_addr='10.0.0.1')
        self.assertEqual((answer.status, answer.job_id), (201, second.id))
        other.rollback()
        answer_b = lease.request_job(db.session.get(ScanRunner, runner_b.id), info(), system_id='b',
                                     remote_addr='10.0.0.2')
        self.assertEqual((answer_b.status, answer_b.job_id), (201, first.id))
        self.assertEqual(self.fresh(first.id).runner_id, runner_b.id)
        self.assertEqual(self.fresh(second.id).runner_id, runner_a.id)

    def test_two_requests_at_the_same_moment_never_get_the_same_job(self):
        job = self.enqueue()
        ids = [self.runner(f'runner-{n}')[0].id for n in range(2)]
        self.runner_mode()
        db.session.commit()
        barrier = threading.Barrier(2, timeout=20)
        answers, errors = {}, []

        def ask(runner_id):
            with self.app.app_context():
                try:
                    runner = db.session.get(ScanRunner, runner_id)
                    barrier.wait()
                    answers[runner_id] = lease.request_job(runner, info(), system_id=f's{runner_id}',
                                                           remote_addr='10.0.0.9')
                except Exception as exc:          # reported below, never swallowed
                    errors.append(exc)
                finally:
                    db.session.remove()

        threads = [threading.Thread(target=ask, args=(runner_id,), daemon=True) for runner_id in ids]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        statuses = sorted(answer.status for answer in answers.values())
        self.assertEqual(statuses.count(201), 1, statuses)
        self.assertTrue(set(statuses) <= {201, 204, 409}, statuses)
        winner = next(rid for rid, answer in answers.items() if answer.status == 201)
        job = self.fresh(job.id)
        self.assertEqual((job.runner_id, job.attempt), (winner, 1))
        self.assertEqual(db.session.query(ManualScanCredential).filter_by(job_id=job.id).count(), 1)


class RoutingTestCase(_Base):

    def test_the_routing_table(self):
        rows = [
            # (runner kwargs, info, leased?, contract header?)
            ({}, info(), True, False),
            ({'run_untagged': False}, info(), False, False),
            ({}, info(scanners=('Semgrep',)), False, False),
            ({}, info(scanners=()), False, False),
            ({}, info(contract=1), True, False),
            ({}, info(contract=3), False, True),
            ({}, info(contract=None), False, True),
            ({'tags': ['dast']}, info(), True, False),          # tags do not stop an untagged job
        ]
        for index, (kwargs, body_info, leased, contract_header) in enumerate(rows):
            with self.subTest(row=index):
                self.enable_manual_scans()                      # queued as a user would, then handed to runners
                job = self.enqueue(environment=self.new_environment())
                self.runner_mode()
                runner, _ = self.runner(f'table-{index}', **kwargs)
                answer = lease.request_job(runner, registry.sanitize_info(body_info), system_id='t',
                                           remote_addr='10.0.0.3')
                self.assertEqual(answer.status, 201 if leased else 204, answer.reason)
                self.assertEqual(protocol.HEADER_CONTRACT_RANGE in answer.headers, contract_header)
                if contract_header:
                    self.assertEqual(answer.headers[protocol.HEADER_CONTRACT_RANGE], '1-2')
                job = self.fresh(job.id)
                if leased:
                    self.assertEqual(job.runner_id, runner.id)
                    ms.apply_transition(db.session, job, ms.CANCELLED)       # out of the next rows' way
                    db.session.commit()
                else:
                    self.assertEqual((job.status, job.runner_id), (ms.QUEUED, None))
                    ms.apply_transition(db.session, job, ms.CANCELLED)
                    db.session.commit()

    def test_a_paused_runner_gets_no_job(self):
        job = self.enqueue()
        runner, raw = self.runner()
        registry.update_runner(runner, actor=system_actor('test'), paused=True)
        self.runner_mode()
        response = self.ask(raw)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.fresh(job.id).status, ms.QUEUED)

    def test_a_dast_job_goes_only_to_a_dast_runner_in_sql_too(self):
        job = self.enqueue()
        job.kind = 'dast'
        db.session.commit()
        runner, _ = self.runner()
        self.runner_mode()
        answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='t', remote_addr='10.0.0.3')
        self.assertEqual((answer.status, answer.reason), (204, 'no_candidate'))
        self.assertEqual(self.fresh(job.id).status, ms.QUEUED)

    def test_the_rule_for_tags_and_data_mode(self):
        settings = ms.get_settings()

        def job(scanner, kind='repository', **snapshot):
            return SimpleNamespace(kind=kind, config_snapshot=dict({'feed_mode': False, 'scanner_db_volume': ''},
                                                                   **snapshot),
                                   tasks=[SimpleNamespace(scanner=scanner)])

        def runner(tags=(), run_untagged=True):
            return SimpleNamespace(tag_list=list(tags), run_untagged=run_untagged)

        rows = [
            (job('ZAP', kind='dast'), runner(), info(scanners=('ZAP',)), False),
            (job('ZAP', kind='dast'), runner(['dast'], run_untagged=False), info(scanners=('ZAP',)), True),
            (job('Dependency-Check'), runner(['build-sandbox']), info(scanners=('Dependency-Check',),
                                                                       executor='kubernetes'), True),
            (job('Dependency-Check'), runner(['build-sandbox']), info(scanners=('Dependency-Check',)), False),
            (job('Trivy', build_nuget_registries=[]), runner(), info(), False),
            (job('Trivy', build_nuget_registries=[]), runner(['build-sandbox']), info(executor='kubernetes'), True),
            (job('Trivy', feed_mode=True), runner(), info(data='none'), False),
            (job('Trivy', feed_mode=True), runner(), info(data='cache'), False),
            (job('Trivy', feed_mode=True), runner(), info(data='volume'), True),
            (job('Trivy', scanner_db_volume='pvc/scanner-db'), runner(), info(data='cache'), False),
            (job('Trivy', scanner_db_volume='pvc/scanner-db'), runner(), info(data='volume'), True),
            (job('Trivy'), runner(), info(data='none'), True),
        ]
        for index, (candidate, who, body_info, expected) in enumerate(rows):
            with self.subTest(row=index):
                self.assertEqual(lease.runner_can_take(candidate, who, body_info, settings), expected)


    # RUNNER-01 part 2.4: the two routing rules of the contract alignment that had no table of their own.

    @staticmethod
    def _routing_job(scanners, kind='repository', **snapshot):
        return SimpleNamespace(kind=kind, config_snapshot=dict({'feed_mode': False, 'scanner_db_volume': ''}, **snapshot),
                               tasks=[SimpleNamespace(scanner=scanner) for scanner in scanners])

    @staticmethod
    def _routing_runner(tags=(), run_untagged=True):
        return SimpleNamespace(tag_list=list(tags), run_untagged=run_untagged)

    @staticmethod
    def _announcing(scanners=('Trivy',), *, volumes=None, tags_supported=None, **kwargs):
        value = info(scanners, **kwargs)
        if volumes is not None:
            value['features']['volumes'] = volumes
        if tags_supported is not None:
            value['features']['tags_supported'] = tags_supported
        return value

    def test_the_rule_for_the_volumes_a_runner_supplies(self):
        """`features.volumes`: the job's provided volumes (`scan_job_plan.provided_volumes`) must be a subset."""
        settings = ms.get_settings()
        login = {'feed_credential_secret': 'feed-login', 'trivy_db_repository': 'registry.example/trivy-db'}
        rules = {'semgrep_rules_volume': 'configmap/rules'}
        trivy_login = self._routing_job(['Trivy'], **login)
        semgrep_rules = self._routing_job(['Semgrep'], **rules)
        both = self._routing_job(['Trivy', 'Semgrep'], **login, **rules)
        unreadable = self._routing_job(['Semgrep'], semgrep_rules_volume='not-a-volume-reference')
        self.assertEqual(scan_job_plan.provided_volumes(trivy_login, settings), {'feed-registry'})
        self.assertEqual(scan_job_plan.provided_volumes(semgrep_rules, settings), {'semgrep-rules'})
        self.assertEqual(scan_job_plan.provided_volumes(unreadable, settings), {'semgrep-rules'})     # counts as needed
        rows = [
            # (job, announced info, leased?)
            (self._routing_job(['Trivy']), self._announcing(), True),                               # needs nothing
            (self._routing_job(['Trivy']), self._announcing(volumes=[]), True),
            (trivy_login, self._announcing(), False),                                               # none announced
            (trivy_login, self._announcing(volumes=[]), False),
            (trivy_login, self._announcing(volumes=['feed-registry']), True),
            (trivy_login, self._announcing(volumes=['semgrep-rules']), False),                      # another one
            (trivy_login, self._announcing(volumes=['semgrep-rules', 'feed-registry']), True),      # a superset
            (trivy_login, self._announcing(volumes='feed-registry'), False),                        # not a list
            (semgrep_rules, self._announcing(('Semgrep',)), False),
            (semgrep_rules, self._announcing(('Semgrep',), volumes=['semgrep-rules']), True),
            (unreadable, self._announcing(('Semgrep',)), False),
            (unreadable, self._announcing(('Semgrep',), volumes=['semgrep-rules']), True),
            (both, self._announcing(('Trivy', 'Semgrep'), volumes=['feed-registry']), False),       # only one of two
            (both, self._announcing(('Trivy', 'Semgrep'), volumes=['semgrep-rules']), False),
            (both, self._announcing(('Trivy', 'Semgrep'), volumes=['feed-registry', 'semgrep-rules']), True),
        ]
        for index, (candidate, body_info, expected) in enumerate(rows):
            with self.subTest(row=index):
                self.assertEqual(lease.runner_can_take(candidate, self._routing_runner(), body_info, settings), expected)

    def test_the_rule_for_the_tags_an_executor_supports(self):
        """`features.tags_supported` limits the tags an administrator gave the runner (`effective_tags`)."""
        settings = ms.get_settings()
        dast = self._routing_job(['ZAP'], kind='dast')
        sandbox = self._routing_job(['Trivy'], build_nuget_registries=[])
        plain = self._routing_job(['Trivy'])
        dast_runner = self._routing_runner(['dast'], run_untagged=False)
        sandbox_runner = self._routing_runner(['build-sandbox'], run_untagged=False)
        both_runner = self._routing_runner(['dast', 'build-sandbox'])
        zap = ('ZAP',)
        rows = [
            # (job, runner, info, leased?)
            (dast, dast_runner, self._announcing(zap), True),                                       # not reported: its tags
            (dast, dast_runner, self._announcing(zap, tags_supported=['dast']), True),
            (dast, dast_runner, self._announcing(zap, tags_supported=[]), False),                  # an executor with none
            (dast, dast_runner, self._announcing(zap, tags_supported=['build-sandbox']), False),
            (dast, dast_runner, self._announcing(zap, tags_supported='dast'), True),               # not a list: ignored
            (dast, both_runner, self._announcing(zap, tags_supported=['dast']), True),
            (dast, both_runner, self._announcing(zap, tags_supported=['build-sandbox']), False),
            (sandbox, sandbox_runner, self._announcing(executor='kubernetes'), True),
            (sandbox, sandbox_runner, self._announcing(executor='kubernetes', tags_supported=['build-sandbox']), True),
            (sandbox, sandbox_runner, self._announcing(executor='kubernetes', tags_supported=['dast']), False),
            (sandbox, sandbox_runner, self._announcing(executor='kubernetes', tags_supported=[]), False),
            (sandbox, sandbox_runner, self._announcing(tags_supported=['build-sandbox']), False),   # in-process: never
            # A job with no tag is not stopped by what the executor supports; only `run_untagged` decides.
            (plain, both_runner, self._announcing(tags_supported=[]), True),
            (plain, dast_runner, self._announcing(tags_supported=['dast']), False),
        ]
        for index, (candidate, who, body_info, expected) in enumerate(rows):
            with self.subTest(row=index):
                self.assertEqual(lease.runner_can_take(candidate, who, body_info, settings), expected)


class RefusalTestCase(_Base):

    def test_a_refused_candidate_gets_todays_result_and_the_next_one_is_leased(self):
        first, second = self.jobs(2)
        runner, _ = self.runner()
        self.runner_mode()
        real = scan_job_plan.build_plan

        def refuse_first(job, *args, **kwargs):
            if job.id == first.id:
                raise ms.ManualScanConflict('The image registry profile this scan was queued with is gone.')
            return real(job, *args, **kwargs)

        with patch.object(scan_job_plan, 'build_plan', side_effect=refuse_first):
            answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='h', remote_addr='10.0.0.4')
        self.assertEqual((answer.status, answer.job_id), (201, second.id))
        refused = self.fresh(first.id)
        self.assertEqual(refused.status, ms.FAILED)                 # `_submit`'s result for a build-time refusal
        self.assertIn('profile', refused.error)
        self.assertIsNone(refused.lease_owner)                    # `_fail` hands the lease back
        self.assertIsNone(refused.runner_id)
        self.assertEqual({t.status for t in refused.tasks}, {ManualScanTask.STATUS_FAILED})

    def test_no_clone_credential_fails_the_job_as_the_direct_path_does(self):
        job = self.enqueue()
        runner, _ = self.runner()
        self.runner_mode(MANUAL_SCAN_CLONE_TOKEN='', GITLAB_API_TOKEN='', GITLAB_URL='')
        answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='h', remote_addr='10.0.0.4')
        self.assertEqual(answer.status, 204)
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('clone credential', job.error.lower())
        self.assertIsNone(job.runner_id)

    def test_a_request_looks_at_no_more_than_ten_candidates(self):
        jobs = self.jobs(lease.CANDIDATE_LIMIT + 1)
        runner, _ = self.runner()
        self.runner_mode(MANUAL_SCAN_CLONE_TOKEN='', GITLAB_API_TOKEN='', GITLAB_URL='')
        answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='h', remote_addr='10.0.0.4')
        self.assertEqual(answer.status, 204)
        statuses = [self.fresh(job.id).status for job in jobs]
        self.assertEqual(statuses[:lease.CANDIDATE_LIMIT], [ms.FAILED] * lease.CANDIDATE_LIMIT)
        self.assertEqual(statuses[lease.CANDIDATE_LIMIT], ms.QUEUED)

    def test_the_installation_wide_concurrency_limit_holds(self):
        first, second = self.jobs(2)
        runner, _ = self.runner()
        self.runner_mode(MANUAL_SCAN_MAX_CONCURRENT_JOBS='1')
        body_info = registry.sanitize_info(info())
        self.assertEqual(lease.request_job(runner, body_info, system_id='h', remote_addr='x').status, 201)
        answer = lease.request_job(runner, body_info, system_id='h', remote_addr='x')
        self.assertEqual((answer.status, answer.reason), (204, 'concurrency_limit'))
        self.assertEqual(self.fresh(second.id).status, ms.QUEUED)

    def test_a_failed_job_with_no_attempt_left_is_dead_lettered_not_leased(self):
        job = self.enqueue()
        runner, _ = self.runner()
        self.runner_mode()
        job = self.fresh(job.id)
        ms.apply_transition(db.session, job, ms.FAILED, error='earlier attempt failed')
        job.attempt = job.max_attempts
        db.session.commit()
        answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='h', remote_addr='x')
        self.assertEqual(answer.status, 204)
        self.assertEqual(self.fresh(job.id).status, ms.DEAD_LETTER)


class FeedAndLicenceTestCase(_Base):

    def test_the_feed_header_says_on_when_the_feed_state_cannot_be_read(self):
        _, raw = self.runner()
        self.runner_mode()
        unreadable = PropertyMock(side_effect=RuntimeError('settings unreadable'))
        with patch.object(ms.ManualScanSettings, 'feed_mode', new_callable=lambda: unreadable):
            response = self.ask(raw)
            verify = self.client.post(f'{URL}{protocol.PATH_VERIFY}',
                                      json={'token': raw, 'system_id': 'h', 'info': info()})
        self.assertEqual(response.headers[protocol.HEADER_FEED_MODE], '1')
        self.assertEqual(verify.headers[protocol.HEADER_FEED_MODE], '1')
        self.assertIs(verify.get_json()['feed_mode'], True)

    def _as(self, job, scanner, kind, **snapshot):
        job = self.fresh(job.id)
        task = job.tasks[0]
        task.scanner, task.expected_report_kinds = scanner, [kind]
        job.config_snapshot = dict(job.config_snapshot or {}, **snapshot)
        flag_modified(job, 'config_snapshot')
        db.session.commit()
        return job

    def test_a_feed_mode_job_goes_only_to_a_volume_runner_and_its_osv_refusal_runs_on_the_lease_path(self):
        job = self._as(self.enqueue(), 'OSV-Scanner', 'osv_report', feed_mode=True, scanner_db_volume='')
        runner, _ = self.runner()
        self.runner_mode(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner')
        with patch.object(ms.ManualScanSettings, 'feed_mode', new_callable=PropertyMock, return_value=True):
            for data in ('none', 'cache'):
                answer = lease.request_job(runner, registry.sanitize_info(info(('OSV-Scanner',), data=data)),
                                           system_id='h', remote_addr='x')
                self.assertEqual(answer.status, 204, data)
                self.assertEqual(answer.headers[protocol.HEADER_FEED_MODE], '1')
                self.assertEqual(self.fresh(job.id).status, ms.QUEUED)
            answer = lease.request_job(runner, registry.sanitize_info(info(('OSV-Scanner',), data='volume')),
                                       system_id='h', remote_addr='x')
        self.assertEqual(answer.status, 204)
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('OSV-Scanner is not started', job.error)

    def test_the_grype_refusal_runs_on_the_lease_path(self):
        job = self._as(self.enqueue(), 'Grype', 'grype_report', scanner_db_volume='pvc/scanner-db')
        runner, _ = self.runner()
        self.runner_mode(MANUAL_SCAN_SCANNERS='Trivy,Grype')
        answer = lease.request_job(runner, registry.sanitize_info(info(('Grype',), data='volume')),
                                   system_id='h', remote_addr='x')
        self.assertEqual(answer.status, 204)
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('Grype is not started', job.error)

    def test_a_locked_installation_hands_out_no_job(self):
        job = self.enqueue()
        runner, raw = self.runner()
        self.runner_mode()
        state = {'status': 'expired', 'required': True}
        with patch('services.licence_gate.locked', return_value=state):
            answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='h', remote_addr='x')
            self.assertEqual((answer.status, answer.reason), (204, 'licence'))
            with patch('services.licence_service.licence_required', return_value=True):
                response = self.ask(raw)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.get_json()['error'], 'licence_not_valid')
        self.assertEqual(self.fresh(job.id).status, ms.QUEUED)

    def test_an_unreadable_licence_hands_out_no_job(self):
        self.enqueue()
        runner, _ = self.runner()
        self.runner_mode()
        with patch('services.licence_gate.locked', side_effect=RuntimeError('unreadable')):
            answer = lease.request_job(runner, registry.sanitize_info(info()), system_id='h', remote_addr='x')
        self.assertEqual((answer.status, answer.reason), (204, 'licence'))


class EndpointTestCase(_Base):

    def test_verify_answers_the_runner_and_audits_its_first_contact_once(self):
        runner, raw = self.runner(tags=['dast'])
        for _ in range(2):
            response = self.client.post(f'{URL}{protocol.PATH_VERIFY}',
                                        json={'token': raw, 'system_id': 'host-1', 'info': info()})
            self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body, {'id': runner.id, 'name': 'runner-a', 'tag_list': ['dast'], 'run_untagged': True,
                                'contract_min': 1, 'contract_max': 2, 'feed_mode': False})
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.assertEqual(response.headers[protocol.HEADER_FEED_MODE], '0')
        rows = db.session.query(AuditLog).filter_by(action=lease.ACTION_REGISTERED).all()
        self.assertEqual(len(rows), 1)
        self.assertIn('system_id=host-1', rows[0].detail)
        self.assertNotIn(raw, rows[0].detail)
        db.session.expire_all()
        stored = db.session.get(ScanRunner, runner.id)
        self.assertEqual((stored.executor, stored.contract, stored.last_contact_addr),
                         ('in-process', 2, '127.0.0.1'))

    def test_refusals_have_fixed_bodies(self):
        runner, raw = self.runner()
        cases = [
            (f'{URL}{protocol.PATH_VERIFY}', {'token': 'srt_' + '0' * 40, 'system_id': 'h'}, 403, 'forbidden'),
            (f'{URL}{protocol.PATH_REQUEST_JOB}', {'token': 'not-a-token', 'system_id': 'h'}, 403, 'forbidden'),
            (f'{URL}{protocol.PATH_REQUEST_JOB}', {'token': raw, 'system_id': 'bad id!'}, 400, 'invalid_system_id'),
            (f'{URL}{protocol.PATH_REQUEST_JOB}', {'token': raw, 'system_id': 'h', 'info': {'executor': 'docker'}},
             400, 'invalid_info'),
            (f'{URL}{protocol.PATH_VERIFY}', {'token': raw, 'system_id': 'h',
                                             'info': {'name': 'x' * (protocol.REQUEST_BODY_MAX_BYTES + 1)}},
             413, 'too_large'),
        ]
        for path, body, status, code in cases:
            with self.subTest(path=path, code=code):
                response = self.client.post(path, json=body)
                self.assertEqual(response.status_code, status)
                self.assertEqual(response.get_json(), {'error': code})
                self.assertEqual(response.headers['Cache-Control'], 'no-store')
        response = self.client.post(f'{URL}{protocol.PATH_VERIFY}', data='not json',
                                    content_type='application/json')
        self.assertEqual((response.status_code, response.get_json()), (400, {'error': 'invalid_request'}))
        # The token in the URL is not read.
        response = self.client.post(f'{URL}{protocol.PATH_VERIFY}?token={raw}', json={'system_id': 'h'})
        self.assertEqual(response.status_code, 403)

    def test_a_deleted_runner_is_refused(self):
        runner, raw = self.runner()
        registry.delete_runner(runner, actor=system_actor('test'))
        response = self.ask(raw)
        self.assertEqual((response.status_code, response.get_json()), (403, {'error': 'forbidden'}))

    def test_the_runner_resets_its_own_token(self):
        runner, raw = self.runner()
        response = self.client.post(f'{URL}{protocol.PATH_RESET_TOKEN}', json={'token': raw})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        new = response.get_json()['token']
        self.assertTrue(new.startswith(registry.TOKEN_PREFIX))
        self.assertNotEqual(new, raw)
        self.assertEqual(self.ask(raw).status_code, 403)
        self.assertEqual(self.ask(new).status_code, 204)
        row = db.session.query(AuditLog).filter_by(action=registry.ACTION_TOKEN_RESET).one()
        self.assertNotIn(new, row.detail)
        self.assertNotIn(raw, row.detail)

    def test_a_job_request_without_info_gets_no_job_and_is_told_the_contract_range(self):
        self.enqueue()
        _, raw = self.runner()
        self.runner_mode()
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}', json={'token': raw, 'system_id': 'h'})
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.headers[protocol.HEADER_CONTRACT_RANGE], '1-2')


if __name__ == '__main__':
    import unittest
    unittest.main()
