"""RUNNER-01 part 1.5: what a person sees of scan runners on the Run scan readiness card and on the scan page.

Run with `vm_pytest.sh --guard-lite <wt> runner01-p15 tests/test_runner_01_readiness.py -q -n 2`.

What this file pins (plan 0.2, 4.6, 5.2, 5.3; part 1.5):

* readiness, `runner` mode: the row `runner` in each state (no runner, all paused, none online, no online runner fits by
  tag, scanner or scanner data, ready), for DAST and for repository scans; a deleted runner counts for nothing; the row is
  one statement whatever the number of runners; the direct path's rows (namespace, callback, runner image, Kubernetes
  API) are not drawn, no cluster client is built, and an installation with none of them set is not `blocked`;
* readiness, `direct` mode (the default): no runner row, and the answer is the one an unset setting gives;
* the Runners page is shown to an administrator only: no link, no runner name for anyone else, on the card and in the
  JSON answer;
* the scan page: the runner's name (escaped) and the hand-over time of a leased job, a deleted runner marked, the waiting
  sentence for each reason with the deadline, the stored failure sentence (never the runner's own text), nothing of it
  on a direct scan, and the Runners link for an administrator only;
* `logs.json` of a runner job serves the archived stages, with no cluster client;
* the Turkish pages show Turkish.
"""
import html as html_module
import os
import re
import sys
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models import SystemSetting
from models.manual_scan import ManualScanJob
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_runner_registry as registry
from services import scan_runner_view_service as view
from services.scan_readiness_service import check_readiness
from tests import sql_counter
from tests.manual_scan_test_utils import ManualScanTestBase
from utils.audit import system_actor

URL = protocol.API_PREFIX
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
DIRECT_ROWS = {'namespace', 'callback', 'runner_image', 'kubernetes'}


def runner_info(scanners=('Trivy',), scanner_data='none', executor='in-process'):
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': executor, 'contract': 2,
            'features': {'scanners': {name: '1.0' for name in scanners}, 'scanner_data': scanner_data}}


class _Reachable:
    """A Kubernetes client that answers, for the direct-mode comparison."""

    @staticmethod
    def available():
        return True

    @staticmethod
    def list_jobs(namespace=None, label_selector=None):
        return []


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.actor = system_actor('test')
        self.admin = self.make_user('user-admin', role='admin')
        no_client = patch('services.k8s_scan_job_service.default_client',
                          side_effect=AssertionError('no cluster client in runner mode'))
        self.no_client = no_client.start()
        self.addCleanup(no_client.stop)

    # -- runners ---------------------------------------------------------------------------------------------------
    def make_runner(self, name='runner-a', *, tags=(), run_untagged=True, paused=False, contact='online',
                    scanners=('Trivy',), scanner_data='none', executor='in-process'):
        """`contact`: 'online' (now), 'offline' (an hour ago) or None (never contacted)."""
        runner, token = registry.create_runner(name=name, tags=tags, run_untagged=run_untagged, actor=self.actor)
        if contact is not None:
            moment = ms._now() - (timedelta(hours=1) if contact == 'offline' else timedelta())
            registry.touch_contact(runner, remote_addr='10.0.0.1', now=moment,
                                   info=runner_info(scanners, scanner_data, executor))
        if paused:
            registry.update_runner(runner, actor=self.actor, paused=True)
        runner.token = token
        return runner

    def runner_mode(self, **overrides):
        self.enable_manual_scans(**dict(RUNNER_MODE, **overrides))

    def readiness(self, *, dast=False, **kwargs):
        db.session.expire_all()
        return check_readiness(db.session, settings=ms.get_settings(), dast_definition=object() if dast else None,
                               **kwargs)

    def row(self, readiness, key='runner'):
        return next((row for row in readiness['checks'] if row['key'] == key), None)

    # -- pages -----------------------------------------------------------------------------------------------------
    def get(self, path, uid=None):
        from flask_babel import refresh
        refresh()                                  # the locale is cached on `g`, which the test's context shares
        self.login(uid or self.maintainer.id)
        return self.client.get(path)

    def text(self, response):
        return html_module.unescape(response.get_data(as_text=True))


class ReadinessRowTest(_Base):

    def setUp(self):
        super().setUp()
        self.runner_mode()

    def test_no_runner_blocks_with_a_fixed_sentence(self):
        result = self.readiness()
        row = self.row(result)
        self.assertEqual(row['status'], 'blocked')
        self.assertEqual(row['detail'], 'No scan runner exists.')
        self.assertEqual(result['status'], 'blocked')

    def test_a_deleted_runner_counts_for_nothing(self):
        runner = self.make_runner()
        registry.delete_runner(runner, actor=self.actor)
        self.assertEqual(self.row(self.readiness())['detail'], 'No scan runner exists.')

    def test_every_runner_paused_blocks(self):
        self.make_runner('one', paused=True)
        self.make_runner('two', paused=True)
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertEqual(row['detail'], 'Every scan runner is paused.')

    def test_a_runner_that_is_not_online_only_warns(self):
        self.make_runner('away', contact='offline')
        self.make_runner('new', contact=None)
        result = self.readiness()
        row = self.row(result)
        self.assertEqual(row['status'], 'warning')
        self.assertIn('waits in the queue', row['detail'])
        self.assertNotEqual(result['status'], 'blocked')          # a warning never blocks the card
        self.assertIn('runner', result['warnings'])

    def test_a_paused_online_runner_does_not_make_it_ready(self):
        self.make_runner('paused', paused=True)
        self.make_runner('away', contact='offline')
        self.assertEqual(self.row(self.readiness())['status'], 'warning')

    def test_an_online_runner_that_fits_is_ready(self):
        self.make_runner()
        result = self.readiness()
        row = self.row(result)
        self.assertEqual(row['status'], 'ready')
        self.assertEqual(row['detail'], 'A scan runner is online and can take this scan.')
        self.assertNotIn('remediation', row)
        self.assertNotEqual(result['status'], 'blocked')

    def test_an_online_runner_that_takes_only_tagged_scans_blocks_a_repository_scan(self):
        self.make_runner(tags=['gpu'], run_untagged=False)
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertEqual(row['detail'], 'No online scan runner takes untagged scans.')

    def test_an_online_runner_without_an_enabled_scanner_blocks(self):
        self.make_runner(scanners=('Semgrep',))
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertEqual(row['detail'], 'No online scan runner has an enabled scanner.')

    def test_scanner_data_on_a_volume_needs_a_runner_that_reports_the_volume(self):
        self.runner_mode(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        runner = self.make_runner(scanner_data='none')
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertIn('no online scan runner reports access to it', row['detail'])
        db.session.expire_all()
        registry.touch_contact(runner, remote_addr='10.0.0.1', now=ms._now() + timedelta(seconds=60),
                               info=runner_info(scanner_data='volume'))
        self.assertEqual(self.row(self.readiness())['status'], 'ready')

    def test_a_dast_scan_needs_the_dast_tag_and_zap(self):
        self.make_runner('plain')
        row = self.row(self.readiness(dast=True))
        self.assertEqual((row['status'], row['detail']), ('blocked', 'No online scan runner carries the dast tag.'))
        self.make_runner('tagged', tags=['dast'], scanners=('Trivy',))
        row = self.row(self.readiness(dast=True))
        self.assertEqual((row['status'], row['detail']), ('blocked', 'No online scan runner has ZAP.'))
        self.make_runner('zap', tags=['dast'], run_untagged=False, scanners=('ZAP',))
        self.assertEqual(self.row(self.readiness(dast=True))['status'], 'ready')
        # the same runners still serve a repository scan: the untagged one has Trivy
        self.assertEqual(self.row(self.readiness())['status'], 'ready')

    def test_the_sentences_name_no_runner(self):
        self.make_runner('secret-box-17', tags=['team-x'], run_untagged=False)
        text = repr(self.readiness())
        self.assertNotIn('secret-box-17', text)
        self.assertNotIn('team-x', text)
        self.assertNotIn('/config/runners', text)

    def test_the_row_is_one_statement_whatever_the_number_of_runners(self):
        def selects():
            with sql_counter.statements(db.engine, kinds=('select', 'with'),
                                        where=lambda st, _p: 'scan_runner' in st) as seen:
                self.readiness()
            return len(seen)
        self.make_runner('first')
        few = selects()
        for number in range(8):
            self.make_runner(f'more-{number}', contact='offline' if number % 2 else 'online')
        many = selects()
        self.assertEqual(few, many)
        self.assertEqual(many, 1)


class RunnerModeDropsTheDirectRowsTest(_Base):

    def test_no_namespace_no_callback_no_image_and_no_cluster_client_is_not_blocked(self):
        self.runner_mode(MANUAL_SCAN_AGENT_IMAGE_DIGEST='')      # the runner image is unpinned too
        self.make_runner()
        result = self.readiness()                               # client=None: the readiness may not build one
        keys = {row['key'] for row in result['checks']}
        self.assertFalse(keys & DIRECT_ROWS, keys)
        self.assertIn('runner', keys)
        self.assertEqual([row['key'] for row in result['checks'] if row['status'] == 'blocked'], [])
        self.assertNotEqual(result['status'], 'blocked')
        self.no_client.assert_not_called()

    def test_the_direct_rows_do_not_come_back_when_a_client_is_passed(self):
        self.runner_mode()
        self.make_runner()
        keys = {row['key'] for row in self.readiness(client=_Reachable())['checks']}
        self.assertFalse(keys & DIRECT_ROWS, keys)

    def test_the_setup_box_says_nothing_of_the_callback_or_the_image_in_runner_mode(self):
        from services import scan_runner_service
        self.runner_mode(MANUAL_SCAN_AGENT_IMAGE_DIGEST='')
        self.assertEqual(scan_runner_service.configuration_issues(ms.get_settings()), [])
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='direct', MANUAL_SCAN_CALLBACK_BASE_URL='',
                                 MANUAL_SCAN_AGENT_IMAGE_DIGEST='')
        self.assertTrue(scan_runner_service.configuration_issues(ms.get_settings()))

    def test_scanning_off_still_blocks_in_runner_mode(self):
        self.runner_mode()
        self.make_runner()
        self.disable_manual_scans()
        self.assertEqual(self.readiness()['status'], 'blocked')


class DirectModeUnchangedTest(_Base):

    def test_direct_mode_has_no_runner_row_and_the_direct_rows(self):
        self.make_runner()
        result = self.readiness(client=_Reachable())
        keys = {row['key'] for row in result['checks']}
        self.assertNotIn('runner', keys)
        self.assertTrue({'namespace', 'callback', 'runner_image', 'kubernetes'} <= keys, keys)

    def test_the_card_equals_the_one_of_an_unset_setting(self):
        self.make_runner()
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='direct')
        explicit = self.readiness(client=_Reachable())
        db.session.query(SystemSetting).filter_by(key='MANUAL_SCAN_DISPATCH_MODE').delete()
        db.session.commit()
        self.assertEqual(self.readiness(client=_Reachable()), explicit)

    def test_a_namespace_that_is_missing_still_blocks_in_direct_mode(self):
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        result = self.readiness(client=_Reachable())
        self.assertEqual(self.row(result, 'namespace')['status'], 'blocked')
        self.assertEqual(result['status'], 'blocked')


class CardLinkTest(_Base):

    def setUp(self):
        super().setUp()
        self.runner_mode()
        self.make_runner('hidden-name-42', paused=True)

    def test_an_administrator_gets_the_link_beside_a_row_that_is_not_ready(self):
        text = self.text(self.get('/scans/run', self.admin.id))
        self.assertIn('Every scan runner is paused.', text)
        row = text[text.index('data-check-key="runner"'):]
        self.assertIn('data-runners-link', row[:1500])
        self.assertIn('/config/runners/', row[:1500])

    def test_someone_else_gets_the_sentence_and_neither_link_nor_name(self):
        response = self.get('/scans/run', self.maintainer.id)
        self.assertEqual(response.status_code, 200)
        text = self.text(response)
        self.assertIn('Every scan runner is paused.', text)
        self.assertNotIn('data-runners-link', text)
        self.assertNotIn('/config/runners', text)
        self.assertNotIn('hidden-name-42', text)

    def test_the_json_answer_leaks_neither_the_page_nor_a_name(self):
        for uid in (self.maintainer.id, self.admin.id):
            body = self.get('/scans/readiness.json', uid).get_data(as_text=True)
            self.assertIn('Every scan runner is paused.', body)
            self.assertNotIn('/config/runners', body)
            self.assertNotIn('hidden-name-42', body)

    def test_a_ready_row_has_no_link_even_for_an_administrator(self):
        self.make_runner('ready-one')
        text = self.text(self.get('/scans/run', self.admin.id))
        self.assertIn('A scan runner is online and can take this scan.', text)
        self.assertNotIn('data-runners-link', text)


class ScanPageTest(_Base):

    def setUp(self):
        super().setUp()
        self.job_id = self.enqueue().id                 # queued in direct mode, as the reconcile tests do
        self.runner_mode()

    def job(self):
        db.session.expire_all()
        return db.session.get(ManualScanJob, self.job_id)

    def lease_to(self, runner):
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': runner.token, 'system_id': 'host-1',
                                          'info': runner_info(executor='in-process')})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        return response.get_json()['token']

    def page(self, uid=None):
        response = self.get(f'/scans/{self.job_id}', uid)
        self.assertEqual(response.status_code, 200)
        return self.text(response)

    # -- the runner that took the scan ---------------------------------------------------------------------------------
    def test_a_leased_scan_names_the_runner_and_when_it_was_handed_over(self):
        runner = self.make_runner('box-01')
        self.lease_to(runner)
        job = self.job()
        self.assertEqual(job.runner_id, runner.id)
        text = self.page()
        self.assertIn('data-runner-held', text)
        self.assertRegex(text, r'data-runner-name>box-01<')
        handed = re.search(r'data-runner-handed-over>\s*(\S[^<]*?)\s*<', text).group(1)
        self.assertNotEqual(handed, '—')
        self.assertNotIn('Kubernetes Job</dt>', text)
        self.assertNotIn('data-runner-waiting', text)

    def test_a_runner_name_with_markup_is_escaped(self):
        runner = self.make_runner('<b id="x">bold</b><script>alert(1)</script>')
        self.lease_to(runner)
        self.login(self.maintainer.id)
        raw = self.client.get(f'/scans/{self.job_id}').get_data(as_text=True)
        self.assertIn('&lt;b id=&#34;x&#34;&gt;bold&lt;/b&gt;', raw)
        self.assertNotIn('<b id="x">', raw)
        self.assertNotIn('<script>alert(1)</script>', raw)

    def test_a_deleted_runner_keeps_its_name_and_is_marked(self):
        runner = self.make_runner('retired-box')
        self.lease_to(runner)
        registry.delete_runner(db.session.get(type(runner), runner.id), actor=self.actor)
        text = self.page()
        self.assertRegex(text, r'data-runner-name>retired-box<')
        self.assertRegex(text, r'chip[^>]*>\s*<span>deleted</span>')

    def test_the_runners_link_is_the_administrators_only(self):
        runner = self.make_runner('box-01')
        self.lease_to(runner)
        self.assertIn('data-runners-link', self.page(self.admin.id))
        for_others = self.page(self.maintainer.id)
        self.assertNotIn('data-runners-link', for_others)
        self.assertNotIn('/config/runners', for_others)
        self.assertIn('box-01', for_others)                     # the name is shown to everyone who sees the scan

    def test_a_direct_scan_shows_what_it_showed(self):
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='direct')
        text = self.page()
        for marker in ('data-runner-held', 'data-runner-waiting', 'data-runner-failure', 'data-runners-link'):
            self.assertNotIn(marker, text)
        self.assertIn('Kubernetes Job</dt>', text)

    # -- why a queued scan waits -----------------------------------------------------------------------------------------
    def waiting(self, uid=None):
        text = self.page(uid)
        match = re.search(r'data-runner-waiting="([a-z_]+)">\s*(.*?)\s*(?:<a |</dd>)', text, re.S)
        self.assertIsNotNone(match, 'no waiting row')
        return match.group(1), match.group(2).strip()

    def test_no_runner_online(self):
        self.make_runner('away', contact='offline')
        reason, sentence = self.waiting()
        self.assertEqual(reason, view.WAIT_NO_RUNNER_ONLINE)
        self.assertEqual(sentence, 'No scan runner is online. This scan waits until one connects.')

    def test_no_runner_at_all_reads_the_same(self):
        self.assertEqual(self.waiting()[0], view.WAIT_NO_RUNNER_ONLINE)

    def test_the_scan_says_when_it_stops_waiting(self):
        self.make_runner('away', contact='offline')
        text = self.page()
        self.assertRegex(text, r'data-runner-deadline>\s*\S')
        self.assertIn('Waits until', text)
        # the deadline is the one the Timeline card shows: same filter, same format
        self.assertGreaterEqual(len(re.findall(re.escape(self.deadline_text()), text)), 2)

    def deadline_text(self):
        text = self.page()
        return re.search(r'data-runner-deadline>\s*(.*?)\s*<', text, re.S).group(1)

    def test_a_runner_for_tagged_scans_only_cannot_take_an_untagged_scan(self):
        self.make_runner('tagged-only', tags=['gpu'], run_untagged=False)
        reason, sentence = self.waiting()
        self.assertEqual(reason, view.WAIT_NO_TAG)
        self.assertEqual(sentence, 'No online scan runner takes untagged scans.')

    def test_a_dast_scan_names_the_tag_it_needs(self):
        self.make_runner('plain')
        job = self.job()
        job.kind = 'dast'
        word, sentence = view.waiting_reason(db.session, job, ms.get_settings())
        self.assertEqual(word, view.WAIT_NO_TAG)
        self.assertEqual(sentence, 'No online scan runner carries the tag this scan needs: dast.')
        db.session.rollback()

    def test_a_scan_names_the_scanner_no_online_runner_has(self):
        self.make_runner('semgrep-only', scanners=('Semgrep',))
        reason, sentence = self.waiting()
        self.assertEqual(reason, view.WAIT_NO_SCANNER)
        self.assertEqual(sentence, 'No online scan runner has the scanner this scan needs: Trivy.')

    def test_a_scan_that_reads_scanner_data_from_a_volume_needs_a_runner_that_can(self):
        self.make_runner('no-volume', scanner_data='none')
        job = self.job()
        job.config_snapshot = dict(job.config_snapshot or {}, scanner_db_volume='pvc/scanner-db')
        db.session.commit()
        reason, sentence = self.waiting()
        self.assertEqual(reason, view.WAIT_NO_SCANNER_DATA)
        self.assertIn('no online scan runner reports access to it', sentence)

    def test_a_runner_is_expected_to_take_a_scan_that_fits(self):
        self.make_runner('fits')
        reason, sentence = self.waiting()
        self.assertEqual(reason, view.WAIT_EXPECTED)
        self.assertEqual(sentence, 'A scan runner is expected to take this scan.')
        self.assertNotIn('data-runners-link', self.page(self.admin.id).split('data-runner-waiting')[1][:400])

    def test_a_paused_or_deleted_runner_is_not_waited_for(self):
        self.make_runner('paused', paused=True)
        gone = self.make_runner('gone')
        registry.delete_runner(gone, actor=self.actor)
        self.assertEqual(self.waiting()[0], view.WAIT_NO_RUNNER_ONLINE)

    def test_the_waiting_reason_is_one_statement_whatever_the_number_of_runners(self):
        def selects():
            with sql_counter.statements(db.engine, kinds=('select', 'with'),
                                        where=lambda st, _p: 'FROM scan_runner' in st) as seen:
                self.page()
            return len(seen)
        self.make_runner('first')
        few = selects()
        for number in range(8):
            self.make_runner(f'more-{number}')
        self.assertEqual(selects(), few)
        self.assertLessEqual(few, 1)

    def test_a_queued_scan_in_direct_mode_says_nothing_of_waiting(self):
        self.make_runner('fits')
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='direct')
        self.assertNotIn('data-runner-waiting', self.page())

    # -- why a runner scan failed --------------------------------------------------------------------------------------
    def fail_on(self, runner, reason):
        job = self.job()
        job.runner_id = runner.id
        job.runner_leased_at = ms._now().replace(tzinfo=None)
        job.runner_state = protocol.STATE_FAILED
        job.runner_failure_reason = reason
        job.status = ms.DEAD_LETTER
        db.session.commit()

    def test_a_failed_runner_scan_shows_the_stored_sentence(self):
        runner = self.make_runner('box-01')
        self.fail_on(runner, protocol.REASON_DESTINATION_REFUSED)
        text = self.page()
        self.assertIn('data-runner-failure', text)
        self.assertIn(lease.RUNNER_FAILURE_SENTENCES[protocol.REASON_DESTINATION_REFUSED], text)
        self.assertRegex(text, r'data-runner-name>box-01<')

    def test_a_word_no_sentence_exists_for_reads_as_failed_without_a_reason_and_never_as_the_word(self):
        runner = self.make_runner('box-01')
        self.fail_on(runner, '<script>alert(2)</script>')
        raw = self.get(f'/scans/{self.job_id}').get_data(as_text=True)
        self.assertIn(lease.RUNNER_FAILED_UNSAID, html_module.unescape(raw))
        self.assertNotIn('alert(2)', raw)

    def test_every_stored_failure_word_has_its_sentence_on_the_page(self):
        runner = self.make_runner('box-01')
        for reason, sentence in lease.RUNNER_FAILURE_SENTENCES.items():
            self.fail_on(runner, reason)
            self.assertIn(sentence, self.page(), reason)


class RunnerJobLogsTest(_Base):

    def setUp(self):
        super().setUp()
        self.job_id = self.enqueue().id
        self.runner_mode()
        self.runner = self.make_runner('box-01')
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': self.runner.token, 'system_id': 'host-1', 'info': runner_info()})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        self.token = response.get_json()['token']

    def trace(self, stage, text):
        data = text.encode()
        response = self.client.patch(
            f'{URL}/jobs/{self.job_id}/trace?stage={stage}', data=data,
            headers={protocol.HEADER_JOB_TOKEN: self.token,
                     protocol.HEADER_CONTENT_RANGE: f'0-{len(data) - 1}'}, content_type='text/plain')
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))

    def logs(self, query=''):
        response = self.get(f'/scans/{self.job_id}/logs.json{query}')
        return response.status_code, response.get_json()

    def test_logs_json_serves_the_archived_stage_and_not_the_runner_has_not_started(self):
        self.trace('checkout', '2026-12-20T10:00:01.000000Z cloning\n')
        status, answer = self.logs()
        self.assertEqual(status, 200)
        self.assertEqual(answer['container'], 'checkout')
        self.assertIn('cloning', answer['text'])
        self.assertEqual(answer['containers'], [{'name': 'checkout', 'state': 'running'}])
        self.assertNotIn('has not started', answer['message'])
        self.assertEqual(answer['message'], 'Following the running stage.')
        self.assertFalse(answer['archived'])
        self.no_client.assert_not_called()

    def test_the_stage_asked_for_is_the_one_served(self):
        self.trace('checkout', '2026-12-20T10:00:01.000000Z cloning\n')
        self.trace('scanner-trivy', '2026-12-20T10:00:09.000000Z scanning\n')
        status, answer = self.logs('?container=checkout')
        self.assertEqual((status, answer['container']), (200, 'checkout'))
        self.assertIn('cloning', answer['text'])
        self.assertNotIn('scanning', answer['text'])
        status, answer = self.logs()
        self.assertEqual(answer['container'], 'scanner-trivy')                   # the latest stage by default
        self.assertEqual([c['name'] for c in answer['containers']], ['checkout', 'scanner-trivy'])
        status, _ = self.logs('?container=not-a-stage')
        self.assertNotEqual(status, 200)

    def test_a_finished_attempt_is_archived_output(self):
        self.trace('checkout', '2026-12-20T10:00:01.000000Z cloning\n')
        job = db.session.get(ManualScanJob, self.job_id)
        job.status = ms.DEAD_LETTER
        db.session.commit()
        status, answer = self.logs()
        self.assertTrue(answer['archived'])
        self.assertEqual(answer['message'], 'Showing archived runner output.')
        self.assertEqual(answer['containers'], [{'name': 'checkout', 'state': 'terminated'}])

    def test_before_the_first_line_the_runner_has_not_sent_a_log_yet(self):
        status, answer = self.logs()
        self.assertEqual(status, 200)
        self.assertEqual(answer['message'], 'The runner has not sent any log yet.')
        self.assertEqual(answer['text'], '')

    def test_logs_txt_serves_the_same_text(self):
        self.trace('checkout', '2026-12-20T10:00:01.000000Z cloning\n')
        self.login(self.maintainer.id)
        response = self.client.get(f'/scans/{self.job_id}/logs.txt?container=checkout')
        self.assertEqual(response.status_code, 200)
        self.assertIn('cloning', response.get_data(as_text=True))


class TurkishTest(_Base):

    def setUp(self):
        super().setUp()
        self.maintainer.locale = 'tr'
        db.session.commit()
        self.job_id = self.enqueue().id
        self.runner_mode()

    def test_the_card_row_and_the_link_speak_turkish(self):
        self.make_runner('box', paused=True)
        self.admin.locale = 'tr'
        db.session.commit()
        text = self.text(self.get('/scans/run', self.admin.id))
        self.assertIn("Bütün tarama runner'ları duraklatılmış.", text)
        self.assertIn("Runner'ları aç", text)

    def test_the_scan_page_speaks_turkish(self):
        self.make_runner('away', contact='offline')
        text = self.text(self.get(f'/scans/{self.job_id}'))
        self.assertIn('Runner bekleniyor', text)
        self.assertIn("Çevrimiçi tarama runner'ı yok. Bu tarama, biri bağlanana kadar bekler.", text)
        self.assertIn('Bekleme sınırı', text)

    def test_the_failure_and_the_held_rows_speak_turkish(self):
        runner = self.make_runner('box-01')
        job = db.session.get(ManualScanJob, self.job_id)
        job.runner_id = runner.id
        job.runner_leased_at = ms._now().replace(tzinfo=None)
        job.runner_state = protocol.STATE_FAILED
        job.runner_failure_reason = protocol.REASON_EXECUTOR_ERROR
        job.status = ms.DEAD_LETTER
        db.session.commit()
        text = self.text(self.get(f'/scans/{self.job_id}'))
        self.assertIn('Runner hatası', text)
        self.assertIn('Devredildi', text)
        self.assertNotIn('The runner could not start this scan.', text)
