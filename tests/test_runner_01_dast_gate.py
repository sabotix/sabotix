"""RUNNER-01 part 3.2 (plan 5.2, 5.3, 7.2): the DAST gate and its readiness row in `runner` mode.

Run with `vm_pytest.sh --guard-lite <wt> runner01-p32 tests/test_runner_01_dast_gate.py -q -n 2`.

What this file pins:

* the truth table of `dast_scan_service.not_running_reason`: dispatch mode x ZAP enabled x the runners (none, paused,
  deleted, without the `dast` tag, without ZAP, never contacted, offline, `in-process`, `kubernetes`, mixed) x the ZAP
  image pinned or not. `direct` is what it always was (the two settings; a runner changes nothing and no `scan_runner`
  row is read); `runner` asks for a runner that is not deleted, not paused, carries `dast` and reported ZAP, and for the
  pinned image only when one of those runners is not `in-process`. Online is not part of the gate;
* a definition is saved but not queued when no runner takes DAST scans, and the sentence is fixed;
* the `zap_image` readiness row in `runner` mode (the gate's sentence, its runner remediation, the `in-process` ready
  sentence, the unchanged `direct` row) and that it names no runner;
* the DAST page, `readiness.json` and the API trigger say the same sentence for an administrator and for anyone else;
  only an administrator is shown the way to the Runners page;
* one `scan_runner` SELECT per request for the gate and the readiness rows together, none in `direct` mode, and a runner
  created in the same request is seen.
"""
import os
import re
import sys
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob, ScanRunner
from services import dast_scan_service as dast
from services import manual_scan_service as ms
from services import scan_definition_service as sds
from services import scan_runner_registry as registry
from services.scan_readiness_service import check_readiness
from tests import sql_counter
from tests.test_dast_20c_api_trigger import ZAP_IMAGE, DastBase
from utils.audit import system_actor

UNPINNED = 'ghcr.io/zaproxy/zaproxy:2.16.1'
#: What the first refusal of `assert_runs_now` has always said in `direct` mode (byte for byte).
DIRECT_REFUSAL = ('DAST scan definitions cannot be run yet: no pinned ZAP image is set (Settings, Runner, ZAP image: '
                  'MANUAL_SCAN_IMAGE__ZAP with its digest), or ZAP is not among the enabled scanners '
                  '(MANUAL_SCAN_SCANNERS).')
IN_PROCESS, KUBERNETES = 'in-process', 'kubernetes'


def runner_info(scanners=('ZAP',), executor=IN_PROCESS, tags_supported=None):
    features = {'scanners': {name: '1.0' for name in scanners}, 'scanner_data': 'none'}
    if tags_supported is not None:
        features['tags_supported'] = list(tags_supported)
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': executor, 'contract': 2, 'features': features}


class _Reachable:
    @staticmethod
    def available():
        return True

    @staticmethod
    def list_jobs(namespace=None, label_selector=None):
        return []


class _Base(DastBase):
    """`DastBase` (a Project, a DAST Environment, a saved ZAP definition `dast-dev`, an administrator) plus runners."""

    def setUp(self):
        super().setUp()
        self.actor = system_actor('test')
        client = patch('services.k8s_scan_job_service.default_client', return_value=_Reachable())
        client.start()
        self.addCleanup(client.stop)

    def configure(self, mode='runner', zap=True, pinned=True):
        values = {'MANUAL_SCAN_DISPATCH_MODE': mode,
                  'MANUAL_SCAN_SCANNERS': 'Trivy,ZAP' if zap else 'Trivy',
                  'MANUAL_SCAN_IMAGE__ZAP': ZAP_IMAGE if pinned else UNPINNED}
        if mode == 'runner':
            values.update({'MANUAL_SCAN_NAMESPACE': '', 'MANUAL_SCAN_CALLBACK_BASE_URL': ''})
        self.enable_manual_scans(**values)

    def make_runner(self, name='dast-runner', *, tags=('dast',), scanners=('ZAP',), executor=IN_PROCESS, paused=False,
                    deleted=False, contact='online', tags_supported=None, run_untagged=False):
        """`contact`: 'online' (now), 'offline' (an hour ago) or None (never contacted: it reported nothing)."""
        runner, _ = registry.create_runner(name=name, tags=tags, run_untagged=run_untagged, actor=self.actor)
        if contact is not None:
            moment = ms._now() - (timedelta(hours=1) if contact == 'offline' else timedelta())
            registry.touch_contact(runner, remote_addr='10.0.0.1', now=moment,
                                   info=runner_info(scanners, executor, tags_supported))
        if paused:
            registry.update_runner(runner, actor=self.actor, paused=True)
        if deleted:
            registry.delete_runner(runner, actor=self.actor)
        return runner

    def enqueue(self, definition):
        return dast.prepare_and_enqueue_dast(
            db.session, self.dast_env, definition, user=self.admin, settings=ms.get_settings(),
            requested_by=self.admin, audit_action='manual_scan_enqueued', audit_actor=self.admin)

    def reason(self):
        db.session.expire_all()
        return dast.not_running_reason(ms.get_settings())

    def readiness(self, *, dast_scan=True):
        db.session.expire_all()
        return check_readiness(db.session, settings=ms.get_settings(), dast_definition=object() if dast_scan else None)

    @staticmethod
    def zap_row(result):
        return next(row for row in result['checks'] if row['key'] == 'zap_image')

    def page(self, user_id, path):
        from flask_babel import refresh
        refresh()                                  # the locale is cached on `g`, which the test's context shares
        self.login(user_id)
        return self.client.get(path)

    def dast_page(self, user_id):
        response = self.page(user_id, f'/scans/dast/run?definition_id={self.definition.id}')
        self.assertEqual(response.status_code, 200)
        import html
        return html.unescape(response.get_data(as_text=True))


class GateTruthTableTest(_Base):
    """(name, mode, ZAP enabled, image pinned, runners, expected). Expected: None (runs), 'no_runner' (the runner
    sentence), 'zap_off' (ZAP is not enabled), 'image' (the ZAP image sentence of `k8s.zap_image`)."""

    FITTING = {}
    CASES = [
        # direct: the two settings, whatever runners exist
        ('direct, both settings, no runner', 'direct', True, True, [], None),
        ('direct, image not pinned', 'direct', True, False, [], 'image'),
        ('direct, ZAP not enabled', 'direct', False, True, [], 'zap_off'),
        ('direct, nothing set', 'direct', False, False, [], 'image'),
        ('direct, a fitting runner does not replace the image', 'direct', True, False, [FITTING], 'image'),
        ('direct, a fitting runner does not enable ZAP', 'direct', False, True, [FITTING], 'zap_off'),
        # runner: a runner that takes DAST scans
        ('runner, no runner at all', 'runner', True, True, [], 'no_runner'),
        ('runner, an in-process runner, image pinned', 'runner', True, True, [FITTING], None),
        ('runner, an in-process runner, image not pinned', 'runner', True, False, [FITTING], None),
        ('runner, a kubernetes runner, image pinned', 'runner', True, True, [{'executor': KUBERNETES}], None),
        ('runner, a kubernetes runner, image not pinned', 'runner', True, False, [{'executor': KUBERNETES}], 'image'),
        ('runner, in-process and kubernetes, image not pinned', 'runner', True, False,
         [FITTING, {'executor': KUBERNETES}], 'image'),
        ('runner, in-process and kubernetes, image pinned', 'runner', True, True,
         [FITTING, {'executor': KUBERNETES}], None),
        ('runner, a paused kubernetes runner does not ask for the image', 'runner', True, False,
         [FITTING, {'executor': KUBERNETES, 'paused': True}], None),
        ('runner, ZAP not enabled, a fitting runner', 'runner', False, True, [FITTING], 'zap_off'),
        ('runner, ZAP not enabled, no runner', 'runner', False, True, [], 'zap_off'),
        # runner: what makes a runner not fit
        ('runner, paused', 'runner', True, True, [{'paused': True}], 'no_runner'),
        ('runner, deleted', 'runner', True, True, [{'deleted': True}], 'no_runner'),
        ('runner, no dast tag', 'runner', True, True, [{'tags': (), 'run_untagged': True}], 'no_runner'),
        ('runner, another tag', 'runner', True, True, [{'tags': ('linux',)}], 'no_runner'),
        ('runner, the executor does not support the dast tag', 'runner', True, True,
         [{'tags_supported': ['linux']}], 'no_runner'),
        ('runner, reported no ZAP', 'runner', True, True, [{'scanners': ('Trivy',)}], 'no_runner'),
        ('runner, never contacted (reported nothing)', 'runner', True, True, [{'contact': None}], 'no_runner'),
        # runner: online is not part of the gate
        ('runner, offline', 'runner', True, True, [{'contact': 'offline'}], None),
        ('runner, offline, in-process, image not pinned', 'runner', True, False, [{'contact': 'offline'}], None),
        ('runner, one fitting among several that do not', 'runner', True, False,
         [{'paused': True}, {'tags': ()}, {'scanners': ('Trivy',)}, FITTING], None),
    ]

    def test_the_truth_table(self):
        for name, mode, zap, pinned, runners, expected in self.CASES:
            with self.subTest(name):
                db.session.query(ScanRunner).delete()
                db.session.commit()
                self.configure(mode, zap, pinned)
                for number, spec in enumerate(runners):
                    self.make_runner(f'runner-{number}', **spec)
                reason = self.reason()
                if expected is None:
                    self.assertIsNone(reason)
                    self.assertTrue(dast.runs_now(ms.get_settings()))
                    continue
                self.assertIsNotNone(reason)
                self.assertFalse(dast.runs_now(ms.get_settings()))
                if expected == 'no_runner':
                    self.assertIsInstance(reason, dast.GateRefusal)
                    self.assertEqual(reason.kind, dast.GATE_NO_DAST_RUNNER)
                    self.assertEqual(str(reason), dast.NO_DAST_RUNNER)
                elif expected == 'zap_off':
                    self.assertEqual(str(reason), dast.ZAP_NOT_ENABLED)
                    self.assertEqual(getattr(reason, 'kind', None),
                                     dast.GATE_ZAP_NOT_ENABLED if mode == 'runner' else None)
                else:
                    self.assertIsInstance(reason, ms.ManualScanError)
                    self.assertIn('MANUAL_SCAN_IMAGE__ZAP', str(reason))
                    self.assertIsNone(getattr(reason, 'kind', None))

    def test_the_direct_sentences_are_what_they_were(self):
        self.configure('direct', zap=True, pinned=False)
        from services import k8s_scan_job_service as k8s
        with self.assertRaises(ms.ManualScanError) as caught:
            k8s.zap_image(ms.get_settings())
        self.assertEqual(str(self.reason()), str(caught.exception))
        self.configure('direct', zap=False, pinned=True)
        self.assertEqual(str(self.reason()),
                         'ZAP is not among the enabled scanners: an administrator adds it to MANUAL_SCAN_SCANNERS '
                         '(Settings, Scans).')
        self.assertNotIsInstance(self.reason(), dast.GateRefusal)

    def test_the_runner_sentence_is_fixed_and_names_nothing_of_the_installation(self):
        self.configure('runner')
        self.make_runner('secret-box-17', tags=('team-x',))
        reason = self.reason()
        self.assertEqual(str(reason), dast.NO_DAST_RUNNER)
        self.assertEqual(reason.user_message(), dast.NO_DAST_RUNNER)
        for word in ('secret-box-17', 'team-x'):
            self.assertNotIn(word, reason.user_message())
        self.assertEqual(reason.params, {})

    def test_an_unknown_mode_is_direct(self):
        self.enable_manual_scans(MANUAL_SCAN_DISPATCH_MODE='bogus', MANUAL_SCAN_SCANNERS='Trivy,ZAP',
                                 MANUAL_SCAN_IMAGE__ZAP=ZAP_IMAGE)
        self.assertIsNone(self.reason())                      # no runner exists and none is asked for


class SavedNotQueuedTest(_Base):

    def test_a_definition_is_saved_but_not_queued_when_no_runner_takes_dast(self):
        self.configure('runner')
        saved = self.zap_definition(name='saved-without-runner', target='https://app.example.com/other/')
        self.assertIsNotNone(saved.id)
        before = self.jobs()
        with self.assertRaises(dast.DastScanError) as caught:
            self.enqueue(saved)
        self.assertEqual(str(caught.exception), dast.NO_DAST_RUNNER)
        self.assertEqual(self.jobs(), before)
        with self.assertRaises(sds.ScanDefinitionError) as refused:
            sds.assert_runs_now(saved)
        self.assertEqual(str(refused.exception), dast.NO_DAST_RUNNER)

    def test_the_same_definition_is_queued_once_a_runner_takes_dast(self):
        self.configure('runner', pinned=False)                # an in-process runner keeps the image itself
        self.make_runner()
        sds.assert_runs_now(self.definition)                  # does not raise
        job = self.enqueue(self.definition)
        self.assertEqual(job.status, ms.QUEUED)

    def test_direct_mode_refuses_with_the_old_sentence(self):
        self.configure('direct', pinned=False)
        with self.assertRaises(sds.ScanDefinitionError) as refused:
            sds.assert_runs_now(self.definition)
        self.assertEqual(str(refused.exception), DIRECT_REFUSAL)
        self.configure('direct', zap=False)
        with self.assertRaises(sds.ScanDefinitionError) as refused:
            sds.assert_runs_now(self.definition)
        self.assertEqual(str(refused.exception), DIRECT_REFUSAL)


class ReadinessRowTest(_Base):

    def test_no_runner_in_runner_mode_blocks_with_the_gate_sentence(self):
        self.configure('runner')
        row = self.zap_row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertIn(dast.NO_DAST_RUNNER, row['detail'])
        self.assertIn('saved but not run', row['detail'])
        self.assertEqual(row['remediation'],
                         'An administrator changes the tags of a scan runner, or creates one that fits.')
        # the runner row keeps its own words; the sentences are not repeated in the zap row
        runner_row = next(r for r in self.readiness()['checks'] if r['key'] == 'runner')
        self.assertEqual(runner_row['detail'], 'No scan runner exists.')
        self.assertNotIn('No scan runner exists', row['detail'])
        self.assertNotIn('No online scan runner', row['detail'])

    def test_beside_a_repository_scan_it_is_a_warning(self):
        self.configure('runner')
        self.make_runner('repo-runner', tags=(), run_untagged=True, scanners=('Trivy',))
        row = self.zap_row(self.readiness(dast_scan=False))
        self.assertEqual(row['status'], 'warning')
        self.assertIn(dast.NO_DAST_RUNNER, row['detail'])

    def test_an_in_process_runner_does_not_ask_for_the_image(self):
        self.configure('runner', pinned=False)
        self.make_runner()
        result = self.readiness()
        row = self.zap_row(result)
        self.assertEqual(row['status'], 'ready')
        self.assertEqual(row['detail'],
                         'ZAP is enabled, and the scan runner keeps the ZAP image in its own configuration.')
        self.assertNotIn('remediation', row)
        self.assertEqual(result['status'], 'ready')

    def test_a_kubernetes_runner_asks_for_the_image(self):
        self.configure('runner', pinned=False)
        self.make_runner(executor=KUBERNETES)
        row = self.zap_row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertIn('MANUAL_SCAN_IMAGE__ZAP', row['detail'])
        self.assertIn('Set the ZAP image', row['remediation'])
        self.configure('runner', pinned=True)
        row = self.zap_row(self.readiness())
        self.assertEqual((row['status'], row['detail']),
                         ('ready', 'The ZAP image is pinned by digest and ZAP is enabled.'))

    def test_zap_not_enabled_blocks_whatever_the_runners(self):
        self.configure('runner', zap=False)
        self.make_runner()
        row = self.zap_row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertIn(dast.ZAP_NOT_ENABLED, row['detail'])

    def test_direct_mode_keeps_its_row_and_draws_no_runner_row(self):
        self.configure('direct', pinned=True)
        self.make_runner()                                    # no effect
        result = self.readiness()
        self.assertEqual((self.zap_row(result)['status'], self.zap_row(result)['detail']),
                         ('ready', 'The ZAP image is pinned by digest and ZAP is enabled.'))
        self.assertNotIn('runner', {row['key'] for row in result['checks']})
        self.configure('direct', pinned=False)
        row = self.zap_row(self.readiness())
        self.assertEqual(row['status'], 'blocked')
        self.assertIn('MANUAL_SCAN_IMAGE__ZAP', row['detail'])
        self.assertIn('Set the ZAP image (MANUAL_SCAN_IMAGE__ZAP) under Settings, Runner', row['remediation'])


class PagesAndApiTest(_Base):

    def setUp(self):
        super().setUp()
        self.configure('runner')
        self.make_runner('secret-box-17', tags=('team-x',), scanners=('Trivy',), run_untagged=True)

    def alert_block(self, page):
        found = re.search(r'data-dast-not-running>(.*?)\n    </div>', page, re.S)
        self.assertIsNotNone(found, 'the "cannot run" notice is not on the page')
        return found.group(1)

    def test_the_dast_page_says_the_fixed_sentence_to_everyone(self):
        for user_id in (self.admin.id, self.maintainer.id):
            with self.subTest(user_id):
                page = self.dast_page(user_id)
                block = self.alert_block(page)
                self.assertIn(dast.NO_DAST_RUNNER, block)
                self.assertIn('Until then DAST scan definitions are saved but not run.', block)
                self.assertNotIn('secret-box-17', page)
                self.assertNotIn('team-x', page)

    def test_only_an_administrator_is_shown_the_way_to_the_runners_page(self):
        admin_page = self.dast_page(self.admin.id)
        self.assertIn('data-runners-link', self.alert_block(admin_page))
        maintainer_page = self.dast_page(self.maintainer.id)
        self.assertNotIn('data-runners-link', maintainer_page)
        self.assertNotIn('/config/runners', maintainer_page)

    def test_the_link_is_for_the_runner_reason_only(self):
        self.configure('runner', zap=False)
        page = self.dast_page(self.admin.id)
        self.assertIn(dast.ZAP_NOT_ENABLED, self.alert_block(page))
        self.assertNotIn('data-runners-link', self.alert_block(page))

    def test_the_page_without_a_definition_says_it_too(self):
        self.login(self.admin.id)
        response = self.client.get('/scans/dast/run')
        self.assertEqual(response.status_code, 200)
        import html
        self.assertIn(dast.NO_DAST_RUNNER, html.unescape(response.get_data(as_text=True)))

    def test_the_readiness_json_says_the_same_to_everyone_and_names_no_runner(self):
        answers = []
        for user_id in (self.admin.id, self.maintainer.id):
            response = self.page(user_id, '/scans/readiness.json')
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertNotIn('secret-box-17', body)
            self.assertNotIn('team-x', body)
            self.assertNotIn('/config/runners', body)
            answers.append(self.zap_row(response.get_json()))
        self.assertEqual(answers[0], answers[1])
        self.assertIn(dast.NO_DAST_RUNNER, answers[0]['detail'])

    def test_the_api_trigger_refuses_with_the_same_sentence_and_queues_nothing(self):
        before = self.jobs()
        response = self.post(self.admin_token())
        self.assertEqual(response.status_code, 422, response.get_json())
        self.assertEqual(response.get_json()['detail'], dast.NO_DAST_RUNNER)
        self.assertEqual(self.jobs(), before)

    def test_the_api_trigger_queues_once_a_runner_takes_dast(self):
        self.make_runner('zap-runner')
        response = self.post(self.admin_token())
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(db.session.query(ManualScanJob).count(), 1)

    def test_the_api_trigger_in_direct_mode_keeps_its_sentence(self):
        self.configure('direct', pinned=False)
        response = self.post(self.admin_token())
        self.assertEqual(response.status_code, 422, response.get_json())
        self.assertEqual(response.get_json()['detail'], DIRECT_REFUSAL)


class QueryCostTest(_Base):

    def requests(self):
        return self.app.test_request_context('/')

    def runner_selects(self, work):
        with sql_counter.statements(db.engine, kinds=('select', 'with'),
                                    where=lambda st, _p: 'scan_runner' in st) as seen:
            work()
        return len(seen)

    def test_the_gate_and_the_readiness_rows_read_the_runners_once_a_request(self):
        self.configure('runner')
        for number in range(5):
            self.make_runner(f'runner-{number}', contact='offline' if number % 2 else 'online')
        settings = ms.get_settings()

        def work():
            for _ in range(3):
                dast.not_running_reason(settings)
            dast.zap_image_required(settings)
            dast.runs_now(settings)
            check_readiness(db.session, settings=settings, dast_definition=object())
            check_readiness(db.session, settings=settings)

        with self.requests():
            self.assertEqual(self.runner_selects(work), 1)

    def test_the_count_does_not_grow_with_the_runners(self):
        self.configure('runner')

        def count():
            with self.requests():
                return self.runner_selects(lambda: (dast.not_running_reason(ms.get_settings()),
                                                    check_readiness(db.session, settings=ms.get_settings(),
                                                                    dast_definition=object())))
        self.make_runner('first')
        few = count()
        for number in range(8):
            self.make_runner(f'more-{number}', contact='offline' if number % 2 else 'online')
        self.assertEqual((few, count()), (1, 1))

    def test_direct_mode_reads_no_runner_and_one_mode_setting(self):
        self.configure('direct')
        self.make_runner()
        settings = ms.get_settings()
        with self.requests():
            with sql_counter.statements(db.engine, kinds=('select', 'with'), include_parameters=True) as seen:
                dast.not_running_reason(settings)
                dast.not_running_reason(settings)
                check_readiness(db.session, settings=settings, dast_definition=object())
        self.assertEqual([s for s in seen if 'scan_runner' in s], [])
        modes = [s for s in seen if 'system_setting' in s and 'MANUAL_SCAN_DISPATCH_MODE' in s]
        self.assertLessEqual(len(modes), 1, modes)

    def test_outside_a_request_each_caller_reads_afresh(self):
        self.configure('runner')
        self.assertEqual(dast.not_running_reason(ms.get_settings()).kind, dast.GATE_NO_DAST_RUNNER)
        self.make_runner()
        self.assertIsNone(dast.not_running_reason(ms.get_settings()))

    def test_a_runner_created_in_the_same_request_is_seen(self):
        self.configure('runner')
        with self.requests():
            self.assertIsNotNone(dast.not_running_reason(ms.get_settings()))
            self.make_runner()
            self.assertIsNone(dast.not_running_reason(ms.get_settings()))
            registry.update_runner(db.session.query(ScanRunner).one(), actor=self.actor, paused=True)
            self.assertIsNotNone(dast.not_running_reason(ms.get_settings()))

    def test_the_memo_holds_plain_values_so_a_commit_costs_nothing(self):
        self.configure('runner')
        self.make_runner()
        with self.requests():
            self.assertIsNone(dast.not_running_reason(ms.get_settings()))
            db.session.commit()                                # expires every ORM object of the session
            self.assertEqual(self.runner_selects(lambda: dast.not_running_reason(ms.get_settings())), 0)
