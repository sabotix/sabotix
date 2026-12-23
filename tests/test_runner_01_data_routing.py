"""RUNNER-01 F9: a scan that reads scanner data from its runner goes only to a runner that holds that data.

Run with `vm_pytest.sh --guard-lite <wt> runner01-f9 tests/test_runner_01_data_routing.py -q -n 2`.

What this file pins:

* the table: `SCANNER_DATA_COMPONENTS` is the same on both protocol sides and the runner's cache table is derived from it
  (unchanged: Trivy, Trivy Image, OSV-Scanner, Grype); every key is a known component, `maven` is in no entry;
* the rule (`runner_lease_service.runner_can_take`): a runner that announces its components and holds every one the
  job reads takes it; one that lacks one does not; one that announces nothing is routed as before; presence only (an
  old time routes like a new one); a `volume` runner's need follows the mount (frozen volume; Dependency-Check only in
  feed mode; Grype never); a `cache` runner's need is every scanner of the table;
* the lease: of two runners only the one that holds the data gets the job; the SQL pre-filter is never stricter than
  the rule, and a runner is not starved by ten older jobs it lacks the data for;
* the waiting reason `no_data_component`, for a `volume` runner and for a `cache` runner that leaves a scanner out;
* the readiness row `runner_scanners` (warning only; data held by none, scanner carried by none; none when a runner
  holds it or announces nothing; not for a DAST scan);
* `direct` mode: no job for any runner, no row, no waiting reason, whatever the runners announce.
"""
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy.orm.attributes import flag_modified

from models import db
from models.native import NativeEnvironment
from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as dashboard_protocol
from services import scan_job_plan
from services import scan_runner_registry as registry
from services import scan_runner_view_service as view
from services.scan_readiness_service import check_readiness
from tests.manual_scan_test_utils import ManualScanTestBase
from tests.runner_01_agent_support import AGENT
from utils.audit import system_actor

runner_protocol = AGENT['protocol']
datacache = AGENT['datacache']

RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
WHEN = '2026-12-20T08:00:00Z'
LONG_AGO = '2001-01-01T00:00:00Z'
TRIVY = ('trivy-db', 'trivy-java-db')
ALL_SCANNERS = ('Trivy', 'OSV-Scanner', 'Grype', 'Semgrep', 'Dependency-Check')


def info(scanners=ALL_SCANNERS, *, data='volume', held=None, executor='kubernetes', when=WHEN):
    """A runner's info, sanitized as the endpoints store it. `held`: the components it announces (None: the field is
    not sent)."""
    value = {'name': 'test-runner', 'version': '0.1.0', 'executor': executor, 'contract': 2,
             'features': {'scanners': {name: '1.0' for name in scanners}, 'scanner_data': data}}
    if held is not None:
        value['features']['scanner_data_updated'] = {component: when for component in held}
    return registry.sanitize_info(value)


def job(*scanners, kind='repository', **snapshot):
    return SimpleNamespace(kind=kind, config_snapshot=dict({'feed_mode': False, 'scanner_db_volume': ''}, **snapshot),
                           tasks=[SimpleNamespace(scanner=scanner) for scanner in scanners])


def plain_runner(tags=(), run_untagged=True):
    return SimpleNamespace(tag_list=list(tags), run_untagged=run_untagged)


class TableTest(ManualScanTestBase):

    def test_the_two_sides_have_one_table_and_the_cache_derives_its_own_from_it(self):
        self.assertEqual(dashboard_protocol.SCANNER_DATA_COMPONENTS, runner_protocol.SCANNER_DATA_COMPONENTS)
        # The cache's table as it was before F9, now derived: Dependency-Check's data is only ever on a volume.
        self.assertEqual(datacache.SCANNER_COMPONENTS, {
            'Trivy': ('trivy-db', 'trivy-java-db'), 'Trivy Image': ('trivy-db', 'trivy-java-db'),
            'OSV-Scanner': ('osv',), 'Grype': ('grype',)})
        self.assertEqual(datacache.components_for(['Grype', 'Dependency-Check', 'Trivy']),
                         ('grype', 'trivy-db', 'trivy-java-db'))

    def test_every_component_is_known_and_maven_is_never_needed(self):
        table = dashboard_protocol.SCANNER_DATA_COMPONENTS
        for scanner, components in table.items():
            self.assertTrue(set(components) <= set(dashboard_protocol.DATA_COMPONENTS), scanner)
            self.assertNotIn('maven', components)
        # Every scanner that mounts the volume has an entry, so a volume runner's need is complete.
        self.assertTrue(set(k8s.DB_SCANNERS) | {'Dependency-Check'} <= set(table))


class RuleTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.settings = ms.get_settings()

    def can(self, candidate, body_info):
        return lease.runner_can_take(candidate, plain_runner(), body_info, self.settings)

    def test_the_rule_table(self):
        frozen = {'scanner_db_volume': 'pvc/scanner-db'}
        feed = {'scanner_db_volume': 'pvc/scanner-db', 'feed_mode': True}
        rows = [
            # A volume runner: announces and holds, announces and lacks, announces nothing.
            (job('OSV-Scanner', **frozen), info(held=('osv',) + TRIVY), True),
            (job('OSV-Scanner', **frozen), info(held=TRIVY), False),
            (job('OSV-Scanner', **frozen), info(), True),                                    # today's routing
            (job('Trivy', **frozen), info(held=TRIVY), True),
            (job('Trivy', **frozen), info(held=('trivy-db',)), False),                        # both Trivy databases
            (job('Trivy', 'OSV-Scanner', **frozen), info(held=TRIVY), False),                 # every scanner's data
            # No frozen volume: the scan downloads its data, nothing is read from the runner.
            (job('OSV-Scanner'), info(held=TRIVY), True),
            # Feed mode: Trivy also mounts `maven`, which is never needed.
            (job('Trivy', **feed), info(held=TRIVY), True),
            # Dependency-Check reads the volume only in feed mode (it also needs the build-sandbox tag).
            (job('Dependency-Check', **feed), info(held=TRIVY), False),
            (job('Dependency-Check', **feed), info(held=TRIVY + ('depcheck',)), True),
            # Grype never mounts the volume (its refusal is the queue's and the dispatch's, not routing's).
            (job('Grype', **frozen), info(held=TRIVY), True),
            # Presence only: a time from long ago routes like a fresh one.
            (job('OSV-Scanner', **frozen), info(held=('osv',), when=LONG_AGO), True),
            # A field whose every entry was dropped (a time of another shape) is "announces nothing".
            (job('OSV-Scanner', **frozen), info(held=TRIVY, when='2026-12-20 08:00:00'), True),
            # A cache runner: every scanner of the table reads its data.
            (job('Grype'), info(data='cache', executor='in-process', held=TRIVY), False),
            (job('Grype'), info(data='cache', executor='in-process', held=TRIVY + ('grype',)), True),
            (job('Semgrep'), info(data='cache', executor='in-process', held=TRIVY), True),     # keeps no database
            # A none runner reads nothing, whatever it sends.
            (job('OSV-Scanner'), info(data='none', executor='in-process', held=TRIVY), True),
        ]
        for index, (candidate, body_info, expected) in enumerate(rows):
            with self.subTest(row=index):
                runner = (plain_runner(['build-sandbox']) if any(t.scanner == 'Dependency-Check'
                                                                 for t in candidate.tasks) else plain_runner())
                self.assertEqual(lease.runner_can_take(candidate, runner, body_info, self.settings), expected)

    def test_missing_components_name_only_what_the_job_reads(self):
        frozen = {'scanner_db_volume': 'pvc/scanner-db'}
        self.assertEqual(scan_job_plan.missing_data_components(job('Trivy', 'OSV-Scanner', **frozen),
                                                               info(held=('trivy-db',)), self.settings),
                         {'trivy-java-db', 'osv'})
        self.assertEqual(scan_job_plan.missing_data_components(job('OSV-Scanner', **frozen), info(), self.settings),
                         frozenset())
        self.assertIsNone(scan_job_plan.announced_components(info()))
        self.assertEqual(scan_job_plan.announced_components(info(held=TRIVY)), frozenset(TRIVY))


class _LeaseBase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='pvc/scanner-db')
        self._environments = 0

    def new_environment(self):
        self._environments += 1
        env = NativeEnvironment(name=f'F9 {self._environments}', product_id=self.project.id,
                                source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(env)
        db.session.commit()
        return env

    def queued(self, scanner='Trivy', **snapshot):
        """A queued job of one task of `scanner` (queued as Trivy, then changed, as the lease tests do), its snapshot
        changed as given."""
        job_row = self.enqueue(environment=self.new_environment(), scanners=['Trivy'])
        db.session.expire_all()
        job_row = db.session.get(type(job_row), job_row.id)
        task = job_row.tasks[0]
        task.scanner = scanner
        if snapshot:
            job_row.config_snapshot = dict(job_row.config_snapshot or {}, **snapshot)
            flag_modified(job_row, 'config_snapshot')
        db.session.commit()
        return job_row

    def runner(self, name, body_info, **kwargs):
        runner, _ = registry.create_runner(name=name, actor=system_actor('test'), **kwargs)
        registry.touch_contact(runner, remote_addr='10.0.0.1', info=body_info, now=ms._now())
        return runner

    def runner_mode(self, **overrides):
        self.enable_manual_scans(**dict(RUNNER_MODE, **overrides))

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ms.ManualScanJob, job_id)


class LeaseTest(_LeaseBase):

    def test_of_two_runners_only_the_one_that_holds_the_data_gets_the_job(self):
        job_row = self.queued('Trivy')
        self.assertEqual(job_row.config_snapshot.get('scanner_db_volume'), 'pvc/scanner-db')
        lacking_info = info(('Trivy',), data='volume', executor='in-process', held=('osv',))
        holding_info = info(('Trivy',), data='volume', executor='in-process', held=TRIVY)
        lacking = self.runner('lacks-trivy', lacking_info)
        holding = self.runner('holds-trivy', holding_info)
        self.runner_mode()
        answer = lease.request_job(lacking, lacking_info, system_id='a', remote_addr='10.0.0.2')
        self.assertEqual((answer.status, answer.reason), (204, 'no_candidate'))
        self.assertEqual(self.fresh(job_row.id).status, ms.QUEUED)
        lease.request_job(holding, holding_info, system_id='b', remote_addr='10.0.0.3')
        self.assertEqual(self.fresh(job_row.id).runner_id, holding.id)

    def test_a_runner_that_announces_nothing_is_routed_as_before(self):
        job_row = self.queued('Trivy')
        silent_info = info(('Trivy',), data='volume', executor='in-process')
        silent = self.runner('silent', silent_info)
        self.runner_mode()
        lease.request_job(silent, silent_info, system_id='a', remote_addr='10.0.0.2')
        self.assertEqual(self.fresh(job_row.id).runner_id, silent.id)

    def test_the_sql_is_never_stricter_than_the_rule(self):
        jobs = [self.queued('OSV-Scanner'), self.queued('OSV-Scanner', scanner_db_volume=''),
                self.queued('Trivy'), self.queued('Trivy', feed_mode=True), self.queued('Grype'),
                self.queued('Semgrep')]
        no_key = self.queued('Trivy')
        snapshot = dict(no_key.config_snapshot)
        snapshot.pop('scanner_db_volume', None)
        no_key.config_snapshot = snapshot
        flag_modified(no_key, 'config_snapshot')
        db.session.commit()
        jobs.append(no_key)
        self.runner_mode()
        settings = ms.get_settings()
        infos = [info(held=TRIVY), info(held=('osv',)), info(held=('osv',) + TRIVY), info(),
                 info(data='cache', executor='in-process', held=TRIVY),
                 info(data='cache', executor='in-process', held=('grype',))]
        for index, body_info in enumerate(infos):
            with self.subTest(info=index):
                runner = self.runner(f'sql-{index}', body_info)
                candidates = set(lease.candidate_ids(db.session, runner, body_info, now=ms._now(), limit=100))
                db.session.rollback()
                takes = {row.id for row in jobs
                         if lease.runner_can_take(self.fresh(row.id), runner, body_info, settings)}
                self.assertTrue(takes <= candidates, (takes, candidates))

    def test_a_runner_is_not_starved_by_ten_older_jobs_it_lacks_the_data_for(self):
        lacking = [self.queued('OSV-Scanner') for _ in range(lease.CANDIDATE_LIMIT + 1)]
        trivy = self.queued('Trivy')
        self.runner_mode()
        body_info = info(('Trivy', 'OSV-Scanner'), held=TRIVY)
        runner = self.runner('trivy-only', body_info)
        candidates = lease.candidate_ids(db.session, runner, body_info, now=ms._now())
        db.session.rollback()
        self.assertEqual(candidates, [trivy.id])
        self.assertTrue(all(row.id not in candidates for row in lacking))


class WaitingReasonTest(_LeaseBase):

    def reason(self, job_row):
        db.session.expire_all()
        return view.waiting_reason(db.session, self.fresh(job_row.id), ms.get_settings())

    def test_no_online_runner_holds_the_data_of_a_volume_scan(self):
        job_row = self.queued('OSV-Scanner')
        self.runner('trivy-only', info(held=TRIVY))
        self.runner_mode()
        word, sentence = self.reason(job_row)
        self.assertEqual(word, view.WAIT_NO_DATA_COMPONENT)
        self.assertEqual(sentence, 'No online scan runner holds the scanner data this scan needs: OSV-Scanner.')

    def test_a_cache_runner_that_leaves_a_scanner_out_for_its_data_gets_the_data_sentence(self):
        # The Compose box: SCAN_RUNNER_DATA_SCANNERS names Trivy only, an administrator enables Grype too.
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='')
        job_row = self.queued('Grype')
        self.runner('box', info(('Trivy', 'Semgrep'), data='cache', executor='in-process', held=TRIVY))
        self.runner_mode()
        word, sentence = self.reason(job_row)
        self.assertEqual(word, view.WAIT_NO_DATA_COMPONENT)
        self.assertEqual(sentence, 'No online scan runner holds the scanner data this scan needs: Grype.')

    def test_a_runner_without_the_scanner_still_says_so(self):
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='')
        job_row = self.queued('Grype')
        self.runner('plain', info(('Trivy',), data='none', executor='in-process'))
        self.runner_mode()
        self.assertEqual(self.reason(job_row)[0], view.WAIT_NO_SCANNER)

    def test_one_runner_that_holds_the_data_is_enough(self):
        job_row = self.queued('OSV-Scanner')
        self.runner('trivy-only', info(held=TRIVY))
        self.runner('osv-too', info(held=TRIVY + ('osv',)))
        self.runner_mode()
        self.assertEqual(self.reason(job_row)[0], view.WAIT_EXPECTED)

    def test_a_runner_that_announces_nothing_is_expected_as_before(self):
        job_row = self.queued('OSV-Scanner')
        self.runner('silent', info())
        self.runner_mode()
        self.assertEqual(self.reason(job_row)[0], view.WAIT_EXPECTED)


class ReadinessRowTest(_LeaseBase):

    def setUp(self):
        super().setUp()
        self.runner_mode(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner')

    def readiness(self, *, dast=False, **kwargs):
        db.session.expire_all()
        return check_readiness(db.session, settings=ms.get_settings(), dast_definition=object() if dast else None,
                               **kwargs)

    def row(self, readiness, key='runner_scanners'):
        return next((row for row in readiness['checks'] if row['key'] == key), None)

    def test_an_enabled_scanner_whose_data_no_online_runner_holds_warns(self):
        self.runner('trivy-only', info(('Trivy', 'OSV-Scanner'), held=TRIVY))
        result = self.readiness()
        self.assertEqual(self.row(result, 'runner')['status'], 'ready')
        row = self.row(result)
        self.assertEqual(row['status'], 'warning')
        self.assertEqual(row['label'], 'Scanners on runners')
        self.assertIn('No online scan runner holds the scanner data of OSV-Scanner', row['detail'])
        self.assertNotIn('trivy-only', row['detail'])
        self.assertIn('runner_scanners', result['warnings'])
        self.assertNotIn('runner_scanners', [r['key'] for r in result['checks'] if r['status'] == 'blocked'])

    def test_no_row_when_a_runner_holds_it_or_announces_nothing(self):
        self.runner('trivy-only', info(('Trivy', 'OSV-Scanner'), held=TRIVY))
        self.runner('osv-too', info(('Trivy', 'OSV-Scanner'), held=TRIVY + ('osv',)))
        self.assertIsNone(self.row(self.readiness()))

    def test_no_row_for_a_runner_that_announces_nothing(self):
        self.runner('silent', info(('Trivy', 'OSV-Scanner')))
        self.assertIsNone(self.row(self.readiness()))

    def test_the_compose_box_names_the_scanner_its_cache_does_not_keep(self):
        self.runner_mode(MANUAL_SCAN_SCANNERS='Trivy,Grype,Semgrep', MANUAL_SCAN_SCANNER_DB_VOLUME='')
        self.runner('box', info(('Trivy', 'Semgrep'), data='cache', executor='in-process', held=TRIVY))
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'warning')
        self.assertIn('scanner data of Grype', row['detail'])
        self.assertNotIn('Semgrep', row['detail'])

    def test_a_scanner_no_runner_carries_is_named_in_the_other_sentence(self):
        self.runner_mode(MANUAL_SCAN_SCANNERS='Trivy,Semgrep', MANUAL_SCAN_SCANNER_DB_VOLUME='')
        self.runner('plain', info(('Trivy',), data='none', executor='in-process'))
        row = self.row(self.readiness())
        self.assertEqual(row['status'], 'warning')
        self.assertIn('No online scan runner has Semgrep', row['detail'])

    def test_no_row_for_a_dast_scan(self):
        self.runner('trivy-only', info(('Trivy', 'OSV-Scanner'), held=TRIVY))
        self.assertIsNone(self.row(self.readiness(dast=True)))


class DirectModeTest(_LeaseBase):

    def test_direct_mode_is_unchanged(self):
        job_row = self.queued('OSV-Scanner')
        body_info = info(('Trivy', 'OSV-Scanner'), held=TRIVY)
        runner = self.runner('trivy-only', body_info)
        self.assertEqual(ms.get_settings().dispatch_mode, ms.DISPATCH_MODE_DIRECT)
        answer = lease.request_job(runner, body_info, system_id='a', remote_addr='10.0.0.2')
        self.assertEqual((answer.status, answer.reason), (204, 'direct_mode'))
        self.assertIsNone(view.runner_block(db.session, self.fresh(job_row.id), ms.get_settings(), is_admin=True))
        self.enable_manual_scans(MANUAL_SCAN_SCANNER_DB_VOLUME='')       # no updater CronJob read by the fake client

        class Reachable:
            @staticmethod
            def available():
                return True

            @staticmethod
            def list_jobs(namespace=None, label_selector=None):
                return []

        keys = {row['key'] for row in check_readiness(db.session, settings=ms.get_settings(),
                                                      client=Reachable())['checks']}
        self.assertNotIn('runner_scanners', keys)
        self.assertNotIn('runner', keys)
