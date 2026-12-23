"""CPE-02 part 7 — the `cpe_check_sweep` chain step, the import's pass, and who writes which columns.

Plan: internal plan CPE-02, §4 ("Saklama", "ADV-12/13 ile ilişki", "Job Health") and the
Parça 7 table. The registry is a fake that answers by URL suffix; nothing leaves the test.
"""
import hashlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs  # noqa: E402
from services import cpe_check_service as ccs  # noqa: E402
from tests.test_cpe_02_artifact_digest import jar, pom  # noqa: E402
from tests.test_cpe_02_artifact_fetch import registry  # noqa: E402
from tests.test_cpe_02_evaluator import CpeCase, _match, evidence, nvd_record  # noqa: E402

LIB = 'org.example:lib'
LIB_CPE = 'cpe:2.3:a:example:lib_server:*:*:*:*:*:*:*:*'
PUBLISHED = ['1.0', '1.1', '2.0', '2.1']


class _SweepCase(CpeCase):

    def setUp(self):
        super().setUp()
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        self.db.session.query(ScheduledJobClaim).filter_by(job_name=ccs.JOB_NAME).delete()
        self.db.session.query(ScheduledJobRun).filter_by(job_name=ccs.JOB_NAME).delete()
        self.db.session.commit()

    def lib_finding(self):
        """A Maven package whose two fix releases (1.1, 2.1) differ from their predecessors only by the version."""
        self.nvd_row(nvd_record('CVE-2026-70001', [_match(LIB_CPE, versionStartIncluding='1.0', versionEndExcluding='1.1'),
                                                   _match(LIB_CPE, versionStartIncluding='2.0', versionEndExcluding='2.1')]))
        ev = evidence('example:lib_server', version='1.0', purl='pkg:maven/org.example/lib@1.0',
                      bounds={'versionStartIncluding': '1.0', 'versionEndExcluding': '1.1'},
                      sha1=hashlib.sha1(jar('1.0')).hexdigest())
        return self.finding(self.project(), cve='CVE-2026-70001', component='lib', version='1.0', scanner_evidence=ev,
                            package=LIB, tags=['dependency-check', 'sca', 'ecosystem:maven', 'purl-namespace:org.example'])

    def fake_registry(self):
        routes = {}
        for version in PUBLISHED:
            folder = f'org/example/lib/{version}/lib-{version}'
            routes[f'{folder}.jar'] = ('ok', jar(version))
            routes[f'{folder}.pom'] = ('ok', pom(version))
        return registry(routes)

    def runs(self):
        from models.dashboard import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name=ccs.JOB_NAME).all()


class StepTestCase(_SweepCase):

    def test_off_by_default_it_does_nothing(self):
        from models.dashboard import ScheduledJobClaim
        from services.intel_chain_service import step_is_switched_off
        self.lib_finding()
        self.assertIsNone(ccs.run_cpe_check_sweep(self.app))
        self.assertIsNone(self.db.session.query(ScheduledJobClaim).filter_by(job_name=ccs.JOB_NAME).first())
        self.assertEqual(self.runs(), [])
        self.assertTrue(step_is_switched_off('cpe_check_sweep', self.settings, self.db.session))

    def test_on_it_reads_releases_through_the_public_route_claims_the_day_and_records_one_run(self):
        from services.intel_chain_service import step_is_switched_off
        finding = self.lib_finding()
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        get = self.fake_registry()
        with mock.patch.object(acs, 'http_get', get), \
                mock.patch.dict(acs._VERSION_LISTERS, {'maven': mock.Mock(return_value=PUBLISHED)}):
            first = ccs.run_cpe_check_sweep(self.app)
            second = ccs.run_cpe_check_sweep(self.app)
        self.assertIsNone(second, 'the day is claimed once')
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis), ('refuted', ['fix_invariant']), row.cpe_evidence)
        self.assertEqual((first['evaluated'], first['written'], first['results']['refuted']), (1, 1, 1))
        self.assertTrue(all(c['url'].startswith(acs.PUBLIC_MAVEN) for c in get.calls))
        self.assertEqual(self.verdict(finding).cpe_result, 'refuted')
        self.assertEqual([(r.status, r.items_processed) for r in self.runs()], [('success', 1)])
        self.assertFalse(step_is_switched_off('cpe_check_sweep', self.settings, self.db.session))

    def test_without_a_route_nothing_is_read_and_nothing_is_refuted(self):
        finding = self.lib_finding()
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        get = self.fake_registry()
        lister = mock.Mock(return_value=PUBLISHED)
        with mock.patch.object(acs, 'http_get', get), mock.patch.dict(acs._VERSION_LISTERS, {'maven': lister}):
            stats = ccs.run_cpe_check_sweep(self.app)
        self.assertEqual((get.calls, lister.call_count), ([], 0))
        self.assertGreater(stats['unrouted'], 0)
        self.assertNotIn(self.verdict(finding).cpe_result, ('refuted', 'likely_refuted'))

    def _sweep_with_registry(self, routes):
        self.lib_finding()
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        self.settings.set('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED', 'true')
        with mock.patch.object(acs, 'http_get', registry(routes)), \
                mock.patch.dict(acs._VERSION_LISTERS, {'maven': mock.Mock(return_value=PUBLISHED)}):
            return ccs.run_cpe_check_sweep(self.app)

    def test_registry_reads_that_are_not_ok_do_not_make_the_run_partial(self):
        # Every jar answers HTTP 401: nothing could be read, nothing was evaluated wrongly.
        stats = self._sweep_with_registry({'.jar': ('error', 'HTTP 401')})
        self.assertEqual(stats['failed'], 0)
        self.assertGreater(stats['fetch_failed'], 0)
        self.assertEqual(stats['fetch_failed_kinds'], {'HTTP 401': stats['fetch_failed']})
        self.assertEqual([r.status for r in self.runs()], ['success'])

    def _stats(self, **over):
        base = {'evaluated': 5, 'written': 2, 'failed': 0, 'fetch_failed': 0, 'fetch_failed_kinds': {},
                'fetch_answered': {}, 'fetched': 0, 'budget_spent': 0, 'unrouted': 0}
        return {**base, **over}

    def test_a_real_evaluation_failure_still_makes_the_run_partial_and_the_note_follows_the_counts(self):
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        stats = self._stats(failed=1, fetch_failed=2, fetch_failed_kinds={'HTTP 401': 2})
        with mock.patch.object(ccs, 'run_cpe_check', return_value=stats):
            ccs.run_cpe_check_sweep(self.app)
        (run,) = self.runs()
        self.assertEqual(run.status, 'partial')
        self.assertEqual(run.error, '5 succeeded, 1 failed, 2 skipped; registry reads not ok: 2 HTTP 401')

    def test_only_registry_misses_and_answers_are_success(self):
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        stats = self._stats(fetch_failed=3, fetch_failed_kinds={'HTTP 401': 3}, fetch_answered={'no_wheel': 1})
        with mock.patch.object(ccs, 'run_cpe_check', return_value=stats):
            ccs.run_cpe_check_sweep(self.app)
        (run,) = self.runs()
        self.assertEqual((run.status, run.items_processed), ('success', 2))
        # The note is what shows an admin on Job Health that a registry answers 401; it is information, not an error.
        self.assertIn('registry reads not ok: 3 HTTP 401', run.info_note)
        self.assertIsNone(run.failure_text)

    def test_the_release_store_counts_an_answer_apart_from_a_failed_read(self):
        from services import cpe_artifact_service as cas
        ctx = acs.ContentContext(session=self.db.session, allow_public=True)
        store = cas.ReleaseStore(self.db.session, ctx, fetch=True)
        answers = iter([cas._failed(cas.MULTIPLE_DISTRIBUTIONS, 'public', 'more than one wheel'),
                        cas._failed(cas.NOT_FOUND, 'public', 'release not_found'),
                        cas._failed(cas.ERROR, 'public', 'jar error: HTTP 401'),
                        cas._failed(cas.TOO_LARGE, 'public', 'tarball too_large')])
        with mock.patch.dict(cas._FETCHERS, {'maven': lambda ctx, package, version: next(answers)}):
            for version in ('1', '2', '3', '4'):
                store.digest('maven', 'org.example:lib', version)
        self.assertEqual(store.stats['fetch_failed'], 2)
        self.assertEqual(store.stats['fetch_failed_kinds'], {'HTTP 401': 1, 'too large': 1})
        self.assertEqual(store.stats['fetch_answered'], {'multiple_distributions': 1, 'not_found': 1})

    def test_the_note_counts_registry_reads_by_kind(self):
        note = ccs.registry_read_note({
            'fetch_failed_kinds': {'HTTP 401': 3, 'version list unreadable': 1},
            'fetch_answered': {'multiple_distributions': 1}})
        self.assertEqual(note, 'registry reads not ok: 3 HTTP 401, 1 version list unreadable; '
                               'releases without a usable digest: 1 multiple distributions')
        self.assertEqual(ccs.registry_read_note({'fetch_failed_kinds': {}, 'fetch_answered': {}}), '')

    def test_job_run_wraps_the_whole_run(self):
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        with mock.patch.object(ccs, 'run_cpe_check', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                ccs.run_cpe_check_sweep(self.app)
        self.assertEqual([r.status for r in self.runs()], ['failed'])

    def test_the_chain_runs_it_after_the_nvd_records_and_before_no_fix(self):
        from services import schedule
        from services.intel_chain_service import INTEL_CHAIN_STEPS
        from services.job_health_service import CONDITIONAL_JOBS, KNOWN_DAILY_JOBS
        self.assertEqual(INTEL_CHAIN_STEPS.index('cpe_check_sweep'), INTEL_CHAIN_STEPS.index('cpe_nvd_sync') + 1)
        self.assertLess(INTEL_CHAIN_STEPS.index('cpe_check_sweep'), INTEL_CHAIN_STEPS.index('no_fix_auto_ra'))
        self.assertIn('cpe_check_sweep', schedule.TIMETABLE['intel_chain_job'].runs)
        self.assertIn('cpe_check_sweep', KNOWN_DAILY_JOBS)
        self.assertIn('CPE_CHECK_ENABLED', CONDITIONAL_JOBS['cpe_check_sweep'])


class ColumnsTestCase(_SweepCase):

    def test_the_name_verdict_sweep_keeps_the_cpe_columns_and_the_cpe_pass_keeps_the_others(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding = self.rest_client()
        self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update({
            'content_result': 'undecided', 'auto_action': 'reopened', 'human_action': 'disagree',
            'advisory_ids': ['GHSA-test'], 'cpe_human_action': 'agree_keep_open'})
        self.db.session.commit()
        self.check(finding)
        row = self.verdict(finding)
        self.assertEqual((row.content_result, row.auto_action, row.human_action, row.advisory_ids, row.verdict),
                         ('undecided', 'reopened', 'disagree', ['GHSA-test'], 'no_local_advisory'))
        stored = (row.cpe_result, row.cpe_basis, row.cpe_evidence, row.cpe_inputs_fingerprint, row.cpe_human_action)
        self.assertEqual(stored[0], 'refuted')
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        row = self.verdict(finding)
        self.assertEqual((row.cpe_result, row.cpe_basis, row.cpe_evidence, row.cpe_inputs_fingerprint,
                          row.cpe_human_action), stored)

    def test_a_verdict_that_leaves_no_local_advisory_clears_the_result_and_keeps_the_answer(self):
        from models.native import NativeAdvisoryIntel, NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding = self.rest_client()
        self.check(finding)
        self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update(
            {'cpe_human_action': 'disagree'})
        # GitHub reviews the advisory and names the client: the name verdict becomes `match`.
        self.db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-8j5h-hqqm-4pfr', cve='CVE-2026-94398',
                                                ecosystem='Maven', package_name='org.elasticsearch.client:'
                                                                                'elasticsearch-rest-client',
                                                vulnerable_version_range='>= 8.12.0, < 8.19.22'))
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        stats = self.check(finding)
        row = self.verdict(finding)
        self.assertEqual(row.verdict, 'match')
        self.assertEqual((row.cpe_result, row.cpe_basis, row.cpe_evidence), (None, None, None))
        self.assertEqual(row.cpe_human_action, 'disagree')
        self.assertEqual(stats['cleared'], 1)

    def test_an_unchanged_result_is_not_written_again(self):
        finding = self.rest_client()
        first = self.check(finding)
        second = self.check(finding)
        self.assertEqual((first['written'], second['written'], second['unchanged']), (1, 0, 1))


class MigrationTestCase(_SweepCase):

    def test_193_and_194_run_again_without_change(self):
        """Both are schema only and safe to run again (the migration-system rule): a second run adds nothing,
        fails on nothing, and leaves the cpe_result index valid."""
        from sqlalchemy import text
        from services import migration_service as ms
        self.db.session.remove()
        with self.db.engine.begin() as conn:     # this worker's own test schema: 194 must put both back
            conn.execute(text(f'DROP INDEX IF EXISTS {ms.M194_INDEX}'))
            conn.execute(text('ALTER TABLE n_finding_advisory_verdict DROP COLUMN IF EXISTS cpe_auto_action_detail'))
        for _ in range(2):
            ms._migrate_193_create_artifact_release_digest(self.app)
            ms._migrate_194_cpe_check_columns(self.app)
        with self.db.engine.connect() as conn:
            columns = {name for (name,) in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_finding_advisory_verdict') "
                "AND attnum > 0 AND NOT attisdropped"))}
            valid = conn.execute(text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                                 {'name': ms.M194_INDEX}).scalar()
            unique = conn.execute(text("SELECT 1 FROM pg_constraint WHERE conname = 'uq_artifact_release_digest'")).first()
        self.assertLessEqual({name for name, _kind in ms.M194_COLUMNS}, columns)
        self.assertIs(valid, True)
        self.assertIsNotNone(unique)
        names = ms.known_migration_names()
        self.assertEqual(names.index('193_create_artifact_release_digest'), names.index('192_create_nvd_cve') + 1)
        self.assertEqual(names.index('194_cpe_check_columns'), names.index('193_create_artifact_release_digest') + 1)


class ImportPassTestCase(_SweepCase):

    def _trigger(self):
        from services.advisory_verdict_service import trigger_advisory_verdict_evaluation

        class Inline:
            def __init__(self, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with mock.patch('services.advisory_verdict_service.threading.Thread', Inline), \
                mock.patch('services.advisory_content_service.content_pass_needed', return_value=False), \
                mock.patch.object(ccs, 'run_cpe_check') as run:
            trigger_advisory_verdict_evaluation(self.app, [1, 2])
        return run

    def test_after_an_import_the_check_runs_on_local_data_only_while_it_is_on(self):
        self.assertFalse(self._trigger().called)
        self.settings.set('CPE_CHECK_ENABLED', 'true')
        run = self._trigger()
        self.assertEqual(run.call_args.args[1], [1, 2])
        self.assertIs(run.call_args.kwargs['fetch'], False)


if __name__ == '__main__':
    unittest.main()
