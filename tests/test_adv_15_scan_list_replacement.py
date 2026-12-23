"""ADV-15 step (c), Q1 = A: an authoritative upload's content index replaces the lists of its stream's earlier runs.

Plan: internal plan ADV-15, step (c), Q1. Checked through API v3 on PostgreSQL:
- within a stream: an upload that may close (close_old_findings=true, a complete report, the stream's newest run, a
  scope that holds vulnerabilities) and keeps lists removes the earlier runs' lists, on any branch; an upload without a
  file, one that may not close, and one whose file keeps nothing remove nothing;
- across streams: another service, title, environment or Project keeps its lists;
- run ordering: a late older run removes nothing, and a newer run whose import did not complete keeps its lists;
- the scope rule: every finding the new upload reported reads the new upload's lists, and a finding keeps its content
  answer; one reported only by an older run reads none, and so does an artifact the new file leaves out (the lists are
  replaced whole);
- the delete runs in the import's transaction (a failed import leaves the old lists), in bounded statements that read
  the table's unique index by test_id.
Nothing downloads.
"""
import io
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import scan_content_index_service as scs
from tests import pg_support
from tests import sql_counter
from tests.test_adv_13_content_check import _versions, acs
from tests.test_adv_15_scan_content_index import (
    CATALINA, EMBED, NOT_CODE, REFUSE_FETCH, STARTER, _gz, _jsonl, _record)

TOKEN = 'adv15-lists-token'
URL = '/api/v3/import-scan/'
ALPHA = ('maven', 'com.example:alpha', '1.0.0')
BETA = ('maven', 'com.example:beta', '2.0.0')
GAMMA = ('maven', 'com.example:gamma', '3.0.0')
CVE = {EMBED: 'CVE-2024-52316', ALPHA: 'CVE-2026-10001', BETA: 'CVE-2026-10002', GAMMA: 'CVE-2026-10003'}


def _classes(key):
    """Two class files for an artifact the ADV-13 fixtures do not hold."""
    group, artifact = key[1].split(':')
    return [f"{group.replace('.', '/')}/{artifact}/{name}.class" for name in ('Main', 'Util')]


def _line(key):
    """A `content_index` line for `key`: the fixture's files for the tomcat jars, two classes for the others."""
    return _record(key) if key in (EMBED, CATALINA) else _record(key, entries=_classes(key))


def _index(*keys):
    return _gz([_line(key) for key in keys])


def _vulnerability(key):
    _ecosystem, package, version = key
    group, artifact = package.split(':')
    return {'VulnerabilityID': CVE[key], 'PkgName': package, 'InstalledVersion': version, 'Severity': 'HIGH',
            'PkgIdentifier': {'PURL': f'pkg:maven/{group}/{artifact}@{version}'}, 'Description': artifact}


def _trivy(*keys, envelope=True) -> bytes:
    """A Trivy report naming `keys`. Without its envelope it is the legacy bare array: parsed, but its parser cannot
    say the run finished (status `unknown`), so it may not close."""
    vulnerabilities = [_vulnerability(key) for key in keys]
    if not envelope:
        return json.dumps(vulnerabilities).encode()
    return json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app', 'ArtifactType': 'filesystem',
                       'Results': [{'Target': 'pom.xml', 'Class': 'lang-pkgs', 'Type': 'pom',
                                    'Vulnerabilities': vulnerabilities}]}).encode()


class _StatementLog:
    """The DELETE statements the engine sends to n_scan_artifact_content while in use, with their parameters."""

    def __init__(self, engine):
        self.engine = engine
        self.deletes = []

    def __enter__(self):
        self._counter = sql_counter.statements(self.engine, kinds=('delete from n_scan_artifact_content',))
        self.deletes = self._counter.__enter__().records
        return self

    def __exit__(self, *exc):
        return self._counter.__exit__(*exc)


class ListReplacementTestCase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        # The post-import threads are not this test's; the content check runs here, in the test's own session.
        for target in ('services.notification_service.NotificationService.schedule_scan_notification',
                       'services.ai_review_service.trigger_batch_ai_review',
                       'services.advisory_verdict_service.trigger_advisory_verdict_evaluation'):
            patcher = mock.patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _upload(self, index=None, *, keys=(EMBED,), build=None, report=None, expect=201, **overrides):
        """One v3 upload of the stream contoso-engine / Tag Release / Trivy Scan / engine, unless `overrides` say
        otherwise. Returns the response body."""
        data = {'product_name': 'contoso', 'project_name': 'contoso-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': 'engine',
                'close_old_findings': 'true', 'scan_scope': 'vuln',
                'file': (io.BytesIO(report if report is not None else _trivy(*keys)), 'trivy.json')}
        if build:
            data.update(build_id=str(build), commit_hash='a1b2c3d4')
        if index is not None:
            data['content_index'] = (io.BytesIO(index), 'content-index.jsonl.gz')
        data.update(overrides)
        response = self.client.post(URL, data={k: v for k, v in data.items() if v is not None},
                                    content_type='multipart/form-data', headers={'Authorization': f'Token {TOKEN}'})
        body = response.get_json()
        self.assertEqual(response.status_code, expect, body)
        return body

    def _lists(self):
        """{test id: the (package, version) pairs it holds lists for}, for every test that holds any."""
        from models.native import NativeScanArtifactContent
        self.db.session.expire_all()
        held = {}
        for row in self.db.session.query(NativeScanArtifactContent):
            held.setdefault(row.test_id, set()).add((row.package, row.version))
        return held

    def _held_by(self, *bodies):
        """The same shape as `_lists`, expected: each upload's test with the lists it sent."""
        return {body['test_id']: pairs for body, pairs in bodies}

    @staticmethod
    def _pairs(*keys):
        return {key[1:] for key in keys}

    def _finding(self, key):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).filter_by(component_name=key[1], cve=CVE[key]).one()

    def _local_ctx(self):
        """The check as an installation without internet runs it: every download refused, nothing public."""
        return acs.ContentContext(session=self.db.session, catalog=None)

    @staticmethod
    def _key_of(finding):
        """The finding-side key the content check looks the finding's artifact up by (`check_finding`)."""
        from services.advisory_ecosystems import canonical_ecosystem
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        ecosystem, package, version_override = resolve_ecosystem_and_package(finding)
        return canonical_ecosystem(ecosystem), package, (version_override or finding.component_version or '').strip()

    # -- within a stream -------------------------------------------------------------------------------------------

    def test_an_authoritative_upload_replaces_the_earlier_runs_lists_of_its_stream(self):
        # No build id: v3 orders the stream by arrival (IAV-00 K14), so each upload is the stream's newest run.
        first = self._upload(_index(EMBED, CATALINA))
        self.assertEqual(self._lists(), self._held_by((first, self._pairs(EMBED, CATALINA))))
        second = self._upload(_index(EMBED, CATALINA))
        self.assertEqual((second['close']['performed'], second['warnings']), (True, []), second)
        self.assertEqual(self._lists(), self._held_by((second, self._pairs(EMBED, CATALINA))),
                         'the first run held the same artifacts: replaced, not added')
        # An upload without a file leaves the lists in force, and so does one that does not close.
        self._upload()
        partial = self._upload(_index(ALPHA), keys=(EMBED, ALPHA), close_old_findings='false')
        self.assertEqual(self._lists(), self._held_by((second, self._pairs(EMBED, CATALINA)),
                                                      (partial, self._pairs(ALPHA))))
        # The next upload that closes replaces both. Its branch is not part of the stream, as for closing.
        third = self._upload(_index(EMBED), branch_tag='feature/login')
        self.assertTrue(third['close']['performed'], third)
        self.assertEqual(self._lists(), self._held_by((third, self._pairs(EMBED))))

    def test_an_upload_that_may_not_close_or_keeps_nothing_replaces_nothing(self):
        mostly_empty = _jsonl([_record(STARTER), _record(('maven', 'org.example:bom', '1.0'), entries=NOT_CODE),
                               _line(EMBED)])
        cases = {
            'close_old_findings=false': dict(index=_index(EMBED), close_old_findings='false'),
            'a scope without vulnerabilities (a licence-only Trivy run)': dict(index=_index(EMBED),
                                                                               scan_scope='license'),
            'a report whose run is not shown to have finished': dict(index=_index(EMBED),
                                                                     report=_trivy(EMBED, envelope=False)),
            'a run whose order cannot be shown': dict(index=_index(EMBED), unordered=True),
            'a file set aside (most artifacts list no code)': dict(index=mostly_empty),
            'a file that lists nothing': dict(index=b'\n'),
            'no file': dict(),
        }
        from services.import_service import ImportService
        for number, (name, case) in enumerate(cases.items()):
            with self.subTest(name):
                stream = {'service': f'engine-{number}'}       # a stream of its own
                earlier = self._upload(_index(EMBED, CATALINA), **stream)
                before = self._lists()[earlier['test_id']]
                unordered = case.pop('unordered', False)
                with mock.patch.object(ImportService, '_v3_arrival_ordering_enabled', return_value=not unordered):
                    later = self._upload(**case, **stream)
                self.assertEqual(self._lists().get(earlier['test_id']), before)
                self.assertNotEqual(later['test_id'], earlier['test_id'])
        # Every case was a real import, and only the ones whose file kept lists added any.
        self.assertEqual(sum(1 for pairs in self._lists().values() if pairs == self._pairs(EMBED)), 4)

    # -- across streams --------------------------------------------------------------------------------------------

    def test_another_stream_keeps_its_lists(self):
        from models.native import NativeProject
        self.db.session.add(NativeProject(name='contoso-worker', prod_type_id=self._product_id()))
        self.db.session.commit()
        others = {
            'another service': dict(service='worker'),
            'another title': dict(test_title='Trivy Image'),
            'another environment': dict(environment='Staging'),
            'another Project': dict(project_name='contoso-worker'),
        }
        kept = {name: self._upload(_index(EMBED, CATALINA), **fields) for name, fields in others.items()}
        mine = self._upload(_index(EMBED, CATALINA))
        replacing = self._upload(_index(EMBED))
        held = self._lists()
        self.assertNotIn(mine['test_id'], held)
        self.assertEqual(held[replacing['test_id']], self._pairs(EMBED))
        for name, body in kept.items():
            with self.subTest(name):
                self.assertEqual(held.get(body['test_id']), self._pairs(EMBED, CATALINA))

    def _product_id(self):
        from models.native import NativeProduct
        return self.db.session.query(NativeProduct.id).filter_by(name='contoso').scalar()

    # -- run ordering ----------------------------------------------------------------------------------------------

    def test_a_late_older_run_does_not_delete_a_newer_runs_lists(self):
        run5 = self._upload(_index(ALPHA), keys=(ALPHA,), build=5)
        # Build 4 arrives after build 5 on the same day: older, so it may not close, and it removes nothing.
        run4 = self._upload(_index(ALPHA, BETA), keys=(ALPHA, BETA), build=4)
        self.assertTrue(run4['close']['skipped_reason'].startswith('run_superseded'), run4['close'])
        self.assertEqual(self._lists(), self._held_by((run5, self._pairs(ALPHA)), (run4, self._pairs(ALPHA, BETA))))
        # Build 8's report cannot show its run finished: it may not close, and the import's ordering did not compare
        # build 7 with it. Build 7 replaces the two older runs it was compared with, and leaves the newer build 8.
        run8 = self._upload(_index(GAMMA), keys=(GAMMA,), build=8, report=_trivy(GAMMA, envelope=False))
        self.assertTrue(run8['close']['skipped_reason'].startswith('report_incomplete'), run8['close'])
        run7 = self._upload(_index(ALPHA), keys=(ALPHA,), build=7)
        self.assertTrue(run7['close']['performed'], run7['close'])
        self.assertEqual(self._lists(), self._held_by((run8, self._pairs(GAMMA)), (run7, self._pairs(ALPHA))))
        # Build 9 is newer than both.
        run9 = self._upload(_index(ALPHA), keys=(ALPHA,), build=9)
        self.assertEqual(self._lists(), self._held_by((run9, self._pairs(ALPHA))))

    # -- the scope rule after a replacement ------------------------------------------------------------------------

    def test_every_finding_the_new_upload_reported_reads_its_lists(self):
        """The proof. The replacement removes rows of other tests only; every finding the new upload reported has
        an observation on the new test that is not 'closed'; `scan_index_for` reads the tests of those observations,
        newest first. So each of them reads the new upload's lists, whatever test it was created on."""
        from models.native import NativeFinding, NativeFindingObservation
        first = self._upload(_index(ALPHA, BETA), keys=(ALPHA, BETA))
        second = self._upload(_index(ALPHA, GAMMA), keys=(ALPHA, GAMMA))
        self.assertEqual((second['statistics']['untouched'], second['statistics']['new'], second['close']['closed']),
                         (1, 1, 1), second)
        self.assertEqual(self._lists(), self._held_by((second, self._pairs(ALPHA, GAMMA))))
        reported = (self.db.session.query(NativeFindingObservation)
                    .filter(NativeFindingObservation.test_import_id == second['import_id'],
                            NativeFindingObservation.outcome != 'closed').all())
        self.assertEqual(len(reported), 2)
        for observation in reported:
            finding = self.db.session.get(NativeFinding, observation.finding_id)
            with self.subTest(finding=finding.component_name, created_on=finding.test_id):
                key = self._key_of(finding)
                index = scs.scan_index_for(self._local_ctx(), finding)
                self.assertEqual(index.test_ids[0], second['test_id'], 'the new upload is read first')
                listed = index.lookup(*key)
                self.assertEqual((listed.source, listed.paths),
                                 (f"scan:{second['import_id']}", set(_classes(key))))
        # ALPHA was created by the first run and is still read through the second: the 'reported it' path.
        self.assertEqual(self._finding(ALPHA).test_id, first['test_id'])
        # BETA was reported by the first run only, and the second closed it: it reads no scan list at all.
        beta = self._finding(BETA)
        self.assertFalse(beta.active)
        self.assertIsNone(scs.scan_index_for(self._local_ctx(), beta))

    def test_an_artifact_the_new_file_leaves_out_has_no_older_list(self):
        """The earlier runs' lists are replaced whole, not artifact by artifact: a finding the new upload reported whose
        artifact its file does not list reads no scan list for it. The check then asks the other sources, as it would
        had no upload ever carried the artifact (the collector sends what it found; see the report's questions)."""
        self._upload(_index(ALPHA, BETA), keys=(ALPHA, BETA))
        second = self._upload(_index(ALPHA), keys=(ALPHA, BETA))
        self.assertEqual(self._lists(), self._held_by((second, self._pairs(ALPHA))))
        index = scs.scan_index_for(self._local_ctx(), self._finding(BETA))
        self.assertEqual(index.test_ids, [second['test_id']])
        self.assertIsNone(index.lookup(*BETA))
        self.assertEqual(index.lookup(*ALPHA).source, f"scan:{second['import_id']}")

    def test_a_finding_keeps_its_content_answer(self):
        from models.native import NativeFindingAdvisoryVerdict, NativePackageVersions
        first = self._upload(_index(EMBED, CATALINA))
        finding = self._finding(EMBED)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        verdict = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', cve=finding.cve, verdict='undecided',
            advisory_ids=['GHSA-test'], advisory_data_as_of=now, advisory_packages=[
                {'ecosystem': 'Maven', 'canonical_ecosystem': 'maven', 'name': CATALINA[1],
                 'vulnerable_version_range': '< 10.1.34', 'first_patched_version': None}])
        self.db.session.add_all([verdict, NativePackageVersions(
            ecosystem='maven', package=CATALINA[1], versions=_versions(*CATALINA[:2]), source='feed:2026-10-01',
            updated_at=now)])
        self.db.session.commit()

        def answer():
            with mock.patch.dict(acs._FETCHERS, REFUSE_FETCH), mock.patch.dict(acs._VERSION_LISTERS, REFUSE_FETCH):
                result, [pair] = acs.check_finding(self._local_ctx(), self._finding(EMBED), verdict)
            return result, pair

        result, pair = answer()
        self.assertEqual((result, pair['outcome'], pair['finding_source']),
                         (acs.CARRIES_CODE, acs.BUNDLED, f"scan:{first['import_id']}"))
        # The next run reports the finding and replaces the lists: the same answer, now from its own upload.
        second = self._upload(_index(EMBED, CATALINA))
        self.assertNotIn(first['test_id'], self._lists())
        again, pair_again = answer()
        self.assertEqual((again, pair_again['outcome'], pair_again['shared']), (result, pair['outcome'], pair['shared']))
        source = f"scan:{second['import_id']}"
        self.assertEqual((pair_again['finding_source'], pair_again['advisory_source']), (source, source))
        # A run that no longer reports it closes it and replaces the lists again: reported only by older runs, the
        # finding reads none, and nothing local answers for it.
        self._upload(_index(ALPHA), keys=(ALPHA,))
        self.assertFalse(self._finding(EMBED).active)
        after, pair_after = answer()
        self.assertEqual((after, pair_after['outcome'], pair_after['missing'], pair_after['reason']),
                         (acs.UNDECIDED, acs.UNAVAILABLE, 'finding', 'no_index'))

    # -- the transaction and the delete ----------------------------------------------------------------------------

    def test_a_failed_import_leaves_the_old_lists(self):
        """The replacement is part of the import's transaction: the delete runs, the import fails after it, and the
        earlier run's rows are all still there."""
        from models.native import NativeScanArtifactContent, NativeTest
        from services.import_service import ImportService
        from services.project_policy_service import ProjectExclusionVerdict, ProjectPolicyService
        excluded = ProjectExclusionVerdict(is_excluded=True, reason_code='portfolio_excluded',
                                           reason_detail='excluded while the import ran',
                                           canonical_project_name='contoso-engine', effective_portfolio_name='contoso')
        failures = {
            'the commit fails': (mock.patch.object(ImportService, '_commit_import_with_audit',
                                                   side_effect=RuntimeError('commit refused')), 500),
            'the Project is excluded while the import runs': (mock.patch.object(
                ProjectPolicyService, 'lock_and_evaluate_project', return_value=excluded), 403),
        }
        for number, (name, (failure, status)) in enumerate(failures.items()):
            with self.subTest(name):
                stream = {'service': f'engine-{number}'}
                earlier = self._upload(_index(EMBED, CATALINA), **stream)
                self.db.session.expire_all()
                rows = {row.id for row in self.db.session.query(NativeScanArtifactContent)
                        .filter_by(test_id=earlier['test_id'])}
                tests = self.db.session.query(NativeTest).count()
                with _StatementLog(self.db.engine) as log, failure:
                    self._upload(_index(EMBED, CATALINA), expect=status, **stream)
                self.assertTrue(log.deletes, 'the replacement ran before the import failed')
                self.db.session.expire_all()
                self.assertEqual({row.id for row in self.db.session.query(NativeScanArtifactContent)
                                  .filter_by(test_id=earlier['test_id'])}, rows)
                self.assertEqual(self.db.session.query(NativeTest).count(), tests, 'nothing of the import is kept')

    def test_the_delete_is_bounded_and_reads_the_test_id_index(self):
        first = self._upload(_index(ALPHA, BETA, GAMMA), keys=(ALPHA, BETA, GAMMA), build=1)
        second = self._upload(_index(ALPHA, BETA, GAMMA), keys=(ALPHA, BETA, GAMMA), build=2,
                              close_old_findings='false')
        with mock.patch.object(scs, 'REPLACE_BATCH_ROWS', 2), mock.patch.object(scs, 'REPLACE_MAX_ROWS', 5), \
                _StatementLog(self.db.engine) as log:
            third = self._upload(_index(ALPHA), keys=(ALPHA, BETA, GAMMA), build=3)
        # Five rows at most, two a statement, the oldest run first: all three of the first run's (two, then one), then
        # two of the second's.
        held = self._lists()
        self.assertNotIn(first['test_id'], held)
        self.assertEqual(len(held[second['test_id']]), 1)
        self.assertEqual(held[third['test_id']], self._pairs(ALPHA))
        self.assertEqual(len(log.deletes), 3)
        # The rest goes with the stream's next upload that replaces.
        fourth = self._upload(_index(ALPHA), keys=(ALPHA, BETA, GAMMA), build=4)
        self.assertEqual(self._lists(), self._held_by((fourth, self._pairs(ALPHA))))
        # Each statement finds its rows through the unique key, whose leading column is test_id.
        connection = self.db.session.connection()
        connection.exec_driver_sql('SET LOCAL enable_seqscan = off')
        for statement, parameters in log.deletes:
            with self.subTest(parameters=parameters):
                self.assertIn('LIMIT', statement)
                plan = '\n'.join(row[0] for row in connection.exec_driver_sql(f'EXPLAIN {statement}', parameters))
                self.assertRegex(plan, r'(Index (Only )?Scan using|Bitmap Index Scan on) uq_scan_artifact_content')
                self.assertRegex(plan, r'Index Cond: \(test_id = ')
        self.db.session.rollback()


if __name__ == '__main__':
    unittest.main()
