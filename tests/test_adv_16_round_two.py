"""ADV-16 round two — the review fixes to the advisory content check (items 2 to 5 and 7).

Plan: internal plan ADV-16, "Review bulgulari ve ikinci tur". Item 1 is in
`test_adv_16_aggregate_coordinates.py`, items 8 and 9 in `test_adv_16_evidence_view.py`. Nothing here uses the network:
`http_get`, `http_exists`, the fetchers and the version listers are mocked.
"""
import io
import os
import sys
import unittest
import zipfile
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs


def _jar(names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as jar:
        for name in names:
            jar.writestr(name, b'')
    return buffer.getvalue()


class _DbCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        from models.native import NativeArtifactContentIndex
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        self.addCleanup(db.session.rollback)
        self.db = db
        db.session.query(NativeArtifactContentIndex).delete()
        db.session.commit()

    def _index(self, artifact, version, status='ok', paths=None, source='public', error=None, days_old=1):
        from models.native import NativeArtifactContentIndex
        row = NativeArtifactContentIndex(
            ecosystem='maven', artifact=artifact, version=version, status=status, source=source, error=error,
            entry_count=len(paths) if paths is not None else None,
            paths_gz=acs.pack_paths(paths) if paths is not None else None,
            fetched_at=acs._now() - timedelta(days=days_old))
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _row(self, artifact):
        from models.native import NativeArtifactContentIndex
        return self.db.session.query(NativeArtifactContentIndex).filter_by(artifact=artifact).one()


# ---------------------------------------------------------------------------
# Item 2: the finding-side guard covers native libraries; old empty rows are read once more
# ---------------------------------------------------------------------------

NETTY_EPOLL = ['META-INF/MANIFEST.MF',
               'META-INF/native/libnetty_transport_native_epoll_x86_64.so']


class NativeLibraryTestCase(unittest.TestCase):

    def _fetch(self, names):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        with mock.patch.object(acs, 'http_get', return_value=('ok', _jar(names))):
            return acs.fetch_maven_paths(ctx, 'io.netty:netty-transport-native-epoll', '4.1.100.Final')

    def test_native_libraries_are_resources(self):
        for name in ('META-INF/native/libnetty_transport_native_epoll_x86_64.so',
                     'META-INF/native/libnetty_transport_native_kqueue_aarch_64.jnilib',
                     'META-INF/native/libfoo.dylib', 'win/foo.DLL', 'lib/libbar.so.1'):
            with self.subTest(name):
                status, paths, _source, error = self._fetch(['META-INF/MANIFEST.MF', name])
                self.assertEqual((status, paths), (acs.RESOURCES, None))
                self.assertIn('native libraries', error)

    def test_a_name_that_only_contains_so_is_not_a_library(self):
        self.assertEqual(self._fetch(['META-INF/MANIFEST.MF', 'docs/so.txt', 'a.solution'])[:2], ('ok', set()))


class EmptyOkRowReadOnceMoreTestCase(_DbCase):

    def _paths(self, artifact, version, routes):
        calls = []

        def get(url, *, target=None, max_bytes, accept=None):
            calls.append(url)
            for suffix, answer in routes.items():
                if url.endswith(suffix):
                    return answer
            return 'not_found', None
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)
        with mock.patch.object(acs, 'http_get', get), mock.patch.object(acs, 'http_exists', return_value=False):
            paths = acs.artifact_paths(ctx, 'maven', artifact, version)
        return paths, ctx, calls

    def test_a_netty_native_jar_indexed_as_empty_becomes_resources(self):
        artifact = 'io.netty:netty-transport-native-epoll'
        self._index(artifact, '4.1.100.Final', paths=set())
        paths, ctx, calls = self._paths(artifact, '4.1.100.Final',
                                        {'4.1.100.Final.jar': ('ok', _jar(NETTY_EPOLL))})
        self.assertIsNone(paths)
        self.assertEqual(len(calls), 1)
        self.assertEqual(ctx.statuses[('maven', artifact, '4.1.100.Final')], acs.RESOURCES)
        self.assertEqual(self._row(artifact).status, acs.RESOURCES)

    def test_a_starter_read_again_keeps_its_empty_list_and_is_not_read_a_third_time(self):
        artifact = 'org.springframework.boot:spring-boot-starter-web'
        self._index(artifact, '3.3.0', paths=set())
        routes = {'3.3.0.jar': ('ok', _jar(['META-INF/MANIFEST.MF']))}
        paths, _ctx, calls = self._paths(artifact, '3.3.0', routes)
        self.assertEqual((paths, len(calls)), (set(), 1))
        row = self._row(artifact)
        self.assertEqual((row.status, row.entry_count, row.error), ('ok', 0, acs.RESOURCES_CHECKED_NOTE))
        paths, _ctx, calls = self._paths(artifact, '3.3.0', routes)
        self.assertEqual((paths, calls), (set(), []))

    def test_a_new_empty_row_carries_the_note_at_once(self):
        artifact = 'org.jetbrains.kotlin:kotlin-stdlib-common'
        paths, _ctx, calls = self._paths(artifact, '2.2.21', {'2.2.21.jar': ('ok', _jar(['META-INF/MANIFEST.MF']))})
        self.assertEqual((paths, len(calls)), (set(), 1))
        self.assertEqual(self._row(artifact).error, acs.RESOURCES_CHECKED_NOTE)

    def test_a_feed_row_that_said_no_resources_is_not_read_again(self):
        # Round three: only `"resources": false` exempts a feed's empty list; one without it is read once more
        # (`test_adv_16_round_three.FeedEmptyListTestCase`).
        artifact = 'org.apache.hadoop:hadoop-client'
        self._index(artifact, '3.3.6', paths=set(), source='feed:2026-10-01', error=acs.FEED_NO_RESOURCES_NOTE)
        paths, _ctx, calls = self._paths(artifact, '3.3.6', {})
        self.assertEqual((paths, calls), (set(), []))

    def test_a_row_with_classes_is_not_read_again(self):
        artifact = 'org.example:lib'
        self._index(artifact, '1.0', paths={'a/B.class'})
        paths, _ctx, calls = self._paths(artifact, '1.0', {})
        self.assertEqual((paths, calls), ({'a/B.class'}, []))

    def test_without_a_route_the_row_stays_as_it_is(self):
        artifact = 'org.springframework.boot:spring-boot-starter'
        self._index(artifact, '3.3.0', paths=set())
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
        with mock.patch.object(acs, 'http_get', side_effect=AssertionError('no download without a route')):
            self.assertEqual(acs.artifact_paths(ctx, 'maven', artifact, '3.3.0'), set())


# ---------------------------------------------------------------------------
# Item 3: the feed loader keeps every permanent row
# ---------------------------------------------------------------------------

def _package(paths_records):
    import gzip
    import json
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        archive.writestr('content-index/manifest.json', json.dumps({'snapshot': '2026-10-02'}))
        archive.writestr('content-index/paths/maven.jsonl.gz',
                         gzip.compress(''.join(json.dumps(r) + '\n' for r in paths_records).encode()))
    buffer.seek(0)
    return buffer


class FeedKeepsPermanentRowsTestCase(_DbCase):

    def _load(self, records):
        from services.content_index_package_service import ingest_content_index
        return ingest_content_index(self.db.session, _package(records))

    def test_an_empty_list_agrees_with_aggregate_and_resources(self):
        self._index('org.apache.tomcat:tomcat', '10.1.53', status='aggregate',
                    error='jar 404; pom packaging=pom; pom=distribution; archive=zip')
        self._index('io.netty:netty-transport-native-epoll', '4.1.100.Final', status='resources',
                    error='no .class entries; web resources, scripts or native libraries')
        stats = self._load([{'package': 'org.apache.tomcat:tomcat', 'version': '10.1.53', 'paths': []},
                            {'package': 'io.netty:netty-transport-native-epoll', 'version': '4.1.100.Final',
                             'paths': []}])
        self.assertEqual((stats['paths_unchanged'], stats['paths_conflict'], stats['paths_added'],
                          stats['paths_replaced']), (2, 0, 0, 0))
        self.db.session.expire_all()
        self.assertEqual(self._row('org.apache.tomcat:tomcat').status, 'aggregate')
        netty = self._row('io.netty:netty-transport-native-epoll')
        self.assertEqual((netty.status, netty.source, netty.paths_gz), ('resources', 'public', None))

    def test_a_list_with_classes_is_a_conflict_and_writes_nothing(self):
        self._index('org.apache.tomcat:tomcat', '10.1.53', status='aggregate',
                    error='jar 404; pom packaging=pom; pom=distribution; archive=zip')
        self._index('org.webjars:swagger-ui', '5.0.0', status='resources', error='no .class entries')
        stats = self._load([{'package': 'org.apache.tomcat:tomcat', 'version': '10.1.53',
                             'paths': ['org/apache/catalina/A.class']},
                            {'package': 'org.webjars:swagger-ui', 'version': '5.0.0', 'paths': ['x/Y.class']}])
        self.assertEqual((stats['paths_conflict'], stats['paths_unchanged'], stats['paths_replaced']), (2, 0, 0))
        self.db.session.expire_all()
        for artifact, status in (('org.apache.tomcat:tomcat', 'aggregate'), ('org.webjars:swagger-ui', 'resources')):
            row = self._row(artifact)
            self.assertEqual((row.status, row.source, row.paths_gz, row.entry_count), (status, 'public', None, None))

    def test_ok_and_failed_rows_as_before(self):
        self._index('org.example:a', '1.0', paths={'a/A.class'})
        self._index('org.example:b', '1.0', status='not_found', error='jar 404; pom packaging=jar')
        stats = self._load([{'package': 'org.example:a', 'version': '1.0', 'paths': ['a/A.class']},
                            {'package': 'org.example:b', 'version': '1.0', 'paths': ['b/B.class']}])
        self.assertEqual((stats['paths_unchanged'], stats['paths_replaced']), (1, 1))


# ---------------------------------------------------------------------------
# Item 4: a stored resources row conflicts with an uploaded list with code (K3)
# ---------------------------------------------------------------------------

class _Scan:
    def __init__(self, lists):
        self.lists = lists

    def lookup(self, ecosystem, package, version):
        paths = self.lists.get((ecosystem, package, version))
        return None if paths is None else SimpleNamespace(paths=paths, source='scan:42')


class StoredResourcesConflictTestCase(_DbCase):

    def _side(self, key, uploaded, *, warm=False):
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
        if warm:
            acs.artifact_paths(ctx, *key)       # the row is already in the run's caches
        with mock.patch.object(acs, 'http_get', side_effect=AssertionError('the conflict check never downloads')):
            return acs._side_paths(ctx, _Scan({key: uploaded}), key)

    def test_a_resources_row_conflicts_with_an_uploaded_list_with_classes(self):
        key = ('maven', 'org.webjars:swagger-ui', '5.0.0')
        self._index(key[1], key[2], status='resources', error='no .class entries; web resources')
        for warm in (False, True):
            with self.subTest(warm=warm):
                paths, source, notes = self._side(key, {'org/x/Y.class'}, warm=warm)
                self.assertEqual((paths, source), (None, None))
                self.assertEqual((notes['reason'], notes['conflict'], notes['index_source']),
                                 ('conflict', 'scan_vs_public', 'public'))

    def test_an_aggregate_row_conflicts_too(self):
        key = ('maven', 'org.apache.tomcat:tomcat', '10.1.53')
        self._index(key[1], key[2], status='aggregate',
                    error='jar 404; pom packaging=pom; pom=distribution; archive=zip')
        paths, _source, notes = self._side(key, {'org/apache/catalina/A.class'})
        self.assertIsNone(paths)
        self.assertEqual(notes['reason'], 'conflict')

    def test_the_conflict_reaches_the_pair_as_unavailable(self):
        key = ('maven', 'org.webjars:swagger-ui', '5.0.0')
        self._index(key[1], key[2], status='resources', error='no .class entries; web resources')
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
        result = acs.check_pair(ctx, 'maven', key[1], key[2], 'org.example:ui', ['< 2.0'],
                                scan=_Scan({key: {'org/x/Y.class'}}))
        self.assertEqual((result['outcome'], result['missing'], result['reason']),
                         (acs.UNAVAILABLE, 'finding', 'conflict'))

    def test_an_ok_row_with_the_same_list_still_agrees(self):
        key = ('maven', 'org.example:lib', '1.0')
        self._index(key[1], key[2], paths={'a/B.class'})
        paths, source, notes = self._side(key, {'a/B.class'})
        self.assertEqual((paths, source, notes), ({'a/B.class'}, 'scan:42', {}))


# ---------------------------------------------------------------------------
# Item 5: a name verdict that leaves CHECKED_VERDICTS takes its content result with it
# ---------------------------------------------------------------------------

from tests.test_adv_13_auto_dismiss import _DbCase as _Adv13Case  # noqa: E402


class VerdictLeftTestCase(_Adv13Case):

    def _record(self, finding):
        with mock.patch.object(acs, 'content_check_enabled', return_value=True):
            return acs.record_content_results(self.db.session, [finding.id],
                                              ctx=acs.ContentContext(session=self.db.session, catalog=None))

    def _note(self, verdict_name):
        return [{'outcome': acs.UNSUPPORTED, 'reason': acs.VERDICT_LEFT_REASON, 'verdict': verdict_name}]

    def test_an_absent_row_whose_verdict_is_now_match_is_not_closed(self):
        finding = self._finding()
        verdict = self._absent(finding)
        verdict.verdict = 'match'
        self.db.session.commit()
        self.assertEqual(acs.dismissal_blocker(self.db.session, finding, verdict), acs.BLOCK_VERDICT_NOT_CHECKED)
        stats = acs.apply_content_dismissals(self.db.session, [finding.id])
        self.assertEqual((stats['dismissed'], stats['blocked']), (0, {acs.BLOCK_VERDICT_NOT_CHECKED: 1}))

    def test_a_closure_is_reopened_once_the_verdict_moves_to_match(self):
        from models.dashboard import AuditLog
        finding = self._finding()
        verdict = self._absent(finding)
        acs.apply_content_dismissals(self.db.session, [finding.id])
        finding, verdict = self._reload(finding, verdict)
        self.assertTrue(finding.false_p)
        verdict.verdict = 'match'           # the verdict sweep re-decided the name
        self.db.session.commit()

        with mock.patch.object(acs, 'check_finding', side_effect=AssertionError('no content check for a match')):
            stats = self._record(finding)
        self.assertEqual(stats.get('verdict_left'), 1)
        finding, verdict = self._reload(finding, verdict)
        self.assertEqual((verdict.content_result, verdict.content_evidence), (acs.UNDECIDED, self._note('match')))

        self.assertEqual(acs.apply_content_reopens(self.db.session, [finding.id])['reopened'], 1)
        finding, verdict = self._reload(finding, verdict)
        self.assertFalse(finding.false_p)
        self.assertTrue(finding.active)
        self.assertEqual(verdict.auto_action, acs.AUTO_REOPENED)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='advisory_content_auto_reopened',
                                                                   target_id=str(finding.id)).count(), 1)

        with mock.patch.object(acs, 'check_finding', side_effect=AssertionError('no content check for a match')):
            again = self._record(finding)
        self.assertEqual((again.get('verdict_left'), again['skipped_unchanged']), (None, 1), 'once, not every run')

    def test_it_does_not_wait_for_the_check_to_be_switched_on(self):
        finding = self._finding()
        verdict = self._absent(finding)
        acs.apply_content_dismissals(self.db.session, [finding.id])
        finding, verdict = self._reload(finding, verdict)
        verdict.verdict = 'match'
        self.db.session.commit()
        with mock.patch.object(acs, 'content_check_enabled', return_value=False), \
                mock.patch.dict(acs._FETCHERS, {'maven': mock.Mock(side_effect=AssertionError('fetched'))}):
            stats = acs.run_content_check(self.db.session, [finding.id])
        self.assertTrue(stats['check'].get('disabled'))
        self.assertEqual((stats['check'].get('verdict_left'), stats['reopen']['reopened']), (1, 1))
        finding, _verdict = self._reload(finding, verdict)
        self.assertFalse(finding.false_p)

    def test_an_open_finding_is_set_undecided_too(self):
        finding = self._finding()
        verdict = self._absent(finding)
        verdict.verdict = 'unknown_package'
        self.db.session.commit()
        self._record(finding)
        _finding, verdict = self._reload(finding, verdict)
        self.assertEqual((verdict.content_result, verdict.content_evidence),
                         (acs.UNDECIDED, self._note('unknown_package')))

    def test_a_verdict_that_comes_back_is_checked_again(self):
        finding = self._finding()
        verdict = self._absent(finding)
        verdict.verdict = 'match'
        self.db.session.commit()
        self._record(finding)
        verdict.verdict = 'mismatch'
        self.db.session.commit()
        evidence = [{'advisory_package': 'io.netty:netty-resolver-dns', 'outcome': acs.DISJOINT}]
        with mock.patch.object(acs, 'check_finding', return_value=(acs.ABSENT, evidence)) as check:
            stats = self._record(finding)
        self.assertEqual((stats['checked'], check.call_count), (1, 1))
        _finding, verdict = self._reload(finding, verdict)
        self.assertEqual(verdict.content_result, acs.ABSENT)
        self.assertEqual(verdict.content_advisory_fingerprint, acs.advisory_fingerprint(verdict))

    def test_a_checked_verdict_is_untouched(self):
        finding = self._finding()
        verdict = self._absent(finding)
        verdict.content_advisory_fingerprint = acs.advisory_fingerprint(verdict)
        self.db.session.commit()
        stats = self._record(finding)
        self.assertEqual((stats.get('verdict_left'), stats['skipped_unchanged']), (None, 1))
        _finding, verdict = self._reload(finding, verdict)
        self.assertEqual(verdict.content_result, acs.ABSENT)


if __name__ == '__main__':
    unittest.main()
