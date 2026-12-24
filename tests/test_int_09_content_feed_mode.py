"""INT-09 part 4: while the intel feed is on, the package content check and the CPE check download nothing public.

User decision 2026-10-09: an install on the intel feed contacts no data source other than our feed. The public artifact
downloads of the content check and of the CPE check's releases (`advisory_content_service.http_get`/`http_exists`) are
closed whatever `ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED` holds; the checks read the local content index, the feed's tables
and the customer's own registry profiles. A package none of them has stays undecided with the reason `no_index`.

Checked here:
- feed on and the public switch on: no request leaves (the HTTP layer fails the test when called) and the reason is
  recorded; the CPE check's release store reads nothing and the readiness card says `none`;
- the request gate itself (`http_get`/`http_exists` without a registry profile) refuses while the feed is on;
- feed off: the download works as before; the switch off: nothing in either mode;
- a registry profile still works in feed mode;
- Connected features' `package_content` row and the readiness card ask the same function the request is gated by;
- the content index's optional `pom_kind` on a `paths/maven` line: read from a new index, absent from an old one.
"""
import io
import os
import zipfile
from datetime import datetime, timedelta, timezone
from unittest import mock

from services.integrations import netcheck
from tests.test_adv_13_content_check import _DbCase, _Response, acs
from tests.test_adv_15_content_index_package import _package

PUBLIC = 'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'
CHECK = 'ADV_CONTENT_CHECK_ENABLED'
CPE = 'CPE_CHECK_ENABLED'
FEED_KEYS = ('INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY', 'INTEL_FEED_ENABLED')
CATALINA = ('maven', 'org.apache.tomcat:tomcat-catalina', '10.1.16')
TOMCAT = 'org.apache.tomcat:tomcat'

REAL_FETCHERS = {'maven': acs.fetch_maven_paths, 'pypi': acs.fetch_pypi_paths, 'npm': acs.fetch_npm_paths}
REAL_LISTERS = {'maven': acs.maven_versions, 'pypi': acs.pypi_versions, 'npm': acs.npm_versions}


def _jar(*names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as jar:
        for name in names:
            jar.writestr(name, b'')
    return buffer.getvalue()


class _Catalog:
    """A registry catalog with one profile for every Maven package."""

    def __init__(self, base_url):
        from services.package_registry_service import RegistryTarget
        self.target = RegistryTarget(profile_id=1, name='mirror', ecosystem='maven', protocol='maven',
                                     base_url=base_url, headers={}, auth=None, verify_tls=True, timeout=10)

    def resolve(self, ecosystem, package):
        return [self.target] if ecosystem == 'maven' else []


class _FeedCase(_DbCase):

    def setUp(self):
        super().setUp()
        # Every name resolves to a public address, so no test depends on DNS.
        resolver = mock.patch.object(netcheck.socket, 'getaddrinfo',
                                     return_value=[(2, 1, 6, '', ('93.184.216.34', 443))])
        resolver.start()
        self.addCleanup(resolver.stop)
        # `_DbCase` replaces the fetchers with fixtures that never touch the HTTP layer; this file wants the real ones,
        # so that "no request left" means the real code path was asked.
        self.real_fetchers = mock.patch.dict(acs._FETCHERS, REAL_FETCHERS)
        self.real_listers = mock.patch.dict(acs._VERSION_LISTERS, REAL_LISTERS)
        self.real_fetchers.start()
        self.real_listers.start()
        self.settings = self.app.config['SETTINGS_SERVICE']
        from models.native import NativeArtifactContentIndex, NativePackageVersions
        self.db.session.query(NativeArtifactContentIndex).delete()
        self.db.session.query(NativePackageVersions).delete()
        self.db.session.commit()

    def tearDown(self):
        from models import SystemSetting
        for key in (CHECK, CPE, PUBLIC, *FEED_KEYS):
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)
        self.db.session.commit()
        self.real_listers.stop()
        self.real_fetchers.stop()
        super().tearDown()

    def _feed(self, on):
        self.settings.set('INTEL_FEED_URL', 'https://feed.example.com/intel/')
        self.settings.set('INTEL_FEED_LICENCE_KEY', 'sfk_p4-test-key', is_secret=True)
        self.settings.set('INTEL_FEED_ENABLED', 'true' if on else 'false')

    def _no_request(self):
        """The HTTP layer of the checks: any call fails the test."""
        fail = AssertionError('a request went out while the intel feed is on')
        return (mock.patch.object(acs.requests, 'get', side_effect=fail),
                mock.patch.object(acs.requests, 'head', side_effect=fail))

    def _row(self, key):
        from models.native import NativeArtifactContentIndex
        ecosystem, artifact, version = key
        return (self.db.session.query(NativeArtifactContentIndex)
                .filter_by(ecosystem=ecosystem, artifact=artifact, version=version).first())


class FeedModeClosesThePublicDownloadTestCase(_FeedCase):

    def test_feed_on_and_the_switch_on_no_request_leaves_and_the_reason_is_recorded(self):
        self.settings.set(CHECK, 'true')
        self.settings.set(PUBLIC, 'true')
        self._feed(True)
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None                      # no registry profile in this test
        self.assertFalse(ctx.allow_public)
        finding = self._finding('org.apache.tomcat.embed', 'tomcat-embed-core', '10.1.16')
        self._verdict(finding, [('org.apache.tomcat:tomcat-catalina', '< 10.1.34')])
        get, head = self._no_request()
        with get as get_mock, head as head_mock:
            acs.record_content_results(self.db.session, [finding.id], ctx=ctx)
        get_mock.assert_not_called()
        head_mock.assert_not_called()
        from models.native import NativeFindingAdvisoryVerdict
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual(row.content_result, acs.UNDECIDED)
        evidence = row.content_evidence[0]
        self.assertEqual((evidence['outcome'], evidence['reason']), (acs.UNAVAILABLE, 'no_index'))
        self.assertIsNone(self._row(('maven', 'org.apache.tomcat.embed:tomcat-embed-core', '10.1.16')),
                          'a failure row would keep a later index away for RETRY_AFTER')

    def test_the_cpe_checks_release_store_reads_nothing_and_the_readiness_card_says_none(self):
        from services import cpe_artifact_service as cas
        from services.cpe_check_service import _artifact_routes
        self.settings.set(CPE, 'true')
        self.settings.set(PUBLIC, 'true')
        self._feed(True)
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        store = cas.ReleaseStore(self.db.session, ctx, fetch=True)
        get, head = self._no_request()
        with get as get_mock, head as head_mock:
            self.assertIsNone(store.digest('maven', 'org.example:lib', '1.0'))
            self.assertIsNone(store.digest('pypi', 'minio', '7.2.20'))
            self.assertIsNone(store.versions('npm', 'left-pad'))
        get_mock.assert_not_called()
        head_mock.assert_not_called()
        self.assertEqual((store.stats['fetched'], store.stats['unrouted']), (0, 3))
        self.assertEqual(set(_artifact_routes(self.db.session, self.settings).values()), {'none'})
        self._feed(False)
        self.assertEqual(set(_artifact_routes(self.db.session, self.settings).values()), {'public'})

    def test_the_request_gate_refuses_a_public_url_and_lets_a_registry_profile_through(self):
        self.settings.set(PUBLIC, 'true')
        self._feed(True)
        get, head = self._no_request()
        with get as get_mock, head as head_mock:
            # INT-09 review F6: the refusal is a RouteClosed, not an answer a caller could store as a failed read.
            with self.assertRaises(acs.RouteClosed):
                acs.http_get('https://repo1.maven.org/maven2/a/b/1/b-1.jar', max_bytes=10)
            with self.assertRaises(acs.RouteClosed):
                acs.http_exists('https://repo1.maven.org/maven2/a/b/1/b-1.zip')
        get_mock.assert_not_called()
        head_mock.assert_not_called()
        target = mock.Mock(headers={}, auth=None, verify_tls=True, timeout=5, base_url='https://nexus.example.test/')
        with mock.patch.object(acs.requests, 'get', return_value=_Response(200, b'abc')) as served, \
                mock.patch.object(acs.requests, 'head', return_value=mock.MagicMock(status_code=200)) as headed:
            self.assertEqual(acs.http_get('https://nexus.example.test/a.jar', target=target, max_bytes=10),
                             ('ok', b'abc'))
            self.assertTrue(acs.http_exists('https://nexus.example.test/a.zip', target=target))
        served.assert_called_once()
        headed.assert_called_once()

    def test_a_hand_made_context_that_allows_the_public_route_still_sends_nothing(self):
        self._feed(True)
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)
        get, head = self._no_request()
        with get as get_mock, head as head_mock:
            self.assertIsNone(acs.artifact_paths(ctx, *CATALINA))
            self.assertIsNone(acs.available_versions(ctx, 'maven', CATALINA[1]))
        get_mock.assert_not_called()
        head_mock.assert_not_called()

    def test_a_registry_profile_still_works_in_feed_mode(self):
        self.settings.set(CHECK, 'true')
        self.settings.set(PUBLIC, 'true')
        self._feed(True)
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = _Catalog('https://nexus.example.test/maven2/')
        self.assertFalse(ctx.allow_public)
        self.assertTrue(ctx.may_fetch('maven', CATALINA[1]))
        jar = _jar('org/apache/catalina/Server.class')
        with mock.patch.object(acs.requests, 'get', return_value=_Response(200, jar)) as served:
            paths = acs.artifact_paths(ctx, *CATALINA)
        self.assertEqual(paths, {'org/apache/catalina/Server.class'})
        self.assertTrue(served.call_args.args[0].startswith('https://nexus.example.test/maven2/'))
        self.assertEqual(self._row(CATALINA).source, 'mirror')
        self.assertFalse(ctx.may_fetch('pypi', 'minio'), 'no profile for PyPI: no public route either')

    def test_with_the_feed_off_the_public_download_works_as_before(self):
        self.settings.set(CHECK, 'true')
        self.settings.set(PUBLIC, 'true')
        self._feed(False)
        self.assertTrue(acs.public_download_enabled(self.settings))
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        self.assertTrue(ctx.allow_public)
        jar = _jar('org/apache/catalina/Server.class')
        with mock.patch.object(acs.requests, 'get', return_value=_Response(200, jar)) as served:
            self.assertEqual(acs.artifact_paths(ctx, *CATALINA), {'org/apache/catalina/Server.class'})
        self.assertTrue(served.call_args.args[0].startswith(acs.PUBLIC_MAVEN))
        self.assertEqual(self._row(CATALINA).source, 'public')
        with mock.patch.object(acs.requests, 'head', return_value=mock.MagicMock(status_code=404)) as headed:
            self.assertIs(acs.http_exists('https://repo1.maven.org/maven2/a/b/1/b-1.zip'), False)
        headed.assert_called_once()

    def test_with_the_switch_off_nothing_is_public_in_either_mode(self):
        self.settings.set(PUBLIC, 'false')
        for feed in (False, True):
            with self.subTest(feed=feed):
                self._feed(feed)
                self.assertFalse(acs.public_download_enabled(self.settings))
                self.assertFalse(acs.ContentContext.build(self.db.session, self.settings).allow_public)

    def test_the_connected_features_row_asks_the_function_the_request_is_gated_by(self):
        from services.outbound_registry import evaluate
        self.settings.set(CHECK, 'true')
        self.settings.set(PUBLIC, 'true')

        def row():
            return {r['key']: r for r in evaluate(self.settings)}['package_content']

        self._feed(False)
        self.assertEqual((row()['state'], acs.public_download_enabled(self.settings)), ('on', True))
        self._feed(True)
        self.assertEqual((row()['state'], acs.public_download_enabled(self.settings)), ('off', False))
        self.assertIn('Off while the intel feed is on', str(row()['purpose']))
        self.settings.set(CHECK, 'false')
        self.settings.set(CPE, 'true')
        self.assertEqual(row()['state'], 'off')
        self._feed(False)
        self.assertEqual(row()['state'], 'on', 'the CPE check alone also uses the public download')


class PomKindTestCase(_FeedCase):
    """The content index's optional `pom_kind` on a `paths/maven` line (INT-09 part 4)."""

    def _load(self, lines, **kwargs):
        from services.content_index_package_service import ingest_content_index
        return ingest_content_index(self.db.session, _package({}, {'maven': lines}), **kwargs)

    def _local(self):
        return acs.ContentContext(session=self.db.session, catalog=None)

    def _pair(self, advisory_lines, *, kind_field=True):
        """check_pair for a finding artifact with code against the advisory coordinate `TOMCAT` at 10.1.53."""
        versions = {'maven': [{'package': TOMCAT, 'versions': ['10.1.53'], 'as_of': '2026-10-09T00:00:00Z'}]}
        from services.content_index_package_service import ingest_content_index
        ingest_content_index(self.db.session, _package(versions, {'maven': [
            {'package': 'org.example:app', 'version': '1.0', 'paths': ['a/B.class']}, *advisory_lines]}))
        return acs.check_pair(self._local(), 'maven', 'org.example:app', '1.0', TOMCAT, ['< 10.1.54'])

    def test_a_new_index_distribution_is_aggregate_and_a_parent_names_its_kind(self):
        evidence = self._pair([{'package': TOMCAT, 'version': '10.1.53', 'paths': [], 'pom_kind': 'distribution'}])
        self.assertEqual(evidence['outcome'], acs.AGGREGATE)
        row = self._row(('maven', TOMCAT, '10.1.53'))
        self.assertEqual((row.status, row.source.startswith('feed:'), acs.recorded_pom_kind(row.error)),
                         ('aggregate', True, 'distribution'))
        self.assertFalse(acs._read_once_more(row), 'a row with its kind is not read again')

        self.db.session.delete(row)
        self.db.session.commit()
        evidence = self._pair([{'package': TOMCAT, 'version': '10.1.53', 'paths': [], 'pom_kind': 'parent'}])
        self.assertEqual((evidence['outcome'], evidence['pom_kind']), (acs.UNAVAILABLE, 'parent'))
        row = self._row(('maven', TOMCAT, '10.1.53'))
        self.assertEqual((row.status, acs.recorded_pom_kind(row.error)), ('not_found', 'parent'))
        self.assertFalse(acs._read_once_more(row))

    def test_an_old_index_without_the_field_is_read_as_before(self):
        evidence = self._pair([{'package': TOMCAT, 'version': '10.1.53', 'paths': []}])
        self.assertEqual(evidence['outcome'], acs.UNAVAILABLE)
        self.assertNotIn('pom_kind', evidence)
        self.assertEqual(evidence['advisory_holds'], acs.NO_CLASS_UNCHECKED)
        row = self._row(('maven', TOMCAT, '10.1.53'))
        self.assertEqual((row.status, row.entry_count), ('ok', 0))
        self.assertIsNone(acs.recorded_pom_kind(row.error))
        # ...and the same line with `resources` keeps the ADV-16 meaning.
        self.db.session.delete(row)
        self.db.session.commit()
        evidence = self._pair([{'package': TOMCAT, 'version': '10.1.53', 'paths': [], 'resources': True}])
        self.assertEqual((evidence['outcome'], evidence['advisory_holds']), (acs.UNAVAILABLE, acs.RESOURCES))

    def test_the_field_is_ignored_next_to_paths_and_for_other_ecosystems_and_bad_values_reject_the_line(self):
        stats = self._load([
            {'package': 'g:with-paths', 'version': '1', 'paths': ['a/B.class'], 'pom_kind': 'parent'},
            {'package': 'g:bad-value', 'version': '1', 'paths': [], 'pom_kind': 'weird'},
            {'package': 'g:not-a-string', 'version': '1', 'paths': [], 'pom_kind': ['parent']},
            {'package': 'g:both', 'version': '1', 'paths': [], 'pom_kind': 'bom', 'resources': False},
        ])
        self.assertEqual((stats['paths_added'], stats['rejected']), (1, 3))
        self.assertTrue(any('pom_kind is not a POM kind' in r for r in stats['rejections']))
        self.assertTrue(any('pom_kind and resources together' in r for r in stats['rejections']))
        row = self._row(('maven', 'g:with-paths', '1'))
        self.assertEqual((row.status, row.entry_count), ('ok', 1))
        from services.content_index_package_service import ingest_content_index
        stats = ingest_content_index(self.db.session, _package({}, {'pypi': [
            {'package': 'minio', 'version': '1', 'paths': [], 'pom_kind': 'parent'}]}))
        self.assertEqual((stats['paths_added'], stats['rejected']), (1, 0))
        self.assertEqual(self._row(('pypi', 'minio', '1')).status, 'ok')

    def test_a_line_never_replaces_a_row_the_application_read_from_a_jar(self):
        from models.native import NativeArtifactContentIndex
        for artifact, status, error, count in (('g:read-jar', 'ok', acs.RESOURCES_CHECKED_NOTE, 0),
                                               ('g:resources', 'resources', 'x', None)):
            self.db.session.add(NativeArtifactContentIndex(
                ecosystem='maven', artifact=artifact, version='1', status=status, source='public', error=error,
                entry_count=count, paths_gz=acs.pack_paths(set()) if status == 'ok' else None))
        self.db.session.commit()
        stats = self._load([{'package': 'g:read-jar', 'version': '1', 'paths': [], 'pom_kind': 'distribution'},
                            {'package': 'g:resources', 'version': '1', 'paths': [], 'pom_kind': 'parent'}])
        self.assertEqual((stats['paths_conflict'], stats['paths_added'], stats['paths_replaced']), (2, 0, 0))
        self.assertEqual(self._row(('maven', 'g:read-jar', '1')).source, 'public')

    def test_an_aggregate_row_from_the_first_rule_gets_its_kind_and_a_matching_one_is_unchanged(self):
        from models.native import NativeArtifactContentIndex
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact='g:old-rule', version='1', status='aggregate', source='public',
            error='jar 404; pom packaging=pom'))
        self.db.session.commit()
        stats = self._load([{'package': 'g:old-rule', 'version': '1', 'paths': [], 'pom_kind': 'parent'}])
        self.assertEqual((stats['paths_replaced'], stats['paths_conflict']), (1, 0))
        row = self._row(('maven', 'g:old-rule', '1'))
        self.assertEqual((row.status, acs.recorded_pom_kind(row.error)), ('not_found', 'parent'))
        stats = self._load([{'package': TOMCAT, 'version': '1', 'paths': [], 'pom_kind': 'distribution'}])
        self.assertEqual(stats['paths_added'], 1)
        stats = self._load([{'package': TOMCAT, 'version': '1', 'paths': [], 'pom_kind': 'distribution'}])
        self.assertEqual((stats['paths_unchanged'], stats['paths_conflict']), (1, 0))
        stats = self._load([{'package': TOMCAT, 'version': '1', 'paths': [], 'pom_kind': 'other'}])
        self.assertEqual(stats['paths_conflict'], 1, 'the stored kind is kept')
        self.assertEqual(self._row(('maven', TOMCAT, '1')).status, 'aggregate')

    def test_a_kind_from_the_feed_survives_retry_after_in_feed_mode(self):
        """With the feed on there is no route to read a stale `not_found` row again by; its kind must not turn into
        `no_index` after seven days."""
        self.settings.set(PUBLIC, 'true')
        self._feed(True)
        self._load([{'package': 'g:parent', 'version': '1', 'paths': [], 'pom_kind': 'parent'}])
        row = self._row(('maven', 'g:parent', '1'))
        row.fetched_at = datetime.now(timezone.utc).replace(tzinfo=None) - acs.RETRY_AFTER - timedelta(days=30)
        self.db.session.commit()
        ctx = acs.ContentContext.build(self.db.session, self.settings)
        ctx.catalog = None
        get, head = self._no_request()
        with get, head:
            self.assertIsNone(acs.artifact_paths(ctx, 'maven', 'g:parent', '1'))
        self.assertEqual(ctx.pom_kinds[('maven', 'g:parent', '1')], 'parent')
        self.assertNotIn(('maven', 'g:parent', '1'), ctx.unindexed)
        # A failed read of the application's own (no feed source) is still stale after RETRY_AFTER.
        from models.native import NativeArtifactContentIndex
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact='g:own', version='1', status='not_found', source='public',
            error='jar 404; pom packaging=pom; pom=parent',
            fetched_at=datetime.now(timezone.utc).replace(tzinfo=None) - acs.RETRY_AFTER - timedelta(days=30)))
        self.db.session.commit()
        self.assertIsNone(acs.artifact_paths(ctx, 'maven', 'g:own', '1'))
        self.assertIn(('maven', 'g:own', '1'), ctx.unindexed)

    def test_the_format_names_the_values_the_reader_accepts(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs',
                            'intel-feed-format.md')
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
        for kind in acs.FEED_POM_KINDS:
            self.assertIn(f'`{kind}`', text)
        self.assertIn('`pom_kind`', text)
