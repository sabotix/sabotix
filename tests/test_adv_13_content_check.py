"""ADV-13 (a) — does the flagged artifact carry the advisory package's code?

Plan: internal plan ADV-13. Decision: ADV-06, 2026-09-29.

The research's hand-checked examples are locked here from `tests/fixtures/advisory_content/` (see its README): the
artifacts' path lists and the published version lists as they were on 2026-09-29. Nothing downloads: every fetch is
answered from those fixtures or mocked.
"""
import gzip
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'advisory_content')
EXAMPLES = json.load(open(os.path.join(FIXTURES, 'examples.json')))


def _paths(ecosystem, package, version):
    path = os.path.join(FIXTURES, f"{ecosystem}__{package.replace(':', '__')}__{version}.paths.gz")
    if not os.path.exists(path):
        return None
    text = gzip.decompress(open(path, 'rb').read()).decode()
    return set(text.split('\n')) if text else set()


def _versions(ecosystem, package):
    name = 'pypi__litellm.versions.json' if (ecosystem, package) == ('pypi', 'litellm') else \
        f"{ecosystem}__{package.replace(':', '__')}.versions.json"
    path = os.path.join(FIXTURES, name)
    return json.load(open(path)) if os.path.exists(path) else None


def _fixture_fetcher(ecosystem):
    def fetch(ctx, package, version):
        paths = _paths(ecosystem, package, version)
        return ('ok', paths, 'public', None) if paths is not None else ('not_found', None, 'public', None)
    return fetch


def _fixture_lister(ecosystem):
    return lambda ctx, package: _versions(ecosystem, package)


FIXTURE_FETCHERS = {e: _fixture_fetcher(e) for e in acs.SUPPORTED_ECOSYSTEMS}
FIXTURE_LISTERS = {e: _fixture_lister(e) for e in acs.SUPPORTED_ECOSYSTEMS}


class ResearchExamplesTestCase(unittest.TestCase):
    """The 18 pairs give the research's outcome, and its numbers, from the stored path lists."""

    def test_every_example_gives_the_research_outcome(self):
        for ex in EXAMPLES:
            with self.subTest(finding=ex['finding_package'], advisory=ex['advisory_package']):
                finding = _paths(ex['ecosystem'], ex['finding_package'], ex['finding_version'])
                self.assertIsNotNone(finding)
                if ex['expected_outcome'] == acs.NO_CODE:
                    self.assertEqual(finding, set(), 'a no_code artifact holds no code at all')
                    continue
                advisory = _paths(ex['ecosystem'], ex['advisory_package'], ex['advisory_version_chosen'])
                compare = acs.compare_maven if ex['ecosystem'] == 'maven' else acs.compare_pypi
                result = compare(finding, advisory)
                self.assertEqual(result['outcome'], ex['expected_outcome'])
                if ex['ecosystem'] == 'maven':
                    self.assertEqual(result['shared'], ex['shared'])
                    self.assertAlmostEqual(result['coverage'], ex['coverage'], places=4)
                    self.assertAlmostEqual(result['relocated'], ex['relocated'], places=4)

    def test_the_organizers_named_cases(self):
        by_pair = {(e['finding_package'], e['finding_version'], e['advisory_package']): e for e in EXAMPLES}
        carries = [('org.apache.tomcat.embed:tomcat-embed-core', '10.1.16', 'org.apache.tomcat:tomcat-catalina'),
                   ('commons-beanutils:commons-beanutils-core', '1.8.0', 'commons-beanutils:commons-beanutils'),
                   ('io.netty:netty', '3.7.0.Final', 'io.netty:netty-codec-http')]
        for key in carries:
            with self.subTest(pair=key):
                ex = by_pair[key]
                result = acs.compare_maven(_paths('maven', key[0], key[1]),
                                           _paths('maven', key[2], ex['advisory_version_chosen']))
                self.assertEqual(acs.combine([result['outcome']]), acs.CARRIES_CODE)
        # The two that started it all carry none of the advisory's code.
        for key in (('org.apache.tomcat.embed:tomcat-embed-core', '10.1.50', 'org.apache.tomcat:tomcat-coyote-ffm'),
                    ('io.netty:netty-codec-mqtt', '4.1.132.Final', 'io.netty:netty-resolver-dns')):
            with self.subTest(pair=key):
                ex = by_pair[key]
                result = acs.compare_maven(_paths('maven', key[0], key[1]),
                                           _paths('maven', key[2], ex['advisory_version_chosen']))
                self.assertEqual(acs.combine([result['outcome']]), acs.ABSENT)


class VersionChoiceTestCase(unittest.TestCase):

    def test_every_example_picks_the_compared_version_from_the_real_version_list(self):
        for ex in EXAMPLES:
            if not ex['advisory_version_chosen']:
                continue
            with self.subTest(finding=ex['finding_package'], advisory=ex['advisory_package']):
                picked = acs.pick_advisory_version(
                    ex['ecosystem'], ex['finding_package'], ex['finding_version'], ex['advisory_package'],
                    _versions(ex['ecosystem'], ex['advisory_package']), ex['vulnerable_version_ranges'])
                self.assertEqual(picked, ex['advisory_version_chosen'])

    def test_a_coinciding_number_outside_the_family_is_not_preferred(self):
        # litellm-enterprise 0.1.1 is not litellm 0.1.1; the highest vulnerable litellm is.
        versions = _versions('pypi', 'litellm')
        self.assertIn('0.1.1', versions)
        picked = acs.pick_advisory_version('pypi', 'litellm-enterprise', '0.1.1', 'litellm', versions,
                                           ['< 1.84.0', '< 1.34.42'])
        self.assertEqual(picked, '1.83.14')

    def test_within_the_family_the_own_version_then_below_then_above(self):
        versions = ['1.0', '1.1', '1.2', '2.0']
        pick = lambda v, ranges: acs.pick_advisory_version('maven', 'g:finding', v, 'g:advisory', versions, ranges)
        self.assertEqual(pick('1.1', ['< 2.0']), '1.1')
        self.assertEqual(pick('1.1.5', ['< 2.0']), '1.1')
        self.assertEqual(pick('1.15', ['< 2.0']), '1.2', 'Maven reads 1.15 as fifteen, above 1.2')
        self.assertEqual(pick('0.9', ['< 2.0']), '1.0')
        self.assertIsNone(pick('1.1', ['< 1.0']))

    def test_the_family_is_the_group_or_its_dotted_parent(self):
        self.assertTrue(acs.same_version_family('maven', 'org.apache.tomcat.embed:a', 'org.apache.tomcat:b'))
        self.assertTrue(acs.same_version_family('maven', 'io.netty:a', 'io.netty:b'))
        self.assertFalse(acs.same_version_family('maven', 'org.apache.tomcatx:a', 'org.apache.tomcat:b'))
        self.assertFalse(acs.same_version_family('maven', 'com.example:a', 'io.netty:b'))
        self.assertFalse(acs.same_version_family('pypi', 'litellm-enterprise', 'litellm'))

    def test_a_release_is_preferred_to_a_pre_release(self):
        # netty 3.7.0 -> netty-codec-http: the nearest vulnerable version above is 4.0.0.Alpha1; the release is compared.
        versions = ['4.0.0.Alpha1', '4.0.0.CR1', '4.0.0.Final', '4.0.1.Final']
        self.assertEqual(acs.pick_advisory_version('maven', 'io.netty:netty', '3.7.0.Final', 'io.netty:netty-codec-http',
                                                   versions, ['< 4.1.108.Final']), '4.0.0.Final')
        self.assertTrue(acs.is_maven_prerelease('4.0.0.CR1'))
        self.assertFalse(acs.is_maven_prerelease('2.1.1.redhat-00001'))
        self.assertEqual(acs.pick_advisory_version('maven', 'g:a', '1.0', 'g:b', ['2.0-rc1'], ['< 3']), '2.0-rc1',
                         'a pre-release still beats nothing')

    def test_outside_the_family_the_highest_vulnerable_version(self):
        versions = ['1.0', '1.1', '2.0', '2.1']
        self.assertEqual(acs.pick_advisory_version('maven', 'com.a:x', '1.0', 'org.b:y', versions, ['< 2.1']), '2.0')

    def test_maven_order_and_ranges(self):
        order = ['2.0-alpha1', '2.0-rc1', '2.0', '2.0-sp1', '2.0.1', '4.1.99.Final', '4.1.100.Final']
        self.assertEqual(sorted(reversed(order), key=acs.maven_key), order)
        self.assertEqual(acs.maven_key('2.0.Final'), acs.maven_key('2.0'))
        self.assertTrue(acs.maven_in_range('2.25.3', '>= 2.12.0, < 2.25.4'))
        self.assertFalse(acs.maven_in_range('2.25.4', '>= 2.12.0, < 2.25.4'))


class CombineTestCase(unittest.TestCase):

    def test_the_finding_result_from_its_packages(self):
        self.assertEqual(acs.combine([acs.DISJOINT, acs.BUNDLED]), acs.CARRIES_CODE)
        self.assertEqual(acs.combine([acs.DISJOINT, acs.RELOCATED_BUNDLE]), acs.CARRIES_CODE)
        self.assertEqual(acs.combine([acs.DISJOINT, acs.PARTIAL]), acs.PARTIAL_RESULT)
        self.assertEqual(acs.combine([acs.DISJOINT, acs.NO_CODE]), acs.ABSENT)
        self.assertEqual(acs.combine([acs.DISJOINT, acs.UNAVAILABLE]), acs.UNDECIDED)
        self.assertEqual(acs.combine([]), acs.UNDECIDED)


class IndexingTestCase(unittest.TestCase):

    def test_a_multi_release_copy_is_folded_and_metadata_left_out(self):
        import io
        import zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as jar:
            for name in ('a/B.class', 'META-INF/versions/21/a/B.class', 'META-INF/versions/21/a/C.class',
                         'module-info.class', 'a/package-info.class', 'META-INF/MANIFEST.MF', 'a/readme.txt'):
                jar.writestr(name, b'')
        self.assertEqual(acs.maven_paths(buffer.getvalue()), {'a/B.class', 'a/C.class'})

    def test_paths_round_trip(self):
        self.assertEqual(acs.unpack_paths(acs.pack_paths({'b', 'a'})), {'a', 'b'})
        self.assertEqual(acs.unpack_paths(None), set())


class _Response:
    def __init__(self, status, body=b'', length=None):
        self.status_code, self._body = status, body
        self.headers = {'Content-Length': str(length)} if length is not None else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]


class HttpGetTestCase(unittest.TestCase):

    def test_a_missing_artifact_is_not_found(self):
        with mock.patch('requests.get', return_value=_Response(404)):
            self.assertEqual(acs.http_get('https://x/a.jar', max_bytes=10)[0], 'not_found')

    def test_an_artifact_over_the_limit_is_never_read_past_it(self):
        with mock.patch('requests.get', return_value=_Response(200, b'x' * 100, length=100)):
            self.assertEqual(acs.http_get('https://x/a.jar', max_bytes=10)[0], 'too_large')
        with mock.patch('requests.get', return_value=_Response(200, b'x' * 100)):
            self.assertEqual(acs.http_get('https://x/a.jar', max_bytes=10)[0], 'too_large')

    def test_a_small_artifact_is_read(self):
        with mock.patch('requests.get', return_value=_Response(200, b'abc')):
            self.assertEqual(acs.http_get('https://x/a.jar', max_bytes=10), ('ok', b'abc'))

    def test_a_configured_registry_profile_is_asked_instead_of_the_public_one(self):
        target = mock.Mock(base_url='https://nexus.example/repository/maven/', headers={'X-Token': 't'},
                           auth=None, verify_tls=True, timeout=5, config_error=None)
        target.name = 'nexus'
        ctx = acs.ContentContext(session=None, catalog=mock.Mock(resolve=mock.Mock(return_value=[target])))
        with mock.patch.object(acs, 'http_get', return_value=('not_found', None)) as get:
            acs.fetch_maven_paths(ctx, 'io.netty:netty-codec-http', '4.0.0.Final')
        url = get.call_args.args[0]
        self.assertTrue(url.startswith('https://nexus.example/repository/maven/io/netty/netty-codec-http/'), url)
        self.assertIs(get.call_args.kwargs['target'], target)


# ---------------------------------------------------------------------------
# Against PostgreSQL: the index, the verdict record, the migration
# ---------------------------------------------------------------------------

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
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        product = NativeProduct(name=f'adv13-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv13-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(title='SCA Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test)
        db.session.commit()
        self.fetchers = mock.patch.dict(acs._FETCHERS, FIXTURE_FETCHERS)
        self.listers = mock.patch.dict(acs._VERSION_LISTERS, FIXTURE_LISTERS)
        self.fetchers.start()
        self.listers.start()
        self.enabled = mock.patch.object(acs, 'content_check_enabled', return_value=True)
        self.enabled.start()

    def tearDown(self):
        self.enabled.stop()
        self.listers.stop()
        self.fetchers.stop()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, group, artifact, version, *, cve='CVE-2024-52316'):
        from models.native import NativeFinding
        f = NativeFinding(title=f'{artifact} - {cve}', severity='Critical', active=True, false_p=False,
                          duplicate=False, out_of_scope=False, risk_accepted=False, component_name=artifact,
                          component_version=version, cve=cve, file_path='pom.xml', test_id=self.test.id,
                          tags=['sca', 'ecosystem:maven', f'purl-namespace:{group}'])
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _verdict(self, finding, advisories, *, verdict='undecided', as_of=None):
        from models.native import NativeFindingAdvisoryVerdict
        row = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', package_name=None, cve=finding.cve, verdict=verdict,
            advisory_ids=['GHSA-test'], advisory_packages=[
                {'ecosystem': 'Maven', 'canonical_ecosystem': 'maven', 'name': name,
                 'vulnerable_version_range': rng, 'first_patched_version': None} for name, rng in advisories],
            advisory_data_as_of=as_of or datetime(2026, 9, 29))
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _ctx(self):
        # The download allowed, as production runs it (ADV-15: a hand-made context is local-only by default).
        return acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)


class ContentIndexTestCase(_DbCase):

    def test_an_artifact_is_indexed_once_and_read_back_from_the_table(self):
        from models.native import NativeArtifactContentIndex
        ctx = self._ctx()
        first = acs.artifact_paths(ctx, 'maven', 'org.apache.tomcat:tomcat-catalina', '10.1.16')
        row = self.db.session.query(NativeArtifactContentIndex).filter_by(artifact='org.apache.tomcat:tomcat-catalina').one()
        self.assertEqual((row.status, row.entry_count, row.source), ('ok', len(first), 'public'))
        with mock.patch.dict(acs._FETCHERS, {'maven': mock.Mock(side_effect=AssertionError('fetched again'))}):
            again = acs.artifact_paths(self._ctx(), 'maven', 'org.apache.tomcat:tomcat-catalina', '10.1.16')
        self.assertEqual(again, first)

    def test_a_failed_read_is_retried_only_after_a_while(self):
        from models.native import NativeArtifactContentIndex
        self.assertIsNone(acs.artifact_paths(self._ctx(), 'maven', 'com.example:missing', '1.0'))
        row = self.db.session.query(NativeArtifactContentIndex).filter_by(artifact='com.example:missing').one()
        self.assertEqual(row.status, 'not_found')
        retry = mock.Mock(return_value=('not_found', None, 'public', None))
        with mock.patch.dict(acs._FETCHERS, {'maven': retry}):
            acs.artifact_paths(self._ctx(), 'maven', 'com.example:missing', '1.0')
            retry.assert_not_called()
            row.fetched_at = datetime.now(timezone.utc).replace(tzinfo=None) - acs.RETRY_AFTER - timedelta(hours=1)
            self.db.session.flush()
            acs.artifact_paths(self._ctx(), 'maven', 'com.example:missing', '1.0')
            retry.assert_called_once()


class RecordContentResultsTestCase(_DbCase):

    def test_results_are_recorded_for_mismatch_and_undecided_only(self):
        carries = self._finding('org.apache.tomcat.embed', 'tomcat-embed-core', '10.1.16')
        self._verdict(carries, [('org.apache.tomcat:tomcat-catalina', '< 10.1.34')])
        absent = self._finding('io.netty', 'netty-codec-mqtt', '4.1.132.Final', cve='CVE-2026-45674')
        self._verdict(absent, [('io.netty:netty-resolver-dns', '< 4.1.135.Final')], verdict='mismatch')
        named = self._finding('io.netty', 'netty-resolver-dns', '4.1.132.Final', cve='CVE-2026-45674')
        self._verdict(named, [('io.netty:netty-resolver-dns', '< 4.1.135.Final')], verdict='match')

        # Scoped to this test's findings: the class shares one schema.
        stats = acs.record_content_results(self.db.session, [carries.id, absent.id, named.id], ctx=self._ctx())

        from models.native import NativeFindingAdvisoryVerdict
        rows = {r.finding_id: r for r in self.db.session.query(NativeFindingAdvisoryVerdict)}
        self.assertEqual(rows[carries.id].content_result, acs.CARRIES_CODE)
        self.assertEqual(rows[absent.id].content_result, acs.ABSENT)
        self.assertIsNone(rows[named.id].content_result, 'a matching name is not content-checked')
        self.assertEqual(stats['checked'], 2)
        evidence = rows[carries.id].content_evidence[0]
        self.assertEqual((evidence['outcome'], evidence['advisory_version'], evidence['shared']),
                         (acs.BUNDLED, '10.1.16', 676))

    def test_nothing_is_fetched_or_written_while_the_check_is_off(self):
        finding = self._finding('io.netty', 'netty-codec-mqtt', '4.1.132.Final', cve='CVE-2026-45674')
        row = self._verdict(finding, [('io.netty:netty-resolver-dns', '< 4.1.135.Final')])
        self.enabled.stop()
        try:
            with mock.patch.object(acs, 'content_check_enabled', return_value=False), \
                    mock.patch.dict(acs._FETCHERS, {'maven': mock.Mock(side_effect=AssertionError('fetched'))}):
                stats = acs.record_content_results(self.db.session)
        finally:
            self.enabled.start()
        self.assertTrue(stats.get('disabled'))
        self.db.session.refresh(row)
        self.assertIsNone(row.content_result)

    def test_an_unchanged_advisory_is_not_checked_again(self):
        finding = self._finding('io.netty', 'netty-codec-mqtt', '4.1.132.Final', cve='CVE-2026-45674')
        self._verdict(finding, [('io.netty:netty-resolver-dns', '< 4.1.135.Final')])
        acs.record_content_results(self.db.session, [finding.id], ctx=self._ctx())
        stats = acs.record_content_results(self.db.session, [finding.id], ctx=self._ctx())
        self.assertEqual((stats['checked'], stats['skipped_unchanged']), (0, 1))

    def test_the_name_verdict_recompute_keeps_the_content_columns(self):
        from models.native import NativeAdvisoryIntel, NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        finding = self._finding('io.netty', 'netty-codec-mqtt', '4.1.132.Final', cve='CVE-2026-45674')
        self.db.session.add(NativeAdvisoryIntel(advisory_id='GHSA-mqtt', cve='CVE-2026-45674', ecosystem='Maven',
                                                package_name='io.netty:netty-resolver-dns', source='osv',
                                                vulnerable_version_range='< 4.1.135.Final'))
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        row.content_result, row.auto_action = acs.ABSENT, 'dismissed_fp'
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session, finding_ids=[finding.id])
        self.db.session.expire_all()
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual((row.content_result, row.auto_action), (acs.ABSENT, 'dismissed_fp'))


class Migration167TestCase(_DbCase):

    def test_the_switches_are_seeded_off_and_the_migration_runs_again_safely(self):
        from models import SystemSetting
        from services.migration_service import _migrate_167_advisory_content_check
        _migrate_167_advisory_content_check(self.app)
        values = {k: self.db.session.get(SystemSetting, k).value
                  for k in ('ADV_CONTENT_CHECK_ENABLED', 'ADV_CONTENT_AUTO_DISMISS_ENABLED')}
        self.assertEqual(values, {'ADV_CONTENT_CHECK_ENABLED': 'false', 'ADV_CONTENT_AUTO_DISMISS_ENABLED': 'false'})
        # The size cap is a constant since the ADV-13 follow-up; 167 no longer seeds a setting for it.
        self.assertIsNone(self.db.session.get(SystemSetting, 'ADV_CONTENT_MAX_ARTIFACT_MB'))


if __name__ == '__main__':
    unittest.main()
