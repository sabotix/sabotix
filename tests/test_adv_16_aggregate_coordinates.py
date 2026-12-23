"""ADV-16 part 1 — a Maven coordinate without code (`aggregate`) no longer blocks the content check.

Plan: internal plan ADV-16. Production case: finding 66246, `tomcat-embed-core`
10.1.53 against GHSA-69r9-qgr7-g2wj, which names `org.apache.tomcat:tomcat` (a distribution POM, no jar) and
`org.apache.tomcat:tomcat-tribes` (none of whose classes the finding's jar holds). Nothing here uses the network:
`http_get`, `http_exists` and the version listers are mocked.

Round two (review item 1): only a pure distribution POM is `aggregate`: packaging pom, no modules, no direct
dependencies, no dependencyManagement, no relocation, and a .zip or .tar.gz of the same version published. The POM
shapes below mirror what Maven Central serves for the coordinates the organizer measured on 2026-10-02.
"""
import io
import os
import sys
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs

POM_NS = b'<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>%s</project>'


def _pom(packaging=None, body=b''):
    return POM_NS % ((b'<packaging>%s</packaging>' % packaging.encode() if packaging else b'') + body)


def _exists(*suffixes):
    """An `http_exists` stand-in: True for a URL ending with one of `suffixes`, False (404) otherwise."""
    calls = []

    def exists(url, *, target=None):
        calls.append({'url': url, 'target': target})
        return any(url.endswith(s) for s in suffixes)
    exists.calls = calls
    return exists


#: org.apache.tomcat:tomcat 10.1.53: the distribution (tomcat-10.1.53.zip and .tar.gz are published).
TOMCAT_ARCHIVES = ('tomcat-10.1.53.zip', 'tomcat-10.1.53.tar.gz')


def _jar(names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as jar:
        for name in names:
            jar.writestr(name, b'')
    return buffer.getvalue()


def _http(routes):
    """An `http_get` stand-in: the first route whose key ends the URL answers; anything else is 404."""
    calls = []

    def get(url, *, target=None, max_bytes, accept=None):
        calls.append({'url': url, 'target': target, 'max_bytes': max_bytes})
        for suffix, answer in routes.items():
            if url.endswith(suffix):
                return answer
        return 'not_found', None
    get.calls = calls
    return get


class PomPackagingTestCase(unittest.TestCase):

    def test_the_packaging_element_is_read(self):
        self.assertEqual(acs.pom_packaging(_pom('pom')), 'pom')
        self.assertEqual(acs.pom_packaging(_pom('bundle')), 'bundle')
        self.assertEqual(acs.pom_packaging(b'<project><packaging>pom</packaging></project>'), 'pom')

    def test_a_missing_packaging_element_means_jar(self):
        self.assertEqual(acs.pom_packaging(_pom()), 'jar')

    def test_a_pom_that_is_not_xml_answers_nothing(self):
        self.assertIsNone(acs.pom_packaging(b'not xml at all'))

    def test_entities_are_refused(self):
        evil = (b'<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x "pom">]>'
                b'<project><packaging>&x;</packaging></project>')
        self.assertIsNone(acs.pom_packaging(evil), 'defusedxml refuses entity declarations')


class FetchMavenTestCase(unittest.TestCase):

    def _ctx(self, target=None):
        catalog = mock.Mock(resolve=mock.Mock(return_value=[target])) if target else None
        return acs.ContentContext(session=None, catalog=catalog, allow_public=True, max_bytes=1234)

    def test_jar_404_and_pom_packaging_is_aggregate(self):
        get = _http({'tomcat-10.1.53.pom': ('ok', _pom('pom'))})
        with mock.patch.object(acs, 'http_get', get), mock.patch.object(acs, 'http_exists', _exists(*TOMCAT_ARCHIVES)):
            status, paths, source, error = acs.fetch_maven_paths(self._ctx(), 'org.apache.tomcat:tomcat', '10.1.53')
        self.assertEqual((status, paths, source), (acs.AGGREGATE, None, 'public'))
        self.assertEqual(error, 'jar 404; pom packaging=pom; pom=distribution; archive=zip')
        self.assertEqual([c['url'].rsplit('/', 1)[-1] for c in get.calls], ['tomcat-10.1.53.jar', 'tomcat-10.1.53.pom'])
        self.assertTrue(all(c['max_bytes'] == 1234 for c in get.calls), 'the POM has the same size cap')

    def test_jar_404_and_pom_without_packaging_is_not_found(self):
        get = _http({'lib-1.0.pom': ('ok', _pom())})
        with mock.patch.object(acs, 'http_get', get):
            status, paths, _source, error = acs.fetch_maven_paths(self._ctx(), 'org.example:lib', '1.0')
        self.assertEqual((status, paths), ('not_found', None))
        self.assertEqual(error, 'jar 404; pom packaging=jar')

    def test_jar_404_and_pom_404_is_not_found_with_the_note(self):
        with mock.patch.object(acs, 'http_get', _http({})):
            status, _paths, _source, error = acs.fetch_maven_paths(self._ctx(), 'org.example:lib', '1.0')
        self.assertEqual(status, 'not_found')
        self.assertIn(acs.POM_NOTE, error)

    def test_the_pom_is_read_through_the_registry_profile(self):
        target = mock.Mock(base_url='https://nexus.example/repository/maven/', headers={}, auth=None,
                           verify_tls=True, timeout=5, config_error=None)
        target.name = 'nexus'
        get = _http({'tomcat-10.1.53.pom': ('ok', _pom('pom'))})
        exists = _exists(*TOMCAT_ARCHIVES)
        with mock.patch.object(acs, 'http_get', get), mock.patch.object(acs, 'http_exists', exists):
            status, _paths, source, _error = acs.fetch_maven_paths(self._ctx(target), 'org.apache.tomcat:tomcat',
                                                                   '10.1.53')
        self.assertEqual((status, source), (acs.AGGREGATE, 'nexus'))
        pom_call = get.calls[-1]
        self.assertEqual(pom_call['url'], 'https://nexus.example/repository/maven/org/apache/tomcat/tomcat/10.1.53/'
                                          'tomcat-10.1.53.pom')
        self.assertIs(pom_call['target'], target)
        self.assertEqual(exists.calls, [{'url': 'https://nexus.example/repository/maven/org/apache/tomcat/tomcat/'
                                                '10.1.53/tomcat-10.1.53.zip', 'target': target}],
                         'the archive is asked through the same profile, and only until one answers')

    def test_a_timestamped_snapshot_is_read_from_the_snapshot_folder_jar_and_pom(self):
        version = '1.0.0-20261009.141244-222'
        get = _http({})
        with mock.patch.object(acs, 'http_get', get):
            acs.fetch_maven_paths(self._ctx(), 'org.example:lib', version)
        folder = f'{acs.PUBLIC_MAVEN}/org/example/lib/1.0.0-SNAPSHOT/lib-{version}'
        self.assertEqual([c['url'] for c in get.calls], [f'{folder}.jar', f'{folder}.pom'])

    def test_other_versions_keep_their_folder_jar_and_pom(self):
        for version in ('1.0', '1.0.0-SNAPSHOT', '1.0.0-20261009'):
            get = _http({})
            with mock.patch.object(acs, 'http_get', get):
                acs.fetch_maven_paths(self._ctx(), 'org.example:lib', version)
            folder = f'{acs.PUBLIC_MAVEN}/org/example/lib/{version}/lib-{version}'
            self.assertEqual([c['url'] for c in get.calls], [f'{folder}.jar', f'{folder}.pom'], version)

    def test_a_jar_that_exists_is_not_asked_about_its_pom(self):
        get = _http({'lib-1.0.jar': ('ok', _jar(['a/B.class']))})
        with mock.patch.object(acs, 'http_get', get):
            status, paths, _source, _error = acs.fetch_maven_paths(self._ctx(), 'org.example:lib', '1.0')
        self.assertEqual((status, paths), ('ok', {'a/B.class'}))
        self.assertEqual(len(get.calls), 1)


class CombineTestCase(unittest.TestCase):

    def test_aggregate_is_neutral_next_to_other_outcomes(self):
        self.assertEqual(acs.combine([acs.DISJOINT, acs.AGGREGATE]), acs.ABSENT)
        self.assertEqual(acs.combine([acs.NO_CODE, acs.AGGREGATE]), acs.ABSENT)
        self.assertEqual(acs.combine([acs.BUNDLED, acs.AGGREGATE]), acs.CARRIES_CODE)
        self.assertEqual(acs.combine([acs.RELOCATED_BUNDLE, acs.AGGREGATE]), acs.CARRIES_CODE)
        self.assertEqual(acs.combine([acs.PARTIAL, acs.AGGREGATE]), acs.PARTIAL_RESULT)
        self.assertEqual(acs.combine([acs.UNAVAILABLE, acs.AGGREGATE, acs.DISJOINT]), acs.UNDECIDED)

    def test_only_aggregates_leave_it_to_a_person(self):
        self.assertEqual(acs.combine([acs.AGGREGATE]), acs.UNDECIDED)
        self.assertEqual(acs.combine([acs.AGGREGATE, acs.AGGREGATE]), acs.UNDECIDED)


# ---------------------------------------------------------------------------
# Against PostgreSQL: the index row, the re-read of old rows, the 66246 case
# ---------------------------------------------------------------------------

TRIBES = [f'org/apache/catalina/tribes/group/interceptors/Tribes{i}.class' for i in range(40)]
EMBED_CORE = [f'org/apache/catalina/core/Core{i}.class' for i in range(60)] + \
             [f'org/apache/coyote/Coyote{i}.class' for i in range(20)]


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
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        self.addCleanup(db.session.rollback)
        self.db = db
        product = NativeProduct(name=f'adv16-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv16-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(title='SCA Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test)
        # The index is shared by every finding; each test starts from an empty one.
        from models.native import NativeArtifactContentIndex
        db.session.query(NativeArtifactContentIndex).delete()
        db.session.commit()

    def _ctx(self):
        return acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)

    def _row(self, artifact):
        from models.native import NativeArtifactContentIndex
        return self.db.session.query(NativeArtifactContentIndex).filter_by(artifact=artifact).one()


class AggregateIndexTestCase(_DbCase):

    def test_an_aggregate_row_is_kept_for_good(self):
        get = _http({'tomcat-10.1.53.pom': ('ok', _pom('pom'))})
        with mock.patch.object(acs, 'http_get', get), mock.patch.object(acs, 'http_exists', _exists(*TOMCAT_ARCHIVES)):
            ctx = self._ctx()
            self.assertIsNone(acs.artifact_paths(ctx, 'maven', 'org.apache.tomcat:tomcat', '10.1.53'))
        self.assertEqual(ctx.statuses[('maven', 'org.apache.tomcat:tomcat', '10.1.53')], acs.AGGREGATE)
        row = self._row('org.apache.tomcat:tomcat')
        self.assertEqual((row.status, row.paths_gz, row.error),
                         ('aggregate', None, 'jar 404; pom packaging=pom; pom=distribution; archive=zip'))
        row.fetched_at = acs._now() - acs.RETRY_AFTER - timedelta(days=30)
        self.db.session.commit()
        never = mock.Mock(side_effect=AssertionError('an aggregate row was fetched again'))
        with mock.patch.dict(acs._FETCHERS, {'maven': never}):
            ctx = self._ctx()
            self.assertIsNone(acs.artifact_paths(ctx, 'maven', 'org.apache.tomcat:tomcat', '10.1.53'))
        self.assertEqual(ctx.statuses[('maven', 'org.apache.tomcat:tomcat', '10.1.53')], acs.AGGREGATE)

    def test_an_old_not_found_row_is_read_once_more(self):
        from models.native import NativeArtifactContentIndex
        # As production holds it: written before ADV-16, the bare status as its error, fetched yesterday.
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact='org.apache.tomcat:tomcat', version='10.1.53', status='not_found',
            source='public', error='not_found', fetched_at=acs._now() - timedelta(days=1)))
        self.db.session.commit()
        get = _http({'tomcat-10.1.53.pom': ('ok', _pom('pom'))})
        with mock.patch.object(acs, 'http_get', get), mock.patch.object(acs, 'http_exists', _exists(*TOMCAT_ARCHIVES)):
            acs.artifact_paths(self._ctx(), 'maven', 'org.apache.tomcat:tomcat', '10.1.53')
        self.assertEqual(len(get.calls), 2, 'the jar and its POM were read again')
        self.assertEqual(self._row('org.apache.tomcat:tomcat').status, 'aggregate')

    def test_a_not_found_row_with_its_pom_note_waits_as_before(self):
        get = _http({'lib-1.0.pom': ('ok', _pom())})
        with mock.patch.object(acs, 'http_get', get):
            acs.artifact_paths(self._ctx(), 'maven', 'org.example:lib', '1.0')
            acs.artifact_paths(self._ctx(), 'maven', 'org.example:lib', '1.0')
        self.assertEqual(len(get.calls), 2, 'read once (jar + POM), not again within RETRY_AFTER')
        row = self._row('org.example:lib')
        self.assertEqual((row.status, row.error), ('not_found', 'jar 404; pom packaging=jar'))


class Finding66246TestCase(_DbCase):
    """The production case: tribes disjoint, tomcat a distribution POM: the code is absent."""

    def _finding(self, name='tomcat-embed-core', group='org.apache.tomcat.embed'):
        from models.native import NativeFinding
        f = NativeFinding(title=f'{name} - CVE-2026-34486', severity='High', active=True, false_p=False,
                          duplicate=False, out_of_scope=False, risk_accepted=False,
                          component_name=name, component_version='10.1.53', cve='CVE-2026-34486',
                          file_path='pom.xml', test_id=self.test.id,
                          tags=['sca', 'ecosystem:maven', f'purl-namespace:{group}'])
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _verdict(self, finding, names):
        from models.native import NativeFindingAdvisoryVerdict
        row = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', package_name=None, cve=finding.cve, verdict='mismatch',
            advisory_ids=['GHSA-69r9-qgr7-g2wj'], advisory_packages=[
                {'ecosystem': 'Maven', 'canonical_ecosystem': 'maven', 'name': name,
                 'vulnerable_version_range': '= 10.1.53', 'first_patched_version': '10.1.54'} for name in names],
            advisory_data_as_of=datetime.now(timezone.utc).replace(tzinfo=None))
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _run(self, routes, names, archives=TOMCAT_ARCHIVES, **finding):
        finding = self._finding(**finding)
        verdict = self._verdict(finding, names)
        listers = {'maven': lambda ctx, package: ['10.1.52', '10.1.53', '10.1.54']}
        with mock.patch.object(acs, 'http_get', _http(routes)), mock.patch.dict(acs._VERSION_LISTERS, listers), \
                mock.patch.object(acs, 'http_exists', _exists(*archives)):
            return acs.check_finding(self._ctx(), finding, verdict)

    def test_tribes_disjoint_and_tomcat_aggregate_of_its_own_distribution_is_undecided(self):
        # ADV-28 part 6: org.apache.tomcat:tomcat is the distribution org.apache.tomcat.embed belongs to (a dot
        # prefix): the advisory may mean any of its modules, the finding's included. A person decides.
        result, evidence = self._run({
            'tomcat-embed-core-10.1.53.jar': ('ok', _jar(EMBED_CORE)),
            'tomcat-tribes-10.1.53.jar': ('ok', _jar(TRIBES)),
            'tomcat-10.1.53.pom': ('ok', _pom('pom')),
        }, ['org.apache.tomcat:tomcat', 'org.apache.tomcat:tomcat-tribes'])
        self.assertEqual(result, acs.UNDECIDED)
        by_package = {e['advisory_package']: e for e in evidence}
        self.assertEqual(by_package['org.apache.tomcat:tomcat']['outcome'], acs.AGGREGATE)
        self.assertEqual(by_package['org.apache.tomcat:tomcat']['packaging'], 'pom')
        self.assertTrue(by_package['org.apache.tomcat:tomcat']['same_distribution'])
        self.assertEqual(by_package['org.apache.tomcat:tomcat-tribes']['outcome'], acs.DISJOINT)

    def test_the_aggregate_of_another_distribution_stays_neutral(self):
        # ADV-28 part 6: a finding in another groupId: the distribution POM is dropped as before (ADV-16), and the
        # result comes from the other package.
        result, evidence = self._run({
            'other-server-10.1.53.jar': ('ok', _jar(EMBED_CORE)),
            'tomcat-tribes-10.1.53.jar': ('ok', _jar(TRIBES)),
            'tomcat-10.1.53.pom': ('ok', _pom('pom')),
        }, ['org.apache.tomcat:tomcat', 'org.apache.tomcat:tomcat-tribes'], name='other-server', group='org.example')
        self.assertEqual(result, acs.ABSENT)
        by_package = {e['advisory_package']: e for e in evidence}
        self.assertEqual(by_package['org.apache.tomcat:tomcat']['outcome'], acs.AGGREGATE)
        self.assertNotIn('same_distribution', by_package['org.apache.tomcat:tomcat'])

    def test_same_distribution_compares_group_ids_at_a_dot(self):
        self.assertTrue(acs.same_distribution('org.apache.tomcat.embed:tomcat-embed-core', 'org.apache.tomcat:tomcat'))
        self.assertTrue(acs.same_distribution('org.apache.tomcat:tomcat-catalina', 'org.apache.tomcat:tomcat'))
        self.assertFalse(acs.same_distribution('org.apache.tomcatx:core', 'org.apache.tomcat:tomcat'))
        self.assertFalse(acs.same_distribution('org.example:core', 'org.apache.tomcat:tomcat'))
        self.assertFalse(acs.same_distribution('core', 'org.apache.tomcat:tomcat'))

    def test_a_finding_whose_advisory_names_only_a_pom_stays_undecided(self):
        result, evidence = self._run({
            'tomcat-embed-core-10.1.53.jar': ('ok', _jar(EMBED_CORE)),
            'tomcat-10.1.53.pom': ('ok', _pom('pom')),
        }, ['org.apache.tomcat:tomcat'])
        self.assertEqual((result, evidence[0]['outcome']), (acs.UNDECIDED, acs.AGGREGATE))

    def test_a_jar_without_classes_is_not_aggregate(self):
        # hadoop-client's shape: the jar exists, it lists no class. It may carry resources the index does not see.
        result, evidence = self._run({
            'tomcat-embed-core-10.1.53.jar': ('ok', _jar(EMBED_CORE)),
            'tomcat-tribes-10.1.53.jar': ('ok', _jar(TRIBES)),
            'tomcat-10.1.53.jar': ('ok', _jar(['META-INF/MANIFEST.MF'])),
            'tomcat-10.1.53.pom': ('ok', _pom('pom')),
        }, ['org.apache.tomcat:tomcat', 'org.apache.tomcat:tomcat-tribes'])
        by_package = {e['advisory_package']: e for e in evidence}
        self.assertEqual(by_package['org.apache.tomcat:tomcat']['outcome'], acs.UNAVAILABLE)
        self.assertEqual(result, acs.UNDECIDED)

    def test_a_pom_with_jar_packaging_stays_unavailable(self):
        result, evidence = self._run({
            'tomcat-embed-core-10.1.53.jar': ('ok', _jar(EMBED_CORE)),
            'tomcat-tribes-10.1.53.jar': ('ok', _jar(TRIBES)),
            'tomcat-10.1.53.pom': ('ok', _pom()),
        }, ['org.apache.tomcat:tomcat', 'org.apache.tomcat:tomcat-tribes'])
        by_package = {e['advisory_package']: e for e in evidence}
        self.assertEqual(by_package['org.apache.tomcat:tomcat']['outcome'], acs.UNAVAILABLE)
        self.assertEqual(result, acs.UNDECIDED)


# ---------------------------------------------------------------------------
# Round two, item 1: only a pure distribution POM is a coordinate without code
# ---------------------------------------------------------------------------

def _deps(*names, element=b'dependencies'):
    inner = b''.join(b'<dependency><groupId>g</groupId><artifactId>%s</artifactId></dependency>' % n.encode()
                     for n in names)
    return b'<%s>%s</%s>' % (element, inner, element)


_MODULES = b'<modules>' + b''.join(b'<module>m%d</module>' % i for i in range(12)) + b'</modules>'
_MANAGED = b'<dependencyManagement>' + _deps('a', 'b') + b'</dependencyManagement>'
#: As Maven Central serves them, reduced to the elements the rule reads (2026-10-02).
POMS = {
    'org.apache.tomcat:tomcat 10.1.53': _pom('pom', b'<name>Apache Tomcat</name><licenses/>'),
    'org.jline:jline-parent': _pom('pom', _MODULES + _MANAGED + _deps('junit')),
    'org.apache.hadoop:hadoop-main': _pom('pom', _MODULES + _MANAGED),
    'org.apache.hadoop:hadoop-yarn-server': _pom('pom', b'<parent><artifactId>hadoop-yarn</artifactId></parent>'
                                                 + _MODULES + _deps('a', 'b')),
    'org.apache.hbase:hbase': _pom('pom', _MODULES + _MANAGED),
    'org.apache.hive:hive': _pom('pom', _MODULES + _MANAGED),
    'org.springframework:spring-framework-bom': _pom('pom', _MANAGED),
    'org.jetbrains.kotlin:kotlin-stdlib-common 2.2.21': _pom('pom', _deps('kotlin-stdlib')),
    'org.apache.directory.api:apache-ldap-api 1.0.0': _pom('pom', _deps(*[f'api-{i}' for i in range(13)])),
    'org.hibernate:hibernate-core 6.0.0.Final': _pom(None, b'<distributionManagement><relocation><groupId>'
                                                     b'org.hibernate.orm</groupId></relocation>'
                                                     b'</distributionManagement>'),
}


class PomKindTestCase(unittest.TestCase):

    def test_the_measured_coordinates(self):
        expected = {
            'org.apache.tomcat:tomcat 10.1.53': 'distribution',
            'org.jline:jline-parent': 'parent', 'org.apache.hadoop:hadoop-main': 'parent',
            'org.apache.hadoop:hadoop-yarn-server': 'parent', 'org.apache.hbase:hbase': 'parent',
            'org.apache.hive:hive': 'parent',
            'org.springframework:spring-framework-bom': 'bom',
            'org.jetbrains.kotlin:kotlin-stdlib-common 2.2.21': 'alias',
            'org.apache.directory.api:apache-ldap-api 1.0.0': 'alias',
            'org.hibernate:hibernate-core 6.0.0.Final': 'relocation',
        }
        for name, kind in expected.items():
            with self.subTest(name):
                self.assertEqual(acs.pom_kind(POMS[name])[1], kind)

    def test_a_relocation_counts_whatever_the_packaging(self):
        relocated = _pom('pom', b'<distributionManagement><relocation/></distributionManagement>')
        self.assertEqual(acs.pom_kind(relocated), ('pom', 'relocation'))

    def test_dependencies_outside_the_project_level_are_not_direct(self):
        pom = _pom('pom', b'<build><plugins><plugin>' + _deps('plugin-dep') + b'</plugin></plugins></build>'
                   b'<profiles><profile>' + _deps('profile-dep') + b'</profile></profiles>')
        self.assertEqual(acs.pom_kind(pom), ('pom', 'distribution'))

    def test_a_jar_pom_has_no_kind(self):
        self.assertEqual(acs.pom_kind(_pom()), ('jar', None))
        self.assertEqual(acs.pom_kind(_pom('bundle', _MODULES)), ('bundle', None))

    def test_not_xml(self):
        self.assertIsNone(acs.pom_kind(b'<project'))


class NarrowedAggregateTestCase(unittest.TestCase):

    def _fetch(self, pom, archives=(), exists=None):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        exists = exists or _exists(*archives)
        with mock.patch.object(acs, 'http_get', _http({'x-1.0.pom': ('ok', pom)})), \
                mock.patch.object(acs, 'http_exists', exists):
            status, paths, _source, error = acs.fetch_maven_paths(ctx, 'org.example:x', '1.0')
        self.assertIsNone(paths)
        return status, error, exists

    def test_a_tar_gz_alone_is_enough(self):
        status, error, exists = self._fetch(POMS['org.apache.tomcat:tomcat 10.1.53'], archives=('x-1.0.tar.gz',))
        self.assertEqual((status, error), (acs.AGGREGATE, 'jar 404; pom packaging=pom; pom=distribution; '
                                                          'archive=tar.gz'))
        self.assertEqual([c['url'].rsplit('/', 1)[-1] for c in exists.calls], ['x-1.0.zip', 'x-1.0.tar.gz'])

    def test_a_distribution_shape_without_an_archive_is_other(self):
        status, error, _exists_calls = self._fetch(POMS['org.apache.tomcat:tomcat 10.1.53'])
        self.assertEqual((status, error), ('not_found', 'jar 404; pom packaging=pom; pom=other; archive=none'))

    def test_an_archive_the_registry_does_not_answer_for_is_not_proof(self):
        status, error, _calls = self._fetch(POMS['org.apache.tomcat:tomcat 10.1.53'],
                                            exists=mock.Mock(return_value=None))
        self.assertEqual((status, error), ('not_found', 'jar 404; pom packaging=pom; pom=other; archive=unknown'))

    def test_every_other_pom_only_coordinate_stays_not_found_with_its_kind(self):
        for name, kind in (('org.jline:jline-parent', 'parent'), ('org.apache.hadoop:hadoop-main', 'parent'),
                           ('org.springframework:spring-framework-bom', 'bom'),
                           ('org.jetbrains.kotlin:kotlin-stdlib-common 2.2.21', 'alias'),
                           ('org.apache.directory.api:apache-ldap-api 1.0.0', 'alias'),
                           ('org.hibernate:hibernate-core 6.0.0.Final', 'relocation')):
            with self.subTest(name):
                # Even with an archive published: the shape decides first, and the archive is not asked about.
                status, error, exists = self._fetch(POMS[name], archives=('x-1.0.zip',))
                self.assertEqual(status, 'not_found')
                self.assertTrue(error.endswith(f'pom={kind}'), error)
                self.assertEqual(acs.recorded_pom_kind(error), kind)
                self.assertEqual(exists.calls, [])


class HttpExistsTestCase(unittest.TestCase):

    def _response(self, status):
        response = mock.MagicMock(status_code=status)
        response.__enter__.return_value = response
        return response

    def test_head_answers(self):
        for status, expected in ((200, True), (302, True), (404, False), (500, None), (403, None)):
            with self.subTest(status), mock.patch.object(acs.requests, 'head', return_value=self._response(status)), \
                    mock.patch.object(acs.requests, 'get', side_effect=AssertionError('no GET after a HEAD answer')):
                self.assertIs(acs.http_exists('https://repo.example/x.zip'), expected)

    def test_a_refused_head_falls_back_to_a_get_whose_body_is_never_read(self):
        streamed = self._response(200)
        with mock.patch.object(acs.requests, 'head', return_value=self._response(405)), \
                mock.patch.object(acs.requests, 'get', return_value=streamed) as get:
            self.assertTrue(acs.http_exists('https://repo.example/x.zip'))
        self.assertTrue(get.call_args.kwargs['stream'])
        streamed.iter_content.assert_not_called()
        streamed.content.__len__.assert_not_called()

    def test_a_network_error_is_no_answer(self):
        with mock.patch.object(acs.requests, 'head', side_effect=acs.requests.ConnectionError('down')):
            self.assertIsNone(acs.http_exists('https://repo.example/x.zip'))

    def test_the_profile_route_is_used(self):
        target = mock.Mock(base_url='https://nexus.example/repository/maven', headers={'X-Token': 't'}, auth=('u', 'p'), verify_tls=False, timeout=5)
        with mock.patch.object(acs.requests, 'head', return_value=self._response(200)) as head:
            acs.http_exists('https://nexus.example/x.zip', target=target)
        self.assertEqual(head.call_args.kwargs['auth'], ('u', 'p'))
        self.assertEqual(head.call_args.kwargs['headers'].get('X-Token'), 't')


class ParentPomTestCase(_DbCase):
    """A GHSA that names a parent (`jline-parent`) means the whole project: no longer neutral."""

    def _finding_and_verdict(self, names):
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        f = NativeFinding(title='jline - CVE', severity='High', active=True, false_p=False, duplicate=False,
                          out_of_scope=False, risk_accepted=False, component_name='jline-reader',
                          component_version='3.20.0', cve='CVE-2023-0001', file_path='pom.xml', test_id=self.test.id,
                          tags=['sca', 'ecosystem:maven', 'purl-namespace:org.jline'])
        self.db.session.add(f)
        self.db.session.flush()
        verdict = NativeFindingAdvisoryVerdict(
            finding_id=f.id, ecosystem='maven', cve=f.cve, verdict='mismatch', advisory_ids=['GHSA-x'],
            advisory_packages=[{'canonical_ecosystem': 'maven', 'name': n, 'vulnerable_version_range': '= 3.20.0'}
                               for n in names],
            advisory_data_as_of=acs._now())
        self.db.session.add(verdict)
        self.db.session.commit()
        return f, verdict

    def test_a_parent_next_to_a_disjoint_package_leaves_it_to_a_person(self):
        finding, verdict = self._finding_and_verdict(['org.jline:jline-parent', 'org.jline:jline-terminal'])
        routes = {'jline-reader-3.20.0.jar': ('ok', _jar(['org/jline/reader/R.class'])),
                  'jline-terminal-3.20.0.jar': ('ok', _jar(['org/jline/terminal/T.class'])),
                  'jline-parent-3.20.0.pom': ('ok', POMS['org.jline:jline-parent'])}
        with mock.patch.object(acs, 'http_get', _http(routes)), \
                mock.patch.object(acs, 'http_exists', _exists('jline-parent-3.20.0.zip')), \
                mock.patch.dict(acs._VERSION_LISTERS, {'maven': lambda ctx, package: ['3.20.0']}):
            result, evidence = acs.check_finding(self._ctx(), finding, verdict)
        by_package = {e['advisory_package']: e for e in evidence}
        self.assertEqual(by_package['org.jline:jline-terminal']['outcome'], acs.DISJOINT)
        parent = by_package['org.jline:jline-parent']
        self.assertEqual((parent['outcome'], parent['missing'], parent['pom_kind']),
                         (acs.UNAVAILABLE, 'advisory', 'parent'))
        self.assertEqual(result, acs.UNDECIDED)
        self.assertEqual(self._row('org.jline:jline-parent').status, 'not_found')
        self.assertIn('pom=parent', self._row('org.jline:jline-parent').error)

    def test_an_aggregate_row_from_the_first_rule_is_read_once_more(self):
        from models.native import NativeArtifactContentIndex
        # Round one wrote `aggregate` for any packaging=pom, without the POM kind.
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact='org.apache.hadoop:hadoop-main', version='3.3.6', status='aggregate',
            source='public', error='jar 404; pom packaging=pom', fetched_at=acs._now() - timedelta(days=1)))
        self.db.session.commit()
        get = _http({'hadoop-main-3.3.6.pom': ('ok', POMS['org.apache.hadoop:hadoop-main'])})
        with mock.patch.object(acs, 'http_get', get), mock.patch.object(acs, 'http_exists', _exists()):
            ctx = self._ctx()
            acs.artifact_paths(ctx, 'maven', 'org.apache.hadoop:hadoop-main', '3.3.6')
            acs.artifact_paths(self._ctx(), 'maven', 'org.apache.hadoop:hadoop-main', '3.3.6')
        self.assertEqual(len(get.calls), 2, 'jar and POM once; the rewritten row is not read again')
        row = self._row('org.apache.hadoop:hadoop-main')
        self.assertEqual((row.status, row.error), ('not_found', 'jar 404; pom packaging=pom; pom=parent'))
        self.assertEqual(ctx.pom_kinds[('maven', 'org.apache.hadoop:hadoop-main', '3.3.6')], 'parent')

    def test_an_aggregate_row_from_the_first_rule_that_cannot_be_read_again_is_not_neutral(self):
        from models.native import NativeArtifactContentIndex
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact='org.apache.tomcat:tomcat', version='10.1.53', status='aggregate',
            source='public', error='jar 404; pom packaging=pom', fetched_at=acs._now()))
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem='maven', artifact='org.apache.tomcat.embed:tomcat-embed-core', version='10.1.53', status='ok',
            source='public', entry_count=1, paths_gz=acs.pack_paths({'a/B.class'}), fetched_at=acs._now()))
        self.db.session.commit()
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=False)
        with mock.patch.dict(acs._VERSION_LISTERS, {'maven': mock.Mock(side_effect=AssertionError('no route'))}):
            ctx.versions_cache[('maven', 'org.apache.tomcat:tomcat')] = ['10.1.53']
            result = acs.check_pair(ctx, 'maven', 'org.apache.tomcat.embed:tomcat-embed-core', '10.1.53',
                                    'org.apache.tomcat:tomcat', ['= 10.1.53'])
        self.assertEqual((result['outcome'], result['missing']), (acs.UNAVAILABLE, 'advisory'))


if __name__ == '__main__':
    unittest.main()
