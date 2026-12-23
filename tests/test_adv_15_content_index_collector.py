"""ADV-15 step (d): `scan-runner/runner.py content-index`, the collector of the `content_index` upload.

Plan: internal plan ADV-15 (Toplayıcı, K7). Everything runs on synthetic trees in a
temporary directory: a Maven repository and a Gradle cache with small jars, a site-packages with RECORD files, a
`node_modules` with and without `bundleDependencies`. Checked here:
- what is looked up: only the packages the report names with a vulnerability, in the report's own path first (Trivy's
  PkgPath, only when it is that artifact), then ~/.m2, then the Gradle cache; a package not found has no line;
- the file is what `services/scan_content_index_service.read_content_index` reads: round trip, paths normalized by the
  server's own rules, deterministic bytes (a retried upload is an idempotent replay);
- the server's limits hold on the collector's side too, so one oversized artifact is left out and never makes the
  server refuse the whole file (the limits are the server's constants, compared here);
- npm: a nested `node_modules` is read only for the package's `bundleDependencies` (K7);
- the report formats: each of the eight software-composition scanners, against the repository's own parser fixtures.
No database and no network.
"""
import gzip
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import scan_content_index_service as server

ROOT = Path(__file__).resolve().parent.parent
RUNNER_PATH = ROOT / 'scan-runner' / 'runner.py'
FIXTURES = ROOT / 'tests' / 'fixtures' / 'parsers'


def _load():
    spec = importlib.util.spec_from_file_location('scan_runner_content_index', RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load()

NETTY = ('io.netty:netty-codec-http', '4.1.132.Final')
LOG4J = ('org.apache.logging.log4j:log4j-core', '2.14.1')


def make_jar(path, names):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, 'w') as archive:
        for name in names:
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), b'x')   # same names, same bytes
    return path


def write_json(path, data):
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(data, handle)
    return path


def trivy(*vulnerabilities, type_='jar'):
    return {'SchemaVersion': 2, 'ArtifactName': '.', 'Results': [
        {'Class': 'lang-pkgs', 'Type': type_, 'Target': 'x', 'Vulnerabilities': list(vulnerabilities)}]}


def trivy_vuln(name, version, path=None):
    vuln = {'VulnerabilityID': 'CVE-2025-0001', 'PkgName': name, 'InstalledVersion': version, 'Severity': 'HIGH'}
    if path:
        vuln['PkgPath'] = path
    return vuln


class Tree:
    """A temporary machine: HOME with `.m2` and `.gradle`, a checkout with node_modules and a virtualenv."""

    def __init__(self, case):
        self.root = tempfile.mkdtemp(prefix='content-index-')
        case.addCleanup(self._remove)
        self.home = os.path.join(self.root, 'home')
        self.checkout = os.path.join(self.root, 'checkout')
        self.m2 = os.path.join(self.home, '.m2', 'repository')
        self.gradle = os.path.join(self.home, '.gradle', 'caches', 'modules-2', 'files-2.1')
        self.site = os.path.join(self.checkout, '.venv', 'lib', 'python3.13', 'site-packages')
        self.node = os.path.join(self.checkout, 'node_modules')
        for path in (self.home, self.checkout):
            os.makedirs(path)
        self.output = os.path.join(self.root, 'out', 'content-index.jsonl.gz')

    def _remove(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def maven(self, coordinate, names=('io/netty/Class.class', 'META-INF/MANIFEST.MF')):
        package, version = coordinate
        group, artifact = package.split(':')
        return make_jar(os.path.join(self.m2, *group.split('.'), artifact, version, f'{artifact}-{version}.jar'), names)

    def gradle_jar(self, coordinate, names, digest='abc123', file_name=None):
        package, version = coordinate
        group, artifact = package.split(':')
        return make_jar(os.path.join(self.gradle, group, artifact, version, digest, file_name or f'{artifact}-{version}.jar'),
                        names)

    def dist_info(self, name, version, rows, site=None):
        directory = os.path.join(site or self.site, f'{name}-{version}.dist-info')
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, 'RECORD'), 'w', encoding='utf-8', newline='') as handle:
            handle.write(''.join(f'{row}\n' for row in rows))
        return directory

    def npm(self, name, files, manifest=None, base=None):
        directory = os.path.join(base or self.node, *name.split('/'))
        os.makedirs(directory, exist_ok=True)
        write_json(os.path.join(directory, 'package.json'), {'name': name, 'version': '1.0.0', **(manifest or {})})
        for file_name in files:
            path = os.path.join(directory, file_name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'w') as handle:
                handle.write('x')
        return directory

    def report(self, data, name='report.json'):
        return write_json(os.path.join(self.checkout, name), data)

    def collect(self, data=None, report_format='auto', packages=None, **overrides):
        if packages is None:
            packages = runner.read_report_packages(self.report(data), report_format)
        kwargs = dict(root=self.checkout, m2=self.m2, gradle=self.gradle, site_packages=[self.site],
                      node_modules=[self.node])
        kwargs.update(overrides)
        return runner.build_content_index(packages, self.output, **kwargs)

    def lines(self):
        if not os.path.exists(self.output):
            return []
        opener = gzip.open if self.output.endswith('.gz') else open
        with opener(self.output, 'rt', encoding='utf-8') as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def read_with_server(self):
        with open(self.output, 'rb') as handle:
            return server.read_content_index(handle)


def by_package(lines):
    return {(line['ecosystem'], line['package'], line['version']): line for line in lines}


class MavenAndGradleTest(unittest.TestCase):

    def setUp(self):
        self.tree = Tree(self)

    def test_a_package_is_read_from_the_maven_repository(self):
        jar = self.tree.maven(NETTY, ['io/netty/handler/codec/http/HttpObjectDecoder.class', 'META-INF/MANIFEST.MF'])
        report = self.tree.collect(trivy(trivy_vuln(*NETTY)))
        (line,) = self.tree.lines()
        self.assertEqual(line['ecosystem'], 'maven')
        self.assertEqual((line['package'], line['version']), NETTY)
        self.assertEqual(line['entries'], ['io/netty/handler/codec/http/HttpObjectDecoder.class', 'META-INF/MANIFEST.MF'])
        self.assertEqual(line['sha256'], hashlib.sha256(Path(jar).read_bytes()).hexdigest())
        self.assertEqual((report['wanted'], report['listed'], report['not_found']), (1, 1, []))

    def test_a_package_is_read_from_the_gradle_cache_and_its_sources_jar_is_not_taken(self):
        self.tree.gradle_jar(LOG4J, ['org/apache/logging/log4j/core/Logger.class'], digest='aaa')
        self.tree.gradle_jar(LOG4J, ['org/apache/logging/log4j/core/Logger.java'], digest='bbb',
                             file_name='log4j-core-2.14.1-sources.jar')
        self.tree.collect(trivy(trivy_vuln(*LOG4J)))
        (line,) = self.tree.lines()
        self.assertEqual(line['entries'], ['org/apache/logging/log4j/core/Logger.class'])

    def test_the_maven_repository_comes_before_the_gradle_cache(self):
        self.tree.maven(LOG4J, ['from/Maven.class'])
        self.tree.gradle_jar(LOG4J, ['from/Gradle.class'])
        self.tree.collect(trivy(trivy_vuln(*LOG4J)))
        self.assertEqual(self.tree.lines()[0]['entries'], ['from/Maven.class'])

    def test_two_different_jars_of_one_version_in_the_gradle_cache_answer_for_neither(self):
        self.tree.gradle_jar(LOG4J, ['a/A.class'], digest='aaa')
        self.tree.gradle_jar(LOG4J, ['b/B.class'], digest='bbb')
        report = self.tree.collect(trivy(trivy_vuln(*LOG4J)))
        self.assertEqual(self.tree.lines(), [])
        self.assertEqual(len(report['skipped']), 1)
        self.assertIn('two different jars', report['skipped'][0])

    def test_the_same_jar_under_two_hash_directories_is_one_answer(self):
        self.tree.gradle_jar(LOG4J, ['a/A.class'], digest='aaa')
        self.tree.gradle_jar(LOG4J, ['a/A.class'], digest='bbb')
        self.tree.collect(trivy(trivy_vuln(*LOG4J)))
        self.assertEqual(len(self.tree.lines()), 1)

    def test_a_package_that_is_not_in_the_cache_has_no_line_not_an_empty_one(self):
        report = self.tree.collect(trivy(trivy_vuln(*NETTY)))
        self.assertEqual(self.tree.lines(), [])
        self.assertEqual(report['not_found'], ['io.netty:netty-codec-http@4.1.132.Final'])
        self.assertFalse(os.path.exists(self.tree.output), 'nothing found, no file')
        self.assertFalse(os.path.exists(self.tree.output + '.partial'))

    def test_only_the_packages_the_report_names_are_looked_up(self):
        self.tree.maven(NETTY)
        self.tree.maven(LOG4J)
        self.tree.collect(trivy(trivy_vuln(*NETTY)))
        self.assertEqual([line['package'] for line in self.tree.lines()], [NETTY[0]])

    def test_a_coordinate_that_would_leave_the_repository_is_not_looked_up(self):
        outside = os.path.join(self.tree.root, 'secret')
        make_jar(os.path.join(outside, 'x-1.jar'), ['a/A.class'])
        packages = [runner.Wanted('maven', '../../../../secret:x', '1', []),
                    runner.Wanted('maven', 'g:../x', '1', []), runner.Wanted('maven', 'g:x', '../1', [])]
        report = self.tree.collect(packages=packages)
        self.assertEqual(self.tree.lines(), [])
        self.assertEqual(report['listed'], 0)

    def test_a_file_that_is_not_a_jar_is_left_out_and_named(self):
        path = self.tree.maven(NETTY)
        Path(path).write_bytes(b'not a zip')
        report = self.tree.collect(trivy(trivy_vuln(*NETTY)))
        self.assertEqual(self.tree.lines(), [])
        self.assertIn('not readable as a jar', report['skipped'][0])


class ReportPathTest(unittest.TestCase):
    """Trivy's PkgPath (and its kin) is preferred when it names this artifact's own file."""

    def setUp(self):
        self.tree = Tree(self)

    def test_a_path_the_report_gives_is_preferred_to_the_cache(self):
        self.tree.maven(NETTY, ['from/Cache.class'])
        built = make_jar(os.path.join(self.tree.checkout, 'lib', f'{NETTY[0].split(":")[1]}-{NETTY[1]}.jar'),
                         ['from/Report.class'])
        self.tree.collect(trivy(trivy_vuln(*NETTY, path='lib/netty-codec-http-4.1.132.Final.jar')))
        (line,) = self.tree.lines()
        self.assertEqual(line['entries'], ['from/Report.class'])
        self.assertEqual(line['sha256'], hashlib.sha256(Path(built).read_bytes()).hexdigest())

    def test_an_absolute_path_below_the_checkout_is_found_too(self):
        make_jar(os.path.join(self.tree.checkout, 'app', 'lib', 'netty-codec-http-4.1.132.Final.jar'), ['from/App.class'])
        self.tree.collect(trivy(trivy_vuln(*NETTY, path='/app/lib/netty-codec-http-4.1.132.Final.jar')))
        self.assertEqual(self.tree.lines()[0]['entries'], ['from/App.class'])

    def test_a_path_inside_a_fat_jar_is_not_a_file_and_the_cache_answers(self):
        self.tree.maven(NETTY, ['from/Cache.class'])
        make_jar(os.path.join(self.tree.checkout, 'app', 'app.jar'), ['BOOT-INF/lib/x.jar', 'org/springframework/Boot.class'])
        self.tree.collect(trivy(trivy_vuln(
            *NETTY, path='app/app.jar/BOOT-INF/lib/netty-codec-http-4.1.132.Final.jar')))
        self.assertEqual(self.tree.lines()[0]['entries'], ['from/Cache.class'])

    def test_the_outer_jar_is_never_taken_for_a_package_inside_it(self):
        """Trivy names the outer jar for a nested package; its file list is the application's, not the package's."""
        make_jar(os.path.join(self.tree.checkout, 'app.jar'), ['com/example/App.class'])
        report = self.tree.collect(trivy(trivy_vuln(*NETTY, path='app.jar')))
        self.assertEqual(self.tree.lines(), [])
        self.assertEqual(len(report['not_found']), 1)

    def test_a_pypi_path_picks_that_site_packages_not_the_first_one_found(self):
        other = os.path.join(self.tree.checkout, 'other', 'site-packages')
        self.tree.dist_info('requests', '2.31.0', ['requests/first.py,,'])
        directory = self.tree.dist_info('requests', '2.31.0', ['requests/second.py,,'], site=other)
        self.tree.collect(trivy(trivy_vuln('requests', '2.31.0',
                                           path=os.path.join(directory, 'METADATA')), type_='python-pkg'),
                          site_packages=[self.tree.site, other])
        self.assertEqual(self.tree.lines()[0]['entries'], ['requests/second.py'])

    def test_an_npm_path_picks_that_package_not_the_top_level_one(self):
        self.tree.npm('lodash', ['top.js'])
        nested = self.tree.npm('lodash', ['nested.js'], base=os.path.join(self.tree.checkout, 'packages', 'web', 'node_modules'))
        self.tree.collect(trivy(trivy_vuln('lodash', '1.0.0', path=os.path.join(nested, 'package.json')),
                                type_='node-pkg'))
        self.assertIn('package/nested.js', self.tree.lines()[0]['entries'])
        self.assertNotIn('package/top.js', self.tree.lines()[0]['entries'])


class PypiTest(unittest.TestCase):

    def setUp(self):
        self.tree = Tree(self)

    def test_an_installed_package_is_listed_from_its_record(self):
        self.tree.dist_info('requests', '2.31.0', [
            'requests/__init__.py,sha256=aa,10', 'requests/api.py,sha256=bb,20',
            'requests-2.31.0.dist-info/METADATA,sha256=cc,30', 'requests-2.31.0.dist-info/RECORD,,',
            '../../../bin/normalizer,sha256=dd,5', '"requests/odd,name.py",sha256=ee,6'])
        self.tree.collect({'dependencies': [{'name': 'Requests', 'version': '2.31.0', 'vulns': [{'id': 'PYSEC-1'}]}]})
        (line,) = self.tree.lines()
        self.assertEqual((line['ecosystem'], line['package'], line['version']), ('pypi', 'Requests', '2.31.0'))
        self.assertEqual(line['entries'], ['requests/__init__.py', 'requests/api.py',
                                           'requests-2.31.0.dist-info/METADATA', 'requests-2.31.0.dist-info/RECORD',
                                           '../../../bin/normalizer', 'requests/odd,name.py'])
        self.assertNotIn('sha256', line, 'a RECORD is not an archive: no digest is invented')

    def test_names_compare_pep_503_normalized_and_a_trailing_zero_is_the_same_version(self):
        self.tree.dist_info('typing_extensions', '4.12.0', ['typing_extensions.py,,'])
        self.tree.collect({'dependencies': [{'name': 'Typing-Extensions', 'version': '4.12', 'vulns': [1]}]})
        self.assertEqual(len(self.tree.lines()), 1)

    def test_another_version_installed_is_not_this_package(self):
        self.tree.dist_info('requests', '2.30.0', ['requests/__init__.py,,'])
        report = self.tree.collect({'dependencies': [{'name': 'requests', 'version': '2.31.0', 'vulns': [1]}]})
        self.assertEqual((self.tree.lines(), len(report['not_found'])), ([], 1))

    def test_a_dist_info_without_a_record_is_not_a_list(self):
        os.makedirs(os.path.join(self.tree.site, 'requests-2.31.0.dist-info'))
        report = self.tree.collect({'dependencies': [{'name': 'requests', 'version': '2.31.0', 'vulns': [1]}]})
        self.assertEqual((self.tree.lines(), len(report['not_found'])), ([], 1))

    def test_the_virtualenv_inside_the_checkout_is_found_without_a_flag(self):
        self.tree.dist_info('requests', '2.31.0', ['requests/__init__.py,,'])
        found = runner.discover_site_packages(self.tree.checkout, {})
        self.assertIn(self.tree.site, found)

    def test_the_search_does_not_enter_node_modules_or_go_too_deep(self):
        hidden = os.path.join(self.tree.checkout, 'node_modules', 'x', 'site-packages')
        deep = os.path.join(self.tree.checkout, *'abcdefghij', 'site-packages')
        os.makedirs(hidden)
        os.makedirs(deep)
        found = runner.discover_site_packages(self.tree.checkout, {})
        self.assertNotIn(hidden, found)
        self.assertNotIn(deep, found)


class NpmTest(unittest.TestCase):
    """K7: a nested node_modules is read only for the package's own bundleDependencies."""

    def setUp(self):
        self.tree = Tree(self)

    def _entries(self, name, version='1.0.0'):
        self.tree.collect({'auditReportVersion': 2, 'vulnerabilities': {name: {'name': name, 'nodes': [f'node_modules/{name}']}}})
        return by_package(self.tree.lines())[('npm', name, version)]['entries']

    def test_a_plain_package_is_its_files_under_package(self):
        self.tree.npm('plain', ['index.js', 'lib/util.js'])
        self.assertEqual(sorted(self._entries('plain')),
                         ['package/index.js', 'package/lib/util.js', 'package/package.json'])

    def test_a_nested_package_the_installer_placed_is_not_bundled(self):
        """A version that could not be deduplicated sits in node_modules/<pkg>/node_modules; it is not in the tarball."""
        directory = self.tree.npm('host', ['index.js'])
        self.tree.npm('dedup', ['dedup.js'], base=os.path.join(directory, 'node_modules'))
        entries = self._entries('host')
        self.assertFalse([e for e in entries if 'node_modules' in e], entries)

    def test_a_listed_bundled_dependency_is_taken_and_a_stray_next_to_it_is_not(self):
        directory = self.tree.npm('bundler', ['index.js'], manifest={'bundleDependencies': ['inner', '@sc/scoped']})
        nested = os.path.join(directory, 'node_modules')
        self.tree.npm('inner', ['inner.js'], base=nested)
        self.tree.npm('@sc/scoped', ['s.js'], base=nested)
        self.tree.npm('stray', ['stray.js'], base=nested)
        entries = self._entries('bundler')
        self.assertIn('package/node_modules/inner/inner.js', entries)
        self.assertIn('package/node_modules/@sc/scoped/s.js', entries)
        self.assertFalse([e for e in entries if 'stray' in e], entries)

    def test_the_older_spelling_and_true_mean_the_same(self):
        directory = self.tree.npm('old', [], manifest={'bundledDependencies': ['inner']})
        self.tree.npm('inner', ['inner.js'], base=os.path.join(directory, 'node_modules'))
        self.assertIn('package/node_modules/inner/inner.js', self._entries('old'))
        every = self.tree.npm('every', [], manifest={'bundleDependencies': True, 'dependencies': {'inner': '*'}})
        self.tree.npm('inner', ['inner.js'], base=os.path.join(every, 'node_modules'))
        self.tree.npm('stray', ['x.js'], base=os.path.join(every, 'node_modules'))
        entries = self._entries('every')
        self.assertIn('package/node_modules/inner/inner.js', entries)
        self.assertFalse([e for e in entries if 'stray' in e])

    def test_a_bundled_dependencys_own_bundle_is_followed_and_nothing_deeper_is(self):
        top = self.tree.npm('top', [], manifest={'bundleDependencies': ['mid']})
        mid = self.tree.npm('mid', [], manifest={'bundleDependencies': ['leaf']}, base=os.path.join(top, 'node_modules'))
        self.tree.npm('leaf', ['leaf.js'], base=os.path.join(mid, 'node_modules'))
        self.tree.npm('other', ['o.js'], base=os.path.join(mid, 'node_modules'))
        deep = os.path.join(top, 'docs', 'node_modules', 'trash')
        os.makedirs(deep)
        Path(deep, 'x.js').write_text('x')
        entries = self._entries('top')
        self.assertIn('package/node_modules/mid/node_modules/leaf/leaf.js', entries)
        self.assertFalse([e for e in entries if 'other' in e or 'trash' in e], entries)

    def test_the_bundled_names_are_not_trusted_as_paths(self):
        directory = self.tree.npm('evil', ['index.js'], manifest={'bundleDependencies': ['../../escape', '/etc', 'a/../b']})
        os.makedirs(os.path.join(self.tree.checkout, 'escape'))
        Path(self.tree.checkout, 'escape', 'secret.js').write_text('x')
        self.assertEqual(runner.bundled_names(runner._read_json(os.path.join(directory, 'package.json'))), [])
        self.assertFalse([e for e in self._entries('evil') if 'secret' in e])

    def test_a_scoped_package_and_a_symlink_that_would_leave_the_package(self):
        directory = self.tree.npm('@scope/pkg', ['a.js'])
        outside = os.path.join(self.tree.root, 'outside')
        os.makedirs(outside)
        Path(outside, 'leak.js').write_text('x')
        os.symlink(outside, os.path.join(directory, 'link'))
        self.tree.collect({'auditReportVersion': 2, 'vulnerabilities': {'@scope/pkg': {'name': '@scope/pkg', 'nodes': []}}})
        entries = by_package(self.tree.lines())[('npm', '@scope/pkg', '1.0.0')]['entries']
        self.assertIn('package/a.js', entries)
        self.assertFalse([e for e in entries if 'leak' in e or 'link' in e], entries)

    def test_the_version_comes_from_the_installed_package_and_must_be_the_reported_one(self):
        self.tree.npm('plain', ['index.js'], manifest={'version': '2.0.0'})
        report = self.tree.collect(packages=[runner.Wanted('npm', 'plain', '1.0.0', [])])
        self.assertEqual((self.tree.lines(), len(report['not_found'])), ([], 1))
        self.tree.collect(packages=[runner.Wanted('npm', 'plain', '2.0.0', [])])
        self.assertEqual(len(self.tree.lines()), 1)

    def test_a_package_json_that_names_another_package_is_not_this_package(self):
        directory = self.tree.npm('alias', ['index.js'])
        write_json(os.path.join(directory, 'package.json'), {'name': 'something-else', 'version': '1.0.0'})
        report = self.tree.collect(packages=[runner.Wanted('npm', 'alias', '1.0.0', [])])
        self.assertEqual((self.tree.lines(), len(report['not_found'])), ([], 1))


class RoundTripTest(unittest.TestCase):
    """What the collector writes is what the server reads."""

    def setUp(self):
        self.tree = Tree(self)
        self.tree.maven(NETTY, ['io/netty/handler/codec/http/HttpObjectDecoder.class', 'META-INF/MANIFEST.MF',
                                'module-info.class', 'META-INF/versions/9/module-info.class'])
        self.tree.gradle_jar(LOG4J, ['org/apache/logging/log4j/core/Logger.class'])
        self.tree.dist_info('requests', '2.31.0', ['requests/__init__.py,sha256=aa,1', 'requests-2.31.0.dist-info/RECORD,,',
                                                   '../../../bin/normalizer,,'])
        directory = self.tree.npm('bundler', ['index.js'], manifest={'bundleDependencies': ['inner']})
        self.tree.npm('inner', ['inner.js'], base=os.path.join(directory, 'node_modules'))
        self.packages = [runner.Wanted('maven', *NETTY, hints=[]), runner.Wanted('maven', *LOG4J, hints=[]),
                         runner.Wanted('pypi', 'requests', '2.31.0'), runner.Wanted('npm', 'bundler', '1.0.0')]

    def test_the_server_reads_every_line_and_normalizes_the_names_with_its_own_rules(self):
        self.tree.collect(packages=self.packages)
        index = self.tree.read_with_server()
        self.assertEqual((index.refused, index.differing, index.empty), (False, [], 0))
        self.assertEqual({(a.ecosystem, a.package, a.version) for a in index.artifacts},
                         {('maven', NETTY[0], NETTY[1]), ('maven', LOG4J[0], LOG4J[1]),
                          ('pypi', 'requests', '2.31.0'), ('npm', 'bundler', '1.0.0')})
        from services.advisory_content_service import unpack_paths
        paths = {a.package: unpack_paths(a.paths_gz) for a in index.artifacts}
        self.assertEqual(paths[NETTY[0]], {'io/netty/handler/codec/http/HttpObjectDecoder.class'})
        self.assertEqual(paths['requests'], {'requests/__init__.py'})
        self.assertEqual(paths['bundler'], {'package/index.js', 'package/package.json', 'package/node_modules/inner/inner.js',
                                            'package/node_modules/inner/package.json'})
        sha = {a.package: a.sha256 for a in index.artifacts}
        self.assertEqual(sha[NETTY[0]], by_package(self.tree.lines())[('maven',) + NETTY]['sha256'])
        self.assertIsNone(sha['requests'])
        self.assertEqual(index.sha256, hashlib.sha256(Path(self.tree.output).read_bytes()).hexdigest())

    def test_a_bundled_package_reads_as_bundled_and_a_plain_one_does_not(self):
        """The reason for K7, end to end: `compare_npm` finds `/node_modules/<name>/` only for what was bundled."""
        from services.advisory_content_service import BUNDLED, DISJOINT, compare_npm, unpack_paths
        self.tree.collect(packages=self.packages)
        paths = {a.package: unpack_paths(a.paths_gz) for a in self.tree.read_with_server().artifacts}
        self.assertEqual(compare_npm(paths['bundler'], 'inner')['outcome'], BUNDLED)
        self.assertEqual(compare_npm(paths['bundler'], 'stray')['outcome'], DISJOINT)

    def test_the_same_machine_gives_the_same_bytes_so_a_retried_upload_is_a_replay(self):
        self.tree.collect(packages=self.packages)
        first = Path(self.tree.output).read_bytes()
        self.tree.collect(packages=list(reversed(self.packages)))
        self.assertEqual(Path(self.tree.output).read_bytes(), first)
        self.assertEqual(first[:2], b'\x1f\x8b')
        self.assertEqual(first[4:8], b'\x00\x00\x00\x00', 'no timestamp in the gzip header')

    def test_a_name_that_ends_in_gz_is_gzipped_and_any_other_is_plain_json_lines(self):
        self.tree.output = os.path.join(self.tree.root, 'out', 'index.jsonl')
        self.tree.collect(packages=self.packages)
        text = Path(self.tree.output).read_text(encoding='utf-8')
        self.assertEqual(len(text.splitlines()), 4)
        self.assertEqual(len(self.tree.read_with_server().artifacts), 4)

    def test_a_package_listed_twice_in_a_report_is_one_line(self):
        self.tree.collect(packages=self.packages + [runner.Wanted('maven', *NETTY, hints=['x.jar'])])
        self.assertEqual(len(self.tree.lines()), 4)


class LimitsTest(unittest.TestCase):
    """The collector keeps to the server's limits, so one oversized artifact cannot get the whole file refused (422)."""

    def setUp(self):
        self.tree = Tree(self)

    def test_the_limits_are_the_servers(self):
        self.assertEqual(runner.INDEX_MAX_ARTIFACTS, server.MAX_ARTIFACTS)
        self.assertEqual(runner.INDEX_MAX_ARTIFACTS, 5_000)
        self.assertEqual(runner.INDEX_MAX_ENTRIES, server.MAX_ENTRIES)
        self.assertEqual(runner.INDEX_MAX_ENTRIES, 200_000)
        self.assertEqual(runner.INDEX_MAX_LINE_BYTES, server.MAX_LINE_BYTES)
        self.assertEqual(runner.INDEX_MAX_UNPACKED_BYTES, server.MAX_UNPACKED_BYTES)
        self.assertEqual(runner.INDEX_MAX_PACKAGE_CHARS, server.MAX_PACKAGE_CHARS)
        self.assertEqual(runner.INDEX_MAX_VERSION_CHARS, server.MAX_VERSION_CHARS)

    def _record(self, count):
        rows = [f'pkg/m{i}.py,,' for i in range(count)]
        self.tree.dist_info('big', '1.0', rows)

    def test_an_artifact_at_the_entry_limit_is_listed_and_one_above_it_is_left_out_and_named(self):
        self._record(runner.INDEX_MAX_ENTRIES)
        self.tree.dist_info('over', '1.0', [f'over/m{i}.py,,' for i in range(runner.INDEX_MAX_ENTRIES + 1)])
        self.tree.dist_info('small', '1.0', ['small/a.py,,'])
        report = self.tree.collect(packages=[runner.Wanted('pypi', 'big', '1.0'), runner.Wanted('pypi', 'over', '1.0'),
                                             runner.Wanted('pypi', 'small', '1.0')])
        self.assertEqual({line['package'] for line in self.tree.lines()}, {'big', 'small'})
        self.assertEqual(len(report['skipped']), 1)
        self.assertIn('over@1.0', report['skipped'][0])
        self.assertIn('200000', report['skipped'][0])
        index = self.tree.read_with_server()     # the file as a whole is accepted
        self.assertEqual(len(index.artifacts), 2)

    def test_a_jar_over_the_entry_limit_is_left_out(self):
        self.tree.maven(NETTY, ['a/A.class', 'b/B.class', 'c/C.class'])
        with mock.patch.object(runner, 'INDEX_MAX_ENTRIES', 2):
            report = self.tree.collect(trivy(trivy_vuln(*NETTY)))
        self.assertEqual(self.tree.lines(), [])
        self.assertIn('above the limit of 2', report['skipped'][0])

    def test_no_more_than_the_artifact_limit_is_written_and_the_rest_are_named(self):
        for index in range(4):
            self.tree.dist_info(f'p{index}', '1.0', [f'p{index}/a.py,,'])
        packages = [runner.Wanted('pypi', f'p{index}', '1.0') for index in range(4)]
        with mock.patch.object(runner, 'INDEX_MAX_ARTIFACTS', 3):
            report = self.tree.collect(packages=packages)
        self.assertEqual([line['package'] for line in self.tree.lines()], ['p0', 'p1', 'p2'])
        self.assertEqual(report['listed'], 3)
        self.assertIn('p3@1.0: over 3 artifacts', report['skipped'])

    def test_a_line_over_the_line_limit_and_a_file_over_the_unpacked_limit_are_not_written(self):
        self.tree.dist_info('wide', '1.0', ['wide/' + 'x' * 100 + '.py,,'])
        self.tree.dist_info('narrow', '1.0', ['n.py,,'])
        packages = [runner.Wanted('pypi', 'narrow', '1.0'), runner.Wanted('pypi', 'wide', '1.0')]
        with mock.patch.object(runner, 'INDEX_MAX_LINE_BYTES', 150):
            report = self.tree.collect(packages=packages)
        self.assertEqual([line['package'] for line in self.tree.lines()], ['narrow'])
        self.assertIn('above 150', report['skipped'][0])
        with mock.patch.object(runner, 'INDEX_MAX_UNPACKED_BYTES', 200):
            report = self.tree.collect(packages=packages)
        self.assertEqual([line['package'] for line in self.tree.lines()], ['narrow'])
        self.assertIn('200 bytes unpacked', report['skipped'][0])

    def test_a_name_or_version_the_server_would_refuse_is_left_out_instead_of_refusing_the_file(self):
        self.tree.dist_info('ok', '1.0', ['ok/a.py,,'])
        packages = [runner.Wanted('pypi', 'ok', '1.0'), runner.Wanted('pypi', 'n' * 301, '1.0'),
                    runner.Wanted('pypi', 'ok', '1' * 101)]
        report = self.tree.collect(packages=packages)
        self.assertEqual(len(self.tree.lines()), 1)
        self.assertEqual(len(report['skipped']), 2)
        self.tree.read_with_server()

    def test_a_file_name_with_stray_bytes_is_left_out_of_the_list(self):
        """npm file names come from the file system, where a name with stray bytes reads back with a surrogate: the
        server cannot take it (UTF-8), and one such name must not get the whole file refused."""
        self.assertEqual(runner._usable_names(['a/A.js', 'b/\udcff.js', '']), ['a/A.js'])


class ReportFormatTest(unittest.TestCase):
    """The eight software-composition formats, against the parser fixtures (real shapes)."""

    def read(self, folder, name, report_format='auto'):
        return runner.read_report_packages(str(FIXTURES / folder / name), report_format)

    def keys(self, packages):
        return {w.key for w in packages}

    def test_every_scanner_fixture_is_recognised(self):
        expected = {'Trivy Scan': 'trivy', 'Anchore Grype': 'grype', 'OSV Scan': 'osv',
                    'Dependency Check Scan': 'dependency-check', 'CycloneDX SBOM': 'cyclonedx',
                    'GitLab Dependency Scanning Report': 'gitlab', 'pip-audit Scan': 'pip-audit',
                    'NPM Audit v7+ Scan': 'npm-audit'}
        for folder, report_format in expected.items():
            with self.subTest(folder):
                with open(FIXTURES / folder / 'findings.json', encoding='utf-8') as handle:
                    self.assertEqual(runner.detect_report_format(json.load(handle)), report_format)
                self.assertTrue(self.read(folder, 'findings.json'), 'a report with findings names packages')
                if (FIXTURES / folder / 'empty.json').exists():     # Dependency-Check's clean fixture is XML
                    self.assertEqual(self.read(folder, 'empty.json'), [], 'a clean report names none')

    def test_trivy_reads_the_package_the_version_and_the_path(self):
        data = {'Results': [
            {'Type': 'jar', 'Vulnerabilities': [trivy_vuln('org.apache.logging.log4j:log4j-core', '2.25.3',
                                                           'app/app.jar/BOOT-INF/lib/log4j-core-2.25.3.jar')]},
            {'Type': 'poetry', 'Vulnerabilities': [trivy_vuln('Django', '4.2')]},
            {'Type': 'node-pkg', 'Vulnerabilities': [trivy_vuln('@sc/pkg', '1.0.0', 'x/node_modules/@sc/pkg/package.json')]},
            {'Type': 'debian', 'Vulnerabilities': [trivy_vuln('apt', '1.8')]},
            {'Type': 'jar', 'Vulnerabilities': [{'PkgName': 'artifact-only', 'InstalledVersion': '1',
                                                 'PkgIdentifier': {'PURL': 'pkg:maven/g.r/a@1'}}]},
            {'Type': 'jar', 'Packages': [{'Name': 'clean:pkg', 'Version': '1'}]}]}
        with tempfile.TemporaryDirectory() as directory:
            path = write_json(os.path.join(directory, 'r.json'), data)
            packages = runner.read_report_packages(path)
        self.assertEqual(self.keys(packages), {('maven', 'org.apache.logging.log4j:log4j-core', '2.25.3'),
                                               ('pypi', 'django', '4.2'), ('npm', '@sc/pkg', '1.0.0'),
                                               ('maven', 'g.r:a', '1')})
        log4j = next(w for w in packages if w.package.endswith('log4j-core'))
        self.assertEqual(log4j.hints, ['app/app.jar/BOOT-INF/lib/log4j-core-2.25.3.jar'])

    def test_purls(self):
        self.assertEqual(runner.parse_purl('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar'),
                         ('maven', 'org.apache.logging.log4j:log4j-core', '2.14.1'))
        self.assertEqual(runner.parse_purl('pkg:npm/%40scope/name@1.2.3'), ('npm', '@scope/name', '1.2.3'))
        self.assertEqual(runner.parse_purl('pkg:npm/@scope/name@1.2.3'), ('npm', '@scope/name', '1.2.3'))
        self.assertEqual(runner.parse_purl('pkg:pypi/authlib@1.7.0'), ('pypi', 'authlib', '1.7.0'))
        for text in ('pkg:deb/debian/apt@1.8', 'pkg:maven/artifact-only@1', 'pkg:pypi/x', 'x', None, 5):
            self.assertIsNone(runner.parse_purl(text))

    def test_dependency_check_names_the_jar_by_the_path_it_scanned(self):
        packages = self.read('Dependency Check Scan', 'findings.json')
        self.assertIn(('maven', 'org.example:example-core', '3.1.0'), self.keys(packages))
        jar = next(w for w in packages if w.package == 'org.example:example-core')
        self.assertEqual(jar.hints, ['/src/lib/example-core-3.1.0.jar'])

    def test_cyclonedx_takes_the_components_a_vulnerability_affects(self):
        data = {'bomFormat': 'CycloneDX', 'components': [
            {'bom-ref': 'a', 'purl': 'pkg:npm/vulnerable@1.0.0'}, {'bom-ref': 'b', 'purl': 'pkg:npm/clean@1.0.0'}],
            'vulnerabilities': [{'affects': [{'ref': 'a'}]}]}
        with tempfile.TemporaryDirectory() as directory:
            packages = runner.read_report_packages(write_json(os.path.join(directory, 'b.json'), data))
        self.assertEqual(self.keys(packages), {('npm', 'vulnerable', '1.0.0')})

    def test_gitlab_dependency_scanning_maps_the_package_manager_to_an_ecosystem(self):
        data = {'scan': {}, 'dependency_files': [{'path': 'svc/pom.xml', 'package_manager': 'maven'}],
                'vulnerabilities': [
                    {'location': {'file': 'svc/pom.xml', 'dependency': {'package': {'name': 'g:a'}, 'version': '1'}}},
                    {'location': {'file': 'package-lock.json', 'dependency': {'package': {'name': 'lodash'}, 'version': '4'}}},
                    {'location': {'file': 'Gemfile.lock', 'dependency': {'package': {'name': 'rails'}, 'version': '7'}}}]}
        with tempfile.TemporaryDirectory() as directory:
            packages = runner.read_report_packages(write_json(os.path.join(directory, 'g.json'), data))
        self.assertEqual(self.keys(packages), {('maven', 'g:a', '1'), ('npm', 'lodash', '4')})

    def test_pip_audit_takes_only_dependencies_with_vulnerabilities_and_the_legacy_list(self):
        data = {'dependencies': [{'name': 'a', 'version': '1', 'vulns': [{'id': 'x'}]},
                                 {'name': 'b', 'version': '1', 'vulns': []}, {'name': 'c', 'skip_reason': 'x'}]}
        with tempfile.TemporaryDirectory() as directory:
            packages = runner.read_report_packages(write_json(os.path.join(directory, 'p.json'), data))
            legacy = runner.read_report_packages(write_json(os.path.join(directory, 'l.json'), data['dependencies']))
        self.assertEqual(self.keys(packages), {('pypi', 'a', '1')})
        self.assertEqual(self.keys(legacy), {('pypi', 'a', '1')})

    def test_osv_reads_maven_pypi_and_npm_packages_with_vulnerabilities(self):
        data = {'results': [{'source': {'path': '/src/pom.xml'}, 'packages': [
            {'package': {'name': 'g:a', 'version': '1', 'ecosystem': 'Maven'}, 'vulnerabilities': [{'id': 'x'}]},
            {'package': {'name': 'x', 'version': '1', 'ecosystem': 'PyPI'}, 'vulnerabilities': []},
            {'package': {'name': 'y', 'version': '1', 'ecosystem': 'Go'}, 'vulnerabilities': [{'id': 'x'}]}]}]}
        with tempfile.TemporaryDirectory() as directory:
            packages = runner.read_report_packages(write_json(os.path.join(directory, 'o.json'), data))
        self.assertEqual(self.keys(packages), {('maven', 'g:a', '1')})

    def test_grype_reads_the_purl_and_the_locations(self):
        packages = self.read('Anchore Grype', 'findings.json')
        jar = next(w for w in packages if w.package == 'org.apache.logging.log4j:log4j-core')
        self.assertEqual(jar.version, '2.14.1')
        self.assertEqual(jar.hints, ['/app/lib/log4j-core-2.14.1.jar'])

    def test_npm_audit_reads_the_names_and_the_paths_not_a_version(self):
        packages = self.read('NPM Audit v7+ Scan', 'findings.json')
        self.assertTrue(packages)
        self.assertTrue(all(w.ecosystem == 'npm' and w.version is None for w in packages))

    def test_an_unreadable_report_is_an_error_with_a_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, body in (('text.json', 'not json'), ('xml.json', '<bom/>'), ('unknown.json', '{"x": 1}'),
                               ('number.json', '5')):
                Path(directory, name).write_text(body)
                with self.subTest(name):
                    with self.assertRaises(runner.IndexReportError):
                        runner.read_report_packages(os.path.join(directory, name))
            with self.assertRaises(runner.IndexReportError):
                runner.read_report_packages(os.path.join(directory, 'missing.json'))


class CommandLineTest(unittest.TestCase):
    """`runner.py content-index`, as the image's entrypoint (and CI) runs it."""

    def setUp(self):
        self.tree = Tree(self)

    def _run(self, *args, env=None):
        base = {k: v for k, v in os.environ.items() if not k.startswith(('SECOPS_', 'GRADLE', 'VIRTUAL_ENV'))}
        base['HOME'] = self.tree.home
        base.update(env or {})
        return subprocess.run([sys.executable, str(RUNNER_PATH), 'content-index', *args], cwd=self.tree.checkout, env=base,
                              capture_output=True, text=True, timeout=60)

    def test_the_default_cache_places_are_home_m2_home_gradle_and_the_checkout(self):
        self.tree.maven(NETTY)
        self.tree.gradle_jar(LOG4J, ['l/L.class'])
        self.tree.dist_info('requests', '2.31.0', ['requests/__init__.py,,'])
        self.tree.npm('plain', ['index.js'])
        report = self.tree.report({'Results': [{'Type': 'jar', 'Vulnerabilities': [
            trivy_vuln(*NETTY), trivy_vuln(*LOG4J)]}, {'Type': 'pip', 'Vulnerabilities': [trivy_vuln('requests', '2.31.0')]},
            {'Type': 'npm', 'Vulnerabilities': [trivy_vuln('plain', '1.0.0')]}]})
        result = self._run('--report', report, '--output', self.tree.output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.tree.lines()), 4)
        self.assertIn('4 of 4 packages listed (maven 2, npm 1, pypi 1)', result.stderr)
        self.assertIn(f'wrote {self.tree.output}', result.stderr)

    def test_the_cache_places_can_be_named_by_flag_or_environment(self):
        elsewhere = os.path.join(self.tree.root, 'elsewhere')
        jar = make_jar(os.path.join(elsewhere, 'm2', *NETTY[0].split(':')[0].split('.'), 'netty-codec-http', NETTY[1],
                                    f'netty-codec-http-{NETTY[1]}.jar'), ['a/A.class'])
        report = self.tree.report(trivy(trivy_vuln(*NETTY)))
        first = self._run('--report', report, '--output', self.tree.output, '--m2-repository', os.path.join(elsewhere, 'm2'))
        self.assertEqual((first.returncode, len(self.tree.lines())), (0, 1), first.stderr)
        os.remove(self.tree.output)
        second = self._run('--report', report, '--output', self.tree.output,
                           env={'SECOPS_M2_REPOSITORY': os.path.join(elsewhere, 'm2')})
        self.assertEqual((second.returncode, len(self.tree.lines())), (0, 1), second.stderr)
        self.assertTrue(os.path.isfile(jar))

    def test_nothing_found_exits_zero_writes_no_file_and_says_what_follows(self):
        report = self.tree.report(trivy(trivy_vuln(*NETTY)))
        result = self._run('--report', report, '--output', self.tree.output)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(os.path.exists(self.tree.output))
        self.assertIn('0 of 1 packages listed', result.stderr)
        self.assertIn('io.netty:netty-codec-http@4.1.132.Final', result.stderr)
        self.assertIn('stay undecided', result.stderr)

    def test_a_report_that_cannot_be_read_exits_two_with_a_reason(self):
        path = os.path.join(self.tree.checkout, 'bad.json')
        Path(path).write_text('<xml/>')
        result = self._run('--report', path, '--output', self.tree.output)
        self.assertEqual(result.returncode, 2)
        self.assertIn('is not JSON', result.stderr)
        self.assertFalse(os.path.exists(self.tree.output))

    def test_the_format_can_be_forced(self):
        report = self.tree.report({'dependencies': [{'name': 'a', 'version': '1', 'vulns': [1]}]})
        self.assertEqual(self._run('--report', report, '--output', self.tree.output, '--format', 'pip-audit').returncode, 0)
        self.assertEqual(self._run('--report', report, '--output', self.tree.output, '--format', 'nope').returncode, 2)

    def test_the_dispatcher_names_the_new_command(self):
        result = subprocess.run([sys.executable, str(RUNNER_PATH), 'nope'], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('content-index', result.stderr)


class DependencyFreeTest(unittest.TestCase):
    """The runner image has no third-party Python packages for this: the module imports the standard library only."""

    def test_the_runner_imports_only_the_standard_library(self):
        import ast
        tree = ast.parse(RUNNER_PATH.read_text(encoding='utf-8'))
        # An import inside `try: ... except ImportError` is optional: the runner works without it (DAST-20-E's YAML
        # reader runs in ZAP's image, which has PyYAML, and refuses a YAML document where it is missing).
        optional = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Try) and any(
                    {getattr(name, 'id', None) for name in (
                        handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type])}
                    & {'ImportError', 'ModuleNotFoundError'} for handler in node.handlers if handler.type):
                optional.update(id(inner) for statement in node.body for inner in ast.walk(statement))
        names = set()
        for node in ast.walk(tree):
            if id(node) in optional:
                continue
            if isinstance(node, ast.Import):
                names.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split('.')[0])
        # RUNNER-01 part 2.1: `runner_agent` is the package next to runner.py in the image (first party, itself standard
        # library only: the next test), imported only by the register, run and reset-token commands.
        self.assertEqual(names - set(sys.stdlib_module_names) - {'runner_agent'}, set())

    def test_the_runner_agent_package_imports_only_the_standard_library_and_itself(self):
        import ast
        package = RUNNER_PATH.parent / 'runner_agent'
        files = sorted(package.rglob('*.py'))
        self.assertTrue(files)
        for path in files:
            names = set()
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                if isinstance(node, ast.Import):
                    names.update(alias.name.split('.')[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    names.add(node.module.split('.')[0])
            with self.subTest(file=path.name):
                self.assertEqual(names - set(sys.stdlib_module_names) - {'runner_agent'}, set())


if __name__ == '__main__':
    unittest.main()
