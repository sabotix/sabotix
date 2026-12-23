"""ADV-08 — NuGet and Go package identity.

Advisory data is synced daily for npm, pypi, maven, nuget and go, but the
finding side only knew three ecosystems: NuGet and Go findings never got a
verdict, and 172 Go `stdlib` findings under esbuild's `node_modules` were judged
as the *npm* package `stdlib` (measured 2026-09-27, 21,591 active findings).

The resolver naming an ecosystem must not enrol its findings in No-Fix Auto-RA:
that is a separate user decision, so eligibility carries an explicit allow-list.
NuGet joined it on 2026-10-23 (NOFIX-REV-01 Q-A); Go and the rest are still out.
"""
import io
import json
import os
import sys
import unittest
from datetime import date
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402


def _finding(component_name, component_version='', file_path='', tags=None):
    """A resolver input; the resolver reads only these four attributes."""
    return SimpleNamespace(component_name=component_name, component_version=component_version,
                           file_path=file_path, tags=tags or [])


# ---------------------------------------------------------------------------
# Parsers — pure, no database
# ---------------------------------------------------------------------------

class PurlMappingTestCase(unittest.TestCase):

    def test_new_purl_types_map_to_canonical_advisory_names(self):
        from services.advisory_ecosystems import canonical_ecosystem
        from services.parsers.base import _PURL_TYPE_TO_ECOSYSTEM
        expected = {'nuget': 'nuget', 'golang': 'go', 'cargo': 'crates.io',
                    'gem': 'rubygems', 'composer': 'packagist',
                    'pypi': 'pypi', 'npm': 'npm', 'maven': 'maven'}
        for purl_type, ecosystem in expected.items():
            with self.subTest(purl_type=purl_type):
                self.assertEqual(_PURL_TYPE_TO_ECOSYSTEM[purl_type], ecosystem)
                # What n_advisory_intel stores, or the judge never finds a row.
                self.assertEqual(canonical_ecosystem(ecosystem), ecosystem)

    def test_every_trivy_fallback_value_is_canonical(self):
        from services.advisory_ecosystems import canonical_ecosystem
        from services.parsers.base import _TRIVY_TYPE_TO_ECOSYSTEM
        for result_type, ecosystem in _TRIVY_TYPE_TO_ECOSYSTEM.items():
            with self.subTest(result_type=result_type):
                self.assertEqual(canonical_ecosystem(ecosystem), ecosystem)


class TrivyEcosystemTestCase(unittest.TestCase):

    @staticmethod
    def _parse(result_type, vuln, target='target'):
        from services.parsers.trivy import TrivyParser
        payload = {'SchemaVersion': 2, 'ArtifactName': 'app:v1', 'Results': [{
            'Target': target, 'Class': 'lang-pkgs', 'Type': result_type,
            'Vulnerabilities': [dict({'VulnerabilityID': 'CVE-2026-0001', 'Severity': 'HIGH',
                                      'InstalledVersion': '1.0.0'}, **vuln)],
        }]}
        findings = TrivyParser().parse(io.BytesIO(json.dumps(payload).encode()), 'trivy.json')
        vulns = [f for f in findings if f.cve]
        assert len(vulns) == 1, findings
        return vulns[0]

    def test_purls_produce_ecosystem_tags(self):
        cases = (
            ('pkg:nuget/AutoMapper@12.0.1', 'AutoMapper', 'nuget'),
            ('pkg:golang/golang.org/x/crypto@v0.42.0', 'golang.org/x/crypto', 'go'),
            ('pkg:golang/stdlib@v1.23.12', 'stdlib', 'go'),
            ('pkg:cargo/openssl@0.10.55', 'openssl', 'crates.io'),
            ('pkg:gem/rack@2.2.3', 'rack', 'rubygems'),
            ('pkg:composer/symfony/http-kernel@5.4.0', 'symfony/http-kernel', 'packagist'),
        )
        for purl, name, ecosystem in cases:
            with self.subTest(purl=purl):
                pf = self._parse('unused-type', {'PkgName': name, 'PkgIdentifier': {'PURL': purl}})
                self.assertEqual(pf.ecosystem, ecosystem)
                self.assertIn(f'ecosystem:{ecosystem}', pf.tags)

    def test_existing_purls_are_unchanged(self):
        for purl, name, ecosystem in (
            ('pkg:pypi/requests@2.31.0', 'requests', 'pypi'),
            ('pkg:npm/lodash@4.17.21', 'lodash', 'npm'),
            ('pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@11.0.24', 'tomcat-embed-core', 'maven'),
        ):
            with self.subTest(purl=purl):
                pf = self._parse('unused-type', {'PkgName': name, 'PkgIdentifier': {'PURL': purl}})
                self.assertEqual(pf.ecosystem, ecosystem)

    def test_every_result_type_in_the_fallback_table(self):
        table = {
            'npm': 'npm', 'yarn': 'npm', 'pnpm': 'npm', 'bun': 'npm', 'node-pkg': 'npm',
            'pip': 'pypi', 'pipenv': 'pypi', 'poetry': 'pypi', 'uv': 'pypi',
            'pylock': 'pypi', 'python-pkg': 'pypi',
            'jar': 'maven', 'pom': 'maven', 'gradle': 'maven', 'sbt': 'maven', 'maven': 'maven',
            'nuget': 'nuget', 'dotnet-core': 'nuget', 'packages-props': 'nuget',
            'gomod': 'go', 'gobinary': 'go',
            'cargo': 'crates.io', 'rustbinary': 'crates.io',
            'bundler': 'rubygems', 'gemspec': 'rubygems',
            'composer': 'packagist', 'composer-vendor': 'packagist',
        }
        from services.parsers.base import _TRIVY_TYPE_TO_ECOSYSTEM
        self.assertEqual(_TRIVY_TYPE_TO_ECOSYSTEM, table)
        for result_type, ecosystem in table.items():
            with self.subTest(result_type=result_type):
                pf = self._parse(result_type, {'PkgName': 'pkg'})
                self.assertEqual(pf.ecosystem, ecosystem)
                self.assertIn(f'ecosystem:{ecosystem}', pf.tags)

    def test_an_unlisted_type_is_left_unknown(self):
        for result_type in ('conda-pkg', 'conan', 'cocoapods', 'swift', 'javascript'):
            with self.subTest(result_type=result_type):
                pf = self._parse(result_type, {'PkgName': 'pkg'})
                self.assertEqual(pf.ecosystem, '')
                self.assertFalse([t for t in pf.tags if t.startswith('ecosystem:')])


class DependencyCheckEcosystemTestCase(unittest.TestCase):

    def test_nuget_and_golang_purls_are_tagged(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        payload = {'dependencies': [
            {'fileName': 'MongoDB.Driver', 'filePath': '/b/App.csproj',
             'packages': [{'id': 'pkg:nuget/MongoDB.Driver@2.29.0'}],
             'vulnerabilities': [{'name': 'CVE-2026-0001', 'severity': 'HIGH', 'description': 'x'}]},
            {'fileName': 'crypto', 'filePath': '/b/go.mod',
             'packages': [{'id': 'pkg:golang/golang.org/x/crypto@v0.42.0'}],
             'vulnerabilities': [{'name': 'CVE-2026-0002', 'severity': 'HIGH', 'description': 'x'}]},
        ]}
        findings = DependencyCheckParser().parse(io.BytesIO(json.dumps(payload).encode()), 'dc.json')
        by_cve = {f.cve: f for f in findings}
        self.assertEqual(by_cve['CVE-2026-0001'].ecosystem, 'nuget')
        self.assertIn('ecosystem:nuget', by_cve['CVE-2026-0001'].tags)
        self.assertEqual(by_cve['CVE-2026-0002'].ecosystem, 'go')
        self.assertIn('purl-namespace:golang.org/x', by_cve['CVE-2026-0002'].tags)


# ---------------------------------------------------------------------------
# Resolver — pure, no database
# ---------------------------------------------------------------------------

class ResolverTestCase(unittest.TestCase):

    def _resolve(self, *args, **kwargs):
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        return resolve_ecosystem_and_package(_finding(*args, **kwargs))[:2]

    def test_go_stdlib_under_node_modules_is_go_not_npm(self):
        for path in ('app/node_modules/esbuild/bin/esbuild',
                     'app/node_modules/@esbuild/linux-x64/bin/esbuild'):
            with self.subTest(path=path):
                self.assertEqual(self._resolve('stdlib', 'v1.23.12', path), ('go', 'stdlib'))

    def test_go_module_path_in_a_binary(self):
        self.assertEqual(self._resolve('golang.org/x/crypto', 'v0.55.0', 'usr/local/bin/mc'),
                         ('go', 'golang.org/x/crypto'))

    def test_go_mod_manifest(self):
        self.assertEqual(self._resolve('golang.org/x/net', 'v0.55.0', 'gateway/go.mod'),
                         ('go', 'golang.org/x/net'))

    def test_deps_json_is_nuget_and_keeps_the_id_as_is(self):
        self.assertEqual(self._resolve('AutoMapper', '12.0.1', 'app/ExampleApp.Api.deps.json'),
                         ('nuget', 'AutoMapper'))

    def test_nuget_manifests(self):
        for path in ('/b/Api/Api.csproj', 'x/App.fsproj', 'x/App.vbproj', 'x/packages.lock.json',
                     'x/packages.config', 'x/Directory.Packages.props'):
            with self.subTest(path=path):
                self.assertEqual(self._resolve('MongoDB.Driver', '2.29.0', path)[0], 'nuget')

    def test_other_manifests(self):
        for path, ecosystem in (('Cargo.lock', 'crates.io'), ('app/Gemfile.lock', 'rubygems'),
                                ('x/foo.gemspec', 'rubygems'), ('composer.lock', 'packagist')):
            with self.subTest(path=path):
                self.assertEqual(self._resolve('pkg', '1.0.0', path)[0], ecosystem)

    def test_ecosystem_tag_is_applied_without_looking_at_the_path(self):
        self.assertEqual(
            self._resolve('AutoMapper', '12.0.1', 'app/node_modules/x', tags=['ecosystem:nuget']),
            ('nuget', 'AutoMapper'))
        self.assertEqual(self._resolve('stdlib', 'v1.23.12', '', tags=['ecosystem:go']),
                         ('go', 'stdlib'))

    def test_go_tag_rejoins_a_split_module_path(self):
        self.assertEqual(
            self._resolve('crypto', 'v0.42.0', '/b/go.mod',
                          tags=['ecosystem:go', 'purl-namespace:golang.org/x']),
            ('go', 'golang.org/x/crypto'))

    def test_ambiguous_input_is_none(self):
        for args in (
            ('minimatch', '3.1.2', 'minimatch:3.1.2'),   # Dependency-Check name:version path
            ('aiohttp', '3.9.0', 'python'),              # Trivy's `Python` is exact (ADV-18 names it pypi)
            ('stdlib', '1.0.0', 'lib/stdlib'),           # no Go `v` version
            ('foo/bar', '1.0.0', ''),                    # no host in the first element
            ('AutoMapper', '12.0.1', ''),
        ):
            with self.subTest(args=args):
                self.assertEqual(self._resolve(*args), (None, None))

    def test_npm_pypi_maven_heuristics_are_unchanged(self):
        self.assertEqual(self._resolve('lodash', '4.17.21', 'app/node_modules/lodash/package.json'),
                         ('npm', 'lodash'))
        self.assertEqual(self._resolve('@babel/core', '7.0.0', ''), ('npm', '@babel/core'))
        self.assertEqual(self._resolve('requests', '2.31.0', 'requirements.txt'), ('pypi', 'requests'))
        self.assertEqual(self._resolve('org.apache:foo', '1.0', ''), ('maven', 'org.apache:foo'))
        self.assertEqual(self._resolve('foo', '1.0', 'pom.xml'), (None, None))


# ---------------------------------------------------------------------------
# Verdicts and No-Fix — against the database
# ---------------------------------------------------------------------------

class _DbBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest)
        self.db = db
        product = NativeProduct(name='ADV-08')
        db.session.add(product); db.session.flush()
        project = NativeProject(name='adv08-project', prod_type_id=product.id)
        db.session.add(project); db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        db.session.add(env); db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool); db.session.flush()
        self.test = NativeTest(title='SCA', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, component_name, component_version, file_path, cve='CVE-2026-0001', **kw):
        from models.native import NativeFinding
        defaults = dict(title=f'{cve} in {component_name}', severity='High', active=True,
                        mitigated=None, false_p=False, duplicate=False, out_of_scope=False,
                        risk_accepted=False, component_name=component_name,
                        component_version=component_version, cve=cve, file_path=file_path,
                        test_id=self.test.id, date=date.today())
        defaults.update(kw)
        f = NativeFinding(**defaults)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    def _advisory(self, cve, ecosystem, package, advisory_id):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem,
                                                package_name=package, source='osv'))
        self.db.session.commit()


class VerdictTestCase(_DbBase):

    def _verdict(self, finding):
        from services.advisory_verdict_service import evaluate_single_finding
        return evaluate_single_finding(finding, self.db.session)

    def test_nuget_match_is_case_insensitive(self):
        self._advisory('CVE-2026-0001', 'nuget', 'automapper', 'GHSA-nuget-0001')
        res = self._verdict(self._finding('AutoMapper', '12.0.1', 'app/Api.deps.json'))
        self.assertEqual((res['ecosystem'], res['verdict']), ('nuget', 'match'))

    def test_nuget_mismatch(self):
        self._advisory('CVE-2026-0001', 'nuget', 'System.Text.Json', 'GHSA-nuget-0002')
        res = self._verdict(self._finding('AutoMapper', '12.0.1', 'app/Api.deps.json'))
        self.assertEqual((res['ecosystem'], res['verdict']), ('nuget', 'mismatch'))

    def test_go_stdlib_matches_the_osv_stdlib_row(self):
        self._advisory('CVE-2026-0001', 'go', 'stdlib', 'GO-2026-0001')
        # An npm row for the same CVE must not be what it is compared against.
        self._advisory('CVE-2026-0001', 'npm', 'esbuild', 'GHSA-npm-0001')
        res = self._verdict(self._finding('stdlib', 'v1.23.12', 'app/node_modules/esbuild/bin/esbuild'))
        self.assertEqual((res['ecosystem'], res['verdict']), ('go', 'match'))

    def test_unresolvable_identity_stays_insufficient(self):
        self._advisory('CVE-2026-0001', 'npm', 'minimatch', 'GHSA-npm-0002')
        res = self._verdict(self._finding('minimatch', '3.1.2', 'minimatch:3.1.2'))
        self.assertEqual(res['verdict'], 'insufficient_identity')

    def test_recompute_updates_a_stored_npm_verdict_and_keeps_human_action(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        self._advisory('CVE-2026-0001', 'go', 'stdlib', 'GO-2026-0001')
        f = self._finding('stdlib', 'v1.23.12', 'app/node_modules/esbuild/bin/esbuild')
        self.db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=f.id, ecosystem='npm', package_name='stdlib', cve='CVE-2026-0001',
            verdict='no_local_advisory', human_action='dismiss_fp', human_action_by_id='7'))
        self.db.session.commit()
        # The daily sweep's call: no finding_ids, every active CVE finding.
        recompute_advisory_verdicts(session=self.db.session)
        row = self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f.id).one()
        self.assertEqual((row.ecosystem, row.verdict), ('go', 'match'))
        self.assertEqual((row.human_action, row.human_action_by_id), ('dismiss_fp', '7'))


class NoFixScopeTestCase(_DbBase):

    def _eligible(self, finding):
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        return is_no_fix_eligible(finding, session=self.db.session)

    def test_a_nuget_finding_is_eligible_since_the_owner_added_nuget(self):
        f = self._finding('AutoMapper', '12.0.1', 'app/Api.deps.json', tags=['trivy', 'sca'],
                          mitigation='', risk_level='high')
        eligible, reason, _ = self._eligible(f)
        self.assertTrue(eligible, reason)

    def test_a_go_finding_is_not_eligible(self):
        f = self._finding('stdlib', 'v1.23.12', 'usr/bin/docker', tags=['trivy', 'sca'],
                          mitigation='', risk_level='high')
        eligible, reason, _ = self._eligible(f)
        self.assertFalse(eligible)
        self.assertIn("'go'", reason)

    def test_pypi_npm_maven_and_unresolved_are_unchanged(self):
        for name, path, tags in (
            ('requests', 'requirements.txt', ['sca']),
            ('lodash', 'package-lock.json', ['sca']),
            ('tomcat-embed-core', '', ['sca', 'ecosystem:maven',
                                       'purl-namespace:org.apache.tomcat.embed']),
            ('DOMPurify', 'swagger-ui-bundle.js', ['sca']),   # unresolved: probe path as before
        ):
            with self.subTest(name=name):
                f = self._finding(name, '1.0.0', path, tags=tags, mitigation='', risk_level='high')
                eligible, reason, _ = self._eligible(f)
                self.assertTrue(eligible, reason)


if __name__ == '__main__':
    unittest.main()
