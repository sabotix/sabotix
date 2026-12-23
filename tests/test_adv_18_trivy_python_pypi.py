"""ADV-18 — PyPI identity for Trivy's Python findings that carry no ecosystem tag.

Findings imported before the ecosystem tags existed (2026-08-09, 2026-08-11 to
08-28) have a `file_path` of `Python` (Trivy's `python-pkg` aggregate target),
`<pkg>.dist-info/METADATA` or `<pkg>.egg-info/PKG-INFO`, and no `ecosystem:`
tag, so the resolver could not name an ecosystem and the advisory judge ruled
`insufficient_identity`. The rule is path-only and last in the resolver, so it
can only name a package the earlier rules left unresolved.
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
    return SimpleNamespace(component_name=component_name, component_version=component_version,
                           file_path=file_path, tags=tags or [])


def _resolve(*args, **kwargs):
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    return resolve_ecosystem_and_package(_finding(*args, **kwargs))[:2]


# ---------------------------------------------------------------------------
# Resolver — pure, no database
# ---------------------------------------------------------------------------

class PythonPathResolverTestCase(unittest.TestCase):

    def test_trivy_python_target(self):
        self.assertEqual(_resolve('aiohttp', '3.9.0', 'Python'), ('pypi', 'aiohttp'))

    def test_trivy_python_target_is_exact_and_case_sensitive(self):
        for path in ('python', 'PYTHON', 'Python3', 'usr/lib/Python', 'Python/', 'my Python'):
            with self.subTest(path=path):
                self.assertEqual(_resolve('aiohttp', '3.9.0', path), (None, None))

    def test_dist_info_metadata(self):
        for path in (
            'app/.venv/lib/python3.12/site-packages/lxml-5.4.0.dist-info/METADATA',
            'usr/lib/python3/dist-packages/cryptography-49.0.0.dist-info/METADATA',
            'lxml-5.4.0.dist-info/METADATA',
            'C:\\py\\Lib\\site-packages\\lxml-5.4.0.dist-info\\METADATA',
        ):
            with self.subTest(path=path):
                self.assertEqual(_resolve('lxml', '5.4.0', path), ('pypi', 'lxml'))

    def test_egg_info_pkg_info(self):
        self.assertEqual(_resolve('Flask', '2.0.0', 'app/apache_superset.egg-info/PKG-INFO'),
                         ('pypi', 'Flask'))

    def test_python_source_under_site_packages(self):
        self.assertEqual(_resolve('requests', '2.31.0', 'v/lib/python3.12/site-packages/requests/api.py'),
                         ('pypi', 'requests'))

    def test_pip_extras_are_stripped_like_the_other_pypi_rules(self):
        self.assertEqual(_resolve('requests[socks]', '2.31.0', 'Python'), ('pypi', 'requests'))

    def test_the_other_files_of_an_info_directory_are_not_a_rule(self):
        for path in ('x/lxml-5.4.0.dist-info/RECORD', 'x/lxml-5.4.0.dist-info/WHEEL',
                     'x/foo.egg-info/SOURCES.txt', 'x/foo.dist-info', 'x/METADATA',
                     'x/dist-info/METADATA', 'x/lxml.dist-info.bak/METADATA',
                     'x/foo.dist-info/sub/METADATA', 'x/foo.egg-info/METADATA'):
            with self.subTest(path=path):
                self.assertEqual(_resolve('lxml', '5.4.0', path), (None, None))

    def test_non_python_files_under_site_packages_stay_unresolved(self):
        # pyspark ships Hadoop jars under site-packages; they are Java.
        for path in ('v/site-packages/pyspark/jars/zookeeper-3.9.4.jar',
                     'v/site-packages/superset/static/app.js',
                     'v/site-packages/x/native.dll',
                     'v/site-packages'):
            with self.subTest(path=path):
                self.assertEqual(_resolve('zookeeper', '3.9.4', path), (None, None))

    def test_a_python_file_outside_site_packages_is_not_a_rule(self):
        self.assertEqual(_resolve('requests', '2.31.0', 'app/src/api.py'), (None, None))
        self.assertEqual(_resolve('requests', '2.31.0', 'my-site-packages/api.py'), (None, None))

    def test_dependency_check_name_version_paths_stay_unresolved(self):
        self.assertEqual(_resolve('apache-airflow', '2.7.0', 'apache-airflow:2.7.0'), (None, None))
        self.assertEqual(_resolve('minimatch', '3.1.2', 'minimatch:3.1.2'), (None, None))

    def test_empty_component_or_path_stays_unresolved(self):
        self.assertEqual(_resolve('', '1.0', 'Python'), (None, None))
        self.assertEqual(_resolve('aiohttp', '3.9.0', ''), (None, None))
        self.assertEqual(_resolve('aiohttp', '3.9.0', None), (None, None))

    def test_earlier_rules_still_win(self):
        # Each of these resolved before ADV-18 and keeps its answer even when
        # the path also looks like a Python one.
        self.assertEqual(_resolve('org.apache:foo', '1.0', 'Python'), ('maven', 'org.apache:foo'))
        self.assertEqual(_resolve('@babel/core', '7.0.0', 'Python'), ('npm', '@babel/core'))
        self.assertEqual(_resolve('AutoMapper', '12.0.1', 'x/Python.deps.json'), ('nuget', 'AutoMapper'))
        self.assertEqual(_resolve('stdlib', 'v1.23.12', 'Python'), ('go', 'stdlib'))
        self.assertEqual(_resolve('lodash', '4.17.21', 'node_modules/x/site-packages/a.py'),
                         ('npm', 'lodash'))
        self.assertEqual(_resolve('requests', '2.31.0', 'requirements.txt'), ('pypi', 'requests'))
        self.assertEqual(_resolve('foo', '1.0', 'pom.xml'), (None, None))
        self.assertEqual(_resolve('lxml', '5.4.0', 'x/lxml.dist-info/METADATA',
                                  tags=['ecosystem:pypi']), ('pypi', 'lxml'))
        # A tag the parser wrote is applied as it was, whatever the path says.
        self.assertEqual(_resolve('weird', '1.0', 'Python', tags=['ecosystem:npm']), ('npm', 'weird'))


# ---------------------------------------------------------------------------
# Parser — a current Trivy report keeps the ecosystem for these shapes
# ---------------------------------------------------------------------------

class TrivyPythonParserTestCase(unittest.TestCase):

    @staticmethod
    def _parse(target, result_type='python-pkg', purl=None):
        from services.parsers.trivy import TrivyParser
        vuln = {'VulnerabilityID': 'CVE-2026-0001', 'PkgName': 'lxml', 'Severity': 'HIGH',
                'InstalledVersion': '5.4.0'}
        if purl:
            vuln['PkgIdentifier'] = {'PURL': purl}
        payload = {'SchemaVersion': 2, 'ArtifactName': 'app:v1', 'Results': [{
            'Target': target, 'Class': 'lang-pkgs', 'Type': result_type, 'Vulnerabilities': [vuln]}]}
        findings = TrivyParser().parse(io.BytesIO(json.dumps(payload).encode()), 'trivy.json')
        return [f for f in findings if f.cve][0]

    def test_python_pkg_targets_are_tagged_pypi_with_and_without_a_purl(self):
        for target in ('Python', 'app/x/site-packages/lxml-5.4.0.dist-info/METADATA',
                       'app/apache_superset.egg-info/PKG-INFO'):
            for purl in (None, 'pkg:pypi/lxml@5.4.0'):
                with self.subTest(target=target, purl=purl):
                    pf = self._parse(target, purl=purl)
                    self.assertEqual(pf.ecosystem, 'pypi')
                    self.assertIn('ecosystem:pypi', pf.tags)
                    self.assertEqual(pf.file_path, target)

    def test_a_tagged_finding_resolves_by_its_tag_not_by_the_path(self):
        pf = self._parse('Python')
        self.assertEqual(_resolve('lxml', '5.4.0', pf.file_path, tags=pf.tags), ('pypi', 'lxml'))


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
        product = NativeProduct(name='ADV-18')
        db.session.add(product); db.session.flush()
        project = NativeProject(name='adv18-project', prod_type_id=product.id)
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

    def test_untagged_python_target_gets_a_pypi_verdict(self):
        self._advisory('CVE-2026-0001', 'pypi', 'lxml', 'GHSA-pypi-0001')
        # An npm row for the same CVE must not be what it is compared against.
        self._advisory('CVE-2026-0001', 'npm', 'lxml', 'GHSA-npm-0001')
        res = self._verdict(self._finding('lxml', '5.4.0', 'Python', tags=[]))
        self.assertEqual((res['ecosystem'], res['verdict']), ('pypi', 'match'))

    def test_untagged_dist_info_mismatch(self):
        self._advisory('CVE-2026-0001', 'pypi', 'django', 'GHSA-pypi-0002')
        res = self._verdict(self._finding('lxml', '5.4.0', 'x/site-packages/lxml-5.4.0.dist-info/METADATA'))
        self.assertEqual((res['ecosystem'], res['verdict']), ('pypi', 'mismatch'))

    def test_an_unrelated_path_stays_insufficient_identity(self):
        self._advisory('CVE-2026-0001', 'pypi', 'lxml', 'GHSA-pypi-0003')
        res = self._verdict(self._finding('lxml', '5.4.0', 'python'))
        self.assertEqual(res['verdict'], 'insufficient_identity')

    def test_recompute_replaces_a_stored_insufficient_identity_and_keeps_human_action(self):
        from models.native import NativeFindingAdvisoryVerdict
        from services.advisory_verdict_service import recompute_advisory_verdicts
        self._advisory('CVE-2026-0001', 'pypi', 'lxml', 'GHSA-pypi-0004')
        f = self._finding('lxml', '5.4.0', 'Python', tags=['trivy', 'sca'])
        self.db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=f.id, ecosystem=None, package_name=None, cve='CVE-2026-0001',
            verdict='insufficient_identity', human_action='dismiss_fp', human_action_by_id='7'))
        self.db.session.commit()
        recompute_advisory_verdicts(session=self.db.session)
        row = self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=f.id).one()
        self.assertEqual((row.ecosystem, row.package_name, row.verdict), ('pypi', 'lxml', 'match'))
        self.assertEqual((row.human_action, row.human_action_by_id), ('dismiss_fp', '7'))


class NoFixScopeTestCase(_DbBase):

    def _eligible(self, finding):
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        return is_no_fix_eligible(finding, session=self.db.session)

    def test_eligibility_of_a_python_target_finding_is_the_same_as_for_any_pypi_finding(self):
        # pypi is already in NO_FIX_ECOSYSTEMS (NuGet joined it in NOFIX-REV-01-F3).
        from services.no_fix_auto_ra_service import NO_FIX_ECOSYSTEMS
        self.assertEqual(NO_FIX_ECOSYSTEMS, frozenset({'pypi', 'npm', 'maven', 'nuget'}))
        f = self._finding('lxml', '5.4.0', 'Python', tags=['trivy', 'sca'], mitigation='', risk_level='high')
        eligible, reason, _ = self._eligible(f)
        self.assertTrue(eligible, reason)


if __name__ == '__main__':
    unittest.main()
