"""ADV-17-F3 — GHSA-only findings that stay `insufficient_identity`: where their ecosystem comes from.

Board: internal plan, row ADV-17-F3. Production (2026-10-08) had 186 open GHSA-only findings
with a component and no verdict ecosystem. Their stored rows carry no scanner statement of an ecosystem:

* 176 Dependency-Check and 8 Trivy rows have no tags and no `unique_id_from_tool`. Every version of our parsers writes
  both, so these rows were not written by them: `sync_dd.py` (the DefectDojo cutover, `fdfccccf`) copied title,
  component, version, file path and description, and nothing else the scanner said. Dependency-Check's `file_path` is
  the dependency's display name (`axios:0.21.1`); Trivy's is a binary's path.
* 2 Trivy rows are tagged `sca`/`trivy` only: our parser before ADV-08 (2026-09-27) mapped only the npm, pip and jar
  result types, and the stream has not been re-imported since (a re-import merges the parser's tags).

`resolve_ecosystem_and_package` finds no manifest in those paths and returns (None, None), so the judge says
`insufficient_identity`. That is the correct answer: the advisory names an ecosystem, but an advisory is not the
scanner, and a guessed ecosystem would feed ADV-13's automatic dismissal. These tests pin both halves: the stored
shapes stay `insufficient_identity` (never `match`, never `mismatch`), and the same dependencies parsed from today's
reports carry the scanner's ecosystem and are judged.
"""
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_verdict_service as avs  # noqa: E402
from services.no_fix_auto_ra_service import resolve_ecosystem_and_package  # noqa: E402
from services.parsers.owasp_dep_check import DependencyCheckParser  # noqa: E402
from services.parsers.trivy import TrivyParser  # noqa: E402

GHSA_NPM = 'GHSA-42xw-2xvc-qx8m'
GHSA_RUST = 'GHSA-8r5v-vm4m-4g25'
GHSA_GO = 'GHSA-m425-mq94-257g'
BUILD_ID_PATH = 'usr/lib/.build-id/3f/0a9c51d2e47b8806f1c3a5e2d9b7140c6e88aa'

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers')

#: A Dependency-Check 12 JSON report as its Node Audit analyzer writes a lockfile dependency: a virtual dependency
#: whose display name is `name:version`, whose path is the lockfile plus `?name`, with the npm Package URL, and an
#: advisory named by its GHSA id. The second entry has no `packages`, which only leaves the lockfile path.
DC_NODE_AUDIT_JSON = {
    'reportSchema': '1.1',
    'scanInfo': {'engineVersion': '12.1.0'},
    'projectInfo': {'name': 'web', 'reportDate': '2026-10-01T08:00:00Z'},
    'dependencies': [
        {'isVirtual': True, 'fileName': 'axios:0.21.1', 'filePath': '/builds/web/package-lock.json?axios',
         'projectReferences': ['package-lock.json: transitive'],
         'packages': [{'id': 'pkg:npm/axios@0.21.1', 'confidence': 'HIGHEST'}],
         'vulnerabilities': [{'source': 'NPM', 'name': GHSA_NPM, 'severity': 'HIGH',
                              'description': 'Server-Side Request Forgery in axios'}]},
        {'isVirtual': True, 'fileName': 'axios-retry:3.1.9', 'filePath': '/builds/web/package-lock.json?axios-retry',
         'vulnerabilities': [{'source': 'NPM', 'name': GHSA_NPM, 'severity': 'HIGH',
                              'description': 'Server-Side Request Forgery in axios'}]},
    ],
}

DC_NODE_AUDIT_XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">
  <scanInfo><engineVersion>12.1.0</engineVersion></scanInfo>
  <projectInfo><name>web</name><reportDate>2026-10-01T08:00:00Z</reportDate></projectInfo>
  <dependencies>
    <dependency isVirtual="true">
      <fileName>axios:0.21.1</fileName>
      <filePath>/builds/web/package-lock.json?axios</filePath>
      <identifiers>
        <package confidence="HIGHEST"><id>pkg:npm/axios@0.21.1</id></package>
      </identifiers>
      <vulnerabilities>
        <vulnerability source="NPM">
          <name>{GHSA_NPM}</name>
          <severity>HIGH</severity>
          <description>Server-Side Request Forgery in axios</description>
        </vulnerability>
      </vulnerabilities>
    </dependency>
  </dependencies>
</analysis>
"""

#: A Trivy image report with a Go and a Rust binary found under `/usr/lib/.build-id/` (a dot directory, the path shape
#: of the production rows), without Package URLs: only the result `Type` names the ecosystem.
TRIVY_BINARIES = {
    'SchemaVersion': 2, 'ArtifactName': 'registry.local/app:1.0', 'ArtifactType': 'container_image',
    'Results': [
        {'Target': BUILD_ID_PATH, 'Class': 'lang-pkgs', 'Type': 'gobinary',
         'Vulnerabilities': [{'VulnerabilityID': GHSA_GO, 'PkgName': 'google.golang.org/grpc',
                              'InstalledVersion': 'v1.56.2', 'FixedVersion': '1.56.3', 'Severity': 'HIGH'}]},
        {'Target': BUILD_ID_PATH, 'Class': 'lang-pkgs', 'Type': 'rustbinary',
         'Vulnerabilities': [{'VulnerabilityID': GHSA_RUST, 'PkgName': 'h2',
                              'InstalledVersion': '0.3.20', 'FixedVersion': '0.3.24', 'Severity': 'HIGH'}]},
    ],
}


def _parse(parser, report, name):
    body = report if isinstance(report, (bytes, str)) else json.dumps(report)
    return parser.parse(io.BytesIO(body.encode() if isinstance(body, str) else body), name)


def _stored(**columns):
    """A stored finding's identity columns (what `resolve_ecosystem_and_package` reads)."""
    row = dict(tags=None, component_name=None, component_version=None, file_path=None,
               os_family=None, os_release=None)
    row.update(columns)
    return SimpleNamespace(**row)


def _as_stored(pf):
    return _stored(tags=pf.tags, component_name=pf.component_name, component_version=pf.component_version,
                   file_path=pf.file_path)


#: The stored shapes production showed (masked there; real-looking values here).
LEGACY_DC = dict(tags=None, component_name='axios', component_version='0.21.1', file_path='axios:0.21.1',
                 unique_id_from_tool='')
LEGACY_TRIVY = dict(tags=None, component_name='h2', component_version='0.3.20', file_path=BUILD_ID_PATH,
                    unique_id_from_tool='')
PRE_ADV08_TRIVY = dict(tags=['trivy', 'sca'], component_name='h2', component_version='0.3.20',
                       file_path=BUILD_ID_PATH, unique_id_from_tool=f'{BUILD_ID_PATH}|{GHSA_RUST}|h2')


class StoredShapesTestCase(unittest.TestCase):
    """Pure: the stored rows name no ecosystem, and nothing guesses one."""

    def test_no_stored_shape_resolves_an_ecosystem(self):
        for label, columns in (('DefectDojo Dependency-Check', LEGACY_DC), ('DefectDojo Trivy', LEGACY_TRIVY),
                               ('Trivy before ADV-08', PRE_ADV08_TRIVY)):
            with self.subTest(label):
                columns = {k: v for k, v in columns.items() if k != 'unique_id_from_tool'}
                self.assertEqual(resolve_ecosystem_and_package(_stored(**columns)), (None, None, None))


class TodaysReportsTestCase(unittest.TestCase):
    """Pure: the same dependencies, parsed from the reports scanners write today, carry the scanner's ecosystem."""

    def test_dependency_check_json_node_audit(self):
        with_purl, without_purl = _parse(DependencyCheckParser(), DC_NODE_AUDIT_JSON, 'dependency-check.json')
        self.assertEqual((with_purl.component_name, with_purl.component_version), ('axios', '0.21.1'))
        self.assertEqual(with_purl.file_path, '/builds/web/package-lock.json?axios',
                         'the lockfile path, not the display name the legacy rows hold')
        self.assertEqual((with_purl.cve, with_purl.advisory_id), ('', GHSA_NPM))
        self.assertIn('ecosystem:npm', with_purl.tags)
        self.assertEqual(resolve_ecosystem_and_package(_as_stored(with_purl)), ('npm', 'axios', None))
        # No Package URL: the lockfile in the scanner's own path still names npm.
        self.assertNotIn('ecosystem:npm', without_purl.tags)
        self.assertEqual(resolve_ecosystem_and_package(_as_stored(without_purl)), ('npm', 'axios-retry', None))

    def test_dependency_check_xml_node_audit(self):
        (finding,) = _parse(DependencyCheckParser(), DC_NODE_AUDIT_XML, 'dependency-check.xml')
        self.assertEqual(finding.advisory_id, GHSA_NPM)
        self.assertIn('ecosystem:npm', finding.tags)
        self.assertEqual(resolve_ecosystem_and_package(_as_stored(finding)), ('npm', 'axios', None))

    def test_a_real_dependency_check_report_s_npm_advisory(self):
        # DefectDojo's sample: yargs-parser with an advisory from the NPM source, read through our parser.
        path = os.path.join(FIXTURES, 'Dependency Check Scan', 'real-defectdojo-multiple-vulnerabilities.xml')
        with open(path, 'rb') as fh:
            findings = DependencyCheckParser().parse(fh, os.path.basename(path))
        yargs = [f for f in findings if f.component_name == 'yargs-parser']
        self.assertTrue(yargs)
        for finding in yargs:
            self.assertEqual(resolve_ecosystem_and_package(_as_stored(finding)),
                             ('npm', 'yargs-parser', None))

    def test_trivy_binaries_under_a_dot_directory(self):
        go, rust = _parse(TrivyParser(), TRIVY_BINARIES, 'trivy.json')
        self.assertEqual(go.file_path, BUILD_ID_PATH)
        self.assertEqual((go.advisory_id, rust.advisory_id), (GHSA_GO, GHSA_RUST))
        self.assertEqual(resolve_ecosystem_and_package(_as_stored(go)), ('go', 'google.golang.org/grpc', None))
        self.assertEqual(resolve_ecosystem_and_package(_as_stored(rust)), ('crates.io', 'h2', None))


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
        self.db = db
        product = NativeProduct(name=f'adv17f3-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv17f3-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'sca-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        self.test = NativeTest(title='SCA Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(self.test)
        db.session.commit()

    def tearDown(self):
        from models.native import NativeAdvisoryIntel, NativeFinding, NativeFindingAdvisoryVerdict
        self.db.session.rollback()
        self.db.session.query(NativeFindingAdvisoryVerdict).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(NativeAdvisoryIntel).delete()
        self.db.session.commit()
        self.db.session.remove()

    def _finding(self, *, advisory_id, resolved_cve=None, cve=None, **columns):
        from models.native import NativeFinding
        f = NativeFinding(title=f"{columns['component_name']} - {advisory_id}", severity='High', active=True,
                          false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                          cve=cve, advisory_id=advisory_id, resolved_cve=resolved_cve, test_id=self.test.id,
                          risk_level='needs_action', **columns)
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _parsed(self, pf, resolved_cve=None):
        """A finding as the import stores a parsed one (the columns the judge reads)."""
        return self._finding(advisory_id=pf.advisory_id, resolved_cve=resolved_cve, cve=pf.cve or None,
                             tags=pf.tags, component_name=pf.component_name,
                             component_version=pf.component_version, file_path=pf.file_path,
                             unique_id_from_tool=pf.unique_id_from_tool)

    def _advisory(self, advisory_id, package, *, ecosystem, cve=None):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id=advisory_id, cve=cve, ecosystem=ecosystem, package_name=package,
            vulnerable_version_range='< 99.0.0', first_patched_version='99.0.0', source='github_advisory'))
        self.db.session.flush()

    def _verdict_row(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        self.db.session.expire_all()
        return self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)


class VerdictTestCase(_DbCase):

    def test_stored_shapes_stay_insufficient_whatever_the_advisory_names(self):
        # The advisory names exactly one ecosystem and the finding's own package: still no verdict, because the
        # scanner never said the finding is of that ecosystem. And when the advisory names another package, no
        # mismatch either: that is the path into ADV-13's automatic dismissal.
        self._advisory(GHSA_NPM, 'axios', ecosystem='npm', cve='CVE-2023-45857')
        self._advisory(GHSA_RUST, 'h2', ecosystem='crates.io')
        self._advisory('GHSA-2222-3333-4444', 'follow-redirects', ecosystem='npm')
        self._advisory('GHSA-5555-6666-7777', 'hyper', ecosystem='crates.io')
        cases = (
            ('DefectDojo Dependency-Check, own package', LEGACY_DC, GHSA_NPM, 'CVE-2023-45857'),
            ('DefectDojo Dependency-Check, other package', LEGACY_DC, 'GHSA-2222-3333-4444', None),
            ('DefectDojo Trivy, own package', LEGACY_TRIVY, GHSA_RUST, None),
            ('DefectDojo Trivy, other package', LEGACY_TRIVY, 'GHSA-5555-6666-7777', None),
            ('Trivy before ADV-08, own package', PRE_ADV08_TRIVY, GHSA_RUST, None),
            ('Trivy before ADV-08, other package', PRE_ADV08_TRIVY, 'GHSA-5555-6666-7777', None),
        )
        for label, columns, advisory_id, resolved_cve in cases:
            with self.subTest(label):
                finding = self._finding(advisory_id=advisory_id, resolved_cve=resolved_cve, **columns)
                result = avs.evaluate_single_finding(finding, self.db.session)
                self.assertEqual(result['verdict'], 'insufficient_identity')
                self.assertIsNone(result['ecosystem'])
                self.assertEqual(result['advisory_packages'], [], 'no advisory row is even compared')

    def test_todays_reports_are_judged_by_the_scanner_s_ecosystem(self):
        self._advisory(GHSA_NPM, 'axios', ecosystem='npm', cve='CVE-2023-45857')
        self._advisory(GHSA_GO, 'google.golang.org/grpc', ecosystem='Go')
        self._advisory(GHSA_RUST, 'h2', ecosystem='crates.io')
        axios, axios_retry = _parse(DependencyCheckParser(), DC_NODE_AUDIT_JSON, 'dependency-check.json')
        go, rust = _parse(TrivyParser(), TRIVY_BINARIES, 'trivy.json')
        expected = (
            (axios, 'CVE-2023-45857', ('npm', 'match')),
            # The scanner said npm (the lockfile); the advisory names axios, not axios-retry. A mismatch whose
            # ecosystem the scanner stated, the case ADV-13 was built for.
            (axios_retry, 'CVE-2023-45857', ('npm', 'mismatch')),
            (go, None, ('go', 'match')),
            (rust, None, ('crates.io', 'match')),
        )
        for pf, resolved_cve, (ecosystem, verdict) in expected:
            with self.subTest(pf.component_name):
                finding = self._parsed(pf, resolved_cve)
                result = avs.evaluate_single_finding(finding, self.db.session)
                self.assertEqual((result['ecosystem'], result['verdict']), (ecosystem, verdict))
                self.assertIsNone(result['cve'], "the scanner's blank cve is kept")

    def test_the_sweep_keeps_the_stored_shapes_and_judges_the_parsed_ones(self):
        from models.native import NativeFinding
        self._advisory(GHSA_NPM, 'axios', ecosystem='npm', cve='CVE-2023-45857')
        self._advisory(GHSA_RUST, 'h2', ecosystem='crates.io')
        legacy_dc = self._finding(advisory_id=GHSA_NPM, resolved_cve='CVE-2023-45857', **LEGACY_DC)
        legacy_trivy = self._finding(advisory_id=GHSA_RUST, **LEGACY_TRIVY)
        pre_adv08 = self._finding(advisory_id=GHSA_RUST, **PRE_ADV08_TRIVY)
        axios, _ = _parse(DependencyCheckParser(), DC_NODE_AUDIT_JSON, 'dependency-check.json')
        parsed = self._parsed(axios, 'CVE-2023-45857')
        self.db.session.commit()

        stats = avs.recompute_advisory_verdicts(session=self.db.session)

        for finding in (legacy_dc, legacy_trivy, pre_adv08):
            row = self._verdict_row(finding)
            self.assertEqual((row.verdict, row.ecosystem), ('insufficient_identity', None))
            self.assertIsNone(row.auto_action)
        self.assertEqual((self._verdict_row(parsed).verdict, self._verdict_row(parsed).ecosystem), ('match', 'npm'))
        self.assertEqual(stats['insufficient_identity'], 3)
        for finding in (legacy_dc, legacy_trivy, pre_adv08, parsed):
            reloaded = self.db.session.get(NativeFinding, finding.id)
            self.assertTrue(reloaded.active)
            self.assertFalse(reloaded.false_p)
            self.assertIsNone(reloaded.cve)


if __name__ == '__main__':
    unittest.main()
