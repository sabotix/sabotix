"""INV-02 Part 1 (service level, no HTTP): `services/cyclonedx_export_service.py`.

Plan: internal plan INV-02. Run with
`vm_pytest.sh --guard-lite <wt> inv02-p1 tests/test_inv_02_sbom_export.py tests/test_inv_02_vex_mapping.py
tests/test_cyclonedx_parser.py -q -n 2`.

- the document: schema fields, UTC timestamp, a new serial number each time, `metadata` (product, project, environment,
  test ids, list dates, scanner versions, ourselves);
- Package URLs per ecosystem, and `PURL_TYPE_OF` closed against the parser's table;
- reading it back: `CycloneDXParser` lists exactly the inventory's (ecosystem, key, version) set;
- `include_vex=False` writes no `vulnerabilities`; the refusal over the size bound; a missing or foreign environment;
- the file name and the audit line; at most 8 SELECTs whatever the number of findings; nothing is written.
"""
import io
import json
import os
import sys
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inv_02_support import Inv02Base
from tests.inventory_match_support import DC, TRIVY

MIXED = [('npm', '', 'left-pad', '1.0.0'), ('npm', '@scope', 'pkg', '2.0.0'),
         ('maven', 'org.apache.logging.log4j', 'log4j-core', '2.14.1'),
         ('go', 'github.com/foo', 'bar', 'v2.0.0+incompatible'),
         ('pypi', '', 'Django_Rest.Framework', '3.14.0'), ('nuget', '', 'Newtonsoft.Json', '13.0.1'),
         ('crates.io', '', 'serde', '1.0.190'), ('rubygems', '', 'rails', '7.0.4'),
         ('packagist', 'monolog', 'monolog', '3.0.0')]


class SbomExportTest(Inv02Base):

    def _rows(self, env):
        from models.native import NativeScanComponent
        from services.scan_component_service import current_list_tests
        tests = current_list_tests(self.db.session, [env]).get(env, [])
        return {(r.ecosystem, r.package, r.version) for r in self.db.session.query(NativeScanComponent)
                .filter(NativeScanComponent.test_id.in_(tests))}

    def _selects(self, call):
        """The SELECT statements `call()` ran, and every statement's first word (this thread's only)."""
        from tests import sql_counter
        with sql_counter.statements(self.db.engine) as seen:
            call()
        words = [statement.lstrip().split(None, 1)[0].upper() for statement in seen]
        return [s for s, w in zip(seen, words) if w == 'SELECT'], words

    def test_schema_fields_and_metadata(self):
        # Relative to today: INV-07 reads a list older than 30 days as stale and leaves it out of the document.
        first_date = date.today() - timedelta(days=1)
        second_date = date.today()
        first = self.scan(MIXED[:2], env=self.env1, tool=DC, scan_date=first_date, title='a')
        second = self.scan(MIXED[2:4], env=self.env1, tool=TRIVY, scan_date=second_date, title='b')
        self.imported(first, '12.1.0')
        self.imported(second, '0.58.0')
        doc = self.bom()
        self.assertEqual((doc['bomFormat'], doc['specVersion'], doc['version']), ('CycloneDX', '1.6', 1))
        self.assertRegex(doc['serialNumber'], r'^urn:uuid:[0-9a-f-]{36}$')
        self.assertRegex(doc['metadata']['timestamp'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertNotEqual(doc['serialNumber'], self.bom()['serialNumber'])
        component = doc['metadata']['component']
        self.assertEqual((component['type'], component['name'], component['version']),
                         ('application', 's01-one', 'Main'))
        props = {p['name']: p['value'] for p in component['properties']}
        self.assertEqual(props['secops:product'], 'S01Portfolio')
        self.assertEqual(props['secops:project'], 's01-one')
        self.assertEqual(props['secops:environment'], 'Main')
        self.assertEqual(props['secops:environment_id'], str(self.env1))
        self.assertEqual(props['secops:test_ids'], ','.join(str(t) for t in sorted((first.id, second.id))))
        self.assertEqual(props['secops:list_dates'], f'{first_date.isoformat()},{second_date.isoformat()}')
        tools = {(t['name'], t.get('version')) for t in doc['metadata']['tools']['components']}
        self.assertIn((DC, '12.1.0'), tools)
        self.assertIn((TRIVY, '0.58.0'), tools)
        self.assertTrue(any(name == 'Sabotix' for name, _ in tools))
        self.assertEqual(len(doc['components']), 4)
        for comp in doc['components']:
            self.assertEqual(comp['type'], 'library')
            self.assertEqual(comp['bom-ref'], comp['purl'])
            self.assertEqual(comp['properties'][0]['name'], 'secops:ecosystem')
        listed = {c['name']: [p['value'] for p in c['properties'] if p['name'] == 'secops:listed_by']
                  for c in doc['components']}
        self.assertEqual(listed['left-pad'], [DC])
        self.assertEqual(listed['log4j-core'], [TRIVY])

    def test_an_environment_with_no_list_is_an_empty_document(self):
        doc = self.bom(self.env2)
        self.assertEqual(doc['components'], [])
        self.assertEqual(doc['vulnerabilities'], [])

    def test_purls(self):
        from services.cyclonedx_export_service import purl_of
        self.assertEqual(purl_of('npm', '@scope/pkg', '2.0.0'), 'pkg:npm/%40scope/pkg@2.0.0')
        self.assertEqual(purl_of('npm', 'left-pad', '1.0.0'), 'pkg:npm/left-pad@1.0.0')
        self.assertEqual(purl_of('maven', 'org.apache.logging.log4j:log4j-core', '2.14.1'),
                         'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1')
        self.assertEqual(purl_of('go', 'github.com/foo/bar', 'v2.0.0+incompatible'),
                         'pkg:golang/github.com/foo/bar@v2.0.0+incompatible')
        self.assertEqual(purl_of('pypi', 'Django_Rest.Framework', '3.14.0'), 'pkg:pypi/django-rest-framework@3.14.0')
        self.assertEqual(purl_of('Pip', 'x', '1'), 'pkg:pypi/x@1', 'any spelling of the ecosystem')
        self.assertEqual(purl_of('crates.io', 'serde', '1'), 'pkg:cargo/serde@1')
        self.assertEqual(purl_of('rubygems', 'rails', '7'), 'pkg:gem/rails@7')
        self.assertEqual(purl_of('packagist', 'monolog/monolog', '3'), 'pkg:composer/monolog/monolog@3')
        self.assertEqual(purl_of('nuget', 'Newtonsoft.Json', '13.0.1'), 'pkg:nuget/Newtonsoft.Json@13.0.1')
        self.assertEqual(purl_of('npm', 'a b', '1@2/3'), 'pkg:npm/a%20b@1%402%2F3', 'what would end a version')
        self.assertIsNone(purl_of('hex', 'x', '1'))
        self.assertIsNone(purl_of('npm', '', '1'))
        self.assertIsNone(purl_of('npm', 'x', ''))

    def test_purl_types_close_against_the_parser(self):
        from services.cyclonedx_export_service import PURL_TYPE_OF
        from services.parsers.base import _PURL_TYPE_TO_ECOSYSTEM
        self.assertEqual({eco: ptype for ptype, eco in _PURL_TYPE_TO_ECOSYSTEM.items()}, PURL_TYPE_OF)
        self.assertEqual(len(PURL_TYPE_OF), len(_PURL_TYPE_TO_ECOSYSTEM))

    def test_the_parser_reads_back_the_inventory(self):
        from services import cyclonedx_export_service as svc
        from services.parsers.cyclonedx import CycloneDXParser
        from services.scan_component_service import rows_from
        self.scan(MIXED, env=self.env1, tool=DC)
        self.scan([('npm', '', 'left-pad', '1.0.0'), ('npm', '', 'only-in-trivy', '0.1.0')], env=self.env1,
                  tool=TRIVY, title='other')
        expected = self._rows(self.env1)
        self.assertEqual(len(expected), 10, 'left-pad is one component, listed by two scanners')
        for include_vex in (True, False):
            result = svc.export_response(self.env1, include_vex=include_vex)
            parser = CycloneDXParser()
            parser.parse(io.BytesIO(result.body), result.filename)
            listed = {(r['ecosystem'], r['package'], r['version']) for r in rows_from(parser.listed_components())}
            self.assertEqual(listed, expected)
        left_pad = [c for c in json.loads(result.body)['components'] if c['name'] == 'left-pad'][0]
        self.assertIn(f'{DC}, {TRIVY}', [p['value'] for p in left_pad['properties']])

    def test_no_vex_means_no_vulnerabilities(self):
        self.scan(MIXED[:1], env=self.env1)
        self.scanner_finding('CVE-2024-1', 'left-pad', '1.0.0')
        without = self.bom(include_vex=False)
        self.assertNotIn('vulnerabilities', without)
        self.assertEqual(len(self.bom(include_vex=True)['vulnerabilities']), 1)
        self.assertEqual({p['name']: p['value'] for p in without['metadata']['properties']}, {'secops:vex': 'off'})

    def test_over_the_bound_is_refused_not_cut(self):
        from services import cyclonedx_export_service as svc
        self.scan(MIXED[:3], env=self.env1)
        original = svc.SBOM_EXPORT_MAX_COMPONENTS
        try:
            svc.SBOM_EXPORT_MAX_COMPONENTS = 3
            self.assertEqual(len(self.bom()['components']), 3, 'at the bound is fine')
            svc.SBOM_EXPORT_MAX_COMPONENTS = 2
            with self.assertRaises(svc.ExportTooLarge) as caught:
                svc.export_response(self.env1)
            self.assertEqual(caught.exception.status, 413)
            self.assertEqual(caught.exception.message, svc.TOO_LARGE_MESSAGE)
        finally:
            svc.SBOM_EXPORT_MAX_COMPONENTS = original
        self.assertEqual(svc.SBOM_EXPORT_MAX_COMPONENTS, 50000)
        self.assertEqual(svc.SBOM_EXPORT_MAX_VULNERABILITIES, 50000)

    def test_vulnerabilities_over_the_bound_are_refused(self):
        from services import cyclonedx_export_service as svc
        self.scan(MIXED[:1], env=self.env1)
        self.scanner_finding('CVE-2024-1', 'left-pad', '1.0.0')
        self.scanner_finding('CVE-2024-2', 'left-pad', '1.0.0')
        original = svc.SBOM_EXPORT_MAX_VULNERABILITIES
        try:
            svc.SBOM_EXPORT_MAX_VULNERABILITIES = 1
            with self.assertRaises(svc.ExportTooLarge):
                self.bom()
            self.assertNotIn('vulnerabilities', self.bom(include_vex=False))
        finally:
            svc.SBOM_EXPORT_MAX_VULNERABILITIES = original

    def test_a_missing_or_foreign_environment(self):
        from services import cyclonedx_export_service as svc
        with self.assertRaises(svc.ExportNotFound) as caught:
            self.bom(env=999999)
        self.assertEqual(caught.exception.status, 404)
        with self.assertRaises(svc.ExportNotFound):
            svc.export_response(self.env1, project_id=self.project2)
        self.assertEqual(svc.export_response(self.env1, project_id=self.project1).components, 0)

    def test_file_name_and_audit_line(self):
        from services import cyclonedx_export_service as svc
        when = datetime(2026, 10, 23, tzinfo=timezone.utc)
        self.assertEqual(svc.file_name_for('contoso-anomaly-engine', 'Tag Release', when),
                         'contoso-anomaly-engine--tag-release-20261023.cdx.json')
        self.assertEqual(svc.file_name_for('Ödeme Şirketi ı İ', '../etc/passwd', when),
                         'odeme-sirketi-i-i--etc-passwd-20261023.cdx.json')
        self.assertEqual(svc.file_name_for('', '###', when), 'project--environment-20261023.cdx.json')
        self.assertEqual(svc.file_name_for('a' * 200, 'b' * 200, when),
                         'a' * 80 + '--' + 'b' * 80 + '-20261023.cdx.json')
        self.scan(MIXED[:2], env=self.env1)
        self.scanner_finding('CVE-2024-1', 'left-pad', '1.0.0')
        result = svc.export_response(self.env1, include_vex=True)
        self.assertRegex(result.filename, r'^s01-one--main-\d{8}\.cdx\.json$')
        self.assertEqual(result.audit_detail, 'CycloneDX 1.6, 2 components, 1 vulnerabilities, vex=on')
        self.assertEqual(svc.export_response(self.env1, include_vex=False).audit_detail,
                         'CycloneDX 1.6, 2 components, 0 vulnerabilities, vex=off')
        self.assertTrue(result.content_type.startswith('application/vnd.cyclonedx+json'))
        self.assertEqual(json.loads(result.body)['bomFormat'], 'CycloneDX')
        self.assertIsInstance(result.body, bytes)

    def test_nothing_is_written(self):
        from models.native import NativeScanComponent
        self.scan(MIXED[:2], env=self.env1)
        self.scanner_finding('CVE-2024-1', 'left-pad', '1.0.0')
        _selects, words = self._selects(self.bom)
        self.assertFalse({'INSERT', 'UPDATE', 'DELETE'} & set(words), words)
        self.assertEqual(self.db.session.query(NativeScanComponent).count(), 2)

    def test_statement_budget(self):
        self.person()
        self.scan(MIXED, env=self.env1, tool=DC)
        self.scan([('npm', '', 'only-in-trivy', '0.1.0')], env=self.env1, tool=TRIVY, title='other')
        self.imported(self.scan([('npm', '', 'x', '1')], env=self.env1, tool=TRIVY, title='third'), '1.0')

        def add_findings(first, count):
            for number in range(first, first + count):
                finding = self.scanner_finding(f'CVE-2024-{number + 10}', 'left-pad', '1.0.0')
                if number % 3 == 0:
                    self.accept(finding)
                elif number % 2:
                    self.false_positive(finding)

        add_findings(0, 3)
        few = len(self._selects(self.bom)[0])
        add_findings(3, 30)
        many = len(self._selects(self.bom)[0])
        self.assertEqual(few, many, 'no statement per finding or component')
        self.assertLessEqual(many, 8)
        self.assertLessEqual(len(self._selects(lambda: self.bom(include_vex=False))[0]), 6)

    def test_an_ecosystem_with_no_purl_type_is_listed_without_one(self):
        from models.native import NativeScanComponent
        test = self.scan(MIXED[:1], env=self.env1)
        self.db.session.add(NativeScanComponent(test_id=test.id, test_import_id=1, ecosystem='hex', package='plug',
                                                name='plug', version='1.0.0'))
        self.db.session.commit()
        comps = {c['name']: c for c in self.bom()['components']}
        self.assertNotIn('purl', comps['plug'])
        self.assertEqual(comps['plug']['bom-ref'], 'hex:plug@1.0.0')
        self.assertRegex(comps['left-pad']['purl'], r'^pkg:npm/')

    # -- INV-06 part 4: operating-system packages and runtimes -------------------------------------------------------------

    OS_LIST = [
        ('amazon:2023', '', 'glibc', '2.34-1.amzn2023'),
        ('amazon:2023', '', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'),
        ('ubuntu:22.04:lts', '', 'libc6', '2.35-0ubuntu3.8'),
        ('alpine:v3.20', '', 'musl', '1.2.5-r0'),
        ('os', '', 'amazon', '2023'),
        ('jdk', '', 'corretto', '21.0.12'),
    ]

    def test_os_package_and_runtime_purls(self):
        from services.cyclonedx_export_service import jdk_purl_of, os_purl_of
        self.assertEqual(os_purl_of('amazon:2023', 'glibc', '2.34-1.amzn2023'),
                         'pkg:rpm/amazon/glibc@2.34-1.amzn2023?distro=amazon-2023')
        self.assertEqual(os_purl_of('amazon:2023', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'),
                         'pkg:rpm/amazon/java-21-amazon-corretto-headless@21.0.12+13-1.amzn2023.1?distro=amazon-2023&epoch=1',
                         'the epoch is a qualifier, not part of the version')
        self.assertEqual(os_purl_of('ubuntu:22.04:lts', 'libc6', '2.35-0ubuntu3.8'),
                         'pkg:deb/ubuntu/libc6@2.35-0ubuntu3.8?distro=ubuntu-22.04')
        self.assertEqual(os_purl_of('debian:12', 'apt', '1:2.6.1'), 'pkg:deb/debian/apt@2.6.1?distro=debian-12&epoch=1')
        self.assertEqual(os_purl_of('alpine:v3.20', 'musl', '1.2.5-r0'), 'pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.20')
        self.assertEqual(os_purl_of('red hat:enterprise_linux:8', 'bash', '4.4.20-4.el8_6'),
                         'pkg:rpm/redhat/bash@4.4.20-4.el8_6?distro=redhat-8')
        self.assertEqual(os_purl_of('debian', 'apt', '2.6.1'), 'pkg:deb/debian/apt@2.6.1', 'no release, no distro')
        self.assertIsNone(os_purl_of('npm', 'x', '1'))
        self.assertIsNone(os_purl_of('os', 'amazon', '2023'))
        self.assertIsNone(os_purl_of('amazon:2023', '', '1'))
        self.assertEqual(jdk_purl_of('corretto', '21.0.12'), 'pkg:generic/corretto/jdk@21.0.12')
        self.assertIsNone(jdk_purl_of('', '21'))
        self.assertIsNone(jdk_purl_of('temurin', ''))

    def test_the_document_carries_os_packages_runtimes_and_the_distribution(self):
        self.scan(self.OS_LIST, env=self.env1, tool=TRIVY)
        comps = {(c['type'], c['name']): c for c in self.bom()['components']}
        glibc = comps[('library', 'glibc')]
        self.assertEqual(glibc['purl'], 'pkg:rpm/amazon/glibc@2.34-1.amzn2023?distro=amazon-2023')
        self.assertEqual(glibc['bom-ref'], glibc['purl'])
        self.assertEqual(glibc['version'], '2.34-1.amzn2023')
        self.assertIn({'name': 'secops:ecosystem', 'value': 'amazon:2023'}, glibc['properties'])
        self.assertEqual(comps[('library', 'libc6')]['purl'], 'pkg:deb/ubuntu/libc6@2.35-0ubuntu3.8?distro=ubuntu-22.04')
        self.assertEqual(comps[('library', 'musl')]['purl'], 'pkg:apk/alpine/musl@1.2.5-r0?distro=alpine-3.20')
        # The epoch stays in the component's own version (the text its findings carry), and is a qualifier in the purl.
        java = comps[('library', 'java-21-amazon-corretto-headless')]
        self.assertEqual(java['version'], '1:21.0.12+13-1.amzn2023.1')
        self.assertTrue(java['purl'].endswith('?distro=amazon-2023&epoch=1'))
        jdk = comps[('platform', 'jdk')]
        self.assertEqual((jdk['group'], jdk['version'], jdk['purl']), ('corretto', '21.0.12',
                                                                      'pkg:generic/corretto/jdk@21.0.12'))
        distribution = comps[('operating-system', 'amazon')]
        self.assertEqual(distribution['version'], '2023')
        self.assertNotIn('purl', distribution)
        self.assertEqual(sum(1 for c in comps.values() if c['type'] == 'operating-system'), 1)

    def test_language_components_are_what_they_were_beside_os_rows(self):
        self.scan(MIXED[:2] + self.OS_LIST[:1], env=self.env1)
        by_name = {c['name']: c for c in self.bom()['components']}
        left_pad = by_name['left-pad']
        self.assertEqual((left_pad['type'], left_pad['purl'], left_pad['bom-ref']),
                         ('library', 'pkg:npm/left-pad@1.0.0', 'pkg:npm/left-pad@1.0.0'))
        self.assertEqual(list(left_pad), ['type', 'bom-ref', 'name', 'version', 'purl', 'properties'])

    def test_a_finding_of_an_os_package_points_at_its_component(self):
        self.scan(self.OS_LIST, env=self.env1, tool=TRIVY)
        finding = self.scanner_finding('CVE-2025-1', 'glibc', '2.34-1.amzn2023', tool=TRIVY)
        entry = self.entries()[finding.id]
        self.assertEqual([a['ref'] for a in entry['affects']],
                         ['pkg:rpm/amazon/glibc@2.34-1.amzn2023?distro=amazon-2023'])

    def test_the_parser_reads_back_the_os_and_runtime_rows(self):
        from services import cyclonedx_export_service as svc
        from services.parsers.cyclonedx import CycloneDXParser
        from services.scan_component_service import rows_from
        self.scan(self.OS_LIST, env=self.env1, tool=TRIVY)
        expected = self._rows(self.env1)
        self.assertIn(('jdk', 'corretto', '21.0.12'), expected)
        self.assertIn(('amazon:2023', 'java-21-amazon-corretto-headless', '1:21.0.12+13-1.amzn2023.1'), expected)
        result = svc.export_response(self.env1, include_vex=False)
        parser = CycloneDXParser()
        parser.parse(io.BytesIO(result.body), result.filename)
        self.assertEqual({(r['ecosystem'], r['package'], r['version']) for r in rows_from(parser.listed_components())},
                         expected)
