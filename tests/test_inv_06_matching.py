"""INV-06 part 3: OS packages and JDK installations matched through internal advisories (K4).

Plan: internal plan INV-06 (section 6). Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_06_matching.py tests/test_inventory_match_service.py
tests/test_inv_03_internal_advisory_service.py -q -n 2`.

- `matchable_ecosystem` (Python) and `sql_matchable_ecosystem` (SQL) name one set: the language registries, every OS
  distribution key (the family alone included) and `jdk`; never `os`;
- `scanner_covers`: Trivy and a CycloneDX SBOM (Syft) cover OS packages, only the SBOM covers `jdk`;
- the Corretto 4th field: the rpm-derived row is `21.0.12`, `java -version` says `21.0.12.1`; JEP 223 orders
  `21.0.12 < 21.0.12.1`, so "<= 21.0.12.1" and "< 21.0.13" both match it;
- the internal advisory form accepts OS keys and `jdk` with a vendor, refuses `os`, an unknown vendor and an apk range;
- the acceptance case: CVE-2026-91403 for Corretto, Temurin and Semeru `< 21.0.13` matches the Part 1 reports
  (Trivy's Corretto AL2023 image, `jdk/corretto/21.0.12`; Syft's Temurin image, `jdk/temurin/21.0.12.1`) and the
  preview counts both; with the switch on the findings open, `jdk` ones tagged `sca`;
- an OS package row's finding is tagged `os-package` with the distribution; Trivy's own OS finding of the CVE is
  `scanner_reports`; a feed row naming an OS key or `jdk` is never evidence (K4); withdrawing a CVE-keyed `jdk`
  advisory closes its finding.
"""
import io
import os
import sys
import unittest
from pathlib import Path

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import KEY, SBOM, TRIVY, InventoryBase

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'inv06'
CVE = 'CVE-2026-91403'
CORRETTO_RPM = 'java-21-amazon-corretto-headless'
CORRETTO_EVR = '1:21.0.12+13-1.amzn2023.1'


def _listed(parser_class, name):
    parser = parser_class()
    parser.parse(io.BytesIO((FIXTURES / name).read_bytes()), name)
    return parser.listed_components()


# -- pure rules -----------------------------------------------------------------------------------------------------

class MatchableEcosystemTest(unittest.TestCase):

    def test_the_matchable_set(self):
        from services.inventory_match_common import MATCH_ECOSYSTEMS, matchable_ecosystem
        for value in sorted(MATCH_ECOSYSTEMS) + ['PyPI', 'jdk', 'JDK', 'amazon:2023', 'amazon', 'debian', 'debian:12',
                                                  'alpine:v3.20', 'ubuntu:22.04:lts', 'red hat:enterprise_linux:8']:
            self.assertTrue(matchable_ecosystem(value), value)
        for value in ('', None, 'os', 'foo', 'hex', 'amazonlinux:2023', 'github actions'):
            self.assertFalse(matchable_ecosystem(value), value)
        # MAL-01 reads the language registries only: the set it imports is unchanged.
        self.assertEqual(MATCH_ECOSYSTEMS, frozenset({'npm', 'pypi', 'maven', 'nuget', 'go', 'crates.io',
                                                      'rubygems', 'packagist'}))

    def test_scanner_coverage_of_os_packages_and_jdks(self):
        from services.inventory_match_common import SCANNER_COVERAGE, scanner_covers
        for scanner in ('Trivy Scan', 'trivy', 'CycloneDX SBOM', 'syft'):
            self.assertTrue(scanner_covers(scanner, 'amazon:2023'), scanner)
            self.assertTrue(scanner_covers(scanner, 'debian'), scanner)
        self.assertFalse(scanner_covers('Trivy Scan', 'jdk'))
        self.assertTrue(scanner_covers('CycloneDX SBOM', 'jdk'))
        self.assertTrue(scanner_covers('Syft', 'jdk'))
        self.assertFalse(scanner_covers('Dependency Check Scan', 'amazon:2023'))
        self.assertFalse(scanner_covers('Dependency Check Scan', 'jdk'))
        for scanner in ('Trivy Scan', 'CycloneDX SBOM'):
            self.assertFalse(scanner_covers(scanner, 'os'), scanner)
        # The language coverage, and the scanners whose tests should leave a list (coverage gap), are unchanged.
        self.assertTrue(scanner_covers('Trivy Scan', 'npm'))
        self.assertFalse(scanner_covers('CycloneDX SBOM', 'npm'))
        self.assertEqual(set(SCANNER_COVERAGE), {'trivyscan', 'trivy', 'dependencycheckscan', 'dependencycheck'})

    def test_the_corretto_fourth_field(self):
        """The rpm-derived Corretto row is `21.0.12` (rpm `1:21.0.12+13-1.amzn2023.1`); `java -version` says
        `21.0.12.1`. JEP 223: `21.0.12 < 21.0.12.1 < 21.0.13`."""
        from services.inventory_match_common import version_affected
        from services.no_fix_outcome import compare_versions
        from services.runtime_components import jdk_entry
        self.assertEqual(jdk_entry(CORRETTO_RPM, CORRETTO_EVR), ('jdk', '', 'corretto', '21.0.12'))
        self.assertEqual(compare_versions('21.0.12', '21.0.12.1', 'jdk'), -1)
        self.assertEqual(compare_versions('21.0.12.1', '21.0.13', 'jdk'), -1)
        cases = {
            ('21.0.12', '<= 21.0.12.1'): True, ('21.0.12', '< 21.0.13'): True, ('21.0.12', '< 21.0.12.1'): True,
            ('21.0.12', '< 21.0.12'): False, ('21.0.12', '>= 21.0.12.1'): False,
            ('21.0.12.1', '<= 21.0.12.1'): True, ('21.0.12.1', '< 21.0.13'): True, ('21.0.12.1', '< 21.0.12.1'): False,
            ('21.0.13', '< 21.0.13'): False, ('17.0.20.1', '>= 17.0.0, < 17.0.21'): True,
            ('8.0.504', '<= 8.0.504'): True, ('8.0.504', '< 8u504'): False,
        }
        for (version, rng), expected in cases.items():
            self.assertIs(version_affected('jdk', version, rng, None), expected, (version, rng))
        # A fixed version alone (no range): everything below it.
        self.assertIs(version_affected('jdk', '21.0.12', None, '21.0.13'), True)

    def test_os_package_ranges_use_the_package_manager_order(self):
        from services.inventory_match_common import version_affected
        self.assertIs(version_affected('amazon:2023', CORRETTO_EVR, '< 1:21.0.13', None), True)
        self.assertIs(version_affected('amazon:2023', '2.34-52.amzn2023.0.11', '< 2.34-53', None), True)
        self.assertIs(version_affected('debian:12', '2.36-9+deb12u7', '< 2.36-9+deb12u8', None), True)
        self.assertIs(version_affected('debian:12', '1:2.36-9', '< 2.37', None), False)
        # apk: exact only.
        self.assertIs(version_affected('alpine:v3.20', '1.2.4-r1', '== 1.2.4-r1', None), True)
        self.assertIsNone(version_affected('alpine:v3.20', '1.2.4-r1', '< 1.2.5', None))

    def test_the_distribution_of_an_os_key(self):
        from services.advisory_ecosystems import os_ecosystem, os_of_ecosystem
        for key in ('amazon:2023', 'debian:12', 'alpine:v3.20', 'ubuntu:22.04:lts', 'red hat:enterprise_linux:8',
                    'rocky linux:9', 'almalinux:9', 'wolfi', 'debian', 'opensuse:leap 15.4', 'opensuse:tumbleweed'):
            family, release = os_of_ecosystem(key)
            self.assertEqual(os_ecosystem(family, release), key, key)
        self.assertEqual(os_of_ecosystem('amazon:2023'), ('amazon', '2023'))
        for key in ('npm', 'jdk', 'os', ''):
            self.assertEqual(os_of_ecosystem(key), (None, None), key)


class ValidateAffectedTest(unittest.TestCase):

    def _validate(self, ecosystem, package, rng=None, fixed=None):
        from services.internal_advisory_service import validate_affected
        return validate_affected([{'ecosystem': ecosystem, 'package': package, 'vulnerable_version_range': rng,
                                   'first_patched_version': fixed}])

    def test_os_keys_and_jdk_vendors_are_accepted(self):
        rows = self._validate('amazon:2023', 'Java-21-Amazon-Corretto-Headless', '< 1:21.0.13')
        self.assertEqual((rows[0]['ecosystem'], rows[0]['package_name']), ('amazon:2023', CORRETTO_RPM))
        self.assertEqual(self._validate('Debian', 'libc6', '< 2.36-9+deb12u8')[0]['ecosystem'], 'debian')
        self.assertEqual(self._validate('amazon', 'glibc', None, '2.34-53')[0]['ecosystem'], 'amazon')
        for vendor in ('corretto', 'temurin', 'semeru', 'oracle', 'zulu', 'openjdk'):
            row = self._validate('jdk', vendor.title(), '<= 21.0.12.1')[0]
            self.assertEqual((row['ecosystem'], row['package_name']), ('jdk', vendor))
        self.assertEqual(self._validate('jdk', 'corretto', '>= 17.0.0, < 17.0.21')[0]['vulnerable_version_range'],
                         '>= 17.0.0, < 17.0.21')
        self.assertEqual(self._validate('alpine:v3.20', 'musl', '== 1.2.4-r1')[0]['ecosystem'], 'alpine:v3.20')
        self.assertEqual(self._validate('alpine:v3.20', 'musl')[0]['vulnerable_version_range'], None)

    def test_what_is_refused(self):
        from utils.errors import AdminInputError
        for args in (('os', 'amazon', '== 2023'), ('amazonlinux:2023', 'glibc', '< 2.34'),
                     ('jdk', 'graalvm', '< 21.0.13'), ('alpine:v3.20', 'musl', '< 1.2.5'),
                     ('alpine:v3.20', 'musl', None, '1.2.5-r0'), ('alpine:v3.20', 'musl', '== 1.2.4-r1, == 1.2.4-r2'),
                     ('wolfi', 'glibc', '>= 2.38-r1'), ('jdk', 'corretto', '< not-a-version')):
            with self.assertRaises(AdminInputError, msg=args):
                self._validate(*args)


# -- with the database ----------------------------------------------------------------------------------------------

class _Base(InventoryBase):

    def setUp(self):
        super().setUp()
        with self.db.engine.begin() as conn:
            for table in ('n_internal_advisory', 'n_cve_source_record', 'n_vuln_intel_ingest_log', 'n_review_case'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action LIKE 'internal_advisory%'"))
        from services import internal_advisory_service as ias
        self.ias = ias
        self.settings = self.app.config['SETTINGS_SERVICE']

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _draft(self, affected, *, cve=CVE):
        return self.ias.create_draft(
            self.db.session, self.admin, title='OpenJDK JSSE flaw (internal notice)', description='Seen in the wild.',
            cve=cve, severity='Critical', references=['https://example.test/notice'], affected=affected)

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return (self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind == self.inv.KIND)
                .order_by(NativeFinding.id).all())

    def _part1_images(self):
        """The Part 1 reports as two environments' lists: Trivy's Corretto AL2023 image in env1, Syft's Temurin
        image in env2."""
        from services.parsers.cyclonedx import CycloneDXParser
        from services.parsers.trivy import TrivyParser
        self.scan(_listed(TrivyParser, 'trivy-corretto-al2023.json'), env=self.env1, tool=TRIVY)
        self.scan(_listed(CycloneDXParser, 'syft-temurin-ubuntu.json'), env=self.env2, tool=SBOM)


JDK_ROWS = [{'ecosystem': 'jdk', 'package': vendor, 'vulnerable_version_range': '< 21.0.13',
             'first_patched_version': None} for vendor in ('corretto', 'temurin', 'semeru')]


class AcceptanceTest(_Base):

    def test_cve_2026_91403_matches_corretto_and_temurin_and_the_preview_counts_them(self):
        from services import internal_advisory_view_service as view
        self._part1_images()
        advisory = self._draft(JDK_ROWS)
        preview = view.preview(self.db.session, advisory, settings=self.settings)
        self.assertEqual(preview['counts']['targets'], 2, preview)
        self.assertEqual(preview['counts']['environments'], 2, preview)
        self.assertEqual(preview['counts']['would_open'], 2, preview)
        self.assertEqual(preview['counts']['version_unreadable'], 0, preview)
        self.assertEqual({p['project_id'] for p in preview['projects']}, {self.project1, self.project2})
        # The draft wrote nothing.
        self.assertEqual(self.db.session.execute(text("SELECT count(*) FROM n_advisory_intel")).scalar(), 0)

        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        self.assertEqual(self._findings(), [])                     # the switch is off: nothing opens
        found = {(t['environment_id'], t['package_key'], t['version']) for t in self.targets().values()}
        self.assertEqual(found, {(self.env1, 'corretto', '21.0.12'), (self.env2, 'temurin', '21.0.12.1')})

        self._switch(True)
        result = self.inv.create_findings(self.db.session, settings=self.settings)
        self.assertEqual(result['created'], 2, result)
        for finding in self._findings():
            self.assertEqual(finding.cve, CVE)
            self.assertIn('sca', finding.tags)
            self.assertIn('ecosystem:jdk', finding.tags)
            self.assertNotIn('os-package', finding.tags)
            self.assertEqual(finding.severity, 'Critical')

    def test_a_corretto_bound_with_the_fourth_field_still_matches_the_rpm_row(self):
        self._part1_images()
        advisory = self._draft([{'ecosystem': 'jdk', 'package': 'corretto', 'vulnerable_version_range':
                                 '<= 21.0.12.1', 'first_patched_version': None}])
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        target = self.only()
        self.assertEqual((target['environment_id'], target['package_key'], target['version']),
                         (self.env1, 'corretto', '21.0.12'))


class OsPackageTest(_Base):

    def _publish_rpm_advisory(self):
        advisory = self._draft([{'ecosystem': 'amazon:2023', 'package': CORRETTO_RPM,
                                 'vulnerable_version_range': '< 1:21.0.13', 'first_patched_version': None}])
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        return advisory

    def test_an_os_package_finding_is_tagged_os_package_with_its_distribution(self):
        self._part1_images()
        self._publish_rpm_advisory()
        target = self.only()
        self.assertEqual((target['ecosystem'], target['package_key'], target['version']),
                         ('amazon:2023', CORRETTO_RPM, CORRETTO_EVR))
        self.assertIsNone(target['reason'])
        self._switch(True)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 1)
        finding = self._findings()[0]
        self.assertIn('os-package', finding.tags)
        self.assertNotIn('sca', finding.tags)
        self.assertIn('ecosystem:amazon:2023', finding.tags)
        self.assertEqual((finding.os_family, finding.os_release), ('amazon', '2023'))
        self.assertEqual(finding.component_version, CORRETTO_EVR)
        from services.os_identity import is_os_package_finding
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        self.assertTrue(is_os_package_finding(finding))
        self.assertEqual(resolve_ecosystem_and_package(finding)[:2], ('amazon:2023', CORRETTO_RPM))

    def test_trivys_own_os_finding_of_the_cve_is_scanner_reports(self):
        self.scan([('amazon:2023', '', CORRETTO_RPM, CORRETTO_EVR)], tool=TRIVY)
        self.scanner_finding(CVE, CORRETTO_RPM, CORRETTO_EVR, tool=TRIVY, tags=['os-package', 'trivy'],
                             os_family='amazon', os_release='2023.12.20261021 (Amazon Linux)',
                             hash_code='inv06-trivy-os-finding')     # the helper's default is over 64 characters
        self._publish_rpm_advisory()
        self.assertEqual(self.only()['reason'], self.inv.REASON_SCANNER_REPORTS)

    def test_feed_rows_never_match_os_packages_or_jdks(self):
        """K4: no distribution feed; a feed row naming an OS key or `jdk` is not evidence (counted nowhere)."""
        self._part1_images()
        self.advisory('ALAS-2026-0001', CVE, 'amazon:2023', CORRETTO_RPM, rng='< 1:21.0.13', source='osv')
        self.advisory('GHSA-jdk-0001', CVE, 'jdk', 'corretto', rng='< 21.0.13', source='github_advisory')
        self.assertEqual(self.targets(), {})
        self.assertEqual(self.inv.evaluate(self.db.session)['counts']['no_cve'], 0)
        # An internal advisory of the same CVE does match, and the feed row is not among its evidence.
        advisory = self._draft(JDK_ROWS[:1])
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        target = self.only()
        self.assertEqual(target['advisory_ids'], [advisory.advisory_id.upper()])
        self.assertEqual(target['ranges'], ['< 21.0.13'])

    def test_withdrawing_a_cve_keyed_jdk_advisory_closes_its_finding(self):
        """A `jdk` row has no feed rows at all, so its advisory's withdrawal is a person's word even with a CVE."""
        from services.findings_service import FindingsService
        from models.native import NativeFinding
        self._part1_images()
        advisory = self._draft(JDK_ROWS[:1])
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        self._switch(True)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 1)
        self.ias.withdraw(self.db.session, advisory.id, self.admin, reason='Not exploitable here')
        finding = self._findings()[0]
        self.assertTrue(finding.out_of_scope)
        self.assertIsNone(self.db.session.query(NativeFinding.id).filter(
            NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first())


class SqlAndFormTest(_Base):

    def test_the_sql_filter_keeps_the_same_set_as_python(self):
        from models.native import NativeScanComponent
        from services.inventory_match_common import matchable_ecosystem, sql_matchable_ecosystem
        ecosystems = ['npm', 'maven', 'jdk', 'os', 'amazon:2023', 'debian', 'alpine:v3.20', 'ubuntu:22.04:lts',
                      'red hat:enterprise_linux:8', 'rocky linux:9', 'wolfi']
        self.scan([(eco, '', f'pkg{n}', '1.0.0') for n, eco in enumerate(ecosystems)])
        stored = {eco for (eco,) in self.db.session.query(NativeScanComponent.ecosystem).distinct()}
        self.assertEqual(stored, set(ecosystems))
        kept = {eco for (eco,) in self.db.session.query(NativeScanComponent.ecosystem)
                .filter(sql_matchable_ecosystem(NativeScanComponent.ecosystem)).distinct()}
        self.assertEqual(kept, {eco for eco in ecosystems if matchable_ecosystem(eco)})
        self.assertEqual(set(ecosystems) - kept, {'os'})

    def test_the_form_offers_jdk_and_the_os_keys_the_inventory_holds(self):
        from services import internal_advisory_view_service as view
        self._part1_images()
        offered = view.ecosystems(self.db.session, extra=['debian:12', 'os', 'nonsense', ''])
        self.assertEqual(offered[:9], ['crates.io', 'go', 'maven', 'npm', 'nuget', 'packagist', 'pypi', 'rubygems',
                                       'jdk'])
        self.assertIn('amazon:2023', offered)
        self.assertIn('debian:12', offered)                           # an edited row keeps its key
        for absent in ('os', 'nonsense', ''):
            self.assertNotIn(absent, offered)
        self.assertEqual(len(offered), len(set(offered)))
        self.admin.locale = 'en'
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True
        resp = client.get('/advisories/internal/new')
        self.assertEqual(resp.status_code, 200)
        page = resp.get_data(as_text=True)
        self.assertIn('<option value="jdk"', page)
        self.assertIn('<option value="amazon:2023"', page)
        self.assertIn('JEP 223', page)
        self.assertIn('21.0.12.1', page)


if __name__ == '__main__':
    unittest.main()
