"""INV-09: one JDK installation, however each scanner names it.

Written to be run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_09_jdk_identity.py
tests/test_inv_06_matching.py tests/test_inv_06_runtime_rows.py -q -n 4`.

- K1: Syft's IBM Semeru component (`pkg:generic/ibm/java_sdk@21.0.13.0.3%2B1-LTS?repository_url=...ibmruntimes/...`) is a
  `jdk` / `semeru` / `21.0.13.0.3` inventory row, through the CycloneDX parser;
- K2: a Trivy OS package finding (Corretto rpm, Ubuntu deb) holds the `jdk` target at creation (K5, `scanner_reports`)
  and verifies it in the lifecycle (K11); another vendor's package, another version and an unrelated package do not;
- K3: a Grype binary JVM finding (`openjdk 21.0.12.1+1-LTS`, no ecosystem) is the target's installation when the
  environment has one `jdk` vendor at that version and it is the target's, never when it has two; an `ibm` namespace
  names Semeru whatever else the environment holds; otherwise the vendor the install path (`file_path`) names, through
  `runtime_components.vendor_from_hint`, decides, and a path that names none (`/opt/java/openjdk/release`) falls back to
  the single-vendor rule.
"""
import io
import json
import os
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import KEY, SBOM, TRIVY, InventoryBase

CVE = 'CVE-2026-114938'
SEMERU_PURL = ('pkg:generic/ibm/java_sdk@21.0.13.0.3%2B1-LTS'
               '?repository_url=git%40github.com%3Aibmruntimes%2Fopenj9-openjdk-jdk21.git')
CORRETTO_RPM = 'java-25-amazon-corretto-headless'
CORRETTO_EVR = '1:25.0.5.0.10-1.amzn2023.1'
UBUNTU_DEB = 'openjdk-21-jre'
UBUNTU_EVR = '21.0.13.0.3+1-1~24.04.1'


def _bom(*components):
    return json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1, 'components': list(components),
                       'vulnerabilities': []}).encode()


def _jvm_component(purl, name, version, path='/opt/java/openjdk/release'):
    return {'bom-ref': purl, 'type': 'application', 'name': name, 'version': version, 'purl': purl,
            'properties': [{'name': 'syft:package:type', 'value': 'binary'},
                           {'name': 'syft:location:0:path', 'value': path}]}


# -- K1 ---------------------------------------------------------------------------------------------------------------

class SemeruRowTest(unittest.TestCase):

    def test_the_semeru_purl_is_a_jvm_component_with_the_semeru_vendor(self):
        from services.runtime_components import is_jvm_purl, jdk_entry_from_jvm
        self.assertTrue(is_jvm_purl(SEMERU_PURL))
        self.assertEqual(jdk_entry_from_jvm(SEMERU_PURL, '/opt/java/openjdk/release'),
                         ('jdk', '', 'semeru', '21.0.13.0.3'))
        # The namespace alone still says Semeru when the qualifier is missing.
        self.assertEqual(jdk_entry_from_jvm('pkg:generic/ibm/java_sdk@21.0.13.0.3%2B1-LTS', ''),
                         ('jdk', '', 'semeru', '21.0.13.0.3'))
        self.assertTrue(is_jvm_purl(SEMERU_PURL.replace('java_sdk', 'JAVA_SDK')))

    def test_other_generic_packages_are_not_jvms(self):
        from services.runtime_components import is_jvm_purl
        for purl in ('pkg:generic/ibm/java_sdk_tools@1.0', 'pkg:generic/java_sdk@21.0.1', 'pkg:generic/a/b/java_sdk@1',
                     'pkg:maven/ibm/java_sdk@21.0.1', ''):
            self.assertFalse(is_jvm_purl(purl), purl)

    def test_the_cyclonedx_parser_lists_a_semeru_jdk_row(self):
        from services.parsers.cyclonedx import CycloneDXParser
        from services.scan_component_service import rows_from
        parser = CycloneDXParser()
        parser.parse(io.BytesIO(_bom(_jvm_component(SEMERU_PURL, 'java_sdk', '21.0.13.0.3+1-LTS'))), 'syft.json')
        rows = rows_from(parser.listed_components())
        self.assertEqual([(r['ecosystem'], r['package'], r['version']) for r in rows],
                         [('jdk', 'semeru', '21.0.13.0.3')])


# -- the database ------------------------------------------------------------------------------------------------------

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
        self._serial = 0

    def _publish(self, rows):
        """An internal advisory of CVE for `rows` [(vendor, range)] on `jdk`."""
        affected = [{'ecosystem': 'jdk', 'package': vendor, 'vulnerable_version_range': rng,
                     'first_patched_version': None} for vendor, rng in rows]
        advisory = self.ias.create_draft(
            self.db.session, self.admin, title='JDK flaw (internal notice)', description='Seen in the wild.', cve=CVE,
            severity='Critical', references=['https://example.test/notice'], affected=affected)
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)

    def _by_vendor(self):
        return {t['package_key']: t for t in self.targets().values()}

    def _finding(self, name, version, *, tags, **values):
        self._serial += 1
        return self.scanner_finding(CVE, name, version, tool=TRIVY, tags=tags, hash_code=f'inv09-{self._serial}',
                                    **values)

    def _os(self, name, version, family='amazon', release='2023'):
        return self._finding(name, version, tags=['os-package', 'trivy'], os_family=family, os_release=release)

    def _grype(self, name, version, namespace=None, path='/usr/lib/jvm/java/release'):
        tags = ['grype', 'sca'] + ([f'purl-namespace:{namespace}'] if namespace else [])
        return self._finding(name, version, tags=tags, file_path=path)

    def _open(self):
        """Switch Inventory Watch on and open every eligible target; the derived findings by vendor."""
        self.settings.set(KEY, 'true')
        self.inv.create_findings(self.db.session, settings=self.settings)
        from models.native import NativeFinding
        self.db.session.expire_all()
        rows = self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind == self.inv.KIND).all()
        from services import derived_finding_service as derived
        return {derived.parse_uid(f.unique_id_from_tool)[2]: f for f in rows}

    def _decision(self, finding):
        return self.inv.lifecycle_decision(self.db.session, finding)[0]

    def _jdk_list(self, *entries, env=None):
        self.scan([('jdk', '', vendor, version) for vendor, version in entries], env=env, tool=SBOM)


class CorrettoRpmTest(_Base):
    """K2: the Trivy finding of an Amazon Linux Corretto package."""

    def setUp(self):
        super().setUp()
        self._jdk_list(('corretto', '25.0.5.0.10'))
        self._publish([('corretto', '< 25.0.6')])

    def test_an_open_rpm_finding_holds_the_target_at_creation(self):
        self.assertIsNone(self._by_vendor()['corretto']['reason'])
        self._os(CORRETTO_RPM, CORRETTO_EVR)
        target = self._by_vendor()['corretto']
        self.assertEqual(target['reason'], self.inv.REASON_SCANNER_REPORTS)
        self.assertEqual(len(target['scanner_finding_ids']), 1)

    def test_it_verifies_an_open_derived_finding_and_closes_it_as_a_duplicate(self):
        derived = self._open()['corretto']
        self.assertNotEqual(self._decision(derived), self.inv.LIFECYCLE_VERIFIED)
        scanner = self._os(CORRETTO_RPM, CORRETTO_EVR)
        decision, detail = self.inv.lifecycle_decision(self.db.session, derived)
        self.assertEqual((decision, detail['scanner_finding_id']), (self.inv.LIFECYCLE_VERIFIED, scanner.id))
        self.assertEqual(self.inv.lifecycle_pass(self.db.session, settings=self.settings)['verified'], 1)
        self.db.session.expire_all()
        self.assertTrue(derived.duplicate)
        self.assertEqual(derived.duplicate_of_id, scanner.id)

    def test_another_version_another_vendor_or_another_package_does_not(self):
        derived = self._open()['corretto']
        self._os(CORRETTO_RPM, '1:25.0.4.0.9-1.amzn2023.1')                       # another version
        self._os('java-25-openjdk-headless', CORRETTO_EVR, family='fedora', release='41')   # another vendor
        self._os('glibc', CORRETTO_EVR)                                            # not a JDK
        self.assertNotEqual(self._decision(derived), self.inv.LIFECYCLE_VERIFIED)

    def test_a_language_finding_named_like_the_jdk_does_not(self):
        self._finding('java-25-amazon-corretto-headless', CORRETTO_EVR, tags=['sca'], file_path='pom.xml')
        self.assertIsNone(self._by_vendor()['corretto']['reason'])


class UbuntuDebTest(_Base):
    """K2: the Trivy finding of an Ubuntu `openjdk-21-jre`, against the `openjdk` row it gives."""

    def setUp(self):
        super().setUp()
        self._jdk_list(('openjdk', '21.0.13.0.3'))
        self._publish([('openjdk', '< 21.0.14')])

    def test_the_deb_finding_holds_and_verifies_the_target(self):
        derived = self._open()['openjdk']
        self._os(UBUNTU_DEB, UBUNTU_EVR, family='ubuntu', release='24.04')
        self.assertEqual(self._decision(derived), self.inv.LIFECYCLE_VERIFIED)

    def test_the_deb_finding_holds_it_before_creation(self):
        self._os(UBUNTU_DEB, UBUNTU_EVR, family='ubuntu', release='24.04')
        self.assertEqual(self._by_vendor()['openjdk']['reason'], self.inv.REASON_SCANNER_REPORTS)

    def test_another_release_of_the_jdk_is_not_the_same_installation(self):
        self._os(UBUNTU_DEB, '21.0.12+7-1~24.04.1', family='ubuntu', release='24.04')
        self._os('openjdk-17-jre', '17.0.13+11-2~24.04.1', family='ubuntu', release='24.04')
        self.assertIsNone(self._by_vendor()['openjdk']['reason'])


class GrypeBinaryTest(_Base):
    """K3: the Grype finding of a tarball JDK."""

    def test_a_single_vendor_environment_verifies_the_target(self):
        self._jdk_list(('corretto', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13')])
        derived = self._open()['corretto']
        scanner = self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle')
        decision, detail = self.inv.lifecycle_decision(self.db.session, derived)
        self.assertEqual((decision, detail['scanner_finding_id']), (self.inv.LIFECYCLE_VERIFIED, scanner.id))

    def test_it_holds_the_target_at_creation_whatever_name_the_binary_has(self):
        self._jdk_list(('corretto', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13')])
        self._grype('java_sdk', '21.0.12.1+1-LTS')
        self.assertEqual(self._by_vendor()['corretto']['reason'], self.inv.REASON_SCANNER_REPORTS)

    def test_a_two_vendor_environment_does_not_verify_either_target(self):
        self._jdk_list(('corretto', '21.0.12.1'), ('temurin', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13'), ('temurin', '< 21.0.13')])
        found = self._open()
        self.assertEqual(set(found), {'corretto', 'temurin'})
        self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle')
        for derived in found.values():
            self.assertNotEqual(self._decision(derived), self.inv.LIFECYCLE_VERIFIED)

    def test_a_vendor_at_another_version_does_not_count_as_a_second_vendor(self):
        self._jdk_list(('corretto', '21.0.12.1'), ('temurin', '17.0.12'))
        self._publish([('corretto', '< 21.0.13')])
        self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle')
        self.assertEqual(self._by_vendor()['corretto']['reason'], self.inv.REASON_SCANNER_REPORTS)

    def test_another_version_or_another_package_is_not_the_installation(self):
        self._jdk_list(('corretto', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13')])
        self._grype('openjdk', '21.0.11.0+9-LTS')
        self._grype('jackson-databind', '21.0.12.1')
        self.assertIsNone(self._by_vendor()['corretto']['reason'])

    def test_an_ibm_namespace_verifies_semeru_and_not_corretto(self):
        self._jdk_list(('semeru', '21.0.13.0.3'), ('corretto', '21.0.13.0.3'))
        self._publish([('semeru', '< 21.0.14'), ('corretto', '< 21.0.14')])
        found = self._open()
        self._grype('java_sdk', '21.0.13.0.3+1-LTS', namespace='ibm', path='/opt/java/openjdk/release')
        self.assertEqual(self._decision(found['semeru']), self.inv.LIFECYCLE_VERIFIED)
        self.assertNotEqual(self._decision(found['corretto']), self.inv.LIFECYCLE_VERIFIED)

    def test_an_ibm_namespace_is_not_a_corretto_installation_even_when_corretto_is_alone(self):
        self._jdk_list(('corretto', '21.0.13.0.3'))
        self._publish([('corretto', '< 21.0.14')])
        self._grype('java_sdk', '21.0.13.0.3+1-LTS', namespace='ibm')
        self.assertIsNone(self._by_vendor()['corretto']['reason'])

    def test_a_corretto_install_path_verifies_corretto_in_a_two_vendor_environment_and_not_temurin(self):
        self._jdk_list(('corretto', '21.0.12.1'), ('temurin', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13'), ('temurin', '< 21.0.13')])
        found = self._open()
        self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle',
                    path='/usr/lib/jvm/java-21-amazon-corretto/release')
        self.assertEqual(self._decision(found['corretto']), self.inv.LIFECYCLE_VERIFIED)
        self.assertNotEqual(self._decision(found['temurin']), self.inv.LIFECYCLE_VERIFIED)

    def test_the_namespace_tag_comes_before_the_install_path(self):
        self._jdk_list(('semeru', '21.0.13.0.3'), ('corretto', '21.0.13.0.3'))
        self._publish([('semeru', '< 21.0.14'), ('corretto', '< 21.0.14')])
        found = self._open()
        self._grype('java_sdk', '21.0.13.0.3+1-LTS', namespace='ibm',
                    path='/usr/lib/jvm/java-21-amazon-corretto/release')
        self.assertEqual(self._decision(found['semeru']), self.inv.LIFECYCLE_VERIFIED)
        self.assertNotEqual(self._decision(found['corretto']), self.inv.LIFECYCLE_VERIFIED)

    def test_a_path_that_names_another_vendor_is_not_a_single_vendor_match(self):
        self._jdk_list(('corretto', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13')])
        self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle', path='/usr/lib/jvm/temurin-21-jdk-amd64/release')
        self.assertIsNone(self._by_vendor()['corretto']['reason'])

    def test_an_install_path_that_names_no_vendor_still_uses_the_single_vendor_rule(self):
        path = '/opt/java/openjdk/release'
        self._jdk_list(('corretto', '21.0.12.1'), ('temurin', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13'), ('temurin', '< 21.0.13')])
        found = self._open()
        self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle', path=path)
        for derived in found.values():
            self.assertNotEqual(self._decision(derived), self.inv.LIFECYCLE_VERIFIED)

    def test_an_install_path_that_names_no_vendor_verifies_a_lone_vendor(self):
        self._jdk_list(('corretto', '21.0.12.1'))
        self._publish([('corretto', '< 21.0.13')])
        derived = self._open()['corretto']
        self._grype('openjdk', '21.0.12.1+1-LTS', namespace='oracle', path='/opt/java/openjdk/release')
        self.assertEqual(self._decision(derived), self.inv.LIFECYCLE_VERIFIED)


class VendorHintTest(unittest.TestCase):
    """`vendor_from_hint` is the one reading of a repository address or install path; `jdk_entry_from_jvm` keeps its results."""

    def test_the_install_paths_and_addresses_it_knows(self):
        from services.runtime_components import vendor_from_hint
        for text_, vendor in (('/usr/lib/jvm/java-21-amazon-corretto/release', 'corretto'),
                              ('/USR/LIB/JVM/TEMURIN-21-JDK-AMD64', 'temurin'),
                              ('github.com/adoptium/jdk21u.git', 'temurin'),
                              ('git@github.com:ibmruntimes/openj9-openjdk-jdk21.git', 'semeru'),
                              ('/usr/lib/jvm/zulu21/release', 'zulu')):
            self.assertEqual(vendor_from_hint(text_), vendor, text_)
        for text_ in ('/opt/java/openjdk/release', '/usr/lib/jvm/java/release', '', None):
            self.assertEqual(vendor_from_hint(text_), '', text_)

    def test_jdk_entry_from_jvm_is_unchanged(self):
        from services.runtime_components import jdk_entry_from_jvm
        oracle = 'pkg:generic/oracle/openjdk@21.0.12.1%2B1-LTS'
        self.assertEqual(jdk_entry_from_jvm(oracle, '/usr/lib/jvm/java-21-amazon-corretto/release'),
                         ('jdk', '', 'corretto', '21.0.12.1'))
        self.assertEqual(jdk_entry_from_jvm(oracle, '/opt/java/openjdk/release'), ('jdk', '', 'openjdk', '21.0.12.1'))
        # The repository qualifier is read before the path.
        self.assertEqual(jdk_entry_from_jvm(oracle + '?repository_url=github.com/adoptium/jdk21u.git',
                                            '/usr/lib/jvm/java-21-amazon-corretto/release'),
                         ('jdk', '', 'temurin', '21.0.12.1'))
        # Then the namespace, then `oracle` for the jdk product, else `openjdk`.
        self.assertEqual(jdk_entry_from_jvm('pkg:generic/azul/jdk@21.0.12.1', '/opt/java/openjdk/release'),
                         ('jdk', '', 'zulu', '21.0.12.1'))
        self.assertEqual(jdk_entry_from_jvm('pkg:generic/oracle/jdk@21.0.12.1', ''), ('jdk', '', 'oracle', '21.0.12.1'))


class UnchangedTest(_Base):
    """A language ecosystem target is read as before: the raw version, the same ecosystem."""

    def test_an_npm_target_ignores_jdk_rules(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-9001', 'CVE-2026-9001', 'npm', 'left-pad')
        self.scanner_finding('CVE-2026-9001', 'left-pad', '1.0.0')
        self.assertEqual(self.only()['reason'], self.inv.REASON_SCANNER_REPORTS)


if __name__ == '__main__':
    unittest.main()
