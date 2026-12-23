"""ADV-23 (option A) — OS-package findings: what the parsers keep, the ecosystem key, the resolver, and why no
automation widens. Pure: no database.

Plan: internal plan ADV-23. The database half (verdict sweep, import, migration 197,
suppression export, AI evidence, the finding card) is in test_adv_23_os_verdict_db.py.
"""
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import os_identity  # noqa: E402
from services.advisory_ecosystems import (OSV_ECOSYSTEMS, canonical_ecosystem, is_os_ecosystem,  # noqa: E402
                                          os_ecosystem)
from tests import parser_fixtures as fx  # noqa: E402

TRIVY = 'Trivy Scan'


def _trivy(report):
    from services.parsers.trivy import TrivyParser
    return TrivyParser().parse(io.BytesIO(json.dumps(report).encode()), 'trivy.json')


def _os_vuln(vuln_id='CVE-2026-0001', pkg='libssl3', **extra):
    return dict({'VulnerabilityID': vuln_id, 'PkgName': pkg, 'InstalledVersion': '3.0.11-1~deb12u2',
                 'Severity': 'HIGH'}, **extra)


def _finding(**kw):
    base = dict(component_name='libssl3', component_version='3.0.11-1~deb12u2', file_path='', description='',
                tags=['trivy', 'os-package'], os_family=None, os_release=None, vendor_fix_status=None, id=1,
                cve='CVE-2026-0001', mitigation='', test_id=None)
    base.update(kw)
    return SimpleNamespace(**base)


class TrivyParserTestCase(unittest.TestCase):

    def test_every_trivy_status_is_kept(self):
        findings = fx.parse_fixture(TRIVY, 'real-defectdojo-all-statuses.json').findings
        self.assertEqual(sorted(f.vendor_fix_status for f in findings), sorted(os_identity.VENDOR_FIX_STATUSES))
        self.assertEqual({(f.os_family, f.os_release) for f in findings}, {('debian', '10.13')})

    def test_metadata_os_comes_before_the_target_text(self):
        report = {'SchemaVersion': 2, 'ArtifactName': 'app:1', 'Metadata': {'OS': {'Family': 'debian', 'Name': '12.5'}},
                  'Results': [{'Target': 'app:1 (debian 12.4)', 'Class': 'os-pkgs', 'Type': 'debian',
                               'Vulnerabilities': [_os_vuln(Status='will_not_fix')]}]}
        (finding,) = _trivy(report)
        self.assertEqual((finding.os_family, finding.os_release, finding.vendor_fix_status),
                         ('debian', '12.5', 'will_not_fix'))

    def test_the_target_text_then_the_purl_then_the_type(self):
        def one(target, purl=None, metadata=None):
            vuln = _os_vuln()
            if purl:
                vuln['PkgIdentifier'] = {'PURL': purl}
            report = {'SchemaVersion': 2, 'ArtifactName': 'app', 'Results': [
                {'Target': target, 'Class': 'os-pkgs', 'Type': 'ubuntu', 'Vulnerabilities': [vuln]}]}
            if metadata is not None:
                report['Metadata'] = metadata
            (finding,) = _trivy(report)
            return finding.os_family, finding.os_release
        self.assertEqual(one('app:1 (ubuntu 24.04)'), ('ubuntu', '24.04'))
        self.assertEqual(one('rootfs', 'pkg:deb/ubuntu/apt@2.4.11?arch=amd64&distro=ubuntu-22.04'), ('ubuntu', '22.04'))
        self.assertEqual(one('rootfs'), ('ubuntu', ''), "the result's Type names the family, no release")
        # A Metadata of an unexpected type is not read (and not noted): the target decides.
        self.assertEqual(one('app:1 (ubuntu 24.04)', metadata={'OS': 'ubuntu'}), ('ubuntu', '24.04'))

    def test_a_missing_status_is_stated_as_none_given(self):
        report = {'SchemaVersion': 2, 'ArtifactName': 'app', 'Results': [
            {'Target': 'app (alpine 3.19.1)', 'Class': 'os-pkgs', 'Type': 'alpine',
             'Vulnerabilities': [_os_vuln(), _os_vuln('CVE-2026-0002', Status=7), _os_vuln('CVE-2026-0003',
                                                                                         Status='made_up')]}]}
        self.assertEqual([f.vendor_fix_status for f in _trivy(report)], ['', '', ''])

    def test_a_library_gets_no_system(self):
        report = {'SchemaVersion': 2, 'ArtifactName': 'app', 'Metadata': {'OS': {'Family': 'debian', 'Name': '12'}},
                  'Results': [{'Target': 'app/package-lock.json', 'Class': 'lang-pkgs', 'Type': 'npm',
                               'Vulnerabilities': [_os_vuln(pkg='lodash', Status='fixed')]}]}
        (finding,) = _trivy(report)
        self.assertEqual((finding.os_family, finding.os_release, finding.vendor_fix_status), ('', '', 'fixed'))
        self.assertNotIn('os-package', finding.tags)

    def test_trivy_before_0_20_without_class(self):
        report = [{'Target': 'app (alpine 3.9.4)', 'Type': 'alpine', 'Vulnerabilities': [_os_vuln(pkg='musl')]}]
        (finding,) = _trivy(report)
        self.assertIn('os-package', finding.tags)
        self.assertEqual((finding.os_family, finding.os_release), ('alpine', '3.9.4'))

    def test_trivy_k8s_reads_each_result_s_target(self):
        findings = fx.parse_fixture(TRIVY, 'k8s-resources.json').findings
        os_rows = [f for f in findings if 'os-package' in f.tags]
        self.assertTrue(os_rows)
        self.assertEqual({(f.os_family, f.os_release) for f in os_rows}, {('debian', '12.7')})
        self.assertEqual({f.vendor_fix_status for f in os_rows}, {'fixed', 'affected'})
        old = [f for f in fx.parse_fixture(TRIVY, 'real-defectdojo-kubernetes.json').findings if 'os-package' in f.tags]
        self.assertEqual({(f.os_family, f.os_release, f.vendor_fix_status) for f in old}, {('debian', '10.4', '')})

    def test_the_identity_does_not_move(self):
        # The three values are state (identity lock NOT_LOCKED_FIELDS), so a status change is the same finding.
        a = _trivy({'SchemaVersion': 2, 'ArtifactName': 'x', 'Results': [
            {'Target': 'app (debian 12.4)', 'Class': 'os-pkgs', 'Type': 'debian',
             'Vulnerabilities': [_os_vuln(Status='affected')]}]})[0]
        b = _trivy({'SchemaVersion': 2, 'ArtifactName': 'x', 'Metadata': {'OS': {'Family': 'debian', 'Name': '12.5'}},
                    'Results': [{'Target': 'app (debian 12.4)', 'Class': 'os-pkgs', 'Type': 'debian',
                                 'Vulnerabilities': [_os_vuln(Status='will_not_fix')]}]})[0]
        self.assertEqual(a.unique_id_from_tool, b.unique_id_from_tool)
        from tests.parser_identity_lock import NOT_LOCKED_FIELDS
        for field in ('os_family', 'os_release', 'vendor_fix_status'):
            self.assertIn(field, NOT_LOCKED_FIELDS)


class OtherParsersTestCase(unittest.TestCase):

    def test_grype_distro_and_fix_state(self):
        findings = fx.parse_fixture('Anchore Grype', 'real-defectdojo-check-all-fields.json').findings
        os_rows = [f for f in findings if 'os-package' in f.tags]
        self.assertTrue(os_rows)
        self.assertEqual({(f.os_family, f.os_release) for f in os_rows}, {('debian', '10')})
        self.assertTrue({f.vendor_fix_status for f in os_rows} <= {'will_not_fix', 'affected', 'fixed', 'unknown'})
        self.assertEqual(os_identity.grype_vendor_status('wont-fix'), 'will_not_fix')
        self.assertEqual(os_identity.grype_vendor_status('not-fixed'), 'affected')
        self.assertIsNone(os_identity.grype_vendor_status('whatever'))

    def test_gitlab_container_scanning_operating_system(self):
        findings = fx.parse_fixture('GitLab Container Scan', 'findings.json').findings
        self.assertEqual({(f.os_family, f.os_release) for f in findings}, {('debian', '12.1')})
        self.assertEqual({f.vendor_fix_status for f in findings}, {None}, 'GitLab states no fix status')

    def test_cyclonedx_purl_distro(self):
        findings = fx.parse_fixture('CycloneDX SBOM', 'real-defectdojo-issue-9277.json').findings
        os_rows = [f for f in findings if 'os-package' in f.tags]
        self.assertEqual({(f.os_family, f.os_release) for f in os_rows}, {('ubuntu', '22.04'), ('debian', '10.12')})
        self.assertTrue(all(f.os_family == '' for f in findings if 'os-package' not in f.tags))


class OsHelpersTestCase(unittest.TestCase):

    def test_target_and_description_readers(self):
        self.assertEqual(os_identity.os_from_target('reg/app:a1b2 (debian 12.4)'), ('debian', '12.4'))
        self.assertEqual(os_identity.os_from_target('app (amazon 2 (Karoo))'), ('amazon', '2 (Karoo)'))
        self.assertEqual(os_identity.os_from_target('requirements.txt'), (None, None))
        k8s = ('text\n\nKubernetes resource: ns/Deployment/api.\n'
               'Scanned target (type: debian): docker.io/redis:6.0.5 (debian 10.4).\nImage: x.')
        self.assertEqual(os_identity.os_from_description(k8s), ('debian', '10.4'))
        self.assertEqual(os_identity.os_from_description('d\nOperating system: debian 12.1\nPackage: a 1'),
                         ('debian', '12.1'))
        self.assertEqual(os_identity.os_from_description('no system here'), (None, None))

    def test_family_aliases(self):
        for raw, family in (('Debian GNU/Linux', 'debian'), ('rhel', 'redhat'), ('amzn', 'amazon'),
                            ('almalinux', 'alma'), ('opensuse.leap', 'opensuse-leap'), ('a/b', None), ('', None)):
            with self.subTest(raw=raw):
                self.assertEqual(os_identity.normalize_family(raw), family)


AMAZON_TARGET = 'registry.example.test/shop/api:1.4 (amazon 2023.12.20260727 (Amazon Linux))'


class StoredTrivyOsPackageTestCase(unittest.TestCase):
    """ADV-23-F2: a Trivy finding stored as `sca` (before the parser wrote `os-package`) on an OS result's target."""

    def _legacy(self, **kw):
        return _finding(tags=['trivy', 'sca'], file_path=AMAZON_TARGET, **kw)

    def test_the_nested_parenthesis_target_names_amazon_and_its_major_release(self):
        self.assertEqual(os_identity.os_from_target(AMAZON_TARGET), ('amazon', '2023.12.20260727 (Amazon Linux)'))
        self.assertEqual(os_ecosystem(*os_identity.os_from_target(AMAZON_TARGET)), 'amazon:2023')
        self.assertEqual(os_identity.os_from_target('app (amazon 2 (Karoo))'), ('amazon', '2 (Karoo)'))
        self.assertEqual(os_ecosystem(*os_identity.os_from_target('app (amazon 2 (Karoo))')), 'amazon:2')

    def test_the_parser_reads_the_same_target(self):
        report = {'SchemaVersion': 2, 'ArtifactName': 'app', 'Results': [
            {'Target': AMAZON_TARGET, 'Class': 'os-pkgs', 'Type': 'amazon', 'Vulnerabilities': [_os_vuln()]}]}
        (finding,) = _trivy(report)
        self.assertEqual((finding.os_family, finding.os_release, finding.tags),
                         ('amazon', '2023.12.20260727 (Amazon Linux)', ['trivy', 'os-package']))

    def test_a_trivy_sca_finding_on_an_os_target_is_an_os_package(self):
        self.assertTrue(os_identity.is_os_package_finding(self._legacy()))
        self.assertEqual(os_identity.finding_os(self._legacy()), ('amazon', '2023.12.20260727 (Amazon Linux)'))
        for target in ('app:1 (debian 12.4)', 'app (amazon 2 (Karoo))', 'rootfs (alpine 3.19.1)',
                       'x (opensuse-leap 15.4)', 'x (centos-stream 9)'):
            with self.subTest(target=target):
                self.assertTrue(os_identity.is_os_package_finding(_finding(tags=['trivy', 'sca'], file_path=target)))

    def test_the_resolver_names_the_distribution(self):
        from services.no_fix_auto_ra_service import _no_fix_identity, resolve_ecosystem_and_package
        self.assertEqual(resolve_ecosystem_and_package(self._legacy()), ('amazon:2023', 'libssl3', None))
        self.assertEqual(_no_fix_identity(self._legacy()), (None, None, None), 'No-Fix reads it as unresolved')

    def test_nothing_else_is_read_as_an_os_package(self):
        for label, finding in (
                ('a library path', _finding(tags=['trivy', 'sca'], file_path='package-lock.json')),
                ('a library with a parenthesis', _finding(tags=['trivy', 'sca'], file_path='src/app (copy 2)')),
                ('a family Trivy has no OS of', _finding(tags=['trivy', 'sca'], file_path='app (nodejs 20.1)')),
                ('another scanner', _finding(tags=['snyk', 'sca'], file_path=AMAZON_TARGET)),
                ('a licence on the OS target', _finding(tags=['trivy', 'license'], file_path=AMAZON_TARGET)),
                ('a secret on the OS target', _finding(tags=['trivy', 'secret'], file_path=AMAZON_TARGET)),
                ('no tags', _finding(tags=[], file_path=AMAZON_TARGET)),
                ('no path', _finding(tags=['trivy', 'sca'], file_path=None)),
                ('an OS target in the middle', _finding(tags=['trivy', 'sca'], file_path='app (debian 12) x'))):
            with self.subTest(label):
                self.assertFalse(os_identity.is_os_package_finding(finding))

    def test_the_parser_and_the_judge_share_one_family_list(self):
        from services.parsers import trivy
        self.assertIs(trivy._OS_FAMILIES, os_identity.TRIVY_OS_FAMILIES)
        for family in ('amazon', 'debian', 'alpine', 'ubuntu', 'redhat', 'rocky', 'alma', 'wolfi'):
            self.assertIn(family, os_identity.TRIVY_OS_FAMILIES)
        self.assertNotIn('npm', os_identity.TRIVY_OS_FAMILIES)


class OsEcosystemTestCase(unittest.TestCase):

    def test_the_plan_s_keys(self):
        for family, release, key in (('debian', '12.4', 'debian:12'), ('alpine', '3.19.1', 'alpine:v3.19'),
                                     ('ubuntu', '22.04', 'ubuntu:22.04:lts'), ('ubuntu', '24.10', 'ubuntu:24.10'),
                                     ('ubuntu', '26.04', 'ubuntu:26.04:lts'),
                                     ('redhat', '8.9', 'red hat:enterprise_linux:8'), ('rocky', '9.3', 'rocky linux:9'),
                                     ('alma', '9.3', 'almalinux:9'), ('amazon', '2023', 'amazon:2023'),
                                     ('debian', 'trixie/sid', 'debian'), ('debian', None, 'debian'),
                                     ('wolfi', '20230201', 'wolfi'), (None, '12', None)):
            with self.subTest(family=family, release=release):
                self.assertEqual(os_ecosystem(family, release), key)
                if key:
                    self.assertTrue(is_os_ecosystem(key))

    def test_no_language_ecosystem_is_an_os_one(self):
        from services.no_fix_auto_ra_service import IDENTITY_ECOSYSTEMS, NO_FIX_ECOSYSTEMS
        from services.advisory_content_service import SUPPORTED_ECOSYSTEMS
        names = set(IDENTITY_ECOSYSTEMS) | set(NO_FIX_ECOSYSTEMS) | set(SUPPORTED_ECOSYSTEMS) | {
            canonical_ecosystem(n) for n in OSV_ECOSYSTEMS} | {'pip', 'composer', 'rust', 'hex', 'github actions',
                                                                'swifturl', 'pub', None, ''}
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(is_os_ecosystem(name))


    def test_every_key_the_plan_makes_has_a_version_order_or_is_exact_only(self):
        # INV-06 K3: `compare_versions` orders an rpm or deb distribution's versions (None for apk, which is exact-only,
        # and for a family without a package manager here); a language ecosystem never reaches the OS order.
        from services.no_fix_outcome import compare_versions
        from services.os_version_order import scheme_of_ecosystem
        for family, release, scheme in (('debian', '12.4', 'dpkg'), ('ubuntu', '22.04', 'dpkg'),
                                        ('redhat', '8.9', 'rpm'), ('rocky', '9.3', 'rpm'), ('alma', '9.3', 'rpm'),
                                        ('amazon', '2023', 'rpm'), ('alpine', '3.19.1', 'apk'), ('wolfi', None, 'apk')):
            key = os_ecosystem(family, release)
            with self.subTest(key=key):
                self.assertEqual(scheme_of_ecosystem(key), scheme)
                ordered = compare_versions('1.0-1', '1.0-2', key)
                self.assertEqual(ordered, None if scheme == 'apk' else -1)
        for name in ('pypi', 'npm', 'maven', 'nuget', 'go'):
            self.assertIsNone(scheme_of_ecosystem(name))


class ResolverTestCase(unittest.TestCase):

    def resolve(self, finding):
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        return resolve_ecosystem_and_package(finding)

    def test_the_stored_system(self):
        self.assertEqual(self.resolve(_finding(os_family='debian', os_release='12.4')), ('debian:12', 'libssl3', None))

    def test_the_target_text_for_a_row_without_columns(self):
        self.assertEqual(self.resolve(_finding(file_path='app:1 (alpine 3.19.1)')), ('alpine:v3.19', 'libssl3', None))
        self.assertEqual(self.resolve(SimpleNamespace(component_name='bash', component_version='5', tags=['os-package'],
                                                      file_path='ns/Deployment/a',
                                                      description='Scanned target (type: debian): i (debian 10.4).')),
                         ('debian:10', 'bash', None))

    def test_os_package_is_read_before_any_language_rule(self):
        # An `ecosystem:` tag an earlier registry probe wrote, or a colon in the name, does not make it a library.
        finding = _finding(os_family='ubuntu', os_release='24.04', tags=['trivy', 'os-package', 'ecosystem:npm'],
                           component_name='libc6')
        self.assertEqual(self.resolve(finding), ('ubuntu:24.04:lts', 'libc6', None))

    def test_an_unknown_system_resolves_nothing(self):
        self.assertEqual(self.resolve(_finding(file_path='rootfs')), (None, None, None))

    def test_a_library_resolves_as_before(self):
        lib = _finding(tags=['trivy', 'sca', 'ecosystem:npm'], component_name='lodash', file_path='package-lock.json',
                       os_family='debian', os_release='12')
        self.assertEqual(self.resolve(lib), ('npm', 'lodash', None))


class NoFixStaysOutTestCase(unittest.TestCase):

    def test_the_allow_list_is_unchanged(self):
        from services.no_fix_auto_ra_service import NO_FIX_ECOSYSTEMS
        # NOFIX-REV-01-F3 (owner decision 2026-10-23): NuGet joined; no OS ecosystem did.
        self.assertEqual(NO_FIX_ECOSYSTEMS, frozenset({'pypi', 'npm', 'maven', 'nuget'}))

    def test_no_fix_reads_an_os_package_as_unresolved(self):
        from services import no_fix_auto_ra_service as nf
        finding = _finding(os_family='debian', os_release='12.4')
        self.assertEqual(nf._no_fix_identity(finding), (None, None, None))
        self.assertEqual(nf._resolve_current_identity(None, finding), (None, None, '3.0.11-1~deb12u2'))

    def test_an_os_package_is_never_eligible(self):
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        eligible, reason, _ = is_no_fix_eligible(_finding(os_family='debian', os_release='12.4',
                                                          vendor_fix_status='will_not_fix'))
        self.assertFalse(eligible)
        self.assertIn('Operating-system packages', reason)


class ContentCheckStaysOutTestCase(unittest.TestCase):

    def test_an_os_package_is_never_compared(self):
        from services import advisory_content_service as acs
        verdict = SimpleNamespace(advisory_packages=[{'ecosystem': 'debian:12', 'name': 'openssl'}])
        result, evidence = acs.check_finding(None, _finding(os_family='debian', os_release='12'), verdict)
        self.assertEqual(result, acs.UNDECIDED)
        self.assertEqual(evidence[0]['outcome'], acs.UNSUPPORTED)
        self.assertEqual(acs.SUPPORTED_ECOSYSTEMS, ('maven', 'pypi', 'npm'))

    def test_the_new_class_can_never_be_closed(self):
        from services import advisory_content_service as acs
        self.assertNotIn('no_advisory_source', acs.CHECKED_VERDICTS)
        self.assertEqual(acs.AUTO_DISMISS_IDENTITY_KINDS, frozenset({'cve', 'advisory_id'}))
        # Even a forged `absent` on such a row is refused before anything else is read.
        verdict = SimpleNamespace(content_result=acs.ABSENT, verdict='no_advisory_source')
        self.assertEqual(acs.dismissal_blocker(None, _finding(), verdict), acs.BLOCK_VERDICT_NOT_CHECKED)


class AiEvidenceTestCase(unittest.TestCase):

    def test_an_os_ecosystem_is_never_looked_up(self):
        from services import advisory_evidence_service as aes
        with mock.patch('requests.sessions.Session.request', side_effect=AssertionError('network')):
            evidence = aes.collect_advisory_evidence('CVE-2026-0001', 'debian:12', 'libssl3')
        self.assertEqual(evidence['lookup_status'], 'no_advisory_source')
        self.assertFalse(evidence['machine_verified_package_mismatch'])
        self.assertIsNone(evidence['package_match'])
        self.assertIn('No advisory source for operating-system packages is loaded', evidence['note'])
        self.assertIsNone(aes.describe_for_card(evidence), 'the AI card shows only found evidence')

    def test_the_evidence_carries_what_the_scanner_said(self):
        from services.advisory_evidence_service import no_advisory_source_evidence
        evidence = no_advisory_source_evidence('cve-2026-1', 'debian:12', 'libssl3',
                                               _finding(os_family='debian', os_release='12.4',
                                                        vendor_fix_status='will_not_fix'))
        self.assertEqual(evidence['cve'], 'CVE-2026-1')
        self.assertEqual(evidence['operating_system'], {'family': 'debian', 'release': '12.4'})
        self.assertEqual(evidence['vendor_fix_status'], 'will_not_fix')


if __name__ == '__main__':
    unittest.main()
