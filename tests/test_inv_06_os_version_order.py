"""INV-06 part 2 (K3): `services/os_version_order.py`, the order of rpm EVRs, dpkg versions and JDK versions, and
`no_fix_outcome.compare_versions` reading it for the OS and `jdk` ecosystems. Pure: no database.

Plan: internal plan INV-06 (section 5).
Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_06_os_version_order.py -q -n 2`.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import os_version_order as ovo  # noqa: E402

# rpm `tests/rpmvercmp.at` (RPMVERCMP(a, b, expected)), the version-only strings.
RPMVERCMP_AT = (
    ('1.0', '1.0', 0), ('1.0', '2.0', -1), ('2.0', '1.0', 1),
    ('2.0.1', '2.0.1', 0), ('2.0', '2.0.1', -1), ('2.0.1', '2.0', 1),
    ('2.0.1a', '2.0.1a', 0), ('2.0.1a', '2.0.1', 1), ('2.0.1', '2.0.1a', -1),
    ('5.5p1', '5.5p1', 0), ('5.5p1', '5.5p2', -1), ('5.5p2', '5.5p1', 1),
    ('5.5p10', '5.5p10', 0), ('5.5p1', '5.5p10', -1), ('5.5p10', '5.5p1', 1),
    ('10xyz', '10.1xyz', -1), ('10.1xyz', '10xyz', 1),
    ('xyz10', 'xyz10', 0), ('xyz10', 'xyz10.1', -1), ('xyz10.1', 'xyz10', 1),
    ('xyz.4', 'xyz.4', 0), ('xyz.4', '8', -1), ('8', 'xyz.4', 1), ('xyz.4', '2', -1), ('2', 'xyz.4', 1),
    ('5.5p2', '5.6p1', -1), ('5.6p1', '5.5p2', 1), ('5.6p1', '6.5p1', -1), ('6.5p1', '5.6p1', 1),
    ('6.0.rc1', '6.0', 1), ('6.0', '6.0.rc1', -1),
    ('10b2', '10a1', 1), ('10a2', '10b2', -1),
    ('1.0aa', '1.0aa', 0), ('1.0a', '1.0aa', -1), ('1.0aa', '1.0a', 1),
    ('10.0001', '10.0001', 0), ('10.0001', '10.1', 0), ('10.1', '10.0001', 0),
    ('10.0001', '10.0039', -1), ('10.0039', '10.0001', 1),
    ('4.999.9', '5.0', -1), ('5.0', '4.999.9', 1),
    ('20101121', '20101121', 0), ('20101121', '20101122', -1), ('20101122', '20101121', 1),
    ('2_0', '2_0', 0), ('2.0', '2_0', 0), ('2_0', '2.0', 0),
    ('a', 'a', 0), ('a+', 'a+', 0), ('a+', 'a_', 0), ('a_', 'a+', 0),
    ('+a', '+a', 0), ('+a', '_a', 0), ('_a', '+a', 0), ('+_', '+_', 0), ('_+', '+_', 0), ('_+', '_+', 0),
    ('+', '_', 0), ('_', '+', 0),
    # tilde
    ('1.0~rc1', '1.0~rc1', 0), ('1.0~rc1', '1.0', -1), ('1.0', '1.0~rc1', 1),
    ('1.0~rc1', '1.0~rc2', -1), ('1.0~rc2', '1.0~rc1', 1),
    ('1.0~rc1~git123', '1.0~rc1~git123', 0), ('1.0~rc1~git123', '1.0~rc1', -1), ('1.0~rc1', '1.0~rc1~git123', 1),
    # caret
    ('1.0^', '1.0^', 0), ('1.0^', '1.0', 1), ('1.0', '1.0^', -1),
    ('1.0^git1', '1.0^git1', 0), ('1.0^git1', '1.0', 1), ('1.0', '1.0^git1', -1),
    ('1.0^git1', '1.0^git2', -1), ('1.0^git2', '1.0^git1', 1),
    ('1.0^git1', '1.01', -1), ('1.01', '1.0^git1', 1),
    ('1.0^20160101', '1.0^20160101', 0), ('1.0^20160101', '1.0.1', -1), ('1.0.1', '1.0^20160101', 1),
    ('1.0^20160101^git1', '1.0^20160101^git1', 0), ('1.0^20160102', '1.0^20160101^git1', 1),
    ('1.0^20160101^git1', '1.0^20160102', -1),
    ('1.0~rc1^git1', '1.0~rc1^git1', 0), ('1.0~rc1^git1', '1.0~rc1', 1), ('1.0~rc1', '1.0~rc1^git1', -1),
    ('1.0^git1~pre', '1.0^git1~pre', 0), ('1.0^git1', '1.0^git1~pre', 1), ('1.0^git1~pre', '1.0^git1', -1),
)

# EVR texts as Trivy and Syft write them (plan 3.2): epoch only when not 0, release after the last `-`.
RPM_EVR = (
    ('1:21.0.12.1-1.amzn2023', '1:21.0.12.1-1.amzn2023', 0),
    ('1:21.0.12.1-1.amzn2023', '1:21.0.13.0-1.amzn2023', -1),
    ('1:21.0.12.1-2.amzn2023', '1:21.0.12.1-1.amzn2023', 1),
    ('1:1.0-1', '2.0-1', 1),                        # epoch outranks the version
    ('0:2.0-1', '2.0-1', 0),                        # a written epoch 0 is a missing one
    ('2.34-52.amzn2023', '2.34-53.amzn2023', -1),
    ('2.34-9.amzn2023', '2.34-53.amzn2023', -1),    # numeric segments, not text
    ('2.34', '2.34-53.amzn2023', 0),                # a bound without a release: the release is not compared
    ('2.34-53.amzn2023', '2.35', -1),
    ('1:1.0', '9.9', 1),                            # a bound without an epoch is epoch 0
    ('1.0-1~rc1', '1.0-1', -1),
)

# Debian Policy 5.6.12 / deb-version(7): `~` before everything (even the end), letters before other characters,
# digit runs by value, epoch first, revision last. dpkg `lib/dpkg/version.c`.
DPKG = (
    ('1.0', '1.0', 0), ('1.0', '1.1', -1), ('1.10', '1.9', 1), ('1.0', '1.0.1', -1),
    ('1.0~rc1', '1.0', -1), ('1.0~~', '1.0~', -1), ('1.0~', '1.0', -1), ('1.0~~a', '1.0~~', 1), ('1.0~~', '1.0~~a', -1),
    ('1.0~~a', '1.0~', -1), ('1.0a', '1.0', 1), ('1.0a', '1.0+', -1), ('1.0+', '1.0', 1), ('1.0~rc1', '1.0~rc2', -1),
    ('1:1.0', '2.0', 1), ('0:1.0', '1.0', 0), ('1:1.0-1', '1:1.0-2', -1), ('2:0.1', '1:9.9', 1),
    ('1.0-1', '1.0-2', -1), ('1.0-9', '1.0-10', -1), ('1.0', '1.0-0', 0), ('1.0-01', '1.0-1', 0),
    ('7.6p2-4', '7.6-0', 1), ('1.0.3-3', '1.0-1', 1), ('1.3', '1.2.2-2', 1),
    ('2.35-0ubuntu3.8', '2.35-0ubuntu3.10', -1), ('3.0.11-1~deb12u1', '3.0.11-1~deb12u2', -1),
    ('3.0.11-1~deb12u2', '3.0.11-1', -1), ('1.2-1ubuntu1', '1.2-1', 1),
)

# JEP 223 (`$VNUM(-$PRE)?(+$BUILD)?`) and java.lang.Runtime.Version.compareTo; legacy `8u504` and `1.8.0_504`.
JDK = (
    ('21.0.12.1', '21.0.12.1', 0), ('21.0.12.1', '21.0.13', -1), ('21.0.12', '21.0.12.1', -1),
    ('21.0.4', '21.0.4.0', 0), ('21', '21.0.0', 0), ('17.0.9', '21.0.1', -1), ('21.0.10', '21.0.9', 1),
    ('21.0.12.1+13', '21.0.12.1', 1), ('21.0.12.1+13', '21.0.12.1+9', 1), ('21.0.12.1+13', '21.0.13', -1),
    ('21.0.4+7', '21.0.4', 1), ('21-ea', '21', -1), ('21-ea+5', '21-ea+6', -1), ('21-beta', '21-ea', -1),
    ('21-ea', '20.0.2', 1),
    ('8u504', '8.0.504', 0), ('8u504', '1.8.0_504', 0), ('1.8.0_432', '8u504', -1), ('8u504', '8u432', 1),
    ('8u504-b06', '8u504', 1), ('1.8.0_432.b06', '8.0.432', 1), ('1.8.0', '8', 0), ('8u504', '11.0.1', -1),
    ('8u504', '21.0.1', -1),
)

UNREADABLE = (
    (ovo.rpm_compare, ('', '1.0'), ('1.0', None), ('a b', '1.0'), ('x:1.0', '1.0'), ('1.0', ':'), ('-1', '1.0')),
    (ovo.dpkg_compare, ('', '1.0'), ('1.0', None), ('a b', '1.0'), ('x:1.0', '1.0'), ('1.0-1_2', '1.0'), ('-1', '1')),
    (ovo.jdk_compare, ('', '21'), ('21', None), ('latest', '21'), ('21.', '21'), ('abc', '8u504'), ('8u', '8u504')),
)


class RpmTestCase(unittest.TestCase):

    def test_rpmvercmp_upstream_table(self):
        for left, right, expected in RPMVERCMP_AT:
            with self.subTest(left=left, right=right):
                self.assertEqual(ovo.rpmvercmp(left, right), expected)

    def test_the_table_reads_the_same_through_the_evr_comparator(self):
        for left, right, expected in RPMVERCMP_AT:
            with self.subTest(left=left, right=right):
                self.assertEqual(ovo.rpm_compare(left, right), expected)

    def test_evr_table(self):
        for left, right, expected in RPM_EVR:
            with self.subTest(left=left, right=right):
                self.assertEqual(ovo.rpm_compare(left, right), expected)
                self.assertEqual(ovo.rpm_compare(right, left), -expected)


class DpkgTestCase(unittest.TestCase):

    def test_version_table(self):
        for left, right, expected in DPKG:
            with self.subTest(left=left, right=right):
                self.assertEqual(ovo.dpkg_compare(left, right), expected)
                self.assertEqual(ovo.dpkg_compare(right, left), -expected)

    def test_the_policy_order_of_the_tilde_run(self):
        ordered = ['1.0~~', '1.0~~a', '1.0~', '1.0', '1.0a']
        for i, left in enumerate(ordered):
            for j, right in enumerate(ordered):
                with self.subTest(left=left, right=right):
                    self.assertEqual(ovo.dpkg_compare(left, right), (i > j) - (i < j))


class JdkTestCase(unittest.TestCase):

    def test_version_table(self):
        for left, right, expected in JDK:
            with self.subTest(left=left, right=right):
                self.assertEqual(ovo.jdk_compare(left, right), expected)
                self.assertEqual(ovo.jdk_compare(right, left), -expected)


class NoneIsTheAnswerTestCase(unittest.TestCase):

    def test_unreadable_text(self):
        for comparator, *pairs in UNREADABLE:
            for left, right in pairs:
                with self.subTest(comparator=comparator.__name__, left=left, right=right):
                    self.assertIsNone(comparator(left, right))

    def test_apk_is_exact_only(self):
        for ecosystem in ('alpine:v3.19', 'alpine', 'wolfi', 'chainguard', 'echo', 'minimos'):
            for left, right in (('1.2.4-r1', '1.2.4-r2'), ('1.2.4-r1', '1.2.4-r1')):
                with self.subTest(ecosystem=ecosystem, left=left, right=right):
                    self.assertIsNone(ovo.compare_for_ecosystem(left, right, ecosystem))
        self.assertIsNone(ovo.compare('1.2-r1', '1.2-r2', ovo.APK))

    def test_mixed_schemes(self):
        self.assertIsNone(ovo.compare('1.0-1', '1.0-2', ovo.RPM, ovo.DPKG))
        self.assertIsNone(ovo.compare('1.0', '1.1', ovo.JDK, ovo.RPM))
        self.assertEqual(ovo.compare('1.0-1', '1.0-2', ovo.RPM, ovo.RPM), -1)

    def test_unknown_scheme(self):
        self.assertIsNone(ovo.compare('1', '2', None))
        self.assertIsNone(ovo.compare('1', '2', 'nope'))
        self.assertIsNone(ovo.compare_for_ecosystem('1', '2', 'bottlerocket:1'))


class EcosystemSchemeTestCase(unittest.TestCase):

    def test_families(self):
        for key, scheme in (('amazon:2023', 'rpm'), ('red hat:enterprise_linux:8', 'rpm'), ('rocky linux:9', 'rpm'),
                            ('almalinux:9', 'rpm'), ('oracle:8', 'rpm'), ('sles:15', 'rpm'),
                            ('opensuse:leap 15.4', 'rpm'), ('azure linux:3', 'rpm'), ('cbl-mariner:2', 'rpm'),
                            ('photon:5', 'rpm'), ('debian:12', 'dpkg'), ('debian', 'dpkg'), ('ubuntu:22.04:lts', 'dpkg'),
                            ('alpine:v3.19', 'apk'), ('wolfi', 'apk'), ('jdk', 'jdk'), ('JDK', 'jdk'), ('os', 'release'),
                            ('npm', None), ('maven', None), ('', None), (None, None)):
            with self.subTest(key=key):
                self.assertEqual(ovo.scheme_of_ecosystem(key), scheme)

    def test_every_os_family_has_a_scheme(self):
        from services.advisory_ecosystems import OS_ECOSYSTEM_FAMILIES
        # bottlerocket and coreos have no package-manager order here; everything else does.
        self.assertEqual({f for f in OS_ECOSYSTEM_FAMILIES if f not in ovo.PACKAGE_MANAGER_OF},
                         {'bottlerocket', 'coreos'})


class CompareVersionsTestCase(unittest.TestCase):

    def cmp(self, left, right, ecosystem):
        from services.no_fix_outcome import compare_versions
        return compare_versions(left, right, ecosystem)

    def test_an_rpm_ecosystem_reads_an_evr(self):
        self.assertEqual(self.cmp('1:21.0.12.1-1.amzn2023', '1:21.0.13.0-1.amzn2023', 'amazon:2023'), -1)
        self.assertEqual(self.cmp('2.34-52.amzn2023', '2.34-53.amzn2023', 'amazon:2023'), -1)
        self.assertEqual(self.cmp('1:1.0-1', '2.0-1', 'red hat:enterprise_linux:8'), 1)

    def test_a_debian_ecosystem_reads_a_dpkg_version(self):
        self.assertEqual(self.cmp('3.0.11-1~deb12u1', '3.0.11-1~deb12u2', 'debian:12'), -1)
        self.assertEqual(self.cmp('2.35-0ubuntu3.8', '2.35-0ubuntu3.10', 'ubuntu:22.04:lts'), -1)
        self.assertEqual(self.cmp('1.0~rc1', '1.0', 'debian'), -1)

    def test_apk_stays_unreadable(self):
        self.assertIsNone(self.cmp('1.2.4-r1', '1.2.4-r2', 'alpine:v3.19'))
        self.assertIsNone(self.cmp('1.2.4-r1', '1.2.4-r1', 'alpine:v3.19'))

    def test_jdk(self):
        self.assertEqual(self.cmp('21.0.12.1', '21.0.13', 'jdk'), -1)
        self.assertEqual(self.cmp('8u504', '1.8.0_504', 'jdk'), 0)
        self.assertIsNone(self.cmp('latest', '21.0.13', 'jdk'))

    def test_the_os_row_is_a_dotted_release(self):
        self.assertEqual(self.cmp('22.04', '24.04', 'os'), -1)
        self.assertEqual(self.cmp('9.3', '9.10', 'os'), -1)
        self.assertIsNone(self.cmp('trixie/sid', '12', 'os'))

    def test_the_language_ecosystems_are_untouched(self):
        self.assertEqual(self.cmp('1.9', '1.10', 'pypi'), -1)
        self.assertEqual(self.cmp('1.0.0', '1.0.1', 'npm'), -1)
        self.assertEqual(self.cmp('2.15.0', '2.17.1', 'maven'), -1)
        self.assertEqual(self.cmp('1.0.0', '1.0.1', None), -1)

    def test_a_none_version_is_none(self):
        self.assertIsNone(self.cmp(None, '1:1.0-1', 'amazon:2023'))


class UpgradePlanNeverReachesItTestCase(unittest.TestCase):
    """`fix_version_source.order(os_package=True)` says equal or unknown only; the new order must stay out of it."""

    def test_an_os_package_is_never_ordered(self):
        from services.fix_version_source import finding_fix, highest, order
        with mock.patch.object(ovo, 'compare_for_ecosystem', side_effect=AssertionError('reached')), \
                mock.patch.object(ovo, 'rpm_compare', side_effect=AssertionError('reached')), \
                mock.patch.object(ovo, 'dpkg_compare', side_effect=AssertionError('reached')):
            self.assertEqual(order('1:1.0-1', '1:1.0-2', 'amazon:2023', os_package=True), None)
            self.assertEqual(order('1:1.0-1', '1:1.0-1', 'amazon:2023', os_package=True), 0)
            self.assertEqual(order('1.0-1', '1.0-2', 'debian:12', os_package=True), None)
            two = finding_fix('3.0.11-1~deb12u1', ['3.0.11-1~deb12u2', '3.0.12-1~deb12u1'], 'debian:12',
                              os_package=True)
            self.assertEqual((two.state, two.version), ('unorderable', None))
            self.assertEqual(highest(['1-1~deb12u2', '1-1~deb12u3'], 'debian:12', os_package=True), (None, False))


if __name__ == '__main__':
    unittest.main()
