"""CPE-02 part 6 — the version scheme classifier behind S4 (`scheme_incomparable`).

Plan: internal plan CPE-02, §3 ("Sürüm şeması sınıflayıcısı") and the Parça 6 table.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import advisory_content_service as acs  # noqa: E402
from services.cpe_version_scheme import (COMPACT_DATE, GO_PSEUDO, RELEASE_QUALIFIERS, SMALL_MAJOR,  # noqa: E402
                                         UNKNOWN, YEAR_MAJOR, classify, release_base, scheme_incomparable)


class ClassifyTestCase(unittest.TestCase):

    TABLE = (
        ('0.9.3', SMALL_MAJOR),                          # libfb303 (211345)
        ('2021.02.22.00', YEAR_MAJOR),                   # facebook:thrift's bound
        ('7.2.20', SMALL_MAJOR),                         # PyPI minio (175727)
        ('RELEASE.2021-03-17T02-33-02Z', YEAR_MAJOR),    # MinIO server, as released
        ('2021-03-17t02-33-02z', YEAR_MAJOR),            # the same, as NVD writes the bound
        ('2022.9.24', YEAR_MAJOR),                       # certifi
        ('2022.12.07', YEAR_MAJOR),
        ('20231013', COMPACT_DATE),                      # org.json
        ('20230227', COMPACT_DATE),
        ('v0.0.0-20210317020000-0123456789ab', GO_PSEUDO),
        ('v1.2.4-0.20210317020000-0123456789ab', GO_PSEUDO),
        ('5.3.9.RELEASE', SMALL_MAJOR),
        ('r09', SMALL_MAJOR),                            # Guava's old releases
        ('v2.1.0', SMALL_MAJOR),
        ('1234.5', UNKNOWN),                             # neither small nor a year
        ('20231399', UNKNOWN),                           # eight digits that are no date
        ('latest', UNKNOWN),
        ('', UNKNOWN),
    )

    def test_the_table(self):
        for version, expected in self.TABLE:
            with self.subTest(version=version):
                self.assertEqual(classify(version), expected)


class IncomparableTestCase(unittest.TestCase):

    def test_dated_bounds_against_small_versions_and_the_reverse(self):
        self.assertIs(scheme_incomparable(['2021.02.22.00'], ['0.6.1', '0.9.2', '0.9.3']), True)
        self.assertIs(scheme_incomparable(['2021-03-17t02-33-02z'], ['7.1.0', '7.2.20']), True)
        self.assertIs(scheme_incomparable(['1.2.0'], ['20230227', '20231013']), True)

    def test_the_same_kind_is_comparable(self):
        self.assertIs(scheme_incomparable(['8.12.0', '8.19.22'], ['8.18.8', '8.19.22']), False)
        self.assertIs(scheme_incomparable(['2022.12.07'], ['2022.9.24']), False)

    def test_a_mixed_side_is_not_incomparable(self):
        self.assertIs(scheme_incomparable(['2021.02.22.00'], ['0.9.3', '2020.01.01']), False)

    def test_an_unknown_or_empty_side_gives_no_answer(self):
        self.assertIsNone(scheme_incomparable(['2021.02.22.00'], ['0.9.3', 'latest']))
        self.assertIsNone(scheme_incomparable([], ['0.9.3']))
        self.assertIsNone(scheme_incomparable(['2021.02.22.00'], None))


class ReleaseBaseTestCase(unittest.TestCase):
    """Plan §3, "Sürüm hizalaması": only the qualifiers Maven reads as the plain release are removed."""

    TABLE = (
        ('4.3.18.RELEASE', ('4.3.18', 'RELEASE')),          # Spring
        ('4.3.18-RELEASE', ('4.3.18', 'RELEASE')),
        ('5.4.24.Final', ('5.4.24', 'Final')),              # Hibernate, Netty, Undertow
        ('5.1.0.GA', ('5.1.0', 'GA')),                      # JBoss
        ('4.3.18.release', ('4.3.18', 'release')),          # NVD's lower-case CPE text
        ('4.3.18', ('4.3.18', None)),
        ('5.0.0.RC1', ('5.0.0.rc1', None)),                 # a pre-release keeps its text
        ('5.0.0.M5', ('5.0.0.m5', None)),
        ('2.0.0-beta', ('2.0.0-beta', None)),
        ('1.0.RELEASE-SNAPSHOT', ('1.0.release-snapshot', None)),  # only the end, once
        ('4.3.18.SP1', ('4.3.18.sp1', None)),               # a service pack is a later release
        ('9.4.41.v20210516', ('9.4.41.v20210516', None)),   # Jetty's build stamp is unknown here
        ('30.0-jre', ('30.0-jre', None)),                   # Guava's flavour
        ('RELEASE', ('release', None)),                     # no number before it
        ('', ('', None)),
    )

    def test_the_table(self):
        for version, expected in self.TABLE:
            with self.subTest(version=version):
                self.assertEqual(release_base(version), expected)

    def test_the_set_is_what_maven_orders_as_the_plain_release(self):
        plain = {q for q, rank in acs._MAVEN_QUALIFIERS.items() if q and rank == acs._MAVEN_QUALIFIERS['']}
        self.assertEqual(set(RELEASE_QUALIFIERS), plain)


if __name__ == '__main__':
    unittest.main()
