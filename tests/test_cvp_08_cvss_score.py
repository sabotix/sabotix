"""CVP-08 — CVSS base scores computed from a vector (services/cvss_score.py).

Every expected score below was produced by FIRST's own reference calculators
(cvsscalc30.js, cvsscalc31.js, and cvss-v4-calculator scoring the base metrics
only, i.e. CVSS-B), not by the module under test. The three CVE-2023-44487
vectors are the ones the CVE page showed without a score.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.cvss_score import base_score

KNOWN = [
    # CVSS 3.1
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L/E:H', 5.3),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1),
    ('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8),
    ('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', 5.9),
    ('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 8.8),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0),
    ('CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.6),
    ('CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:L', 5.9),
    # CVSS 3.0
    ('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8),
    ('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5),
    ('CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:N', 2.5),
    # CVSS 4.0 (CVSS-B)
    ('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 9.3),
    ('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H', 10.0),
    ('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N', 0.0),
    ('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N', 6.9),
    ('CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.5),
    ('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N', 5.3),
    ('CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:L', 1.0),
    ('CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N', 7.0),
]

#: The CVE-2023-44487 card (plan "Neden"): two GHSA 3.1 vectors and one GHSA 4.0.
PAGE = [
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L/E:H', 5.3),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5),
    ('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:A', 6.9),
]


class BaseScoreTest(unittest.TestCase):

    def test_known_vectors(self):
        for vector, expected in KNOWN + PAGE:
            with self.subTest(vector=vector):
                self.assertEqual(base_score(vector), expected)

    def test_threat_environmental_and_supplemental_metrics_do_not_change_the_base_score(self):
        base3 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
        self.assertEqual(base_score(base3 + '/E:U/RL:O/RC:R/CR:L/IR:L/AR:L/MAV:P'), 9.8)
        base4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
        self.assertEqual(base_score(base4 + '/E:U/CR:L/IR:L/AR:L/MAV:P/MVC:N/S:P/AU:Y/R:A/V:C'), 9.3)

    def test_what_cannot_be_scored_is_none(self):
        for vector in (None, '', '   ', 'garbage', 42,
                       'AV:N/AC:L/Au:N/C:P/I:P/A:P',                                  # CVSS 2.0
                       'CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P',
                       'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H',                    # A missing
                       'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',                 # bad value
                       'CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',            # repeated
                       'CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',                 # unknown version
                       'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N',   # SA missing
                       'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N',  # S is not a base SI
                       'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/'):
            with self.subTest(vector=vector):
                self.assertIsNone(base_score(vector))

    def test_surrounding_whitespace_is_tolerated(self):
        self.assertEqual(base_score('  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H\n'), 7.5)


if __name__ == '__main__':
    unittest.main()
