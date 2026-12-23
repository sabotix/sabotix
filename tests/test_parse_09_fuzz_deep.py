"""PARSE-09 part 1: the deep tier of the legacy parser fuzzer (decision K2). Runs only with PARSER_FUZZ_DEEP=1.

Plan: internal plan PARSE-09. The harness is `tests/parser_fuzz.py`; the smoke tier,
which every suite runs, is `tests/test_parse_09_fuzz_smoke.py`, and the two share KNOWN_FUZZ_FAILURES.

Every fixture of the eight parsers, every path, eleven values of the wrong type, 64 KB strings, 500-deep arrays,
the XML entity and FPR mutators, and tracemalloc's peak (the memory oracle). It takes minutes and measures time,
so it runs on its own and without xdist, once per train on the test VM:

    PARSER_FUZZ_DEEP=1 python -m pytest tests/test_parse_09_fuzz_deep.py -p no:xdist -q

PARSER_FUZZ_SEED picks another seed; a failure names its case, which `python -m tests.parser_fuzz --tier deep
--seed <seed> --keys "<parser key>"` makes again.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import parser_fuzz as pf  # noqa: E402
from tests.test_parse_09_fuzz_smoke import KNOWN_FUZZ_FAILURES, check_against_known  # noqa: E402


@unittest.skipUnless(os.environ.get(pf.DEEP_ENV) == '1', f'deep fuzz tier: set {pf.DEEP_ENV}=1')
class DeepTierTest(unittest.TestCase):

    def test_the_legacy_parsers_survive_the_deep_tier(self):
        import logging
        logging.disable(logging.CRITICAL)
        try:
            report = pf.run(pf.LEGACY_KEYS, pf.DEEP)
        finally:
            logging.disable(logging.NOTSET)
        self.assertEqual(set(report.per_key), set(pf.LEGACY_KEYS))
        check_against_known(self, report, KNOWN_FUZZ_FAILURES)


if __name__ == '__main__':
    unittest.main()
