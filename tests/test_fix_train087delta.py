"""Train delta review fixes D1 (control characters), D3 (fingerprint) and D4 (lock order): what the review tests of
`test_review_train087delta_*.py` do not pin. The producer strips control characters; the application skips and counts."""
import gzip
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import cpe_check_service  # noqa: E402
from services import nvd_cve_service as nvd  # noqa: E402
from tests.test_cpe_02_f4_product_map import _MapCase, nodes_of  # noqa: E402
from tests.test_cpe_02_nvd_store import _record  # noqa: E402

ACME = 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*'


class ApplicationSkipsAndCountsTestCase(_MapCase):

    def test_a_control_character_in_cna_text_or_a_reference_is_skipped_and_counted(self):
        from models.native import NativeNvdCve
        good = _record(cve='CVE-2026-44400', configurations=[{'nodes': nodes_of(ACME)}])
        bad_cna = _record(cve='CVE-2026-44401', configurations=[{'nodes': nodes_of(ACME)}])
        bad_ref = _record(cve='CVE-2026-44402', configurations=[{'nodes': nodes_of(ACME)}],
                          references=[{'url': 'https://github.com/acme/widget/commit/abc\x00ef', 'tags': ['Patch']}])
        for cve in ('CVE-2026-44400', 'CVE-2026-44401', 'CVE-2026-44402'):
            self._in_scope(cve)
        data = b''.join(json.dumps({'cve': cve, 'cna_packages': packages}).encode() + b'\n' for cve, packages in (
            (good, []), (bad_cna, [{'collectionURL': 'https://pypi.org/project/', 'packageName': 'wid\x00get'}]),
            (bad_ref, [])))
        stats = nvd.ingest_feed_file(io.BytesIO(gzip.compress(data)), self.db.session, source='feed:7')
        self.assertEqual(stats['skipped_lines'], 2)
        self.db.session.expire_all()
        self.assertEqual(sorted(r.cve for r in self.db.session.query(NativeNvdCve)), ['CVE-2026-44400'])


class FingerprintLeavesTheMapDateOutTestCase(unittest.TestCase):

    def test_history_as_of_does_not_change_the_fingerprint_but_the_rest_does(self):
        base = {'nvd': {'basis': 'nvd'}, 'history': {'reading': 'mixed', 'other_cves': 4, 'as_of': '2026-10-05'}}
        later = {**base, 'history': {**base['history'], 'as_of': '2026-10-12'}}
        changed = {**base, 'history': {**base['history'], 'other_cves': 5}}
        self.assertEqual(cpe_check_service.fingerprint(base), cpe_check_service.fingerprint(later))
        self.assertNotEqual(cpe_check_service.fingerprint(base), cpe_check_service.fingerprint(changed))
        self.assertEqual(base['history']['as_of'], '2026-10-05', 'the caller facts are not modified')

    def test_the_same_holds_when_the_history_is_a_list_of_products(self):
        def facts(as_of, count):
            return {'nvd': {'basis': 'nvd'}, 'history': [{'product': 'a:b', 'other_cves': count, 'as_of': as_of},
                                                         {'product': 'c:d', 'other_cves': 1, 'as_of': as_of}]}
        self.assertEqual(cpe_check_service.fingerprint(facts('2026-10-05', 4)),
                         cpe_check_service.fingerprint(facts('2026-10-12', 4)))
        self.assertNotEqual(cpe_check_service.fingerprint(facts('2026-10-05', 4)),
                            cpe_check_service.fingerprint(facts('2026-10-05', 5)))
