"""Review of the 0.8.8 train delta (cloud/review-train087-delta): the CPE result's input fingerprint.

`cpe_check_service.fingerprint` is documented as "everything the result was computed from, without read times": it
strips `read`, `read_at`, `checked_at` and `missing` so that a re-read of unchanged data writes nothing. CPE-02-F4
adds `facts['history']`, and `cpe_product_history.summarize` puts the map's newest `as_of` date into it. That date is
the time the feed section was applied, not a fact about the product: every weekly snapshot rewrites every map row
with a new `as_of` (the same products, the same CVEs).

D3: an identical snapshot applied a week later moves the fingerprint of every finding that has a history, and the
nightly sweep rewrites all of their verdict rows (result, basis, evidence, `cpe_checked_at`) for no change.
"""
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_f4_history import _HistoryCase, _cves  # noqa: E402


class FingerprintAndMapDateTestCase(_HistoryCase):

    def test_d3_an_identical_snapshot_with_a_newer_as_of_writes_no_verdict_row(self):
        from models.native import NativeNvdProductCve
        finding = self.minio()
        self.map_rows('minio:minio', _cves(4))
        self.advisories(_cves(4), 'go', 'github.com/minio/minio')
        first = self.check(finding)
        self.assertEqual(first['written'], 1)
        self.assertEqual(self.history_of(finding)[0]['reading'], 'foreign_ecosystem')
        # The next weekly snapshot: the same rows, applied a week later (source and as_of are all that move).
        self.db.session.query(NativeNvdProductCve).update(
            {'as_of': datetime(2026, 9, 8), 'source': 'feed:12'}, synchronize_session=False)
        self.db.session.commit()
        second = self.check(finding)
        self.assertEqual((second['written'], second['unchanged']), (0, 1),
                         'the products and CVEs did not change; only the date the feed was applied did')
