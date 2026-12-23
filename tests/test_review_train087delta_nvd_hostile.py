"""Review of the 0.8.8 train delta (cloud/review-train087-delta): the hostile-line fix (F-03 of review-cpe02f4)
covers a NUL in a product, a CPE and vulnStatus. It does not cover the other strings a record stores in JSONB.

D1: a NUL (or another control character) in a CNA package name or in a reference URL of an in-scope CVE still reaches
`n_nvd_cve` and fails the whole `nvd-cve` file, every night, as before the fix.
"""
import gzip
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import nvd_cve_service as nvd  # noqa: E402
from tests.test_cpe_02_f4_product_map import _MapCase, nodes_of  # noqa: E402
from tests.test_cpe_02_nvd_store import _record  # noqa: E402

ACME = 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*'


def lines(records):
    data = b''.join(json.dumps({'cve': cve, 'cna_packages': packages}).encode() + b'\n' for cve, packages in records)
    return io.BytesIO(gzip.compress(data))


class HostileTextInStoredJsonTestCase(_MapCase):

    def _hostile(self):
        return {
            'NUL in a CNA packageName': (
                _record(cve='CVE-2026-44401', configurations=[{'nodes': nodes_of(ACME)}]),
                [{'collectionURL': 'https://pypi.org/project/', 'packageName': 'wid\x00get'}]),
            'NUL in a CNA version': (
                _record(cve='CVE-2026-44402', configurations=[{'nodes': nodes_of(ACME)}]),
                [{'collectionURL': 'https://pypi.org/project/', 'packageName': 'widget',
                  'versions': [{'version': '1.\x000', 'status': 'affected'}]}]),
            'NUL in a patch reference URL': (
                _record(cve='CVE-2026-44403', configurations=[{'nodes': nodes_of(ACME)}],
                        references=[{'url': 'https://github.com/acme/widget/commit/abc123\x00ef', 'tags': ['Patch']}]),
                []),
        }

    def test_d1_a_hostile_string_in_an_in_scope_record_does_not_fail_the_feed_file(self):
        from models.native import NativeNvdCve
        good = _record(cve='CVE-2026-44400', configurations=[{'nodes': nodes_of(ACME)}])
        for label, (bad, packages) in self._hostile().items():
            with self.subTest(label):
                self.db.session.rollback()
                self.db.session.query(NativeNvdCve).delete()
                self.db.session.commit()
                self._in_scope('CVE-2026-44400')
                self._in_scope(bad['id'])
                try:
                    nvd.ingest_feed_file(lines([(good, []), (bad, packages)]), self.db.session, source='feed:7')
                except Exception as exc:                              # noqa: BLE001
                    self.fail(f'the whole file failed on one hostile line: {type(exc).__name__}')
                self.db.session.expire_all()
                self.assertIn('CVE-2026-44400', [r.cve for r in self.db.session.query(NativeNvdCve)],
                              'the good line is stored whatever happens to the bad one')

    def test_d1_the_same_in_an_nvd_upload(self):
        from models.native import NativeNvdCve
        good = _record(cve='CVE-2026-44400', configurations=[{'nodes': nodes_of(ACME)}])
        bad = self._hostile()['NUL in a patch reference URL'][0]
        self._in_scope('CVE-2026-44400')
        self._in_scope(bad['id'])
        payload = gzip.compress(json.dumps({'format': 'NVD_CVE', 'version': '2.0',
                                            'vulnerabilities': [{'cve': good}, {'cve': bad}]}).encode())
        try:
            nvd.ingest_upload(self.db.session, io.BytesIO(payload))
        except Exception as exc:                                      # noqa: BLE001
            self.fail(f'the whole upload failed on one hostile record: {type(exc).__name__}')
        self.db.session.expire_all()
        self.assertIn('CVE-2026-44400', [r.cve for r in self.db.session.query(NativeNvdCve)])
