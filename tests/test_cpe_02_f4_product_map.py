"""CPE-02-F4 part 1 — the NVD product map `n_nvd_product_cve`, against PostgreSQL.

Plan: internal plan CPE-02, §1 and "Parçalar ve testler", part 1.

- A record names its products the way `reduce_nvd_record` does (vulnerable, part `a`), the count is not cut, and the CNA's
  ecosystems come from the `collectionURL`s (None without a CNA block).
- The writer replaces per CVE: a product the CVE no longer names drops out, a CVE naming no application product keeps no
  row, the same entries twice leave the same rows, and a stored newer record is not taken back.
- A snapshot's finish removes the `feed:` rows it did not write and leaves `upload` rows.
- The feed's file and an NVD JSON 2.0 upload put every CVE in the map, the scope or not, while `n_nvd_cve` still keeps
  only the scope; the per-CVE API writer and the scanner fallback write nothing; a file that breaks off writes nothing.
- The product map is written from `ingest_feed_file` and `ingest_upload` and from nowhere else in `nvd_cve_service`.
"""
import gzip
import inspect
import io
import json
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import nvd_cve_service as nvd  # noqa: E402
from services import nvd_product_map as pmap  # noqa: E402
from tests.test_cpe_02_nvd_store import _feed, _match, _record, _StoreCase  # noqa: E402

THRIFT = 'cpe:2.3:a:facebook:thrift:*:*:*:*:*:*:*:*'
MINIO = 'cpe:2.3:a:minio:minio:*:*:*:*:*:*:*:*'
LINUX = 'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*'
JULY = datetime(2026, 7, 1, 10)
AUG = datetime(2026, 8, 1, 10)
SEPT = datetime(2026, 9, 1, 10)


def nodes_of(*criteria, vulnerable=True):
    return [{'operator': 'OR', 'negate': False, 'cpeMatch': [_match(c, vulnerable=vulnerable) for c in criteria]}]


def entry(cve, products, *, count=None, modified=JULY, status='Analyzed', cna=None):
    return pmap.MapEntry(cve, tuple(products), status, modified, len(products) if count is None else count, cna)


class _MapCase(_StoreCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeNvdProductCve, NativeVulnIntelIngestLog
        self.db.session.query(NativeNvdProductCve).delete()
        self.db.session.query(NativeVulnIntelIngestLog).delete()
        self.db.session.commit()

    def rows(self):
        from models.native import NativeNvdProductCve as M
        self.db.session.expire_all()
        return sorted((r.product, r.cve, r.source, r.app_product_count) for r in self.db.session.query(M).all())

    def write(self, entries, source='feed:5', as_of=AUG):
        stats = pmap.record(self.db.session, entries, source=source, as_of=as_of)
        self.db.session.commit()
        return stats


class SummarizeTestCase(unittest.TestCase):

    def test_a_record_names_the_vulnerable_application_products_and_counts_them_all(self):
        record = _record(configurations=[{'nodes': [
            {'operator': 'OR', 'negate': False, 'cpeMatch': [
                _match(THRIFT), _match(MINIO), _match('cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', vulnerable=False),
                _match(LINUX)]}]}])
        got = pmap.summarize_record(record)
        self.assertEqual((got.cve, got.products, got.app_product_count, got.vuln_status),
                         ('CVE-2026-94398', ('facebook:thrift', 'minio:minio'), 2, 'Analyzed'))
        self.assertEqual(got.last_modified_at, datetime(2026, 6, 1, 10))
        self.assertIsNone(got.cna_ecosystems, 'a record without a CNA block')

    def test_the_product_list_is_cut_and_its_count_is_not(self):
        many = [f'cpe:2.3:a:vendor{i:03d}:product:*:*:*:*:*:*:*:*' for i in range(nvd.MAX_APP_PRODUCTS + 7)]
        got = pmap.summarize_record(_record(configurations=[{'nodes': nodes_of(*many)}]))
        self.assertEqual((len(got.products), got.app_product_count), (nvd.MAX_APP_PRODUCTS, nvd.MAX_APP_PRODUCTS + 7))

    def test_only_non_application_or_non_vulnerable_cpes_name_no_product(self):
        got = pmap.summarize_record(_record(configurations=[{'nodes': nodes_of(LINUX)}, {'nodes': nodes_of(
            THRIFT, vulnerable=False)}]))
        self.assertEqual((got.products, got.app_product_count), ((), 0))

    def test_the_products_are_the_ones_reduce_nvd_record_keeps(self):
        record = _record(configurations=[{'nodes': nodes_of(THRIFT, MINIO, LINUX)}])
        self.assertEqual(list(pmap.summarize_record(record).products), nvd.reduce_nvd_record(record)['app_products'])

    def test_the_cnas_ecosystems_come_from_the_collection_urls(self):
        packages = [{'collectionURL': 'https://repo.maven.apache.org/maven2', 'packageName': 'g:a'},
                    {'collectionURL': 'https://pypi.org/project/', 'packageName': 'minio'},
                    {'collectionURL': 'https://example.test/', 'packageName': 'x'},
                    {'packageName': 'y'}]
        self.assertEqual(pmap.cna_ecosystems_of(packages), ['maven', 'pypi'])
        self.assertEqual(pmap.cna_ecosystems_of([{'collectionURL': 'https://example.test/', 'packageName': 'x'}]),
                         [], 'a CNA block that names no known ecosystem is not "no CNA block"')
        self.assertIsNone(pmap.cna_ecosystems_of(None))
        self.assertIsNone(pmap.cna_ecosystems_of([]))

    def test_what_is_not_a_cve_record_is_none(self):
        self.assertIsNone(pmap.summarize_record({'id': 'nope'}))
        self.assertIsNone(pmap.summarize_record('x'))


class WriterTestCase(_MapCase):

    def test_a_cve_is_replaced_and_the_product_it_no_longer_names_drops_out(self):
        self.write([entry('CVE-2026-00001', ['a:a', 'b:b'])])
        self.assertEqual(self.rows(), [('a:a', 'CVE-2026-00001', 'feed:5', 2), ('b:b', 'CVE-2026-00001', 'feed:5', 2)])
        self.write([entry('CVE-2026-00001', ['a:a'], modified=AUG)], source='feed:6')
        self.assertEqual(self.rows(), [('a:a', 'CVE-2026-00001', 'feed:6', 1)])

    def test_the_same_entries_twice_leave_the_same_rows(self):
        entries = [entry('CVE-2026-00001', ['a:a', 'b:b']), entry('CVE-2026-00002', ['a:a'])]
        self.write(entries)
        once = self.rows()
        stats = self.write(entries)
        self.assertEqual(self.rows(), once)
        self.assertEqual((stats['cves'], stats['pairs'], stats['kept']), (2, 3, 0))

    def test_a_cve_naming_no_application_product_has_no_row_and_loses_the_old_ones(self):
        self.write([entry('CVE-2026-00001', ['a:a'])])
        stats = self.write([entry('CVE-2026-00001', [], count=0, modified=AUG)], source='feed:6')
        self.assertEqual(self.rows(), [])
        self.assertEqual((stats['cves'], stats['pairs']), (1, 0))

    def test_a_stored_newer_record_is_not_taken_back(self):
        self.write([entry('CVE-2026-00001', ['a:a'], modified=SEPT)], source='upload')
        stats = self.write([entry('CVE-2026-00001', ['b:b'], modified=JULY)], source='feed:5')
        self.assertEqual(self.rows(), [('a:a', 'CVE-2026-00001', 'upload', 1)])
        self.assertEqual(stats['kept'], 1)
        self.write([entry('CVE-2026-00001', ['b:b'], modified=SEPT)], source='feed:6')
        self.assertEqual(self.rows(), [('b:b', 'CVE-2026-00001', 'feed:6', 1)], 'an equal or newer record replaces')

    def test_the_later_entry_of_a_cve_within_one_write_wins_by_its_date(self):
        self.write([entry('CVE-2026-00001', ['new:p'], modified=AUG), entry('CVE-2026-00001', ['old:p'], modified=JULY)])
        self.assertEqual(self.rows(), [('new:p', 'CVE-2026-00001', 'feed:5', 1)])

    def test_the_columns(self):
        from models.native import NativeNvdProductCve as M
        self.write([entry('CVE-2026-00001', ['a:a'], status='Modified', cna=['maven', 'pypi'])], as_of=AUG)
        row = self.db.session.query(M).one()
        self.assertEqual((row.vuln_status, row.last_modified_at, row.cna_ecosystems, row.as_of),
                         ('Modified', JULY, ['maven', 'pypi'], AUG))

    def test_a_large_batch_crosses_the_cve_and_insert_chunks(self):
        entries = [entry(f'CVE-2026-{i:05d}', [f'v{i % 7}:p{i}', f'v{i % 5}:q{i}', 'shared:x']) for i in range(2300)]
        stats = self.write(entries)
        self.assertEqual((stats['cves'], stats['pairs']), (2300, 6900))
        self.assertEqual(len(self.rows()), 6900)

    def test_finish_snapshot_removes_untouched_feed_rows_and_keeps_uploads(self):
        self.write([entry('CVE-2026-00001', ['a:a'])], source='feed:4')
        self.write([entry('CVE-2026-00002', ['a:a'])], source='upload')
        self.write([entry('CVE-2026-00003', ['a:a'])], source='feed:5')
        removed = pmap.finish_snapshot(self.db.session, source='feed:5')
        self.db.session.commit()
        self.assertEqual(removed, 1)
        self.assertEqual([(r[1], r[2]) for r in self.rows()], [('CVE-2026-00002', 'upload'), ('CVE-2026-00003', 'feed:5')])
        with self.assertRaises(ValueError):
            pmap.finish_snapshot(self.db.session, source='upload')

    def test_state(self):
        self.assertIsNone(pmap.state(self.db.session))
        self.assertFalse(pmap.has_rows(self.db.session))
        self.write([entry('CVE-2026-00001', ['a:a', 'b:b']), entry('CVE-2026-00002', ['a:a'])], as_of=AUG)
        self.write([entry('CVE-2026-00003', ['c:c'])], source='upload', as_of=SEPT)
        self.assertTrue(pmap.has_rows(self.db.session))
        self.assertEqual(pmap.state(self.db.session), {'pairs': 4, 'products': 3, 'cves': 3, 'as_of': SEPT,
                                                       'sources': {'feed': 3, 'upload': 1}})


def _lines(records):
    """A feed file: one JSON line per `(cve record, cna_packages)`."""
    data = b''.join(json.dumps({'cve': cve, 'cna_packages': packages}).encode() + b'\n' for cve, packages in records)
    return io.BytesIO(gzip.compress(data))


class IngestTestCase(_MapCase):

    def records(self):
        kept = _record(cve='CVE-2026-94398', modified='2026-06-01T10:00:00.000')       # elastic:elasticsearch
        other = _record(cve='CVE-2026-11111', modified='2026-06-02T10:00:00.000',
                        configurations=[{'nodes': nodes_of(THRIFT, MINIO)}])
        nothing = _record(cve='CVE-2026-22222', configurations=[{'nodes': nodes_of(LINUX)}])
        return kept, other, nothing

    def test_a_feed_file_maps_every_cve_while_n_nvd_cve_keeps_the_scope(self):
        from models.native import NativeNvdCve
        self._in_scope('CVE-2026-94398')
        kept, other, nothing = self.records()
        packages = [{'collectionURL': 'https://pypi.org/project/', 'packageName': 'minio'}]
        stats = nvd.ingest_feed_file(_lines([(kept, []), (other, packages), (nothing, [])]), self.db.session,
                                     source='feed:7', as_of=AUG)
        self.assertEqual([r.cve for r in self.db.session.query(NativeNvdCve)], ['CVE-2026-94398'])
        self.assertEqual(self.rows(), [('elastic:elasticsearch', 'CVE-2026-94398', 'feed:7', 1),
                                       ('facebook:thrift', 'CVE-2026-11111', 'feed:7', 2),
                                       ('minio:minio', 'CVE-2026-11111', 'feed:7', 2)])
        self.assertEqual((stats['matched'], stats['written'], stats['map_cves'], stats['map_pairs']), (1, 1, 3, 3))
        from models.native import NativeNvdProductCve as M
        mapped = self.db.session.query(M).filter_by(cve='CVE-2026-11111', product='minio:minio').one()
        self.assertEqual((mapped.cna_ecosystems, mapped.as_of, mapped.last_modified_at),
                         (['pypi'], AUG, datetime(2026, 6, 2, 10)))

    def test_a_delta_line_replaces_its_cve_only(self):
        kept, other, _ = self.records()
        nvd.ingest_feed_file(_lines([(kept, []), (other, [])]), self.db.session, source='feed:7', as_of=AUG)
        changed = _record(cve='CVE-2026-11111', modified='2026-07-02T10:00:00.000',
                          configurations=[{'nodes': nodes_of(MINIO)}])
        nvd.ingest_feed_file(_lines([(changed, [])]), self.db.session, source='feed:8', as_of=SEPT)
        self.assertEqual(self.rows(), [('elastic:elasticsearch', 'CVE-2026-94398', 'feed:7', 1),
                                       ('minio:minio', 'CVE-2026-11111', 'feed:8', 1)])

    def test_the_same_file_twice_gives_the_same_map(self):
        kept, other, nothing = self.records()
        for _ in range(2):
            nvd.ingest_feed_file(_lines([(kept, []), (other, []), (nothing, [])]), self.db.session, source='feed:7',
                                 as_of=AUG)
        self.assertEqual(len(self.rows()), 3)

    def test_a_feed_file_that_cannot_be_unpacked_writes_nothing(self):
        kept, other, _ = self.records()
        broken = gzip.compress(b''.join(json.dumps({'cve': c, 'cna_packages': []}).encode() + b'\n'
                                        for c in (kept, other)))[:-12]
        with self.assertRaises(nvd.NvdFeedError):
            nvd.ingest_feed_file(io.BytesIO(broken), self.db.session, source='feed:7')
        self.db.session.rollback()
        self.assertEqual(self.rows(), [])

    def test_a_failing_write_rolls_the_whole_file_back(self):
        from unittest import mock
        kept, other, _ = self.records()
        with mock.patch.object(pmap, 'record', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                nvd.ingest_feed_file(_lines([(kept, [])]), self.db.session, source='feed:7')
        from models.native import NativeVulnIntelIngestLog
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.db.session.query(NativeVulnIntelIngestLog).count(), 0)

    def test_an_upload_maps_every_record_dated_by_the_newest_and_deletes_nothing(self):
        self._in_scope('CVE-2026-94398')
        kept, other, _ = self.records()
        pmap.record(self.db.session, [entry('CVE-2020-00001', ['old:p'], modified=JULY)], source='upload', as_of=JULY)
        self.db.session.commit()
        stats = nvd.ingest_upload(self.db.session, _feed([kept, other]))
        self.assertEqual((stats['read'], stats['matched'], stats['written'], stats['map_cves'], stats['map_pairs']),
                         (2, 1, 1, 2, 3))
        self.assertEqual([r[:3] for r in self.rows()], [
            ('elastic:elasticsearch', 'CVE-2026-94398', 'upload'), ('facebook:thrift', 'CVE-2026-11111', 'upload'),
            ('minio:minio', 'CVE-2026-11111', 'upload'), ('old:p', 'CVE-2020-00001', 'upload')])
        from models.native import NativeNvdProductCve as M
        self.assertEqual({r.as_of for r in self.db.session.query(M).filter(M.cve != 'CVE-2020-00001')},
                         {datetime(2026, 6, 2, 10)})

    def test_an_upload_that_breaks_off_maps_nothing(self):
        self._in_scope('CVE-2026-94398')
        kept, other, _ = self.records()
        with self.assertRaises(nvd.NvdUploadError):
            nvd.ingest_upload(self.db.session, _feed([kept, other], tail=False))
        self.db.session.rollback()
        self.assertEqual(self.rows(), [])

    def test_the_api_writer_and_the_scanner_fallback_write_no_map(self):
        kept, _other, _ = self.records()
        nvd.write_rows(self.db.session, [nvd.reduce_nvd_record(kept)], source=nvd.SOURCE_API)
        nvd.write_rows(self.db.session, [nvd.reduce_nvd_record(kept)], source=nvd.SOURCE_SCANNER_DC)
        self.db.session.commit()
        self.assertEqual(self.rows(), [])

    def test_only_the_feed_and_the_upload_ingests_reach_the_map(self):
        # `import_feed_files` (CPE-02-F4-F3, `scripts/import_nvd_cve.py`) is the feed's ingest called per file, plus the
        # snapshot's `finish_snapshot` for `--full`: the same two writers, not a third way in.
        holders = [name for name, obj in inspect.getmembers(nvd, inspect.isfunction)
                   if 'import nvd_product_map' in inspect.getsource(obj)]
        self.assertEqual(sorted(holders), ['import_feed_files', 'ingest_feed_file', 'ingest_upload'])


if __name__ == '__main__':
    unittest.main()
