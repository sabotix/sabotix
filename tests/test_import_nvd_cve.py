"""CPE-02-F4-F3 — `scripts/import_nvd_cve.py`: the `nvd-cve` section's lines loaded without the feed, against PostgreSQL.

Plan: internal plan CPE-02 (F4-F3), internal plan.

- The command line is a dry run by default: the counts are real, nothing stays in `n_nvd_product_cve`, `n_nvd_cve`, the
  ingest log or the audit log. `--apply` writes the same rows the feed's `ingest_feed_file` writes, as
  `feed:import:<label>`, dated `--as-of`, with the CNA's ecosystems, one audit row and one ingest-log row.
- Idempotent: the same files twice leave the same rows (and a second audit row, one per run).
- `--full` drops the `feed:` rows of other sources and keeps `upload` rows; without it nothing is dropped.
- Bad input writes nothing: a missing file, a file with no readable line (also with `--full`: the map is not emptied),
  a broken gzip, an NVD JSON 2.0 year file, a good file followed by a bad one (one transaction), a bad label, a bad or
  future date, an unknown actor.
"""
import gzip
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from scripts import import_nvd_cve as command  # noqa: E402
from services import nvd_cve_service as nvd  # noqa: E402
from tests.test_cpe_02_f4_product_map import MINIO, THRIFT, _MapCase, entry, nodes_of  # noqa: E402
from tests.test_cpe_02_nvd_store import _feed, _record  # noqa: E402

AS_OF = '2026-10-10'
PYPI = [{'collectionURL': 'https://pypi.org/project/', 'packageName': 'minio'}]


class ImportCommandTestCase(_MapCase):

    def setUp(self):
        super().setUp()
        from models import AuditLog
        from models.native import NativeFinding
        self.tmp = tempfile.TemporaryDirectory(prefix='import-nvd-')
        self.addCleanup(self.tmp.cleanup)
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.commit()

    # -- helpers --------------------------------------------------------------

    def write(self, records, name='nvd-cve.jsonl.gz', raw=None):
        path = Path(self.tmp.name) / name
        data = raw if raw is not None else b''.join(
            json.dumps({'cve': cve, 'cna_packages': packages}).encode() + b'\n' for cve, packages in records)
        path.write_bytes(gzip.compress(data) if name.endswith('.gz') else data)
        return str(path)

    def records(self):
        kept = _record(cve='CVE-2026-94398', modified='2026-06-01T10:00:00.000')       # elastic:elasticsearch
        other = _record(cve='CVE-2026-11111', modified='2026-06-02T10:00:00.000',
                        configurations=[{'nodes': nodes_of(THRIFT, MINIO)}])
        return [(kept, []), (other, PYPI)]

    def run_command(self, *argv, expect=0):
        with mock.patch('app.create_app', return_value=self.app), mock.patch('builtins.print') as printed:
            code = command.main([str(a) for a in argv])
        err = ' '.join(call.args[0] for call in printed.call_args_list if call.kwargs.get('file') is sys.stderr)
        self.assertEqual(code, expect, err)
        out = [call.args[0] for call in printed.call_args_list if call.kwargs.get('file') is not sys.stderr]
        return (json.loads(out[0]) if out and out[0].startswith('{') else None), err

    def nvd_cves(self):
        from models.native import NativeNvdCve
        self.db.session.expire_all()
        return sorted((r.cve, r.source) for r in self.db.session.query(NativeNvdCve).all())

    def audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter(AuditLog.action == 'nvd_cve_imported').all()

    def ingest_log(self):
        from models.native import NativeVulnIntelIngestLog
        self.db.session.expire_all()
        return self.db.session.query(NativeVulnIntelIngestLog).filter_by(source='nvd_cve').all()

    def assert_nothing_written(self):
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.nvd_cves(), [])
        self.assertEqual(self.ingest_log(), [])
        self.assertEqual(self.audits(), [])

    # -- dry run and apply ----------------------------------------------------

    def test_a_dry_run_reports_the_counts_and_writes_nothing(self):
        self._in_scope('CVE-2026-94398')
        path = self.write(self.records())
        before = (self.rows(), self.nvd_cves())
        report, _ = self.run_command('--label', 'dry', '--as-of', AS_OF, path)
        self.assertEqual((report['dry_run'], report['lines'], report['skipped_lines'], report['matched'],
                          report['written'], report['map_cves'], report['map_pairs']), (True, 2, 0, 1, 1, 2, 3))
        self.assertEqual(report['source'], 'feed:import:dry')
        self.assertEqual((self.rows(), self.nvd_cves()), before)
        self.assertEqual((self.ingest_log(), self.audits()), ([], []))

    def test_apply_writes_what_the_feed_writes_under_an_import_source(self):
        from models.native import NativeNvdProductCve as M
        self._in_scope('CVE-2026-94398')
        path = self.write(self.records())
        report, _ = self.run_command('--label', 'first', '--as-of', AS_OF, '--apply', path)
        self.assertEqual((report['dry_run'], report['written'], report['map_pairs']), (False, 1, 3))
        source = 'feed:import:first'
        self.assertEqual(self.rows(), [('elastic:elasticsearch', 'CVE-2026-94398', source, 1),
                                       ('facebook:thrift', 'CVE-2026-11111', source, 2),
                                       ('minio:minio', 'CVE-2026-11111', source, 2)])
        self.assertEqual(self.nvd_cves(), [('CVE-2026-94398', source)], 'n_nvd_cve keeps the scope only')
        mapped = self.db.session.query(M).filter_by(cve='CVE-2026-11111', product='minio:minio').one()
        self.assertEqual((mapped.cna_ecosystems, mapped.as_of), (['pypi'], datetime(2026, 10, 10)))
        log = self.ingest_log()
        self.assertEqual([(row.mode, row.record_count) for row in log], [('import', 1)])
        audit = self.audits()
        self.assertEqual([(row.target_id, row.target_type) for row in audit], [(source, 'nvd_cve')])
        self.assertEqual(json.loads(audit[0].detail)['map_pairs'], 3)

    def test_the_same_files_twice_leave_the_same_rows(self):
        self._in_scope('CVE-2026-94398')
        path = self.write(self.records())
        self.run_command('--label', 'again', '--as-of', AS_OF, '--apply', path)
        first = (self.rows(), self.nvd_cves())
        self.run_command('--label', 'again', '--as-of', AS_OF, '--apply', path)
        self.assertEqual((self.rows(), self.nvd_cves()), first)
        self.assertEqual(len(self.audits()), 2, 'one audit row per run')

    def test_several_files_and_plain_or_gzip_lines(self):
        plain = self.write(self.records()[:1], name='a.jsonl')
        gz = self.write(self.records()[1:], name='b.jsonl.gz')
        report, _ = self.run_command('--label', 'two', '--as-of', AS_OF, '--apply', plain, gz)
        self.assertEqual((report['files'], report['lines'], report['map_cves']), (2, 2, 2))
        self.assertEqual(len(self.rows()), 3)

    def test_a_damaged_line_is_counted_and_the_rest_is_loaded(self):
        good = json.dumps({'cve': self.records()[1][0], 'cna_packages': []}).encode()
        path = self.write(None, name='mixed.jsonl', raw=b'not json\n' + good + b'\n{"cve": {"id": "nope"}}\n')
        report, _ = self.run_command('--label', 'mixed', '--as-of', AS_OF, '--apply', path)
        self.assertEqual((report['lines'], report['skipped_lines'], report['map_cves']), (3, 2, 1))

    # -- delta and full -------------------------------------------------------

    def test_full_drops_the_other_feed_sources_and_keeps_upload_rows(self):
        self.db.session.commit()
        for rows, source in (([entry('CVE-2026-00001', ['a:a'])], 'feed:5'),
                             ([entry('CVE-2026-00002', ['b:b'])], 'upload')):
            self.db_write(rows, source)
        path = self.write(self.records())
        self.run_command('--label', 'delta', '--as-of', AS_OF, '--apply', path)
        self.assertEqual({r[2] for r in self.rows()}, {'feed:5', 'upload', 'feed:import:delta'}, 'a delta drops nothing')
        report, _ = self.run_command('--label', 'snap', '--as-of', AS_OF, '--apply', '--full', path)
        # the 'delta' import's rows were replaced per CVE by this one's; only feed:5 was left to drop
        self.assertEqual(report['map_dropped'], 1)
        self.assertEqual({r[2] for r in self.rows()}, {'upload', 'feed:import:snap'})

    def test_a_dry_run_of_full_drops_nothing(self):
        self.db_write([entry('CVE-2026-00001', ['a:a'])], 'feed:5')
        path = self.write(self.records())
        report, _ = self.run_command('--label', 'snap', '--as-of', AS_OF, '--full', path)
        self.assertEqual(report['map_dropped'], 1)
        self.assertEqual([r[2] for r in self.rows()], ['feed:5'])

    def test_an_older_snapshot_with_full_is_refused_and_deletes_nothing(self):
        self.db_write([entry('CVE-2026-00001', ['a:a'])], 'feed:5')          # as_of 2026-08-01
        path = self.write(self.records())
        _, err = self.run_command('--label', 'old', '--as-of', '2026-07-01', '--apply', '--full', path, expect=2)
        self.assertIn('newer than --as-of', err)
        self.assertEqual([r[2] for r in self.rows()], ['feed:5'])
        self.assertEqual((self.ingest_log(), self.audits()), ([], []))
        report, _ = self.run_command('--label', 'old', '--as-of', '2026-07-01', '--apply', path)    # no --full: fine
        self.assertEqual(report['map_cves'], 2)
        report, _ = self.run_command('--label', 'same', '--as-of', '2026-08-01', '--apply', '--full', path)
        self.assertEqual(report['map_dropped'], 1, 'an equal date is not older')

    def test_a_database_without_the_table_gives_a_clear_message(self):
        path = self.write(self.records())
        with mock.patch('sqlalchemy.engine.reflection.Inspector.has_table', return_value=False):
            _, err = self.run_command('--label', 'x', '--as-of', AS_OF, path, expect=2)
        self.assertIn('not migrated to 226', err)

    def db_write(self, entries, source):
        from services import nvd_product_map as pmap
        pmap.record(self.db.session, entries, source=source, as_of=datetime(2026, 8, 1))
        self.db.session.commit()

    # -- bad input ------------------------------------------------------------

    def test_a_missing_file_writes_nothing(self):
        _, err = self.run_command('--label', 'x', '--as-of', AS_OF, '--apply',
                                  str(Path(self.tmp.name) / 'absent.jsonl.gz'), expect=2)
        self.assertIn('cannot be read', err)
        self.assert_nothing_written()

    def test_a_file_without_a_readable_line_writes_nothing_and_full_does_not_empty_the_map(self):
        self.db_write([entry('CVE-2026-00001', ['a:a'])], 'feed:5')
        for name, raw in (('empty.jsonl', b''), ('text.jsonl', b'hello\nworld\n'), ('shape.jsonl', b'{"x": 1}\n[1]\n')):
            with self.subTest(name=name):
                path = self.write(None, name=name, raw=raw)
                _, err = self.run_command('--label', 'bad', '--as-of', AS_OF, '--apply', '--full', path, expect=2)
                self.assertIn('no readable NVD CVE line', err)
                self.assertEqual([r[2] for r in self.rows()], ['feed:5'])
        self.assertEqual((self.ingest_log(), self.audits()), ([], []))

    def test_a_broken_gzip_writes_nothing(self):
        path = Path(self.tmp.name) / 'broken.jsonl.gz'
        path.write_bytes(gzip.compress(b'{"cve": {}}\n' * 50)[:-10])
        _, err = self.run_command('--label', 'x', '--as-of', AS_OF, '--apply', path, expect=2)
        self.assertIn('could not be unpacked', err)
        self.assert_nothing_written()

    def test_an_nvd_json_2_file_is_refused(self):
        path = Path(self.tmp.name) / 'nvdcve-2.0-2026.json.gz'
        path.write_bytes(_feed([_record()]).getvalue())
        _, err = self.run_command('--label', 'x', '--as-of', AS_OF, '--apply', path, expect=2)
        self.assertIn('no readable NVD CVE line', err)
        self.assert_nothing_written()

    def test_a_good_file_followed_by_a_bad_one_writes_nothing(self):
        good = self.write(self.records())
        bad = self.write(None, name='bad.jsonl', raw=b'garbage\n')
        _, err = self.run_command('--label', 'x', '--as-of', AS_OF, '--apply', good, bad, expect=2)
        self.assertIn('bad.jsonl', err)
        self.assert_nothing_written()

    def test_the_arguments_are_checked_before_anything_is_written(self):
        path = self.write(self.records())
        cases = {'label': ['--label', 'has space', '--as-of', AS_OF],
                 'long label': ['--label', 'x' * 49, '--as-of', AS_OF],
                 'date': ['--label', 'x', '--as-of', 'yesterday'],
                 'future': ['--label', 'x', '--as-of', '2999-01-01'],
                 'no date': ['--label', 'x'],
                 'user': ['--label', 'x', '--as-of', AS_OF, '--actor-email', 'nobody@example.test']}
        for name, argv in cases.items():
            with self.subTest(name=name), self.assertRaises(SystemExit) as stop:
                self.run_command(*argv, '--apply', path)
            self.assertNotEqual(stop.exception.code, 0)
            self.assert_nothing_written()

    def test_the_service_refuses_a_label_that_does_not_fit_the_source_column(self):
        self.assertEqual(nvd.import_source('a' * 48), 'feed:import:' + 'a' * 48)
        self.assertLessEqual(len(nvd.import_source('a' * 48)), 60)
        for label in ('', 'a b', 'a' * 49, None, 'ä'):
            with self.subTest(label=label), self.assertRaises(ValueError):
                nvd.import_source(label)


if __name__ == '__main__':
    unittest.main()
