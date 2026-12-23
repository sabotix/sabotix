"""INT-02-F5: the withdrawn advisory cleanup and the streaming advisory ingest, against PostgreSQL.

- a withdrawn advisory also deletes its `advisory:<id>` n_cve_source_record rows (and only those), in the same
  transaction as its package rows; the `advisory_withdrawn` ingest-log row exists only when rows were deleted;
- the streaming `ingest_advisory_file` gives, row for row, what the whole-archive version it replaced gave
  (`legacy_ingest_advisory_file` below is that version, frozen, apart from the log-row condition above), for bytes, a
  seekable file, an unseekable stream, a file not at its start, a gzip body and a plain JSON input;
- it never reads a file object whole and never builds a batch much larger than the flush size.
"""
import gzip
import io
import json
import unittest
import zipfile
from unittest import mock

from app import create_app
from models import db
from models.native import (NativeAdvisoryIntel, NativeCveSourceRecord, NativeVulnIntelIngestLog)
from tests.intel_feed_support import osv_record, osv_zip

from services import vuln_intel_service as vis
from services.vuln_intel_service import UnreadableAdvisoryInput, ingest_advisory_file

WITHDRAWN_AT = '2026-09-30T00:00:00Z'


def legacy_ingest_advisory_file(stream_or_bytes, session, mode='manual', uploaded_by_id=None):
    """Parse and ingest OSV / GitHub Advisory package evidence from zip or json bytes."""
    from models.native import NativeVulnIntelIngestLog

    raw = vis._maybe_gunzip(vis._read_all_bytes(stream_or_bytes))
    processed = 0
    batch = []
    records = []
    touched_ghsa = set()
    withdrawn_ids = set()
    batch_size = 500

    def flush():
        nonlocal batch, processed, records
        if batch:
            touched_ghsa.update(row['advisory_id'] for row in batch if row['advisory_id'].startswith('GHSA-'))
            vis._upsert_advisory_batch(session, batch)
            processed += len(batch)
            batch = []
            session.commit()
        if records:
            # CVP-05: the advisory itself, per CVE, in its own short transaction
            # after the package rows (the page merges it with scanner rows).
            # Best effort: a failure here must not lose the package rows above.
            from services.cve_record_service import upsert_source_records
            try:
                upsert_source_records(session, records)
                session.commit()
            except Exception:
                session.rollback()
                vis.logger.warning("vuln_intel: advisory CVE records not written (%d)", len(records), exc_info=True)
            records = []

    def add(rec):
        if vis._is_withdrawn(rec):
            advisory_id = str(rec.get('id') or '').strip()
            if advisory_id:
                withdrawn_ids.add(advisory_id)
            return
        batch.extend(vis._parse_osv_record(rec))
        if isinstance(rec, dict):
            records.extend(vis._osv_source_records(
                rec, 'github_advisory' if str(rec.get('id', '')).startswith('GHSA-') else 'osv'))
        if len(batch) >= batch_size or len(records) >= batch_size:
            flush()

    # Case 1: Zip file containing OSV JSONs
    if raw[:4] == b'PK\x03\x04':
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                for name in zf.namelist():
                    if name.endswith('.json') and not name.startswith('__MACOSX'):
                        try:
                            record = json.loads(zf.read(name).decode('utf-8', errors='replace'))
                            for rec in (record if isinstance(record, list) else [record]):
                                add(rec)
                        except Exception as e:
                            vis.logger.debug("vuln_intel: error parsing OSV file %s in zip: %s", name, e)
        except Exception as e:
            vis.logger.error("vuln_intel: failed to open OSV zip archive: %s", e)
            return {'processed': 0, 'updated': 0}
    else:
        # Case 2: JSON file or string
        try:
            record = json.loads(raw.decode('utf-8', errors='replace'))
            for rec in (record if isinstance(record, list) else [record]):
                add(rec)
        except Exception as e:
            vis.logger.error("vuln_intel: failed to parse OSV JSON input: %s", e)
            return {'processed': 0, 'updated': 0}

    flush()

    # K14: a withdrawn record deletes what an earlier version of it left. After the upserts, so a record that is
    # both in the file and withdrawn cannot be brought back by the same ingest.
    deleted, affected_findings = vis._delete_withdrawn_advisories(session, withdrawn_ids)

    session.add(NativeVulnIntelIngestLog(
        source='advisory', mode=mode, uploaded_by_id=uploaded_by_id, record_count=processed
    ))
    if deleted:
        # Its own row: `record_count` of the row above stays "package mappings written".
        session.add(NativeVulnIntelIngestLog(
            source='advisory_withdrawn', mode=mode, uploaded_by_id=uploaded_by_id, record_count=deleted
        ))
    session.commit()

    vis.logger.info("vuln_intel: Advisory ingest (%s) processed %s package mappings, %s withdrawn advisory(ies) "
                "deleted %s.", mode, processed, len(withdrawn_ids), deleted)
    resolved = vis._refresh_resolved_cves(session, touched_ghsa | {a for a in withdrawn_ids if a.startswith('GHSA-')})
    vis._recompute_withdrawn_verdicts(session, affected_findings)
    return {'processed': processed, 'updated': processed, 'resolved_findings': resolved,
            'withdrawn': len(withdrawn_ids), 'deleted': deleted}


def _same_as_legacy(result):
    """The streaming result without `skipped_members`, the one key the frozen legacy version does not have."""
    return {key: value for key, value in result.items() if key != 'skipped_members'}


def _fixture_records(count=1300):
    """More than two flushes of live records, a CVE-less one, a list member, withdrawn ones and a repeated id."""
    records = []
    for i in range(count):
        record = osv_record(f'GHSA-f5aa-{i:04x}-aaaa', f'CVE-2026-{5000 + i}', 'npm', f'pkg-{i % 700}', f'{i % 9 + 1}.0.0')
        record['details'] = f'details {i}'
        record['references'] = [{'type': 'WEB', 'url': f'https://example.org/{i}'}]
        records.append(record)
    records.append(osv_record('GHSA-f5bb-0000-aaaa', None, 'npm', 'no-cve', '1.0.0'))
    records.append(dict(osv_record('GHSA-f5cc-0000-aaaa', 'CVE-2026-9000', 'npm', 'gone', '1.0.0'), withdrawn=WITHDRAWN_AT))
    records.append(dict(osv_record('GHSA-f5aa-0001-aaaa', 'CVE-2026-5001', 'npm', 'pkg-1', '2.0.0'), withdrawn=WITHDRAWN_AT))
    return records


def _fixture_zip(records):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        for record in records[:-3]:
            zf.writestr(f'advisories/{record["id"]}.json', json.dumps(record))
        zf.writestr('batch/list.json', json.dumps(records[-3:]))             # a member holding a list
        zf.writestr('__MACOSX/junk.json', json.dumps(records[0]))            # skipped
        zf.writestr('notes.txt', 'not json')                                  # skipped
        zf.writestr('broken.json', '{not json')                               # logged and skipped
    return buffer.getvalue()


class _Unseekable:
    """A readable stream with no seek, like a response body."""

    def __init__(self, data):
        self._buffer = io.BytesIO(data)

    def read(self, size=-1):
        return self._buffer.read(size)


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

    @classmethod
    def tearDownClass(cls):
        db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        db.create_all()
        self._clear()

    def tearDown(self):
        db.session.rollback()

    def _clear(self):
        for model in (NativeAdvisoryIntel, NativeCveSourceRecord, NativeVulnIntelIngestLog):
            db.session.query(model).delete()
        db.session.commit()

    def _state(self):
        db.session.expire_all()
        advisory = sorted(
            (r.advisory_id, r.cve, r.ecosystem, r.package_name, r.vulnerable_version_range, r.first_patched_version,
             r.summary, r.advisory_url, r.source) for r in db.session.query(NativeAdvisoryIntel))
        records = sorted(
            (r.cve, r.source, r.title, r.description, str(r.published_at), str(r.modified_at),
             json.dumps(r.cvss, sort_keys=True), json.dumps(r.cwe_ids), json.dumps(r.reference_links, sort_keys=True),
             json.dumps(r.extra, sort_keys=True)) for r in db.session.query(NativeCveSourceRecord))
        log = sorted((r.source, r.mode, r.record_count) for r in db.session.query(NativeVulnIntelIngestLog))
        return advisory, records, log


class WithdrawnCleanupTestCase(_Base):

    def _source_rows(self):
        return {(r.cve, r.source) for r in db.session.query(NativeCveSourceRecord)}

    def test_a_withdrawn_advisory_deletes_its_cve_source_records_and_only_those(self):
        live = osv_record('GHSA-f5dd-0000-aaaa', 'CVE-2026-7001', 'npm', 'left-pad', '2.0.0')
        other = osv_record('GHSA-f5dd-0001-aaaa', 'CVE-2026-7001', 'npm', 'right-pad', '2.0.0')
        ingest_advisory_file(osv_zip([live, other]), db.session, mode='manual')
        for source in ('trivy', 'osv_scanner:GHSA-f5dd-0000-aaaa', 'kev'):
            db.session.add(NativeCveSourceRecord(cve='CVE-2026-7001', source=source, title='kept'))
        db.session.commit()
        self.assertIn(('CVE-2026-7001', 'advisory:GHSA-f5dd-0000-aaaa'), self._source_rows())

        result = ingest_advisory_file(osv_zip([dict(live, withdrawn=WITHDRAWN_AT)]), db.session, mode='auto')

        self.assertEqual((result['withdrawn'], result['deleted']), (1, 1))
        self.assertEqual(self._source_rows(), {
            ('CVE-2026-7001', 'advisory:GHSA-f5dd-0001-aaaa'), ('CVE-2026-7001', 'trivy'),
            ('CVE-2026-7001', 'osv_scanner:GHSA-f5dd-0000-aaaa'), ('CVE-2026-7001', 'kev')})
        log = db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory_withdrawn').one()
        self.assertEqual((log.mode, log.record_count), ('auto', 1))

    def test_the_records_and_the_package_rows_go_in_one_transaction(self):
        live = osv_record('GHSA-f5dd-0000-aaaa', 'CVE-2026-7001', 'npm', 'left-pad', '2.0.0')
        ingest_advisory_file(osv_zip([live]), db.session, mode='manual')
        commits = []
        real_commit = db.session.commit

        def spy():
            commits.append((db.session.query(NativeAdvisoryIntel).count(),
                            db.session.query(NativeCveSourceRecord).filter_by(source='advisory:GHSA-f5dd-0000-aaaa').count()))
            return real_commit()

        with mock.patch.object(db.session, 'commit', side_effect=spy):
            vis._delete_withdrawn_advisories(db.session, {'GHSA-f5dd-0000-aaaa'})
        # one commit, taken when both are already gone
        self.assertEqual(commits, [(0, 0)])

    def test_no_withdrawn_log_row_when_nothing_was_deleted(self):
        unknown = dict(osv_record('GHSA-f5ee-0000-aaaa', 'CVE-2026-7002', 'npm', 'nothing', '1.0.0'), withdrawn=WITHDRAWN_AT)
        result = ingest_advisory_file(osv_zip([unknown]), db.session, mode='auto')
        self.assertEqual((result['withdrawn'], result['deleted']), (1, 0))
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory_withdrawn').count(), 0)
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory').count(), 1)


class StreamingIngestTestCase(_Base):

    def _both(self, payload, prepare=None):
        """Ingest with the streaming function, then with the frozen one, each on the same starting state."""
        results = []
        for ingest in (ingest_advisory_file, legacy_ingest_advisory_file):
            self._clear()
            if prepare:
                prepare()
            results.append(_same_as_legacy(ingest(payload(), db.session, mode='manual')))
            results.append(self._state())
        return results[0], results[1], results[2], results[3]

    def _assert_same(self, payload, prepare=None):
        new_result, new_state, old_result, old_state = self._both(payload, prepare)
        self.assertEqual(new_result, old_result)
        self.assertEqual(new_state, old_state)
        return new_result, new_state

    def setUp(self):
        super().setUp()
        self.records = _fixture_records()
        self.data = _fixture_zip(self.records)

    def test_the_fixture_is_not_trivial(self):
        result, (advisory, records, log) = self._assert_same(lambda: self.data)
        self.assertEqual(result['withdrawn'], 2)
        self.assertGreater(result['processed'], 1000)
        self.assertGreater(len(advisory), 1000)
        self.assertGreater(len(records), 1000)
        # the live copy of GHSA-f5aa-0001 is upserted, then its withdrawn copy deletes it again: a row is logged
        self.assertEqual(sorted(entry[0] for entry in log), ['advisory', 'advisory_withdrawn'])

    def test_bytes_a_seekable_file_an_unseekable_stream_and_a_late_position_give_the_same_rows(self):
        reference = self._both(lambda: self.data)
        self.assertEqual(reference[0], reference[2])
        self.assertEqual(reference[1], reference[3])
        for label, make in (
                ('seekable file', lambda: io.BytesIO(self.data)),
                ('unseekable', lambda: _Unseekable(self.data)),
                ('not at its start', lambda: _at_offset(self.data)),
                ('gzip body', lambda: io.BytesIO(gzip.compress(self.data))),
                ('gzip bytes', lambda: gzip.compress(self.data))):
            with self.subTest(label):
                self._clear()
                result = _same_as_legacy(ingest_advisory_file(make(), db.session, mode='manual'))
                self.assertEqual(result, reference[0])
                self.assertEqual(self._state(), reference[1])

    def test_plain_json_behaves_as_before(self):
        one = json.dumps(self.records[:5]).encode()
        self._assert_same(lambda: one)
        self._assert_same(lambda: io.BytesIO(one))

    def test_the_malformed_member_of_the_fixture_is_counted(self):
        result = ingest_advisory_file(self.data, db.session, mode='manual')
        self.assertEqual(result['skipped_members'], 1)

    def test_existing_rows_are_updated_and_stale_ones_dropped_the_same_way(self):
        changed = [dict(r, summary='changed ' + r['id']) for r in self.records[:50]]
        again = _fixture_zip(changed + self.records[50:])
        self._assert_same(lambda: again, prepare=lambda: ingest_advisory_file(self.data, db.session, mode='auto'))

    def test_a_file_object_is_never_read_whole_and_batches_stay_near_the_flush_size(self):
        sizes = []
        real = vis._upsert_advisory_batch

        def spy(session, batch):
            sizes.append(len(batch))
            return real(session, batch)

        class Guard(io.BytesIO):
            def read(self, size=-1):
                if size is None or size < 0:
                    raise AssertionError('the whole file was read')
                return super().read(size)

        with mock.patch.object(vis, '_read_all_bytes', side_effect=AssertionError('read whole')), \
                mock.patch.object(vis, '_upsert_advisory_batch', side_effect=spy):
            result = ingest_advisory_file(Guard(self.data), db.session, mode='manual')
        self.assertGreater(result['processed'], 1000)
        self.assertGreater(len(sizes), 2)
        self.assertLess(max(sizes), 500 + 10)


class DatabaseErrorTestCase(_Base):
    """A database error is raised, with the session rolled back; a member's own parse problem is skipped."""

    def _good(self, count):
        return [osv_record(f'GHSA-f5ff-{i:04x}-aaaa', f'CVE-2026-{6000 + i}', 'npm', f'pkg-{i}', '1.0.0')
                for i in range(count)]

    def test_a_database_error_in_a_later_flush_is_raised_and_leaves_a_usable_session(self):
        from sqlalchemy import text
        from sqlalchemy.exc import SQLAlchemyError
        calls = []
        real = vis._upsert_advisory_batch

        def failing(session, batch):
            calls.append(len(batch))
            if len(calls) == 2:
                # A real failed statement: the transaction is aborted until somebody rolls it back.
                session.execute(text('SELECT 1 / 0'))
            return real(session, batch)

        data = osv_zip(self._good(1200))
        with mock.patch.object(vis, '_upsert_advisory_batch', side_effect=failing):
            with self.assertRaises(SQLAlchemyError):
                ingest_advisory_file(data, db.session, mode='manual')

        self.assertEqual(len(calls), 2)
        # rolled back: the session answers a query (an aborted transaction would raise InFailedSqlTransaction)
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), calls[0])    # only the first, committed batch
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory').count(), 0)
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory_withdrawn').count(), 0)

    def test_an_operational_error_from_the_upsert_is_raised_not_counted_as_a_bad_member(self):
        from sqlalchemy.exc import OperationalError
        failures = [OperationalError('INSERT', {}, Exception('connection lost'))]

        def once(session, batch):
            raise failures.pop()

        with mock.patch.object(vis, '_upsert_advisory_batch', side_effect=once):
            with self.assertRaises(OperationalError):
                ingest_advisory_file(osv_zip(self._good(600)), db.session, mode='manual')
            # plain JSON input takes the other branch of the same rule
            failures.append(OperationalError('INSERT', {}, Exception('connection lost')))
            with self.assertRaises(OperationalError):
                ingest_advisory_file(json.dumps(self._good(600)).encode(), db.session, mode='manual')
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).count(), 0)

    def test_a_malformed_member_is_skipped_and_the_rest_ingested(self):
        good = self._good(5)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as zf:
            for record in good[:2]:
                zf.writestr(f'{record["id"]}.json', json.dumps(record))
            zf.writestr('bad-json.json', '{not json')
            zf.writestr('a-string.json', json.dumps('just text'))
            zf.writestr('a-number.json', json.dumps(42))
            zf.writestr('mixed.json', json.dumps([None, 7] + good[2:]))
            zf.writestr('bad-bytes.json', b'\xff\xfe\x00')
        result = ingest_advisory_file(buffer.getvalue(), db.session, mode='manual')
        self.assertEqual(result['processed'], 5)
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), 5)
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory').one().record_count, 5)


class UnreadableInputTestCase(_Base):
    """INT-02-F5 review F-03: an input that is not readable OSV data is an error, not "0 mappings"."""

    def _good(self, count=3):
        return [osv_record(f'GHSA-f5dd-{i:04x}-aaaa', f'CVE-2026-{7000 + i}', 'npm', f'pkg-{i}', '1.0.0')
                for i in range(count)]

    def _assert_unreadable(self, data, reason):
        with self.assertRaises(UnreadableAdvisoryInput) as caught:
            ingest_advisory_file(data, db.session, mode='manual')
        self.assertEqual(caught.exception.reason, reason)
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), 0)

    def test_inputs_that_are_not_a_zip_or_json_raise(self):
        cases = {
            'truncated zip': (b'PK\x03\x04' + b'\x00' * 40, 'not_a_zip'),
            'zip cut off': (osv_zip(self._good())[:-30], 'not_a_zip'),
            'html page': (b'<html><body>502 Bad Gateway</body></html>', 'not_json'),
            'text': (b'not json at all', 'not_json'),
            'empty': (b'', 'not_json'),
            'cut-off json': (b'[{"id": "GHSA-x"', 'not_json'),
        }
        for label, (data, reason) in cases.items():
            with self.subTest(label):
                self._assert_unreadable(data, reason)
                self._assert_unreadable(io.BytesIO(data), reason)

    def test_a_truncated_gzip_body_raises(self):
        body = gzip.compress(osv_zip(self._good()))
        self._assert_unreadable(body[:len(body) // 2], 'gzip_unreadable')

    def test_a_member_that_does_not_decompress_raises_and_nothing_after_it_is_read(self):
        data = bytearray(osv_zip(self._good()))
        start = data.index(b'GHSA-f5dd-0001-aaaa.json') + len('GHSA-f5dd-0001-aaaa.json') + 4   # inside the data
        for offset in range(start, start + 12):
            data[offset] ^= 0xFF                                  # a CRC or zlib error on that member
        self._assert_unreadable(bytes(data), 'member_unreadable')

    def test_a_stored_member_with_a_wrong_crc_raises(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_STORED) as zf:
            zf.writestr('a.json', json.dumps(self._good(1)[0]))
        data = bytearray(buffer.getvalue())
        data[data.index(b'GHSA-f5dd') + 3] ^= 0x01
        self._assert_unreadable(bytes(data), 'member_unreadable')

    def test_a_member_with_malformed_json_is_still_skipped_logged_and_counted(self):
        buffer = io.BytesIO()
        good = self._good(2)
        with zipfile.ZipFile(buffer, 'w') as zf:
            zf.writestr('bad.json', '{not json')
            zf.writestr('bad-two.json', '[1, 2')
            for record in good:
                zf.writestr(f'{record["id"]}.json', json.dumps(record))
        with self.assertLogs(vis.logger, level='WARNING') as logs:
            result = ingest_advisory_file(buffer.getvalue(), db.session, mode='manual')
        self.assertEqual((result['processed'], result['skipped_members']), (2, 2))
        self.assertTrue(any('bad.json' in line for line in logs.output), logs.output)

    def test_the_manual_upload_route_and_the_fetch_see_the_same_exception_class(self):
        self.assertTrue(issubclass(UnreadableAdvisoryInput, ValueError))
        self.assertEqual(vis._ecosystem_failure_class(UnreadableAdvisoryInput('not_a_zip')), 'unreadable')


class SizeBoundTestCase(_Base):
    """INT-02-F5 review F-06: the unpacked total and one member are bounded."""

    def _one(self):
        return osv_record('GHSA-f5ee-0000-aaaa', 'CVE-2026-7100', 'npm', 'pkg', '1.0.0')

    def test_a_member_over_the_bound_raises(self):
        data = osv_zip([self._one()])
        with mock.patch.object(vis, 'ADVISORY_MEMBER_MAX_BYTES', 100):
            with self.assertRaises(UnreadableAdvisoryInput) as caught:
                ingest_advisory_file(data, db.session, mode='manual')
        self.assertEqual(caught.exception.reason, 'member_too_large')

    def test_a_member_is_read_through_open_with_a_count_never_whole(self):
        with mock.patch.object(zipfile.ZipFile, 'read', side_effect=AssertionError('read whole')):
            result = ingest_advisory_file(osv_zip([self._one()]), db.session, mode='manual')
        self.assertEqual(result['processed'], 1)

    def test_a_plain_json_input_over_the_member_bound_raises(self):
        with mock.patch.object(vis, 'ADVISORY_MEMBER_MAX_BYTES', 100):
            with self.assertRaises(UnreadableAdvisoryInput) as caught:
                ingest_advisory_file(json.dumps([self._one()] * 3).encode(), db.session, mode='manual')
        self.assertEqual(caught.exception.reason, 'member_too_large')

    def test_a_gzip_body_that_unpacks_over_the_total_raises(self):
        bomb = gzip.compress(b'a' * 20000)
        for label, make in (('bytes', lambda: bomb), ('file', lambda: io.BytesIO(bomb)),
                            ('unseekable', lambda: _Unseekable(bomb))):
            with self.subTest(label), mock.patch.object(vis, 'ADVISORY_INPUT_MAX_BYTES', 1000):
                with self.assertRaises(UnreadableAdvisoryInput) as caught:
                    ingest_advisory_file(make(), db.session, mode='manual')
                self.assertEqual(caught.exception.reason, 'too_large')

    def test_an_unseekable_stream_over_the_total_raises(self):
        with mock.patch.object(vis, 'ADVISORY_INPUT_MAX_BYTES', 1000):
            with self.assertRaises(UnreadableAdvisoryInput) as caught:
                ingest_advisory_file(_Unseekable(osv_zip([self._one()] * 20)), db.session, mode='manual')
        self.assertEqual(caught.exception.reason, 'too_large')

    def test_the_bounds_are_the_documented_ones(self):
        self.assertEqual(vis.ADVISORY_INPUT_MAX_BYTES, 4 * 1024 ** 3)
        self.assertEqual(vis.ADVISORY_MEMBER_MAX_BYTES, 64 * 1024 ** 2)


class RollbackTestCase(_Base):
    """INT-02-F5 review F-08 (c): a SQL error after the last flush leaves the session usable."""

    def _fail_in(self, name):
        from sqlalchemy import text

        def failing(*_args, **_kwargs):
            db.session.execute(text('SELECT 1 / 0'))           # a real failed statement: the transaction is aborted

        return mock.patch.object(vis, name, side_effect=failing)

    def _assert_raises_with_a_usable_session(self, name):
        from sqlalchemy.exc import SQLAlchemyError
        withdrawn = dict(osv_record('GHSA-f5gg-0000-aaaa', 'CVE-2026-7200', 'npm', 'gone', '1.0.0'),
                         withdrawn=WITHDRAWN_AT)
        data = osv_zip([osv_record('GHSA-f5gg-0001-aaaa', 'CVE-2026-7201', 'npm', 'kept', '1.0.0'), withdrawn])
        with self._fail_in(name):
            with self.assertRaises(SQLAlchemyError):
                ingest_advisory_file(data, db.session, mode='manual')
        # an aborted transaction would raise InFailedSqlTransaction here
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), 1)

    def test_the_withdrawn_delete_failing(self):
        self._assert_raises_with_a_usable_session('_delete_withdrawn_advisories')

    def test_the_recompute_failing(self):
        # `_refresh_resolved_cves` and `_recompute_withdrawn_verdicts` swallow their own errors; what can still escape is
        # their caller's own SQL, so the failure is injected where the ingest calls them.
        self._assert_raises_with_a_usable_session('_refresh_resolved_cves')


class UploadRouteTestCase(_Base):
    """The manual upload answers the new exception with a fixed sentence, and refuses a declared over-size body."""

    def setUp(self):
        super().setUp()
        from models import User
        if not db.session.get(User, 'admin_f5_upload'):
            admin = User(id='admin_f5_upload', name='Admin F5', email='admin_f5_upload@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin_f5_upload'
            sess['_fresh'] = True
            sess.pop('_flashes', None)

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return ' '.join(message for _category, message in sess.pop('_flashes', []))

    def _post(self, data, **kwargs):
        return self.client.post('/config/advisory/data', data={'action': 'upload_advisory', 'advisory_file': data},
                                content_type='multipart/form-data', **kwargs)

    def test_an_unreadable_file_gets_the_fixed_sentence_and_no_exception_text(self):
        with self.assertLogs('routes.config', level='WARNING') as logs:
            response = self._post((io.BytesIO(b'PK\x03\x04' + b'\x00' * 40), 'cut.zip'))
        self.assertEqual(response.status_code, 302)
        flashed = self._flashes()
        self.assertIn('No OSV/Advisory package mappings were read from the file.', flashed)
        self.assertIn('all.zip', flashed)
        self.assertNotIn('not_a_zip', flashed)
        self.assertNotIn('BadZipFile', flashed)
        self.assertTrue(any('not_a_zip' in line for line in logs.output), logs.output)

    def test_a_declared_body_over_the_total_is_refused_before_it_is_read(self):
        with mock.patch('services.vuln_intel_service.ingest_advisory_file') as ingest:
            response = self._post((io.BytesIO(b'x'), 'big.zip'),
                                  environ_overrides={'CONTENT_LENGTH': str(vis.ADVISORY_INPUT_MAX_BYTES + 1)})
        self.assertEqual(response.status_code, 302)
        ingest.assert_not_called()
        self.assertIn('The file is larger than 4096 MiB.', self._flashes())


def _at_offset(data):
    buffer = io.BytesIO(b'prefix-to-skip' + data)
    buffer.seek(len(b'prefix-to-skip'))
    return buffer


if __name__ == '__main__':
    unittest.main()
