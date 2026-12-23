"""INT-02 part 6 (K14): a withdrawn OSV / GHSA advisory gives no n_advisory_intel rows and deletes the ones it had.

Checked here, against PostgreSQL:
- `_parse_osv_record` returns no rows for a record whose `withdrawn` is set; a record without it is unchanged;
- ingesting a withdrawn record of an unknown advisory creates nothing;
- a later withdrawn version of a known advisory deletes its rows (only that advisory's), counts them in the result and
  in its own ingest log row, and re-judges the verdict of the finding that leaned on them;
- a non-withdrawn record behaves as before;
- the feed path (`apply_feed`, sections osv and ghsa) does the same.
"""
import unittest
from unittest import mock

from models import db
from tests.intel_feed_support import FeedBuilder, FeedSigner, kev_catalog, osv_record, osv_zip
from tests.test_adv_03_deterministic_verdict import TestAdvisoryVerdictBase
from tests.test_int_02_feed_apply import _FeedCase

from services import intel_feed_service as feed
from services.vuln_intel_service import _parse_osv_record, ingest_advisory_file

WITHDRAWN_AT = '2026-09-30T00:00:00Z'


def _withdrawn(record):
    return dict(record, withdrawn=WITHDRAWN_AT)


class ParseTestCase(unittest.TestCase):

    def test_a_withdrawn_record_gives_no_rows_and_a_live_one_does(self):
        record = osv_record('GHSA-wdrn-aaaa-bbbb', 'CVE-2026-2001', 'npm', 'left-pad', '2.0.0')
        self.assertEqual(len(_parse_osv_record(record)), 1)
        self.assertEqual(_parse_osv_record(_withdrawn(record)), [])
        self.assertEqual(len(_parse_osv_record(dict(record, withdrawn=''))), 1)
        self.assertEqual(len(_parse_osv_record(dict(record, withdrawn=None))), 1)


class WithdrawnIngestTestCase(TestAdvisoryVerdictBase):

    def setUp(self):
        super().setUp()
        from models.native import NativeVulnIntelIngestLog
        db.session.query(NativeVulnIntelIngestLog).delete()
        db.session.commit()

    def _rows(self, advisory_id=None):
        from models.native import NativeAdvisoryIntel
        query = db.session.query(NativeAdvisoryIntel)
        if advisory_id:
            query = query.filter_by(advisory_id=advisory_id)
        return query.all()

    def _verdict(self, finding):
        from models.native import NativeFindingAdvisoryVerdict
        return db.session.get(NativeFindingAdvisoryVerdict, finding.id)

    def test_a_withdrawn_record_of_an_unknown_advisory_creates_no_rows(self):
        record = _withdrawn(osv_record('GHSA-wdrn-aaaa-bbbb', 'CVE-2026-2001', 'npm', 'left-pad', '2.0.0'))
        result = ingest_advisory_file(osv_zip([record]), db.session, mode='manual')
        self.assertEqual((result['processed'], result['withdrawn'], result['deleted']), (0, 1, 0))
        self.assertEqual(self._rows(), [])

    def test_a_later_withdrawn_version_deletes_its_rows_and_rejudges_the_verdict(self):
        from models.native import NativeVulnIntelIngestLog
        live = osv_record('GHSA-wdrn-aaaa-bbbb', 'CVE-2026-2001', 'npm', 'left-pad', '2.0.0')
        other = osv_record('GHSA-keep-aaaa-bbbb', 'CVE-2026-2002', 'npm', 'lodash', '4.17.21')
        first = ingest_advisory_file(osv_zip([live, other]), db.session, mode='manual')
        self.assertEqual(first['processed'], 2)
        self.assertNotIn('withdrawn', {k for k, v in first.items() if v})

        finding = self._create_finding('left-pad', '1.0.0', 'CVE-2026-2001', file_path='package.json')
        kept = self._create_finding('lodash', '4.0.0', 'CVE-2026-2002', file_path='package.json')
        db.session.commit()
        from services.advisory_verdict_service import recompute_advisory_verdicts
        recompute_advisory_verdicts(session=db.session)
        self.assertEqual(self._verdict(finding).verdict, 'match')
        self.assertEqual(self._verdict(finding).advisory_ids, ['GHSA-wdrn-aaaa-bbbb'])
        self.assertEqual(self._verdict(kept).verdict, 'match')

        second = ingest_advisory_file(osv_zip([_withdrawn(live)]), db.session, mode='auto')
        self.assertEqual((second['processed'], second['withdrawn'], second['deleted']), (0, 1, 1))
        self.assertEqual({row.advisory_id for row in self._rows()}, {'GHSA-keep-aaaa-bbbb'})

        db.session.expire_all()
        self.assertEqual(self._verdict(finding).verdict, 'no_local_advisory')
        self.assertEqual(self._verdict(kept).verdict, 'match')

        log = (db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory_withdrawn').one())
        self.assertEqual((log.mode, log.record_count), ('auto', 1))

    def test_a_non_withdrawn_record_behaves_as_today(self):
        from models.native import NativeVulnIntelIngestLog
        record = osv_record('GHSA-wdrn-aaaa-bbbb', 'CVE-2026-2001', 'npm', 'left-pad', '2.0.0')
        result = ingest_advisory_file(osv_zip([record]), db.session, mode='manual')
        self.assertEqual((result['processed'], result['updated']), (1, 1))
        self.assertEqual(result['withdrawn'], 0)
        self.assertEqual(result['deleted'], 0)
        self.assertEqual(len(self._rows('GHSA-wdrn-aaaa-bbbb')), 1)
        self.assertEqual(db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory_withdrawn').count(), 0)
        again = ingest_advisory_file(osv_zip([record]), db.session, mode='manual')
        self.assertEqual(again['processed'], 1)
        self.assertEqual(len(self._rows('GHSA-wdrn-aaaa-bbbb')), 1)

    def test_a_failing_recompute_leaves_the_delete_committed(self):
        live = osv_record('GHSA-wdrn-aaaa-bbbb', 'CVE-2026-2001', 'npm', 'left-pad', '2.0.0')
        ingest_advisory_file(osv_zip([live]), db.session, mode='manual')
        finding = self._create_finding('left-pad', '1.0.0', 'CVE-2026-2001', file_path='package.json')
        db.session.commit()
        from services.advisory_verdict_service import recompute_advisory_verdicts
        recompute_advisory_verdicts(session=db.session)
        with mock.patch('services.advisory_verdict_service.recompute_advisory_verdicts', side_effect=RuntimeError):
            result = ingest_advisory_file(osv_zip([_withdrawn(live)]), db.session, mode='auto')
        self.assertEqual(result['deleted'], 1)
        self.assertEqual(self._rows(), [])


class WithdrawnThroughTheFeedTestCase(_FeedCase):

    def _snapshot(self, sequence, mvn, ghsa):
        builder = FeedBuilder(sequence=sequence)
        builder.kev(kev_catalog(['CVE-2026-0001']))
        builder.osv('Maven', osv_zip([mvn]))
        builder.osv('npm', osv_zip([osv_record('GHSA-npm1-aaaa-bbbb', 'CVE-2026-1002', 'npm', 'left-pad', '2.0.0')]))
        builder.ghsa(osv_zip([ghsa], prefix='advisories/github-reviewed/2026/09/x/'))
        return builder

    def test_the_feed_deletes_the_rows_of_a_withdrawn_osv_and_ghsa_record(self):
        from models.native import NativeAdvisoryIntel
        mvn = osv_record('GHSA-mvn1-aaaa-bbbb', 'CVE-2026-1001', 'Maven', 'org.example:lib', '1.2.0')
        ghsa = osv_record('GHSA-ghsa-aaaa-bbbb', 'CVE-2026-1003', 'PyPI', 'requests', '2.31.0')
        self.apply(self._snapshot(1, mvn, ghsa))
        self.assertEqual({r.advisory_id for r in self.query(NativeAdvisoryIntel)},
                         {'GHSA-mvn1-aaaa-bbbb', 'GHSA-npm1-aaaa-bbbb', 'GHSA-ghsa-aaaa-bbbb'})

        result = self.apply(self._snapshot(2, _withdrawn(mvn), _withdrawn(ghsa)))
        self.assertEqual(result.status, 'success')
        self.assertEqual(result.sections['osv/Maven']['withdrawn_deleted'], 1)
        self.assertEqual(result.sections['ghsa']['withdrawn_deleted'], 1)
        self.assertNotIn('withdrawn_deleted', result.sections['osv/npm'])
        self.assertEqual({r.advisory_id for r in self.query(NativeAdvisoryIntel)}, {'GHSA-npm1-aaaa-bbbb'})


if __name__ == '__main__':
    unittest.main()
