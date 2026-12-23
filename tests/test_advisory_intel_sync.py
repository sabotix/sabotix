"""Unit and integration tests for OSV / GitHub Advisory Database bulk sync and local evidence lookup."""
import io
import json
import unittest
import zipfile
from unittest.mock import patch

from app import create_app
from models import db
from models.native import NativeAdvisoryIntel, NativeVulnIntelIngestLog
from services.vuln_intel_service import (
    _parse_osv_record,
    _upsert_advisory_batch,
    ingest_advisory_file,
    fetch_and_ingest_advisories,
)
from services.advisory_evidence_service import collect_advisory_evidence


class TestAdvisoryIntelSync(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    def setUp(self):
        db.create_all()
        db.session.query(NativeAdvisoryIntel).delete()
        db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory').delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()

    def test_parse_osv_record_single_and_multiple_aliases(self):
        sample = {
            'id': 'GHSA-1234-5678-90ab',
            'aliases': ['CVE-2026-1111', 'CVE-2026-2222'],
            'summary': 'Sample advisory summary',
            'affected': [
                {
                    'package': {'name': 'lodash', 'ecosystem': 'npm'},
                    'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '4.17.21'}]}],
                },
                {
                    'package': {'name': 'underscore', 'ecosystem': 'npm'},
                    'database_specific': {'first_patched_version': '1.13.0'},
                },
            ],
        }
        rows = _parse_osv_record(sample)
        # 2 packages * 2 CVE aliases = 4 rows
        self.assertEqual(len(rows), 4)

        # Check fields
        lodash_rows = [r for r in rows if r['package_name'] == 'lodash']
        self.assertEqual(len(lodash_rows), 2)
        cves = {r['cve'] for r in lodash_rows}
        self.assertEqual(cves, {'CVE-2026-1111', 'CVE-2026-2222'})
        self.assertEqual(lodash_rows[0]['ecosystem'], 'npm')
        self.assertEqual(lodash_rows[0]['first_patched_version'], '4.17.21')
        self.assertEqual(lodash_rows[0]['advisory_id'], 'GHSA-1234-5678-90ab')
        self.assertEqual(lodash_rows[0]['advisory_url'], 'https://github.com/advisories/GHSA-1234-5678-90ab')

    def test_parse_osv_record_cve_in_related_not_aliases(self):
        """A CVE that spans several independently-vulnerable projects gets one
        GHSA per project; OSV puts that "associated, not identical" CVE under
        `related` rather than `aliases`. GHSA-xpw8-rcwv-8f8p (netty, part of
        the CVE-2023-44487 / HTTP-2 Rapid Reset group) is exactly this shape:
        empty aliases, CVE only in related. Missing this silently dropped the
        one advisory that actually covered the scanned package, so a real
        finding (netty-all 4.1.12.Final) got machine-verified as a false
        positive off an advisory set that never contained it."""
        sample = {
            'id': 'GHSA-xpw8-rcwv-8f8p',
            'aliases': [],
            'related': ['CVE-2023-44487'],
            'summary': 'io.netty:netty-codec-http2 vulnerable to HTTP/2 Rapid Reset Attack',
            'affected': [{
                'package': {'name': 'io.netty:netty-codec-http2', 'ecosystem': 'Maven'},
                'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '4.1.100.Final'}]}],
            }],
        }
        rows = _parse_osv_record(sample)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['cve'], 'CVE-2023-44487')
        self.assertEqual(rows[0]['package_name'], 'io.netty:netty-codec-http2')
        self.assertEqual(rows[0]['first_patched_version'], '4.1.100.Final')

    def test_parse_osv_record_dedupes_cve_in_both_aliases_and_related(self):
        sample = {
            'id': 'GHSA-dedupe-test-0001',
            'aliases': ['CVE-2026-9999'],
            'related': ['CVE-2026-9999', 'GHSA-unrelated-other-id'],
            'affected': [{'package': {'name': 'somepkg', 'ecosystem': 'npm'}}],
        }
        rows = _parse_osv_record(sample)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['cve'], 'CVE-2026-9999')

    def test_ingest_advisory_zip_archive_and_idempotency(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as zf:
            adv1 = {
                'id': 'GHSA-test-pypi-1',
                'aliases': ['CVE-2026-3001'],
                'summary': 'PyPI vulnerability',
                'affected': [{
                    'package': {'name': 'requests', 'ecosystem': 'PyPI'},
                    'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.31.0'}]}],
                }],
            }
            adv2 = {
                'id': 'GHSA-test-npm-2',
                'aliases': ['CVE-2026-3002'],
                'summary': 'npm vulnerability',
                'affected': [{
                    'package': {'name': 'express', 'ecosystem': 'npm'},
                    'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '4.18.2'}]}],
                }],
            }
            zf.writestr('pypi/GHSA-test-pypi-1.json', json.dumps(adv1))
            zf.writestr('npm/GHSA-test-npm-2.json', json.dumps(adv2))

        zip_bytes = buf.getvalue()

        # First ingestion
        res1 = ingest_advisory_file(zip_bytes, db.session, mode='manual')
        self.assertEqual(res1['processed'], 2)
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), 2)

        # Verify log
        log = db.session.query(NativeVulnIntelIngestLog).filter_by(source='advisory').one()
        self.assertEqual(log.record_count, 2)
        self.assertEqual(log.mode, 'manual')

        # Second ingestion (idempotent upsert - must not fail or double count)
        res2 = ingest_advisory_file(zip_bytes, db.session, mode='auto')
        self.assertEqual(res2['processed'], 2)
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), 2)

    def test_collect_advisory_evidence_resolves_locally_without_http(self):
        # Seed local advisory database
        db.session.add(NativeAdvisoryIntel(
            advisory_id='GHSA-local-test-1',
            cve='CVE-2026-5555',
            ecosystem='npm',
            package_name='axios',
            first_patched_version='1.6.0',
            vulnerable_version_range='< 1.6.0',
            advisory_url='https://github.com/advisories/GHSA-local-test-1',
            source='osv',
        ))
        db.session.commit()

        # Call collect_advisory_evidence with every requests call patched to raise an error if made
        with patch('requests.sessions.Session.request') as mock_get:
            mock_get.side_effect = AssertionError("HTTP request was made when local DB should have resolved!")

            # Positive match
            ev_match = collect_advisory_evidence('CVE-2026-5555', 'npm', 'axios')
            self.assertEqual(ev_match['lookup_status'], 'found')
            self.assertEqual(ev_match['source'], 'local_advisory_database')
            self.assertTrue(ev_match['package_match'])
            self.assertFalse(ev_match['machine_verified_package_mismatch'])
            self.assertEqual(ev_match['advisory_ids'], ['GHSA-local-test-1'])
            self.assertEqual(ev_match['affected_packages'][0]['first_patched_version'], '1.6.0')

            # Package mismatch (finding reports lodash, but CVE is for axios)
            ev_mismatch = collect_advisory_evidence('CVE-2026-5555', 'npm', 'lodash')
            self.assertEqual(ev_mismatch['lookup_status'], 'found')
            self.assertEqual(ev_mismatch['source'], 'local_advisory_database')
            self.assertFalse(ev_mismatch['package_match'])
            self.assertTrue(ev_mismatch['machine_verified_package_mismatch'])

            # Verify no request was sent
            mock_get.assert_not_called()

    def test_a_cve_the_table_lacks_is_unavailable_and_sends_nothing(self):
        # INT-09 part 8: the live GitHub fallback is gone, so a CVE the local table does not hold stays unanswered.
        with patch('requests.sessions.Session.request', side_effect=AssertionError('a request went out')) as send:
            evidence = collect_advisory_evidence('CVE-2026-7777', 'pypi', 'werkzeug')
        send.assert_not_called()
        self.assertEqual(evidence['lookup_status'], 'unavailable')
        self.assertIsNone(evidence['package_match'])
        self.assertEqual(db.session.query(NativeAdvisoryIntel).filter_by(cve='CVE-2026-7777').count(), 0)


if __name__ == '__main__':
    unittest.main()
