"""CPE-02 part 4 — `n_nvd_cve`: reducing NVD records, source precedence, the upload reader, the scanner fallback.

Plan: internal plan CPE-02, §2 (1) and Parça 4. Records are synthetic, shaped after the
NVD CVE API 2.0 / JSON 2.0 feed documentation (nvd.nist.gov/developers/vulnerabilities).
"""
import copy
import gzip
import io
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import nvd_cve_service as nvd  # noqa: E402
from tests import pg_support  # noqa: E402

ES = 'cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*'
TWINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers-twins', 'Dependency Check Scan')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _match(criteria, vulnerable=True, **bounds):
    return {'vulnerable': vulnerable, 'criteria': criteria, 'matchCriteriaId': '00000000-0000-0000-0000-000000000000',
            **bounds}


def _record(cve='CVE-2026-94398', *, modified='2026-06-01T10:00:00.000', status='Analyzed', nodes=None,
            configurations=None, references=None):
    if configurations is None:
        configurations = [{'nodes': nodes if nodes is not None else [{'operator': 'OR', 'negate': False, 'cpeMatch': [
            _match(ES, versionStartIncluding='8.12.0', versionEndExcluding='8.19.22'),
            _match(ES, versionStartIncluding='9.0.0', versionEndExcluding='9.4.7')]}]}]
    return {'id': cve, 'sourceIdentifier': 'security@elastic.co', 'published': '2026-05-01T10:00:00.000',
            'lastModified': modified, 'vulnStatus': status, 'configurations': configurations,
            'references': references if references is not None else [
                {'url': 'https://discuss.example.test/esa-2026-179', 'source': 'security@elastic.co',
                 'tags': ['Vendor Advisory']}]}


def _feed(records, *, gz=True, tail=True):
    doc = json.dumps({'resultsPerPage': len(records), 'startIndex': 0, 'totalResults': len(records),
                      'format': 'NVD_CVE', 'version': '2.0', 'timestamp': '2026-10-04T00:00:00.000',
                      'vulnerabilities': [{'cve': r} for r in records]}, indent=1).encode()
    if not tail:
        doc = doc[:-40]
    return io.BytesIO(gzip.compress(doc) if gz else doc)


class ReduceTestCase(unittest.TestCase):

    def test_vulnerable_application_entries_with_their_structure(self):
        record = _record(configurations=[{'operator': 'AND', 'nodes': [
            {'operator': 'OR', 'negate': False, 'cpeMatch': [
                _match(ES, versionEndExcluding='8.19.22'),
                _match('cpe:2.3:a:elastic:kibana:*:*:*:*:*:*:*:*', vulnerable=False)]},
            {'operator': 'OR', 'negate': True, 'cpeMatch': [
                _match('cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*')]}]}])
        row = nvd.reduce_nvd_record(record)
        self.assertEqual(row['app_products'], ['elastic:elasticsearch'], 'a vulnerable=false entry is not kept')
        self.assertEqual(row['has_non_app_cpe'], True)
        entry = row['app_matches'][0]
        self.assertEqual((entry['config'], entry['node'], entry['operator'], entry['negate'], entry['config_operator']),
                         (0, 0, 'OR', False, 'AND'))
        self.assertEqual((entry['versionEndExcluding'], entry['vendor'], entry['product']),
                         ('8.19.22', 'elastic', 'elasticsearch'))
        self.assertEqual((row['vuln_status'], row['last_modified_at']), ('Analyzed', datetime(2026, 6, 1, 10)))

    def test_lists_are_sorted_and_capped_and_the_hash_ignores_order(self):
        matches = [_match(f'cpe:2.3:a:v{i:03d}:p{i:03d}:*:*:*:*:*:*:*:*', versionEndExcluding='2.0')
                   for i in range(230)]
        row = nvd.reduce_nvd_record(_record(nodes=[{'operator': 'OR', 'negate': False, 'cpeMatch': matches}]))
        self.assertEqual((len(row['app_matches']), row['truncated']), (nvd.MAX_APP_MATCHES, True))
        self.assertEqual((len(row['app_products']), row['app_product_count']), (nvd.MAX_APP_PRODUCTS, 230))
        again = nvd.reduce_nvd_record(_record(nodes=[{'operator': 'OR', 'negate': False,
                                                      'cpeMatch': list(reversed(matches))}]))
        self.assertEqual(again['app_matches'], row['app_matches'])
        self.assertEqual(again['record_sha256'], row['record_sha256'])
        changed = nvd.reduce_nvd_record(_record(nodes=[{'operator': 'OR', 'negate': False, 'cpeMatch': matches[:-1]}],
                                                ))
        self.assertNotEqual(changed['record_sha256'], row['record_sha256'])

    def test_patch_repositories_come_from_patch_tagged_fix_links_only(self):
        row = nvd.reduce_nvd_record(_record(cve='CVE-2021-21390', references=[
            {'url': 'https://github.com/minio/minio/commit/e197800f9055489415b53cf137e31e194aaf7ba0', 'tags': ['Patch']},
            {'url': 'https://github.com/minio/minio/pull/11801', 'tags': ['Patch', 'Third Party Advisory']},
            {'url': 'https://github.com/minio/minio/security/advisories/GHSA-xr7r-7gpj-5pgp', 'tags': ['Patch']},
            {'url': 'https://github.com/minio/minio-py', 'tags': ['Patch']},          # a repository, not a fix link
            {'url': 'https://github.com/minio/docs/blob/main/x.md', 'tags': ['Third Party Advisory']},
            {'url': 'https://github.com/advisories/GHSA-xr7r-7gpj-5pgp', 'tags': ['Patch']},   # no repository
            {'url': 'https://www.example.test/notes', 'tags': ['Patch']}]))
        self.assertEqual([r['repo'] for r in row['patch_repos']], ['github.com/minio/minio'])
        self.assertEqual([r['repo'] for r in row['ref_repos']], ['github.com/minio/docs', 'github.com/minio/minio-py'])
        self.assertEqual(row['cna_packages'], [], 'the NVD API carries no CNA affected[]')

    def test_what_is_not_a_record_is_none(self):
        for value in (None, [], {'id': 'GHSA-xxxx-yyyy-zzzz'}, {'id': 'CVE-26-1'}, {}):
            with self.subTest(value=value):
                self.assertIsNone(nvd.reduce_nvd_record(value))

    def test_the_scanner_row_from_a_dependency_check_report(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        with open(os.path.join(TWINS, 'synthetic-cpe-evidence.json'), 'rb') as fh:
            findings = DependencyCheckParser().parse(fh, 'dc.json')
        by_cve = {f.cve: f for f in findings}
        f = by_cve['CVE-2021-24028']
        row = nvd.scanner_row(f.scanner_evidence['cve_matches'], f.cve_record['reference_links'])
        self.assertEqual((row['vuln_status'], row['last_modified_at'], row['has_non_app_cpe']), (None, None, None))
        self.assertEqual(row['app_products'], ['facebook:thrift'])
        self.assertEqual(row['app_matches'][0]['versionEndExcluding'], '2021.02.22.00')
        self.assertEqual([r['repo'] for r in row['patch_repos']], ['github.com/facebook/fbthrift'],
                         "Dependency-Check's PATCH tag, upper case, counts as NVD's Patch tag")


class FeedReaderTestCase(unittest.TestCase):

    def test_gzip_and_plain_give_every_record(self):
        records = [_record(cve=f'CVE-2026-{i:05d}') for i in range(25)]
        for gz in (True, False):
            with self.subTest(gz=gz):
                self.assertEqual([r['id'] for r in nvd.iter_nvd_feed(_feed(records, gz=gz))],
                                 [r['id'] for r in records])

    def test_records_across_read_chunks(self):
        records = [_record(cve=f'CVE-2026-{i:05d}') for i in range(40)]
        with mock.patch.object(nvd, '_READ_CHUNK', 97):
            self.assertEqual(len(list(nvd.iter_nvd_feed(_feed(records)))), 40)

    def test_what_the_reader_refuses(self):
        cases = {
            'not nvd': io.BytesIO(json.dumps({'items': []}).encode()),
            'cut off': _feed([_record()], tail=False),
            'broken gzip': io.BytesIO(gzip.compress(b'{"vulnerabilities": [')[:-12]),
            'not utf-8': io.BytesIO(b'{"vulnerabilities": [{"cve": {"id": "\xff\xfe"}}]}'),
        }
        for name, stream in cases.items():
            with self.subTest(name), self.assertRaises(nvd.NvdUploadError):
                list(nvd.iter_nvd_feed(stream))

    def test_size_limits(self):
        records = [_record(cve=f'CVE-2026-{i:05d}') for i in range(30)]
        with self.assertRaises(nvd.NvdUploadError) as caught:
            list(nvd.iter_nvd_feed(_feed(records), max_decompressed=4096))
        self.assertIn('unpacks to more than', str(caught.exception))
        with self.assertRaises(nvd.NvdUploadError) as caught:
            list(nvd.iter_nvd_feed(_feed(records), max_record=200))
        self.assertIn('larger than', str(caught.exception))


class _StoreCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        from models.native import NativeFindingAdvisoryVerdict, NativeNvdCve
        self.db = db
        self.addCleanup(db.session.remove)
        db.session.query(NativeNvdCve).delete()
        db.session.query(NativeFindingAdvisoryVerdict).delete()
        db.session.commit()

    def _stored(self, cve='CVE-2026-94398'):
        from models.native import NativeNvdCve
        self.db.session.expire_all()
        return self.db.session.get(NativeNvdCve, cve)

    def _in_scope(self, cve, *, verdict='no_local_advisory', tags=('dependency-check', 'sca'), open_=True):
        """A Dependency-Check finding on `cve` with the given name verdict."""
        from models.native import (NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeProject,
                                   NativeScanTool, NativeTest)
        n = self.db.session.query(NativeProject).count()
        project = NativeProject(name=f'cpe02-store-{self._testMethodName[:60]}-{n}')
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{project.id}')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(title='DC', environment_id=env.id, scan_tool_id=tool.id)
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(title=f'x - {cve}', severity='Medium', active=open_, false_p=not open_,
                                duplicate=False, out_of_scope=False, risk_accepted=False, cve=cve,
                                component_name='elasticsearch-rest-client', component_version='8.18.8',
                                test_id=test.id, tags=list(tags))
        self.db.session.add(finding)
        self.db.session.flush()
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=finding.id, cve=cve, verdict=verdict,
                                                         ecosystem='maven', package_name='g:a'))
        self.db.session.commit()
        return finding


class PrecedenceTestCase(_StoreCase):

    def _write(self, record, source):
        row = nvd.reduce_nvd_record(record) if source != nvd.SOURCE_SCANNER_DC else record
        written = nvd.write_rows(self.db.session, [row], source=source)
        self.db.session.commit()
        return written

    def _scanner(self, products=('elastic:elasticsearch',)):
        matches = {'cve': 'CVE-2026-94398', 'entries': [
            {'cpe': f'cpe:2.3:a:{p}:*:*:*:*:*:*:*:*', 'vendor': p.split(':')[0],
             'product': p.split(':')[1], 'version': '*', 'versionEndExcluding': '8.19.22'} for p in products]}
        return nvd.scanner_row(matches, [])

    def test_the_order_of_sources(self):
        self.assertEqual(self._write(self._scanner(), nvd.SOURCE_SCANNER_DC), 1)
        self.assertEqual(self._stored().source, nvd.SOURCE_SCANNER_DC)
        self.assertEqual(self._write(self._scanner(('elastic:kibana',)), nvd.SOURCE_SCANNER_DC), 1,
                         'a newer scanner row replaces a scanner row')
        self.assertEqual(self._stored().app_products, ['elastic:kibana'])

        self.assertEqual(self._write(_record(), nvd.SOURCE_API), 1, 'NVD replaces the scanner row')
        stored = self._stored()
        self.assertEqual((stored.source, stored.vuln_status, stored.app_products),
                         ('api', 'Analyzed', ['elastic:elasticsearch']))

        self.assertEqual(self._write(self._scanner(('elastic:kibana',)), nvd.SOURCE_SCANNER_DC), 0,
                         'a scanner row never replaces an NVD row')
        self.assertEqual(self._stored().source, 'api')

        older = _record(modified='2026-05-15T00:00:00.000', nodes=[{'operator': 'OR', 'negate': False,
                                                                     'cpeMatch': [_match(ES)]}])
        self.assertEqual(self._write(older, nvd.SOURCE_UPLOAD), 0, 'an older NVD record does not replace a newer one')
        self.assertEqual(self._stored().source, 'api')

        newer = _record(modified='2026-07-01T00:00:00.000', nodes=[{'operator': 'OR', 'negate': False,
                                                                     'cpeMatch': [_match(ES, versionEndExcluding='9')]}])
        self.assertEqual(self._write(newer, nvd.SOURCE_UPLOAD), 1)
        stored = self._stored()
        self.assertEqual((stored.source, len(stored.app_matches)), ('upload', 1), 'a snapshot: replaced, not merged')

    def test_mark_checked_moves_only_nvd_rows_in_the_window(self):
        from models.native import NativeNvdCve
        self._write(_record(), nvd.SOURCE_API)
        other = self._scanner()
        other['cve'] = 'CVE-2026-00001'
        nvd.write_rows(self.db.session, [other], source=nvd.SOURCE_SCANNER_DC)
        self.db.session.query(NativeNvdCve).update({'checked_at': datetime(2026, 9, 1)}, synchronize_session=False)
        self.db.session.commit()
        moved = nvd.mark_checked(self.db.session, ['CVE-2026-94398', 'CVE-2026-00001'],
                                 start=datetime(2026, 8, 31), end=datetime(2026, 10, 1))
        self.db.session.commit()
        self.assertEqual(moved, 1)
        self.assertEqual(self._stored().checked_at, datetime(2026, 10, 1))
        self.assertEqual(self._stored('CVE-2026-00001').checked_at, datetime(2026, 9, 1))


class ScopeAndUploadTestCase(_StoreCase):

    def test_the_scope_is_open_dependency_check_findings_without_a_local_advisory(self):
        self._in_scope('CVE-2026-94398')
        self._in_scope('cve-2021-24028')
        self._in_scope('CVE-2026-00002', verdict='mismatch')
        self._in_scope('CVE-2026-00003', tags=('trivy', 'sca'))
        self._in_scope('CVE-2026-00004', open_=False)
        self.assertEqual(nvd.in_scope_cves(self.db.session), ['CVE-2021-24028', 'CVE-2026-94398'])

    def test_an_upload_writes_the_cves_in_scope_and_logs_itself(self):
        from models.native import NativeNvdCve, NativeVulnIntelIngestLog
        self._in_scope('CVE-2026-94398')
        stats = nvd.ingest_upload(self.db.session, _feed([_record(), _record(cve='CVE-2026-11111')]))
        self.assertEqual((stats['read'], stats['matched'], stats['written']), (2, 1, 1))
        self.assertEqual([r.cve for r in self.db.session.query(NativeNvdCve)], ['CVE-2026-94398'])
        self.assertEqual(self._stored().source, 'upload')
        log = self.db.session.query(NativeVulnIntelIngestLog).filter_by(source='nvd_cve').one()
        self.assertEqual((log.mode, log.record_count), ('manual', 1))

    def test_a_file_that_breaks_off_writes_nothing(self):
        from models.native import NativeNvdCve
        self._in_scope('CVE-2026-94398')
        with self.assertRaises(nvd.NvdUploadError):
            nvd.ingest_upload(self.db.session, _feed([_record(), _record(cve='CVE-2026-11111')], tail=False))
        self.db.session.rollback()
        self.assertEqual(self.db.session.query(NativeNvdCve).count(), 0)


class ImportFallbackTestCase(_StoreCase):

    def test_a_dependency_check_import_writes_the_scanner_rows(self):
        from models.native import NativeProject
        from services.import_service import ImportService
        self.db.session.add(NativeProject(name='cpe02-fallback', dedup_enabled=True))
        self.db.session.commit()
        with open(os.path.join(TWINS, 'synthetic-cpe-evidence.json'), 'rb') as fh:
            ImportService(self.db.session).import_scan(
                product_name='cpe02-fallback', project_name='web', environment_name='dev',
                scan_type='Dependency Check Scan', file_obj=fh, filename='dc.json', service='web',
                branch_tag='main', test_title='OWASP Dependency Check', build_id='1')
        self.db.session.commit()
        thrift = self._stored('CVE-2021-24028')
        self.assertEqual((thrift.source, thrift.app_products), (nvd.SOURCE_SCANNER_DC, ['facebook:thrift']))
        self.assertEqual(self._stored().app_products, ['elastic:elasticsearch', 'elastic:kibana'])
        self.assertIsNone(self._stored('CVE-2026-90001'), 'an OSS Index match states no NVD entries')
        self.assertIsNone(self._stored('CVE-2022-42889'), 'a vulnerability with no source states none either')


class PageTestCase(_StoreCase):

    def _client(self, role):
        from models import User
        uid = f'cpe02-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        self.app.config['WTF_CSRF_ENABLED'] = False
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def test_an_admin_uploads_a_file_and_the_tab_shows_the_store(self):
        from models import AuditLog
        self._in_scope('CVE-2026-94398')
        response = self._client('admin').post(
            '/config/advisory/nvd-cve', content_type='multipart/form-data',
            data={'nvd_cve_file': (_feed([_record()]), 'nvdcve-2.0-2026.json.gz')})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/config/settings/advisory#nvd-cve'))
        self.assertEqual(self._stored().source, 'upload')
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='nvd_cve_upload').count(), 1)
        html = self._client('admin').get('/config/settings/advisory').get_data(as_text=True)
        for marker in ('data-nvd-counts', 'data-nvd-last-upload', 'data-nvd-notice', 'data-setting="CPE_CHECK_ENABLED"',
                       'data-setting="CPE_NVD_FETCH_ENABLED"', 'data-setting="NVD_API_KEY"'):
            with self.subTest(marker):
                self.assertIn(marker, html)

    def test_a_broken_file_is_refused_with_its_reason(self):
        self._in_scope('CVE-2026-94398')
        response = self._client('admin').post(
            '/config/advisory/nvd-cve', content_type='multipart/form-data', follow_redirects=True,
            data={'nvd_cve_file': (io.BytesIO(b'{"items": []}'), 'x.json')})
        self.assertIn('no &#34;vulnerabilities&#34; list', response.get_data(as_text=True))
        self.assertIsNone(self._stored())

    def test_an_oversized_upload_is_refused_before_it_is_read(self):
        self._in_scope('CVE-2026-94398')
        with mock.patch.object(nvd, 'UPLOAD_MAX_BYTES', 64), \
                mock.patch.object(nvd, 'ingest_upload', side_effect=AssertionError('read')):
            response = self._client('admin').post(
                '/config/advisory/nvd-cve', content_type='multipart/form-data',
                data={'nvd_cve_file': (_feed([_record()]), 'nvdcve-2.0-2026.json.gz')})
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self._stored())

    def test_a_developer_cannot_upload(self):
        self._in_scope('CVE-2026-94398')
        response = self._client('user').post(
            '/config/advisory/nvd-cve', content_type='multipart/form-data',
            data={'nvd_cve_file': (_feed([_record()]), 'nvdcve-2.0-2026.json.gz')})
        self.assertNotEqual(response.status_code, 200)
        self.assertIsNone(self._stored())


if __name__ == '__main__':
    unittest.main()
