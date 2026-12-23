"""ADV-15 step (c): a scan upload's content index (API v3 `content_index`), read for that scan's findings only.

Plan: internal plan ADV-15, sections 2, 4 and 5 (K3 = A, K4). Checked here:
- the file: JSON Lines, plain or gzipped; raw archive names normalized by the index's own rules; what refuses it
  (a 422 naming the line) and the limits; a file whose artifacts mostly list no code is set aside, the report kept;
- API v3: the upload is kept for the import's own test, never in the global index; text instead of an upload is a
  400; the same report and index is a replay, another index a new import, and without one the signature is as it was;
  the preflight refuses and warns as the import would;
- the content check: the finding's own scans' lists come first (plan, section 2), for the exact artifact version; a
  list another test uploaded is never read; a list that disagrees with the stored index answers nothing
  (`conflict: scan_vs_<kind>`); an empty uploaded list is not evidence; the research pairs give their outcome from a
  feed (advisory side) and scan uploads (finding side) alone;
- migration 186 on PostgreSQL: runs again safely, adds a table and changes nothing the release before reads.
Nothing downloads: every fetch is refused or answered from tests/fixtures/advisory_content.
"""
import gzip
import hashlib
import io
import json
import os
import sys
import unittest
import zipfile
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import content_source_service as content_sources
from services import scan_content_index_service as scs
from tests import pg_support
from tests.test_adv_13_content_check import EXAMPLES, _DbCase, _paths, _versions, acs

TOKEN = 'adv15c-v3-token'
URL = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'
EMBED = ('maven', 'org.apache.tomcat.embed:tomcat-embed-core', '10.1.16')
CATALINA = ('maven', 'org.apache.tomcat:tomcat-catalina', '10.1.16')
STARTER = ('maven', 'org.springframework.boot:spring-boot-starter-data-jpa', '3.5.9')
#: A jar's own names that are not code: the server drops them, so a list sent raw compares with a downloaded one.
NOT_CODE = ['META-INF/MANIFEST.MF', 'META-INF/maven/pom.properties', 'module-info.class']

TRIVY_EMBED = json.dumps({
    'SchemaVersion': 2, 'ArtifactName': 'app', 'ArtifactType': 'filesystem',
    'Results': [{'Target': 'pom.xml', 'Class': 'lang-pkgs', 'Type': 'pom', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2024-52316', 'PkgName': 'org.apache.tomcat.embed:tomcat-embed-core',
        'PkgIdentifier': {'PURL': 'pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@10.1.16'},
        'InstalledVersion': '10.1.16', 'Severity': 'HIGH', 'Description': 'Tomcat'}]}],
}).encode()


def _refuse(*_args, **_kwargs):
    raise AssertionError('downloaded although a local list answers')


REFUSE_FETCH = {e: _refuse for e in acs.SUPPORTED_ECOSYSTEMS}


def _record(key, *, entries=None, sha256=None, extra=()):
    """One `content_index` line for an artifact of the ADV-13 fixtures, its names sent raw (with non-code names)."""
    ecosystem, package, version = key
    names = sorted(_paths(*key) if entries is None else entries) + list(extra)
    record = {'ecosystem': ecosystem, 'package': package, 'version': version, 'entries': names}
    if sha256:
        record['sha256'] = sha256
    return record


def _jsonl(records) -> bytes:
    return ''.join(json.dumps(r) + '\n' for r in records).encode()


def _gz(records) -> bytes:
    return gzip.compress(_jsonl(records))


def _read(data) -> scs.ScanContentIndex:
    return scs.read_content_index(io.BytesIO(data))


# ---------------------------------------------------------------------------
# The file: format, normalization, refusal, limits (no database)
# ---------------------------------------------------------------------------

class ReaderTestCase(unittest.TestCase):

    def test_raw_names_are_normalized_by_the_index_rule(self):
        # The one rule for a downloaded jar and an uploaded list (plan: "kural tek yerde kalır").
        buffer = io.BytesIO()
        names = ['a/B.class', 'META-INF/versions/21/a/B.class', 'META-INF/versions/21/a/C.class', 'module-info.class',
                 'a/package-info.class', 'META-INF/MANIFEST.MF', 'a/readme.txt']
        with zipfile.ZipFile(buffer, 'w') as jar:
            for name in names:
                jar.writestr(name, b'')
        self.assertEqual(acs.maven_paths_from_names(names), acs.maven_paths(buffer.getvalue()))
        # RECORD: files outside site-packages (scripts) and metadata are not the wheel's modules.
        record = ['yaml/__init__.py', 'yaml/__pycache__/x.cpython-312.pyc', '_yaml/_x.cpython-312.so',
                  'PyYAML-6.0.1.dist-info/RECORD', '../../../bin/tool.py', 'yaml/py.typed']
        self.assertEqual(acs.pypi_paths_from_names(record), {'yaml/__init__.py', '_yaml/_x.cpython-312.so'})
        # npm: the tarball's names; a name without its root gets it, so a bundled package is still found.
        self.assertEqual(acs.npm_paths_from_names(['package/index.js', 'node_modules/qs/index.js', './lib/a.js']),
                         {'package/index.js', 'package/node_modules/qs/index.js', 'package/lib/a.js'})
        self.assertEqual(acs.compare_npm(acs.npm_paths_from_names(['node_modules/qs/index.js']), 'qs')['outcome'],
                         acs.BUNDLED)

    def test_plain_and_gzipped_read_alike_and_the_digest_is_of_the_file_sent(self):
        records = [_record(EMBED, extra=NOT_CODE, sha256='A' * 64), _record(CATALINA)]
        plain, packed = _read(_jsonl(records)), _read(_gz(records))
        self.assertEqual([(a.package, a.entry_count, a.sha256) for a in plain.artifacts],
                         [(a.package, a.entry_count, a.sha256) for a in packed.artifacts])
        embed = plain.artifacts[0]
        self.assertEqual(acs.unpack_paths(embed.paths_gz), _paths(*EMBED))
        self.assertEqual((embed.entry_count, embed.sha256), (len(_paths(*EMBED)), 'a' * 64))
        self.assertEqual(plain.sha256, hashlib.sha256(_jsonl(records)).hexdigest())
        self.assertNotEqual(plain.sha256, packed.sha256)
        self.assertEqual((plain.warnings(), plain.refused), ([], False))

    def test_a_repeated_line_counts_once_and_a_different_one_is_left_out(self):
        pypi = {'ecosystem': 'pypi', 'package': 'PyYAML', 'version': '6.0.1', 'entries': ['yaml/__init__.py']}
        index = _read(_jsonl([_record(EMBED), _record(EMBED, extra=NOT_CODE), pypi,
                              _record(CATALINA), _record(CATALINA, entries=['org/apache/X.class'])]))
        self.assertEqual(sorted(a.package for a in index.artifacts),
                         ['org.apache.tomcat.embed:tomcat-embed-core', 'pyyaml'])   # PyPI names PEP 503-normalized
        self.assertEqual(index.differing, [CATALINA])
        self.assertIn('twice with different files (maven:org.apache.tomcat:tomcat-catalina@10.1.16)',
                      index.warnings()[0])

    def test_a_file_that_mostly_lists_no_code_is_set_aside(self):
        empty = [_record(STARTER), _record(('maven', 'org.example:bom', '1.0'), entries=NOT_CODE)]
        refused = _read(_jsonl(empty + [_record(EMBED)]))
        self.assertTrue(refused.refused)
        self.assertEqual((refused.empty, len(refused.artifacts), refused.stored), (2, 3, []))
        self.assertIn('2 of 3 artifacts list no code files, which looks like the wrong directory was indexed',
                      refused.warnings()[0])
        # Half is not "more than half": one starter among two artifacts is a real build.
        kept = _read(_jsonl(empty[:1] + [_record(EMBED)]))
        self.assertEqual((kept.refused, len(kept.stored)), (False, 2))
        self.assertEqual(_read(b'\n\n').warnings(), ['content_index lists no artifacts; nothing of it is kept.'])

    def test_what_is_not_a_content_index_is_refused_with_its_line(self):
        good = json.dumps(_record(CATALINA))
        cases = {
            'not JSON': (f'{good}\nnot json\n'.encode(), 'content_index line 2 is not JSON'),
            'not an object': (b'[1, 2]\n', 'line 1 is not a JSON object'),
            'unknown ecosystem': (_jsonl([{**_record(CATALINA), 'ecosystem': 'go'}]), "not 'go'"),
            'maven without a group': (_jsonl([{**_record(CATALINA), 'package': 'tomcat-catalina'}]),
                                      'a maven package is group:artifact'),
            'no version': (_jsonl([{**_record(CATALINA), 'version': ' '}]), 'version must be'),
            'entries not a list': (_jsonl([{**_record(CATALINA), 'entries': 'a/B.class'}]), 'entries must be a list'),
            'an entry not a name': (_jsonl([{**_record(CATALINA), 'entries': ['a/B.class', 3]}]),
                                    'every entry must be a non-empty file name'),
            'a bad digest': (_jsonl([{**_record(CATALINA), 'sha256': 'zz'}]), 'sha256 must be 64 hexadecimal'),
            'a zip archive': (b'PK\x03\x04' + b'x' * 20, 'is a zip archive'),
            'cut gzip': (_gz([_record(EMBED)] * 3)[:200], 'the file was cut short'),
        }
        for name, (data, detail) in cases.items():
            with self.subTest(name):
                with self.assertRaises(scs.ContentIndexError) as refused:
                    _read(data)
                self.assertIn(detail, refused.exception.detail)

    def test_the_limits_are_the_plans_constants(self):
        self.assertEqual((scs.MAX_ARTIFACTS, scs.MAX_ENTRIES), (5_000, 200_000))
        self.assertEqual((scs.MAX_LINE_BYTES, scs.MAX_UNPACKED_BYTES), (32 * 1024 ** 2, 512 * 1024 ** 2))
        three = _jsonl([_record(('maven', f'g:a{i}', '1'), entries=['a/B.class']) for i in range(3)])
        cases = (('MAX_ARTIFACTS', 2, three, 'more than 2 artifact versions'),
                 ('MAX_ENTRIES', 1, _jsonl([_record(CATALINA)]), 'above the limit of 1 per artifact'),
                 ('MAX_LINE_BYTES', 50, _jsonl([_record(CATALINA)]), 'line 1 is longer than 50 bytes'),
                 ('MAX_UNPACKED_BYTES', 100, gzip.compress(three), 'larger than 100 bytes unpacked'))
        for name, value, data, detail in cases:
            with self.subTest(name), mock.patch.object(scs, name, value):
                with self.assertRaises(scs.ContentIndexError) as refused:
                    _read(data)
                self.assertIn(detail, refused.exception.detail)


# ---------------------------------------------------------------------------
# API v3: the upload, its refusals, idempotency, the preflight
# ---------------------------------------------------------------------------

class ApiV3TestCase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        # The post-import threads (verdicts and content check, notifications, AI triage) are not this test's: the
        # content check is run here, in the test's own session, where it is checked.
        for target in ('services.notification_service.NotificationService.schedule_scan_notification',
                       'services.ai_review_service.trigger_batch_ai_review',
                       'services.advisory_verdict_service.trigger_advisory_verdict_evaluation'):
            patcher = mock.patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def _fields(self, index=None, *, report=TRIVY_EMBED, build=None, **overrides):
        data = {'product_name': 'contoso', 'project_name': 'contoso-engine', 'environment': 'Tag Release',
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': 'engine',
                'close_old_findings': 'true', 'scan_scope': 'vuln', 'file': (io.BytesIO(report), 'trivy.json')}
        if build:
            data.update(build_id=build, commit_hash='a1b2c3d4')
        if index is not None:
            data['content_index'] = (io.BytesIO(index), 'content-index.jsonl.gz')
        data.update(overrides)
        return {key: value for key, value in data.items() if value is not None}

    def _post(self, data, url=URL):
        response = self.client.post(url, data=data, content_type='multipart/form-data',
                                    headers={'Authorization': f'Token {TOKEN}'})
        return response.status_code, response.get_json()

    def _rows(self, **filters):
        from models.native import NativeScanArtifactContent
        self.db.session.expire_all()
        return self.db.session.query(NativeScanArtifactContent).filter_by(**filters).all()

    def _count(self, model):
        self.db.session.expire_all()
        return self.db.session.query(model).count()

    # -- the upload is kept for its own test ---------------------------------------------------------------------

    def test_an_import_keeps_the_lists_for_its_own_test_only(self):
        from models.native import NativeArtifactContentIndex
        index = _gz([_record(EMBED, extra=NOT_CODE, sha256='B' * 64), _record(CATALINA)])
        status, body = self._post(self._fields(index))
        self.assertEqual(status, 201, body)
        self.assertEqual(body['warnings'], [])
        rows = {(r.package, r.version): r for r in self._rows()}
        self.assertEqual(set(rows), {EMBED[1:], CATALINA[1:]})
        embed = rows[EMBED[1:]]
        self.assertEqual((embed.test_id, embed.test_import_id), (body['test_id'], body['import_id']))
        self.assertEqual((embed.entry_count, embed.sha256), (len(_paths(*EMBED)), 'b' * 64))
        self.assertEqual(acs.unpack_paths(embed.paths_gz), _paths(*EMBED))
        self.assertEqual(self._count(NativeArtifactContentIndex), 0, 'an upload never reaches the global index')

    def test_the_content_check_reads_the_upload_before_any_download(self):
        """Plan, section 2: the finding's own scan comes first. The public registry is allowed and never asked."""
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativePackageVersions
        status, body = self._post(self._fields(_gz([_record(EMBED, extra=NOT_CODE), _record(CATALINA)]), build='1'))
        self.assertEqual(status, 201, body)
        # A later run of the stream reports the finding again, without an index: the first run's list still speaks.
        status, again = self._post(self._fields(build='2'))
        self.assertEqual((status, again['statistics']['untouched']), (201, 1), again)
        finding = self.db.session.query(NativeFinding).one()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.db.session.add_all([
            NativeFindingAdvisoryVerdict(
                finding_id=finding.id, ecosystem='maven', cve=finding.cve, verdict='undecided',
                advisory_ids=['GHSA-test'], advisory_data_as_of=now, advisory_packages=[
                    {'ecosystem': 'Maven', 'canonical_ecosystem': 'maven', 'name': CATALINA[1],
                     'vulnerable_version_range': '< 10.1.34', 'first_patched_version': None}]),
            NativePackageVersions(ecosystem='maven', package=CATALINA[1], versions=_versions(*CATALINA[:2]),
                                  source='feed:2026-10-01', updated_at=now)])
        self.db.session.commit()
        ctx = acs.ContentContext(session=self.db.session, catalog=None, allow_public=True)
        with mock.patch.object(acs, 'content_check_enabled', return_value=True), \
                mock.patch.dict(acs._FETCHERS, REFUSE_FETCH), mock.patch.dict(acs._VERSION_LISTERS, REFUSE_FETCH):
            acs.record_content_results(self.db.session, [finding.id], ctx=ctx)
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        self.assertEqual(row.content_result, acs.CARRIES_CODE)
        [evidence] = row.content_evidence
        self.assertEqual((evidence['outcome'], evidence['shared'], evidence['advisory_version']),
                         (acs.BUNDLED, 676, '10.1.16'))
        source = f"scan:{body['import_id']}"
        self.assertEqual((evidence['finding_source'], evidence['advisory_source'], evidence['versions_source']),
                         (source, source, 'feed:2026-10-01'))

    # -- refusals --------------------------------------------------------------------------------------------------

    def test_sent_as_text_it_is_a_400(self):
        from models.native import NativeTest
        status, body = self._post(self._fields(content_index='content-index.jsonl.gz'))
        self.assertEqual((status, body['field']), (400, 'content_index'), body)
        self.assertIn('-F content_index=@', body['detail'])
        self.assertEqual(self._count(NativeTest), 0)

    def test_a_file_that_is_not_a_content_index_is_a_422_and_nothing_is_imported(self):
        from models.dashboard import UploadRejection
        from models.native import NativeTest
        for data, detail in ((b'{"ecosystem": "maven"}\nnot json\n', 'line 1: package must be'),
                             (_jsonl([_record(CATALINA), {**_record(EMBED), 'entries': 'x'}]),
                              'content_index line 2: entries must be a list'),
                             (_gz([_record(EMBED)])[:100], 'the file was cut short')):
            with self.subTest(detail):
                status, body = self._post(self._fields(data))
                self.assertEqual((status, body['field'], body['scan_status']), (422, 'content_index', 'rejected'))
                self.assertIn(detail, body['detail'])
        self.assertEqual(self._count(NativeTest), 0)
        self.assertEqual(self._rows(), [])
        self.db.session.expire_all()
        self.assertEqual({r.error_code for r in self.db.session.query(UploadRejection)},
                         {'field_invalid:content_index'})

    def test_limits_are_422_naming_the_field(self):
        from services.import_service import ImportService
        with mock.patch.object(ImportService, '_max_report_bytes', return_value=10):
            status, body = self._post(self._fields(_jsonl([_record(CATALINA)])))
        self.assertEqual((status, body['field']), (422, 'content_index'), body)
        self.assertIn('SCAN_IMPORT_MAX_BYTES', body['detail'])
        with mock.patch.object(scs, 'MAX_ARTIFACTS', 1):
            status, body = self._post(self._fields(_jsonl([_record(CATALINA), _record(EMBED)])))
        self.assertEqual((status, body['field']), (422, 'content_index'), body)
        self.assertIn('more than 1 artifact versions', body['detail'])
        with mock.patch.object(scs, 'MAX_ENTRIES', 10):
            status, body = self._post(self._fields(_jsonl([_record(CATALINA)])))
        self.assertEqual((status, body['field']), (422, 'content_index'), body)
        self.assertEqual(self._rows(), [])

    def test_a_file_that_mostly_lists_no_code_is_set_aside_and_the_report_imported(self):
        index = _jsonl([_record(STARTER), _record(('maven', 'org.example:bom', '1.0'), entries=NOT_CODE),
                        _record(EMBED)])
        status, body = self._post(self._fields(index))
        self.assertEqual(status, 201, body)
        self.assertEqual(body['statistics']['new'], 1)
        self.assertEqual(len(body['warnings']), 1)
        self.assertIn('looks like the wrong directory was indexed. The report is imported without it.',
                      body['warnings'][0])
        self.assertEqual(self._rows(), [])

    # -- idempotency (K4) ------------------------------------------------------------------------------------------

    def test_the_same_index_is_a_replay_another_a_new_import_and_none_keeps_the_signature(self):
        from models.native import NativeTestImport
        first_file = _gz([_record(EMBED)])
        _s, first = self._post(self._fields(first_file, build='7'))
        _s, same = self._post(self._fields(first_file, build='7'))
        self.assertEqual((same['idempotent_replay'], same['import_id']), (True, first['import_id']))
        self.assertEqual(len(self._rows()), 1, 'a replay writes nothing')
        _s, other = self._post(self._fields(_gz([_record(EMBED), _record(CATALINA)]), build='7'))
        self.assertFalse(other['idempotent_replay'])
        self.assertEqual(len(self._rows(test_id=other['test_id'])), 2)
        _s, without = self._post(self._fields(build='7'))
        self.assertFalse(without['idempotent_replay'])
        self.db.session.expire_all()
        options = {i.id: i.import_options for i in self.db.session.query(NativeTestImport)}
        self.assertEqual(options[first['import_id']],
                         f'opts::1:0:0:scope:declared:vulnerability:index:{hashlib.sha256(first_file).hexdigest()}')
        # Without the field the signature is the one every import had before ADV-15 (c).
        self.assertEqual(options[without['import_id']], 'opts::1:0:0:scope:declared:vulnerability')

    def test_a_routed_upload_keeps_the_index_with_its_own_test_and_signs_every_part(self):
        """DAST-01: the parts a routed upload imports into other Projects carry the digest in their signature (a
        retry is judged by the whole upload), and the lists stay with the upload's own test."""
        from models.native import NativeProduct, NativeProject, NativeTestImport
        from services.dast_route_service import save_route
        from tests.test_dast_01_import_routing import HOST, _zap
        shop = NativeProduct(name='shop')
        self.db.session.add(shop)
        self.db.session.flush()
        gateway = NativeProject(name='shop-gateway', prod_type_id=shop.id)
        billing = NativeProject(name='shop-billing', prod_type_id=shop.id)
        self.db.session.add_all([gateway, billing])
        self.db.session.flush()
        save_route(self.db.session, product_id=shop.id, host='app.example.com', path_prefix='/api/billing',
                   target_project_id=billing.id)
        self.db.session.commit()
        index = _gz([_record(EMBED)])
        status, body = self._post(self._fields(
            index, report=_zap(f'{HOST}/api/billing/a', f'{HOST}/home'), product_name='shop',
            project_name='shop-gateway', environment='prod', scan_type='ZAP Scan', test_title='ZAP Baseline',
            service='web', scan_scope=None))
        self.assertEqual(status, 201, body)
        [part] = [t for t in body['routing']['targets'] if 'import_id' in t]
        self.assertEqual({row.test_id for row in self._rows()}, {body['test_id']})
        self.db.session.expire_all()
        signed = f':index:{hashlib.sha256(index).hexdigest()}'
        for import_id in (body['import_id'], part['import_id']):
            self.assertTrue(self.db.session.get(NativeTestImport, import_id).import_options.endswith(signed))

    def test_the_preflight_refuses_and_warns_as_the_import_would_and_writes_nothing(self):
        status, body = self._post(self._fields(b'not json\n', file=None), url=PREFLIGHT)
        self.assertEqual((status, body['field']), (422, 'content_index'), body)
        mostly_empty = _jsonl([_record(STARTER), _record(EMBED, entries=NOT_CODE)])
        status, body = self._post(self._fields(mostly_empty, file=None), url=PREFLIGHT)
        self.assertEqual(status, 200, body)
        self.assertTrue(any('looks like the wrong directory' in w for w in body['warnings']), body['warnings'])
        status, body = self._post(self._fields(_jsonl([_record(EMBED)]), file=None), url=PREFLIGHT)
        self.assertEqual((status, body['warnings']), (200, []), body)
        self.assertEqual(self._rows(), [])


# ---------------------------------------------------------------------------
# The content check: source order and the K3 rules
# ---------------------------------------------------------------------------

class ScanSourceTestCase(_DbCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeArtifactContentIndex, NativePackageVersions, NativeScanArtifactContent
        for model in (NativeScanArtifactContent, NativeArtifactContentIndex, NativePackageVersions):
            self.db.session.query(model).delete()
        self.db.session.commit()

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _test(self, environment_id=None):
        """Another test (a run) in this case's environment, or in `environment_id`."""
        from models.native import NativeTest
        test = NativeTest(title='SCA Scan', environment_id=environment_id or self.test.environment_id,
                          scan_tool_id=self.test.scan_tool_id)
        self.db.session.add(test)
        self.db.session.flush()
        return test

    def _upload(self, test, records):
        """`records` kept as the upload of an import of `test`, as the import keeps them. Returns the import id."""
        from models.native import NativeTestImport
        run = NativeTestImport(test_id=test.id)
        self.db.session.add(run)
        self.db.session.flush()
        scs.store_scan_content(self.db.session, test.id, run.id, _read(_jsonl(records)))
        self.db.session.commit()
        return run.id

    def _reported(self, finding, test, outcome='seen_unchanged'):
        """An observation: the import of `test` reported `finding` (or closed it)."""
        from models.native import NativeFindingObservation, NativeTestImport
        run = self.db.session.query(NativeTestImport).filter_by(test_id=test.id).first()
        if run is None:
            run = NativeTestImport(test_id=test.id)
            self.db.session.add(run)
            self.db.session.flush()
        self.db.session.add(NativeFindingObservation(
            test_import_id=run.id, finding_id=finding.id, test_id=test.id, environment_id=test.environment_id,
            scan_tool_id=test.scan_tool_id, test_title=test.title, outcome=outcome))
        self.db.session.commit()

    def _index(self, key, paths, source):
        from models.native import NativeArtifactContentIndex
        ecosystem, artifact, version = key
        # ADV-16 round three: an empty Maven list is "no code" only with its note (here: a feed that said so).
        error = acs.FEED_NO_RESOURCES_NOTE if ecosystem == 'maven' and not paths else None
        self.db.session.add(NativeArtifactContentIndex(
            ecosystem=ecosystem, artifact=artifact, version=version, status='ok', source=source, error=error,
            fetched_at=acs._now(), entry_count=len(paths), paths_gz=acs.pack_paths(paths)))
        self.db.session.commit()

    def _embed_finding(self):
        return self._finding('org.apache.tomcat.embed', 'tomcat-embed-core', '10.1.16')

    def _check(self, finding, ctx=None):
        """(result, the one pair's evidence) of the tomcat pair, every download refused."""
        from models.native import NativeFindingAdvisoryVerdict
        self._verdict(finding, [(CATALINA[1], '< 10.1.34')])
        with mock.patch.dict(acs._FETCHERS, REFUSE_FETCH):
            acs.record_content_results(self.db.session, [finding.id], ctx=ctx or self._ctx())
        row = self.db.session.get(NativeFindingAdvisoryVerdict, finding.id)
        return row.content_result, row.content_evidence[0]

    # -- source order ----------------------------------------------------------------------------------------------

    def test_the_uploaded_list_comes_before_the_stored_index(self):
        finding = self._embed_finding()
        run = self._upload(self.test, [_record(EMBED, extra=NOT_CODE), _record(CATALINA)])
        self._index(EMBED, _paths(*EMBED), 'public')           # the same list, stored: no conflict
        self._index(CATALINA, _paths(*CATALINA), 'feed:2026-10-01')
        result, evidence = self._check(finding)
        self.assertEqual((result, evidence['outcome'], evidence['shared']), (acs.CARRIES_CODE, acs.BUNDLED, 676))
        self.assertEqual((evidence['finding_source'], evidence['advisory_source']), (f'scan:{run}', f'scan:{run}'))

    def test_the_advisory_side_reads_the_upload_for_the_chosen_version_only(self):
        finding = self._embed_finding()
        run = self._upload(self.test, [_record(EMBED),
                                       _record(CATALINA[:2] + ('10.1.15',), entries=sorted(_paths(*CATALINA)))])
        self._index(CATALINA, _paths(*CATALINA), 'feed:2026-10-01')
        _result, evidence = self._check(finding)
        self.assertEqual(evidence['advisory_version'], '10.1.16')
        self.assertEqual((evidence['finding_source'], evidence['advisory_source']), (f'scan:{run}', 'feed:2026-10-01'))

    def test_a_list_another_test_uploaded_is_never_read(self):
        from models.native import NativeEnvironment
        finding = self._embed_finding()
        elsewhere = NativeEnvironment(name='Other', product_id=self.db.session.get(
            NativeEnvironment, self.test.environment_id).product_id)
        self.db.session.add(elsewhere)
        self.db.session.flush()
        self._upload(self._test(), [_record(EMBED), _record(CATALINA)])            # same stream, never reported it
        self._upload(self._test(elsewhere.id), [_record(EMBED), _record(CATALINA)])
        ctx = acs.ContentContext(session=self.db.session, catalog=None)      # local only: nothing else answers
        self.assertIsNone(scs.scan_index_for(ctx, finding))
        result, evidence = self._check(finding, ctx)
        self.assertEqual((result, evidence['outcome'], evidence['missing'], evidence['reason']),
                         (acs.UNDECIDED, acs.UNAVAILABLE, 'finding', 'no_index'))

    def test_a_later_import_that_reported_the_finding_speaks_for_it_and_one_that_closed_it_does_not(self):
        finding = self._embed_finding()
        reporting, closing = self._test(), self._test()
        run = self._upload(reporting, [_record(EMBED), _record(CATALINA)])
        self._upload(closing, [_record(EMBED, entries=['org/apache/Other.class']), _record(CATALINA)])
        self._reported(finding, reporting)
        self._reported(finding, closing, outcome='closed')    # newer, but its report did not contain the finding
        result, evidence = self._check(finding)
        self.assertEqual(result, acs.CARRIES_CODE)
        self.assertEqual(evidence['finding_source'], f'scan:{run}')

    # -- K3: conflict and empty lists ------------------------------------------------------------------------------

    def test_an_uploaded_list_that_disagrees_with_the_stored_index_answers_nothing(self):
        from models.native import NativeArtifactContentIndex
        for stored_source, kind in (('feed:2026-10-01', 'feed'), ('public', 'public'), ('nexus', 'registry')):
            with self.subTest(stored_source):
                self.db.session.query(NativeArtifactContentIndex).delete()
                self.db.session.commit()
                finding, run_test = self._embed_finding(), self._test()
                run = self._upload(run_test, [_record(EMBED), _record(CATALINA)])
                self._reported(finding, run_test)
                rebuilt = set(sorted(_paths(*EMBED))[:100])
                self._index(EMBED, rebuilt, stored_source)
                result, evidence = self._check(finding)
                self.assertEqual(result, acs.UNDECIDED, 'a conflict never closes')
                self.assertEqual({k: evidence.get(k) for k in ('outcome', 'missing', 'reason', 'conflict',
                                                               'scan_source', 'index_source')},
                                 {'outcome': acs.UNAVAILABLE, 'missing': 'finding', 'reason': 'conflict',
                                  'conflict': f'scan_vs_{kind}', 'scan_source': f'scan:{run}',
                                  'index_source': stored_source})
                self.assertNotIn('finding_source', evidence)
                # Step (e)'s view reads this very pair as a conflict, not as a list that could not be read.
                view = content_sources.pair_view(evidence)
                self.assertEqual((view['cause'], [c['key'] for c in view['conflict']]), ('conflict', ['scan', kind]))

    def test_the_advisory_side_conflicts_the_same_way(self):
        finding = self._embed_finding()
        run = self._upload(self.test, [_record(EMBED), _record(CATALINA)])
        self._index(CATALINA, set(list(_paths(*CATALINA))[:50]), 'feed:2026-10-01')
        result, evidence = self._check(finding)
        self.assertEqual((result, evidence['missing'], evidence['conflict'], evidence['finding_source']),
                         (acs.UNDECIDED, 'advisory', 'scan_vs_feed', f'scan:{run}'))
        self.assertEqual(content_sources.undecided_cause([evidence]), 'conflict')

    def test_an_empty_uploaded_list_is_not_evidence(self):
        scan = lambda: scs.ScanIndex(self.db.session, [self.test.id])
        # With two lists that hold code beside it: one empty list alone would set the whole file aside.
        run = self._upload(self.test, [_record(STARTER, entries=NOT_CODE), _record(EMBED), _record(CATALINA)])
        pair = lambda ctx: acs.check_pair(ctx, 'maven', STARTER[1], STARTER[2], 'org.springframework.boot:spring-boot',
                                          ['< 3.5.15'], scan=scan())
        # Nothing else holds the artifact: no answer, never no_code (K3).
        with mock.patch.dict(acs._FETCHERS, REFUSE_FETCH):
            alone = pair(acs.ContentContext(session=self.db.session, catalog=None))
        self.assertEqual({k: alone.get(k) for k in ('outcome', 'missing', 'reason', 'scan_source', 'scan_entries')},
                         {'outcome': acs.UNAVAILABLE, 'missing': 'finding', 'reason': 'no_index',
                          'scan_source': f'scan:{run}', 'scan_entries': 0})
        self.assertEqual(acs.combine([alone['outcome']]), acs.UNDECIDED)
        self.assertEqual(content_sources.pair_view(alone)['set_aside']['raw'], f'scan:{run}')
        # The stored index holds an empty list too: no code stands, on the index's word.
        self._index(STARTER, set(), 'feed:2026-10-01')
        both = pair(acs.ContentContext(session=self.db.session, catalog=None))
        self.assertEqual((both['outcome'], both['finding_source'], both['scan_source']),
                         (acs.NO_CODE, 'feed:2026-10-01', f'scan:{run}'))
        # The stored index lists code: the empty upload disagrees with it.
        from models.native import NativeArtifactContentIndex
        self.db.session.query(NativeArtifactContentIndex).delete()
        self._index(STARTER, {'org/springframework/X.class'}, 'public')
        conflict = pair(acs.ContentContext(session=self.db.session, catalog=None))
        self.assertEqual((conflict['outcome'], conflict['conflict']), (acs.UNAVAILABLE, 'scan_vs_public'))

    # -- the research pairs, offline -------------------------------------------------------------------------------

    def test_the_research_pairs_from_a_feed_and_scan_uploads_alone(self):
        """Plan, Kabul: the feed feeds the advisory side, the scan upload the finding side, every download refused.

        The pairs that compare give the research's outcome and the same compared version. The two whose artifact
        holds no code are left unanswered: an empty list from an upload alone is not evidence (K3; the cost Ö4 put at
        2.2% of the closed pairs). They give no_code once the index holds the empty list as well.
        """
        from services.content_index_package_service import ingest_content_index
        from tests.test_adv_15_content_index_package import _fixture_records, _package
        versions, paths = _fixture_records()
        advisory = {(e['ecosystem'], e['advisory_package'], e['advisory_version_chosen']) for e in EXAMPLES}
        feed_paths = {eco: [r for r in rows if (eco, r['package'], r['version']) in advisory]
                      for eco, rows in paths.items()}
        ingest_content_index(self.db.session, _package(versions, feed_paths))
        finding_side = sorted({(e['ecosystem'], e['finding_package'], e['finding_version']) for e in EXAMPLES})
        run = self._upload(self.test, [_record(key) for key in finding_side])
        ctx = acs.ContentContext(session=self.db.session, catalog=None)
        index = scs.ScanIndex(self.db.session, [self.test.id])
        with mock.patch.dict(acs._FETCHERS, REFUSE_FETCH), mock.patch.dict(acs._VERSION_LISTERS, REFUSE_FETCH):
            for ex in EXAMPLES:
                with self.subTest(finding=ex['finding_package'], advisory=ex['advisory_package']):
                    evidence = acs.check_pair(ctx, ex['ecosystem'], ex['finding_package'], ex['finding_version'],
                                              ex['advisory_package'], ex['vulnerable_version_ranges'], scan=index)
                    if ex['expected_outcome'] == acs.NO_CODE:
                        self.assertEqual((evidence['outcome'], evidence['scan_entries']), (acs.UNAVAILABLE, 0))
                        continue
                    if _versions(ex['ecosystem'], ex['advisory_package']) is None:
                        self.assertEqual((evidence['outcome'], evidence.get('reason')), (acs.UNAVAILABLE, 'no_index'))
                        continue
                    self.assertEqual(evidence['outcome'], ex['expected_outcome'])
                    self.assertEqual(evidence['advisory_version'], ex['advisory_version_chosen'])
                    self.assertEqual((evidence['finding_source'], evidence['advisory_source']),
                                     (f'scan:{run}', 'feed:2026-09-30'))
            for ex in [e for e in EXAMPLES if e['expected_outcome'] == acs.NO_CODE]:
                self._index((ex['ecosystem'], ex['finding_package'], ex['finding_version']), set(), 'feed:2026-09-30')
                evidence = acs.check_pair(acs.ContentContext(session=self.db.session, catalog=None), ex['ecosystem'],
                                          ex['finding_package'], ex['finding_version'], ex['advisory_package'],
                                          ex['vulnerable_version_ranges'], scan=index)
                self.assertEqual(evidence['outcome'], acs.NO_CODE)

    # -- cost and lifecycle ----------------------------------------------------------------------------------------

    def test_without_any_upload_nothing_is_looked_up_per_finding(self):
        ctx = self._ctx()
        finding = self._embed_finding()
        self.assertIsNone(scs.scan_index_for(ctx, finding))
        self.assertIs(ctx.scan_content, False)
        self._upload(self.test, [_record(EMBED)])
        self.assertIsNone(scs.scan_index_for(ctx, finding), 'asked once per run, not once per finding')
        self.assertIsNotNone(scs.scan_index_for(self._ctx(), finding))

    def test_an_environment_delete_takes_the_lists_with_its_tests(self):
        from services.finding_deletion_service import delete_environments
        self._upload(self.test, [_record(EMBED), _record(CATALINA)])
        result = delete_environments(self.db.session, [self.test.environment_id])
        self.db.session.commit()
        self.assertEqual(result.rows_deleted['n_scan_artifact_content'], 2)
        from models.native import NativeScanArtifactContent
        self.assertEqual(self.db.session.query(NativeScanArtifactContent).count(), 0)


# ---------------------------------------------------------------------------
# Migration 186 (PostgreSQL)
# ---------------------------------------------------------------------------

class Migration186TestCase(unittest.TestCase):
    MIGRATION = '186_create_scan_artifact_content'

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _sql(self, statement, **params):
        from sqlalchemy import text
        return self.db.session.execute(text(statement), params)

    def _shape(self):
        """The table's constraints and columns in this schema, or None when it does not exist."""
        exists = self._sql("SELECT to_regclass('n_scan_artifact_content')").scalar()
        if exists is None:
            return None
        constraints = self._sql(
            "SELECT conname, contype, confdeltype, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid = 'n_scan_artifact_content'::regclass ORDER BY conname").all()
        return {'constraints': [tuple(row) for row in constraints], 'columns': self._columns('n_scan_artifact_content')}

    def _columns(self, table):
        return [tuple(row) for row in self._sql(
            "SELECT column_name, data_type, is_nullable FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = :table ORDER BY ordinal_position", table=table)]

    def _recorded(self):
        return self._sql("SELECT count(*) FROM migration_history WHERE name = :name", name=self.MIGRATION).scalar()

    def _migrate(self):
        from services.migration_service import _migrate_186_create_scan_artifact_content
        _migrate_186_create_scan_artifact_content(self.app)

    def test_a_fresh_schema_has_the_table_and_the_migration_recorded(self):
        shape = self._shape()
        kinds = {name: (contype, confdeltype, definition) for name, contype, confdeltype, definition
                 in shape['constraints']}
        self.assertEqual(kinds['uq_scan_artifact_content'][2], 'UNIQUE (test_id, ecosystem, package, version)')
        [foreign] = [v for v in kinds.values() if v[0] == 'f']
        self.assertEqual(foreign[1], 'c', 'ON DELETE CASCADE: a test takes its lists with it')
        self.assertEqual(self._recorded(), 1)

    def test_an_upgraded_schema_gets_the_same_table_and_a_second_run_changes_nothing(self):
        from services.migration_service import run_migrations
        built_by_the_model = self._shape()
        before = {table: self._columns(table) for table in ('n_test', 'n_test_import', 'n_artifact_content_index')}
        self._sql('DROP TABLE n_scan_artifact_content')
        self._sql("DELETE FROM migration_history WHERE name = :name", name=self.MIGRATION)
        self.db.session.commit()
        self.assertIsNone(self._shape())
        run_migrations(self.app)
        self.assertEqual(self._recorded(), 1)
        self.assertEqual(self._shape(), built_by_the_model, 'the migration builds what the model declares')
        self._migrate()
        self._migrate()
        self.assertEqual(self._shape(), built_by_the_model)
        # Additive: nothing the release before reads changed.
        self.assertEqual({table: self._columns(table) for table in before}, before)

    def test_the_release_before_is_unaffected(self):
        """A pod of the release before knows nothing of the table: it writes a test and its import without it, and
        its delete of a test, which never names the table, removes that test's lists through the cascade."""
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        portfolio = NativeProduct(name='m186')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='m186-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='Production', product_id=project.id)
        self.db.session.add(environment)
        self.db.session.commit()
        # What the release before writes when it imports: plain rows, naming nothing of the new table.
        test_id = self._sql("INSERT INTO n_test (environment_id, title) VALUES (:e, 'SCA Scan') RETURNING id",
                            e=environment.id).scalar()
        import_id = self._sql("INSERT INTO n_test_import (test_id, status) VALUES (:t, 'ok') RETURNING id",
                              t=test_id).scalar()
        self.db.session.commit()
        scs.store_scan_content(self.db.session, test_id, import_id, _read(_jsonl([_record(EMBED), _record(CATALINA)])))
        self.db.session.commit()
        self.assertEqual(self._sql("SELECT count(*) FROM n_scan_artifact_content").scalar(), 2)
        # ... and what it deletes.
        self._sql("DELETE FROM n_test_import WHERE test_id = :t", t=test_id)
        self._sql("DELETE FROM n_test WHERE id = :t", t=test_id)
        self.db.session.commit()
        self.assertEqual(self._sql("SELECT count(*) FROM n_scan_artifact_content").scalar(), 0)


if __name__ == '__main__':
    unittest.main()
