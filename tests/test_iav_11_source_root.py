"""IAV-11: v3's optional `source_root` field.

The server removes the upload's checkout directory from the start of the source file paths the parser reads (gosec
writes absolute ones), on whole path segments. A relative path is kept, so a report a CI script already made relative
(CIGEN-01's `SECOPS_SOURCE_ROOT`) imports the same with or without the field, and its findings keep their `hash_code`.
An absolute path outside the root is kept and counted in the import's diagnostics. Sent, the root joins the idempotency
signature; an invalid value is a 422 naming the field, like `build_id`. Plan: internal plan IAV-11.
"""
import hashlib
import io
import json
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

ROOT_DIR = Path(__file__).resolve().parent.parent
TOKEN = 'iav11-test-token'
URL = '/api/v3/import-scan/'
PREFLIGHT = '/api/v3/import-scan/preflight/'
ROOT = '/builds/grp/app'


def gosec_report(*files):
    """A complete gosec report with one G201 issue per file."""
    return json.dumps({
        'Golang errors': {},
        'Issues': [{'severity': 'HIGH', 'confidence': 'HIGH',
                    'cwe': {'id': '89', 'url': 'https://cwe.mitre.org/data/definitions/89.html'},
                    'rule_id': 'G201', 'details': 'SQL string formatting', 'file': path,
                    'code': '42: q := fmt.Sprintf("SELECT %s", x)', 'line': '42', 'column': '7'}
                   for path in files],
        'Stats': {'files': len(files), 'lines': 100, 'nosec': 0, 'found': len(files)},
        'GosecVersion': '2.21.4',
    }).encode()


def sarif_report(uri):
    return json.dumps({
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': 'Semgrep OSS', 'rules': [{'id': 'python.lang.eval'}]}},
                  'results': [{'ruleId': 'python.lang.eval', 'level': 'error',
                               'message': {'text': 'eval of user input'},
                               'locations': [{'physicalLocation': {
                                   'artifactLocation': {'uri': uri},
                                   'region': {'startLine': 7, 'snippet': {'text': 'eval(request.args["q"])'}}}}]}]}],
    }).encode()


ABSOLUTE = gosec_report(f'{ROOT}/internal/db/q.go', f'{ROOT}/cmd/main.go')
RELATIVE = gosec_report('internal/db/q.go', 'cmd/main.go')


class NormalizeSourceRootTest(unittest.TestCase):
    """Validation: absolute, bounded, no `.`/`..`, no control characters, not the filesystem root."""

    def test_accepted_values_are_normalised(self):
        from services.parsers.sast_common import normalize_source_root as norm
        self.assertEqual(norm('/builds/grp/app'), '/builds/grp/app')
        self.assertEqual(norm('/builds/grp/app/'), '/builds/grp/app')
        self.assertEqual(norm('/builds//grp///app//'), '/builds/grp/app')
        self.assertEqual(norm('C:\\agent\\_work\\1\\s\\'), 'C:/agent/_work/1/s')
        self.assertEqual(norm('d:/src'), 'd:/src')

    def test_refused_values(self):
        from services.parsers.sast_common import SOURCE_ROOT_MAX_LENGTH, SourceRootError, normalize_source_root
        for value in ('builds/app', './app', '~/app', 'file:///builds/app', '/builds/../etc', '/builds/./app',
                      '..', '/', '///', 'C:\\', 'C:', '/builds/a\x00b', '/builds/a\nb', '/builds/a\tb', '/x\x7f',
                      '', '/' + 'a' * SOURCE_ROOT_MAX_LENGTH):
            with self.subTest(value=value):
                with self.assertRaises(SourceRootError):
                    normalize_source_root(value)
        self.assertEqual(normalize_source_root('/' + 'a' * (SOURCE_ROOT_MAX_LENGTH - 1)),
                         '/' + 'a' * (SOURCE_ROOT_MAX_LENGTH - 1))


class StripTest(unittest.TestCase):
    """Prefix rules: whole segments, never a substring; separators normalised; outside paths kept and counted."""

    def strip(self, root, *paths):
        from services.parsers.sast_common import SourceRootStrip
        strip = SourceRootStrip(root)
        return strip, [strip.apply(path) for path in paths]

    def test_segment_prefix_not_substring(self):
        strip, out = self.strip(ROOT, f'{ROOT}/x.go', f'{ROOT}2/x.go', f'{ROOT}-old/x.go', '/builds/grp/x.go')
        self.assertEqual(out, ['x.go', f'{ROOT}2/x.go', f'{ROOT}-old/x.go', '/builds/grp/x.go'])
        self.assertEqual(strip.stripped, {f'{ROOT}/x.go'})
        self.assertEqual(len(strip.outside), 3)

    def test_relative_paths_are_kept_and_not_counted(self):
        strip, out = self.strip(ROOT, 'internal/db/q.go', './cmd/main.go', 'builds/grp/app/x.go', 'https://h/x')
        self.assertEqual(out, ['internal/db/q.go', './cmd/main.go', 'builds/grp/app/x.go', 'https://h/x'])
        self.assertEqual((strip.stripped, strip.outside), (set(), set()))
        self.assertIsNone(strip.diagnostic())

    def test_windows_and_file_uris(self):
        _strip, out = self.strip('C:/agent/_work/1/s', 'C:\\agent\\_work\\1\\s\\pkg\\a.go', 'c:/agent/_work/1/s/b.go',
                                 'file:///C:/agent/_work/1/s/c.go', 'C:\\agent\\_work\\1\\s2\\d.go')
        self.assertEqual(out, ['pkg/a.go', 'b.go', 'c.go', 'C:\\agent\\_work\\1\\s2\\d.go'])
        _strip, out = self.strip(ROOT, f'file://{ROOT}/src/x.py', f'{ROOT}//src/y.py')
        self.assertEqual(out, ['src/x.py', 'src/y.py'])

    def test_the_root_itself_is_neither_stripped_nor_counted(self):
        strip, out = self.strip(ROOT, ROOT, ROOT + '/')
        self.assertEqual(out, [ROOT, ROOT + '/'])
        self.assertEqual((strip.stripped, strip.outside), (set(), set()))

    def test_diagnostic_counts_distinct_paths(self):
        strip, _out = self.strip(ROOT, '/other/a.go', '/other/a.go', '/other/b.go', f'{ROOT}/c.go')
        note = strip.diagnostic()
        self.assertIn("source_root '/builds/grp/app': 2 absolute file paths outside it kept as reported", note)
        self.assertIn("'/other/a.go'", note)

    def test_without_a_root_nothing_changes(self):
        from services.parsers.sast_common import applied_source_root, repository_relative_path, source_path
        with applied_source_root(None) as strip:
            self.assertIsNone(strip)
            self.assertEqual(source_path(f'{ROOT}/x.go'), f'{ROOT}/x.go')
        with applied_source_root(ROOT):
            self.assertEqual(source_path(f'{ROOT}/./x.go'), 'x.go')
            # The runner's own checkout root keeps its rule, and is never counted as outside.
            self.assertEqual(repository_relative_path('/workspace/src/a.go'), 'a.go')
        self.assertEqual(source_path(f'{ROOT}/x.go'), f'{ROOT}/x.go', 'the root does not outlive its block')


class ParserIdentityTest(unittest.TestCase):
    """Server-side stripping gives exactly the findings a client-side strip gives, and a relative report is unchanged."""

    def parse(self, parser, data, root=None):
        from services.parsers.sast_common import applied_source_root
        with applied_source_root(root):
            return parser.parse_report(io.BytesIO(data), 'report.json')

    def hashes(self, result, scan_type):
        from services.dedup_service import DedupService
        dedup = DedupService(None)
        fields = dedup.HASH_FIELDS_PER_SCAN_TYPE.get(scan_type) or dedup.DEFAULT_HASH_FIELDS
        return [dedup.compute_hash(f, scan_type, fields=fields) for f in result.findings]

    def test_gosec_server_strip_equals_client_strip(self):
        from services.parsers.gosec import GosecParser
        server = self.parse(GosecParser(), ABSOLUTE, ROOT)
        client = self.parse(GosecParser(), RELATIVE)
        self.assertEqual(server.findings, client.findings)
        self.assertEqual({f.file_path for f in server.findings}, {'internal/db/q.go', 'cmd/main.go'})
        self.assertTrue(all('|internal/' in f.unique_id_from_tool or '|cmd/' in f.unique_id_from_tool
                            for f in server.findings))
        self.assertEqual(self.hashes(server, 'Gosec Scanner'), self.hashes(client, 'Gosec Scanner'))

    def test_a_relative_report_is_unchanged_by_the_field(self):
        from services.parsers.gosec import GosecParser
        with_root = self.parse(GosecParser(), RELATIVE, ROOT)
        without = self.parse(GosecParser(), RELATIVE)
        self.assertEqual(with_root.findings, without.findings)
        self.assertEqual(self.hashes(with_root, 'Gosec Scanner'), self.hashes(without, 'Gosec Scanner'))

    def test_sarif_identity_follows_the_stripped_path(self):
        from services.parsers.sarif import SARIFParser
        server = self.parse(SARIFParser(), sarif_report(f'file://{ROOT}/app/views.py'), ROOT)
        client = self.parse(SARIFParser(), sarif_report('app/views.py'))
        self.assertEqual(server.findings[0].file_path, 'app/views.py')
        self.assertTrue(server.findings[0].sast_identity)
        self.assertEqual(server.findings[0].sast_identity, client.findings[0].sast_identity)
        self.assertEqual(self.hashes(server, 'SARIF'), self.hashes(client, 'SARIF'))

    def test_sast_identity_does_not_apply_the_root_itself(self):
        # A parser that does not read source_root (Fortify) keeps its whole identity.
        from services.parsers.sast_common import applied_source_root, sast_identity
        outside = sast_identity('fortify', 'R1', f'{ROOT}/a.java', 'x = y;')
        with applied_source_root(ROOT):
            self.assertEqual(sast_identity('fortify', 'R1', f'{ROOT}/a.java', 'x = y;'), outside)

    def test_every_parser_that_reads_source_paths_says_so(self):
        """The flag behind the 'no effect' warning matches the code: a parser module that calls the path helpers
        sets `reads_source_paths`, and no other parser does."""
        from services.parsers import _predefined_parsers
        for name, parser in _predefined_parsers().items():
            module = sys.modules[type(parser).__module__]
            text = Path(module.__file__).read_text(encoding='utf-8')
            calls = bool(re.search(r'\b(source_path|_?repository_relative_path)\(', text))
            with self.subTest(scanner=name):
                self.assertEqual(parser.reads_source_paths, calls)


class ContractTest(unittest.TestCase):
    """The contract lock: optional, additive, in the OpenAPI document and in both documents."""

    def test_field_is_optional_and_in_the_spec(self):
        from services import api_v3_contract as contract
        from services.import_v3_service import KNOWN_FIELDS, OPTIONAL_FIELDS, REQUIRED_FIELDS
        self.assertIn('source_root', OPTIONAL_FIELDS)
        self.assertNotIn('source_root', REQUIRED_FIELDS)
        self.assertEqual(set(contract.FIELDS), set(KNOWN_FIELDS))
        doc = contract.openapi()
        for path in (contract.IMPORT_PATH, contract.PREFLIGHT_PATH):
            schema = doc['paths'][path]['post']['requestBody']['content']['multipart/form-data']['schema']
            with self.subTest(path=path):
                self.assertEqual(schema['properties']['source_root']['type'], 'string')
                self.assertEqual(schema['properties']['source_root']['maxLength'], 1024)
                self.assertNotIn('source_root', schema['required'])
        # A malformed value: 422, like build_id and commit_hash (organizer, 2026-10-04), not 400.
        self.assertIn('source_root', contract.IMPORT_RESPONSES['422'])
        self.assertIn('source_root', contract.PREFLIGHT_RESPONSES['422'])
        self.assertNotIn('source_root', contract.IMPORT_RESPONSES['400'])
        self.assertIn('422', contract.FIELDS['source_root'][1])
        from openapi_spec_validator import validate
        validate(doc)


class DocumentDriftTest(unittest.TestCase):
    """docs/import-api-v3.md and its Turkish twin both carry the field, in the same row of the same table."""

    def test_both_documents_have_the_row_in_the_same_place(self):
        from tests.test_cigen_03_api_doc_tr import EN, TR, read, sections, tables
        positions = []
        for path in (EN, TR):
            text = read(path)
            fields = next(t for section in sections(text) for t in tables(section) if '`product_name`' in t)
            positions.append(fields.index('`source_root`'))
            self.assertIn('`source_root`', text)
            # The import endpoint's status table comes first; later sections (DAST-04 part 5's routing sources) have
            # their own 400 and 422 rows, so the first row of each status is the import endpoint's.
            errors = {}
            for row in text.splitlines():
                if re.match(r'^\| `(400|422)` \|', row):
                    errors.setdefault(row.split('|')[1].strip(), row)
            self.assertIn('`source_root`', errors['`422`'], f'{path.name}: the 422 row names the field')
            self.assertNotIn('source_root', errors['`400`'], f'{path.name}: not a 400')
            self.assertIn('**422**', next(line for line in text.splitlines() if line.startswith('| `source_root`')))
            self.assertIn('`/builds/app/`', text, 'the idempotency paragraph names the normalised root')
        self.assertEqual(positions[0], positions[1])

    def test_turkish_prose_is_turkish(self):
        from tests.test_cigen_03_api_doc_tr import TR, read, without_code
        row = next(line for line in without_code(read(TR)).splitlines() if line.startswith('| `source_root`'))
        self.assertIn('Mutlak bir dizin', row)
        for english in ('The ', ' the ', 'absolute'):
            self.assertNotIn(english, row)


class SourceRootApiTest(unittest.TestCase):
    """The v3 endpoint end to end: stripping, outside paths, 422s, the signature and the identity of relative paths."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def post(self, report, url=URL, scan_type='Gosec Scanner', **extra):
        data = {
            'product_name': 'contoso', 'project_name': 'contoso-anomaly-engine', 'environment': 'Tag Release',
            'scan_type': scan_type, 'test_title': 'Gosec', 'service': 'anomaly-engine',
            'close_old_findings': 'true', **extra,
        }
        if report is not None:
            data['file'] = (io.BytesIO(report), 'report.json')
        return self.client.post(url, data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})

    def upload(self, report, **extra):
        resp = self.post(report, **extra)
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()

    def findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return {f.file_path: f for f in NativeFinding.query.all()}

    def import_options(self, import_id):
        from models.native import NativeTestImport
        self.db.session.expire_all()
        return self.db.session.get(NativeTestImport, import_id).import_options

    def test_the_root_is_stripped(self):
        body = self.upload(ABSOLUTE, source_root=ROOT + '/')
        self.assertEqual(body['statistics']['new'], 2)
        self.assertIsNone(body['diagnostics'])
        found = self.findings()
        self.assertEqual(set(found), {'internal/db/q.go', 'cmd/main.go'})
        self.assertEqual(found['cmd/main.go'].unique_id_from_tool, 'G201|cmd/main.go|42')
        self.assertNotIn(ROOT, found['cmd/main.go'].description)

    def test_paths_outside_the_root_are_kept_and_counted(self):
        report = gosec_report(f'{ROOT}/a.go', '/home/runner/other/b.go', '/home/runner/other/c.go')
        body = self.upload(report, source_root=ROOT)
        self.assertEqual(set(self.findings()), {'a.go', '/home/runner/other/b.go', '/home/runner/other/c.go'})
        self.assertIn("source_root '/builds/grp/app': 2 absolute file paths outside it kept as reported",
                      body['diagnostics'])
        self.assertEqual(body['scan_status'], 'ok', 'a note, not a doubt about the run')
        self.assertTrue(body['close']['performed'])

    def test_invalid_values_are_a_422_naming_the_field(self):
        for value in ('builds/app', '/builds/../etc', '/builds/a\x01b', '/', 'C:\\', '/' + 'a' * 1024):
            for url in (URL, PREFLIGHT):
                with self.subTest(value=value, url=url):
                    resp = self.post(ABSOLUTE, url=url, source_root=value)
                    self.assertEqual(resp.status_code, 422, resp.get_json())
                    self.assertEqual(resp.get_json()['field'], 'source_root')
                    self.assertEqual(resp.get_json()['scan_status'], 'rejected')
        from models.native import NativeTestImport
        self.assertEqual(NativeTestImport.query.count(), 0)

    def test_signature_carries_the_root_only_when_sent(self):
        run = {'build_id': '101', 'commit_hash': 'a1b2c3d4'}
        first = self.upload(ABSOLUTE, source_root=ROOT, **run)
        digest = hashlib.sha256(ROOT.encode()).hexdigest()[:16]
        self.assertTrue(self.import_options(first['import_id']).endswith(f':root:{digest}'))
        self.assertLessEqual(len(self.import_options(first['import_id'])), 200)

        # Same file, same root (spelled with a trailing slash): a replay.
        replay = self.upload(ABSOLUTE, source_root=ROOT + '/', **run)
        self.assertTrue(replay['idempotent_replay'])
        self.assertEqual(replay['import_id'], first['import_id'])

        # Same file, another root, or none: a new operation, not a replay.
        other = self.upload(ABSOLUTE, source_root='/builds/grp', **run)
        self.assertFalse(other['idempotent_replay'])
        none = self.upload(ABSOLUTE, **run)
        self.assertFalse(none['idempotent_replay'])
        self.assertNotIn(':root:', self.import_options(none['import_id']))
        self.assertEqual(self.import_options(none['import_id']), 'opts::1:0:0:scope:inferred',
                         'without the field the signature is as it was')

    def test_relative_paths_keep_their_identity(self):
        before = self.upload(RELATIVE, build_id='1', commit_hash='a1b2c3d4')
        hashes = {path: f.hash_code for path, f in self.findings().items()}
        ids = {path: f.id for path, f in self.findings().items()}
        self.assertEqual(before['statistics']['new'], 2)

        # The same relative report with the field (a CIGEN script that strips AND sends it): nothing new, nothing closed.
        again = self.upload(RELATIVE, source_root=ROOT, build_id='2', commit_hash='b1b2c3d4')
        self.assertEqual((again['statistics']['new'], again['close']['closed']), (0, 0))
        self.assertIsNone(again['diagnostics'], 'relative paths are not "outside" the root')
        # The absolute report stripped by the server: the same findings again.
        server = self.upload(ABSOLUTE, source_root=ROOT, build_id='3', commit_hash='c1b2c3d4')
        self.assertEqual((server['statistics']['new'], server['close']['closed']), (0, 0))
        after = self.findings()
        self.assertEqual({path: f.hash_code for path, f in after.items()}, hashes)
        self.assertEqual({path: f.id for path, f in after.items()}, ids)

    def test_a_scanner_that_reads_no_source_paths_gets_a_warning(self):
        trivy = json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app', 'ArtifactType': 'filesystem',
                            'Results': []}).encode()
        body = self.upload(trivy, scan_type='Trivy Scan', scan_scope='vuln', source_root=ROOT)
        self.assertTrue(any(w.startswith('source_root has no effect on Trivy Scan') for w in body['warnings']),
                        body['warnings'])
        resp = self.post(None, url=PREFLIGHT, scan_type='Trivy Scan', scan_scope='vuln', source_root=ROOT)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertTrue(any(w.startswith('source_root has no effect') for w in resp.get_json()['warnings']))
        resp = self.post(None, url=PREFLIGHT, source_root=ROOT)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertFalse(any('source_root' in w for w in resp.get_json()['warnings']))


if __name__ == '__main__':
    unittest.main()
