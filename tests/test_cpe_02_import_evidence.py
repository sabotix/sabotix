"""CPE-02 part 3 — the import stores a finding's scanner evidence (`n_finding.scanner_evidence`, migration 191).

Plan: internal plan CPE-02, Parça 3. The real import path against PostgreSQL, with
synthetic Dependency-Check JSON reports.
"""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402
from tests import sql_counter

SCAN_TYPE = 'Dependency Check Scan'
PURL = 'pkg:maven/org.elasticsearch.client/elasticsearch-rest-client@8.18.8'
ES = 'cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*'


def _vuln(name='CVE-2026-94398', *, end='8.19.22', source='NVD'):
    return {'name': name, 'source': source, 'severity': 'MEDIUM', 'description': 'Synthetic.',
            'references': [], 'vulnerableSoftware': [
                {'software': {'id': ES, 'vulnerabilityIdMatched': 'true', 'versionStartIncluding': '8.12.0',
                              'versionEndExcluding': end}},
                {'software': {'id': ES, 'versionStartIncluding': '9.0.0', 'versionEndExcluding': '9.4.7'}}]}


def _dep(vulns, *, path='/app/lib/elasticsearch-rest-client-8.18.8.jar', sha1='0' * 40, hint=None):
    dep = {'fileName': os.path.basename(path), 'filePath': path, 'sha1': sha1,
           'packages': [{'id': PURL, 'confidence': 'HIGHEST'}],
           'vulnerabilityIds': [{'id': 'cpe:2.3:a:elastic:elasticsearch:8.18.8:*:*:*:*:*:*:*', 'confidence': 'HIGHEST'}],
           'vulnerabilities': vulns}
    if hint:
        dep['evidenceCollected'] = {'vendorEvidence': [{'type': 'vendor', 'confidence': 'HIGH', 'source': 'pom',
                                                         'name': 'url', 'value': hint}]}
    return dep


def _report(*deps):
    return io.BytesIO(json.dumps({'reportSchema': '1.1', 'scanInfo': {'engineVersion': '12.1.0'},
                                  'projectInfo': {'name': 'p'}, 'dependencies': list(deps)}).encode())


class ImportEvidenceTestCase(unittest.TestCase):
    """One schema for the class (a reset and the migrations take most of a minute); each test has its own Project."""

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
        from models.native import NativeProject
        self.db = db
        self.addCleanup(db.session.remove)
        self.project_name = f'cpe02-{self._testMethodName}'[:100]
        db.session.add(NativeProject(name=self.project_name, dedup_enabled=True))
        db.session.commit()
        self.build = 0

    def _import(self, *deps):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name=self.project_name, project_name='web', environment_name='dev',
                      scan_type=SCAN_TYPE, service='web', branch_tag='main', test_title='OWASP Dependency Check',
                      build_id=str(self.build))
        svc = ImportService(self.db.session)
        if self.build > 1:
            result = svc.reimport_scan(file_obj=_report(*deps), filename='dc.json', close_old_findings=True, **common)
        else:
            result = svc.import_scan(file_obj=_report(*deps), filename='dc.json', **common)
        self.db.session.commit()
        self.db.session.expire_all()
        return result

    def _mine(self, query):
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        return (query.join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                .filter(NativeProject.name == self.project_name))

    def _stored(self):
        from models.native import NativeFinding
        return dict(self._mine(self.db.session.query(NativeFinding.unique_id_from_tool,
                                                     NativeFinding.scanner_evidence)).all())

    def _only(self):
        stored = self._stored()
        self.assertEqual(len(stored), 1)
        return next(iter(stored.values()))

    def test_a_new_finding_gets_its_evidence_without_the_cve_level_part(self):
        self._import(_dep([_vuln()], hint='https://github.com/elastic/elasticsearch'))
        evidence = self._only()
        self.assertEqual((evidence['v'], evidence['vuln_source'], evidence['matched_known']), (1, 'NVD', True))
        self.assertEqual(evidence['matched'][0]['versionEndExcluding'], '8.19.22')
        self.assertEqual(evidence['repo_hints'], ['github.com/elastic/elasticsearch'])
        self.assertNotIn('cve_matches', evidence, 'the CVE-level entries never go on the finding')

    def test_a_reimport_with_evidence_replaces_it(self):
        self._import(_dep([_vuln()]))
        self._import(_dep([_vuln(end='8.19.23')]))
        self.assertEqual(self._only()['matched'][0]['versionEndExcluding'], '8.19.23')

    def test_a_report_without_evidence_keeps_the_stored_value(self):
        self._import(_dep([_vuln()]))
        before = self._only()
        with mock.patch('services.parsers.owasp_dep_check.finding_evidence', side_effect=RuntimeError('unreadable')):
            self._import(_dep([_vuln(end='8.19.23')]))
        self.assertEqual(self._only(), before)

    def test_two_files_of_one_finding_are_joined(self):
        self._import(_dep([_vuln()], path='/a/elasticsearch-rest-client-8.18.8.jar', sha1='1' * 40,
                          hint='https://github.com/elastic/elasticsearch'),
                     _dep([_vuln()], path='/b/elasticsearch-rest-client-8.18.8.jar', sha1='2' * 40,
                          hint='https://github.com/elastic/elasticsearch-java'))
        evidence = self._only()
        self.assertEqual(evidence['repo_hints'],
                         ['github.com/elastic/elasticsearch', 'github.com/elastic/elasticsearch-java'])
        self.assertEqual(evidence['file_digests_all'], [{'sha1': '1' * 40}, {'sha1': '2' * 40}])
        self.assertEqual(len(evidence['matched']), 1, 'the same flagged entry from both rows is one entry')

    def test_rows_that_disagree_on_the_source_leave_it_unknown(self):
        self._import(_dep([_vuln()], path='/a/elasticsearch-rest-client-8.18.8.jar'),
                     _dep([_vuln(source='OSSINDEX')], path='/b/elasticsearch-rest-client-8.18.8.jar'))
        self.assertIsNone(self._only()['vuln_source'])

    def test_evidence_alone_is_no_seen_updated_wave(self):
        from models.native import NativeFindingObservation
        self._import(_dep([_vuln()]))
        self._import(_dep([_vuln(end='8.19.23')]))
        from models.native import NativeFinding
        ids = [fid for (fid,) in self._mine(self.db.session.query(NativeFinding.id))]
        outcomes = [o.outcome for o in self.db.session.query(NativeFindingObservation)
                    .filter(NativeFindingObservation.finding_id.in_(ids)).order_by(NativeFindingObservation.id)]
        self.assertEqual(outcomes, ['new', 'seen_unchanged'])

    def test_an_unchanged_reimport_does_not_rewrite_the_column(self):
        self._import(_dep([_vuln()]))
        with sql_counter.statements(self.db.engine) as statements:
            self._import(_dep([_vuln()]))
        writes = [s for s in statements if s.lstrip().upper().startswith('UPDATE N_FINDING ')
                  and 'scanner_evidence' in s]
        self.assertEqual(writes, [])
        reads = [s for s in statements if 'n_finding.scanner_evidence' in s and s.lstrip().upper().startswith('SELECT')]
        self.assertEqual(len(reads), 1, 'one read of the stored values for the whole import')

    def test_list_queries_do_not_load_the_column(self):
        from sqlalchemy import inspect
        from models.native import NativeFinding
        self._import(_dep([_vuln()]))
        finding = self._mine(self.db.session.query(NativeFinding)).first()
        self.assertIn('scanner_evidence', inspect(finding).unloaded)
        self.assertEqual(finding.scanner_evidence['v'], 1, 'read on purpose, it loads')


class Migration191TestCase(unittest.TestCase):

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
        self.db = db
        self.addCleanup(db.session.remove)

    def _column(self):
        from sqlalchemy import text
        return self.db.session.execute(text(
            "SELECT data_type, is_nullable, column_default FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'n_finding' "
            "AND column_name = 'scanner_evidence'")).first()

    def _run_captured(self):
        from services.migration_service import _migrate_191_finding_scanner_evidence
        with sql_counter.statements(self.db.engine) as statements:
            _migrate_191_finding_scanner_evidence(self.app)
        return statements

    def test_it_adds_a_missing_column_and_leaves_a_present_one_without_taking_its_lock(self):
        from sqlalchemy import text
        from services.migration_service import run_migrations
        self.assertEqual(tuple(self._column()), ('jsonb', 'YES', None))
        self.db.session.execute(text('ALTER TABLE n_finding DROP COLUMN scanner_evidence'))
        self.db.session.commit()
        self.assertIsNone(self._column())

        added = self._run_captured()
        self.assertEqual(tuple(self._column()), ('jsonb', 'YES', None))
        self.assertTrue(any('lock_timeout' in s for s in added))
        self.assertTrue(any(s.startswith('ALTER TABLE n_finding') for s in added))

        again = self._run_captured()
        self.assertFalse(any('ALTER TABLE' in s or 'lock_timeout' in s for s in again), again)
        run_migrations(self.app)   # recorded once; the runner skips it
        self.assertEqual(tuple(self._column()), ('jsonb', 'YES', None))


class Migration191ListTestCase(unittest.TestCase):

    def test_it_is_in_the_runner_list_under_its_reserved_number(self):
        import inspect
        from services import migration_service as ms
        source = inspect.getsource(ms)
        self.assertEqual(source.count("('191_finding_scanner_evidence',"), 1)
        # 192-195 are the later parts' (192 is part 4's NVD store); 191 is registered before them.
        self.assertLess(source.index("('191_finding_scanner_evidence',"), source.index("('192_create_nvd_cve',"))


if __name__ == '__main__':
    unittest.main()
