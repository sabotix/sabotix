"""PARSE-02 — the eight new keys are registered, catalogued, hashed and classified.

Keys are DefectDojo's exact `scan_type` names (checked against DefectDojo's
parsers, 2026-09-29), so a pipeline that uploads to DefectDojo uploads here
unchanged, and production's same-named `n_scan_tool` rows (DefectDojo
leftovers) get the parser without a new scan_tool_id.
"""
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures', 'parsers')

#: key -> (parser class name, catalog category)
NEW_KEYS = {
    'Anchore Grype': ('GrypeParser', 'sca'),
    'NPM Audit v7+ Scan': ('NpmAuditParser', 'sca'),
    'pip-audit Scan': ('PipAuditParser', 'sca'),
    'GitLab SAST Report': ('GitLabSecurityReportParser', 'sast'),
    'GitLab Dependency Scanning Report': ('GitLabSecurityReportParser', 'sca'),
    'GitLab Container Scan': ('GitLabSecurityReportParser', 'sca'),
    'GitLab Secret Detection Report': ('GitLabSecurityReportParser', 'secret'),
    'GitLab DAST Report': ('GitLabSecurityReportParser', 'dast'),
}


def _raw(key, name='findings.json'):
    with open(os.path.join(FIXTURES, key, name), 'rb') as fh:
        return fh.read()


class RegistrationTest(unittest.TestCase):
    """No database needed."""

    def test_every_key_has_its_parser(self):
        from services.parsers import _predefined_parsers
        parsers = _predefined_parsers()
        for key, (cls_name, _category) in NEW_KEYS.items():
            with self.subTest(key=key):
                self.assertEqual(type(parsers[key]).__name__, cls_name)

    def test_every_key_is_a_catalog_default_with_its_category(self):
        from services.scanner_catalog_service import DEFAULT_SCANNERS
        rows = {name: (parser_key, category, aliases, drivers)
                for name, parser_key, category, aliases, drivers in DEFAULT_SCANNERS}
        for key, (_cls, category) in NEW_KEYS.items():
            with self.subTest(key=key):
                self.assertEqual(rows[key], (key, category, (), ()))

    def test_every_key_has_hash_fields(self):
        from services.dedup_service import DedupService
        for key in NEW_KEYS:
            with self.subTest(key=key):
                self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE.get(key), ['unique_id_from_tool'])

    def test_new_names_do_not_collide_with_any_existing_spelling(self):
        from services.scanner_catalog_service import DEFAULT_SCANNERS, normalize_scanner_name
        spellings = [normalize_scanner_name(n) for row in DEFAULT_SCANNERS for n in (row[0], *row[3])]
        self.assertEqual(len(spellings), len(set(spellings)))

    def test_classification_follows_the_report(self):
        """The finding's class (package / os / sast / secret / dast) comes from the
        scan tool name and the finding itself; each key must land where it belongs."""
        from services.findings_service import FindingsService
        from services.parsers import _predefined_parsers
        classify = FindingsService._determine_auto_classification_values
        parsers = _predefined_parsers()
        expected = {
            'NPM Audit v7+ Scan': {'package'},
            'pip-audit Scan': {'package'},
            'GitLab SAST Report': {'sast'},
            'GitLab Dependency Scanning Report': {'package'},
            'GitLab Container Scan': {'os'},
            'GitLab Secret Detection Report': {'secret'},
            'GitLab DAST Report': {'dast'},
        }
        for key, classes in expected.items():
            with self.subTest(key=key):
                findings = parsers[key].parse(io.BytesIO(_raw(key)), 'report.json')
                got = {classify(test_type=key, description=f.description, file_path=f.file_path,
                                component_name=f.component_name, tags=f.tags) for f in findings}
                self.assertEqual(got, classes)

        grype = parsers['Anchore Grype'].parse(io.BytesIO(_raw('Anchore Grype')), 'grype.json')
        by_pkg = {f.component_name: classify(test_type='Anchore Grype', description=f.description,
                                             file_path=f.file_path, component_name=f.component_name,
                                             tags=f.tags) for f in grype}
        self.assertEqual(by_pkg['log4j-core'], 'package')
        self.assertEqual(by_pkg['lodash'], 'package')
        self.assertEqual(by_pkg['libc6'], 'os')

    def test_sca_and_os_findings_never_derive_an_owasp_tag(self):
        """OWASP-06's central guard must see these as package/os findings."""
        from services.import_service import _cwe_may_imply_owasp
        from services.parsers import _predefined_parsers
        parsers = _predefined_parsers()
        for key in ('Anchore Grype', 'NPM Audit v7+ Scan', 'pip-audit Scan',
                    'GitLab Dependency Scanning Report', 'GitLab Container Scan'):
            for f in parsers[key].parse(io.BytesIO(_raw(key)), 'report.json'):
                with self.subTest(key=key, uid=f.unique_id_from_tool):
                    f.cwe = '79'   # as if a later parser change wrote one
                    self.assertFalse(_cwe_may_imply_owasp(f, key))


from tests import pg_support  # noqa: E402


class CatalogAndImportTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        from services import scanner_catalog_service as catalog
        self.catalog = catalog

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _tool(self, name):
        from models.native import NativeScanTool
        return self.db.session.query(NativeScanTool).filter_by(name=name).one()

    def test_production_leftover_rows_get_the_parser_and_keep_their_ids(self):
        """Production's n_scan_tool has DefectDojo-named rows without a parser
        ("Anchore Grype", ...). ensure_defaults configures them in place."""
        from models.native import NativeScanTool
        leftovers = {name: NativeScanTool(name=name) for name in ('Anchore Grype', 'GitLab SAST Report')}
        self.db.session.add_all(leftovers.values())
        self.db.session.commit()
        ids = {name: row.id for name, row in leftovers.items()}

        self.catalog.ensure_defaults(self.db.session)
        self.db.session.commit()
        for name, row_id in ids.items():
            tool = self._tool(name)
            self.assertEqual(tool.id, row_id)
            self.assertEqual(tool.parser_key, name)
            self.assertTrue(tool.import_enabled)

    def test_every_new_key_is_importable_and_can_close(self):
        importable = {t.name: t for t in self.catalog.importable(self.db.session)}
        for key, (_cls, category) in NEW_KEYS.items():
            with self.subTest(key=key):
                self.assertEqual(importable[key].category, category)
                self.assertEqual(self.catalog.closing_capability(importable[key]), self.catalog.CLOSES)
                self.assertEqual(self.catalog.resolve_scanner(self.db.session, key.lower()).name, key)

    # -- one real stream -----------------------------------------------------

    def _run(self, payload, build, reimport=False, scan_type='GitLab Dependency Scanning Report'):
        """One CI run; `build` orders same-day runs, as a pipeline id would."""
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        call = svc.reimport_scan if reimport else svc.import_scan
        return call(product_name='parse02-demo', project_name='parse02-demo', environment_name='Default',
                    scan_type=scan_type, file_obj=io.BytesIO(payload), filename='gl-report.json',
                    service='api', test_title='Dependency Scanning', build_id=str(build),
                    close_old_findings=True)

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def test_reimport_matches_every_finding_and_closes_only_the_gone_one(self):
        import json
        first = _raw('GitLab Dependency Scanning Report')
        self._run(first, build=101)
        findings = self._findings()
        self.assertEqual(len(findings), 4)
        ids = {f.unique_id_from_tool: f.id for f in findings}

        self._run(first, build=102, reimport=True)
        again = self._findings()
        self.assertEqual({f.unique_id_from_tool: f.id for f in again}, ids, 'a repeat is the same four rows')
        self.assertTrue(all(f.active for f in again))

        data = json.loads(first)
        gone = data['vulnerabilities'].pop(1)          # the GHSA-only lodash advisory
        self._run(json.dumps(data).encode(), build=103, reimport=True)
        after = {f.unique_id_from_tool: f for f in self._findings()}
        self.assertEqual(set(after), set(ids))
        closed = [uid for uid, f in after.items() if not f.active]
        self.assertEqual(len(closed), 1)
        self.assertIn(gone['identifiers'][0]['value'], closed[0])
        self.assertTrue(after[closed[0]].mitigated)


if __name__ == '__main__':
    unittest.main()
