"""IAV-01 — scanner catalog: defaults, spelling-insensitive resolution, SARIF drivers, admin routes."""
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

DEFAULT_NAMES = {
    'Trivy Scan', 'Dependency Check Scan', 'Fortify Scan', 'Semgrep', 'Snyk Scan', 'ZAP Scan',
    'CycloneDX SBOM', 'OSV Scan', 'Gitleaks Scan', 'Trufflehog Scan',
    # PARSE-01
    'Semgrep JSON Report', 'Bandit Scan', 'Gosec Scanner', 'SonarQube Scan',
    # PARSE-02
    'Anchore Grype', 'NPM Audit v7+ Scan', 'pip-audit Scan', 'GitLab SAST Report',
    'GitLab Dependency Scanning Report', 'GitLab Container Scan', 'GitLab Secret Detection Report',
    'GitLab DAST Report',
    # PARSE-03
    'Checkov Scan', 'KICS Scan', 'Nuclei Scan', 'Burp Scan', 'Tenable Scan', 'OpenVAS Parser',
    # PARSE-13
    'Snyk Code Scan',
}


def _sarif(*drivers):
    return json.dumps({
        'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': d}}, 'results': []} for d in drivers],
    }).encode()


class ScannerCatalogTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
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

    def _rerun_defaults(self):
        from services.migration_service import _migrate_131_add_scanner_catalog
        self.db.session.commit()
        _migrate_131_add_scanner_catalog(self.app)
        self.catalog.ensure_defaults(self.db.session)
        self.db.session.commit()
        self.db.session.expire_all()

    # -- defaults ------------------------------------------------------------

    def test_migration_writes_no_rows_so_fixtures_can_create_them(self):
        from models.native import NativeScanTool
        self.assertEqual(self.db.session.query(NativeScanTool).count(), 0)
        self.db.session.add(NativeScanTool(name='Trivy Scan'))  # what ~100 fixtures do
        self.db.session.commit()

    def test_defaults_are_written_on_first_use(self):
        catalog_names = {t.name for t in self.catalog.importable(self.db.session)}
        self.assertEqual(catalog_names, DEFAULT_NAMES)
        for name in DEFAULT_NAMES:
            self.assertTrue(self._tool(name).is_default, name)
        self.assertEqual(self.catalog.ensure_defaults(self.db.session), 0)

    def test_existing_row_is_configured_in_place_and_keeps_its_id(self):
        from models.native import NativeScanTool
        legacy = NativeScanTool(name='Trivy Scan')  # production's row, or a fixture's
        self.db.session.add(legacy)
        self.db.session.commit()
        self._rerun_defaults()
        tool = self._tool('Trivy Scan')
        self.assertEqual(tool.id, legacy.id)
        self.assertEqual(tool.parser_key, 'Trivy Scan')
        self.assertTrue(tool.import_enabled)

    def test_rerun_keeps_an_admin_decision(self):
        self.catalog.ensure_defaults(self.db.session)
        zap = self._tool('ZAP Scan')
        self.assertEqual(self.catalog.set_enabled(self.db.session, zap, False), [])
        fortify = self._tool('Fortify Scan')
        self.assertEqual(self.catalog.update_entry(
            self.db.session, fortify, category='sast', aliases=['Fortify'], sarif_drivers=[]), [])
        self._rerun_defaults()
        self.assertFalse(self._tool('ZAP Scan').import_enabled)
        self.assertEqual(self._tool('Fortify Scan').aliases, ['Fortify'])

    def test_unconfigured_rows_stay_out_of_the_catalog(self):
        from models.native import NativeScanTool
        # A DefectDojo leftover with no parser behind it. (This was "Nuclei Scan"
        # until PARSE-03 made Nuclei a built-in default.)
        self.db.session.add(NativeScanTool(name='Wapiti Scan'))
        self.db.session.commit()
        self.assertNotIn('Wapiti Scan', {t.name for t in self.catalog.list_catalog(self.db.session)})
        with self.assertRaises(self.catalog.UnknownScanner):
            self.catalog.resolve_scanner(self.db.session, 'Wapiti Scan')

    # -- resolution --------------------------------------------------------

    def test_spelling_variants_resolve_to_the_canonical_row(self):
        self.catalog.ensure_defaults(self.db.session)
        trivy = self._tool('Trivy Scan')
        for raw in ('Trivy Scan', 'TrivyScan', 'trivy-scan', 'TRIVY_SCAN', ' trivy scan '):
            self.assertEqual(self.catalog.resolve_scanner(self.db.session, raw).id, trivy.id, raw)
        fortify = self._tool('Fortify Scan')
        for raw in ('Fortify', 'fortify (fpr)'):
            self.assertEqual(self.catalog.resolve_scanner(self.db.session, raw).id, fortify.id, raw)
        self.assertEqual(self.catalog.resolve_scanner(self.db.session, 'semgrep-sarif').name, 'Semgrep')

    def test_unknown_scanner_suggests_the_closest_name(self):
        with self.assertRaises(self.catalog.UnknownScanner) as ctx:
            self.catalog.resolve_scanner(self.db.session, 'Trivy Scn')
        self.assertIn('Trivy Scan', ctx.exception.suggestions)
        self.assertIn('Trivy Scan', str(ctx.exception))
        self.assertIn('Settings › Parsers', str(ctx.exception))

    def test_alias_with_its_own_history_is_refused(self):
        from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest
        legacy = NativeScanTool(name='Fortify')  # a v2 pipeline that uploaded as "Fortify"
        project = NativeProject(name='alias-demo')
        self.db.session.add_all([legacy, project])
        self.db.session.flush()
        env = NativeEnvironment(product_id=project.id, name='Tag Release')
        self.db.session.add(env)
        self.db.session.flush()
        self.db.session.add(NativeTest(environment_id=env.id, scan_tool_id=legacy.id,
                                       title='Fortify Container Scan', service='svc'))
        self.db.session.commit()
        with self.assertRaises(self.catalog.AliasHasOwnHistory) as ctx:
            self.catalog.resolve_scanner(self.db.session, 'Fortify')
        self.assertIn('Fortify Scan', str(ctx.exception))
        # The canonical name is unaffected, and so is an alias with no history.
        self.assertEqual(self.catalog.resolve_scanner(self.db.session, 'Fortify Scan').name, 'Fortify Scan')
        self.assertEqual(self.catalog.resolve_scanner(self.db.session, 'Fortify (FPR)').name, 'Fortify Scan')

    def test_disabled_scanner_is_not_resolvable(self):
        self.catalog.ensure_defaults(self.db.session)
        self.catalog.set_enabled(self.db.session, self._tool('Snyk Scan'), False)
        with self.assertRaises(self.catalog.UnknownScanner):
            self.catalog.resolve_scanner(self.db.session, 'Snyk Scan')

    # -- SARIF -------------------------------------------------------------

    def test_driver_names_reads_every_run(self):
        from services.parsers.sarif import SARIFParser
        stream = io.BytesIO(_sarif('Semgrep OSS', 'CodeQL'))
        stream.seek(3)
        self.assertEqual(SARIFParser.driver_names(stream), ['Semgrep OSS', 'CodeQL'])
        self.assertEqual(stream.tell(), 3)
        self.assertEqual(SARIFParser.driver_names(io.BytesIO(b'not json')), [])

    def test_sarif_driver_resolution(self):
        self.catalog.ensure_defaults(self.db.session)
        semgrep = self._tool('Semgrep')
        self.assertEqual(self.catalog.resolve_sarif_scanner(self.db.session, ['Semgrep OSS']).id, semgrep.id)
        self.assertEqual(self.catalog.resolve_sarif_scanner(self.db.session, ['semgrep', 'Semgrep']).id, semgrep.id)
        with self.assertRaises(self.catalog.UnregisteredSarifDriver) as ctx:
            self.catalog.resolve_sarif_scanner(self.db.session, ['CodeQL'])
        self.assertIn('CodeQL', str(ctx.exception))
        with self.assertRaises(self.catalog.UnregisteredSarifDriver):
            self.catalog.resolve_sarif_scanner(self.db.session, [])

        codeql, errors = self.catalog.create_entry(
            self.db.session, name='CodeQL', parser_key='SARIF', category='sast', sarif_drivers=['CodeQL'])
        self.assertEqual(errors, [])
        self.assertEqual(self.catalog.resolve_sarif_scanner(self.db.session, ['CodeQL']).id, codeql.id)
        with self.assertRaises(self.catalog.MixedSarifDrivers):
            self.catalog.resolve_sarif_scanner(self.db.session, ['Semgrep OSS', 'CodeQL'])

    def test_longest_declared_driver_wins(self):
        pro, errors = self.catalog.create_entry(
            self.db.session, name='Semgrep Pro', parser_key='SARIF', category='sast',
            sarif_drivers=['Semgrep Pro'])
        self.assertEqual(errors, [])
        self.assertEqual(self.catalog.resolve_sarif_scanner(self.db.session, ['Semgrep Pro Engine']).id, pro.id)
        self.assertEqual(self.catalog.resolve_sarif_scanner(self.db.session, ['Semgrep OSS']).name, 'Semgrep')

    def test_sarif_parser_keys_match_the_parser_registry(self):
        from services.parsers import _predefined_parsers
        from services.parsers.sarif import SARIFParser
        for key, parser in _predefined_parsers().items():
            self.assertEqual(isinstance(parser, SARIFParser), key in self.catalog.SARIF_PARSER_KEYS, key)

    # -- validation and creation -------------------------------------------

    def test_validation_rejects_ambiguous_entries(self):
        self.catalog.ensure_defaults(self.db.session)
        v = self.catalog.validate_entry
        s = self.db.session
        self.assertTrue(any('already used' in e for e in v(s, name='Trivy_Scan', parser_key='Trivy Scan')))
        self.assertTrue(any('reserved' in e for e in v(s, name='SARIF', parser_key='SARIF', sarif_drivers=['x'])))
        self.assertTrue(any('driver name' in e for e in v(s, name='CodeQL', parser_key='SARIF')))
        self.assertTrue(any('only to scanners that use a SARIF' in e
                            for e in v(s, name='X Scan', parser_key='Trivy Scan', sarif_drivers=['x'])))
        self.assertTrue(any('already mapped' in e
                            for e in v(s, name='Other', parser_key='SARIF', sarif_drivers=['Semgrep'])))
        self.assertTrue(any('exactly one parser' in e for e in v(s, name='X')))
        self.assertTrue(any('Unknown built-in parser' in e for e in v(s, name='X', parser_key='Nope')))
        self.assertTrue(any('Category' in e for e in v(s, name='X', parser_key='ZAP Scan', category='web')))
        self.assertEqual(v(s, name='CodeQL', parser_key='SARIF', category='sast', sarif_drivers=['CodeQL']), [])

    def test_create_configures_a_row_v2_already_created(self):
        from models.native import NativeScanTool
        legacy = NativeScanTool(name='CodeQL')  # what a v2 SARIF upload leaves behind
        self.db.session.add(legacy)
        self.db.session.commit()
        tool, errors = self.catalog.create_entry(
            self.db.session, name='codeql', parser_key='SARIF', sarif_drivers=['CodeQL'])
        self.assertEqual(errors, [])
        self.assertEqual(tool.id, legacy.id)
        self.assertEqual(tool.name, 'CodeQL')

    def test_default_keeps_its_parser_on_update(self):
        self.catalog.ensure_defaults(self.db.session)
        trivy = self._tool('Trivy Scan')
        self.assertEqual(self.catalog.update_entry(
            self.db.session, trivy, category='sca', aliases=[], sarif_drivers=[], parser_key='SARIF'), [])
        self.assertEqual(trivy.parser_key, 'Trivy Scan')

    def test_closing_capability(self):
        self.catalog.ensure_defaults(self.db.session)
        cap = self.catalog.closing_capability
        self.assertEqual(cap(self._tool('Trivy Scan')), self.catalog.CLOSES)
        self.assertEqual(cap(self._tool('Gitleaks Scan')), self.catalog.CLOSES_UNLESS_EMPTY)
        self.assertEqual(cap(self._tool('Trufflehog Scan')), self.catalog.NEVER_CLOSES)
        custom = self._custom_scanner()
        self.assertEqual(cap(custom), self.catalog.NEVER_CLOSES)

    def _custom_scanner(self):
        from models.native import NativeParserDefinition
        definition = NativeParserDefinition(name='Acme JSON', file_format='json', findings_path='$.items',
                                            field_mappings={'title': 'name'}, is_active=True)
        self.db.session.add(definition)
        self.db.session.flush()
        tool, errors = self.catalog.create_entry(
            self.db.session, name='Acme', parser_definition_id=definition.id, category='sast')
        self.assertEqual(errors, [])
        self.db.session.commit()
        return tool

    def test_removed_custom_parser_makes_the_scanner_unavailable(self):
        tool = self._custom_scanner()
        tool.parser_definition.is_active = False
        self.db.session.commit()
        with self.assertRaises(self.catalog.ScannerUnavailable):
            self.catalog.resolve_scanner(self.db.session, 'Acme')

    # -- v2 is unchanged -----------------------------------------------------

    def test_v2_import_still_creates_an_unconfigured_row(self):
        from services.import_service import ImportService
        ImportService(self.db.session).import_scan(
            product_name='catalog-demo', project_name='Tag Release', environment_name='Default',
            scan_type='SARIF', file_obj=io.BytesIO(_sarif('CodeQL')), filename='codeql.sarif',
            tags=None, branch_tag=None, commit_hash=None, build_id=None, service='svc',
            test_title='CodeQL Scan', close_old_findings=False)
        tool = self._tool('CodeQL')
        self.assertFalse(tool.import_enabled)
        self.assertIsNone(tool.parser_key)

    # -- admin routes --------------------------------------------------------

    def _user(self, uid, role):
        from models import User
        user = User(id=uid, name=uid, email=f'{uid}@test.com')
        user.role = role
        self.db.session.add(user)
        self.db.session.commit()
        return user

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _audit_actions(self):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return [a.action for a in self.db.session.query(AuditLog).order_by(AuditLog.id).all()]

    def test_catalog_mutations_roll_back_when_the_audit_insert_fails(self):
        from sqlalchemy import event
        from models.dashboard import AuditLog
        from models.native import NativeScanTool
        self._login_as(self._user('atomic-sec', 'sec_admin'))
        tool, errors = self.catalog.create_entry(self.db.session, name='Atomic CodeQL', parser_key='SARIF',
                                                  category='sast', sarif_drivers=['Atomic CodeQL'])
        self.assertEqual(errors, [])
        self.db.session.commit()
        tool_id = tool.id

        def reject_audit(_mapper, _connection, row):
            if row.action.startswith('scanner_catalog_'):
                raise RuntimeError('audit insert refused')

        cases = [('/config/parsers/scanners', {'name': 'Unaudited scanner', 'parser': 'builtin:SARIF',
                                                    'sarif_drivers': 'Unaudited driver'}),
                 (f'/config/parsers/scanners/{tool_id}', {'parser': 'builtin:SARIF', 'category': 'dast',
                                                            'sarif_drivers': 'Atomic CodeQL'}),
                 (f'/config/parsers/scanners/{tool_id}/enabled', {'enabled': 'false'})]
        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            for url, data in cases:
                with self.subTest(url=url):
                    with self.assertRaisesRegex(RuntimeError, 'audit insert refused'):
                        self.client.post(url, data=data)
                    self.db.session.expire_all()
                    self.assertIsNone(self.db.session.query(NativeScanTool).filter_by(name='Unaudited scanner').first())
                    stored = self.db.session.get(NativeScanTool, tool_id)
                    self.assertEqual(stored.category, 'sast')
                    self.assertTrue(stored.import_enabled)
                    self.assertEqual(self.db.session.query(AuditLog).filter(
                        AuditLog.action.like('scanner_catalog_%')).count(), 0)
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)

    def test_plain_user_cannot_see_or_change_the_catalog(self):
        self._login_as(self._user('plain', 'user'))
        self.assertEqual(self.client.get('/config/parsers').status_code, 302)
        resp = self.client.post('/config/parsers/scanners', data={'name': 'X', 'parser': 'builtin:ZAP Scan'})
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn('X', {t.name for t in self.catalog.list_catalog(self.db.session)})

    def test_sec_admin_manages_the_catalog(self):
        self._login_as(self._user('sec', 'sec_admin'))
        page = self.client.get('/config/parsers')
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn('Scanner catalog', body)
        self.assertIn('Trivy Scan', body)
        self.assertIn('Never closes findings', body)  # Trufflehog

        resp = self.client.post('/config/parsers/scanners', data={
            'name': 'CodeQL', 'parser': 'builtin:SARIF', 'category': 'sast',
            'aliases': 'GitHub CodeQL', 'sarif_drivers': 'CodeQL'})
        self.assertEqual(resp.status_code, 302)
        codeql = self._tool('CodeQL')
        self.assertTrue(codeql.import_enabled)
        self.assertEqual(codeql.aliases, ['GitHub CodeQL'])

        resp = self.client.post('/config/parsers/scanners', data={'name': 'trivy scan', 'parser': 'builtin:Trivy Scan'})
        self.assertEqual(resp.status_code, 302)
        from models.native import NativeScanTool
        self.assertEqual(self.db.session.query(NativeScanTool).filter(
            NativeScanTool.name.ilike('trivy scan')).count(), 1)

        resp = self.client.post(f'/config/parsers/scanners/{codeql.id}/enabled', data={'enabled': 'false'})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertFalse(self._tool('CodeQL').import_enabled)

        resp = self.client.post(f'/config/parsers/scanners/{codeql.id}', data={
            'parser': 'builtin:SARIF', 'category': 'sast', 'aliases': '', 'sarif_drivers': 'CodeQL, codeql-cli'})
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self._tool('CodeQL').sarif_drivers, ['CodeQL', 'codeql-cli'])

        actions = self._audit_actions()
        for expected in ('scanner_catalog_create', 'scanner_catalog_disable', 'scanner_catalog_update'):
            self.assertIn(expected, actions)

    def test_custom_parser_in_use_cannot_be_deleted(self):
        tool = self._custom_scanner()
        self._login_as(self._user('sec2', 'sec_admin'))
        resp = self.client.post(f'/config/parsers/{tool.parser_definition_id}/delete')
        self.assertEqual(resp.status_code, 302)
        self.db.session.expire_all()
        self.assertTrue(self._tool('Acme').parser_definition.is_active)


if __name__ == '__main__':
    unittest.main()
