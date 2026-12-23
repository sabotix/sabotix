"""INT-09 part 8 (prepared): the AI review's live GitHub Advisory lookup is gone.

Until now `collect_advisory_evidence` could fall back to one `GET api.github.com/advisories` per CVE when the local
table lacked it (AIR-01 K4 kept it, off by default, "removed when the offline advisory feed brings them"; part 1 had
already closed it while the intel feed is on). This file pins what removing it leaves: the evidence is the local
`n_advisory_intel` table and nothing else, no code path can send the request, and the switch, its Connected features
row, its Data sources row and its stored setting row are gone.
"""
import ast
import os
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
KEY = 'AI_REVIEW_ADVISORY_LOOKUP_ENABLED'


def _source_files():
    for folder in ('services', 'routes', 'utils', 'models', 'templates'):
        for path in (ROOT / folder).rglob('*'):
            if path.is_file() and path.suffix in ('.py', '.html', '.js'):
                yield path
    yield ROOT / 'app.py'


class NoCodePathTestCase(unittest.TestCase):
    """Reads the source; no database."""

    def test_nothing_in_the_application_names_the_advisory_endpoint(self):
        # Migration 067's description of the seeded setting is history and stays; nothing else may name the endpoint.
        needle = re.compile(r'api\.github\.com/advisories|github_advisories|_fetch_github_advisories|'
                            r'github_lookup_enabled|allow_network')
        found = [str(path.relative_to(ROOT)) for path in _source_files()
                 if path.name != 'migration_service.py' and needle.search(path.read_text('utf-8'))]
        self.assertEqual(found, [])

    def test_the_setting_is_named_only_by_the_migrations_that_seed_and_delete_it(self):
        named = [str(path.relative_to(ROOT)) for path in _source_files() if KEY in path.read_text('utf-8')]
        self.assertEqual(named, ['services/migration_service.py'])

    def test_the_evidence_service_imports_no_way_out(self):
        tree = ast.parse((ROOT / 'services/advisory_evidence_service.py').read_text('utf-8'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name.split('.')[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0])
        self.assertFalse(imported & {'requests', 'urllib', 'urllib3', 'http', 'httpx', 'socket', 'aiohttp'}, imported)

    def test_the_collector_takes_no_network_arguments(self):
        import inspect
        from services.advisory_evidence_service import collect_advisory_evidence
        self.assertEqual(list(inspect.signature(collect_advisory_evidence).parameters),
                         ['cve', 'ecosystem', 'package_name', 'advisory_id'])

    def test_the_setting_the_row_and_the_source_are_gone(self):
        from services.data_sources_service import SOURCES, STATIC_SOURCES
        from services.outbound_registry import BY_KEY, PATHS
        from services.setting_registry import SETTINGS, TAKEN_OVER_FROM_OLD_FORMS
        self.assertNotIn(KEY, SETTINGS)
        self.assertNotIn(KEY, TAKEN_OVER_FROM_OLD_FORMS)
        self.assertNotIn('github_advisories', BY_KEY)
        self.assertFalse([p.key for p in PATHS if KEY in p.enables or KEY in p.switches])
        self.assertNotIn('github_advisories', {s.key for s in SOURCES + STATIC_SOURCES})
        self.assertFalse([s for s in SETTINGS.values() if s.group == ('advisory', 'Advisory in AI review')])


class NoRequestTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db
        self.settings = self.app.config['SETTINGS_SERVICE']

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _row(self, cve, package, advisory_id):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id=advisory_id, cve=cve, ecosystem='pypi', package_name=package, source='osv',
            vulnerable_version_range='< 3', first_patched_version='3.0'))
        self.db.session.commit()

    def _no_way_out(self):
        """Every way a request leaves this process: requests, urllib, http.client and a raw socket."""
        boom = AssertionError('a network call was made')
        return (patch('requests.sessions.Session.request', side_effect=boom),
                patch('urllib.request.urlopen', side_effect=boom),
                patch('http.client.HTTPConnection.request', side_effect=boom),
                patch('http.client.HTTPSConnection.request', side_effect=boom),
                patch('socket.create_connection', side_effect=boom))

    def _blocked(self):
        from contextlib import ExitStack
        stack = ExitStack()
        mocks = [stack.enter_context(p) for p in self._no_way_out()]
        self.addCleanup(stack.close)
        return mocks

    def test_every_kind_of_lookup_answers_from_the_local_table_alone(self):
        from services.advisory_evidence_service import collect_advisory_evidence
        self._row('CVE-2026-9100', 'werkzeug', 'GHSA-p8pr-2222-3333')
        mocks = self._blocked()
        for testing in (True, False):       # the old fetch skipped itself under TESTING; nothing may depend on that
            self.app.config['TESTING'] = testing
            with self.subTest(testing=testing):
                found = collect_advisory_evidence('CVE-2026-9100', 'pypi', 'werkzeug')
                mismatch = collect_advisory_evidence('CVE-2026-9100', 'pypi', 'flask')
                by_ghsa = collect_advisory_evidence(None, 'pypi', 'werkzeug', advisory_id='GHSA-p8pr-2222-3333')
                missing = collect_advisory_evidence('CVE-2026-9101', 'pypi', 'werkzeug')
                thin = collect_advisory_evidence('CVE-2026-9101', 'pypi', '')
                os_package = collect_advisory_evidence('CVE-2026-9101', 'debian:12', 'libssl3')
        self.assertEqual((found['lookup_status'], found['source'], found['package_match']),
                         ('found', 'local_advisory_database', True))
        self.assertTrue(mismatch['machine_verified_package_mismatch'])
        self.assertEqual(by_ghsa['lookup_status'], 'found')
        self.assertEqual((missing['lookup_status'], missing['fetched_at'], missing['package_match']),
                         ('unavailable', None, None))
        self.assertEqual(thin['lookup_status'], 'insufficient_identity')
        self.assertEqual(os_package['lookup_status'], 'no_advisory_source')
        for mock in mocks:
            mock.assert_not_called()

    def test_the_stored_switch_of_an_install_that_has_not_migrated_yet_changes_nothing(self):
        from services.advisory_evidence_service import collect_advisory_evidence
        self.settings.set(KEY, '1')
        self.settings.set('INTEL_FEED_ENABLED', 'false')
        mocks = self._blocked()
        evidence = collect_advisory_evidence('CVE-2026-9102', 'pypi', 'werkzeug')
        self.assertEqual(evidence['lookup_status'], 'unavailable')
        for mock in mocks:
            mock.assert_not_called()

    def test_the_ai_review_evidence_step_sends_nothing_and_reads_the_local_table(self):
        from services import ai_review_service
        self._row('CVE-2026-9103', 'werkzeug', 'GHSA-p8pr-2222-4444')
        mocks = self._blocked()
        with patch('services.no_fix_auto_ra_service.resolve_ecosystem_and_package',
                   return_value=('pypi', 'werkzeug', None)):
            for cve, expected in (('CVE-2026-9103', 'found'), ('CVE-2026-9104', 'unavailable')):
                finding = SimpleNamespace(id=1, cve=cve, component_name='werkzeug', component_version='2.0',
                                          tags=[], file_path='requirements.txt')
                with self.subTest(cve=cve):
                    evidence = ai_review_service._dependency_identity_and_evidence(finding)
                    self.assertEqual(evidence['lookup_status'], expected)
        for mock in mocks:
            mock.assert_not_called()


class MigrationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import SystemSetting, db
        self.db, self.SystemSetting = db, SystemSetting

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_it_is_registered_once_after_222(self):
        from services import migration_service
        source = (ROOT / 'services/migration_service.py').read_text('utf-8')
        self.assertEqual(source.count("'224_drop_ai_review_advisory_lookup_setting'"), 1)
        self.assertLess(source.index("'222_scan_report_format_and_pruned_at',"),
                        source.index("'224_drop_ai_review_advisory_lookup_setting'"))
        self.assertTrue(callable(migration_service._migrate_224_drop_ai_review_advisory_lookup_setting))

    def test_a_migrated_database_holds_no_row_for_the_key(self):
        self.assertIsNone(self.db.session.get(self.SystemSetting, KEY))

    def test_it_deletes_only_that_row_and_can_run_again(self):
        from services.migration_service import _migrate_224_drop_ai_review_advisory_lookup_setting as migrate
        self.db.session.add_all([
            self.SystemSetting(key=KEY, value='1', description='an operator switched the lookup on'),
            self.SystemSetting(key='P8_NEIGHBOUR', value='kept', description='probe')])
        self.db.session.commit()
        for _ in range(2):
            migrate(self.app)
            self.db.session.expire_all()
            self.assertIsNone(self.db.session.get(self.SystemSetting, KEY))
            self.assertEqual(self.db.session.get(self.SystemSetting, 'P8_NEIGHBOUR').value, 'kept')


if __name__ == '__main__':
    unittest.main()
