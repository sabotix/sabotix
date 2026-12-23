"""ADV-20: the OSV advisory sync downloads every ecosystem the package identity (ADV-08) decides.

- One list (`services/advisory_ecosystems.OSV_ECOSYSTEMS`): the setting's default and choices, the sync's spelling and
  the feed producer's copy all agree, and the sync asks OSV for `crates.io`, `RubyGems` and `Packagist` by default.
- Migration 196 widens the stored setting only from the old default (as a set of canonical names), leaves every other
  value alone, and is safe to run again.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

KEY = 'VULN_INTEL_ADVISORY_ECOSYSTEMS'
MIGRATION = '196_widen_advisory_ecosystems_default'
EIGHT = 'npm,PyPI,Maven,NuGet,Go,crates.io,RubyGems,Packagist'


class OneListTestCase(unittest.TestCase):

    def test_the_list_covers_the_three_new_ecosystems(self):
        from services.advisory_ecosystems import OSV_ECOSYSTEMS
        self.assertEqual(OSV_ECOSYSTEMS, ('npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'RubyGems', 'Packagist'))

    def test_the_setting_default_and_choices_come_from_it(self):
        from services import setting_registry as registry
        from services.advisory_ecosystems import OSV_ECOSYSTEMS
        spec = registry.spec_for(KEY)
        self.assertEqual(spec.default, EIGHT)
        self.assertEqual(tuple(spec.choices), OSV_ECOSYSTEMS)
        self.assertEqual(registry.default_of(KEY), EIGHT)

    def test_every_name_in_the_list_is_canonical_for_the_package_identity(self):
        from services.advisory_ecosystems import OSV_ECOSYSTEMS, canonical_ecosystem
        for name in OSV_ECOSYSTEMS:
            self.assertEqual(canonical_ecosystem(name), name.lower())

    def test_osv_spelling_from_any_spelling(self):
        from services.advisory_ecosystems import osv_ecosystem_name
        cases = {'pypi': 'PyPI', 'PYPI': 'PyPI', 'pip': 'PyPI', 'packagist': 'Packagist', 'composer': 'Packagist',
                 'crates.io': 'crates.io', 'rust': 'crates.io', 'rubygems': 'RubyGems', ' nuget ': 'NuGet',
                 'GO': 'Go', 'npm': 'npm', 'maven': 'Maven', 'Hex': 'Hex'}
        for given, expected in cases.items():
            with self.subTest(given):
                self.assertEqual(osv_ecosystem_name(given), expected)

    def test_canonical_set_ignores_case_order_spaces_and_empty_entries(self):
        from services.advisory_ecosystems import PREVIOUS_DEFAULT_ECOSYSTEMS, canonical_set
        self.assertEqual(canonical_set('Go, NuGet,,maven ,PyPI,npm,'), PREVIOUS_DEFAULT_ECOSYSTEMS)
        self.assertEqual(canonical_set(None), frozenset())
        self.assertEqual(canonical_set(''), frozenset())


class SyncDownloadsTheNewEcosystemsTestCase(unittest.TestCase):

    def _run(self, **kwargs):
        from services import vuln_intel_service as vis
        urls = []

        def get(url, **_kw):
            urls.append(url)
            response = MagicMock(status_code=200, content=b'zip')
            return response

        with patch('requests.get', side_effect=get), \
                patch.object(vis, 'ingest_advisory_file', return_value={'processed': 1}):
            result = vis.fetch_and_ingest_advisories(MagicMock(), **kwargs)
        return urls, result

    def test_the_default_list_asks_for_all_eight_dumps(self):
        urls, result = self._run()
        base = 'https://osv-vulnerabilities.storage.googleapis.com'
        self.assertEqual(urls, [f'{base}/{name}/all.zip' for name in
                                ('npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'RubyGems', 'Packagist')])
        self.assertEqual(result['processed'], 8)

    def test_a_stored_lowercase_list_is_spelled_the_way_osv_does(self):
        class Settings:
            def get(self, key, default=None):
                return {KEY: 'packagist,rubygems,CRATES.IO,pypi'}.get(key)

            get_strict = get    # the feed question (INT-09 review F2) reads strictly; the stub has no feed settings
        urls, _ = self._run(settings_service=Settings())
        self.assertEqual([u.rsplit('/', 2)[1] for u in urls], ['Packagist', 'RubyGems', 'crates.io', 'PyPI'])


class Migration196TestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        # create_app ran every migration on the fresh schema; start from "196 not yet applied".
        from services.migration_service import _applied_migrations
        self.recorded_by_create_app = MIGRATION in _applied_migrations()
        self.fresh_value = self._value()
        self.db.session.execute(self.db.text("DELETE FROM migration_history WHERE name = :n"), {'n': MIGRATION})
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _store(self, value):
        from models.dashboard import SystemSetting
        row = self.db.session.get(SystemSetting, KEY)
        if value is None:
            if row is not None:
                self.db.session.delete(row)
        elif row is None:
            self.db.session.add(SystemSetting(key=KEY, value=value, is_secret=False))
        else:
            row.value = value
        self.db.session.commit()

    def _value(self):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, KEY)
        return None if row is None else row.value

    def _migrate(self):
        from services.migration_service import _migrate_196_widen_advisory_ecosystems_default
        _migrate_196_widen_advisory_ecosystems_default(self.app)

    def test_it_is_in_the_runner_list_once(self):
        from services.migration_service import known_migration_names
        self.assertEqual(known_migration_names().count(MIGRATION), 1)

    def test_a_fresh_schema_ends_on_the_new_default(self):
        # migration 100 seeded the old five, 196 widened them while create_app ran everything.
        self.assertTrue(self.recorded_by_create_app)
        self.assertEqual(self.fresh_value, EIGHT)

    def test_the_old_default_in_any_spelling_is_widened(self):
        for old in ('npm,pypi,maven,nuget,go', 'npm,PyPI,Maven,NuGet,Go', ' Go , NuGet,maven,PYPI,npm,', 'go,npm,nuget,pypi,maven'):
            with self.subTest(old):
                self._store(old)
                self._migrate()
                self.assertEqual(self._value(), EIGHT)

    def test_an_admins_own_list_is_left_alone(self):
        for own in ('npm,pypi', 'npm,pypi,maven,nuget,go,rubygems', 'npm,pypi,maven,nuget', 'maven',
                    'npm,pypi,maven,nuget,go,crates.io,rubygems,packagist,hex', EIGHT, ''):
            with self.subTest(own):
                self._store(own)
                with self.assertLogs('services.migration_service', level='INFO') as logs:
                    self._migrate()
                self.assertEqual(self._value(), own)
                self.assertTrue(any('196' in line and 'left alone' in line for line in logs.output))

    def test_a_missing_row_stays_missing(self):
        self._store(None)
        self._migrate()
        self.assertIsNone(self._value())

    def test_running_it_again_changes_nothing(self):
        self._store('npm,pypi,maven,nuget,go')
        self._migrate()
        self.assertEqual(self._value(), EIGHT)
        self._migrate()
        self.assertEqual(self._value(), EIGHT)
        # an admin narrows the list afterwards: a re-run does not touch it
        self._store('npm,PyPI')
        self._migrate()
        self.assertEqual(self._value(), 'npm,PyPI')

    def test_once_recorded_it_does_not_widen_a_list_narrowed_back_to_the_old_five(self):
        # The 2026-09-24 incident shape: the runner re-ran a migration that history already lists.
        from models import Migration
        self._store('npm,pypi,maven,nuget,go')
        self.db.session.add(Migration(name=MIGRATION))
        self.db.session.commit()
        self._migrate()
        self.assertEqual(self._value(), 'npm,pypi,maven,nuget,go')


if __name__ == '__main__':
    unittest.main()
