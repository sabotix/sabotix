"""SET-02 group C: Scans / Import and stream identity, on Settings → Scans (admin)."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse, parse_page, to_page

ROOT = Path(__file__).resolve().parent.parent
GROUP_C = {'SCAN_IMPORT_MAX_BYTES', 'SCAN_IMPORT_MAX_FINDINGS', 'IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE',
           'IMPORT_V3_ARRIVAL_ORDERING', 'SCAN_STREAM_AUTO_ADOPT_ENABLED', 'SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP',
           'SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS', 'SCAN_STREAM_AUTO_CLOSE_ENABLED'}
GROUP = 'scans|Import and stream identity'
MB = 1024 * 1024


class GroupCRegistryTestCase(unittest.TestCase):

    def test_group_c_is_registered_whole_and_admin_only(self):
        specs = registry.specs_in(registry.SCANS_IMPORT_PAGE)
        self.assertEqual({s.key for s in specs}, GROUP_C)
        self.assertEqual({s.edit_role for s in specs}, {'admin'})

    def test_the_two_closing_flags_need_confirmation(self):
        confirmed = {s.key for s in registry.specs_in(registry.SCANS_IMPORT_PAGE) if s.confirm}
        self.assertEqual(confirmed, {'IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE', 'SCAN_STREAM_AUTO_CLOSE_ENABLED'})
        for key in confirmed:
            self.assertTrue(registry.spec_for(key).warning)

    def test_bytes_are_shown_and_entered_in_mb(self):
        spec = registry.spec_for('SCAN_IMPORT_MAX_BYTES')
        self.assertEqual(to_page(spec, str(256 * MB)), '256')
        self.assertEqual(to_page(spec, str(MB + 1)), '1.00')
        self.assertEqual(parse_page(spec, '128'), 128 * MB)
        for bad in ('0', '1025', '1.5', 'x'):
            with self.subTest(bad), self.assertRaises(SettingValueError) as caught:
                parse_page(spec, bad)
        self.assertIn('MB', str(caught.exception))

    def test_float_bounds(self):
        spec = registry.spec_for('SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP')
        self.assertEqual(parse(spec, '0.75'), 0.75)
        for bad in ('0.05', '1.5', 'nan', 'x'):
            with self.subTest(bad), self.assertRaises(SettingValueError):
                parse(spec, bad)

    def test_readers_take_their_defaults_from_the_registry(self):
        from services import import_service, scan_stream_service
        self.assertEqual(import_service.DEFAULT_SCAN_IMPORT_MAX_BYTES, registry.default_of('SCAN_IMPORT_MAX_BYTES'))
        self.assertEqual(import_service.DEFAULT_SCAN_IMPORT_MAX_FINDINGS,
                         registry.default_of('SCAN_IMPORT_MAX_FINDINGS'))
        self.assertEqual(scan_stream_service.DEFAULT_AUTO_ADOPT_MIN_OVERLAP,
                         registry.default_of('SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP'))
        self.assertEqual(scan_stream_service.DEFAULT_AUTO_ADOPT_MIN_ROUNDS,
                         registry.default_of('SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS'))
        for path, literal in (('services/import_service.py', "'SCAN_IMPORT_MAX_FINDINGS', '50000'"),
                              ('app.py', "'SCAN_STREAM_AUTO_CLOSE_ENABLED'), True"),
                              ('app.py', "'SCAN_STREAM_AUTO_ADOPT_ENABLED'), True")):
            self.assertNotIn(literal, (ROOT / path).read_text(), path)

    def test_the_migration_seeds_write_the_registry_defaults(self):
        source = (ROOT / 'services/migration_service.py').read_text()
        self.assertIn("('SCAN_IMPORT_MAX_FINDINGS', '50000',", source)
        self.assertIn("('SCAN_IMPORT_MAX_BYTES', str(256 * 1024 * 1024),", source)
        self.assertEqual(registry.default_of('SCAN_IMPORT_MAX_FINDINGS'), 50000)
        self.assertEqual(registry.default_of('SCAN_IMPORT_MAX_BYTES'), 256 * 1024 * 1024)


class GroupCSaveTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='c-admin', name='A', email='a@c.test'); self.admin.role = 'admin'
        self.sec = User(id='c-sec', name='S', email='s@c.test'); self.sec.role = 'sec_admin'
        db.session.add_all([self.admin, self.sec]); db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id); sess['_fresh'] = True

    def _form(self, **changes):
        data = {'group': GROUP}
        for spec in registry.specs_in(registry.SCANS_IMPORT_PAGE):
            value = to_page(spec, registry.current(spec)[0])
            data[spec.key] = value
            data[f'original__{spec.key}'] = value
        data.update(changes)
        return data

    def _save(self, user=None, **changes):
        self._login(user or self.admin)
        return self.client.post('/config/settings/registry/save', data=self._form(**changes))

    def _row(self, key):
        from models.dashboard import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    def _page(self, user=None, category='scans'):
        self._login(user or self.admin)
        resp = self.client.get(f'/config/settings/{category}')
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode()

    def test_the_section_is_on_the_scans_tab_only(self):
        html = self._page()
        self.assertIn(f'data-registry-group="{GROUP}"', html)
        self.assertIn('data-setting="SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP"', html)
        self.assertNotIn('data-registry-group', self._page(category='application'))

    def test_the_seeded_limits_show_their_source_and_mb(self):
        html = self._page()
        block = html[html.index('data-setting="SCAN_IMPORT_MAX_BYTES"'):][:4000]
        self.assertIn('value="256"', block)
        self.assertIn('>MB<', block)
        expected = 'database' if self._row('SCAN_IMPORT_MAX_BYTES') is not None else 'default'
        self.assertIn(f'data-source="{expected}"', block)

    def test_a_limit_is_saved_in_bytes(self):
        self._save(SCAN_IMPORT_MAX_BYTES='128')
        self.assertEqual(self._row('SCAN_IMPORT_MAX_BYTES'), str(128 * MB))
        self.assertIn('value="128"', self._page())

    def test_an_out_of_range_limit_is_refused_with_its_unit(self):
        before = self._row('SCAN_IMPORT_MAX_BYTES')
        self._save(SCAN_IMPORT_MAX_BYTES='5000', SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS='5')
        self.assertEqual(self._row('SCAN_IMPORT_MAX_BYTES'), before)
        self.assertEqual(self._row('SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS'), '5')
        self.assertIn('Enter 1 to 1024 MB.', self._page())

    def test_the_overlap_is_a_float(self):
        self._save(SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP='0.8')
        self.assertEqual(self._row('SCAN_STREAM_AUTO_ADOPT_MIN_OVERLAP'), '0.8')

    def test_closing_flags_need_the_confirmation_step(self):
        self._save(SCAN_STREAM_AUTO_CLOSE_ENABLED='false')
        self.assertIsNone(self._row('SCAN_STREAM_AUTO_CLOSE_ENABLED'))
        self.assertIn('data-confirmation="SCAN_STREAM_AUTO_CLOSE_ENABLED"', self._page())
        self._save(IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE='false',
                   confirm__IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE='yes')
        self.assertEqual(self._row('IMPORT_REQUIRE_RUN_ORDERING_FOR_CLOSE'), 'false')
        from services.import_service import ImportService
        self.assertFalse(ImportService._strict_run_ordering_required())   # read on the next use

    def test_a_security_admin_sees_it_but_cannot_save(self):
        self._save(self.sec, SCAN_IMPORT_MAX_FINDINGS='900')
        self.assertNotEqual(self._row('SCAN_IMPORT_MAX_FINDINGS'), '900')
        self.assertRegex(self._page(self.sec), r'id="reg-SCAN_IMPORT_MAX_FINDINGS"[^>]*disabled')

    def test_the_old_settings_form_cannot_write_them(self):
        self._login(self.admin)
        self.client.post('/config/settings/update', data={'SCAN_STREAM_AUTO_CLOSE_ENABLED': 'false',
                                                          'active_category': 'scans'})
        self.assertIsNone(self._row('SCAN_STREAM_AUTO_CLOSE_ENABLED'))


if __name__ == '__main__':
    unittest.main()
