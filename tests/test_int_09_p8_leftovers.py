"""Review of INT-09 part 8 preparation (`cloud/int-09-p8-prep`, change `cloud/int-09-p3-p6..cloud/int-09-p8-prep`).

Each test in `LeftoverTextTest` fails on that branch today; they demonstrate F-01 to F-03 of SUMMARY.md (all Low, all
texts the removal left behind). `ControlsTest` passes today: it pins what the review checked and found sound.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
KEY = 'AI_REVIEW_ADVISORY_LOOKUP_ENABLED'


class AppTestBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import User, db
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='p8-admin', name='A', email='a@p8.test')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def page(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.data.decode()


class LeftoverTextTest(AppTestBase):

    def test_f01_the_ai_review_tab_does_not_send_people_to_a_lookup_that_is_gone(self):
        # routes/config.py SETTINGS_MOVED_NOTES: "... and the GitHub advisory lookup are on the Advisory tab."
        # The Advisory tab no longer has the lookup (its section "Advisory in AI review" was removed).
        html = self.page('/config/settings/ai-review')
        self.assertIn('data-moved-note="advisory"', html, 'control: the note itself is still drawn')
        found = re.search(r'(?is)[^<>]{0,60}GitHub advisory\s+lookup[^<>]{0,40}', html)
        self.assertIsNone(found, 'the AI review tab points to a lookup on the Advisory tab that is gone: '
                                 + (found.group(0).strip() if found else ''))

    def test_f02_the_data_sources_page_does_not_say_advisories_arrive_by_a_live_lookup(self):
        # templates/data_sources/index.html:96. An ecosystem outside the download list is shown with "loaded by hand
        # or by a live lookup". No live lookup exists after part 8, so only "by hand" is true for new rows.
        from models.native import NativeAdvisoryIntel
        self.app.config['SETTINGS_SERVICE'].set('VULN_INTEL_ADVISORY_ECOSYSTEMS', 'npm')    # RubyGems is then outside
        self.db.session.add(NativeAdvisoryIntel(
            advisory_id='GHSA-p8pr-2222-3333', cve='CVE-2026-9200', ecosystem='RubyGems', package_name='rack',
            source='osv', vulnerable_version_range='< 3', first_patched_version='3.0'))
        self.db.session.commit()
        html = self.page('/data-sources')
        self.assertIn('data-osv-ecosystem=', html, 'control: the ecosystem table is drawn')
        self.assertIn('Not in the download list', html, 'control: the not-configured ecosystem note is drawn')
        found = re.search(r'(?is)[^<>]{0,60}live lookup[^<>]{0,10}', html)
        self.assertIsNone(found, 'the page names a live lookup: ' + (found.group(0).strip() if found else ''))


class DiscouragedIsGoneTest(unittest.TestCase):
    """Organizer decision 2026-10-10: a mechanism nobody uses is removed."""

    def test_outbound_path_has_no_discouraged_field_and_the_page_no_branch(self):
        import dataclasses
        from services.outbound_registry import OutboundPath
        self.assertNotIn('discouraged', [f.name for f in dataclasses.fields(OutboundPath)])
        self.assertNotIn('discouraged', (ROOT / 'templates/config/connected_features.html').read_text('utf-8'))


class ControlsTest(AppTestBase):
    """What the review looked at and found sound. These pass today."""

    def test_control_a_stale_row_changes_no_page_and_the_old_form_key_is_ignored(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key=KEY, value='1'))
        self.db.session.commit()
        for path in ('/config/settings/advisory', '/config/settings/ai-review', '/config/connected-features',
                     '/data-sources', '/config/vuln-intel', '/config/audit'):
            with self.subTest(path=path):
                self.assertNotIn(KEY, self.page(path))
        from routes.config import _settings_form_owns
        self.assertFalse(_settings_form_owns(KEY), 'a stale tab that posts the key is ignored, not written')

    def test_control_a_registry_post_for_the_removed_section_is_refused(self):
        response = self.client.post('/config/settings/registry/save',
                                    data={'group': 'advisory|Advisory in AI review', KEY: '1'})
        self.assertEqual(response.status_code, 400)

    def test_control_local_evidence_is_what_it_was(self):
        # Golden values of the local-table branch, equal to what the base branch returned for the same rows
        # (compared by loading both versions of the module in a scratch run).
        from datetime import datetime
        from models.native import NativeAdvisoryIntel as Row
        from services.advisory_evidence_service import collect_advisory_evidence
        self.db.session.add_all([
            Row(advisory_id='GHSA-p8pr-2222-3333', cve='CVE-2026-9201', ecosystem='pypi', package_name='werkzeug',
                source='osv', vulnerable_version_range='< 3', first_patched_version='3.0',
                updated_at=datetime(2026, 10, 1))])
        self.db.session.commit()
        found = collect_advisory_evidence('CVE-2026-9201', 'pypi', 'werkzeug')
        self.assertEqual((found['source'], found['lookup_status'], found['package_match'], found['advisory_ids'],
                          found['fetched_at'][:10]),
                         ('local_advisory_database', 'found', True, ['GHSA-p8pr-2222-3333'], '2026-10-01'))
        mismatch = collect_advisory_evidence('CVE-2026-9201', 'pypi', 'flask')
        self.assertTrue(mismatch['machine_verified_package_mismatch'])
        missing = collect_advisory_evidence('CVE-2026-9202', 'pypi', 'werkzeug')
        self.assertEqual((missing['source'], missing['lookup_status'], missing['fetched_at']),
                         ('github_advisory_database', 'unavailable', None))

    def test_control_migration_224_runs_after_the_067_seed_and_is_idempotent(self):
        from models.dashboard import SystemSetting
        from services.migration_service import _migrate_224_drop_ai_review_advisory_lookup_setting as drop
        self.assertIsNone(self.db.session.get(SystemSetting, KEY), 'a migrated database holds no row')
        for _ in range(2):
            self.db.session.add(SystemSetting(key=KEY, value='0'))      # what a re-run of 067 would seed again
            self.db.session.commit()
            drop(self.app)
            self.db.session.expire_all()
            self.assertIsNone(self.db.session.get(SystemSetting, KEY))


class CatalogueTest(unittest.TestCase):

    def test_control_no_msgid_is_left_that_nothing_uses_and_none_is_missing(self):
        from babel.messages.extract import extract_from_dir
        from babel.messages.pofile import read_po
        keywords = {'_': None, 'gettext': None, 'ngettext': (1, 2), 'pgettext': ((1, 'c'), 2),
                    'lazy_gettext': None, 'lazy_pgettext': ((1, 'c'), 2), 'N_': None}
        method_map = [('**.py', 'python'), ('**/templates/**.html', 'jinja2'), ('**/templates/**.txt', 'jinja2')]
        extracted = set()
        old = os.getcwd()
        os.chdir(ROOT)
        try:
            from babel.messages.frontend import parse_mapping_cfg
            with open('babel.cfg') as cfg:
                method_map, options_map = parse_mapping_cfg(cfg)
            for folder in ('routes', 'services', 'utils', 'models', 'templates'):
                for _file, _line, message, _comments, context in extract_from_dir(
                        folder, method_map=method_map, options_map=options_map, keywords=keywords):
                    extracted.add((message if isinstance(message, str) else message[0], context))
            for message_id in ('app.py',):
                from babel.messages.extract import extract_from_file
                for _line, message, _comments, context in extract_from_file('python', message_id, keywords=keywords):
                    extracted.add((message if isinstance(message, str) else message[0], context))
        finally:
            os.chdir(old)
        with open(ROOT / 'translations/tr/LC_MESSAGES/messages.po', 'rb') as handle:
            catalogue = read_po(handle)
        kept = {(m.id if isinstance(m.id, str) else m.id[0], m.context) for m in catalogue if m.id}
        self.assertEqual(sorted(kept - extracted, key=repr)[:5], [], 'msgids no source uses')
        self.assertEqual(sorted(extracted - kept, key=repr)[:5], [], 'texts without an entry')


if __name__ == '__main__':
    unittest.main()
