"""ADV-23b: the findings-list filter "Distribution fix status" (`vendor_status=`).

Plan: internal plan ADV-23 (open question 3). The filter reads the stored
`n_finding.vendor_fix_status` in groups: will_not_fix, fix_deferred, end_of_life, not_affected, affected (with
under_investigation), fixed and not_stated (NULL, empty or `unknown`). It goes through
`routes.dashboard.read_finding_filters`, so the list, the three workbench tabs and the bulk action see one set.
"""
import os
import re
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402

#: title -> stored status, one finding each. `lib-null` is a library: it has no status at all.
STATUSES = {
    'wnf': 'will_not_fix', 'deferred': 'fix_deferred', 'eol': 'end_of_life', 'na': 'not_affected',
    'affected': 'affected', 'investigating': 'under_investigation', 'fixed': 'fixed',
    'unknown': 'unknown', 'lib-null': None, 'empty': '',
}
EXPECTED = {
    'will_not_fix': {'wnf'}, 'fix_deferred': {'deferred'}, 'end_of_life': {'eol'}, 'not_affected': {'na'},
    'affected': {'affected', 'investigating'}, 'fixed': {'fixed'},
    'not_stated': {'unknown', 'lib-null', 'empty'},
}


class PureTestCase(unittest.TestCase):

    def test_every_stored_word_is_in_exactly_one_group(self):
        from services.os_identity import VENDOR_FIX_STATUSES, VENDOR_STATUS_GROUPS
        words = [word for group in VENDOR_STATUS_GROUPS.values() for word in group]
        self.assertEqual(sorted(words), sorted(VENDOR_FIX_STATUSES))

    def test_the_reader_and_the_service_list_the_same_groups(self):
        from routes.dashboard import VENDOR_STATUS_FILTERS
        from services.os_identity import VENDOR_STATUS_GROUPS
        self.assertEqual(set(VENDOR_STATUS_FILTERS), set(VENDOR_STATUS_GROUPS))
        self.assertEqual(set(EXPECTED), set(VENDOR_STATUS_GROUPS))


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import User, db
        from models.native import (NativeAppUser, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                   NativeScanTool, NativeTest)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.client = self.app.test_client()
        self.admin = db.session.get(User, 'adv23b-admin')
        if self.admin is None:
            self.admin = User(id='adv23b-admin', name='Admin', email='adv23b-admin@example.com')
            self.admin.role = 'admin'
            db.session.add(self.admin)
            db.session.add(NativeAppUser(email='adv23b-admin@example.com', first_name='Admin', last_name='',
                                         username='adv23b-admin'))
        product = NativeProduct(name=f'adv23b-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv23b-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        self.project_id = project.id
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'trivy-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        test = NativeTest(title='Trivy Scan', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        self.ids = {}
        for title, status in STATUSES.items():
            finding = NativeFinding(title=title, severity='High', active=True, false_p=False, duplicate=False,
                                    out_of_scope=False, risk_accepted=False, test_id=test.id, date=date.today(),
                                    cve='CVE-2026-23001', component_name=title, vendor_fix_status=status)
            db.session.add(finding)
            db.session.flush()
            self.ids[title] = finding.id
        db.session.commit()

    def tearDown(self):
        from sqlalchemy import text
        self.db.session.rollback()
        # The bulk action leaves notes and false-positive rows pointing at the findings: truncate with them.
        self.db.session.execute(text('TRUNCATE n_finding CASCADE'))
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    def _titles(self, **filters):
        from services.findings_service import FindingsService
        rows, total = FindingsService(self.db.session).get_all_findings(
            page=1, per_page=100, product_id=self.project_id, **filters)
        titles = {(row['title'] if isinstance(row, dict) else row.title) for row in rows}
        self.assertEqual(total, len(titles))
        return titles

    def _reader(self, query):
        from urllib.parse import parse_qsl
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        with self.app.test_request_context('/'):
            return read_finding_filters(MultiDict(parse_qsl(query)), self.admin)

    def _login(self, locale='en'):
        from flask_babel import refresh
        from models import User
        user = self.db.session.get(User, self.admin.id)
        user.locale = locale
        self.db.session.commit()
        # One app context spans the test: Flask-Babel's locale sits on `g` from the first request.
        refresh()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True


class FilterQueryTestCase(_Case):

    def test_each_value_lists_the_right_rows(self):
        for value, titles in EXPECTED.items():
            with self.subTest(value=value):
                self.assertEqual(self._titles(vendor_status=value), titles)

    def test_the_groups_do_not_overlap_and_cover_every_row(self):
        seen = [t for value in EXPECTED for t in self._titles(vendor_status=value)]
        self.assertEqual(sorted(seen), sorted(STATUSES))
        self.assertEqual(self._titles(), set(STATUSES))

    def test_not_stated_covers_null_empty_and_unknown(self):
        self.assertEqual(self._titles(vendor_status='not_stated'), {'lib-null', 'empty', 'unknown'})

    def test_no_filter_lists_everything_and_an_unknown_group_lists_nothing(self):
        self.assertEqual(self._titles(vendor_status=None), set(STATUSES))
        self.assertEqual(self._titles(vendor_status='nonsense'), set())

    def test_it_composes_with_another_filter(self):
        from models.native import NativeFinding
        self.db.session.query(NativeFinding).filter_by(id=self.ids['investigating']).update({'severity': 'Low'})
        self.db.session.commit()
        self.assertEqual(self._titles(vendor_status='affected', severity='Low'), {'investigating'})
        self.assertEqual(self._titles(vendor_status='affected', severity='High'), {'affected'})


class ReaderTestCase(_Case):

    def test_the_reader_takes_every_value_and_ignores_case(self):
        for value in EXPECTED:
            with self.subTest(value=value):
                self.assertEqual(self._reader(f'vendor_status={value}')['vendor_status'], value)
        self.assertEqual(self._reader('vendor_status=%20Will_Not_Fix%20')['vendor_status'], 'will_not_fix')
        self.assertIsNone(self._reader('')['vendor_status'])
        self.assertIsNone(self._reader('vendor_status=')['vendor_status'])

    def test_a_value_that_is_no_group_is_a_400_not_a_dropped_filter(self):
        from werkzeug.exceptions import BadRequest
        for value in ('under_investigation', 'unknown', 'drop table', 'all'):
            with self.subTest(value=value):
                with self.assertRaises(BadRequest):
                    self._reader('vendor_status=' + value.replace(' ', '+'))

    def test_the_reader_output_lists_what_the_page_lists(self):
        for value, titles in EXPECTED.items():
            with self.subTest(value=value):
                kwargs = self._reader(f'vendor_status={value}&product_id={self.project_id}')
                self.assertEqual(self._titles(**{k: v for k, v in kwargs.items() if k != 'product_id'}), titles)


class BulkActionTestCase(_Case):

    def test_the_bulk_set_is_the_set_the_list_shows(self):
        from models.native import NativeFinding
        for value, titles in EXPECTED.items():
            with self.subTest(value=value):
                self.db.session.query(NativeFinding).update({'false_p': False, 'active': True})
                self.db.session.commit()
                self._login()
                response = self.client.post('/projects/bulk', data={
                    'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
                    'filter_qs': f'vendor_status={value}&product_id={self.project_id}',
                    'note': 'adv23b', 'return_url': '/findings'}, follow_redirects=False)
                self.assertIn(response.status_code, (302, 303))
                self.db.session.expire_all()
                marked = {f.title for f in self.db.session.query(NativeFinding).filter_by(false_p=True).all()}
                self.assertEqual(marked, titles)
                self.assertEqual(marked, self._titles(vendor_status=value, false_p=True, active_only=False))


class PageTestCase(_Case):

    def _page(self, path, locale='en'):
        self._login(locale)
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, (path, locale))
        return response.get_data(as_text=True)

    @staticmethod
    def _select(html):
        form = re.search(r'<form[^>]*id="workbenchFilterForm".*?</form>', html, re.S)
        select = re.search(r'<select name="vendor_status".*?</select>', form.group(0), re.S)
        return select.group(0)

    def test_the_select_lists_the_groups_in_plain_words(self):
        select = self._select(self._page(f'/findings?product_id={self.project_id}'))
        labels = re.findall(r'<option value="([^"]*)"[^>]*>\s*([^<]*?)\s*</option>', select)
        self.assertEqual(labels, [
            ('', 'Any'), ('will_not_fix', 'Will not fix'), ('fix_deferred', 'Fix deferred'),
            ('end_of_life', 'End of life'), ('not_affected', 'Not affected'),
            ('affected', 'Affected / no fix yet'), ('fixed', 'Fixed'), ('not_stated', 'Not stated')])
        self.assertNotIn('selected', select)

    def test_the_chip_renders_in_english(self):
        html = self._page(f'/findings?vendor_status=affected&product_id={self.project_id}')
        self.assertIn('Distribution fix status: Affected / no fix yet', html)
        self.assertRegex(self._select(html), r'<option value="affected"\s+selected>')
        # The chip's remove link drops its own key and keeps the others.
        remove = re.search(r'<a href="(\?[^"]*)"[^>]*aria-label="Remove Distribution fix status[^"]*"', html)
        self.assertIsNotNone(remove)
        self.assertNotIn('vendor_status', remove.group(1))
        self.assertIn(f'product_id={self.project_id}', remove.group(1))

    def test_the_chip_renders_in_turkish(self):
        html = self._page(f'/findings?vendor_status=will_not_fix&product_id={self.project_id}', 'tr')
        self.assertIn('Dağıtımın düzeltme durumu: Düzeltilmeyecek', html)
        self.assertNotIn('Distribution fix status', html)
        self.assertNotIn('Will not fix', html)
        select = self._select(html)
        for text in ('Düzeltme ertelendi', 'Destek sonu', 'Etkilenmiyor', 'Etkileniyor / henüz düzeltme yok',
                     'Düzeltildi', 'Belirtilmemiş'):
            with self.subTest(text=text):
                self.assertIn(text, select)

    def test_the_fixed_label_is_not_the_metrics_one(self):
        html = self._page(f'/findings?vendor_status=fixed&product_id={self.project_id}', 'tr')
        self.assertIn('Dağıtımın düzeltme durumu: Düzeltildi', html)

    def test_the_three_tabs_keep_the_select_and_the_value(self):
        for path in ('/findings', '/triage', '/my-queue'):
            with self.subTest(path=path):
                html = self._page(f'{path}?vendor_status=not_stated')
                self.assertRegex(self._select(html), r'<option value="not_stated"\s+selected>')

    def test_the_list_shows_the_filtered_rows(self):
        html = self._page(f'/findings?vendor_status=end_of_life&product_id={self.project_id}')
        self.assertIn('eol', html)
        for title in ('wnf', 'deferred', 'lib-null'):
            self.assertNotIn(f'>{title}<', html)

    def test_a_bad_value_is_a_400(self):
        self._login()
        self.assertEqual(self.client.get('/findings?vendor_status=bogus').status_code, 400)


if __name__ == '__main__':
    unittest.main()
