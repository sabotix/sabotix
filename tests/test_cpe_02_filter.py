"""CPE-02 part 8 — the workbench filter `cpe_result=`.

Plan: internal plan CPE-02, §4 ("Workbench"). The filter is read by
`routes.dashboard.read_finding_filters`, the one reader, so /findings, /triage, /my-queue and the bulk action's
"select all matching" see one set. A value that is no result is a 400, never a dropped filter.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import RESULTS, CpeUiCase  # noqa: E402


class PureTestCase(unittest.TestCase):

    def test_the_reader_and_the_service_know_the_same_results(self):
        from routes.dashboard import CPE_RESULT_FILTERS
        from services.cpe_check_service import RESULTS as SERVICE_RESULTS
        self.assertEqual(set(CPE_RESULT_FILTERS), set(SERVICE_RESULTS))
        self.assertEqual(set(RESULTS), set(SERVICE_RESULTS))


class _FilterCase(CpeUiCase):
    """One open finding per result, one without a result, one Trivy finding and one closed refuted finding."""

    def setUp(self):
        super().setUp()
        self.ids = {}
        for index, result in enumerate(RESULTS):
            self.ids[result] = self.finding(f'CVE-2026-8{index:04d}', result=result).id
        self.ids['none'] = self.finding('CVE-2026-89998', result=None).id
        self.ids['trivy'] = self.finding('CVE-2026-89997', result=None, tags=('trivy', 'sca')).id
        self.ids['closed'] = self.finding('CVE-2026-89996', open_=False).id

    def listed(self, **filters):
        from services.findings_service import FindingsService
        rows, total = FindingsService(self.db.session).get_all_findings(page=1, per_page=100, return_total=True,
                                                                       product_id=self.project_id, **filters)
        ids = {row['id'] if isinstance(row, dict) else row.id for row in rows}
        self.assertEqual(total, len(ids))
        return ids

    def reader(self, query):
        from urllib.parse import parse_qsl
        from werkzeug.datastructures import MultiDict
        from models import User
        from routes.dashboard import read_finding_filters
        with self.app.test_request_context('/'):
            return read_finding_filters(MultiDict(parse_qsl(query)), self.db.session.get(User, 'cpe8-admin'))


class QueryTestCase(_FilterCase):

    def test_each_value_lists_its_open_rows(self):
        for result in RESULTS:
            with self.subTest(result=result):
                self.assertEqual(self.listed(cpe_result=result, active_only=True), {self.ids[result]})

    def test_a_closed_finding_is_listed_only_when_closed_ones_are_asked_for(self):
        self.assertEqual(self.listed(cpe_result='refuted', active_only=False), {self.ids['refuted'], self.ids['closed']})

    def test_no_filter_lists_everything_and_a_value_that_is_no_result_lists_nothing(self):
        everything = self.listed(active_only=True)
        self.assertTrue({self.ids['none'], self.ids['trivy']} <= everything)
        self.assertEqual(self.listed(cpe_result='nonsense', active_only=True), set())

    def test_it_composes_with_another_filter(self):
        from models.native import NativeFinding
        self.db.session.query(NativeFinding).filter_by(id=self.ids['refuted']).update({'severity': 'Low'})
        self.db.session.commit()
        self.assertEqual(self.listed(cpe_result='refuted', severity='Low', active_only=True), {self.ids['refuted']})
        self.assertEqual(self.listed(cpe_result='refuted', severity='High', active_only=True), set())
        self.assertEqual(self.listed(cpe_result='refuted', advisory_verdict='no_local_advisory', active_only=True),
                         {self.ids['refuted']})


class ReaderTestCase(_FilterCase):

    def test_the_reader_takes_every_value_and_ignores_case_and_spaces(self):
        for result in RESULTS:
            with self.subTest(result=result):
                self.assertEqual(self.reader(f'cpe_result={result}')['cpe_result'], result)
        self.assertEqual(self.reader('cpe_result=%20Likely_Refuted%20')['cpe_result'], 'likely_refuted')
        self.assertIsNone(self.reader('')['cpe_result'])
        self.assertIsNone(self.reader('cpe_result=')['cpe_result'])

    def test_a_value_that_is_no_result_is_a_400_not_a_dropped_filter(self):
        from werkzeug.exceptions import BadRequest
        for value in ('refuted_by_code', 'all', 'null', 'drop table'):
            with self.subTest(value=value):
                with self.assertRaises(BadRequest):
                    self.reader('cpe_result=' + value.replace(' ', '+'))

    def test_the_reader_output_lists_what_the_list_lists(self):
        kwargs = self.reader(f'cpe_result=blind&product_id={self.project_id}')
        self.assertEqual(self.listed(**{k: v for k, v in kwargs.items() if k != 'product_id'}), {self.ids['blind']})


class BulkTestCase(_FilterCase):

    def test_select_all_matching_acts_on_the_set_the_list_shows(self):
        response = self.login('cpe8-admin').post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
            'filter_qs': f'cpe_result=suspect&product_id={self.project_id}', 'note': 'cpe8', 'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303))
        from models.native import NativeFinding
        self.db.session.expire_all()
        marked = {f.id for f in self.db.session.query(NativeFinding).filter_by(false_p=True).all()}
        self.assertEqual(marked, {self.ids['suspect'], self.ids['closed']})   # closed was false_p already

    def test_a_bad_value_in_select_all_matching_acts_on_nothing(self):
        response = self.login('cpe8-admin').post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1',
            'filter_qs': 'cpe_result=everything', 'note': 'cpe8', 'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303, 400))
        from models.native import NativeFinding
        self.db.session.expire_all()
        self.assertEqual({f.id for f in self.db.session.query(NativeFinding).filter_by(false_p=True).all()},
                         {self.ids['closed']})


class PageTestCase(_FilterCase):

    def get(self, path, locale='en'):
        response = self.login('cpe8-admin', locale).get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)

    @staticmethod
    def select(html):
        form = re.search(r'<form[^>]*id="workbenchFilterForm".*?</form>', html, re.S).group(0)
        found = re.search(r'<select name="cpe_result".*?</select>', form, re.S)
        return found.group(0) if found else None

    def test_the_three_tabs_draw_the_same_select_and_keep_the_value(self):
        for path in ('/findings', '/triage', '/my-queue'):
            with self.subTest(path=path):
                select = self.select(self.get(f'{path}?cpe_result=likely_refuted'))
                self.assertIsNotNone(select)
                self.assertRegex(select, r'<option value="likely_refuted"\s+selected>')
                labels = re.findall(r'<option value="([^"]*)"[^>]*>\s*([^<]*?)\s*</option>', select)
                self.assertEqual(labels, [('', 'Any'), ('refuted', 'Refuted'),
                                          ('likely_refuted', 'Likely a different product'), ('suspect', 'Suspect'),
                                          ('supported', 'Confirmed at package level'),
                                          ('unknown', 'No evidence either way'), ('blind', 'Cannot check')])

    def test_the_select_is_drawn_while_the_check_is_on_or_a_link_carries_the_value(self):
        self.assertIsNotNone(self.select(self.get('/findings')))
        self.settings.set('CPE_CHECK_ENABLED', 'false')
        self.assertIsNone(self.select(self.get('/findings')))
        self.assertIsNotNone(self.select(self.get('/findings?cpe_result=refuted')))

    def test_the_list_shows_the_filtered_rows_and_a_chip(self):
        html = self.get(f'/findings?cpe_result=blind&product_id={self.project_id}')
        self.assertIn('CPE check: Cannot check', html)
        self.assertIn('CVE-2026-80005', html)
        for cve in ('CVE-2026-80000', 'CVE-2026-89998'):
            self.assertNotIn(cve, html)
        remove = re.search(r'<a href="(\?[^"]*)"[^>]*aria-label="Remove CPE check[^"]*"', html)
        self.assertIsNotNone(remove)
        self.assertNotIn('cpe_result', remove.group(1))

    def test_the_chip_and_the_select_render_in_turkish(self):
        html = self.get(f'/findings?cpe_result=refuted&product_id={self.project_id}', 'tr')
        self.assertNotIn('CPE check: Refuted', html)
        self.assertNotIn('>Likely a different product<', self.select(html))

    def test_a_bad_value_is_a_400(self):
        self.login('cpe8-admin')
        for path in ('/findings', '/triage', '/my-queue'):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(f'{path}?cpe_result=bogus').status_code, 400)


if __name__ == '__main__':
    unittest.main()
