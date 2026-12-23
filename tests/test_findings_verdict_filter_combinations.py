"""The three filters that read `n_finding_advisory_verdict` must compose in one query.

`advisory_verdict=` joins the verdict table; `advisory_content=` (ADV-13) and `cpe_result=` (CPE-02 part 8) read it in
an EXISTS. An EXISTS over the same, unaliased table is auto-correlated to the join and SQLAlchemy raises "returned no
FROM clauses due to auto-correlation". These tests combine every pair and the triple, on the service, on the three
workbench tabs and on the bulk action's "select all matching" (which reads the same filters), against PostgreSQL.
"""
import itertools
import os
import re
import sys
from urllib.parse import parse_qsl

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_cpe_02_finding_card import CpeUiCase  # noqa: E402


class VerdictFilterCombinationsTestCase(CpeUiCase):
    """Five findings, each with a verdict, a content result and a CPE result of its own.

        name   verdict            content       cpe         other
        a      mismatch           absent        refuted
        b      mismatch           carries_code  suspect
        c      no_local_advisory  absent        refuted
        d      mismatch           absent        (none)
        e      mismatch           absent        refuted     false positive, dismissed by the content automation
    """

    def setUp(self):
        super().setUp()
        from models.native import NativeFindingAdvisoryVerdict
        spec = {
            'a': dict(verdict='mismatch', content='absent', cpe='refuted'),
            'b': dict(verdict='mismatch', content='carries_code', cpe='suspect'),
            'c': dict(verdict='no_local_advisory', content='absent', cpe='refuted'),
            'd': dict(verdict='mismatch', content='absent', cpe=None),
            'e': dict(verdict='mismatch', content='absent', cpe='refuted', closed=True),
        }
        self.ids = {}
        for index, (name, row) in enumerate(spec.items()):
            finding = self.finding(f'CVE-2026-7{index:04d}', result=row['cpe'], verdict=row['verdict'],
                                   open_=not row.get('closed'))
            self.ids[name] = finding.id
            # pypi: the bulk false-positive action refuses a mismatch verdict of any other ecosystem (ADV-04).
            update = {'content_result': row['content'], 'ecosystem': 'pypi'}
            if row.get('closed'):
                update['auto_action'] = 'dismissed_fp'
            self.db.session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=finding.id).update(update)
        self.db.session.commit()

    def listed(self, **filters):
        from services.findings_service import FindingsService
        filters.setdefault('active_only', True)
        rows, total = FindingsService(self.db.session).get_all_findings(page=1, per_page=100, return_total=True,
                                                                       product_id=self.project_id, **filters)
        ids = {row['id'] if isinstance(row, dict) else row.id for row in rows}
        self.assertEqual(total, len(ids))
        return ids

    def named(self, *names):
        return {self.ids[name] for name in names}

    # -- the service ---------------------------------------------------------------------------------------------
    def test_verdict_with_content(self):
        self.assertEqual(self.listed(advisory_verdict='mismatch', advisory_content='absent'), self.named('a', 'd'))
        self.assertEqual(self.listed(advisory_verdict='mismatch', advisory_content='carries_code'), self.named('b'))
        self.assertEqual(self.listed(advisory_verdict='no_local_advisory', advisory_content='absent'), self.named('c'))
        self.assertEqual(self.listed(advisory_verdict='no_local_advisory', advisory_content='carries_code'), set())

    def test_verdict_with_the_dismissed_content_view(self):
        self.assertEqual(self.listed(advisory_verdict='mismatch', advisory_content='auto_dismissed', active_only=False,
                                     false_p=True), self.named('e'))

    def test_verdict_with_cpe(self):
        self.assertEqual(self.listed(advisory_verdict='mismatch', cpe_result='refuted'), self.named('a'))
        self.assertEqual(self.listed(advisory_verdict='no_local_advisory', cpe_result='refuted'), self.named('c'))

    def test_content_with_cpe(self):
        self.assertEqual(self.listed(advisory_content='absent', cpe_result='refuted'), self.named('a', 'c'))
        self.assertEqual(self.listed(advisory_content='carries_code', cpe_result='refuted'), set())

    def test_all_three(self):
        self.assertEqual(self.listed(advisory_verdict='mismatch', advisory_content='absent', cpe_result='refuted'),
                         self.named('a'))
        self.assertEqual(self.listed(advisory_verdict='mismatch', advisory_content='carries_code',
                                     cpe_result='refuted'), set())

    def test_the_count_and_the_kpi_strip_build_the_same_query(self):
        from services.findings_service import FindingsService
        service = FindingsService(self.db.session)
        filters = dict(product_id=self.project_id, active_only=True, advisory_verdict='mismatch',
                       advisory_content='absent', cpe_result='refuted')
        self.assertEqual(service.count_findings(**filters), 1)
        service.get_finding_counts(**filters)

    # -- the reader and the three tabs ----------------------------------------------------------------------------
    QUERIES = ('advisory_verdict=mismatch&advisory_content=absent',
               'advisory_verdict=mismatch&advisory_content=absent&cpe_result=refuted',
               'advisory_verdict=mismatch&cpe_result=refuted',
               'advisory_content=absent&cpe_result=refuted',
               'preset=advisory_mismatch&advisory_content=absent')

    def test_the_reader_output_lists_what_the_service_lists(self):
        from werkzeug.datastructures import MultiDict
        from models import User
        from routes.dashboard import read_finding_filters
        with self.app.test_request_context('/'):
            kwargs = read_finding_filters(
                MultiDict(parse_qsl('advisory_verdict=mismatch&advisory_content=absent&cpe_result=refuted')),
                self.db.session.get(User, 'cpe8-admin'))
        kwargs.pop('product_id', None)
        self.assertEqual(self.listed(**kwargs), self.named('a'))

    def test_the_three_tabs_answer_200_on_every_combination(self):
        client = self.login('cpe8-admin')
        for path, query in itertools.product(('/findings', '/triage', '/my-queue'), self.QUERIES):
            with self.subTest(path=path, query=query):
                response = client.get(f'{path}?{query}&product_id={self.project_id}')
                self.assertEqual(response.status_code, 200)

    def test_findings_and_triage_draw_exactly_the_matching_rows(self):
        client = self.login('cpe8-admin')
        for path in ('/findings', '/triage'):
            with self.subTest(path=path):
                response = client.get(f'{path}?advisory_verdict=mismatch&advisory_content=absent'
                                      f'&cpe_result=refuted&product_id={self.project_id}')
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                drawn = {int(n) for n in re.findall(r'/finding/(\d+)', html)}
                self.assertEqual(drawn & set(self.ids.values()), self.named('a'))

    # -- the bulk action ------------------------------------------------------------------------------------------
    def marked(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return {f.id for f in self.db.session.query(NativeFinding).filter_by(false_p=True).all()}

    def test_select_all_matching_acts_on_the_combined_set(self):
        response = self.login('cpe8-admin').post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1', 'note': 'combo',
            'filter_qs': ('advisory_verdict=mismatch&advisory_content=absent&cpe_result=refuted'
                          f'&product_id={self.project_id}'),
            'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(self.marked(), self.named('a', 'e'))   # e was false positive already

    def test_select_all_matching_with_verdict_and_content_only(self):
        response = self.login('cpe8-admin').post('/projects/bulk', data={
            'action': 'false_p', 'finding_ids': '[]', 'select_all_matching': '1', 'note': 'combo',
            'filter_qs': f'advisory_verdict=mismatch&advisory_content=absent&product_id={self.project_id}',
            'return_url': '/findings'})
        self.assertIn(response.status_code, (302, 303))
        self.assertEqual(self.marked(), self.named('a', 'd', 'e'))
