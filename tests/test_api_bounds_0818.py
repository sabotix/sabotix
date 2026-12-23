"""0.8.18: the API responses that had no upper bound now have one (owner decisions Q1, Q2 and Q3, 2026-10-17).

* Q1 `GET /products/<id>/findings/export.json`: above `EXPORT_JSON_MAX_ROWS` a 413 with a fixed sentence, counted before
  any row is loaded and with no audit row; at or below the cap the file is as before. A source filter counts.
* Q2 `GET /api/v1/products/<id>/findings`: paged like the v2 findings list (limit 1-1000, default 1000, offset, total,
  next/previous, X-Total-Count, Link, Deprecation without limit). Its own keys are unchanged.
* Q3 `GET /api/v2/tests/`: the same envelope. The v1 diagnostics (`orphaned-risk-accepted`, `inconsistent-flags`) answer
  a `limit` outside 1-1000 (0, negative, above 1000, non-ASCII digits, empty) with a 400.
"""
import json
import os
import unittest
import uuid
from datetime import date
from unittest.mock import MagicMock, patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TOTAL = 2500
OLD = 500                   # the last 500 findings of the big project are dated June, the rest September
V1_DOC = '/help/api/v2-findings#reading-the-project-findings-list-api-v1'
TESTS_DOC = '/help/api/v2-findings#reading-the-scan-list-api-v2'
BAD_LIMITS = ('0', '-1', '1001', '²', '', 'ten', '1.5')


def _login():
    user = MagicMock()
    user.id = 'bounds-admin'
    user.email = 'bounds-admin@example.com'
    user.is_authenticated = True
    user.role = 'admin'
    user.name = 'Bounds Admin'
    return patch('flask_login.utils._get_user', return_value=user)


def _chain(db, name, portfolio):
    """A project with one environment and one test: ``(project, environment, test)``."""
    from models.native import NativeEngagement, NativeEnvironment, NativeProject, NativeTest
    project = NativeProject(name=name, prod_type_id=portfolio.id)
    db.session.add(project)
    db.session.flush()
    engagement = NativeEngagement(name=f'{name}-eng', product_id=project.id)
    db.session.add(engagement)
    db.session.flush()
    env = NativeEnvironment(name='Tag Release', product_id=project.id, project_id=engagement.id,
                            type='ci_cd')
    db.session.add(env)
    db.session.flush()
    test = NativeTest(environment_id=env.id, title=f'{name} scan', scan_date=date(2026, 9, 1))
    db.session.add(test)
    db.session.flush()
    return project, env, test


class ExportJsonCapTests(unittest.TestCase):
    """Q1."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        from models.native import NativeFinding, NativeProduct, NativeScanTool
        cls.db = db
        portfolio = NativeProduct(name='Web Apps')
        db.session.add(portfolio)
        db.session.flush()
        cls.project, env, test = _chain(db, 'checkout', portfolio)
        sast_tool = NativeScanTool(name='Semgrep')
        db.session.add(sast_tool)
        db.session.flush()
        from models.native import NativeTest
        sast_test = NativeTest(environment_id=env.id, scan_tool_id=sast_tool.id, title='sast', scan_date=date(2026, 9, 1))
        db.session.add(sast_test)
        db.session.flush()
        flags = dict(false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False, date=date(2026, 9, 1))
        for i in range(4):      # four active package findings
            db.session.add(NativeFinding(test_id=test.id, title=f'pkg {i}', severity='High', active=True,
                                         file_path='package-lock.json', component_name='lodash', **flags))
        for i in range(2):      # two active source findings
            db.session.add(NativeFinding(test_id=sast_test.id, title=f'src {i}', severity='High', active=True,
                                         file_path=f'src/f{i}.py', **flags))
        db.session.add(NativeFinding(test_id=test.id, title='resolved pkg', severity='Low', active=False,
                                     file_path='package-lock.json', component_name='lodash', **flags))
        db.session.commit()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def export(self, query='', cap=5, headers=None):
        # `log_action` is replaced: the test user is not a stored account, so a real write would fail on its foreign
        # key. What matters here is whether the route calls it.
        with _login(), patch('routes.projects.EXPORT_JSON_MAX_ROWS', cap), \
                patch('routes.projects.log_action') as audit:
            resp = self.client.get(f'/products/{self.project.id}/findings/export.json{query}', headers=headers)
        self.audited = audit.call_args_list
        return resp

    def test_the_cap_is_a_code_constant_of_5000(self):
        from routes.projects import EXPORT_JSON_MAX_ROWS
        self.assertEqual(EXPORT_JSON_MAX_ROWS, 5000)

    def test_above_the_cap_is_a_413_that_names_how_to_narrow_and_writes_no_audit_row(self):
        resp = self.export()                                        # 6 active findings, cap 5
        self.assertEqual(resp.status_code, 413)
        self.assertTrue(resp.headers['Content-Type'].startswith('application/json'))
        self.assertNotIn('Content-Disposition', resp.headers)
        body = resp.get_json()
        self.assertEqual((body['rows'], body['limit']), (6, 5))
        for word in ('source_type', 'engagement_id', 'include_resolved'):
            self.assertIn(word, body['detail'])
        self.assertEqual(set(body), {'detail', 'rows', 'limit'})
        self.assertEqual(self.audited, [], 'a refusal writes no audit row')

    def test_at_the_cap_the_file_is_unchanged(self):
        resp = self.export(cap=6)                                   # exactly 6 active findings
        self.assertEqual(resp.status_code, 200)
        self.assertIn('attachment', resp.headers['Content-Disposition'])
        payload = json.loads(resp.data)
        self.assertEqual(payload['export_meta']['finding_count'], 6)
        self.assertEqual(len(payload['findings']), 6)
        self.assertEqual(payload['export_meta']['filters'],
                         {'engagement_id': None, 'include_resolved': False, 'source_type': 'all'})
        self.assertEqual([c.args[0] for c in self.audited], ['export_findings'])

    def test_include_resolved_counts_the_resolved_findings_too(self):
        self.assertEqual(self.export('?include_resolved=true', cap=6).status_code, 413)     # 7 rows
        self.assertEqual(self.export('?include_resolved=true', cap=7).status_code, 200)

    def test_a_source_filter_narrows_the_count_not_only_the_output(self):
        resp = self.export('?source_type=package')                  # 4 of 6 rows, under the cap of 5
        self.assertEqual(resp.status_code, 200)
        payload = json.loads(resp.data)
        self.assertEqual([f['source'] for f in payload['findings']], ['package'] * 4)
        self.assertEqual(payload['export_meta']['finding_count'], 4)
        sast = json.loads(self.export('?source_type=sast').data)
        self.assertEqual(sorted(f['title'] for f in sast['findings']), ['src 0', 'src 1'])
        self.assertEqual(self.export('?source_type=package&include_resolved=true').status_code, 200)   # 5 rows
        self.assertEqual(self.export('?source_type=package&include_resolved=true', cap=4).status_code, 413)

    BROWSER = {'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'}

    def test_a_browser_navigation_above_the_cap_is_sent_back_to_the_project_page_with_a_flash(self):
        resp = self.export(headers=self.BROWSER)
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith(f'/project/{self.project.id}'), resp.headers['Location'])
        self.assertNotIn('Content-Disposition', resp.headers)
        with self.client.session_transaction() as sess:
            flashed = sess.get('_flashes') or []
        self.assertEqual(len(flashed), 1)
        category, text = flashed[0]
        self.assertEqual(category, 'warning')
        self.assertEqual(text, 'This export has 6 findings, more than the 5 one file can hold. Choose fewer findings '
                               'under "Which findings?", or turn off "Include resolved/mitigated findings".')
        self.assertNotIn('source_type', text)
        self.assertEqual(self.audited, [], 'a refusal writes no audit row')

    def test_a_browser_navigation_goes_back_to_the_page_it_came_from(self):
        back = {**self.BROWSER, 'Referer': f'http://localhost/project/{self.project.id}?environment_id=3'}
        resp = self.export(headers=back)
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith(f'/project/{self.project.id}?environment_id=3'),
                        resp.headers['Location'])
        evil = {**self.BROWSER, 'Referer': 'http://evil.example/x'}
        resp = self.export(headers=evil)
        self.assertTrue(resp.headers['Location'].endswith(f'/project/{self.project.id}'), resp.headers['Location'])
        self.assertEqual(self.audited, [])

    def test_a_script_or_fetch_keeps_the_413_json(self):
        for headers in ({}, {'Accept': '*/*'}, {'Accept': 'application/json'},
                        {**self.BROWSER, 'X-Requested-With': 'XMLHttpRequest'},
                        {'Accept': 'application/json, text/html;q=0.5'}):
            with self.subTest(headers=headers):
                resp = self.export(headers=headers)
                self.assertEqual(resp.status_code, 413)
                self.assertTrue(resp.headers['Content-Type'].startswith('application/json'))
                self.assertEqual(set(resp.get_json()), {'detail', 'rows', 'limit'})
                self.assertEqual(self.audited, [])

    def test_a_browser_navigation_at_the_cap_downloads_the_file(self):
        resp = self.export(cap=6, headers=self.BROWSER)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('attachment', resp.headers['Content-Disposition'])
        self.assertEqual([c.args[0] for c in self.audited], ['export_findings'])

    def test_a_refusal_loads_no_finding_rows(self):
        from tests import sql_counter
        with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
            resp = self.export()
        self.assertEqual(resp.status_code, 413)
        self.assertFalse([s for s in seen if 'n_finding.description' in s or 'n_finding.mitigation' in s], list(seen))


class _ApiBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ.pop('API_KEY', None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        from models.native import NativeFinding, NativeProduct, NativeTest
        from services.api_token_service import generate_api_token
        cls.db = db
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        cls.big, cls.big_env, big_test = _chain(db, 'contoso-big', portfolio)
        cls.small, cls.small_env, small_test = _chain(db, 'contoso-small', portfolio)
        flags = dict(false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False, active=True,
                     severity='High')
        # Every row ties on priority and (within a month) on date: only the id breaks the tie between pages.
        db.session.bulk_insert_mappings(NativeFinding, [
            dict(test_id=big_test.id, title=f'big {i:04d}', date=date(2026, 6, 1) if i >= TOTAL - OLD else date(2026, 9, 1),
                 priority=10, **flags) for i in range(TOTAL)])
        db.session.bulk_insert_mappings(NativeFinding, [
            dict(test_id=small_test.id, title=f'small {i}', date=date(2026, 9, 1), priority=10, **flags)
            for i in range(3)])
        # 2,299 more scans in the big project (and the one from _chain), 1 more in the small one.
        db.session.bulk_insert_mappings(NativeTest, [
            dict(environment_id=cls.big_env.id, title=f'scan {i}', scan_date=date(2026, 9, 2)) for i in range(2299)])
        db.session.bulk_insert_mappings(NativeTest, [
            dict(environment_id=cls.small_env.id, title='scan small 2', scan_date=date(2026, 9, 2))])
        db.session.flush()
        cls.big_tests = 1 + 2299
        cls.small_tests = 1 + 1
        _, cls.all_raw = generate_api_token(f'bounds-all-{uuid.uuid4().hex[:6]}', scopes='read', all_projects=True)
        _, cls.small_raw = generate_api_token(f'bounds-small-{uuid.uuid4().hex[:6]}', scopes='read',
                                              project_ids=[cls.small.id])
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def get(self, url, raw=None):
        from flask import g
        for key in ('api_token', 'api_client', '_login_user'):
            g.pop(key, None)
        return self.app.test_client().get(url, headers={'Authorization': f'Token {raw or self.all_raw}'})


class V1ProductFindingsPagingTests(_ApiBase):
    """Q2."""

    def url(self, project=None, query=''):
        return f'/api/v1/products/{(project or self.big).id}/findings{query}'

    def test_without_limit_the_first_1000_with_total_and_the_deprecation(self):
        resp = self.get(self.url())
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual((body['count'], len(body['findings'])), (1000, 1000))
        self.assertEqual((body['total'], body['limit'], body['offset']), (TOTAL, 1000, 0))
        self.assertIsNone(body['previous'])
        self.assertIn('limit=1000', body['next'])
        self.assertIn('offset=1000', body['next'])
        self.assertEqual(resp.headers['X-Total-Count'], str(TOTAL))
        self.assertEqual(resp.headers['Deprecation'], '@1792195200')
        link = resp.headers['Link']
        self.assertIn(f'<{V1_DOC}>; rel="deprecation"', link)
        self.assertIn('rel="next"', link)
        self.assertTrue(body['warnings'])
        follow = self.get(body['next'])
        self.assertEqual(follow.status_code, 200)
        self.assertNotIn('Deprecation', follow.headers)

    def test_the_body_keeps_its_old_keys_and_each_finding_its_fields(self):
        body = self.get(self.url(self.small)).get_json()
        self.assertTrue({'count', 'findings'} <= set(body))
        self.assertEqual(set(body) - {'count', 'findings'},
                         {'total', 'limit', 'offset', 'next', 'previous'})   # no warnings: nothing remains
        self.assertEqual((body['count'], body['total']), (3, 3))
        self.assertIsNone(body['next'])
        finding = body['findings'][0]
        for key in ('id', 'title', 'severity', 'active', 'source', 'no_fix_auto_ra', 'tool_name', 'project_id',
                    'kev_listed', 'epss_score', 'date'):
            self.assertIn(key, finding)

    def test_a_limit_of_a_given_size_is_not_deprecated_and_pages_do_not_overlap(self):
        seen, url, pages = [], self.url(query='?limit=700'), 0
        while url:
            resp = self.get(url)
            self.assertEqual(resp.status_code, 200)
            self.assertNotIn('Deprecation', resp.headers)
            self.assertEqual(resp.headers['X-Total-Count'], str(TOTAL))
            seen += [f['id'] for f in resp.get_json()['findings']]
            url = resp.get_json()['next']
            pages += 1
        self.assertEqual(pages, 4)                                  # 700 + 700 + 700 + 400
        self.assertEqual(len(seen), TOTAL)
        self.assertEqual(len(set(seen)), TOTAL, 'every row once although all rows tie on priority and date')

    def test_the_last_page_has_no_next_and_a_previous(self):
        body = self.get(self.url(query='?limit=1000&offset=2000')).get_json()
        self.assertEqual((body['count'], body['total']), (500, TOTAL))
        self.assertIsNone(body['next'])
        self.assertIn('offset=1000', body['previous'])
        resp = self.get(self.url(query='?limit=1000&offset=5000'))
        self.assertEqual((resp.get_json()['count'], resp.get_json()['total']), (0, TOTAL))

    def test_a_bad_limit_or_offset_is_a_400_with_detail_and_field(self):
        for value in BAD_LIMITS:
            with self.subTest(limit=value):
                resp = self.get(self.url(query=f'?limit={value}'))
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.get_json()['field'], 'limit')
                self.assertIn('1 to 1000', resp.get_json()['detail'])
        for value in ('-1', '²', ''):
            with self.subTest(offset=value):
                resp = self.get(self.url(query=f'?offset={value}'))
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.get_json()['field'], 'offset')
        self.assertEqual(self.get(self.url(query='?limit=1000')).status_code, 200)
        self.assertEqual(self.get(self.url(query='?limit=1')).get_json()['count'], 1)

    def test_start_and_end_apply_before_the_page_and_next_keeps_them(self):
        body = self.get(self.url(query='?start=2026-08-01&end=2026-12-31&limit=1000')).get_json()
        self.assertEqual((body['count'], body['total']), (1000, TOTAL - OLD))
        self.assertIn('start=2026-08-01', body['next'])
        self.assertIn('end=2026-12-31', body['next'])
        second = self.get(body['next']).get_json()
        self.assertEqual((second['count'], second['total']), (TOTAL - OLD - 1000, TOTAL - OLD))
        self.assertIsNone(second['next'])
        self.assertIn('start=2026-08-01', second['previous'])
        old = self.get(self.url(query='?end=2026-07-01')).get_json()
        self.assertEqual((old['count'], old['total']), (OLD, OLD))

    def test_the_tokens_projects_apply_before_the_page(self):
        raw = self.small_raw
        own = self.get(self.url(self.small), raw).get_json()
        self.assertEqual((own['count'], own['total']), (3, 3))
        outside = self.get(self.url(self.big), raw)
        missing = self.get(f'/api/v1/products/999999/findings', raw)
        self.assertEqual((outside.status_code, outside.get_json()), (missing.status_code, missing.get_json()))
        self.assertEqual((outside.get_json()['count'], outside.get_json()['total']), (0, 0))
        self.assertEqual(outside.get_json()['findings'], [])
        self.assertEqual(outside.headers['X-Total-Count'], '0')


class V2TestsPagingTests(_ApiBase):
    """Q3: the scan list."""

    def test_without_limit_the_first_1000_with_total_and_the_deprecation(self):
        resp = self.get('/api/v2/tests/')
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        everything = self.big_tests + self.small_tests
        self.assertEqual((body['count'], len(body['results'])), (1000, 1000))
        self.assertEqual((body['total'], body['limit'], body['offset']), (everything, 1000, 0))
        self.assertEqual(resp.headers['X-Total-Count'], str(everything))
        self.assertEqual(resp.headers['Deprecation'], '@1792195200')
        self.assertIn(f'<{TESTS_DOC}>; rel="deprecation"', resp.headers['Link'])
        self.assertIn('rel="next"', resp.headers['Link'])
        self.assertTrue(body['warnings'])
        self.assertEqual(set(body['results'][0]),
                         {'id', 'environment_id', 'scan_tool_id', 'branch_tag', 'commit_hash', 'scan_date'})

    def test_pages_are_ordered_by_id_and_cover_every_scan_once(self):
        seen, url = [], '/api/v2/tests/?limit=900'
        while url:
            resp = self.get(url)
            self.assertEqual(resp.status_code, 200)
            self.assertNotIn('Deprecation', resp.headers)
            seen += [t['id'] for t in resp.get_json()['results']]
            url = resp.get_json()['next']
        self.assertEqual(len(seen), self.big_tests + self.small_tests)
        self.assertEqual(seen, sorted(set(seen)))

    def test_the_last_page_says_its_own_total(self):
        everything = self.big_tests + self.small_tests
        body = self.get('/api/v2/tests/?limit=1000&offset=2000').get_json()
        self.assertEqual((body['count'], body['total']), (everything - 2000, everything))
        self.assertIsNone(body['next'])
        self.assertIn('offset=1000', body['previous'])

    def test_a_bad_limit_is_a_400(self):
        for value in BAD_LIMITS:
            with self.subTest(limit=value):
                resp = self.get(f'/api/v2/tests/?limit={value}')
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.get_json()['field'], 'limit')
        self.assertEqual(self.get('/api/v2/tests/?offset=-1').status_code, 400)

    def test_the_tokens_projects_apply_before_the_page(self):
        body = self.get('/api/v2/tests/', self.small_raw).get_json()
        self.assertEqual((body['count'], body['total']), (self.small_tests, self.small_tests))
        self.assertEqual({t['environment_id'] for t in body['results']}, {self.small_env.id})
        self.assertIsNone(body['next'])
        self.assertNotIn('warnings', body)


class DiagnosticsLimitTests(_ApiBase):
    """Q3: the v1 diagnostics clamp `limit` to 1-1000 with a 400."""

    URLS = ('/api/v1/findings/orphaned-risk-accepted', '/api/v1/findings/inconsistent-flags')

    def test_a_limit_outside_1_to_1000_is_a_400(self):
        for url in self.URLS:
            for value in ('0', '-1', '1001', '²', '', 'ten'):
                with self.subTest(url=url, limit=value):
                    resp = self.get(f'{url}?limit={value}')
                    self.assertEqual(resp.status_code, 400)
                    self.assertEqual(resp.get_json()['field'], 'limit')
                    self.assertIn('1 to 1000', resp.get_json()['detail'])

    def test_a_good_limit_and_no_limit_still_work(self):
        for url in self.URLS:
            for query, expected in (('', 1000), ('?limit=1', 1), ('?limit=1000', 1000)):
                with self.subTest(url=url, query=query):
                    resp = self.get(url + query)
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(resp.get_json()['limit'], expected)


if __name__ == '__main__':
    unittest.main()
