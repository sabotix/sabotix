"""PERF-3: GET /api/v2/findings/ is paged (api-latency report 1.4 and 5.2; owner decision t63, 2026-10-17).

Without a filter the endpoint loaded every finding as a full ORM entity and sent them in one body (15-26 s, 43 MB and a
502 in production). It now answers a page: `limit` (1-1000, default 1000), `offset`, ordered by id, only the columns it
returns, with `total`, `next`, `previous` in the body and `X-Total-Count`, `Link` and (without `limit`) `Deprecation`
in the headers. Each finding's JSON is the same as before; the filters are the same and apply before the page.
"""
import os
import unittest
from urllib.parse import parse_qs, urlparse

from tests import pg_support, sql_counter

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TOTAL = 2500
INACTIVE = 200          # the last 200 ids
CRITICAL_EVERY = 10     # every tenth finding is Critical risk_level 'critical'


class FindingsPagingTestCase(unittest.TestCase):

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
        from models.native import NativeEngagement, NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
        from services.api_token_service import generate_api_token
        cls.db = db
        portfolio = NativeProduct(name='contoso')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='contoso-engine', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        engagement = NativeEngagement(name='eng', product_id=project.id)
        db.session.add(engagement)
        db.session.flush()
        env = NativeEnvironment(name='Tag Release', product_id=project.id, project_id=engagement.id)
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title='scan')
        db.session.add(test)
        db.session.flush()
        cls.project_id, cls.test_id = project.id, test.id
        rows = []
        for i in range(TOTAL):
            rows.append(dict(
                test_id=test.id, title=f'finding {i:04d}', severity='High' if i % 2 else 'Low',
                active=i < TOTAL - INACTIVE, false_p=False, duplicate=False, out_of_scope=False,
                risk_accepted=False, cve=f'CVE-2026-{i:04d}' if i % 3 == 0 else None,
                file_path=f'src/f{i}.py' if i % 4 == 0 else None, line=i if i % 4 == 0 else None,
                priority=i % 100, risk_level='critical' if i % CRITICAL_EVERY == 0 else 'low',
                component_name=f'pkg-{i}'))
        db.session.bulk_insert_mappings(NativeFinding, rows)
        _, cls.raw = generate_api_token('paging-reader', scopes='read', all_projects=True)
        db.session.commit()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def get(self, query=''):
        return self.client.get(f'/api/v2/findings/{query}', headers={'Authorization': f'Token {self.raw}'})

    def ids(self, resp):
        return [row['id'] for row in resp.get_json()['results']]

    def test_three_pages_of_1000_1000_500_with_total_and_link_headers(self):
        first = self.get('?limit=1000')
        second = self.get('?limit=1000&offset=1000')
        third = self.get('?limit=1000&offset=2000')
        self.assertEqual([r.status_code for r in (first, second, third)], [200, 200, 200])
        self.assertEqual([len(self.ids(r)) for r in (first, second, third)], [1000, 1000, 500])
        for resp in (first, second, third):
            self.assertEqual(resp.headers['X-Total-Count'], str(TOTAL))
            self.assertEqual(resp.get_json()['total'], TOTAL)
        self.assertIn('rel="next"', first.headers['Link'])
        self.assertIn('offset=1000', first.get_json()['next'])
        self.assertIn('rel="next"', second.headers['Link'])
        self.assertIn('offset=2000', second.get_json()['next'])
        self.assertNotIn('rel="next"', third.headers.get('Link', ''))
        self.assertIsNone(third.get_json()['next'])
        self.assertIsNone(first.get_json()['previous'])
        self.assertIn('rel="prev"', second.headers['Link'])
        everything = self.ids(first) + self.ids(second) + self.ids(third)
        self.assertEqual(everything, sorted(set(everything)), 'ordered by id, no overlap')
        self.assertEqual(len(everything), TOTAL)
        self.assertEqual(first.get_json()['count'], 1000)
        self.assertNotIn('Deprecation', first.headers, 'a request that sent a limit is not deprecated')

    def test_no_limit_gets_the_first_1000_and_the_deprecation(self):
        resp = self.get()
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual(len(body['results']), 1000)
        self.assertEqual(body['count'], 1000)
        self.assertEqual(body['total'], TOTAL)
        self.assertEqual(resp.headers['Deprecation'], '@1792195200')  # RFC 9745: 2026-10-17 00:00 UTC
        link = resp.headers['Link']
        self.assertIn('rel="deprecation"', link)
        self.assertIn('</help/api/v2-findings>; rel="deprecation"', link)
        self.assertIn('rel="next"', link)
        self.assertIn('limit=1000', body['next'], 'the next page names its limit, so it is not deprecated again')
        self.assertTrue(body['warnings'])
        follow = self.client.get(body['next'], headers={'Authorization': f'Token {self.raw}'})
        self.assertEqual(follow.status_code, 200)
        self.assertNotIn('Deprecation', follow.headers)

    def test_following_next_reads_every_finding_once(self):
        seen, url = [], '/api/v2/findings/?limit=700'
        while url:
            resp = self.client.get(url, headers={'Authorization': f'Token {self.raw}'})
            self.assertEqual(resp.status_code, 200)
            seen += self.ids(resp)
            url = resp.get_json()['next']
        self.assertEqual(len(seen), TOTAL)
        self.assertEqual(len(set(seen)), TOTAL)

    def test_a_bad_limit_or_offset_is_a_400_with_a_fixed_message(self):
        for query, field in (('?limit=0', 'limit'), ('?limit=1001', 'limit'), ('?limit=-5', 'limit'),
                             ('?limit=abc', 'limit'), ('?limit=', 'limit'), ('?limit=1e3', 'limit'),
                             ('?limit=²', 'limit'), ('?limit=99999999999', 'limit'),
                             ('?offset=-1', 'offset'), ('?offset=abc', 'offset'), ('?offset=', 'offset'),
                             ('?limit=10&offset=1.5', 'offset')):
            with self.subTest(query=query):
                resp = self.get(query)
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertEqual(body['field'], field)
                self.assertIn(field, body['detail'])

    def test_an_offset_past_the_end_is_an_empty_page(self):
        resp = self.get('?limit=10&offset=5000')
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertEqual((body['results'], body['count'], body['total'], body['next']), ([], 0, TOTAL, None))
        self.assertIsNotNone(body['previous'])

    def test_filters_apply_before_the_page_is_cut(self):
        inactive = self.get('?active=false&limit=100')
        self.assertEqual(inactive.headers['X-Total-Count'], str(INACTIVE))
        self.assertEqual(len(self.ids(inactive)), 100)
        self.assertIn('active=false', inactive.get_json()['next'])
        second = self.client.get(inactive.get_json()['next'], headers={'Authorization': f'Token {self.raw}'})
        self.assertEqual(len(self.ids(second)), 100)
        self.assertIsNone(second.get_json()['next'])
        self.assertTrue(all(not row['active'] for row in second.get_json()['results']))

        critical = self.get('?risk_level=critical&limit=1000')
        self.assertEqual(critical.get_json()['total'], TOTAL // CRITICAL_EVERY)
        self.assertTrue(all(row['risk_level'] == 'critical' for row in critical.get_json()['results']))

        priority = self.get('?min_priority=90&limit=1000')
        self.assertEqual(priority.get_json()['total'], (TOTAL // 100) * 10)

        search = self.get('?search=pkg-17&limit=1000')
        self.assertEqual(search.get_json()['total'], len([i for i in range(TOTAL) if 'pkg-17' in f'pkg-{i}']))

        by_product = self.get(f'?product_id={self.project_id}&active=true&limit=1000')
        self.assertEqual(by_product.get_json()['total'], TOTAL - INACTIVE)

    def test_the_json_of_a_finding_is_what_the_old_code_path_produced(self):
        from models.native import NativeFinding
        old = [{
            "id": f.id, "test_id": f.test_id, "title": f.title, "severity": f.severity,
            "active": f.active, "false_p": f.false_p, "risk_accepted": f.risk_accepted,
            "duplicate": f.duplicate, "cve": f.cve, "file_path": f.file_path, "line": f.line,
            "priority": f.priority, "risk_level": f.risk_level,
        } for f in self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()]
        resp = self.get('?limit=1000&offset=1000')
        self.assertEqual(resp.get_json()['results'], old[1000:2000])
        self.assertEqual(set(resp.get_json()['results'][0]), set(old[0]))
        self.assertEqual(self.get('?limit=1000&offset=2000').get_json()['results'], old[2000:])

    def test_the_deprecation_link_opens_a_page_that_has_the_section(self):
        import re
        from models import User
        target = re.search(r'<([^>]+)>; rel="deprecation"', self.get().headers['Link']).group(1)
        self.assertEqual(target, '/help/api/v2-findings')
        user = User(id='dev_v2_findings_doc', name='Doc Reader', email='doc_reader@test.com')
        user.role = 'developer'
        self.db.session.add(user)
        self.db.session.commit()
        reader = self.app.test_client()
        with reader.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True
        page = reader.get(target)
        self.assertEqual(page.status_code, 200)
        self.assertIn('id="reading-findings-api-v2"', page.get_data(as_text=True))

    def test_the_v2_section_is_in_both_languages_and_not_in_the_v3_document(self):
        import re
        from pathlib import Path
        import markdown
        from routes.help import MARKDOWN_EXTENSIONS
        docs = Path(__file__).resolve().parent.parent / 'docs'
        for name in ('api-v2-findings.md', 'api-v2-findings.tr.md'):
            html = markdown.markdown((docs / name).read_text(encoding='utf-8'), extensions=MARKDOWN_EXTENSIONS)
            self.assertIn('reading-findings-api-v2', re.findall(r'<h[1-6] id="([^"]*)"', html), name)
        for name in ('import-api-v3.md', 'import-api-v3.tr.md'):
            self.assertNotIn('reading-findings-api-v2', (docs / name).read_text(encoding='utf-8'), name)

    def test_the_endpoint_issues_a_bounded_number_of_statements(self):
        counts = {}
        for limit in (5, 1000):
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                resp = self.get(f'?limit={limit}')
            self.assertEqual(resp.status_code, 200)
            counts[limit] = len(seen)
            findings_selects = [s for s in seen if 'FROM n_finding' in s]
            self.assertLessEqual(len(findings_selects), 2, findings_selects)
        self.assertEqual(counts[5], counts[1000], 'the statement count does not grow with the page')
        self.assertLessEqual(counts[1000], 8, counts)
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as short:
            resp = self.get('?search=pkg-17&limit=1000')
        self.assertEqual(resp.get_json()['total'], resp.get_json()['count'])
        self.assertEqual(len(short), counts[1000] - 1, 'a short last page needs no count statement')


if __name__ == '__main__':
    unittest.main()
