"""KEEP-FILTERS-01: after an action the person goes back to where they were, not to the bare list.

- `/config/products` (edit, delete and every refusal of them) redirects to the Project list with the `q` and
  `type_id` the page had (its forms carry them); create goes to the bare list, so the new Project is visible; `type_id` is read with `ascii_int`, so anything but a positive whole number is dropped.
- Risk Acceptance approve / reject / expire / delete and False Positive delete / remove-finding redirect through `safe_referrer()`:
  back to the page the form was on, and to the bare list when the Referer is missing or points anywhere else.
"""
import os
import re
import unittest
from datetime import date
from urllib.parse import parse_qs, urlsplit

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


class _App(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['VALKEY_URL'] = ''
        os.environ['REDIS_URL'] = ''
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import NativeAppUser, User, db
        self.db = db
        for uid, role in (('adm', 'admin'), ('plain', 'user')):
            user = User(id=uid, name=f'{uid} person', email=f'{uid}@example.com')
            user.role = role
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name=user.name, last_name='', username=uid))
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def login(self, uid='adm'):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def location(self, response):
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:300])
        return response.headers['Location']


class ProjectListFiltersTestCase(_App):

    def setUp(self):
        super().setUp()
        from models.native import NativeProduct, NativeProject
        self.type_a = NativeProduct(name='Type A')
        self.type_b = NativeProduct(name='Type B')
        self.db.session.add_all([self.type_a, self.type_b])
        self.db.session.flush()
        # Plain ints: an ORM object read after a commit, a delete and expire_all() can raise ObjectDeletedError.
        self.type_a_id, self.type_b_id = self.type_a.id, self.type_b.id
        keep = NativeProject(name='apistrike-backend', prod_type_id=self.type_a_id)
        drop = NativeProject(name='fabrikam-backend', prod_type_id=self.type_b_id)
        self.db.session.add_all([keep, drop])
        self.db.session.commit()
        self.keep_id, self.drop_id = keep.id, drop.id
        self.login()

    def post(self, **form):
        return self.client.post('/config/products', data=form)

    def assertLocation(self, response, **expected):
        parts = urlsplit(self.location(response))
        self.assertEqual(parts.path, '/config/products')
        self.assertEqual(parse_qs(parts.query), {k: [str(v)] for k, v in expected.items()})

    # -- the redirect -------------------------------------------------------------------------------------------

    def test_create_goes_to_the_bare_list_and_creates(self):
        from models.native import NativeProject
        res = self.post(action='create', name='apistrike-worker', prod_type_id=self.type_a_id)
        self.assertEqual(self.location(res), '/config/products')
        self.assertIsNotNone(self.db.session.query(NativeProject).filter_by(name='apistrike-worker').first())

    def test_edit_keeps_the_filters(self):
        from models.native import NativeProject
        res = self.post(action='edit', id=self.keep_id, name='apistrike-backend-2', prod_type_id=self.type_a_id,
                        q='apistrike', type_id=self.type_a_id)
        self.assertLocation(res, q='apistrike', type_id=self.type_a_id)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeProject, self.keep_id).name, 'apistrike-backend-2')

    def test_delete_keeps_the_filters(self):
        from models.native import NativeProject
        res = self.post(action='delete', id=self.drop_id, q='fabrikam', type_id=self.type_b_id)
        self.assertLocation(res, q='fabrikam', type_id=self.type_b_id)
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeProject, self.drop_id))

    def test_a_refused_action_keeps_the_filters_too(self):
        from models.native import NativeProject
        self.assertLocation(self.post(action='edit', id=self.keep_id, name='', q='apistrike', type_id=self.type_a_id),
                            q='apistrike', type_id=self.type_a_id)                       # form error
        self.assertLocation(self.post(action='edit', id=999999, name='x', q='apistrike'), q='apistrike')   # not found
        self.login('plain')
        self.assertLocation(self.post(action='delete', id=self.keep_id, q='apistrike', type_id=self.type_a_id),
                            q='apistrike', type_id=self.type_a_id)                       # not an administrator
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(NativeProject, self.keep_id))

    def test_no_filters_means_the_bare_list(self):
        self.assertEqual(self.location(self.post(action='edit', id=999999, name='x')), '/config/products')
        self.assertEqual(self.location(self.post(action='edit', id=999999, name='x', q='  ', type_id='')),
                         '/config/products')

    def test_type_id_is_a_positive_whole_number_or_nothing(self):
        for bad in ('abc', '0', '-5', '1.5', '１２', '1e3', ' '):
            with self.subTest(type_id=bad):
                res = self.post(action='edit', id=999999, name='x', q='apistrike', type_id=bad)
                self.assertLocation(res, q='apistrike')

    def test_the_query_is_encoded_not_spliced_into_the_address(self):
        res = self.post(action='edit', id=999999, name='x', q='a&type_id=7#frag /\\evil.com')
        location = self.location(res)
        parts = urlsplit(location)
        self.assertEqual((parts.scheme, parts.netloc, parts.path), ('', '', '/config/products'))
        self.assertEqual(parse_qs(parts.query), {'q': ['a&type_id=7#frag /\\evil.com']})
        self.assertEqual(parts.fragment, '')

    # -- the page ------------------------------------------------------------------------------------------------

    def test_the_delete_and_edit_forms_carry_the_filters_and_create_does_not(self):
        res = self.client.get(f'/config/products?q=apistrike&type_id={self.type_a_id}')
        self.assertEqual(res.status_code, 200)
        body = res.get_data(as_text=True)
        forms = re.findall(r'<form action="/config/products" method="POST"[^>]*>(.*?)</form>', body, re.S)
        by_action = {}
        for form in forms:
            by_action.setdefault(re.search(r'name="action" value="(\w+)"', form).group(1), []).append(form)
        self.assertEqual(set(by_action), {'delete', 'create', 'edit'})
        for form in by_action['delete'] + by_action['edit']:
            self.assertIn('<input type="hidden" name="q" value="apistrike">', form)
            self.assertIn(f'<input type="hidden" name="type_id" value="{self.type_a_id}">', form)
        # a new Project must be visible in the list it returns to: create goes back to the bare list
        self.assertNotIn('name="q"', by_action['create'][0])
        self.assertNotIn('name="type_id"', by_action['create'][0])

    def test_the_list_ignores_a_type_id_that_is_not_a_positive_whole_number(self):
        for bad in ('99999999999', '0', '-5', 'abc', '1.5'):
            with self.subTest(type_id=bad):
                res = self.client.get(f'/config/products?type_id={bad}')
                self.assertEqual(res.status_code, 200)
                body = res.get_data(as_text=True)
                self.assertIn('apistrike-backend', body)
                self.assertIn('fabrikam-backend', body)

    def test_the_hidden_fields_are_empty_without_a_filter_and_escaped_with_one(self):
        body = self.client.get('/config/products').get_data(as_text=True)
        self.assertIn('<input type="hidden" name="q" value="">', body)
        self.assertIn('<input type="hidden" name="type_id" value="">', body)
        body = self.client.get('/config/products?q=%22%3E%3Cscript%3Ealert(1)%3C/script%3E').get_data(as_text=True)
        self.assertNotIn('<script>alert(1)</script>', body)


class DecisionRedirectTestCase(_App):

    def setUp(self):
        super().setUp()
        from models import db
        from models.native import (NativeEnvironment, NativeFalsePositive, NativeFalsePositiveFinding,
                                   NativeFinding, NativeProduct, NativeProject, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding, NativeScanTool, NativeTest, NativeAppUser)
        portfolio = NativeProduct(name='Keep Portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='keep-project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='production', product_id=project.id)
        tool = NativeScanTool(name='Trivy Keep')
        db.session.add_all([env, tool])
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title='KEEP-FINDING', severity='High', date=date.today(),
                                active=True)
        db.session.add(finding)
        db.session.flush()
        creator = db.session.query(NativeAppUser.id).filter_by(username='adm').scalar()
        self.ra_ids = {}
        for key in ('approve', 'reject', 'expire', 'delete'):
            ra = NativeRiskAcceptance(name=f'RA-{key}', proof='p', status='approved', created_by_id=creator)
            db.session.add(ra)
            db.session.flush()
            db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
            self.ra_ids[key] = ra.id
        fp = NativeFalsePositive(name='FP-delete', justification='why')
        db.session.add(fp)
        db.session.flush()
        db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding.id))
        self.fp_id = fp.id
        fp_remove = NativeFalsePositive(name='FP-remove', justification='why')
        db.session.add(fp_remove)
        db.session.flush()
        db.session.add(NativeFalsePositiveFinding(false_positive_id=fp_remove.id, finding_id=finding.id))
        self.fp_remove_id, self.finding_id = fp_remove.id, finding.id
        db.session.commit()
        self.login()

    BACK = 'http://localhost/risk-acceptances/?status=pending&q=keep'
    BACK_PATH = '/risk-acceptances/?status=pending&q=keep'

    def requests(self):
        """(label, url, data, bare list the handler falls back to) for every decision handler."""
        ra, fp = self.ra_ids, self.fp_id
        ra_list, fp_list = '/risk-acceptances/', '/false-positives/'
        return [
            ('approve', f'/risk-acceptances/{ra["approve"]}/approve', {}, ra_list),
            ('reject without a reason', f'/risk-acceptances/{ra["reject"]}/reject', {}, ra_list),
            ('reject', f'/risk-acceptances/{ra["reject"]}/reject', {'reason': 'no'}, ra_list),
            ('expire', f'/risk-acceptances/{ra["expire"]}/expire', {}, ra_list),
            ('delete RA', f'/risk-acceptances/{ra["delete"]}/delete', {}, ra_list),
            ('delete FP', f'/false-positives/{fp}/delete', {}, fp_list),
            ('remove a finding from an FP',
             f'/false-positives/{self.fp_remove_id}/remove-finding/{self.finding_id}', {}, fp_list),
        ]

    def test_each_decision_goes_back_to_the_page_it_was_made_on(self):
        for label, url, data, _bare in self.requests():
            with self.subTest(label):
                back = self.BACK_PATH if 'risk' in url else '/false-positives/?q=keep'
                res = self.client.post(url, data=data, headers={'Referer': f'http://localhost{back}'})
                self.assertEqual(self.location(res), back)

    def test_without_a_referer_the_bare_list(self):
        for label, url, data, bare in self.requests():
            with self.subTest(label):
                self.assertEqual(self.location(self.client.post(url, data=data)), bare)

    HOSTILE = ('http://evil.example/risk-acceptances/', 'https://evil.example/x', '//evil.example/x',
               'javascript:alert(1)', 'http://localhost.evil.example/risk-acceptances/',
               'http://localhost/\\evil.example', 'http://localhost//evil.example/x', 'not a url')

    def test_every_hostile_referer_falls_back_to_the_list(self):
        """On the handler that changes no state (a reject without a reason), so the matrix is repeatable."""
        url = f'/risk-acceptances/{self.ra_ids["reject"]}/reject'
        for referer in self.HOSTILE:
            with self.subTest(referer=referer):
                res = self.client.post(url, data={}, headers={'Referer': referer})
                self.assertEqual(self.location(res), '/risk-acceptances/')

    def test_a_hostile_referer_falls_back_to_the_list_on_every_handler(self):
        for label, url, data, bare in self.requests():
            with self.subTest(handler=label):
                res = self.client.post(url, data=data, headers={'Referer': 'http://evil.example/x'})
                self.assertEqual(self.location(res), bare)

    def test_the_decisions_still_take_effect(self):
        from models.native import NativeFalsePositive, NativeRiskAcceptance
        self.client.post(f'/risk-acceptances/{self.ra_ids["delete"]}/delete', headers={'Referer': self.BACK})
        self.client.post(f'/false-positives/{self.fp_id}/delete', headers={'Referer': self.BACK})
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, self.ra_ids['delete']).status, 'revoked')
        self.assertNotEqual(self.db.session.get(NativeRiskAcceptance, self.ra_ids['approve']).status, 'revoked')
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, self.fp_id))


if __name__ == '__main__':
    unittest.main()
