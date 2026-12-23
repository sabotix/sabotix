"""ISDIGIT-INT: request text that `str.isdigit()` accepts but `int()` refuses never answers 500.

`"²".isdigit()` is True and `int("²")` raises ValueError, and so does `int()` on a run of more than 4300 digits.
The topbar search, the audit log filters and a few forms did `isdigit()` and then `int()` on what the browser sent.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SUPERSCRIPT = '²'
ARABIC_INDIC = '٣٤'          # "34": int() accepts it, the helper does not (ASCII digits only)
LONG_RUN = '9' * 5000
HOSTILE = (SUPERSCRIPT, ARABIC_INDIC, LONG_RUN, '1' + SUPERSCRIPT, '9' * 10)


class AsciiIntTestCase(unittest.TestCase):

    def test_plain_digits_are_numbers(self):
        from utils.helpers import ascii_int
        self.assertEqual(ascii_int('42'), 42)
        self.assertEqual(ascii_int(' 7 '), 7)
        self.assertEqual(ascii_int('0'), 0)
        self.assertEqual(ascii_int('007'), 7)
        self.assertEqual(ascii_int('999999999'), 999999999)
        self.assertEqual(ascii_int(5), 5)

    def test_everything_else_is_none_and_never_raises(self):
        from utils.helpers import ascii_int
        for value in HOSTILE + ('', '  ', '-1', '+1', '1.5', '1e3', '1_0', 'abc', None, True, 1.0, [], 10 ** 9, -3):
            with self.subTest(value=value if not isinstance(value, str) else value[:12]):
                self.assertIsNone(ascii_int(value))

    def test_bounds_are_inclusive(self):
        from utils.helpers import ascii_int
        self.assertEqual(ascii_int('1', minimum=1), 1)
        self.assertIsNone(ascii_int('0', minimum=1))
        self.assertEqual(ascii_int('65535', maximum=65535), 65535)
        self.assertIsNone(ascii_int('65536', maximum=65535))


class _AppCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db, User
        self.db = db
        self.admin = User(id='isdigit-admin', name='Admin', email='isdigit-admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def tearDown(self):
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        self.db.session.remove()
        self.ctx.pop()


class SearchTestCase(_AppCase):

    def test_search_with_digit_lookalikes_is_an_empty_result(self):
        for value in HOSTILE:
            with self.subTest(value=value[:12]):
                res = self.client.get('/api/search', query_string={'q': value})
                self.assertEqual(res.status_code, 200)
                self.assertEqual([r for r in res.get_json() if r.get('type') == 'finding'], [])

    def test_search_by_finding_id_still_finds_the_finding(self):
        from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeScanTool, NativeTest,
                                   NativeFinding)
        db = self.db
        portfolio = NativeProduct(name='ISD Portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='ISD Project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title='ISD finding', severity='High', date=date.today(), active=True)
        db.session.add(finding)
        db.session.commit()

        res = self.client.get('/api/search', query_string={'q': str(finding.id)})
        self.assertEqual(res.status_code, 200)
        self.assertIn(finding.id, [r.get('id') for r in res.get_json() if r.get('type') == 'finding'])


class AuditLogTestCase(_AppCase):

    def _seed(self):
        from datetime import datetime, timezone
        from models.dashboard import AuditLog
        self.db.session.add(AuditLog(
            user_id=None, user_name='CI', user_email='', user_role='api_token', actor_type='api_token',
            api_token_id=42, api_token_prefix='secops_ci', action='api_import_scan', target_type='test_import',
            target_id='1001', detail='Imported', timestamp=datetime(2026, 9, 24, 12, 0, 0, tzinfo=timezone.utc)))
        self.db.session.commit()

    def test_numeric_filters_with_hostile_values_do_not_raise(self):
        for key in ('token_id', 'environment_id', 'project', 'token_query'):
            for value in HOSTILE:
                with self.subTest(key=key, value=value[:12]):
                    res = self.client.get('/config/audit', query_string={key: value})
                    self.assertEqual(res.status_code, 200)
                    res = self.client.get('/config/audit/export', query_string={key: value})
                    self.assertLess(res.status_code, 500)

    def test_a_refused_id_is_reported_like_any_non_number(self):
        from services.audit_log_service import read_audit_filters
        for key in ('token_id', 'environment_id'):
            for value in HOSTILE:
                with self.subTest(key=key, value=value[:12]):
                    filters, errors = read_audit_filters({key: value})
                    self.assertNotIn(key, filters)
                    self.assertEqual(len(errors), 1)
                    self.assertLess(len(errors[0]), 200)

    def test_ordinary_digits_filter_as_before(self):
        from services.audit_log_service import build_audit_query, read_audit_filters
        self._seed()
        filters, errors = read_audit_filters({'token_id': '42', 'environment_id': '7'})
        self.assertEqual(errors, [])
        self.assertEqual(filters['token_id'], 42)
        self.assertEqual(filters['environment_id'], 7)
        self.assertEqual(len(build_audit_query(self.db.session, {'token_id': 42}).all()), 1)
        self.assertEqual(len(build_audit_query(self.db.session, {'token_query': '42'}).all()), 1)
        self.assertEqual(len(build_audit_query(self.db.session, {'token_query': 'secops_'}).all()), 1)

    def test_token_query_and_project_fall_back_to_a_name_search(self):
        from services.audit_log_service import build_audit_query
        self._seed()
        for value in HOSTILE:
            with self.subTest(value=value[:12]):
                self.assertEqual(build_audit_query(self.db.session, {'token_query': value}).all(), [])
                self.assertEqual(build_audit_query(self.db.session, {'project': value}).all(), [])


class FormsTestCase(_AppCase):

    def _project(self):
        from models.native import NativeProduct, NativeProject
        portfolio = NativeProduct(name='ISD Form Portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='ISD Form Project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def _edit_project(self, project, max_dupes):
        return self.client.post('/config/products', data={
            'action': 'edit', 'id': str(project.id), 'name': project.name,
            'dedup_max_duplicates': max_dupes})

    def test_dedup_max_duplicates_is_not_read_any_more_so_a_hostile_value_is_not_a_500(self):
        # The field was hidden (nothing read the stored value); the route ignores it and keeps what is stored.
        project = self._project()
        project.dedup_max_duplicates = 7
        self.db.session.commit()
        for value in HOSTILE + ('25',):
            with self.subTest(value=value[:12]):
                res = self._edit_project(project, value)
                self.assertEqual(res.status_code, 302)
                self.db.session.expire_all()
                self.assertEqual(project.dedup_max_duplicates, 7)

    def test_developer_profile_with_hostile_id_is_a_404(self):
        for value in (SUPERSCRIPT, ARABIC_INDIC, LONG_RUN):
            with self.subTest(value=value[:12]):
                self.assertEqual(self.client.get(f'/developer/{value}').status_code, 404)

    def test_risk_acceptance_owner_with_hostile_values_is_ignored(self):
        from models.native import (NativeAppUser, NativeProduct, NativeProject, NativeEnvironment, NativeScanTool,
                                   NativeTest, NativeFinding)
        from services.findings_service import FindingsService
        from services.risk_approval_service import create_pending_request
        db = self.db
        owner = NativeAppUser(email='owner@example.com', first_name='Owner', last_name='', username='isd-owner')
        db.session.add(owner)
        portfolio = NativeProduct(name='ISD RA Portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='ISD RA Project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='dev', product_id=project.id)
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title='ISD RA finding', severity='High', date=date.today(),
                                active=True)
        db.session.add(finding)
        db.session.commit()
        ra, _skipped = create_pending_request(
            db.session, self.admin, FindingsService(db.session), [finding.id], name='ISD bundle', proof='because',
            expiration_date=date.today() + timedelta(days=30))
        self.assertIsNotNone(ra)
        ra_id, owner_id, before = ra.id, owner.id, ra.owner_id
        self.assertNotEqual(before, owner_id)

        def post(value):
            return self.client.post(f'/risk-acceptances/{ra_id}/edit', data={
                'name': 'ISD bundle', 'proof': 'because', 'security_recommendation': '',
                'expiration_date': (date.today() + timedelta(days=30)).strftime('%Y-%m-%d'),
                'owner_id': value})

        for value in HOSTILE + ('999999999',):
            with self.subTest(value=value[:12]):
                self.assertLess(post(value).status_code, 500)
                db.session.expire_all()
                self.assertEqual(db.session.get(type(ra), ra_id).owner_id, before)

        self.assertLess(post(str(owner_id)).status_code, 500)
        db.session.expire_all()
        self.assertEqual(db.session.get(type(ra), ra_id).owner_id, owner_id)


if __name__ == '__main__':
    unittest.main()
