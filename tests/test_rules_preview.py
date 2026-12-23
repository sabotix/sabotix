"""The auto risk rules page's live preview (UX audit M5, internal review evidence).

A person writing a rule sees "would accept N open findings" before saving. What is pinned:
- the count is what the daily engine would accept on the same fixture (one function, `_guard_candidates`, decides
  for both), secret, licence, KEV and urgent findings and findings outside the scope excluded;
- the count is bounded (`PREVIEW_COUNT_CAP`, `PREVIEW_SCAN_LIMIT`) and reads in keyset pages without losing a row;
- who may ask is who may save a rule, a missing CSRF token is refused, and no exception text reaches the client;
- a form the engine would refuse answers with the refusal sentence, and a preview writes nothing;
- both modals carry the preview hooks, with their words in data attributes and no inline handler.
"""
import ast
import inspect
import json
import os
import re
import sys
import textwrap
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

URL = '/config/rules/preview'


class RulesPreviewTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            for uid, role in (('rp_admin', 'admin'), ('rp_person', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                db.session.add(user)
            ids = {}
            for name in ('a', 'b'):
                portfolio = NativeProduct(name=f'RulesPreviewPortfolio-{name}')
                db.session.add(portfolio)
                db.session.flush()
                project = NativeProject(name=f'rulesprev-{name}', prod_type_id=portfolio.id)
                db.session.add(project)
                db.session.flush()
                env = NativeEnvironment(name='Tag Release', product_id=project.id)
                tool = NativeScanTool(name=f'Trivy Scan {name}')
                db.session.add_all([env, tool])
                db.session.flush()
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                ids[name] = (portfolio.id, project.id, test.id)
            db.session.commit()
            cls.portfolio_a, cls.project_a, cls.test_a = ids['a']
            cls.portfolio_b, cls.project_b, cls.test_b = ids['b']

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('auto_risk_acceptance_rule', 'n_risk_acceptance_finding', 'n_risk_acceptance_revision',
                          'n_risk_acceptance', 'n_finding_lifecycle_event', 'n_note', 'n_finding'):
                conn.execute(text(f'DELETE FROM {table}'))
        self.client = self.app.test_client()

    def tearDown(self):
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------------------------------------------------

    def _login(self, uid='rp_admin'):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def _finding(self, test_id=None, severity='Low', risk_level='low', cve='CVE-2024-0001', **extra):
        from models.native import NativeFinding
        values = dict(active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        values.update(extra)
        finding = NativeFinding(test_id=test_id or self.test_a, title=f'{severity} {cve}', severity=severity,
                                date=date.today(), risk_level=risk_level, cve=cve, component_name='lodash', **values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _form(self, **values):
        form = {'target_type': 'global', 'cve': '', 'component_name': 'lodash', 'max_severity': 'Low',
                'max_risk_level': ''}
        form.update(values)
        return form

    def _ask(self, form, uid='rp_admin'):
        self._login(uid)
        return self.client.post(URL, data=form)

    def _json(self, form, uid='rp_admin'):
        response = self._ask(form, uid)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:200])
        return response.get_json()

    def _mixed_fixture(self):
        """Two findings a Low lodash rule may accept, and one of each kind it may not."""
        self.accepted = [self._finding(), self._finding(cve='CVE-2024-0002')]
        self._finding(tags=['secret'])
        self._finding(tags=['license'])
        self._finding(kev_listed=True, cve='CVE-2024-0003')
        self._finding(risk_level='urgent', cve='CVE-2024-0004')
        self._finding(severity='High')                              # above the rule's limit
        self._finding(test_id=self.test_b, cve='CVE-2024-0005')     # another project
        self._finding(risk_accepted=True, active=False, cve='CVE-2024-0006')   # no longer open

    def _saved_rule(self, **values):
        from models.dashboard import AutoRiskAcceptanceRule
        values.setdefault('target_type', 'global')
        values.setdefault('component_name', 'lodash')
        values.setdefault('max_severity', 'Low')
        rule = AutoRiskAcceptanceRule(rule_name='Preview rule', is_active=True,
                                      created_by_email='rp_admin@test.com', created_by_name='rp_admin', **values)
        self.db.session.add(rule)
        self.db.session.commit()
        return rule

    # -- the count is what the engine accepts ----------------------------------------------------------------------------

    def test_the_count_is_what_the_daily_engine_would_accept_on_the_same_fixture(self):
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        self._mixed_fixture()
        # The fixture holds findings in project B too; a global rule reaches them, so both sides count them.
        answer = self._json(self._form())
        self._saved_rule()
        stats = run_auto_risk_acceptance_rules(self.db.session, dry_run=True)
        self.assertEqual(stats['findings_accepted'], answer['count'])
        self.assertEqual(answer['count'], 3)        # two in A and the one in B; secret, licence, KEV, urgent, High out
        self.assertFalse(answer['capped'])
        self.assertIsNone(answer['refused'])

    def test_guarded_classes_kev_and_urgent_are_not_counted(self):
        self._finding(tags=['secret'])
        self._finding(tags=['license'])
        self._finding(kev_listed=True, cve='CVE-2024-0003')
        self._finding(risk_level='urgent', cve='CVE-2024-0004')
        answer = self._json(self._form())
        self.assertEqual((answer['count'], answer['sample']), (0, []))

    def test_a_project_scope_counts_only_that_project_and_a_product_scope_its_portfolio(self):
        self._finding()
        self._finding(test_id=self.test_b, cve='CVE-2024-0005')
        self.assertEqual(self._json(self._form(target_type='project', target_id=[str(self.project_a)]))['count'], 1)
        self.assertEqual(self._json(self._form(target_type='product', target_id=[str(self.portfolio_b)]))['count'], 1)
        both = self._form(target_type='project', target_id=[str(self.project_a), str(self.project_b)])
        self.assertEqual(self._json(both)['count'], 2)

    def test_the_risk_level_limit_and_a_cve_criterion_narrow_the_count(self):
        self._finding(risk_level='low')
        self._finding(risk_level='needs_action', cve='CVE-2024-0002')
        self.assertEqual(self._json(self._form(max_risk_level='low'))['count'], 1)
        self.assertEqual(self._json(self._form(max_risk_level='needs_action'))['count'], 2)
        only = self._json(self._form(component_name='', cve='CVE-2024-0002', max_risk_level='needs_action'))
        self.assertEqual(only['count'], 1)

    def test_a_preview_equals_the_ids_the_engine_selects_and_the_sample_shows_them(self):
        from services.risk_approval_service import preview_rule_matches
        self._mixed_fixture()
        answer = self._json(self._form())
        self.assertEqual(len(answer['sample']), 3)
        self.assertTrue({f.id for f in self.accepted} <= {row['id'] for row in answer['sample']})
        for row in answer['sample']:
            self.assertEqual(set(row), {'id', 'title', 'severity', 'url'})
            self.assertTrue(row['url'].endswith(f"/{row['id']}"))
        from types import SimpleNamespace
        rule = SimpleNamespace(rule_name='x', target_type='global', target_ids='', target_id=None, cve='',
                               component_name='lodash', max_severity='Low', max_risk_level=None)
        self.assertEqual(preview_rule_matches(self.db.session, rule)['count'], answer['count'])

    def test_the_sample_is_at_most_five(self):
        for number in range(7):
            self._finding(cve=f'CVE-2024-10{number:02d}')
        answer = self._json(self._form())
        self.assertEqual((answer['count'], len(answer['sample'])), (7, 5))

    def test_the_engine_and_the_preview_decide_through_one_function(self):
        from services import risk_approval_service as ras

        def called(fn):
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
            return {n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id
                    for n in ast.walk(tree) if isinstance(n, ast.Call)
                    and isinstance(n.func, (ast.Attribute, ast.Name))}

        for fn in (ras.run_auto_risk_acceptance_rules, ras.preview_rule_matches):
            self.assertIn('_guard_candidates', called(fn), fn.__name__)
        self.assertIn('_parse_rule', called(ras.preview_rule_matches))
        self.assertIn('_rule_candidate_query', called(ras.run_auto_risk_acceptance_rules))
        self.assertIn('_rule_candidate_query', called(ras.preview_rule_matches))
        guard = called(ras._guard_candidates)
        self.assertTrue({'_class_refusal', 'auto_action_blocker', '_finding_classes'} <= guard)

    # -- the bound ------------------------------------------------------------------------------------------------------

    def test_the_count_stops_at_the_cap_and_says_so(self):
        from services import risk_approval_service as ras
        for number in range(5):
            self._finding(cve=f'CVE-2024-20{number:02d}')
        with patch.object(ras, 'PREVIEW_COUNT_CAP', 3):
            answer = self._json(self._form())
        self.assertEqual((answer['count'], answer['capped'], answer['cap']), (3, True, 3))

    def test_exactly_the_cap_is_not_capped(self):
        from services import risk_approval_service as ras
        for number in range(3):
            self._finding(cve=f'CVE-2024-30{number:02d}')
        with patch.object(ras, 'PREVIEW_COUNT_CAP', 3):
            answer = self._json(self._form())
        self.assertEqual((answer['count'], answer['capped']), (3, False))

    def test_pages_lose_no_row(self):
        from services import risk_approval_service as ras
        for number in range(5):
            self._finding(cve=f'CVE-2024-40{number:02d}')
        with patch.object(ras, 'PREVIEW_PAGE', 2):
            answer = self._json(self._form())
        self.assertEqual((answer['count'], answer['capped']), (5, False))

    def test_the_scan_bound_stops_a_read_and_the_count_is_a_lower_bound(self):
        from services import risk_approval_service as ras
        for number in range(6):
            self._finding(cve=f'CVE-2024-50{number:02d}')
        with patch.object(ras, 'PREVIEW_PAGE', 2), patch.object(ras, 'PREVIEW_SCAN_LIMIT', 4):
            answer = self._json(self._form())
        self.assertEqual((answer['count'], answer['capped']), (4, True))

    # -- who may ask ------------------------------------------------------------------------------------------------------

    def test_a_person_without_access_may_not_preview_and_an_admin_may(self):
        self._finding()
        for form in (self._form(), self._form(target_type='project', target_id=[str(self.project_a)])):
            response = self._ask(form, uid='rp_person')
            self.assertEqual(response.status_code, 403)
            self.assertNotIn('count', response.get_json())
        self.assertEqual(self._ask(self._form()).status_code, 200)

    def test_a_visitor_who_is_not_signed_in_is_not_answered(self):
        response = self.client.post(URL, data=self._form())
        self.assertIn(response.status_code, (301, 302, 401))
        self.assertNotIn(b'count', response.get_data())

    def test_a_missing_csrf_token_is_refused(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        response = self._ask(self._form())
        self.assertEqual(response.status_code, 400)

    def test_the_route_takes_post_only(self):
        self._login()
        self.assertEqual(self.client.get(URL).status_code, 405)

    def test_an_unknown_rule_id_is_not_found(self):
        self.assertEqual(self._ask(dict(self._form(), id='999999')).status_code, 404)

    # -- failures and refusals --------------------------------------------------------------------------------------------

    def test_an_unexpected_error_answers_a_reference_and_no_exception_text(self):
        with patch('services.risk_approval_service.preview_rule_matches',
                   side_effect=RuntimeError('SELECT secret FROM n_finding -- SENTINEL-TEXT')):
            response = self._ask(self._form())
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn('SENTINEL-TEXT', body)
        self.assertNotIn('SELECT', body)
        self.assertIn('correlation_id', json.loads(body))

    def test_a_database_error_carries_no_statement_either(self):
        from sqlalchemy.exc import OperationalError
        error = OperationalError('SELECT hidden FROM n_finding WHERE x = :x', {'x': 'SENTINEL-PARAM'}, Exception('boom'))
        with patch('services.risk_approval_service.preview_rule_matches', side_effect=error):
            response = self._ask(self._form())
        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn('SENTINEL-PARAM', body)
        self.assertNotIn('hidden', body)

    def test_a_query_the_database_cancels_answers_that_counting_took_too_long(self):
        from sqlalchemy.exc import OperationalError

        class Cancelled(Exception):
            pgcode = '57014'
        error = OperationalError('SELECT 1', {}, Cancelled('canceling statement due to statement timeout'))
        with patch('services.risk_approval_service.preview_rule_matches', side_effect=error):
            answer = self._json(self._form())
        self.assertEqual((answer['refused_code'], answer['count']), ('too_slow', 0))
        self.assertIn('took too long', answer['refused'])
        self.assertNotIn('statement timeout', answer['refused'])

    def test_a_form_without_a_cve_or_a_component_is_refused_with_the_forms_own_sentence(self):
        self._finding()
        answer = self._json(self._form(component_name='', cve=''))
        self.assertEqual((answer['refused_code'], answer['count'], answer['sample']), ('no_selector', 0, []))
        self.assertEqual(answer['refused'], 'Enter a CVE, a component name, or both: a rule needs at least one.')

    def test_a_scope_without_a_target_and_an_unreadable_limit_are_refused(self):
        self._finding()
        no_target = self._json(self._form(target_type='project'))
        self.assertEqual(no_target['refused_code'], 'no_scope')
        self.assertEqual(self._json(self._form(max_severity='Bogus'))['refused_code'], 'invalid')
        self.assertEqual(self._json(self._form(max_risk_level='bogus'))['refused_code'], 'invalid')
        self.assertEqual(self._json(self._form(target_type='project', target_id=['999999']))['refused_code'], 'invalid')
        self.assertEqual(no_target['count'], 0)

    def test_an_inactive_status_is_reported_beside_the_count(self):
        self._finding()
        answer = self._json(dict(self._form(), is_active='0'))
        self.assertEqual((answer['count'], answer['inactive']), (1, True))
        self.assertFalse(self._json(dict(self._form(), is_active='1'))['inactive'])

    def test_a_preview_writes_nothing(self):
        from models.dashboard import AuditLog, AutoRiskAcceptanceRule
        from models.native import NativeFinding
        self._mixed_fixture()
        before = (self.db.session.query(AuditLog).count(), self.db.session.query(AutoRiskAcceptanceRule).count(),
                  self.db.session.query(NativeFinding).filter_by(risk_accepted=True).count())
        self._json(self._form())
        self.db.session.expire_all()
        after = (self.db.session.query(AuditLog).count(), self.db.session.query(AutoRiskAcceptanceRule).count(),
                 self.db.session.query(NativeFinding).filter_by(risk_accepted=True).count())
        self.assertEqual(before, after)

    # -- the page -------------------------------------------------------------------------------------------------------

    def test_both_modals_carry_the_preview_hooks(self):
        self._login()
        html = self.client.get('/config/rules').get_data(as_text=True)
        self.assertEqual(html.count('data-rule-preview\n'), 2)
        self.assertEqual(html.count('data-preview-url="/config/rules/preview"'), 2)
        for attribute in ('data-t-checking', 'data-t-none', 'data-t-one', 'data-t-many', 'data-t-more',
                          'data-t-atleast', 'data-t-examples', 'data-t-inactive', 'data-t-failed'):
            self.assertEqual(html.count(f'{attribute}="'), 2, attribute)
        self.assertEqual(html.count('<div class="small fw-semibold" data-preview-line'), 2)
        self.assertIn("modal.addEventListener('shown.bs.modal', refresh)", html)
        self.assertIn("form.addEventListener('change'", html)
        self.assertIn('window.setTimeout(refresh, 800)', html)       # debounced
        for box in re.findall(r'<div[^>]*data-rule-preview\n.*?</ul>', html, re.S):
            self.assertIsNone(re.search(r'\son[a-z]+=', box), box)

    def test_the_preview_words_are_in_the_turkish_catalogue(self):
        from flask_babel import force_locale, gettext
        with self.app.test_request_context('/'):
            with force_locale('tr'):
                self.assertEqual(gettext('Would accept 1 open finding'), '1 açık bulguyu kabul eder')
                self.assertEqual(gettext('Would accept {n} open findings'), '{n} açık bulguyu kabul eder')
                self.assertEqual(gettext('For example:'), 'Örneğin:')


if __name__ == '__main__':
    unittest.main()
