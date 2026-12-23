"""RETRO-02: one definition of an SLA breach, everywhere.

A breach is an open (robust-active) finding under an ENABLED SLA policy whose deadline is before today, today being
the UTC date (`SLAService.today()`). `SLAService.breach_filter` says it in SQL, `SLAService.finding_breached` in
Python; nothing else compares a deadline with today.

Before, two places answered differently (organizer decisions K1 = a, K2 = a, 2026-09-30):
- the Activity Center listed overdue findings of severities whose policy is switched off (K1);
- it and the posture page's action list measured "today" by the server's local date, not UTC (K2).
"""
import ast
import os
import pathlib
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Comparisons of a deadline that are not the breach question, by (file, function).
NOT_A_BREACH = {
    ('services/sla_service.py', '*'),                                  # the definition itself
    ('services/metrics_flow_service.py', '_sla_due_rows'),            # met/due windows of frozen outcomes
    ('services/audit_evidence_pack.py', '_collect_sla'),              # AUD-01: closed within / after the deadline
    ('services/priority_service.py', 'recompute_finding_priority'),   # "is the new deadline tighter?"
    ('services/retro_sla.py', 'plan'),                                # "is the new deadline longer?" (RETRO-01)
}


def deadline_comparisons(source, filename):
    """(function, line, text) of every ordering comparison on `sla_expiration_date` in `source`."""
    found = []

    class Visitor(ast.NodeVisitor):
        stack = []

        def visit_FunctionDef(self, node):
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Compare(self, node):
            parts = [node.left] + node.comparators
            if (any(isinstance(p, ast.Attribute) and p.attr == 'sla_expiration_date' for p in parts)
                    and any(isinstance(op, (ast.Lt, ast.Gt, ast.LtE, ast.GtE)) for op in node.ops)):
                found.append((self.stack[0] if self.stack else '', node.lineno, ast.unparse(node)))
            self.generic_visit(node)

    Visitor().visit(ast.parse(source, filename))
    return found


class BreachDefinitionDriftTest(unittest.TestCase):

    def test_no_deadline_is_compared_with_today_outside_the_definition(self):
        stray = []
        for folder in ('services', 'routes', 'utils'):
            for path in sorted((ROOT / folder).rglob('*.py')):
                rel = path.relative_to(ROOT).as_posix()
                if (rel, '*') in NOT_A_BREACH:
                    continue
                for function, line, code in deadline_comparisons(path.read_text(), rel):
                    if (rel, function) not in NOT_A_BREACH:
                        stray.append(f'{rel}:{line} [{function}] {code}')
        self.assertEqual(stray, [], 'use SLAService.breach_filter / finding_breached instead')

    def test_the_drift_check_sees_a_new_inline_comparison(self):
        fake = "def count(f, today):\n    return f.sla_expiration_date < today\n"
        self.assertEqual([c[0] for c in deadline_comparisons(fake, 'routes/fake.py')], ['count'])


class BreachDefinitionTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
            admin = User(id='rb_admin', name='rb_admin', email='rb_admin@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            portfolio = NativeProduct(name='RetroBreachPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='retrobreach-service', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Trivy Scan')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            # The Activity Center lists the user's own projects only.
            from models.native import NativeProjectMember
            db.session.add(NativeProjectMember(product_id=project.id, user_id=admin.id, access_level='owner'))
            db.session.commit()
            cls.test_id, cls.project_id = test.id, project.id

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('n_finding', 'sla_product_config', 'sla_product_type_config', 'sla_instance_config'):
                conn.execute(text(f'DELETE FROM {table}'))
        from models.native import SLAInstanceConfig
        db.session.add_all([SLAInstanceConfig(severity='High', days=30, enabled=True),
                            SLAInstanceConfig(severity='Low', days=10, enabled=False)])
        db.session.commit()
        self.local_today = date.today()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, severity='High', deadline=None, active=True):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=self.test_id, title=f'{severity} finding', severity=severity,
                                date=self.local_today - timedelta(days=60), active=active, false_p=False,
                                duplicate=False, out_of_scope=False, risk_accepted=False, risk_level='medium',
                                sla_expiration_date=deadline)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _activity_center_ids(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'rb_admin'
            sess['_fresh'] = True
        response = client.get('/api/activity-center')
        self.assertEqual(response.status_code, 200)
        return {row['id'] for row in response.get_json()['sla_breaches']}

    # -- K1: enabled policies only --------------------------------------------------------------------------------

    def test_the_activity_center_lists_only_severities_with_an_enabled_policy(self):
        enabled = self._finding('High', self.local_today - timedelta(days=5))
        disabled = self._finding('Low', self.local_today - timedelta(days=5))
        ids = self._activity_center_ids()
        self.assertIn(enabled.id, ids)
        self.assertNotIn(disabled.id, ids)

    # -- K2: today is the UTC date ----------------------------------------------------------------------------------

    def test_the_activity_center_measures_today_in_utc(self):
        due_today = self._finding('High', self.local_today)
        with patch('services.sla_service.SLAService.today', return_value=self.local_today + timedelta(days=1)):
            self.assertIn(due_today.id, self._activity_center_ids())
        with patch('services.sla_service.SLAService.today', return_value=self.local_today):
            self.assertNotIn(due_today.id, self._activity_center_ids())

    def test_the_action_list_measures_today_in_utc(self):
        from routes.dashboard import _posture_next_actions
        self._finding('High', self.local_today)
        snapshot = {'totals': {'urgent': 0, 'breaches_by_severity': {'critical': 0, 'high': 1}, 'breaches': 1,
                               'kev': 0},
                    'rows': []}

        def high_action():
            with self.app.test_request_context('/metrics/posture'):
                actions = _posture_next_actions(snapshot, {'product_id': self.project_id}, 'project')
            return next(a for a in actions if 'High findings past their SLA deadline' in a['text'])

        with patch('services.sla_service.SLAService.today', return_value=self.local_today + timedelta(days=1)):
            self.assertTrue(high_action()['target_date'].startswith('Overdue since'), high_action())
        with patch('services.sla_service.SLAService.today', return_value=self.local_today):
            self.assertEqual(high_action()['target_date'], 'No SLA target date')

    # -- one answer in SQL and in Python ----------------------------------------------------------------------------

    def test_python_and_sql_give_the_same_answer(self):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        from services.sla_service import SLAService
        today = self.local_today
        cases = [self._finding(sev, today + timedelta(days=offset), active)
                 for sev in ('High', 'Low') for offset in (-1, 0, 1) for active in (True, False)]
        cases.append(self._finding('High', None))
        sql = {fid for (fid,) in self.db.session.query(NativeFinding.id)
               .join(NativeTest, NativeFinding.test_id == NativeTest.id)
               .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
               .filter(SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, today))}
        python = {f.id for f in cases
                  if SLAService.finding_breached(f, self.project_id, session=self.db.session, today=today)}
        self.assertEqual(python, sql)
        self.assertEqual(len(sql), 1)   # High, open, deadline yesterday


if __name__ == '__main__':
    unittest.main()
