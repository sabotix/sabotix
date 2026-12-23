"""RETRO-01 part 5 (K5 = b, user 2026-09-30): lengthen existing SLA deadlines to a longer policy, as an option.

Deadlines are written at import and only ever tightened afterwards, so a policy made longer reaches new findings
only. This kind moves an open finding's deadline to today's policy when that is LATER than the stored one:
- the date is `SLAService.deadline_for_finding`'s (the function imports and RA restarts use), through the same
  days calculation (`SLAService.policy_days`), memoised per run -- the apply's own lookups too, and never past it;
- excluded, each with a reason: licence findings, no policy, no stored deadline (setting one would tighten),
  a policy that is not longer;
- the preview shows one line per policy change (old days -> new days, per severity and level) and how many findings
  leave breach, by the SLA metrics' own breach definition (`SLAService.breach_filter`);
- the audit names old -> new date and the policy; undo restores the old date only while the run's date stands.
"""
import ast
import inspect
import json
import os
import sys
import textwrap
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

KIND = 'sla_extension'


class RetroSlaTestCase(unittest.TestCase):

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
            admin = User(id='rsla_admin', name='rsla_admin', email='rsla_admin@test.com')
            admin.role = 'admin'
            db.session.add(admin)
            portfolio = NativeProduct(name='RetroSlaPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='retrosla-service', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Trivy Scan')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id, cls.project_id, cls.portfolio_id = test.id, project.id, portfolio.id

    def setUp(self):
        from models import db, User
        from services import retro_service
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.service = retro_service
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'n_finding', 'sla_product_config',
                          'sla_product_type_config', 'sla_instance_config', 'sla_risk_config'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM audit_log WHERE action = 'sla_deadline_extended'"))
        from models.native import SLAInstanceConfig
        db.session.add_all([SLAInstanceConfig(severity='High', days=90, enabled=True),
                            SLAInstanceConfig(severity='Medium', days=30, enabled=True),
                            SLAInstanceConfig(severity='Low', days=10, enabled=False)])
        db.session.commit()
        self.admin = db.session.get(User, 'rsla_admin')
        self.today = date.today()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self, severity='High', age=60, old_days=30, deadline=True, active=True, **extra):
        """Found `age` days ago, under an old policy of `old_days` days."""
        from models.native import NativeFinding
        found = self.today - timedelta(days=age)
        finding = NativeFinding(test_id=self.test_id, title=f'{severity} {age}', severity=severity, date=found,
                                active=active, false_p=False, duplicate=False, out_of_scope=False,
                                risk_accepted=False, risk_level=None,
                                sla_expiration_date=found + timedelta(days=old_days) if deadline else None, **extra)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _deadline(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding_id).sla_expiration_date

    def _apply(self, run):
        self.service.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.service.execute_apply(self.app, run.id)
        from models.retro import RetroRun
        self.db.session.expire_all()
        return self.db.session.get(RetroRun, run.id)

    # -- one definition -----------------------------------------------------------------------------------------------

    def test_the_kind_uses_the_sla_services_own_functions(self):
        from services import retro_sla, sla_service

        def called(fn):
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
            return {n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id
                    for n in ast.walk(tree) if isinstance(n, ast.Call)
                    and isinstance(n.func, (ast.Attribute, ast.Name))}

        # deadline_for_finding is policy_days + deadline_from_days; the kind uses the same two.
        self.assertLessEqual({'policy_days', 'deadline_from_days'},
                             called(sla_service.SLAService.deadline_for_finding))
        self.assertIn('plan', called(retro_sla.SlaExtensionKind.decide))
        self.assertIn('plan', called(retro_sla.SlaExtensionKind.apply))
        self.assertIn('deadline_from_days', called(retro_sla.plan))
        self.assertIn('policy_days', called(retro_sla._policy))
        self.assertIn('breach_filter', called(retro_sla.SlaExtensionKind.preview_metrics))

    def test_the_breach_filter_is_the_metrics_definition(self):
        from models.native import NativeEnvironment, NativeFinding, NativeTest
        from services.sla_service import SLAService
        late, on_time = self._finding(age=60), self._finding(age=10)
        closed = self._finding(age=60, active=False)
        disabled = self._finding(severity='Low', age=60, old_days=10)
        breached = {fid for (fid,) in self.db.session.query(NativeFinding.id)
                    .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                    .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                    .filter(SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity))}
        self.assertEqual(breached, {late.id})
        self.assertNotIn(disabled.id, breached)
        self.assertNotIn(closed.id, breached)
        self.assertNotIn(on_time.id, breached)

    # -- preview ------------------------------------------------------------------------------------------------------

    def test_preview_lists_the_policy_changes_and_who_leaves_breach(self):
        from models.native import NativeFinding
        late, on_time = self._finding(age=60), self._finding(age=10)
        self._finding(severity='Medium', age=5, old_days=30)                 # same policy: nothing to do
        self._finding(severity='Low', age=5, old_days=5)                      # policy disabled
        self._finding(age=5, deadline=False)                                  # no deadline: would tighten
        self._finding(age=5, old_days=120)                                    # stored date is already later
        self._finding(age=5, tags=['license'])                                # licence: no deadline at all
        run = self.service.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 2)
        self.assertEqual(sorted(i.finding_id for i in run.items), sorted([late.id, on_time.id]))
        self.assertEqual(json.loads(run.reasons_json), {'policy_not_longer': 2, 'no_policy': 1, 'no_deadline': 1,
                                                        'licence': 1})
        metrics = json.loads(run.metrics_json)
        self.assertEqual(metrics['leaves_breach'], 1)
        self.assertEqual(metrics['changes'], [{'severity': 'High', 'source': 'instance', 'old_days': 30,
                                               'new_days': 90, 'count': 2}])
        self.assertEqual(self._deadline(late.id), late.date + timedelta(days=30))   # nothing written

    def test_a_shorter_risk_policy_is_not_a_lengthening(self):
        from models.native import NativePrioritizationEngine, SLARiskConfig
        engine = NativePrioritizationEngine(name='retro-sla-default', is_default=True, weights={},
                                            risk_thresholds={})
        self.db.session.query(NativePrioritizationEngine).update({'is_default': False})
        self.db.session.add(engine)
        self.db.session.flush()
        self.db.session.add(SLARiskConfig(engine_id=engine.id, risk_level='urgent', days=7, enabled=True))
        self.db.session.commit()
        urgent = self._finding(age=60)
        urgent.risk_level = 'urgent'
        self.db.session.commit()
        run = self.service.preview(KIND, self.admin)
        self.assertEqual((run.eligible_count, json.loads(run.reasons_json)), (0, {'policy_not_longer': 1}))
        self.db.session.delete(engine)
        self.db.session.commit()

    def test_a_policy_change_after_the_preview_refuses_the_apply(self):
        from models.native import SLAInstanceConfig
        self._finding(age=60)
        run = self.service.preview(KIND, self.admin)
        self.db.session.query(SLAInstanceConfig).filter_by(severity='High').update({'days': 120})
        self.db.session.commit()
        with self.assertRaises(self.service.RetroRefused) as caught:
            self.service.start_apply(run.id, self.admin, confirm_count=1)
        self.assertEqual(caught.exception.code, 'settings_changed')

    # -- apply and undo -----------------------------------------------------------------------------------------------

    def test_apply_moves_the_deadline_and_says_which_policy(self):
        from models import AuditLog
        late = self._finding(age=60)
        run = self._apply(self.service.preview(KIND, self.admin))
        self.assertEqual((run.status, run.applied_count), ('applied', 1))
        new = late.date + timedelta(days=90)
        self.assertEqual(self._deadline(late.id), new)
        old = late.date + timedelta(days=30)
        self.assertEqual(run.items.one().created_ref, f'sla:{old.isoformat()}>{new.isoformat()}')
        entry = self.db.session.query(AuditLog).filter_by(action='sla_deadline_extended').one()
        self.assertEqual((entry.actor_type, entry.user_name), ('system', 'SLA policy'))
        for part in (old.isoformat(), new.isoformat(), 'High', '90 days', 'instance', f'retroactive run #{run.id}',
                     'rsla_admin@test.com'):
            self.assertIn(part, entry.detail)
        self.assertIn('High policy of 90 days', entry.detail)
        self.assertNotIn('official', entry.detail)

    def test_the_audit_names_the_severity_that_applied_and_says_when_the_official_score_raised_it(self):
        """FREV-01 part 4: a Medium finding the CVE's NVD score rates High is moved by the High policy, and the audit
        says so instead of naming the scanner's severity."""
        from models import AuditLog
        from services.cve_record_service import Authority
        finding = self._finding(severity='Medium', age=60)
        nvd = Authority(score=8.1, severity='High', version='3.1', provider='', label='NVD')
        with patch('services.effective_severity.authority_for_finding', return_value=nvd):
            run = self._apply(self.service.preview(KIND, self.admin))
        self.assertEqual((run.status, run.applied_count), ('applied', 1))
        self.assertEqual(self._deadline(finding.id), finding.date + timedelta(days=90))
        entry = self.db.session.query(AuditLog).filter_by(action='sla_deadline_extended').one()
        self.assertIn('High (official NVD score) policy of 90 days (instance)', entry.detail)
        self.assertNotIn('Medium', entry.detail)

    def test_the_severity_phrase(self):
        from services.retro_sla import severity_phrase
        self.assertEqual(severity_phrase('High', 'scanner'), 'High')
        self.assertEqual(severity_phrase('Critical', 'NVD'), 'Critical (official NVD score)')
        self.assertEqual(severity_phrase('Critical', 'NVD, Acme'), 'Critical (official NVD, Acme score)')

    def test_undo_restores_the_old_date_unless_it_moved_since(self):
        from models.native import NativeFinding
        kept, moved = self._finding(age=60), self._finding(age=50)
        run = self._apply(self.service.preview(KIND, self.admin))
        self.db.session.get(NativeFinding, moved.id).sla_expiration_date = self.today + timedelta(days=3)
        self.db.session.commit()
        self.service.start_undo(run.id, self.admin)
        self.service.execute_undo(self.app, run.id)
        from models.retro import RetroRun
        self.db.session.expire_all()
        run = self.db.session.get(RetroRun, run.id)
        self.assertEqual((run.undone_count, run.undo_skipped_count), (1, 1))
        self.assertEqual(self._deadline(kept.id), kept.date + timedelta(days=30))
        self.assertEqual(self._deadline(moved.id), self.today + timedelta(days=3))

    # -- one policy lookup per run (ultrareview, 2026-09-30) ----------------------------------------------------------

    def test_an_apply_looks_the_policy_up_once_per_project_severity_and_risk_level(self):
        from services.sla_service import SLAService
        for age in (60, 61, 62, 63):
            self._finding(age=age)
        for age in (40, 41):
            self._finding(severity='Medium', age=age, old_days=10)
        run = self.service.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 6)
        with patch.object(SLAService, 'policy_days', wraps=SLAService.policy_days) as policy_days:
            run = self._apply(run)
        self.assertEqual((run.status, run.applied_count), ('applied', 6))
        self.assertEqual(policy_days.call_count, 2)          # (project, High, none) and (project, Medium, none)

    def test_a_run_never_uses_an_earlier_runs_policy(self):
        from models.native import SLAInstanceConfig
        late = self._finding(age=60)
        self._apply(self.service.preview(KIND, self.admin))
        self.assertEqual(self._deadline(late.id), late.date + timedelta(days=90))
        self.db.session.query(SLAInstanceConfig).filter_by(severity='High').update({'days': 120})
        self.db.session.commit()
        run = self._apply(self.service.preview(KIND, self.admin))
        self.assertEqual((run.status, run.applied_count, run.skipped_count), ('applied', 1, 0))
        self.assertEqual(self._deadline(late.id), late.date + timedelta(days=120))

    # -- page and migration -------------------------------------------------------------------------------------------

    def test_the_page_shows_the_policy_lines_and_leaves_breach(self):
        self._finding(age=60), self._finding(age=10)
        self.service.preview(KIND, self.admin)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'rsla_admin'
            sess['_fresh'] = True
        body = client.get('/config/retroactive-actions/').get_data(as_text=True)
        self.assertIn('data-retro-kind="sla_extension"', body)
        self.assertIn('High, instance policy: 30 → 90 days (2 findings)', body)
        self.assertIn('1 finding leaves breach', body)
        self.assertIn('The SLA history keeps the missed outcome already recorded', body)

    def test_migration_178_is_idempotent(self):
        from services import migration_service
        migration_service._migrate_178_add_retro_run_metrics(self.app)
        with self.db.engine.connect() as conn:
            column = conn.execute(text("SELECT data_type FROM information_schema.columns WHERE table_name = "
                                       "'retro_run' AND column_name = 'metrics_json'")).scalar()
        self.assertEqual(column, 'text')


if __name__ == '__main__':
    unittest.main()
