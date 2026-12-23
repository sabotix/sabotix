"""BUG-02: pages that meant a project (NativeProject, table n_product) but
queried or wrote the portfolio (NativeProduct, table n_product_type).

After the 2026-08-21 rename `NativeProductType` is an alias of `NativeProduct`
(the portfolio), `NativeProductPrioritizationEngine` is the portfolio's engine
link and `SLAProductConfig` the portfolio's SLA table; the project ones are
`NativeProjectPrioritizationEngine` and `SLAProjectConfig`. Several pages still
used the portfolio classes where they meant projects:

- the prioritization engine edit page (500 on GET; saving projects failed);
- "recompute all" (it walked portfolio ids as if they were project ids);
- the automatic risk acceptance rules page (its "project" list was portfolios,
  so a project rule targeted whatever project had the portfolio's number) and
  the maintainer check behind it;
- the SLA page's project override and delete;
- the portfolio page's per-project SLA inputs, which showed the inherited value
  in place of the project's own override, so a save froze inherited values as
  overrides (production, 2026-09-29: 10 of 11 overridden projects).

Every fixture builds the numeric collision on purpose: project 9100 exists and
belongs to another portfolio than portfolio 9100. A test that does not collide
the ids passes on any database whose sequences have not met yet.
"""
import os
import re
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

PORTFOLIO = 9100        # "BUG02 Portfolio", owns TARGET
OTHER = 9200            # "BUG02 Other", owns COLLIDER
COLLIDER = 9100         # a project whose id equals PORTFOLIO's
TARGET = 9101           # the project the user means

ENGINE_FORM = {
    'name': 'BUG02 engine', 'description': '',
    'w_severity': '30', 'w_exploit': '20', 'w_criticality': '15', 'w_data_classification': '10',
    'w_compliance': '10', 'w_environment': '5', 'w_has_auth': '5', 'w_ext': '3', 'w_net': '2',
    't_urgent': '800', 't_needs_action': '500', 't_medium': '250',
}


class _Bug02Test(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import (NativeEnvironment, NativePrioritizationEngine, NativeProduct,
                                   NativeProject, NativeScanTool, NativeTest)
        self.db = db
        self.admin = self.user('bug02admin', 'admin')
        db.session.add_all([NativeProduct(id=PORTFOLIO, name='BUG02 Portfolio'),
                            NativeProduct(id=OTHER, name='BUG02 Other')])
        db.session.flush()
        db.session.add_all([NativeProject(id=COLLIDER, name='bug02-collider', prod_type_id=OTHER),
                            NativeProject(id=TARGET, name='bug02-target', prod_type_id=PORTFOLIO)])
        db.session.flush()
        tool = NativeScanTool(name='BUG02 Trivy')
        db.session.add(tool)
        db.session.flush()
        self.tests = {}
        for project_id in (COLLIDER, TARGET):
            env = NativeEnvironment(name='dev', product_id=project_id)
            db.session.add(env)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            self.tests[project_id] = test.id
        self.engine = NativePrioritizationEngine(
            name='BUG02 engine', is_default=False,
            weights={k: int(ENGINE_FORM[f]) for k, f in (
                ('severity', 'w_severity'), ('exploitability', 'w_exploit'), ('criticality', 'w_criticality'),
                ('data_classification', 'w_data_classification'), ('compliance', 'w_compliance'),
                ('environment', 'w_environment'), ('has_auth', 'w_has_auth'), ('external_audience', 'w_ext'),
                ('internet_accessible', 'w_net'))},
            risk_thresholds={'urgent': 800, 'needs_action': 500, 'medium': 250})
        db.session.add(self.engine)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def user(self, uid, role):
        from models import User
        from models.native import NativeAppUser
        user = User(id=uid, name=uid, email=f'{uid}@example.test')
        user.role = role
        self.db.session.add(user)
        self.db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
        self.db.session.commit()
        return user

    def client(self, user):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True
        return client

    def finding(self, project_id, title, cve='CVE-2026-0202'):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.tests[project_id], title=title, severity='Low', cve=cve,
                          component_name='libbug02', active=True, risk_accepted=False, risk_level='low',
                          mitigated=None, false_p=False, duplicate=False, out_of_scope=False, date=date.today())
        self.db.session.add(f)
        self.db.session.commit()
        return f


class PrioritizationEngineTest(_Bug02Test):

    def links(self):
        from models.native import NativeProductPrioritizationEngine, NativeProjectPrioritizationEngine
        portfolio = sorted(r.product_type_id for r in self.db.session.query(NativeProductPrioritizationEngine)
                           .filter_by(engine_id=self.engine.id))
        project = sorted(r.product_id for r in self.db.session.query(NativeProjectPrioritizationEngine)
                         .filter_by(engine_id=self.engine.id))
        return portfolio, project

    def edit_url(self):
        return f'/config/prioritization-engines/{self.engine.id}/edit'

    def test_the_edit_page_renders_projects_with_their_portfolio(self):
        res = self.client(self.admin).get(self.edit_url())
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        target = re.search(r'<input[^>]*name="projects" value="%d"[^>]*>\s*<span[^>]*>[^<]*</span>' % TARGET, html)
        self.assertIsNotNone(target, 'the project is not in the project list')
        self.assertIn('bug02-target', target.group(0))
        # SELECTOR-STD-01 P3: the Project is listed under its own Product (the group's heading names it).
        group = re.search(r'<div class="scope-multi-group" data-product="%d"[^>]*>(?:(?!scope-multi-group).)*?'
                          r'name="projects" value="%d"' % (PORTFOLIO, TARGET), html, re.S)
        self.assertIsNotNone(group, 'the project is not under its portfolio')
        self.assertIn('BUG02 Portfolio', group.group(0))
        self.assertRegex(html, r'name="products" value="%d"' % PORTFOLIO)

    def test_projects_get_project_links_and_portfolios_portfolio_links(self):
        client = self.client(self.admin)
        with patch('utils.priority_recompute.trigger_priority_recompute') as recompute:
            res = client.post(self.edit_url(), data={**ENGINE_FORM, 'assignment_scope': 'project',
                                                     'projects': [str(TARGET)]})
            self.assertEqual(res.status_code, 302)
            self.db.session.expire_all()
            self.assertEqual(self.links(), ([], [TARGET]))
            self.assertEqual({c.args[0] for c in recompute.call_args_list}, {TARGET})
            html = client.get(self.edit_url()).get_data(as_text=True)
            self.assertRegex(html, r'name="projects" value="%d"[^>]*\bchecked\b' % TARGET)
            self.assertNotRegex(html, r'name="projects" value="%d"[^>]*\bchecked\b' % COLLIDER)

            recompute.reset_mock()
            client.post(self.edit_url(), data={**ENGINE_FORM, 'assignment_scope': 'product',
                                               'products': [str(PORTFOLIO)]})
            self.db.session.expire_all()
            self.assertEqual(self.links(), ([PORTFOLIO], []))
            # The project that left the engine and the portfolio's project are re-scored; not the collider.
            self.assertEqual({c.args[0] for c in recompute.call_args_list}, {TARGET})

    def test_the_engine_list_counts_each_kind_of_link(self):
        from flask import template_rendered
        from models.native import NativeProjectPrioritizationEngine
        self.db.session.add(NativeProjectPrioritizationEngine(product_id=TARGET, engine_id=self.engine.id))
        self.db.session.commit()
        seen = {}

        def capture(sender, template, context, **extra):
            seen.update(prod=context['prod_counts'], prj=context['prj_counts'])
        template_rendered.connect(capture, self.app)
        try:
            self.assertEqual(self.client(self.admin).get('/config/prioritization-engines').status_code, 200)
        finally:
            template_rendered.disconnect(capture, self.app)
        self.assertEqual((seen['prod'][self.engine.id], seen['prj'][self.engine.id]), (0, 1))

    def test_recompute_all_walks_projects(self):
        from utils.priority_recompute import trigger_priority_recompute_all_products

        class Inline:
            def __init__(self, target, **kwargs):
                self.target = target
                self.daemon = True

            def start(self):
                self.target()

        with patch('utils.priority_recompute.threading.Thread', Inline), \
                patch('services.priority_service.recompute_findings_for_product') as recompute, \
                self.app.test_request_context('/'):
            trigger_priority_recompute_all_products()
        self.assertEqual(sorted(c.args[0] for c in recompute.call_args_list), [COLLIDER, TARGET])


class AutoRuleTest(_Bug02Test):

    def rules_page(self, client):
        res = client.get('/config/rules')
        self.assertEqual(res.status_code, 200)
        return res.get_data(as_text=True)

    def listed(self, html, name):
        """{name: id} of one of the page's JS lists, as the form builds its options."""
        block = re.search(r'const %s = \[(.*?)\];' % name, html, re.S).group(1)
        return {m.group(2): int(m.group(1)) for m in re.finditer(r'\{id: (\d+), name: "([^"]*)"\}', block)}

    def create_rule(self, client, target_type, target_id):
        return client.post('/config/rules', data={'action': 'create', 'rule_name': f'BUG02 {target_type}',
                                                  'target_type': target_type, 'target_id': str(target_id),
                                                  'cve': 'CVE-2026-0202', 'max_severity': 'Low'})

    def rules(self):
        from models.dashboard import AutoRiskAcceptanceRule
        self.db.session.expire_all()
        return [(r.target_type, r.target_ids)
                for r in self.db.session.query(AutoRiskAcceptanceRule).order_by(AutoRiskAcceptanceRule.id)]

    def test_the_rules_page_lists_projects_as_projects(self):
        html = self.rules_page(self.client(self.admin))
        self.assertEqual(self.listed(html, 'projectsData'), {'bug02-collider': COLLIDER, 'bug02-target': TARGET})
        self.assertEqual(self.listed(html, 'productsData'), {'BUG02 Other': OTHER, 'BUG02 Portfolio': PORTFOLIO})

    def test_a_project_rule_from_the_form_accepts_that_projects_findings_only(self):
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        self.finding(TARGET, 'in the target')
        self.finding(COLLIDER, 'in the collider 1')
        self.finding(COLLIDER, 'in the collider 2')
        client = self.client(self.admin)
        chosen = self.listed(self.rules_page(client), 'projectsData')['bug02-target']
        self.assertEqual(self.create_rule(client, 'project', chosen).status_code, 302)
        stats = run_auto_risk_acceptance_rules(self.db.session, dry_run=True)
        self.assertEqual((stats['rules_matched'], stats['findings_accepted']), (1, 1))

    def test_maintainer_reach_is_checked_on_the_project(self):
        from models.native import NativeProjectMember
        maintainer = self.user('bug02maint', 'user')
        collider_maintainer = self.user('bug02collmaint', 'user')
        self.db.session.add_all([
            NativeProjectMember(product_id=TARGET, user_id=maintainer.id, access_level='maintainer'),
            NativeProjectMember(product_id=COLLIDER, user_id=collider_maintainer.id, access_level='maintainer')])
        self.db.session.commit()
        self.create_rule(self.client(collider_maintainer), 'project', TARGET)
        self.assertEqual(self.rules(), [])
        self.create_rule(self.client(maintainer), 'project', TARGET)
        self.assertEqual(self.rules(), [('project', str(TARGET))])
        # A portfolio rule needs maintainer on every project of the portfolio (fail closed).
        res = self.create_rule(self.client(collider_maintainer), 'product', PORTFOLIO)
        self.assertEqual(res.status_code, 302)
        self.create_rule(self.client(maintainer), 'product', PORTFOLIO)
        self.assertEqual(self.rules(), [('project', str(TARGET)), ('product', str(PORTFOLIO))])


class SlaTest(_Bug02Test):

    def test_project_settings_audit_failure_rolls_back_lifecycle_sla_and_clone_token(self):
        from sqlalchemy import event
        from models import AuditLog, SystemSetting
        from models.native import NativeProject, SLAProjectConfig
        client = self.client(self.admin)
        token_key = f'CLONE_TOKEN_PROJECT_{TARGET}'

        def reject_audit(_mapper, _connection, row):
            if row.action == 'product_settings_update':
                raise RuntimeError('audit insert refused')

        event.listen(AuditLog, 'before_insert', reject_audit)
        try:
            response = client.post(f'/project/{TARGET}/settings',
                                   data={'out_of_development': '1', 'sla_critical': '3',
                                         'clone_token': 'atomic-project-token'})
        finally:
            event.remove(AuditLog, 'before_insert', reject_audit)
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeProject, TARGET).out_of_development)
        self.assertEqual(self.db.session.query(SLAProjectConfig).filter_by(product_id=TARGET).count(), 0)
        self.assertIsNone(self.db.session.get(SystemSetting, token_key))
        self.assertEqual(self.db.session.query(AuditLog).filter(
            AuditLog.action.in_(['product_settings_update', 'project_clone_token_set'])).count(), 0)


    def overrides(self):
        from models.native import SLAProductConfig, SLAProjectConfig
        self.db.session.expire_all()
        portfolio = sorted((r.product_type_id, r.severity, r.days) for r in self.db.session.query(SLAProductConfig))
        project = sorted((r.product_id, r.severity, r.days) for r in self.db.session.query(SLAProjectConfig))
        return portfolio, project

    def test_the_sla_page_project_override_is_a_project_override(self):
        client = self.client(self.admin)
        html = client.get('/config/sla').get_data(as_text=True)
        select = re.search(r'<select[^>]*id="targetSelectProd".*?</select>', html, re.S).group(0)
        self.assertIn(f'value="{TARGET}">bug02-target', select)
        self.assertNotIn('BUG02 Portfolio', select)
        res = client.post('/config/sla/product', data={'product_id': str(TARGET), 'severity': 'High', 'days': '7'})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.overrides(), ([], [(TARGET, 'High', 7)]))
        from models.native import SLAProjectConfig
        row = self.db.session.query(SLAProjectConfig).one()
        client.post(f'/config/sla/product/{row.id}/delete')
        self.assertEqual(self.overrides(), ([], []))

    def seed(self):
        """Instance SLAs as production has them: Info is disabled (no SLA) with
        0 days, as the migration seeds it."""
        from models.native import SLAInstanceConfig, SLAProductConfig, SLAProjectConfig
        for severity, days, enabled in (('Critical', 5, True), ('High', 30, True), ('Medium', 60, True),
                                        ('Low', 90, True), ('Info', 0, False)):
            row = self.db.session.query(SLAInstanceConfig).filter_by(severity=severity).first()
            if row is None:
                row = SLAInstanceConfig(severity=severity)
                self.db.session.add(row)
            row.days, row.enabled = days, enabled
        # The target's portfolio overrides High; the target itself overrides Critical.
        self.db.session.add(SLAProductConfig(product_type_id=PORTFOLIO, severity='High', days=20))
        self.db.session.add(SLAProjectConfig(product_id=TARGET, severity='Critical', days=2))
        self.db.session.commit()

    def sla_inputs(self, html, project_id):
        """{severity: value} of the SLA inputs in `project_id`'s settings form."""
        form = re.search(r'<form action="[^"]*/project/%d/settings".*?</form>' % project_id, html, re.S).group(0)
        return {m.group(1): m.group(2) for m in
                re.finditer(r'name="sla_(\w+)"\s+value="([^"]*)"', form)}

    def test_the_portfolio_page_shows_each_projects_own_override(self):
        self.seed()
        html = self.client(self.admin).get(f'/product/{PORTFOLIO}').get_data(as_text=True)
        # Info inherits the instance's disabled SLA: no SLA, an empty field -- not the row's 0 days.
        self.assertEqual(self.sla_inputs(html, TARGET),
                         {'critical': '2', 'high': '20', 'medium': '60', 'low': '90', 'info': ''})

    def test_saving_the_page_as_shown_keeps_real_overrides_and_adds_none(self):
        from models.dashboard import AuditLog
        self.seed()
        client = self.client(self.admin)
        for page in (f'/product/{PORTFOLIO}', f'/project/{TARGET}'):
            with self.subTest(page=page):
                shown = self.sla_inputs(client.get(page).get_data(as_text=True), TARGET)
                client.post(f'/project/{TARGET}/settings', data={f'sla_{k}': v for k, v in shown.items()})
                self.assertEqual(self.overrides(), ([(PORTFOLIO, 'High', 20)], [(TARGET, 'Critical', 2)]))

        # Back to the inherited value: the override goes; a changed value is one row, audited old -> new.
        client.post(f'/project/{TARGET}/settings', data={'sla_critical': '5', 'sla_high': '20', 'sla_medium': '45',
                                                        'sla_low': '90', 'sla_info': ''})
        self.assertEqual(self.overrides(), ([(PORTFOLIO, 'High', 20)], [(TARGET, 'Medium', 45)]))
        detail = (self.db.session.query(AuditLog).filter_by(action='product_settings_update')
                  .order_by(AuditLog.id.desc()).first().detail)
        self.assertIn('Critical 2 -> inherited (5)', detail)
        self.assertIn('Medium inherited (60) -> 45', detail)
        self.assertNotIn('High', detail)

    def test_a_disabled_inherited_sla_is_not_frozen_as_a_zero_day_override(self):
        """Production shape: instance Info is disabled with 0 days. The forms showed
        0 and a save stored an enabled Info=0 override, so the project's Info
        findings were due the day they were found. 0 days is no longer
        accepted at all (SLA-DAYS-BOUNDS)."""
        from services.sla_service import SLAService
        self.seed()
        client = self.client(self.admin)
        shown = self.sla_inputs(client.get(f'/project/{TARGET}').get_data(as_text=True), TARGET)
        client.post(f'/project/{TARGET}/settings', data={f'sla_{k}': v for k, v in shown.items()})
        self.assertIsNone(SLAService.get_sla_days('Info', TARGET, self.db.session))
        # SLA-DAYS-BOUNDS: 0 days is refused, whoever enters it (every new finding would be born breached).
        client.post(f'/project/{TARGET}/settings', data={**{f'sla_{k}': v for k, v in shown.items()}, 'sla_info': '0'})
        self.assertIsNone(SLAService.get_sla_days('Info', TARGET, self.db.session))
        client.post(f'/project/{TARGET}/settings', data={**{f'sla_{k}': v for k, v in shown.items()}, 'sla_info': '30'})
        self.assertEqual(SLAService.get_sla_days('Info', TARGET, self.db.session), 30)
        from models.dashboard import AuditLog
        detail = (self.db.session.query(AuditLog).filter_by(action='product_settings_update')
                  .order_by(AuditLog.id.desc()).first().detail)
        self.assertIn('Info inherited (no SLA) -> 30', detail)

    def test_an_empty_field_uses_the_inherited_value(self):
        self.seed()
        self.client(self.admin).post(f'/project/{TARGET}/settings', data={'sla_critical': ''})
        self.assertEqual(self.overrides(), ([(PORTFOLIO, 'High', 20)], []))


if __name__ == '__main__':
    unittest.main()
