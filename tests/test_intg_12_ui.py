"""INTG-12 part B: the interface of the issue rules (routes/issue_rules.py, templates/issue_rules/,
templates/projects/_issue_rules.html, the finding page's card).

- Who may do what: the list is for admin and sec_admin; a Project's owner writes its rules (from the Project Settings
  window); a maintainer or developer reads them; a person whose grants do not reach the Project sees nothing -- and an
  empty scope (`[]`) is "sees nothing", never "no restriction" (`None`).
- A refusal of the engine (a grouping this build cannot do, a bad CWE) is a field error and a 400, never a 500.
- The preview is a GET and writes nothing: no decision, no outbox row, no classification, no audit row.
- Going live, Evaluate again and Delete need their own confirmation box; none works from a bare POST.
- The reason sentences, the finding page's card in each state, the exclusion buttons, the Project Settings section, the
  Integrations list's count; no raw colour, inline script or untranslated text in what part B added.
"""
import os
import re
import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg12_support import RuleCase, naive_utc_now  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JSON = {'Accept': 'application/json'}


class UiCase(RuleCase):

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeProject
        outsider = User(id='intg12ui-outsider', name='Outsider', email='intg12ui-outsider@example.com')
        outsider.role = 'user'
        self.db.session.add(outsider)
        self.db.session.commit()
        self.people['outsider'] = outsider
        self.portfolio_id = self.db.session.get(NativeProject, self.project_id).prod_type_id

    # -- helpers ---------------------------------------------------------------------------------------------------

    def get(self, who, path, **kwargs):
        return self.client_for(self.people[who]).get(path, **kwargs)

    def post(self, who, path, data=None, **kwargs):
        return self.client_for(self.people[who]).post(path, data=data or {}, **kwargs)

    def rule_form(self, **overrides):
        data = {'rule_name': 'UI rule', 'scope_type': 'project', 'scope_project': str(self.project_id),
                'severities': ['High'], 'min_age_days': '1', 'daily_cap': '20', 'grouping': 'none', 'enabled': 'on'}
        data.update(overrides)
        return data

    def rules(self):
        from models.native import NativeIssueRule
        self.db.session.expire_all()
        return self.db.session.query(NativeIssueRule).order_by(NativeIssueRule.id).all()

    def counts_of_writes(self):
        """Row counts of every table a preview must leave alone."""
        tables = ('n_issue_rule', 'n_issue_rule_decision', 'n_issue_rule_exclusion', 'n_lifecycle_outbox', 'audit_log',
                  'finding_classification', 'issue_link')
        return {t: self.db.session.execute(self.db.text(f'SELECT count(*) FROM {t}')).scalar() for t in tables}


class AccessTest(UiCase):

    def test_the_list_is_for_admin_and_sec_admin(self):
        self.make_rule(name='Visible rule')
        for who, status in (('admin', 200), ('sec_admin', 200), ('owner', 403), ('maintainer', 403),
                            ('developer', 403), ('outsider', 403)):
            response = self.get(who, '/issue-rules/')
            self.assertEqual(response.status_code, status, who)
        page = self.get('admin', '/issue-rules/').get_data(as_text=True)
        self.assertIn('Visible rule', page)
        self.assertIn('data-rule-row', page)

    def test_the_sidebar_entry_is_for_admin_and_sec_admin(self):
        for who, shown in (('admin', True), ('sec_admin', True), ('owner', False), ('developer', False)):
            page = self.get(who, '/').get_data(as_text=True)
            self.assertEqual('/issue-rules/' in page, shown, who)

    def test_the_new_form_is_for_staff_or_for_whoever_may_write_the_project(self):
        pid = self.project_id
        for who, path, status in (('admin', '/issue-rules/new', 200), ('sec_admin', '/issue-rules/new', 200),
                                  ('owner', '/issue-rules/new', 403), ('owner', f'/issue-rules/new?project={pid}', 200),
                                  ('maintainer', f'/issue-rules/new?project={pid}', 403),
                                  ('developer', f'/issue-rules/new?project={pid}', 403),
                                  ('outsider', f'/issue-rules/new?project={pid}', 403)):
            self.assertEqual(self.get(who, path).status_code, status, (who, path))

    def test_a_project_rule_is_seen_by_everyone_whose_grants_reach_the_project_and_by_nobody_else(self):
        rule_id = self.make_rule(name='Project rule')
        for who, status in (('admin', 200), ('sec_admin', 200), ('owner', 200), ('maintainer', 200),
                            ('developer', 200), ('outsider', 404)):
            self.assertEqual(self.get(who, f'/issue-rules/{rule_id}').status_code, status, who)

    def test_a_portfolio_rule_is_for_admin_and_sec_admin_only(self):
        rule_id = self.make_rule(name='Portfolio rule', scope_type='portfolio', scope_id=self.portfolio_id)
        for who, status in (('admin', 200), ('sec_admin', 200), ('owner', 404), ('maintainer', 404),
                            ('developer', 404)):
            self.assertEqual(self.get(who, f'/issue-rules/{rule_id}').status_code, status, who)
            self.assertEqual(self.get(who, f'/issue-rules/{rule_id}/edit').status_code, 200 if status == 200 else 404, who)

    def test_editing_needs_write_access(self):
        rule_id = self.make_rule()
        for who, status in (('admin', 200), ('sec_admin', 200), ('owner', 200), ('maintainer', 403),
                            ('developer', 403), ('outsider', 404)):
            self.assertEqual(self.get(who, f'/issue-rules/{rule_id}/edit').status_code, status, who)

    def test_an_empty_scope_is_nothing_and_none_is_everything(self):
        from routes.dashboard import reader_product_scope
        from services import issue_rule_view_service as view
        rule_id = self.make_rule()
        finding = self.make_finding('visible')
        self.run_rules()
        outsider, admin = self.people['outsider'], self.people['admin']
        self.assertEqual(reader_product_scope(outsider), [])
        self.assertIsNone(reader_product_scope(admin))
        rule = self.rule(rule_id)
        self.assertIsNone(view.rule_access(outsider, rule))
        self.assertEqual(view.rule_access(admin, rule), 'write')
        rows_all, total_all = view.decision_rows(self.db.session, rule, None, 'all', 1)
        rows_none, total_none = view.decision_rows(self.db.session, rule, [], 'all', 1)
        self.assertEqual([r['finding_id'] for r in rows_all], [finding])
        self.assertEqual((rows_none, total_none), ([], 0), 'an empty scope shows no decision')
        self.assertEqual(view.decision_counts(self.db.session, rule_id, [])['all'], 0)
        self.assertEqual(view.decision_counts(self.db.session, rule_id, None)['all'], 1)

    def test_the_detail_page_shows_decisions_of_the_viewers_projects_only(self):
        from models.native import NativeEnvironment, NativeProject, NativeTest
        from models.native import NativeFinding, NativeScanTool
        from datetime import date
        rule_id = self.make_rule(name='Portfolio-wide', scope_type='portfolio', scope_id=self.portfolio_id)
        mine = self.make_finding('in my project')
        # A second Project of the same portfolio that the owner has no grant on.
        other = NativeProject(name='other-project', prod_type_id=self.portfolio_id)
        self.db.session.add(other)
        self.db.session.flush()
        env = NativeEnvironment(name='env2', product_id=other.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        hidden = NativeFinding(test_id=test.id, title='in the other project', severity='High', date=date.today(),
                               active=True, verified=False, risk_level='needs_action', priority=500,
                               created=naive_utc_now() - timedelta(days=3))
        self.db.session.add(hidden)
        self.db.session.commit()
        from models.native import NativeIssueRuleDecision
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=mine, outcome='would_create',
                                                    decided_at=naive_utc_now()))
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=hidden.id, outcome='would_create',
                                                    decided_at=naive_utc_now()))
        self.db.session.commit()
        page = self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True)
        self.assertIn('in my project', page)
        self.assertIn('in the other project', page)
        # The owner cannot open a portfolio rule at all; the rule of a Project they own shows only that Project.
        from services import issue_rule_view_service as view
        rows, total = view.decision_rows(self.db.session, self.rule(rule_id), [self.project_id], 'all', 1)
        self.assertEqual([r['title'] for r in rows], ['in my project'])
        self.assertEqual(total, 1)


class WriteTest(UiCase):

    def test_an_administrator_creates_a_rule_in_dry_run_and_it_is_audited(self):
        response = self.post('admin', '/issue-rules/new', self.rule_form(mode='live'))
        self.assertEqual(response.status_code, 302)
        rule, = self.rules()
        self.assertEqual((rule.name, rule.mode, rule.scope_type, rule.scope_id, rule.enabled),
                         ('UI rule', 'dry_run', 'project', self.project_id, True))
        self.assertEqual(rule.severities, ['High'])
        self.assertEqual(len(self.audits('issue_rule_create')), 1)
        self.assertIn(f'/issue-rules/{rule.id}', response.headers['Location'])

    def test_a_portfolio_rule_comes_from_the_portfolio_select(self):
        response = self.post('sec_admin', '/issue-rules/new', self.rule_form(
            scope_type='portfolio', scope_portfolio=str(self.portfolio_id), scope_project=''))
        self.assertEqual(response.status_code, 302)
        rule, = self.rules()
        self.assertEqual((rule.scope_type, rule.scope_id), ('portfolio', self.portfolio_id))

    def test_a_rule_saved_with_the_enabled_box_off_is_disabled_and_audited(self):
        data = self.rule_form()
        data.pop('enabled')
        self.post('admin', '/issue-rules/new', data)
        rule, = self.rules()
        self.assertFalse(rule.enabled)
        self.assertEqual(len(self.audits('issue_rule_disable')), 1)

    def test_an_owner_writes_a_rule_for_the_project_from_the_window_and_the_section_comes_back(self):
        data = self.rule_form(return_project=str(self.project_id), scope_type='portfolio',
                              scope_portfolio=str(self.portfolio_id))
        response = self.post('owner', '/issue-rules/new', data, headers=JSON)
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body['ok'])
        self.assertIn('data-issue-rules-section', body['html'])
        self.assertIn('UI rule', body['html'])
        rule, = self.rules()
        # The window fixes the scope to its Project, whatever the form said.
        self.assertEqual((rule.scope_type, rule.scope_id, rule.mode), ('project', self.project_id, 'dry_run'))
        self.assertEqual(self.audits('issue_rule_create')[0].user_email, self.people['owner'].email)

    def test_a_maintainer_a_developer_and_an_outsider_write_nothing(self):
        for who in ('maintainer', 'developer', 'outsider'):
            response = self.post(who, '/issue-rules/new', self.rule_form(return_project=str(self.project_id)),
                                 headers=JSON)
            self.assertIn(response.status_code, (403, 404), who)
        self.assertEqual(self.rules(), [])

    def test_an_owner_cannot_write_for_a_project_they_do_not_own(self):
        response = self.post('owner', '/issue-rules/new', self.rule_form(project='999999'))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.rules(), [])

    def test_the_component_grouping_is_saved_since_part_c(self):
        """Part B was written while part A refused the grouping; part C implements it (merge of intg-12-b into
        intg-12-d), so the form saves it, and an unknown grouping is still a field error."""
        response = self.post('admin', '/issue-rules/new', self.rule_form(grouping='component_version'))
        self.assertEqual(response.status_code, 302)
        rule, = self.rules()
        self.assertEqual(rule.grouping, 'component_version')
        refused = self.post('admin', '/issue-rules/new', self.rule_form(grouping='bogus'))
        self.assertEqual(refused.status_code, 400)
        self.assertIn('data-field-error="grouping"', refused.get_data(as_text=True))
        self.assertEqual(len(self.rules()), 1)

    def test_other_refusals_land_on_their_field(self):
        cases = (('cwes', dict(cwes='not-a-cwe')), ('epss_min', dict(epss_min='700')),
                 ('daily_cap', dict(daily_cap='0')), ('name', dict(rule_name='')),
                 ('scanners', dict(scanners=['no such scanner'])))
        for field, overrides in cases:
            response = self.post('admin', '/issue-rules/new', self.rule_form(**overrides))
            self.assertEqual(response.status_code, 400, field)
            self.assertIn(f'data-field-error="{field}"', response.get_data(as_text=True), field)
        self.assertEqual(self.rules(), [])

    def test_a_rule_is_changed_but_its_scope_and_mode_are_not(self):
        rule_id = self.make_rule(name='Before', mode='live')
        response = self.post('admin', f'/issue-rules/{rule_id}/edit', self.rule_form(
            rule_name='After', mode='dry_run', scope_type='portfolio', scope_portfolio=str(self.portfolio_id),
            daily_cap='7', severities=['Critical', 'High'], confirmed_live_change='1'))
        self.assertEqual(response.status_code, 302)
        rule = self.rule(rule_id)
        self.assertEqual((rule.name, rule.mode, rule.scope_type, rule.daily_cap, rule.severities),
                         ('After', 'live', 'project', 7, ['Critical', 'High']))
        self.assertEqual(len(self.audits('issue_rule_update')), 1)

    def test_changing_a_live_rules_criteria_or_limit_needs_its_box(self):
        """Review of part B, note 2: widening a live rule is confirmed like going live. Without the box the save is
        refused at the form with a sentence; the name alone changes without it; a dry-run rule draws no box."""
        rule_id = self.make_rule(name='Before', mode='live', severities=['Critical'], daily_cap=5)
        form = self.get('admin', f'/issue-rules/{rule_id}/edit').get_data(as_text=True)
        self.assertIn('name="confirmed_live_change"', form)
        for change in (dict(severities=['Critical', 'High'], daily_cap='5'), dict(severities=['Critical'],
                                                                                   daily_cap='500')):
            response = self.post('admin', f'/issue-rules/{rule_id}/edit', self.rule_form(rule_name='Before', **change))
            self.assertEqual(response.status_code, 400, change)
            page = response.get_data(as_text=True)
            self.assertIn('data-field-error="live_change"', page)
            self.assertIn('This rule is live. Tick the box to confirm the change', page)
            rule = self.rule(rule_id)
            self.assertEqual((rule.severities, rule.daily_cap), (['Critical'], 5))
        self.assertEqual(self.audits('issue_rule_update'), [])
        renamed = self.post('admin', f'/issue-rules/{rule_id}/edit', self.rule_form(
            rule_name='After', severities=['Critical'], daily_cap='5'))
        self.assertEqual(renamed.status_code, 302)
        self.assertEqual(self.rule(rule_id).name, 'After')
        confirmed = self.post('admin', f'/issue-rules/{rule_id}/edit', self.rule_form(
            rule_name='After', severities=['Critical', 'High'], daily_cap='5', confirmed_live_change='1'))
        self.assertEqual(confirmed.status_code, 302)
        self.assertEqual(self.rule(rule_id).severities, ['Critical', 'High'])
        dry_id = self.make_rule(name='Dry', mode='dry_run')
        self.assertNotIn('name="confirmed_live_change"',
                         self.get('admin', f'/issue-rules/{dry_id}/edit').get_data(as_text=True))
        # The window draws the box for a live rule too.
        section = self.get('owner', f'/issue-rules/project/{self.project_id}/section',
                           query_string={'edit': str(rule_id)}, headers=JSON).get_json()['html']
        self.assertIn('name="confirmed_live_change"', section)

    def test_going_live_needs_its_own_confirmation_and_clears_the_dry_run_decisions(self):
        from models.native import NativeIssueRuleDecision
        finding = self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(finding, 'would_create', None)])
        # No box, a box for another action: nothing changes.
        self.post('admin', f'/issue-rules/{rule_id}/mode', {'mode': 'live'})
        self.post('admin', f'/issue-rules/{rule_id}/mode', {'mode': 'live', 'confirmed_reset': '1'})
        self.assertEqual(self.rule(rule_id).mode, 'dry_run')
        self.assertEqual(self.audits('issue_rule_mode_change'), [])
        response = self.post('admin', f'/issue-rules/{rule_id}/mode', {'mode': 'live', 'confirmed_mode': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.rule(rule_id).mode, 'live')
        self.assertEqual(self.db.session.query(NativeIssueRuleDecision).filter_by(rule_id=rule_id).count(), 0)
        self.assertEqual(len(self.audits('issue_rule_mode_change')), 1)
        # Back to dry run asks nothing.
        self.post('admin', f'/issue-rules/{rule_id}/mode', {'mode': 'dry_run'})
        self.assertEqual(self.rule(rule_id).mode, 'dry_run')
        self.assertEqual(len(self.audits('issue_rule_mode_change')), 2)

    def test_a_maintainer_cannot_change_the_mode_and_the_owner_can(self):
        rule_id = self.make_rule(mode='dry_run')
        self.assertEqual(self.post('maintainer', f'/issue-rules/{rule_id}/mode',
                                   {'mode': 'live', 'confirmed_mode': '1'}).status_code, 403)
        self.assertEqual(self.post('owner', f'/issue-rules/{rule_id}/mode',
                                   {'mode': 'live', 'confirmed_mode': '1'}).status_code, 302)
        self.assertEqual(self.rule(rule_id).mode, 'live')

    def test_evaluate_again_and_delete_need_their_boxes(self):
        finding = self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        self.run_rules()
        self.post('admin', f'/issue-rules/{rule_id}/reset', {})
        self.post('admin', f'/issue-rules/{rule_id}/reset', {'confirmed_delete': '1'})
        self.assertEqual(self.decisions(rule_id), [(finding, 'would_create', None)])
        self.post('admin', f'/issue-rules/{rule_id}/reset', {'confirmed_reset': '1'})
        self.assertEqual(self.decisions(rule_id), [])
        self.assertEqual(len(self.audits('issue_rule_decision_reset')), 1)
        self.post('admin', f'/issue-rules/{rule_id}/delete', {})
        self.assertEqual(len(self.rules()), 1)
        response = self.post('admin', f'/issue-rules/{rule_id}/delete', {'confirmed_delete': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.rules(), [])
        self.assertEqual(len(self.audits('issue_rule_delete')), 1)

    def test_the_window_answers_a_mode_change_and_a_delete_with_the_section(self):
        rule_id = self.make_rule(mode='dry_run')
        response = self.post('owner', f'/issue-rules/{rule_id}/mode',
                             {'mode': 'live', 'confirmed_mode': '1', 'return_project': str(self.project_id)},
                             headers=JSON)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-issue-rules-section', response.get_json()['html'])
        self.assertEqual(self.rule(rule_id).mode, 'live')
        response = self.post('owner', f'/issue-rules/{rule_id}/delete',
                             {'confirmed_delete': '1', 'return_project': str(self.project_id)}, headers=JSON)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        self.assertEqual(self.rules(), [])


class PreviewTest(UiCase):

    def preview(self, who='admin', **params):
        query = {'scope_type': 'project', 'scope_project': str(self.project_id), 'min_age_days': '1',
                 'daily_cap': '20'}
        query.update(params)
        return self.get(who, '/issue-rules/preview', query_string=query, headers=JSON)

    def test_the_preview_says_what_would_open_and_why_the_rest_would_not(self):
        from models.native import NativeIssueRuleExclusion
        openable = self.make_finding('openable')
        linked = self.make_finding('linked')
        self.link(linked, number='198')
        excluded = self.make_finding('excluded')
        self.db.session.add(NativeIssueRuleExclusion(finding_id=excluded, user_id=self.people['owner'].id))
        self.db.session.commit()
        pending = self.make_finding('pending')
        self.risk_acceptance(pending, status='pending')
        young = self.make_finding('young', age_days=0)
        closed = self.make_finding('closed', false_p=True)
        result = self.preview().get_json()
        self.assertTrue(result['ok'])
        html = result['html']
        self.assertEqual(re.findall(r'data-preview-row="would_open" data-finding="(\d+)"', html), [str(openable)])
        reasons = dict(re.findall(r'data-finding="(\d+)" data-reason="([a-z_]+)"', html))
        self.assertEqual(reasons[str(linked)], 'already_linked')
        self.assertEqual(reasons[str(excluded)], 'person_excluded')
        self.assertEqual(reasons[str(pending)], 'pending_risk_acceptance')
        self.assertEqual(reasons[str(young)], 'too_young')
        self.assertNotIn(str(closed), reasons, 'a closed finding is not a match')
        self.assertIn('Already has issue #198, so no second issue is opened.', html)
        self.assertIn('Reads only, nothing is changed', html)

    def test_the_preview_writes_nothing(self):
        for index in range(3):
            self.make_finding(f'f{index}', component=f'lib{index}')
        linked = self.make_finding('linked')
        self.link(linked)
        rule_id = self.make_rule(mode='dry_run', categories=['package'])
        before = self.counts_of_writes()
        for params in ({}, {'severities': 'High'}, {'categories': 'package'}, {'rule_id': str(rule_id)},
                       {'epss_min': '0.5', 'kev_only': 'on'}, {'cwes': 'CWE-89'}):
            self.assertEqual(self.preview(**params).status_code, 200, params)
            self.assertEqual(self.preview(**params).get_json()['ok'], True, params)
        self.assertEqual(self.counts_of_writes(), before)
        # Not even through the HTML answer.
        plain = self.get('admin', '/issue-rules/preview', query_string={
            'scope_type': 'project', 'scope_project': str(self.project_id)})
        self.assertEqual(plain.status_code, 200)
        self.assertIn('data-rule-preview', plain.get_data(as_text=True))
        self.assertEqual(self.counts_of_writes(), before)

    def test_the_preview_works_while_automatic_issues_are_switched_off(self):
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.make_finding('a')
        html = self.preview().get_json()['html']
        self.assertEqual(len(re.findall(r'data-preview-row="would_open"', html)), 1)

    def test_the_component_grouping_previews_since_part_c(self):
        """Part C implements the grouping (see the write test): the preview answers instead of an error."""
        self.make_finding('a')
        response = self.preview(grouping='component_version')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        self.assertNotIn('data-preview-error', response.get_json()['html'])

    def test_the_daily_limit_holds_findings_back_in_priority_order(self):
        first = self.make_finding('first', priority=900)
        second = self.make_finding('second', priority=100)
        html = self.preview(daily_cap='1').get_json()['html']
        self.assertEqual(re.findall(r'data-preview-row="would_open" data-finding="(\d+)"', html), [str(first)])
        self.assertIn(f'data-finding="{second}" data-reason="daily_cap"', html)
        self.assertIn('daily limit of 1 issues', html)

    def test_a_project_without_a_target_skips_every_finding_with_its_reason(self):
        self.make_finding('a')
        from models.native import NativeIssueTrackerBinding
        self.db.session.query(NativeIssueTrackerBinding).delete()
        self.db.session.commit()
        html = self.preview().get_json()['html']
        self.assertNotIn('data-preview-row="would_open"', html)
        self.assertIn('data-reason="no_binding"', html)
        self.assertIn('This project has no issue tracker target. Bind one in Project Settings.', html)

    def test_who_may_preview_what(self):
        self.make_finding('a')
        self.assertEqual(self.preview('owner').status_code, 200)
        self.assertEqual(self.preview('developer').status_code, 200)
        self.assertEqual(self.preview('outsider').status_code, 403)
        portfolio = {'scope_type': 'portfolio', 'scope_portfolio': str(self.portfolio_id), 'scope_project': ''}
        self.assertEqual(self.preview('admin', **portfolio).status_code, 200)
        self.assertEqual(self.preview('owner', **portfolio).status_code, 403)
        self.assertEqual(self.preview('developer', **portfolio).status_code, 403)

    def test_the_preview_shows_findings_of_the_viewers_projects_only(self):
        from routes.dashboard import reader_product_scope
        from services import issue_rule_view_service as view
        self.make_finding('a')
        values = {'scope_type': 'project', 'scope_id': str(self.project_id)}
        self.assertEqual(view.preview(self.db.session, self.people['developer'], values)['issues'], 1)
        self.assertIn('error', view.preview(self.db.session, self.people['outsider'], values))
        self.assertEqual(reader_product_scope(self.people['outsider']), [])

    def test_the_rule_page_counts_what_waits_for_the_next_run(self):
        rule_id = self.make_rule(mode='live')
        excluded = self.make_finding('excluded')
        from models.native import NativeIssueRuleExclusion
        self.db.session.add(NativeIssueRuleExclusion(finding_id=excluded, user_id=None))
        self.db.session.commit()
        pending = self.make_finding('pending')
        self.risk_acceptance(pending, status='pending')
        before = self.counts_of_writes()
        page = self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True)
        self.assertIn('data-rule-waiting', page)
        self.assertIn('Excluded by a person', page)
        self.assertIn('Risk acceptance pending', page)
        self.assertEqual(self.counts_of_writes(), before, 'opening the rule page writes nothing')


class DetailTest(UiCase):

    def page(self, rule_id, **params):
        return self.get('admin', f'/issue-rules/{rule_id}', query_string=params).get_data(as_text=True)

    def test_decisions_are_paged_and_filtered(self):
        for index in range(27):
            self.make_finding(f'finding {index:02d}', priority=900 - index)
        linked = self.make_finding('already linked')
        rule_id = self.make_rule(mode='dry_run', daily_cap=200)
        self.run_rules()
        # One of the decisions is a skip (what a second rule records for a finding the first one owes).
        from models.native import NativeIssueRuleDecision
        self.db.session.query(NativeIssueRuleDecision).filter_by(rule_id=rule_id, finding_id=linked).update(
            {'outcome': 'skipped', 'reason': 'already_linked'})
        self.db.session.commit()
        from services import issue_rule_view_service as view
        rule = self.rule(rule_id)
        counts = view.decision_counts(self.db.session, rule_id, None)
        self.assertEqual(counts, {'all': 28, 'opened': 27, 'skipped': 1, 'failed': 0})
        first, total = view.decision_rows(self.db.session, rule, None, 'all', 1)
        second, _ = view.decision_rows(self.db.session, rule, None, 'all', 2)
        self.assertEqual((len(first), len(second), total), (25, 3, 28))
        self.assertFalse({r['finding_id'] for r in first} & {r['finding_id'] for r in second})
        skipped, total = view.decision_rows(self.db.session, rule, None, 'skipped', 1)
        self.assertEqual([r['finding_id'] for r in skipped], [linked])
        self.assertEqual(total, 1)
        self.assertIn('Already has an issue', skipped[0]['sentence'])
        page = self.page(rule_id, decisions='skipped')
        self.assertEqual(page.count('data-decision="skipped"'), 1)
        self.assertNotIn('data-decision="would_create"', page)
        page_two = self.page(rule_id, page=2)
        self.assertIn('Showing 3 of 28 decisions', page_two)
        # A bad filter or page is read as the first of all.
        self.assertEqual(self.get('admin', f'/issue-rules/{rule_id}', query_string={'decisions': 'x', 'page': 'y'}).status_code, 200)

    def test_a_creation_the_delivery_gave_up_is_a_failed_decision_with_a_fixed_sentence(self):
        finding = self.make_finding('refused by the tracker')
        rule_id = self.make_rule(mode='live')
        self.run_rules()
        row, = self.creations()
        self.db.session.execute(self.db.text(
            "UPDATE n_lifecycle_outbox SET status = 'dead_letter', last_error = 'boom secret-token-123' WHERE id = :i"),
            {'i': row.id})
        self.db.session.commit()
        page = self.page(rule_id, decisions='failed')
        self.assertIn('data-decision="failed"', page)
        self.assertIn('refused by the tracker', page)
        self.assertIn('The tracker did not take the issue and the creation was given up.', page)
        self.assertNotIn('secret-token-123', page)
        self.assertNotIn('secret-token-123', self.page(rule_id))
        from services import issue_rule_view_service as view
        self.assertEqual(view.decision_counts(self.db.session, rule_id, None)['failed'], 1)
        # The finding page says the same, in words and without the tracker's text.
        from models.native import NativeFinding
        card = view.finding_card(self.db.session, self.people['admin'], self.db.session.get(NativeFinding, finding), None)
        self.assertEqual(card['state'], 'failed')
        self.assertNotIn('secret-token-123', self.get('admin', f'/finding/{finding}').get_data(as_text=True))

    def test_a_queued_creation_is_said_to_be_queued(self):
        finding = self.make_finding('queued')
        self.make_rule(mode='live')
        self.run_rules()
        from models.native import NativeFinding
        from services import issue_rule_view_service as view
        card = view.finding_card(self.db.session, self.people['admin'], self.db.session.get(NativeFinding, finding), None)
        self.assertEqual(card['state'], 'queued')
        page = self.get('admin', f'/finding/{finding}').get_data(as_text=True)
        self.assertIn('data-issue-rule-card="queued"', page)
        self.assertIn('An issue is queued', page)

    def test_last_runs_are_the_runs_that_decided_something(self):
        self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        self.run_rules()
        self.run_rules()           # decides nothing new: not a row
        from services import issue_rule_view_service as view
        history = view.run_history(self.db.session, rule_id)
        self.assertEqual([(h['written'], h['skipped']) for h in history], [(1, 0)])
        page = self.page(rule_id)
        self.assertIn('data-rule-runs', page)
        self.assertIn('Would open', page)

    def test_an_invalid_stored_rule_is_said_so_on_its_page(self):
        rule_id = self.make_rule(mode='live', scanners=['a scanner that is gone'])
        self.run_rules()
        page = self.page(rule_id)
        self.assertIn('data-status-band="rule-invalid"', page)
        self.assertIn('no longer passes its own checks', page)
        self.assertEqual(self.decisions(rule_id), [])


class SentenceTest(UiCase):

    def test_every_reason_has_a_sentence_and_the_numbers_are_filled_in(self):
        from services import issue_rule_service as engine
        from services import issue_rule_view_service as view
        for code in engine.REASONS + ('would_create', 'created', 'staged'):
            self.assertTrue(view.reason_sentence(code, num='#7', who='Ayşe', cap=20, date='11 Oct 2026'), code)
        self.assertEqual(view.reason_sentence('already_linked', num='#198'),
                         'Already has issue #198, so no second issue is opened.')
        self.assertIn('Ayşe', view.reason_sentence('person_excluded', who='Ayşe'))
        self.assertIn('20', view.reason_sentence('daily_cap', cap=20))
        self.assertIn('11 Oct 2026', view.reason_sentence('too_young', date='11 Oct 2026'))
        self.assertEqual(view.reason_sentence('nonsense'), '')
        self.assertEqual(view.reason_sentence('already_linked'), 'Already has an issue, so no second issue is opened.')

    def test_a_date_param_is_written_in_the_readers_language(self):
        from datetime import datetime
        from services import issue_rule_view_service as view
        with self.app.test_request_context('/'):
            text = view.sentence_of('too_young', {'date': datetime(2026, 10, 11, 9, 0)})
        self.assertIn('Oct', text)
        self.assertIn('2026', text)

    def test_no_sentence_carries_tracker_or_exception_text(self):
        from services import issue_rule_view_service as view
        self.assertEqual(view.reason_sentence('forbidden'), '', 'a code the engine never stores says nothing')
        sentences = [view.reason_sentence(c, num='#1', cap=5) for c in ('already_linked', 'orphaned', 'run_cap')]
        self.assertTrue(all('Traceback' not in s and 'Error' not in s for s in sentences))


class CardTest(UiCase):

    def card(self, finding_id, who='admin'):
        from models.dashboard import IssueLink
        from models.native import NativeFinding
        from services import issue_rule_view_service as view
        self.db.session.expire_all()
        finding = self.db.session.get(NativeFinding, finding_id)
        link = self.db.session.query(IssueLink).filter_by(finding_id=finding_id).first()
        return view.finding_card(self.db.session, self.people[who], finding, link)

    def page(self, who, finding_id):
        return self.get(who, f'/finding/{finding_id}').get_data(as_text=True)

    def test_no_card_on_an_installation_without_rules(self):
        finding = self.make_finding('a')
        self.assertIsNone(self.card(finding))
        self.assertNotIn('data-issue-rule-card', self.page('admin', finding))

    def test_a_rule_that_does_not_match_gives_the_no_rule_state_and_an_add_rule_button_to_writers(self):
        finding = self.make_finding('low', severity='Low')
        self.make_rule(severities=['Critical'])
        self.assertEqual(self.card(finding)['state'], 'none')
        owner = self.page('owner', finding)
        self.assertIn('data-issue-rule-card="none"', owner)
        self.assertIn('No rule covers this finding', owner)
        self.assertIn(f'/issue-rules/new?project={self.project_id}', owner)
        self.assertNotIn(f'/issue-rules/new?project={self.project_id}', self.page('developer', finding))

    def test_a_live_rule_that_matches_says_when_it_runs_and_where_the_issue_goes(self):
        finding = self.make_finding('a')
        rule_id = self.make_rule(name='Live rule', mode='live')
        card = self.card(finding)
        self.assertEqual((card['state'], card['rule'].id), ('will_open', rule_id))
        self.assertIsNotNone(card['next_run'])
        page = self.page('developer', finding)
        self.assertIn('data-issue-rule-card="will_open"', page)
        self.assertIn('A rule will open an issue', page)
        self.assertIn('Live rule', page)
        self.assertIn('GitLab', page)
        self.assertRegex(page, r'next run is at \d\d:\d\d')

    def test_a_dry_run_rule_that_matches_says_it_would(self):
        finding = self.make_finding('a')
        self.make_rule(name='Dry rule', mode='dry_run')
        self.assertEqual(self.card(finding)['state'], 'dry_run')
        self.assertIn('A rule in dry run would open an issue', self.page('admin', finding))

    def test_a_rule_that_matches_while_the_switch_is_off_says_so(self):
        finding = self.make_finding('a')
        self.make_rule(mode='live')
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.assertEqual(self.card(finding)['state'], 'switch_off')
        self.assertIn('Automatic issues are switched off', self.page('admin', finding))

    def test_the_issue_a_rule_opened_is_named_with_its_rule_and_date(self):
        finding = self.make_finding('a')
        rule_id = self.make_rule(name='Opener', mode='live')
        link_id = self.link(finding, number='214')
        from models.native import NativeIssueRuleDecision
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=finding, outcome='created',
                                                    issue_link_id=link_id, decided_at=naive_utc_now()))
        self.db.session.commit()
        self.assertEqual(self.card(finding)['state'], 'opened')
        page = self.page('admin', finding)
        self.assertIn('data-issue-rule-card="opened"', page)
        self.assertIn('Opened by rule Opener', page)
        self.assertIn('secops-auto', page)
        self.assertIn('Issue #214 was opened automatically', page)

    def test_a_person_s_issue_is_not_a_rule_s(self):
        finding = self.make_finding('a')
        self.make_rule(mode='live')
        self.link(finding, number='198')
        card = self.card(finding)
        self.assertEqual((card['state'], card['reason'], card['num']), ('decided', 'already_linked', '#198'))
        self.assertIn('Already has issue #198', self.page('admin', finding))

    def test_waiting_reasons_are_said_in_words(self):
        pending = self.make_finding('pending')
        self.risk_acceptance(pending, status='pending')
        self.make_rule(mode='live')
        card = self.card(pending)
        self.assertEqual((card['state'], card['reason']), ('waiting', 'pending_risk_acceptance'))
        self.assertIn('A risk acceptance request is waiting for approval', self.page('admin', pending))
        capped = self.make_finding('capped')
        from models.native import NativeIssueRule
        self.db.session.query(NativeIssueRule).update({'daily_cap': 1})
        self.db.session.commit()
        self.run_rules()
        # One finding got the only slot of the day; the other waits for tomorrow.
        states = {f: self.card(f)['state'] for f in (pending, capped)}
        self.assertIn('waiting', states.values())

    def test_a_skipped_decision_is_shown_with_its_reason(self):
        finding = self.make_finding('a')
        rule_id = self.make_rule(mode='live', severities=['Critical'])      # the rule no longer matches it
        from models.native import NativeIssueRuleDecision
        self.db.session.add(NativeIssueRuleDecision(rule_id=rule_id, finding_id=finding, outcome='skipped',
                                                    reason='already_linked', decided_at=naive_utc_now()))
        self.db.session.commit()
        card = self.card(finding)
        self.assertEqual((card['state'], card['reason']), ('decided', 'already_linked'))

    def test_the_exclusion_buttons_and_routes(self):
        finding = self.make_finding('a')
        self.make_rule(mode='live')
        page = self.page('owner', finding)
        self.assertIn('data-exclude-finding', page)
        self.assertIn(f'/issue-rules/finding/{finding}/exclude', page)
        self.assertNotIn(f'/issue-rules/finding/{finding}/exclude', self.page('outsider', finding))
        # An outsider is turned away.
        self.post('outsider', f'/issue-rules/finding/{finding}/exclude')
        self.assertEqual(self.card(finding)['state'], 'will_open')
        # The Project owner excludes it: every rule leaves it alone, the engine writes nothing for it, the card says who.
        response = self.post('owner', f'/issue-rules/finding/{finding}/exclude')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.card(finding)['state'], 'excluded')
        self.assertEqual(len(self.audits('issue_rule_exclusion_add', finding)), 1)
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])
        page = self.page('owner', finding)
        self.assertIn('Automatic issues are off for this finding', page)
        self.assertIn(f'/issue-rules/finding/{finding}/allow', page)
        self.assertIn('Owner Person turned off automatic issues for this finding.', page)
        # Twice is not twice; allowing it again lets the engine look.
        self.post('owner', f'/issue-rules/finding/{finding}/exclude')
        self.assertEqual(len(self.audits('issue_rule_exclusion_add', finding)), 1)
        self.post('owner', f'/issue-rules/finding/{finding}/allow')
        self.assertEqual(len(self.audits('issue_rule_exclusion_remove', finding)), 1)
        self.assertEqual(self.card(finding)['state'], 'will_open')
        self.run_rules()
        self.assertEqual(self.staged_findings(), [finding])

    def test_only_someone_who_may_exclude_may_allow_again(self):
        """Review of part A, note 1 for part B: the allow route checks the same authority as the exclude route; an
        outsider cannot switch automatic issues back on."""
        finding = self.make_finding('a')
        self.make_rule(mode='live')
        self.post('owner', f'/issue-rules/finding/{finding}/exclude')
        self.assertEqual(self.card(finding)['state'], 'excluded')
        # A developer passes `require_product_access` but may not write the Project's rules: refused, nothing written.
        self.post('developer', f'/issue-rules/finding/{finding}/allow')
        self.assertEqual(self.card(finding)['state'], 'excluded')
        # `require_product_access` turns the outsider away (a page request gets its redirect, as for exclude).
        response = self.post('outsider', f'/issue-rules/finding/{finding}/allow')
        self.assertNotIn('automatic-issues', response.headers.get('Location', ''), 'not the route\'s own answer')
        self.assertEqual(self.card(finding)['state'], 'excluded')
        self.assertEqual(self.audits('issue_rule_exclusion_remove', finding), [])

    def test_only_those_who_may_write_the_project_s_rules_exclude_or_allow(self):
        """ISSUE-EXCLUDE-ROLE-01: owner, admin and sec_admin get the buttons and may exclude and allow; a developer and a
        viewer get no button and a refused POST that writes nothing. The state stays visible to the developer."""
        from models import User
        from models.native import NativeProjectMember
        viewer = User(id='intg12ui-viewer', name='Viewer Person', email='intg12ui-viewer@example.com')
        viewer.role = 'user'
        self.db.session.add(viewer)
        self.db.session.flush()
        self.db.session.add(NativeProjectMember(product_id=self.project_id, user_id=viewer.id, access_level='viewer'))
        self.db.session.commit()
        self.people['viewer'] = viewer
        self.make_rule(mode='live')
        for who in ('owner', 'admin', 'sec_admin'):
            finding = self.make_finding(who)
            page = self.page(who, finding)
            self.assertIn('data-exclude-finding', page, who)
            self.assertEqual(self.post(who, f'/issue-rules/finding/{finding}/exclude').status_code, 302, who)
            self.assertEqual(self.card(finding)['state'], 'excluded', who)
            self.assertEqual(len(self.audits('issue_rule_exclusion_add', finding)), 1, who)
            self.assertIn('data-allow-finding', self.page(who, finding), who)
            self.post(who, f'/issue-rules/finding/{finding}/allow')
            self.assertEqual(self.card(finding)['state'], 'will_open', who)
            self.assertEqual(len(self.audits('issue_rule_exclusion_remove', finding)), 1, who)
        for who in ('developer', 'viewer'):
            finding = self.make_finding(f'by-{who}')
            self.assertNotIn('data-exclude-finding', self.page(who, finding), who)
            self.assertNotIn(f'/issue-rules/finding/{finding}/exclude', self.page(who, finding), who)
            self.post(who, f'/issue-rules/finding/{finding}/exclude')
            self.assertEqual(self.card(finding)['state'], 'will_open', who)
            self.assertEqual(self.audits('issue_rule_exclusion_add', finding), [], who)
        # The developer sees the state, and who set it, but neither button; a POST to allow changes nothing.
        finding = self.make_finding('state')
        self.post('owner', f'/issue-rules/finding/{finding}/exclude')
        page = self.page('developer', finding)
        self.assertIn('Automatic issues are off for this finding', page)
        self.assertIn('Owner Person turned off automatic issues for this finding.', page)
        self.assertNotIn('data-allow-finding', page)
        self.assertNotIn(f'/issue-rules/finding/{finding}/allow', page)
        response = self.post('developer', f'/issue-rules/finding/{finding}/allow', follow_redirects=True)
        self.assertIn('You may not change issue rules here.', response.get_data(as_text=True))
        self.assertEqual(self.card(finding)['state'], 'excluded')
        self.assertEqual(self.audits('issue_rule_exclusion_remove', finding), [])

    def test_an_exclusion_keeps_an_existing_issue(self):
        finding = self.make_finding('a')
        self.make_rule(mode='live')
        link_id = self.link(finding, number='5')
        self.post('owner', f'/issue-rules/finding/{finding}/exclude')
        self.assertEqual(self.link_of(finding).id, link_id)


class WindowTest(UiCase):

    def setUp(self):
        super().setUp()
        # The project page reads the findings service for real (the fake of the finding page's tests has no products).
        self.app.config['DOJO_SERVICE'] = self.real_findings_service
        self.app.config['FINDINGS_SERVICE'] = self.real_findings_service

    def page(self, who):
        response = self.get(who, f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200, who)
        return response.get_data(as_text=True)

    def test_who_sees_the_section(self):
        for who in ('admin', 'sec_admin', 'owner'):
            page = self.page(who)
            self.assertIn('data-issue-rules-section', page, who)
            self.assertIn('id="ruleForm"', page, who)
            self.assertIn('data-add-rule', page, who)
        maintainer = self.page('maintainer')
        self.assertIn('data-issue-rules-section', maintainer)
        self.assertNotIn('id="ruleForm"', maintainer)
        self.assertNotIn('data-add-rule', maintainer)
        self.assertNotIn('data-issue-rules-section', self.page('developer'))

    def test_the_rule_form_is_its_own_form_after_the_window_s_form(self):
        page = self.page('owner')
        window = page[page.index('id="productSettingsModal"'):]
        self.assertLess(window.index('data-issue-rules-section'), window.index('id="ruleForm"'))
        settings_form_end = window.index('</form>')
        self.assertLess(settings_form_end, window.index('id="ruleForm"'), 'forms cannot nest')
        self.assertIn('name="return_project"', window)

    def test_the_section_s_fields_belong_to_the_rule_form(self):
        body = self.get('owner', f'/issue-rules/project/{self.project_id}/section', query_string={'edit': 'new'},
                        headers=JSON).get_json()
        html = body['html']
        for name in ('rule_name', 'severities', 'risk_levels', 'categories', 'scanners', 'cwes', 'component_pattern',
                     'min_age_days', 'grouping', 'daily_cap', 'enabled', 'kev_only', 'epss_min', 'environments'):
            tags = re.findall(r'<(?:input|select)[^>]*name="%s"[^>]*>' % name, html)
            self.assertTrue(tags, name)
            for tag in tags:
                self.assertIn('form="ruleForm"', tag, name)
        for button in re.findall(r'<button[^>]*data-rule-action[^>]*>', html):
            self.assertIn('form="ruleForm"', button)
        self.assertNotIn('<form', html, 'the section holds no form of its own: it sits inside the window\'s form')
        self.assertIn('data-rule-preview-slot', html)

    def test_edit_opens_a_rule_of_this_project_for_a_writer_only(self):
        rule_id = self.make_rule(name='Mine')
        opened = self.get('owner', f'/issue-rules/project/{self.project_id}/section', query_string={'edit': rule_id},
                          headers=JSON).get_json()['html']
        self.assertIn('data-rule-form-box', opened)
        self.assertIn(f'name="rule_id" value="{rule_id}"', opened)
        closed = self.get('maintainer', f'/issue-rules/project/{self.project_id}/section',
                          query_string={'edit': rule_id}, headers=JSON).get_json()['html']
        self.assertNotIn('data-rule-form-box', closed)
        self.assertEqual(self.get('outsider', f'/issue-rules/project/{self.project_id}/section').status_code, 403)

    def test_the_portfolio_s_rule_is_named_and_cannot_be_changed_from_here(self):
        self.make_rule(name='Portfolio rule', scope_type='portfolio', scope_id=self.portfolio_id, mode='live')
        page = self.page('owner')
        self.assertIn('data-portfolio-rule', page)
        self.assertIn('Portfolio rule', page)
        self.assertIn('Only administrators and the security team change it.', page)
        section = page[page.index('data-issue-rules-section'):page.index('id="ruleForm"')]
        self.assertNotRegex(section, r'data-portfolio-rule[^>]*>.*?issue-rules/\d+/edit')

    def test_without_a_target_the_section_says_rules_start_when_one_is_bound(self):
        from models.native import NativeIssueTrackerBinding
        self.db.session.query(NativeIssueTrackerBinding).delete()
        self.db.session.commit()
        page = self.page('owner')
        self.assertIn('data-status-band="rules-no-binding"', page)
        self.assertIn('Rules cannot open issues here until the project has an issue tracker target.', page)

    def test_an_installation_with_the_switch_off_says_so_beside_the_rules(self):
        self.make_rule()
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        self.assertIn('data-status-band="issue-rules-off"', self.page('owner'))


class SurfaceTest(UiCase):

    def test_the_connections_list_counts_the_issues_rules_opened_today(self):
        finding = self.make_finding('a')
        self.make_rule(mode='live')
        self.run_rules()
        self.assertEqual(self.staged_findings(), [finding])
        page = self.get('admin', '/config/integrations/').get_data(as_text=True)
        self.assertIn('data-sync-automatic', page)
        self.assertIn('1 automatic issue today', page)

    def test_the_connections_list_is_quiet_when_rules_opened_nothing(self):
        page = self.get('admin', '/config/integrations/').get_data(as_text=True)
        self.assertNotIn('data-sync-automatic', page)

    def test_the_rule_list_page_shows_the_switch_band_and_the_empty_state(self):
        self.settings.set('ISSUE_RULES_ENABLED', 'false')
        page = self.get('admin', '/issue-rules/').get_data(as_text=True)
        self.assertIn('data-status-band="issue-rules-off"', page)
        self.assertIn('data-no-rules', page)
        self.assertIn('Open the setting', page)
        self.assertIn('/config/connected-features#automatic-issues', page)
        self.assertIn('Open the setting', self.get('sec_admin', '/issue-rules/').get_data(as_text=True))


class MarkupTest(unittest.TestCase):

    TEMPLATES = ('issue_rules/_macros.html', 'issue_rules/_fields.html', 'issue_rules/_preview.html',
                 'issue_rules/list.html', 'issue_rules/form.html', 'issue_rules/detail.html',
                 'issue_rules/_finding_card.html', 'projects/_issue_rules.html')

    def read(self, name):
        return (ROOT / 'templates' / name).read_text()

    def test_no_script_no_inline_handler_no_raw_colour(self):
        for name in self.TEMPLATES:
            source = self.read(name)
            self.assertNotIn('<script', source, name)
            self.assertNotRegex(source, r'\son[a-z]+\s*=', name)
            self.assertNotRegex(source, r'#[0-9a-fA-F]{3,8}\b', name)
            self.assertNotRegex(source, r'rgba?\(', name)

    def test_the_css_block_uses_tokens_only_and_defines_every_class_the_pages_use(self):
        css = (ROOT / 'static' / 'css' / 'components.css').read_text()
        block = css[css.index('INTG-12 part B: issue rules'):]
        self.assertNotRegex(block, r'#[0-9a-fA-F]{3,8}\b')
        self.assertNotRegex(block, r'rgba?\(')
        for cls in ('rules-table', 'criteria-chips', 'rule-name', 'scope-line', 'run-counts', 'count-cell', 'rule-card',
                    'chip-toggle', 'choice-card', 'rule-picker-list', 'rule-confirm-panel', 'preview-summary',
                    'preview-row', 'rule-reason', 'decision-created', 'decision-would', 'decision-failed',
                    'rule-facts', 'decision-list-row', 'settings-rule-row', 'issue-card-state', 'issue-card-icon',
                    'rule-form-box', 'rule-field-error'):
            self.assertIn(f'.{cls}', block, cls)
        used = set()
        for name in self.TEMPLATES:
            used |= set(re.findall(r'class="([^"{]*)"', self.read(name)))
        for classes in used:
            for cls in classes.split():
                if cls.startswith(('decision-', 'issue-card-', 'preview-', 'rule-', 'settings-rule', 'choice-', 'chip-toggle')):
                    self.assertIn(f'.{cls}', css, cls)

    def test_the_page_script_is_an_initialiser_in_secops_js(self):
        js = (ROOT / 'static' / 'js' / 'secops.js').read_text()
        for name in ('initIssueRulesForm', 'initIssueRulesPreview', 'initIssueRulesSection'):
            self.assertIn(f'function {name}', js)
            self.assertIn(f'window.{name} = {name}', js)
        self.assertIn("csrf_token", js[js.index('function initIssueRulesPreview'):js.index('function initIssueRulesSection')])

    def test_every_icon_the_pages_draw_is_in_the_sprite(self):
        sprite = (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()
        for name in self.TEMPLATES:
            for icon in re.findall(r"icon\('([a-z0-9-]+)'", self.read(name)) + re.findall(
                    r"icon_name='([a-z0-9-]+)'", self.read(name)) + re.findall(r"icon_name='([a-z0-9-]+)'", self.read(name)):
                self.assertIn(f'id="{icon}"', sprite, (name, icon))

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        files = [ROOT / 'templates' / name for name in self.TEMPLATES]
        files += [ROOT / 'templates' / 'finding.html', ROOT / 'templates' / 'project.html',
                  ROOT / 'templates' / 'base.html', ROOT / 'templates' / 'config' / 'integration_connections.html']
        self.assertEqual(i18n_lint.lint_files(files), [])

    def test_no_dialect_branch_in_the_new_code(self):
        for path in ('routes/issue_rules.py', 'services/issue_rule_view_service.py'):
            self.assertNotIn('dialect', (ROOT / path).read_text(), path)


if __name__ == '__main__':
    unittest.main()
