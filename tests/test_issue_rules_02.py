"""ISSUE-RULES-02 (owner decision 2026-10-24): issue rules get an installation-wide scope ("All projects", a company
policy), the EPSS box is a percentage like everywhere else, and a CVE list criterion sits next to the CWE list.

- Installation rules: written (create, edit, delete) by admin and sec_admin only; a Project owner and a developer get the
  one answer an unknown id gets; the rule covers every Project with a binding (also one added later) and skips the rest;
  with a Project's rule on the same finding there is one issue, not two.
- EPSS: the form takes 0 to 100, the column keeps 0 to 1, a saved rule is shown back in percent; errors are in percent.
- CVE list: matched by the one matcher every path uses (`candidate_query`), any case in, garbage refused, at most 100.
- Migration 258 adds the column, makes `scope_id` nullable and swaps the scope check, and a second run is a no-op.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg12_support import RuleCase, naive_utc_now  # noqa: E402

JSON = {'Accept': 'application/json'}


class Rules02Case(RuleCase):

    def add_project(self, name, *, bound=True, product_name=None):
        """A Project in a Product of its own, with an environment, a test and (when `bound`) an enabled binding on the
        saved connection: the id of its test."""
        from models.native import (NativeEnvironment, NativeIssueTrackerBinding, NativeProduct, NativeProject,
                                   NativeScanTool, NativeTest)
        product = NativeProduct(name=product_name or f'{name}-product')
        self.db.session.add(product)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='e', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        if bound:
            self.db.session.add(NativeIssueTrackerBinding(project_id=project.id, connection_id=self.connection.id,
                                                          target_ref=f'grp/{name}', enabled=True))
        self.db.session.commit()
        return test.id

    def installation_rule(self, **overrides):
        return self.make_rule(scope_type='installation', scope_id=None, **overrides)

    def post(self, who, path, data=None, **kwargs):
        return self.client_for(self.people[who]).post(path, data=data or {}, **kwargs)

    def get(self, who, path, **kwargs):
        return self.client_for(self.people[who]).get(path, **kwargs)

    def rule_form(self, **overrides):
        data = {'rule_name': 'Form rule', 'scope_type': 'installation', 'severities': ['High'], 'min_age_days': '1',
                'daily_cap': '20', 'grouping': 'none', 'enabled': 'on'}
        data.update(overrides)
        return data

    def rules(self):
        from models.native import NativeIssueRule
        self.db.session.expire_all()
        return self.db.session.query(NativeIssueRule).order_by(NativeIssueRule.id).all()


class InstallationScopeWriteTest(Rules02Case):

    def test_admin_and_sec_admin_create_edit_and_delete_an_installation_rule(self):
        from services import issue_rule_service as service
        for level in ('admin', 'sec_admin'):
            with self.subTest(level):
                user = self.user(level)
                rule = service.create_rule(dict(name=f'by {level}', scope_type='installation', mode='live'), user)
                self.assertEqual((rule.scope_type, rule.scope_id, rule.mode), ('installation', None, 'dry_run'))
                service.update_rule(rule.id, {'daily_cap': 7}, user)
                self.assertEqual(self.rule(rule.id).daily_cap, 7)
                self.assertIsNone(self.rule(rule.id).scope_id)
                service.delete_rule(rule.id, user)
                self.assertIsNone(self.rule(rule.id))
        created = self.audits('issue_rule_create')
        self.assertEqual(len(created), 2)
        self.assertIn('all Projects', created[0].detail)
        self.assertEqual(len(self.audits('issue_rule_update')), 2)
        self.assertEqual(len(self.audits('issue_rule_delete')), 2)

    def test_a_project_owner_and_a_developer_get_the_answer_an_unknown_id_gets(self):
        from services import issue_rule_service as service
        existing = self.installation_rule()
        for level in ('owner', 'maintainer', 'developer'):
            with self.subTest(level):
                user = self.user(level)
                with self.assertRaises(service.RuleInputError) as made:
                    service.create_rule(dict(name='no', scope_type='installation'), user)
                with self.assertRaises(service.RuleInputError) as unknown_scope:
                    service.create_rule(dict(name='no', scope_type='portfolio', scope_id=987654), user)
                self.assertEqual(made.exception.user_message(), unknown_scope.exception.user_message())
                with self.assertRaises(service.RuleInputError) as changed:
                    service.update_rule(existing, {'daily_cap': 3}, user)
                with self.assertRaises(service.RuleInputError) as missing:
                    service.update_rule(987654, {'daily_cap': 3}, user)
                self.assertEqual(changed.exception.user_message(), missing.exception.user_message())
                for action in (lambda: service.delete_rule(existing, user),
                               lambda: service.set_enabled(existing, False, user),
                               lambda: service.set_mode(existing, 'live', user, confirmed=True),
                               lambda: service.reset_decisions(existing, user)):
                    with self.assertRaises(service.RuleInputError):
                        action()
        self.assertEqual(len(self.rules()), 1)
        self.assertEqual(self.rule(existing).daily_cap, 20)

    def test_the_form_has_a_third_segment_and_staff_save_through_it(self):
        page = self.get('admin', '/issue-rules/new').get_data(as_text=True)
        self.assertIn('id="scopeInstallation"', page)
        self.assertIn('value="installation"', page)
        saved = self.post('sec_admin', '/issue-rules/new', self.rule_form(scope_portfolio='', scope_project=''))
        self.assertEqual(saved.status_code, 302)
        rule, = self.rules()
        self.assertEqual((rule.scope_type, rule.scope_id, rule.mode), ('installation', None, 'dry_run'))
        listing = self.get('admin', '/issue-rules/').get_data(as_text=True)
        self.assertIn('All projects', listing)
        edit = self.get('admin', f'/issue-rules/{rule.id}/edit')
        self.assertEqual(edit.status_code, 200)
        changed = self.post('admin', f'/issue-rules/{rule.id}/edit', self.rule_form(rule_name='Renamed', daily_cap='9'))
        self.assertEqual(changed.status_code, 302)
        rule, = self.rules()
        self.assertEqual((rule.name, rule.daily_cap, rule.scope_type, rule.scope_id), ('Renamed', 9, 'installation', None))

    def test_a_project_owner_and_a_developer_cannot_reach_the_form_or_the_rule(self):
        rule_id = self.installation_rule()
        for level in ('owner', 'developer'):
            with self.subTest(level):
                self.assertEqual(self.post(level, '/issue-rules/new', self.rule_form()).status_code, 403)
                self.assertEqual(self.get(level, f'/issue-rules/{rule_id}/edit').status_code, 404)
                self.assertEqual(self.post(level, f'/issue-rules/{rule_id}/edit', self.rule_form()).status_code, 404)
                self.assertEqual(self.post(level, f'/issue-rules/{rule_id}/delete',
                                           {'confirmed_delete': '1'}).status_code, 404)
        # Even with a Project named, an owner's post is a Project rule: the scope the form says is not read.
        sneaky = self.post('owner', '/issue-rules/new', self.rule_form(return_project=str(self.project_id)))
        self.assertIn(sneaky.status_code, (302, 200))
        self.assertEqual([r.scope_type for r in self.rules() if r.id != rule_id],
                         ['project'] * (len(self.rules()) - 1))
        self.assertEqual(self.get('owner', '/issue-rules/preview', query_string={
            'scope_type': 'installation'}).status_code, 403)
        self.assertEqual(self.get('admin', '/issue-rules/preview', query_string={
            'scope_type': 'installation'}).status_code, 200)

    def test_the_project_window_names_an_installation_rule_it_cannot_change(self):
        self.installation_rule(name='Company policy')
        body = self.get('owner', f'/issue-rules/project/{self.project_id}/section', headers=JSON).get_json()
        self.assertIn('Company policy', body['html'])
        self.assertIn('Rule for all projects', body['html'])
        self.assertIn('data-portfolio-rule', body['html'])

    def test_the_finding_card_says_the_rule_is_for_all_projects(self):
        from models.native import NativeFinding
        from services import issue_rule_view_service as view
        fid = self.make_finding('covered')
        self.installation_rule(mode='dry_run')
        finding = self.db.session.get(NativeFinding, fid)
        card = view.finding_card(self.db.session, self.user('admin'), finding, None)
        self.assertEqual(card['state'], 'dry_run')
        self.assertEqual(card['scope_label'], 'All projects')


class InstallationScopeCoverageTest(Rules02Case):

    def test_it_covers_every_project_with_a_target_even_one_added_later(self):
        mine = self.make_finding('mine')
        second_test = self.add_project('second-project')
        unbound_test = self.add_project('unbound-project', bound=False)
        rule_id = self.installation_rule()
        theirs = self.make_finding('theirs', test_id=second_test)
        self.make_finding('unbound', test_id=unbound_test)
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([mine, theirs]))
        self.assertEqual(self.rule(rule_id).last_run_summary['projects_without_destination'], {'no_binding': 1})
        later_test = self.add_project('added-later')
        later = self.make_finding('later', test_id=later_test)
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([mine, theirs, later]))
        refs = ' '.join(row.payload_json for row in self.creations())
        self.assertIn('grp/second-project', refs)
        self.assertIn('grp/added-later', refs)

    def test_the_two_products_are_two_destinations_and_the_preview_agrees(self):
        from services import issue_rule_view_service as view
        second_test = self.add_project('second-project')
        mine = self.make_finding('mine')
        theirs = self.make_finding('theirs', test_id=second_test)
        result = view.preview(self.db.session, self.user('admin'), dict(
            scope_type='installation', scope_id='', severities=['High']))
        self.assertNotIn('error', result)
        self.assertEqual(result['matched'], 2)
        self.assertEqual(sorted(row['id'] for row in result['open_rows']), sorted([mine, theirs]))

    def test_a_project_rule_and_an_installation_rule_open_one_issue_for_a_finding(self):
        finding = self.make_finding('both')
        project_rule = self.make_rule(name='project')
        installation_rule = self.installation_rule(name='installation')
        self.run_rules()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [finding])
        outcomes = sorted((rule_id, outcome, reason) for rule_id in (project_rule, installation_rule)
                          for fid, outcome, reason in self.decisions(rule_id))
        self.assertEqual(outcomes, [(project_rule, 'staged', None), (installation_rule, 'skipped', 'already_linked')])
        self.deliver()
        self.assertEqual(self.tracker.created, 1)
        self.run_rules()
        self.assertEqual(len(self.creations()), 1)

    def test_a_finding_with_an_issue_is_skipped_by_an_installation_rule(self):
        finding = self.make_finding('linked')
        self.link(finding)
        self.installation_rule()
        self.run_rules()
        self.assertEqual(self.staged_findings(), [])


class EpssPercentTest(Rules02Case):

    def test_the_form_takes_percent_and_the_column_keeps_a_fraction(self):
        self.assertEqual(self.post('admin', '/issue-rules/new', self.rule_form(epss_min='50')).status_code, 302)
        rule, = self.rules()
        self.assertEqual(rule.epss_min, 0.5)
        page = self.get('admin', f'/issue-rules/{rule.id}/edit').get_data(as_text=True)
        self.assertIn('name="epss_min"', page)
        self.assertIn('value="50"', page)
        self.assertIn('A percentage from 0 to 100', page)
        self.assertIn('EPSS at least 50%', self.get('admin', '/issue-rules/').get_data(as_text=True))
        # A change in percent, decimals and a comma, then emptied.
        self.post('admin', f'/issue-rules/{rule.id}/edit', self.rule_form(epss_min='12,5'))
        self.assertEqual(self.rules()[0].epss_min, 0.125)
        self.assertIn('value="12.5"', self.get('admin', f'/issue-rules/{rule.id}/edit').get_data(as_text=True))
        self.post('admin', f'/issue-rules/{rule.id}/edit', self.rule_form(epss_min=''))
        self.assertIsNone(self.rules()[0].epss_min)

    def test_out_of_range_and_unreadable_values_are_refused_in_percent(self):
        for value in ('101', '-1', 'abc', '1e999', 'nan', '0.5.5'):
            with self.subTest(value):
                response = self.post('admin', '/issue-rules/new', self.rule_form(epss_min=value))
                self.assertEqual(response.status_code, 400)
                body = response.get_data(as_text=True)
                self.assertIn('data-field-error="epss_min"', body)
                self.assertIn('percentage from 0 to 100', body)
        self.assertEqual(self.rules(), [])
        for value, stored in (('0', 0.0), ('100', 1.0), ('0.5', 0.005)):
            with self.subTest(value):
                self.assertEqual(self.post('admin', '/issue-rules/new', self.rule_form(epss_min=value)).status_code,
                                 302)
                self.assertEqual(self.rules()[-1].epss_min, stored)

    def test_the_engine_unit_is_unchanged_and_a_rule_selects_the_same_findings(self):
        from services import issue_rule_service as service
        high = self.make_finding('high', cve='CVE-2024-0010')
        self.make_finding('low', cve='CVE-2024-0011')
        self.intel('CVE-2024-0010', epss=0.8)
        self.intel('CVE-2024-0011', epss=0.1)
        self.assertEqual(service.clean_rule(dict(name='r', scope_type='installation', epss_min=0.5))['epss_min'], 0.5)
        with self.assertRaises(service.RuleInputError):
            service.clean_rule(dict(name='r', scope_type='installation', epss_min=1.5))
        self.assertEqual(service.clean_rule(dict(name='r', scope_type='installation', epss_percent='50'))['epss_min'],
                         0.5)
        self.assertEqual(service.epss_percent_text(0.5), '50')
        self.assertEqual(service.epss_percent_text(0.123), '12.3')
        self.assertEqual(service.epss_percent_text(None), '')
        rule = service.create_rule(dict(name='r', scope_type='installation', epss_percent='50'), self.user('admin'))
        service.set_mode(rule.id, 'live', self.user('admin'), confirmed=True)
        self.run_rules()
        self.assertEqual(self.staged_findings(), [high])


class CveListTest(Rules02Case):

    def test_identifier_links_prefill_only_canonical_ids_and_never_write(self):
        from models import AuditLog
        from models.native import NativeIssueRule, NativeIssueRuleDecision, NativeLifecycleOutbox
        from tests import sql_counter
        from lxml.html import fromstring
        tables = (NativeIssueRule, NativeIssueRuleDecision, NativeLifecycleOutbox, AuditLog)
        before = [self.db.session.query(model).count() for model in tables]
        for who, query, field, value in (
                ('admin', '?scope=installation&cves=CVE-2026-111497&rule_name=untrusted', 'cves', 'CVE-2026-111497'),
                ('sec_admin', '?scope=installation&cwes=CWE-89&rule_name=untrusted', 'cwes', 'CWE-89'),
                ('owner', f'?project={self.project_id}&cves=CVE-2026-111497', 'cves', 'CVE-2026-111497')):
            with self.subTest(who=who, field=field):
                with sql_counter.statements(self.db.engine) as seen:
                    response = self.get(who, '/issue-rules/new' + query)
                self.assertEqual(response.status_code, 200)
                self.assertFalse(any(s.lstrip().upper().startswith(('INSERT', 'UPDATE', 'DELETE')) for s in seen))
                soup = fromstring(response.data)
                box = soup.xpath(f'//*[@name="{field}"]')[0]
                self.assertEqual(box.get('value', box.text_content()).strip(), value)
                self.assertEqual(soup.xpath('//*[@name="rule_name"]')[0].get('value'), value)
                if who != 'owner':
                    self.assertTrue('checked' in soup.get_element_by_id('scopeInstallation').attrib)
        for query in ('?cves=not-a-cve&cwes=abc', '?cves=cve-2026-111497&cwes=89',
                      '?cves=CVE-2026-111497%0A&cwes=CWE-0089', '?rule_name=untrusted',
                      '?cves=CVE-2026-111497,CVE-2026-111498&cwes=CWE-89,CWE-79'):
            soup = fromstring(self.get('admin', '/issue-rules/new' + query).data)
            self.assertEqual(soup.xpath('//*[@name="rule_name"]')[0].get('value'), '')
            for field in ('cves', 'cwes'):
                box = soup.xpath(f'//*[@name="{field}"]')[0]
                self.assertEqual(box.get('value', box.text_content()).strip(), '')
        self.assertEqual(self.get('developer', '/issue-rules/new?cves=CVE-2026-111497').status_code, 403)
        self.assertEqual(before, [self.db.session.query(model).count() for model in tables])

    def test_a_finding_matches_when_its_effective_cve_is_listed(self):
        listed = self.make_finding('listed', cve='CVE-2021-44228')
        resolved = self.make_finding('resolved', cve=None, resolved_cve='CVE-2022-22965')
        self.make_finding('other', cve='CVE-2020-0001')
        self.make_finding('none', cve=None)
        # A scanner CVE that is set wins over the resolved one, as everywhere (`effective_cve`).
        self.make_finding('shadowed', cve='CVE-2020-0002', resolved_cve='CVE-2021-44228')
        self.make_rule(cves=['CVE-2021-44228', 'CVE-2022-22965'])
        self.run_rules()
        self.assertEqual(self.staged_findings(), sorted([listed, resolved]))

    def test_the_dry_run_the_preview_and_the_finding_card_use_the_same_matcher(self):
        from services import issue_rule_view_service as view
        hit = self.make_finding('hit', cve='CVE-2021-44228')
        miss = self.make_finding('miss', cve='CVE-2020-0001')
        rule_id = self.make_rule(mode='dry_run', cves=['CVE-2021-44228'])
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(hit, 'would_create', None)])
        result = view.preview(self.db.session, self.user('admin'), dict(
            scope_type='project', scope_id=str(self.project_id), cves='cve-2021-44228'))
        self.assertEqual([row['id'] for row in result['open_rows'] + result['skipped_rows']
                          if row['id'] in (hit, miss)], [hit])
        rule = self.rule(rule_id)
        self.assertTrue(view._matches_finding(self.db.session, rule, hit, naive_utc_now()))
        self.assertFalse(view._matches_finding(self.db.session, rule, miss, naive_utc_now()))

    def test_ids_are_read_in_any_case_and_written_in_one_form(self):
        from services import issue_rule_service as service
        values = service.clean_rule(dict(name='r', scope_type='installation',
                                         cves=' cve-2021-44228,\nCVE-2022-22965 , Cve-2021-44228 '))
        self.assertEqual(values['cves'], ['CVE-2021-44228', 'CVE-2022-22965'])
        self.assertEqual(service.clean_rule(dict(name='r', scope_type='installation'))['cves'], [])
        self.assertEqual(service.clean_rule(dict(name='r', scope_type='installation', cves=['CVE-2024-12345']))['cves'],
                         ['CVE-2024-12345'])

    def test_garbage_is_refused_and_a_ghsa_id_is_not_a_cve(self):
        from services import issue_rule_service as service
        for text in ('not-a-cve', 'CVE-21-1', 'CVE-2021-12', 'CVE-2021-44228; DROP TABLE', 'GHSA-jfh8-c2jp-5v3q',
                     'CWE-89', 'CVE-2021-44228, oops'):
            with self.subTest(text), self.assertRaises(service.RuleInputError):
                service.clean_rule(dict(name='r', scope_type='installation', cves=text))

    def test_the_list_holds_at_most_one_hundred_ids(self):
        from services import issue_rule_service as service
        ids = [f'CVE-2024-{1000 + n}' for n in range(100)]
        self.assertEqual(len(service.clean_rule(dict(name='r', scope_type='installation', cves=ids))['cves']), 100)
        with self.assertRaises(service.RuleInputError):
            service.clean_rule(dict(name='r', scope_type='installation', cves=ids + ['CVE-2024-9999']))
        self.assertEqual(service.CVE_LIST_MAX, 100)

    def test_the_form_normalises_names_the_box_and_shows_the_cap(self):
        page = self.get('admin', '/issue-rules/new').get_data(as_text=True)
        self.assertIn('name="cves"', page)
        self.assertIn('At most 100', page)
        self.assertEqual(self.post('admin', '/issue-rules/new', self.rule_form(
            cves='cve-2021-44228\ncve-2022-22965')).status_code, 302)
        rule, = self.rules()
        self.assertEqual(rule.cves, ['CVE-2021-44228', 'CVE-2022-22965'])
        edit = self.get('admin', f'/issue-rules/{rule.id}/edit').get_data(as_text=True)
        self.assertIn('CVE-2021-44228, CVE-2022-22965', edit)
        self.assertIn('CVE: CVE-2021-44228, CVE-2022-22965', self.get('admin', '/issue-rules/').get_data(as_text=True))
        refused = self.post('admin', '/issue-rules/new', self.rule_form(cves='CVE-2021-44228, nope'))
        self.assertEqual(refused.status_code, 400)
        self.assertIn('data-field-error="cves"', refused.get_data(as_text=True))
        self.assertEqual(len(self.rules()), 1)

    def test_changing_the_list_of_a_live_rule_needs_the_confirmation(self):
        from services import issue_rule_service as service
        rule_id = self.make_rule(mode='live', cves=['CVE-2021-44228'])
        with self.assertRaises(service.RuleInputError):
            service.update_rule(rule_id, {'cves': 'CVE-2022-22965'}, self.user('admin'))
        service.update_rule(rule_id, {'cves': 'CVE-2022-22965'}, self.user('admin'), confirmed_live_change=True)
        self.assertEqual(self.rule(rule_id).cves, ['CVE-2022-22965'])


class Migration258Test(Rules02Case):

    def test_migration_258_is_safe_to_run_again(self):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        from models import db
        from services import migration_service
        before = self.make_rule(name='before', cwes=['CWE-89'])
        self.assertFalse(migration_service._migrate_258_issue_rules_02(self.app))      # built by the schema
        db.session.remove()
        with db.engine.begin() as conn:                                                # the 257 shape
            conn.execute(text('ALTER TABLE n_issue_rule DROP COLUMN cves'))
            conn.execute(text('ALTER TABLE n_issue_rule DROP CONSTRAINT ck_issue_rule_scope_type'))
            conn.execute(text("ALTER TABLE n_issue_rule ADD CONSTRAINT ck_issue_rule_scope_type "
                              "CHECK (scope_type IN ('project', 'portfolio'))"))
            conn.execute(text('ALTER TABLE n_issue_rule ALTER COLUMN scope_id SET NOT NULL'))
        self.assertTrue(migration_service._migrate_258_issue_rules_02(self.app))
        self.assertFalse(migration_service._migrate_258_issue_rules_02(self.app))
        with db.engine.connect() as conn:
            columns = {row[0]: row[1] for row in conn.execute(text(
                "SELECT attname, attnotnull FROM pg_attribute WHERE attrelid = to_regclass('n_issue_rule') "
                "AND attnum > 0 AND NOT attisdropped"))}
            kept = conn.execute(text('SELECT name, scope_type, scope_id, cwes FROM n_issue_rule WHERE id = :id'),
                                {'id': before}).one()
        self.assertIn('cves', columns)
        self.assertFalse(columns['scope_id'])
        self.assertEqual(tuple(kept), ('before', 'project', self.project_id, ['CWE-89']))
        self.assertIsNotNone(self.installation_rule(name='after'))
        for scope_type, scope_id in (('project', None), ('installation', 5), ('bogus', None)):
            with self.subTest(scope_type, scope_id=scope_id), self.assertRaises(IntegrityError):
                self.make_rule(name='refused', scope_type=scope_type, scope_id=scope_id)
            db.session.rollback()
        self.assertIn('258_issue_rules_02', [name for name, _fn in migration_service._migration_list()])


if __name__ == '__main__':
    unittest.main()
