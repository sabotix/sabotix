"""Security review of INTG-12 part B (review/intg12b, commit cc50f7f): the guarantees the review checked and found
holding. These pass on the reviewed commit; they are here so the next change to the pages cannot lose them quietly.

- CSRF: every state change is a POST that needs the token (the part B suite runs with CSRF off, so it never proved it);
  no GET changes state, proved over every table; the Preview button leaves the token out of the address.
- A box ticked for one action confirms no other.
- Rule names, patterns, scanner, environment, Project, person and target text reach the page escaped, in pages and in
  the JSON `html` fragments.
- The component pattern: underscore and backslash are literal, a percent sign is a wildcard (organizer answer 5).
- A Project owner cannot reach another Project through `return_project`, `project=`, `rule_id=`, the scope fields or
  `?edit=`.
"""
import re
from pathlib import Path

from tests.intg12b_review_support import JSON, ReviewCase

ROOT = Path(__file__).resolve().parent.parent
EVIL = '<img src=x onerror=alert(1)>'
EVIL_ATTRIBUTE = 'x" autofocus onfocus=alert(2) y="'


class CsrfAndMethodsTest(ReviewCase):

    def snapshot(self):
        """A digest of every row of every table of the test schema: any write, of any kind, changes it."""
        self.db.session.expire_all()
        tables = [row[0] for row in self.db.session.execute(self.db.text(
            'SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename'))]
        return {table: self.db.session.execute(self.db.text(
            f"SELECT md5(coalesce(string_agg(x::text, ',' ORDER BY x::text), '')) FROM \"{table}\" x")).scalar()
            for table in tables}

    def test_every_state_change_needs_the_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.addCleanup(self.app.config.__setitem__, 'WTF_CSRF_ENABLED', False)
        finding = self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        before = self.snapshot()
        client = self.client_for(self.people['admin'])
        posts = ((f'/issue-rules/{rule_id}/mode', {'mode': 'live', 'confirmed_mode': '1'}),
                 (f'/issue-rules/{rule_id}/reset', {'confirmed_reset': '1'}),
                 (f'/issue-rules/{rule_id}/delete', {'confirmed_delete': '1'}),
                 ('/issue-rules/new', self.rule_form()), (f'/issue-rules/{rule_id}/edit', self.rule_form()),
                 (f'/issue-rules/finding/{finding}/exclude', {}), (f'/issue-rules/finding/{finding}/allow', {}))
        for path, data in posts:
            self.assertEqual(client.post(path, data=data).status_code, 400, path)
        self.assertEqual(self.snapshot(), before, 'a refused POST changed something')
        # The same routes do nothing for a GET.
        for path in (f'/issue-rules/{rule_id}/mode', f'/issue-rules/{rule_id}/reset', f'/issue-rules/{rule_id}/delete',
                     f'/issue-rules/finding/{finding}/exclude', f'/issue-rules/finding/{finding}/allow'):
            self.assertEqual(client.get(path).status_code, 405, path)
        self.assertEqual(self.snapshot(), before)
        # With the page's own token the same request works.
        page = client.get(f'/issue-rules/{rule_id}').get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        response = client.post(f'/issue-rules/{rule_id}/mode', data={'mode': 'live', 'confirmed_mode': '1',
                                                                   'csrf_token': token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.rule(rule_id).mode, 'live')

    def test_no_get_of_the_pages_writes_to_any_table(self):
        finding = self.make_finding('a', component='lib')
        rule_id = self.make_rule(mode='dry_run', categories=['package'])
        self.make_rule(name='Product rule', scope_type='portfolio', scope_id=self.portfolio_id, mode='live')
        other_project, _ = self.second_project()
        before = self.snapshot()
        preview = {'scope_type': 'project', 'scope_project': str(self.project_id), 'categories': 'package',
                   'rule_id': str(rule_id), 'kev_only': 'on', 'epss_min': '0.1', 'cwes': 'CWE-89',
                   'component_pattern': 'li_'}
        for who in ('admin', 'sec_admin', 'owner', 'maintainer', 'developer', 'outsider'):
            for path, kwargs in (('/issue-rules/', {}), ('/issue-rules/new', {}), (f'/issue-rules/new?project={self.project_id}', {}),
                                 (f'/issue-rules/{rule_id}', {}), (f'/issue-rules/{rule_id}/edit', {}),
                                 (f'/issue-rules/{rule_id}?decisions=failed', {}),
                                 ('/issue-rules/preview', {'query_string': preview, 'headers': JSON}),
                                 ('/issue-rules/preview', {'query_string': preview}),
                                 (f'/issue-rules/project/{self.project_id}/section?edit={rule_id}', {'headers': JSON}),
                                 (f'/issue-rules/project/{other_project}/section', {'headers': JSON}),
                                 (f'/finding/{finding}', {})):
                self.get(who, path, **kwargs)
        self.assertEqual(self.snapshot(), before, 'a GET changed a table')
        # The digest does see a change (a rename), so the equality above is not vacuous.
        self.db.session.get(type(self.rule(rule_id)), rule_id).name = 'renamed'
        self.db.session.commit()
        self.assertNotEqual(self.snapshot(), before)

    def test_the_preview_button_leaves_the_token_out_of_the_address(self):
        page = self.get('admin', '/issue-rules/new').get_data(as_text=True)
        button = re.search(r'<button[^>]*data-rule-preview-button[^>]*>', page).group(0)
        self.assertIn('type="button"', button)
        self.assertNotIn('formaction', button)
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        start = script.index('function initIssueRulesPreview')
        body = script[start:script.index('window.initIssueRulesPreview', start)]
        self.assertIn("key !== 'csrf_token'", body)
        self.assertNotIn("method: 'POST'", body)


class ConfirmationTest(ReviewCase):

    def test_a_box_ticked_for_one_action_confirms_no_other(self):
        finding = self.make_finding('a')
        rule_id = self.make_rule(mode='dry_run')
        self.run_rules()
        self.assertEqual(self.decisions(rule_id), [(finding, 'would_create', None)])
        others = {'mode': {'confirmed_reset': '1', 'confirmed_delete': '1'},
                  'reset': {'confirmed_mode': '1', 'confirmed_delete': '1'},
                  'delete': {'confirmed_mode': '1', 'confirmed_reset': '1'}}
        for action, boxes in others.items():
            with self.subTest(action=action):
                data = dict(boxes, mode='live', return_project=str(self.project_id))
                self.post('admin', f'/issue-rules/{rule_id}/{action}', data)
                self.post('owner', f'/issue-rules/{rule_id}/{action}', data, headers=JSON)
        for value in ('0', '', 'on', 'true', 'yes'):
            with self.subTest(box=value):
                for action in ('mode', 'reset', 'delete'):
                    self.post('admin', f'/issue-rules/{rule_id}/{action}', {'mode': 'live', f'confirmed_{action}': value})
        self.assertEqual(self.rule(rule_id).mode, 'dry_run')
        self.assertEqual(self.decisions(rule_id), [(finding, 'would_create', None)])
        self.assertEqual(self.audits('issue_rule_mode_change') + self.audits('issue_rule_decision_reset')
                         + self.audits('issue_rule_delete'), [])


class OutputTest(ReviewCase):

    def test_text_a_person_typed_reaches_every_page_and_fragment_escaped(self):
        from models import User
        from models.native import NativeEnvironment, NativeProject, NativeScanTool
        self.db.session.get(NativeProject, self.project_id).name = EVIL
        self.db.session.get(NativeEnvironment, self.environment_id).name = EVIL_ATTRIBUTE
        self.db.session.add(NativeScanTool(name=EVIL_ATTRIBUTE))
        self.db.session.query(User).filter_by(id='intg05-developer').update({'name': EVIL_ATTRIBUTE})
        self.db.session.query(User).filter_by(id='intg05-owner').update({'name': EVIL})
        self.binding().target_ref = EVIL
        self.db.session.commit()
        finding = self.make_finding(EVIL, component=EVIL)
        excluded = self.make_finding('excluded one')
        rule_id = self.make_rule(name=EVIL, scanners=[EVIL_ATTRIBUTE], environments=[self.environment_id],
                                 component_pattern=EVIL, mode='live', created_by=EVIL)
        self.post('owner', f'/issue-rules/finding/{excluded}/exclude')  # ISSUE-EXCLUDE-ROLE-01: owners exclude
        outputs = {
            'list': self.get('admin', '/issue-rules/').get_data(as_text=True),
            'detail admin': self.get('admin', f'/issue-rules/{rule_id}').get_data(as_text=True),
            'detail owner': self.get('owner', f'/issue-rules/{rule_id}').get_data(as_text=True),
            'detail developer': self.get('developer', f'/issue-rules/{rule_id}').get_data(as_text=True),
            'edit': self.get('admin', f'/issue-rules/{rule_id}/edit').get_data(as_text=True),
            'new': self.get('owner', f'/issue-rules/new?project={self.project_id}').get_data(as_text=True),
            'section': self.get('owner', f'/issue-rules/project/{self.project_id}/section?edit={rule_id}',
                                headers=JSON).get_json()['html'],
            'section reader': self.get('developer', f'/issue-rules/project/{self.project_id}/section',
                                       headers=JSON).get_json()['html'],
            'preview': self.get('admin', '/issue-rules/preview', headers=JSON, query_string={
                'scope_type': 'project', 'scope_project': str(self.project_id), 'component_pattern': EVIL,
                'rule_id': str(rule_id)}).get_json()['html'],
            'preview plain': self.get('admin', '/issue-rules/preview', query_string={
                'scope_type': 'project', 'scope_project': str(self.project_id), 'scanners': EVIL}).get_data(as_text=True),
            'preview error': self.get('admin', '/issue-rules/preview', headers=JSON, query_string={
                'scope_type': 'project', 'scope_project': str(self.project_id),
                'scanners': EVIL}).get_json()['html'],
            'save refused': self.post('admin', '/issue-rules/new', self.rule_form(scanners=[EVIL])).get_data(as_text=True),
            'save refused window': self.post('owner', '/issue-rules/new', self.rule_form(
                scanners=[EVIL], return_project=str(self.project_id)), headers=JSON).get_json()['html'],
            'card will open': self.finding_page('admin', finding),
            'card excluded': self.finding_page('admin', excluded),
        }
        for label, output in outputs.items():
            with self.subTest(output=label):
                self.assertNotIn('<img src=x', output)
                self.assertNotIn('x" autofocus', output)
        for label in ('list', 'detail admin', 'edit', 'preview', 'card will open', 'card excluded'):
            self.assertIn('&lt;img src=x onerror=alert(1)&gt;', outputs[label], f'control: {label} prints the text')


class ComponentPatternTest(ReviewCase):

    def test_underscore_and_backslash_are_literal_and_percent_is_a_wildcard(self):
        names = {'underscore': 'a_b', 'other letter': 'axb', 'backslash': 'a\\b', 'percent': 'a%b', 'other': 'zzz'}
        ids = {label: self.make_finding(label, component=component) for label, component in names.items()}

        def matched(pattern):
            html = self.get('admin', '/issue-rules/preview', headers=JSON, query_string={
                'scope_type': 'project', 'scope_project': str(self.project_id), 'component_pattern': pattern,
            }).get_json()['html']
            found = {int(i) for i in re.findall(r'data-preview-row="would_open" data-finding="(\d+)"', html)}
            return {label for label, finding_id in ids.items() if finding_id in found}

        self.assertEqual(matched('a_b'), {'underscore'})
        self.assertEqual(matched('A_B'), {'underscore'}, 'not case sensitive')
        self.assertEqual(matched('_'), {'underscore'})
        self.assertEqual(matched('a\\b'), {'backslash'})
        self.assertEqual(matched('\\'), {'backslash'})
        self.assertEqual(matched('a\\%b'), {'backslash'}, 'a backslash before a percent sign is a literal backslash')
        self.assertEqual(matched('a%b'), {'underscore', 'other letter', 'backslash', 'percent'}, 'percent: wildcard')
        self.assertEqual(matched('%'), set(names))


class OwnerBoundaryTest(ReviewCase):
    """A Project owner of the bound Project reaches nothing of a Project they hold no grant on."""

    def setUp(self):
        super().setUp()
        from models.native import NativeEnvironment, NativeIssueRuleDecision
        self.other_project, self.other_finding = self.second_project('private-project')
        self.other_env = self.db.session.query(NativeEnvironment.id).filter_by(product_id=self.other_project).scalar()
        self.other_rule = self.make_rule(name='Rule of the private project', scope_id=self.other_project,
                                         mode='dry_run')
        self.db.session.add(NativeIssueRuleDecision(rule_id=self.other_rule, finding_id=self.other_finding,
                                                    outcome='would_create', decided_at=self.now()))
        self.db.session.commit()
        self.own_rule = self.make_rule(name='Rule of my project', mode='dry_run')

    def now(self):
        from tests.intg12_support import naive_utc_now
        return naive_utc_now()

    def other(self):
        return self.rule(self.other_rule)

    def test_the_other_projects_rule_is_a_404_on_every_route_whatever_return_project_says(self):
        for path in (f'/issue-rules/{self.other_rule}', f'/issue-rules/{self.other_rule}/edit'):
            self.assertEqual(self.get('owner', path).status_code, 404, path)
        for return_project in (str(self.project_id), str(self.other_project)):
            data = {'return_project': return_project, 'confirmed_mode': '1', 'confirmed_reset': '1',
                    'confirmed_delete': '1', 'mode': 'live'}
            for action in ('mode', 'reset', 'delete', 'edit'):
                response = self.post('owner', f'/issue-rules/{self.other_rule}/{action}',
                                     dict(self.rule_form(), **data), headers=JSON)
                self.assertEqual(response.status_code, 404, (action, return_project))
        other = self.other()
        self.assertEqual((other.name, other.mode, other.enabled), ('Rule of the private project', 'dry_run', True))
        self.assertEqual(len(self.decisions(self.other_rule)), 1)

    def test_the_other_projects_section_preview_and_form_are_closed(self):
        self.assertEqual(self.get('owner', f'/issue-rules/project/{self.other_project}/section', headers=JSON).status_code, 403)
        self.assertEqual(self.get('owner', f'/issue-rules/new?project={self.other_project}').status_code, 403)
        base = {'scope_type': 'project', 'min_age_days': '1', 'daily_cap': '20'}
        self.assertEqual(self.get('owner', '/issue-rules/preview', headers=JSON, query_string=dict(
            base, scope_project=str(self.other_project))).status_code, 403)
        self.assertEqual(self.get('owner', '/issue-rules/preview', headers=JSON, query_string=dict(
            base, scope_project=str(self.other_project), rule_id=str(self.other_rule))).status_code, 404)
        self.assertEqual(self.get('owner', '/issue-rules/preview', headers=JSON, query_string=dict(
            base, scope_type='portfolio', scope_portfolio=str(self.portfolio_id))).status_code, 403)
        # The own Project's section ignores an `edit=` that names the other Project's rule.
        response = self.get('owner', f'/issue-rules/project/{self.project_id}/section?edit={self.other_rule}', headers=JSON)
        self.assertEqual(response.status_code, 200)
        html = response.get_json()['html']
        self.assertNotIn('Rule of the private project', html)
        self.assertNotIn('data-rule-form-box', html)
        self.assertNotIn('private-project', html)

    def test_writing_for_the_other_project_is_refused_and_the_scope_fields_are_ignored_for_the_own(self):
        for data in (dict(self.rule_form(scope_project=str(self.other_project)), project=str(self.other_project)),
                     dict(self.rule_form(scope_project=str(self.other_project)), return_project=str(self.other_project)),
                     dict(self.rule_form(scope_project=str(self.other_project)), project=str(self.other_project),
                          return_project=str(self.project_id))):
            self.assertEqual(self.post('owner', '/issue-rules/new', data, headers=JSON).status_code, 403)
        self.assertEqual(len(self.rules()), 2)
        # Own Project named in the window, the other Project (and the portfolio) in the scope fields: the own one wins.
        response = self.post('owner', '/issue-rules/new', dict(
            self.rule_form(rule_name='Scoped by the window', scope_project=str(self.other_project)),
            return_project=str(self.project_id)), headers=JSON)
        self.assertEqual(response.status_code, 200)
        created = [r for r in self.rules() if r.name == 'Scoped by the window']
        self.assertEqual([(r.scope_type, r.scope_id) for r in created], [('project', self.project_id)])
        # Editing an own rule cannot move it, and cannot borrow the other Project's environment.
        response = self.post('owner', f'/issue-rules/{self.own_rule}/edit', self.rule_form(
            rule_name='Renamed', scope_project=str(self.other_project), scope_type='project',
            environments=[str(self.other_env)], return_project=str(self.project_id)), headers=JSON)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.rule(self.own_rule).name, 'Rule of my project')
        response = self.post('owner', f'/issue-rules/{self.own_rule}/edit', self.rule_form(
            rule_name='Renamed', scope_project=str(self.other_project), scope_type='project'), headers=JSON)
        self.assertEqual((self.rule(self.own_rule).name, self.rule(self.own_rule).scope_id), ('Renamed', self.project_id))

    def test_a_return_project_the_person_cannot_read_draws_nothing_of_it(self):
        response = self.post('owner', f'/issue-rules/{self.own_rule}/edit', self.rule_form(
            return_project=str(self.other_project)), headers=JSON)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('private-project', response.get_data(as_text=True))
        self.assertIsNone(response.get_json(silent=True))

    def test_the_other_projects_findings_cannot_be_excluded_or_allowed(self):
        from models.native import NativeIssueRuleExclusion
        self.post('owner', f'/issue-rules/finding/{self.other_finding}/exclude')
        self.assertEqual(self.db.session.query(NativeIssueRuleExclusion).count(), 0)
        self.db.session.add(NativeIssueRuleExclusion(finding_id=self.other_finding, user_id='intg05-sec'))
        self.db.session.commit()
        self.post('owner', f'/issue-rules/finding/{self.other_finding}/allow')
        self.assertEqual(self.db.session.query(NativeIssueRuleExclusion).count(), 1)
        self.assertEqual(self.audits('issue_rule_exclusion_remove'), [])
