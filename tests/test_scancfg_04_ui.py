"""SCANCFG-01 phase 4: the project page's scan definitions (internal plan SCANCFG-01).

Run with `vm_pytest.sh --guard-lite <wt> scancfg-p4 tests/test_scancfg_04_ui.py tests/test_scancfg_04_budget.py
tests/test_scancfg_01_definitions.py -q -n 2 -s`.

- the form is generated from the option catalogue: every option has a label and a field, a posted form is read back
  into the service's arguments (blank is "not set"), a stored definition and a refused post print in the same shapes;
- K3: the project's maintainers and owners, an admin and a sec_admin create, edit, disable, enable and delete; a
  developer or a viewer reads the list and gets a 403 on every form, write and the history;
- the service is the one validator: a refused extra argument comes back in the page naming its position and flag, never
  the value, with what was typed still in the form; a stale version is a conflict, not an overwrite;
- every change is a new version, the history lists them newest first, a deleted definition is gone from the list;
- an id never crosses projects (404);
- the run form and the schedule form offer a "Use saved definition" picker with only the definitions that may run
  there; a run with one passes `definition=` and not the form's scanner, scope or rulesets, and without the keyword on
  `prepare_and_enqueue` it is refused rather than run without the definition; a schedule keeps `definition_id`.
"""
import os
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from werkzeug.datastructures import MultiDict

from models import db
from models.manual_scan import ScanDefinition, ScanDefinitionRevision, ScanSchedule
from models.native import NativeEnvironment, NativeProject, NativeProjectMember
from services import scan_definition_form as forms
from services import scan_definition_service as sds
from tests.manual_scan_test_utils import ManualScanTestBase


class UiBase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.admin = self.make_user('user-admin', role='admin')
        self.secadmin = self.make_user('user-secadmin', role='sec_admin')
        self.owner = self.make_user('user-owner')
        self.developer = self.make_user('user-developer')
        self.viewer = self.make_user('user-viewer')
        for user, level in ((self.owner, 'owner'), (self.developer, 'developer'), (self.viewer, 'viewer')):
            db.session.add(NativeProjectMember(product_id=self.project.id, user_id=user.id, access_level=level))
        self.other_project = NativeProject(name='other-service', prod_type_id=self.portfolio.id)
        db.session.add(self.other_project)
        db.session.flush()
        self.other_env = NativeEnvironment(name='Other', product_id=self.other_project.id,
                                           source_code_management_uri='https://gitlab.example.com/secops/other')
        self.second_env = NativeEnvironment(name='Second', product_id=self.project.id,
                                            source_code_management_uri='https://gitlab.example.com/secops/second')
        db.session.add_all([self.other_env, self.second_env])
        db.session.commit()
        self.base = f'/project/{self.project.id}/scan-definitions'

    def definition(self, user='user-maintainer', **kwargs):
        kwargs.setdefault('project_id', self.project.id)
        kwargs.setdefault('name', 'trivy-strict')
        kwargs.setdefault('scanner', 'Trivy')
        return sds.create_definition(db.session, db.session.get(type(self.admin), user), **kwargs)

    def semgrep_form(self, **overrides):
        data = {'scanner': 'Semgrep', 'name': 'semgrep-go', 'opt_exclude': 'docs\nvendor',
                'opt_exclude_rules': 'rule.a', 'opt_severity_min': 'WARNING', 'extra_args': '--max-target-bytes\n1000000',
                'scope': 'services/api', 'enabled': 'on'}
        data.update(overrides)
        return data

    @staticmethod
    def block(html, marker):
        """The part of `html` from `marker` to the end of the element it opens (a flat, good-enough cut for tests)."""
        start = html.index(marker)
        return html[start:html.index('</div>', start) + 6]


class FormTest(UiBase):

    def test_every_catalogue_option_has_a_label_a_help_text_and_a_field(self):
        settings = sds.ms.get_settings(self.app)
        for scanner, catalog in sds.SCANNER_OPTION_CATALOG.items():
            fields = forms.form_fields(scanner, settings)
            self.assertEqual([field['option'] for field in fields], list(catalog), scanner)
            for field in fields:
                self.assertIn(field['option'], forms.OPTION_TEXT)
                self.assertTrue(str(field['label']) and str(field['help']), field['option'])
                self.assertEqual(field['name'], f"opt_{field['option']}")

    def test_a_blank_form_sets_nothing_and_a_typed_one_is_read_by_kind(self):
        blank = forms.read_form('Trivy', MultiDict({'name': 'x'}))
        self.assertEqual(blank['options'], {})
        self.assertEqual((blank['extra_args'], blank['scope_paths'], blank['environment_id'], blank['enabled']),
                         ([], [], None, False))
        typed = forms.read_form('Trivy', MultiDict([
            ('name', ' t '), ('opt_severity', 'HIGH'), ('opt_severity', 'CRITICAL'), ('opt_ignore_unfixed', 'true'),
            ('opt_timeout_minutes', ' 20 '), ('opt_skip_dirs', 'docs\n\n vendor \n'), ('extra_args', '--parallel\n\n2\n'),
            ('scope', 'a\nb'), ('environment_id', '7'), ('enabled', 'on')]))
        self.assertEqual(typed['options'], {'severity': ['HIGH', 'CRITICAL'], 'ignore_unfixed': True,
                                            'timeout_minutes': '20', 'skip_dirs': ['docs', 'vendor']})
        self.assertEqual((typed['extra_args'], typed['scope_paths'], typed['environment_id'], typed['enabled']),
                         (['--parallel', '2'], ['a', 'b'], 7, True))
        self.assertIs(forms.read_form('Trivy', MultiDict({'opt_ignore_unfixed': 'false'}))['options']['ignore_unfixed'],
                      False)

    def test_a_stored_definition_and_a_refused_post_print_in_the_same_shapes(self):
        definition = self.definition(options={'severity': ['HIGH'], 'ignore_unfixed': True, 'skip_dirs': ['docs'],
                                              'timeout_minutes': 15}, extra_args=['--parallel', '2'],
                                     scope_paths=['svc'])
        stored = forms.definition_values('Trivy', definition)
        self.assertEqual(stored['opt_severity'], ['HIGH'])
        self.assertEqual((stored['opt_ignore_unfixed'], stored['opt_timeout_minutes'], stored['opt_skip_dirs']),
                         ('true', '15', 'docs'))
        self.assertEqual((stored['extra_args'], stored['scope']), ('--parallel\n2', 'svc'))
        posted = forms.posted_values('Trivy', MultiDict([('opt_severity', 'HIGH'), ('extra_args', 'x\ny')]))
        self.assertEqual(posted['opt_severity'], ['HIGH'])
        self.assertEqual(posted['extra_args'], 'x\ny')
        self.assertEqual(set(stored), set(posted))

    def test_the_summary_names_what_is_set_and_cuts_long_lists(self):
        definition = self.definition(options={'skip_dirs': ['a', 'b', 'c', 'd', 'e'], 'ignore_unfixed': True},
                                     extra_args=['--parallel', '2'], scope_paths=['svc'])
        lines = {str(label): str(text) for label, text in forms.summary_lines('Trivy', definition)}
        self.assertEqual(lines['Skipped directories'], 'a, b, c +2')
        self.assertEqual(lines['Extra arguments'], '--parallel 2')
        self.assertEqual(lines['Scope'], 'svc')
        self.assertEqual(forms.summary_lines('Trivy', self.definition(name='bare')), [])

    def test_no_default_exclusions_is_a_checkbox_that_freezes_empty_lists(self):
        self.assertEqual(forms.read_form('Gitleaks', MultiDict({'opt_no_default_excludes': 'true'}))['options'],
                         {'no_default_excludes': True})
        self.assertEqual(forms.read_form('Gitleaks', MultiDict({}))['options'], {})
        field = next(f for f in forms.form_fields('Gitleaks') if f['option'] == 'no_default_excludes')
        self.assertTrue(field['checkbox'])
        bare = self.definition(scanner='Gitleaks', name='gl-bare', options={'no_default_excludes': True})
        frozen = sds.apply_definition({}, bare)
        self.assertEqual((frozen['gitleaks_exclude_paths'], frozen['gitleaks_exclude_files']), ([], []))
        own = self.definition(scanner='Gitleaks', name='gl-own',
                              options={'no_default_excludes': True, 'exclude_paths': ['vendor']})
        frozen = sds.apply_definition({}, own)
        self.assertEqual((frozen['gitleaks_exclude_paths'], frozen['gitleaks_exclude_files']), (['vendor'], []))
        plain = self.definition(scanner='Gitleaks', name='gl-plain', options={'honor_repo_config': True})
        self.assertNotIn('gitleaks_exclude_paths', sds.apply_definition({}, plain))

    def test_a_held_ruleset_the_installation_no_longer_offers_is_kept_in_the_form(self):
        settings = sds.ms.get_settings(self.app)
        fields = forms.form_fields('Semgrep', settings, {'opt_rulesets': ['p/retired-pack']})
        rulesets = next(field for field in fields if field['option'] == 'rulesets')
        self.assertIn('p/retired-pack', rulesets['choices'])


class AccessTest(UiBase):

    def test_the_project_page_links_to_the_list(self):
        self.login(self.viewer.id)
        html = self.client.get(f'/project/{self.project.id}').get_data(as_text=True)
        self.assertIn('data-project-scan-definitions-link', html)
        scan_menu = html[html.index('data-project-scan-menu'):]
        self.assertIn('data-project-scan-definitions-link', scan_menu[:scan_menu.index('</ul>')])
        self.assertIn(self.base, html)

    def test_who_writes_is_the_maintainers_owners_admins_and_security_admins(self):
        for user in (self.maintainer, self.owner, self.admin, self.secadmin):
            self.login(user.id)
            response = self.client.get(self.base)
            self.assertEqual(response.status_code, 200, user.id)
            self.assertIn('data-definition-new', response.get_data(as_text=True), user.id)
            self.assertEqual(self.client.get(self.base + '/new').status_code, 200, user.id)

    def test_a_developer_and_a_viewer_read_the_list_and_nothing_else(self):
        definition = self.definition(options={'skip_dirs': ['skip-me-dir']})
        for user in (self.developer, self.viewer):
            self.login(user.id)
            response = self.client.get(self.base)
            html = response.get_data(as_text=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn('trivy-strict', html)
            self.assertIn('skip-me-dir', html, 'what the project leaves out is readable (K5)')
            for hidden in ('data-definition-new', 'data-definition-history-link', 'maintainer@example.com'):
                self.assertNotIn(hidden, html, (user.id, hidden))
            for path in ('/new', f'/{definition.id}/edit', f'/{definition.id}/history'):
                self.assertEqual(self.client.get(self.base + path).status_code, 403, (user.id, path))
            for path in ('/new', f'/{definition.id}/edit', f'/{definition.id}/enable', f'/{definition.id}/disable',
                         f'/{definition.id}/delete'):
                response = self.client.post(self.base + path, data=self.semgrep_form())
                self.assertEqual(response.status_code, 403, (user.id, path))
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)
        self.assertEqual(db.session.get(ScanDefinition, definition.id).version, 1)

    def test_an_id_never_crosses_projects(self):
        definition = self.definition()
        self.login(self.admin.id)
        other = f'/project/{self.other_project.id}/scan-definitions/{definition.id}'
        for path in ('/edit', '/history'):
            self.assertEqual(self.client.get(other + path).status_code, 404, path)
        for path in ('/enable', '/disable', '/delete', '/edit'):
            self.assertEqual(self.client.post(other + path).status_code, 404, path)
        self.assertEqual(db.session.get(ScanDefinition, definition.id).version, 1)


class WriteTest(UiBase):

    def test_the_first_step_offers_every_scanner_with_a_form(self):
        self.login(self.maintainer.id)
        html = self.client.get(self.base + '/new').get_data(as_text=True)
        for scanner in sds.SCANNER_OPTION_CATALOG:
            self.assertIn(f'data-definition-scanner="{scanner}"', html)
        self.assertNotIn('data-definition-form', html)

    def test_the_form_of_each_scanner_carries_its_own_fields(self):
        self.login(self.maintainer.id)
        for scanner, catalog in sds.SCANNER_OPTION_CATALOG.items():
            html = self.client.get(self.base + '/new', query_string={'scanner': scanner}).get_data(as_text=True)
            self.assertIn(f'data-definition-form="{scanner}"', html)
            for option in catalog:
                self.assertIn(f'data-definition-option="{option}"', html, (scanner, option))
            self.assertIn('name="extra_args"', html)
            if scanner == 'Gitleaks':
                self.assertRegex(html, r'type="checkbox" name="opt_no_default_excludes" value="true"')
            # DAST-20-A: a ZAP definition has no repository scope and takes no extra arguments.
            self.assertEqual('name="scope"' in html, scanner not in ('Trivy Image', 'ZAP'), scanner)
            self.assertEqual('data-definition-allowed-flags' in html, scanner != 'ZAP', scanner)

    def test_a_maintainer_creates_a_definition_with_options_arguments_and_scope(self):
        self.login(self.maintainer.id)
        response = self.client.post(self.base + '/new', data=self.semgrep_form(environment_id=str(self.environment.id)))
        self.assertEqual(response.status_code, 302)
        definition = db.session.query(ScanDefinition).one()
        self.assertEqual(definition.options, {'exclude': ['docs', 'vendor'], 'exclude_rules': ['rule.a'],
                                              'severity_min': 'WARNING'})
        self.assertEqual((definition.extra_args, definition.scope_paths, definition.enabled, definition.version),
                         (['--max-target-bytes', '1000000'], ['services/api'], True, 1))
        self.assertEqual((definition.environment_id, definition.created_by_email), (self.environment.id,
                                                                                    'maintainer@example.com'))
        page = self.client.get(self.base).get_data(as_text=True)
        self.assertIn('semgrep-go', page)
        self.assertIn(self.environment.name, page)

    def test_a_refused_extra_argument_names_its_position_and_flag_never_the_value(self):
        self.login(self.maintainer.id)
        response = self.client.post(self.base + '/new', data=self.semgrep_form(extra_args='--foo=hunter2value'))
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 422)
        band = self.block(html, 'data-status-band="definition-error"')
        self.assertIn('--foo', band)
        self.assertNotIn('hunter2value', band)
        self.assertIn('hunter2value', html, 'what was typed stays in the form')
        self.assertEqual(db.session.query(ScanDefinition).count(), 0)
        response = self.client.post(self.base + '/new', data=self.semgrep_form(extra_args='--max-target-bytes\n--jobs'))
        self.assertIn('extra argument 2', self.block(response.get_data(as_text=True),
                                                     'data-status-band="definition-error"'))

    def test_a_refused_option_keeps_the_other_values_in_the_form(self):
        self.login(self.maintainer.id)
        response = self.client.post(self.base + '/new', data=self.semgrep_form(opt_severity_min='LOUD'))
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 422)
        self.assertIn('data-status-band="definition-error"', html)
        self.assertIn('semgrep-go', html)
        self.assertIn('rule.a', html)

    def test_a_name_taken_and_an_environment_of_another_project_are_refused(self):
        self.definition(name='taken')
        self.login(self.maintainer.id)
        response = self.client.post(self.base + '/new', data=self.semgrep_form(name='Taken'))
        self.assertEqual(response.status_code, 409)
        response = self.client.post(self.base + '/new',
                                    data=self.semgrep_form(environment_id=str(self.other_env.id)))
        self.assertEqual(response.status_code, 422)
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)

    def test_an_edit_is_a_new_version_and_the_history_lists_them_newest_first(self):
        definition = self.definition(options={'skip_dirs': ['docs']})
        self.login(self.maintainer.id)
        page = self.client.get(f'{self.base}/{definition.id}/edit').get_data(as_text=True)
        self.assertIn('name="expected_version" value="1"', page)
        self.assertIn('docs', page)
        response = self.client.post(f'{self.base}/{definition.id}/edit', data={
            'name': 'trivy-strict', 'opt_skip_dirs': 'docs\nvendor', 'expected_version': '1', 'enabled': 'on'})
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        definition = db.session.get(ScanDefinition, definition.id)
        self.assertEqual((definition.version, definition.options), (2, {'skip_dirs': ['docs', 'vendor']}))
        self.assertEqual(db.session.query(ScanDefinitionRevision).count(), 2)
        history = self.client.get(f'{self.base}/{definition.id}/history').get_data(as_text=True)
        self.assertEqual(re.findall(r'data-revision-row data-version="(\d+)"', history), ['2', '1'])
        self.assertIn('skip_dirs +vendor', history)

    def test_a_form_that_changes_nothing_writes_nothing(self):
        definition = self.definition(options={'skip_dirs': ['docs']})
        self.login(self.maintainer.id)
        self.client.post(f'{self.base}/{definition.id}/edit', data={
            'name': 'trivy-strict', 'opt_skip_dirs': 'docs', 'expected_version': '1', 'enabled': 'on'})
        db.session.expire_all()
        self.assertEqual(db.session.get(ScanDefinition, definition.id).version, 1)
        self.assertEqual(db.session.query(ScanDefinitionRevision).count(), 1)

    def test_an_edit_over_a_newer_version_is_a_conflict_not_an_overwrite(self):
        definition = self.definition()
        sds.update_definition(db.session, self.maintainer, definition.id, options={'skip_dirs': ['docs']})
        self.login(self.maintainer.id)
        response = self.client.post(f'{self.base}/{definition.id}/edit', data={
            'name': 'trivy-strict', 'opt_skip_dirs': 'other', 'expected_version': '1', 'enabled': 'on'})
        self.assertEqual(response.status_code, 409)
        self.assertIn('changed since it was opened', response.get_data(as_text=True))
        db.session.expire_all()
        self.assertEqual(db.session.get(ScanDefinition, definition.id).options, {'skip_dirs': ['docs']})

    def test_disable_enable_and_delete(self):
        definition = self.definition()
        self.login(self.owner.id)
        self.client.post(f'{self.base}/{definition.id}/disable', data={'expected_version': '1'})
        db.session.expire_all()
        self.assertFalse(db.session.get(ScanDefinition, definition.id).enabled)
        self.client.post(f'{self.base}/{definition.id}/enable', data={'expected_version': '2'})
        db.session.expire_all()
        self.assertTrue(db.session.get(ScanDefinition, definition.id).enabled)
        self.client.post(f'{self.base}/{definition.id}/delete', data={'expected_version': '3'})
        db.session.expire_all()
        self.assertIsNotNone(db.session.get(ScanDefinition, definition.id).deleted_at)
        self.assertNotIn('trivy-strict', self.client.get(self.base).get_data(as_text=True))
        self.assertEqual(self.client.get(f'{self.base}/{definition.id}/edit').status_code, 404)

    def test_a_stale_delete_says_so_and_deletes_nothing(self):
        definition = self.definition()
        self.login(self.maintainer.id)
        response = self.client.post(f'{self.base}/{definition.id}/delete', data={'expected_version': '9'},
                                    follow_redirects=True)
        self.assertIn('changed since it was opened', response.get_data(as_text=True))
        db.session.expire_all()
        self.assertIsNone(db.session.get(ScanDefinition, definition.id).deleted_at)


class PickerTest(UiBase):

    def definitions(self):
        return {
            'open': self.definition(name='open-one', scope_paths=['svc']),
            'bound': self.definition(name='bound-here', environment_id=self.environment.id),
            'elsewhere': self.definition(name='bound-there', environment_id=self.second_env.id),
            'off': self.definition(name='switched-off', enabled=False),
        }

    def run_form(self, **query):
        query.setdefault('environment_id', self.environment.id)
        query.setdefault('project_id', self.project.id)
        return self.client.get('/scans/run', query_string=query)

    def test_the_run_form_offers_the_definitions_that_may_run_in_this_environment(self):
        made = self.definitions()
        self.login(self.maintainer.id)
        html = self.run_form().get_data(as_text=True)
        select = html[html.index('data-definition-select'):]
        select = select[:select.index('</select>')]
        self.assertIn(f'value="{made["open"].id}"', select)
        self.assertIn(f'value="{made["bound"].id}"', select)
        self.assertNotIn(f'value="{made["elsewhere"].id}"', select)
        self.assertNotIn(f'value="{made["off"].id}"', select)
        self.assertIn('data-definition-override', html)

    def test_no_definition_no_picker(self):
        self.login(self.maintainer.id)
        self.assertNotIn('data-definition-select', self.run_form().get_data(as_text=True))

    def test_a_chosen_definition_is_kept_through_the_check_redirect(self):
        made = self.definitions()
        self.login(self.maintainer.id)
        response = self.client.post('/scans/preview', data={
            'environment_id': str(self.environment.id), 'project_id': str(self.project.id), 'ref': 'main',
            'definition_id': str(made['open'].id)})
        self.assertEqual(response.status_code, 302)
        self.assertIn(f'definition_id={made["open"].id}', response.headers['Location'])
        html = self.run_form(ref='main', definition_id=made['open'].id).get_data(as_text=True)
        # SCANCFG-03: a form that comes back with a definition shows it fixed (as "Run now" opens it), with a way out.
        self.assertIn(f'data-definition-locked="{made["open"].id}"', html)
        self.assertIn(f'name="definition_id" value="{made["open"].id}"', html)
        self.assertIn('data-definition-unlock', html)

    def submit(self, **data):
        base = {'environment_id': str(self.environment.id), 'ref': 'main', 'scanner': 'Trivy', 'scope': 'ignored'}
        base.update(data)
        return self.client.post('/scans/run', data=base)

    def test_a_run_with_a_definition_passes_it_and_not_the_forms_own_scanner_and_scope(self):
        made = self.definitions()
        self.login(self.maintainer.id)
        job = SimpleNamespace(id=71, status='queued')
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=True), \
                patch('routes.manual_scans.scm.prepare_and_enqueue', return_value=job) as enqueue, \
                patch('routes.manual_scans.runner.dispatch_job', return_value={'dispatched': True}):
            response = self.submit(definition_id=str(made['open'].id))
        self.assertEqual(response.status_code, 302)
        kwargs = enqueue.call_args.kwargs
        self.assertEqual(kwargs['definition'].id, made['open'].id)
        self.assertIsNone(kwargs['scanners'])
        self.assertIsNone(kwargs['scope_paths'])
        self.assertIsNone(kwargs['semgrep_rulesets'])

    def test_a_run_without_a_definition_is_the_call_it_always_was(self):
        self.login(self.maintainer.id)
        job = SimpleNamespace(id=72, status='queued')
        with patch('routes.manual_scans.scm.prepare_and_enqueue', return_value=job) as enqueue, \
                patch('routes.manual_scans.runner.dispatch_job', return_value={'dispatched': True}):
            self.submit()
        kwargs = enqueue.call_args.kwargs
        self.assertNotIn('definition', kwargs)
        self.assertEqual((kwargs['scanners'], kwargs['scope_paths']), (['Trivy'], 'ignored'))

    def test_without_the_keyword_a_definition_is_refused_not_run_without_it(self):
        made = self.definitions()
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=False), \
                patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            response = self.submit(definition_id=str(made['open'].id))
        self.assertEqual(response.status_code, 302)
        enqueue.assert_not_called()
        self.assertIn('cannot be run by this version yet',
                      self.client.get(response.headers['Location']).get_data(as_text=True))

    def test_a_disabled_foreign_or_other_environment_definition_is_never_run(self):
        made = self.definitions()
        foreign = sds.create_definition(db.session, self.admin, project_id=self.other_project.id, name='foreign',
                                        scanner='Trivy')
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=True), \
                patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            for key in ('off', 'elsewhere'):
                self.assertEqual(self.submit(definition_id=str(made[key].id)).status_code, 302, key)
            self.assertEqual(self.submit(definition_id=str(foreign.id)).status_code, 404)
            self.assertEqual(self.submit(definition_id='999999').status_code, 404)
        enqueue.assert_not_called()

    # -- the schedule form --------------------------------------------------------------------------------------

    def schedule(self, **data):
        base = {'project_id': str(self.project.id), 'cadence': 'daily', 'local_time': '02:00', 'enabled': 'on',
                'scanners': 'Trivy'}
        base.update(data)
        return self.client.post('/scans/schedules', data=base)

    def test_the_schedule_form_offers_only_the_definitions_open_to_every_environment(self):
        made = self.definitions()
        self.login(self.maintainer.id)
        html = self.client.get('/scans/schedules', query_string={'project_id': self.project.id}).get_data(as_text=True)
        select = html[html.index('data-definition-select'):]
        select = select[:select.index('</select>')]
        self.assertIn(f'value="{made["open"].id}"', select)
        for key in ('bound', 'elsewhere', 'off'):
            self.assertNotIn(f'value="{made[key].id}"', select, key)

    def test_a_schedule_keeps_the_definition_and_takes_its_scanner_and_scope(self):
        made = self.definitions()
        self.login(self.maintainer.id)
        self.assertEqual(self.schedule(definition_id=str(made['open'].id), scope='typed/here', scanners='').status_code,
                         302)
        saved = db.session.query(ScanSchedule).one()
        self.assertEqual((saved.definition_id, saved.scanners, saved.scope_paths),
                         (made['open'].id, ['Trivy'], ['svc']))
        html = self.client.get('/scans/schedules').get_data(as_text=True)
        self.assertIn('data-schedule-definition', html)
        self.assertIn('open-one', html)

    def test_saving_a_schedule_without_a_definition_saves_its_settings_as_one(self):
        # SCANCFG-03 (owner decision 2026-10-23): every schedule runs a definition; the typed settings become one.
        made = self.definitions()
        self.login(self.maintainer.id)
        self.schedule(definition_id=str(made['open'].id))
        self.schedule()
        db.session.expire_all()
        saved = db.session.query(ScanSchedule).one()
        self.assertNotIn(saved.definition_id, (None, made['open'].id))
        self.assertEqual(db.session.get(ScanDefinition, saved.definition_id).name, 'trivy')

    def test_a_schedule_refuses_a_bound_disabled_or_foreign_definition(self):
        made = self.definitions()
        foreign = sds.create_definition(db.session, self.admin, project_id=self.other_project.id, name='foreign',
                                        scanner='Trivy')
        self.login(self.maintainer.id)
        for key in ('bound', 'off'):
            self.assertEqual(self.schedule(definition_id=str(made[key].id)).status_code, 302, key)
        self.assertEqual(self.schedule(definition_id=str(foreign.id)).status_code, 404)
        self.assertEqual(db.session.query(ScanSchedule).count(), 0)
