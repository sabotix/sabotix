"""SCANCFG-02 part 2: the Product's scan template pages, the inherited section of a Project's list and the pickers.

Plan: internal plan SCANCFG-02 (part 2). Run with `vm_pytest.sh --guard-lite <wt> scancfg02-p2
tests/test_scancfg_02t_ui.py tests/test_scancfg_04_ui.py tests/test_scancfg_04_budget.py -q -n 2 -s`.

- `/product/<id>/scan-templates` (list, new, edit, enable, disable, delete, history) reuses the definition templates:
  a viewer of the Product reads the list and nothing else (403), its maintainers and owners, an admin and a sec_admin
  write, a Project's maintainer does not; an id never crosses Products and a Project's page never opens a template;
- the Product page links to the list;
- the Project's list has an "Inherited from <Product>" section: a template inherited, overridden or turned off, and
  its actions: "Override" opens the new definition form filled from the template with the name locked and saves a
  Project row of that name (whatever name was posted), "Turn off here" saves a turned-off Project row with the
  revision note `opt-out of product template`, "Turn on again" deletes that row; each write is audited, a viewer and a
  developer see the section and none of the buttons, and a template of another Product is a 404;
- the run and schedule pickers offer the effective definitions (the Project's rows and its Product's templates, less
  opt-outs and overridden templates), a template labelled "(product template)"; the run and schedule forms take a
  template id (no more 404) and resolve it to the Project's own row of that name when there is one.
"""
import os
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from models import db
from models.dashboard import AuditLog
from models.manual_scan import ScanDefinition, ScanDefinitionRevision, ScanSchedule
from models.native import NativeProduct, NativeProductMember, NativeProject
from services import scan_definition_service as sds
from tests.test_scancfg_04_ui import UiBase


class TemplateUiBase(UiBase):

    def setUp(self):
        super().setUp()
        self.product_viewer = self.make_user('user-pviewer')
        self.product_maintainer = self.make_user('user-pmaintainer')
        self.product_owner = self.make_user('user-powner')
        for user, level in ((self.product_viewer, 'viewer'), (self.product_maintainer, 'maintainer'),
                            (self.product_owner, 'owner')):
            db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id=user.id, access_level=level))
        self.other_product = NativeProduct(name='OtherPortfolio')
        db.session.add(self.other_product)
        db.session.commit()
        self.tbase = f'/product/{self.portfolio.id}/scan-templates'

    def template(self, name='gitleaks-default', scanner='Gitleaks', **kwargs):
        kwargs.setdefault('options', {'exclude_paths': ['docs', 'vendor']} if scanner == 'Gitleaks' else None)
        return sds.create_definition(db.session, self.admin, product_type_id=self.portfolio.id, name=name,
                                     scanner=scanner, **kwargs)

    def template_form(self, **overrides):
        data = {'scanner': 'Gitleaks', 'name': 'gitleaks-default', 'opt_exclude_paths': 'docs\nvendor', 'enabled': 'on'}
        data.update(overrides)
        return data

    def audit(self, like='scan_definition%'):
        return [(row.action, row.detail) for row in
                db.session.query(AuditLog).filter(AuditLog.action.like(like)).order_by(AuditLog.id)]


class TemplateAccessTest(TemplateUiBase):

    def test_the_product_page_links_to_the_templates(self):
        self.login(self.admin.id)
        html = self.client.get(f'/product/{self.portfolio.id}').get_data(as_text=True)
        self.assertIn('data-product-scan-templates-link', html)
        self.assertIn(self.tbase, html)

    def test_who_writes_templates_is_the_products_maintainers_owners_admins_and_security_admins(self):
        for user in (self.product_maintainer, self.product_owner, self.admin, self.secadmin):
            self.login(user.id)
            response = self.client.get(self.tbase)
            self.assertEqual(response.status_code, 200, user.id)
            self.assertIn('data-definition-new', response.get_data(as_text=True), user.id)
            self.assertEqual(self.client.get(self.tbase + '/new').status_code, 200, user.id)

    def test_a_product_viewer_reads_the_list_and_nothing_else(self):
        template = self.template(options={'exclude_paths': ['skip-me-dir']})
        self.login(self.product_viewer.id)
        response = self.client.get(self.tbase)
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('gitleaks-default', html)
        self.assertIn('skip-me-dir', html)
        for hidden in ('data-definition-new', 'data-definition-history-link', 'admin@example.com'):
            self.assertNotIn(hidden, html, hidden)
        for path in ('/new', f'/{template.id}/edit', f'/{template.id}/history'):
            self.assertEqual(self.client.get(self.tbase + path).status_code, 403, path)
        for path in ('/new', f'/{template.id}/edit', f'/{template.id}/enable', f'/{template.id}/disable',
                     f'/{template.id}/delete'):
            self.assertEqual(self.client.post(self.tbase + path, data=self.template_form()).status_code, 403, path)
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)
        self.assertEqual(db.session.get(ScanDefinition, template.id).version, 1)

    def test_a_project_maintainer_does_not_write_a_template(self):
        template = self.template()
        self.login(self.maintainer.id)
        for path in ('/new', f'/{template.id}/edit', f'/{template.id}/enable', f'/{template.id}/delete'):
            response = self.client.post(self.tbase + path, data=self.template_form(name='mine'))
            self.assertNotIn(response.status_code, (200,), path)
            self.assertNotEqual(response.headers.get('Location'), self.tbase, path)
        db.session.expire_all()
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)
        self.assertEqual(db.session.get(ScanDefinition, template.id).version, 1)

    def test_a_signed_in_user_with_no_grant_reads_like_the_product_page_and_writes_nothing(self):
        # The Product page's own rule: every signed-in user is at least a viewer of a Product (the viewer baseline).
        template = self.template()
        stranger = self.make_user('user-stranger')
        self.login(stranger.id)
        self.assertEqual(self.client.get(self.tbase).status_code, 200)
        self.assertEqual(self.client.get(self.tbase + '/new').status_code, 403)
        self.assertEqual(self.client.post(f'{self.tbase}/{template.id}/delete').status_code, 403)
        self.assertIsNone(db.session.get(ScanDefinition, template.id).deleted_at)

    def test_an_anonymous_visitor_is_sent_to_sign_in(self):
        response = self.client.get(self.tbase)
        self.assertEqual(response.status_code, 302)
        self.assertIn('login', response.headers['Location'])

    def test_an_id_never_crosses_products_and_a_project_page_never_opens_a_template(self):
        template = self.template()
        row = self.definition(name='own-row')
        self.login(self.admin.id)
        elsewhere = f'/product/{self.other_product.id}/scan-templates/{template.id}'
        for path in ('/edit', '/history'):
            self.assertEqual(self.client.get(elsewhere + path).status_code, 404, path)
        for path in ('/enable', '/disable', '/delete', '/edit'):
            self.assertEqual(self.client.post(elsewhere + path).status_code, 404, path)
        # A Project row is no template, and a template is no Project row.
        self.assertEqual(self.client.get(f'{self.tbase}/{row.id}/edit').status_code, 404)
        self.assertEqual(self.client.get(f'{self.base}/{template.id}/edit').status_code, 404)
        self.assertEqual(self.client.post(f'{self.base}/{template.id}/delete').status_code, 404)
        self.assertEqual(self.client.get(f'/product/999999/scan-templates').status_code, 404)
        self.assertEqual(db.session.get(ScanDefinition, template.id).version, 1)


class TemplateWriteTest(TemplateUiBase):

    def test_a_product_maintainer_creates_edits_disables_enables_and_deletes_a_template(self):
        self.login(self.product_maintainer.id)
        response = self.client.post(self.tbase + '/new', data=self.template_form())
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], self.tbase)
        template = db.session.query(ScanDefinition).one()
        self.assertEqual((template.product_type_id, template.project_id, template.environment_id),
                         (self.portfolio.id, None, None))
        self.assertEqual(template.options, {'exclude_paths': ['docs', 'vendor']})
        html = self.client.get(self.tbase).get_data(as_text=True)
        self.assertIn('gitleaks-default', html)
        self.assertNotIn('All environments', html, 'a template is bound to no environment')

        edit = self.client.post(f'{self.tbase}/{template.id}/edit', data=dict(
            self.template_form(opt_exclude_paths='docs\ntests'), expected_version='1'))
        self.assertEqual(edit.status_code, 302)
        db.session.expire_all()
        self.assertEqual((template.version, template.options), (2, {'exclude_paths': ['docs', 'tests']}))

        for action, enabled, version in (('disable', False, 3), ('enable', True, 4)):
            self.client.post(f'{self.tbase}/{template.id}/{action}', data={'expected_version': str(version - 1)})
            db.session.expire_all()
            self.assertEqual((template.enabled, template.version), (enabled, version), action)
        self.client.post(f'{self.tbase}/{template.id}/delete', data={'expected_version': '4'})
        db.session.expire_all()
        self.assertIsNotNone(template.deleted_at)
        self.assertEqual(self.client.get(self.tbase).get_data(as_text=True).count('data-definition-row'), 0)
        actions = [action for action, _ in self.audit()]
        self.assertEqual(actions, ['scan_definition_created', 'scan_definition_updated', 'scan_definition_disabled',
                                   'scan_definition_enabled', 'scan_definition_deleted'])
        self.assertTrue(all('template of product DemoPortfolio' in detail for _, detail in self.audit()))

    def test_the_form_has_no_environment_and_the_history_is_the_templates_own(self):
        template = self.template()
        self.login(self.product_owner.id)
        html = self.client.get(f'{self.tbase}/{template.id}/edit').get_data(as_text=True)
        self.assertIn('data-definition-form="Gitleaks"', html)
        self.assertNotIn('definitionEnvironment', html)
        history = self.client.get(f'{self.tbase}/{template.id}/history')
        self.assertEqual(history.status_code, 200)
        self.assertIn('data-definition-history', history.get_data(as_text=True))

    def test_a_template_name_is_unique_within_the_product_and_a_stale_edit_is_a_conflict(self):
        template = self.template()
        self.login(self.admin.id)
        response = self.client.post(self.tbase + '/new', data=self.template_form())
        self.assertEqual(response.status_code, 409)
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)
        self.client.post(f'{self.tbase}/{template.id}/edit',
                         data=dict(self.template_form(opt_exclude_paths='docs'), expected_version='1'))
        stale = self.client.post(f'{self.tbase}/{template.id}/edit',
                                 data=dict(self.template_form(opt_exclude_paths='x'), expected_version='1'))
        self.assertEqual(stale.status_code, 409)


class InheritedSectionTest(TemplateUiBase):

    def row_state(self, html, template):
        marker = f'data-template-id="{template.id}" data-template-state="'
        start = html.index(marker) + len(marker)
        return html[start:html.index('"', start)]

    def test_the_section_lists_the_templates_with_their_state_for_everyone_who_reads_the_project(self):
        inherited = self.template(name='inherited-one')
        overridden = self.template(name='overridden-one')
        off = self.template(name='off-one')
        self.definition(name='overridden-one', scanner='Gitleaks')
        sds.opt_out_of_template(db.session, self.maintainer, self.project.id, off.id)
        for user in (self.viewer, self.developer, self.maintainer, self.admin):
            self.login(user.id)
            html = self.client.get(self.base).get_data(as_text=True)
            self.assertIn('data-inherited-templates', html, user.id)
            self.assertIn('Inherited from DemoPortfolio', html)
            self.assertEqual((self.row_state(html, inherited), self.row_state(html, overridden),
                              self.row_state(html, off)), ('inherited', 'overridden', 'off'), user.id)
            self.assertIn('(product template)', html)
        # The turned-off row is the template's state, not one of the project's own definitions.
        self.login(self.admin.id)
        html = self.client.get(self.base).get_data(as_text=True)
        own = html[html.index('id="scanDefinitions"'):html.index('data-inherited-templates')]
        self.assertEqual(own.count('data-definition-row'), 1)
        self.assertIn('data-definitions-total="1"', own)

    def test_a_project_without_templates_has_no_section_and_the_empty_state_stays(self):
        self.login(self.admin.id)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertNotIn('data-inherited-templates', html)
        self.assertIn('data-definitions-empty', html)

    def test_only_inherited_templates_of_the_projects_own_product_show(self):
        mine = self.template(name='mine-tpl')
        sds.create_definition(db.session, self.admin, product_type_id=self.other_product.id, name='foreign-tpl',
                              scanner='Gitleaks')
        self.login(self.admin.id)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertIn('mine-tpl', html)
        self.assertNotIn('foreign-tpl', html)
        self.assertEqual(html.count('data-inherited-row'), 1)

    def test_a_viewer_and_a_developer_see_no_button_and_every_write_is_refused(self):
        template = self.template()
        for user in (self.viewer, self.developer):
            self.login(user.id)
            html = self.client.get(self.base).get_data(as_text=True)
            for hidden in ('data-template-override', 'data-template-turn-off', 'data-template-turn-on'):
                self.assertNotIn(hidden, html, (user.id, hidden))
            self.assertEqual(self.client.get(f'{self.base}/new?scanner=Gitleaks&from_template={template.id}')
                             .status_code, 403)
            self.assertEqual(self.client.post(f'{self.base}/{template.id}/turn-off').status_code, 403)
        self.assertEqual(db.session.query(ScanDefinition).count(), 1)

    def test_override_opens_the_form_filled_from_the_template_with_the_name_locked(self):
        template = self.template(extra_args=None, scope_paths=['svc'])
        self.login(self.maintainer.id)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertIn('data-template-override', html)
        self.assertIn(f'from_template={template.id}', html)
        page = self.client.get(f'{self.base}/new', query_string={'scanner': 'Gitleaks', 'from_template': template.id})
        form = page.get_data(as_text=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn('value="gitleaks-default"', form)
        self.assertIn('data-definition-name-locked', form)
        self.assertIn(f'name="from_template" value="{template.id}"', form)
        self.assertIn('docs\nvendor', form)
        self.assertIn('>svc</textarea>', form)
        self.assertEqual(db.session.query(ScanDefinition).count(), 1, 'opening the form writes nothing')

    def test_saving_an_override_writes_a_project_row_of_the_templates_name_whatever_was_posted(self):
        template = self.template()
        self.login(self.maintainer.id)
        response = self.client.post(f'{self.base}/new', data=dict(
            self.template_form(name='another-name', opt_exclude_paths='docs\nvendor\nfixtures'),
            from_template=str(template.id)))
        self.assertEqual(response.status_code, 302)
        row = db.session.query(ScanDefinition).filter(ScanDefinition.project_id == self.project.id).one()
        self.assertEqual((row.name, row.options['exclude_paths']), ('gitleaks-default', ['docs', 'vendor', 'fixtures']))
        db.session.expire_all()
        self.assertEqual(db.session.get(ScanDefinition, template.id).version, 1, 'the template is untouched')
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertEqual(self.row_state(html, template), 'overridden')
        self.assertNotIn('data-template-override', html)

    def test_overriding_twice_is_a_conflict_and_a_foreign_template_is_a_404(self):
        template = self.template()
        foreign = sds.create_definition(db.session, self.admin, product_type_id=self.other_product.id,
                                        name='foreign-tpl', scanner='Gitleaks')
        plain = self.definition(name='plain-row', scanner='Gitleaks')
        self.login(self.maintainer.id)
        data = dict(self.template_form(), from_template=str(template.id))
        self.assertEqual(self.client.post(f'{self.base}/new', data=data).status_code, 302)
        self.assertEqual(self.client.post(f'{self.base}/new', data=data).status_code, 409)
        for reference in (foreign.id, plain.id, 99999):
            self.assertEqual(self.client.get(f'{self.base}/new', query_string={'from_template': reference})
                             .status_code, 404, reference)
            self.assertEqual(self.client.post(f'{self.base}/new', data=dict(data, from_template=str(reference)))
                             .status_code, 404, reference)

    def test_turn_off_here_saves_a_turned_off_row_with_the_note_and_turn_on_again_removes_it(self):
        template = self.template()
        self.login(self.maintainer.id)
        response = self.client.post(f'{self.base}/{template.id}/turn-off')
        self.assertEqual(response.status_code, 302)
        row = db.session.query(ScanDefinition).filter(ScanDefinition.project_id == self.project.id).one()
        self.assertEqual((row.name, row.scanner, row.enabled, row.environment_id),
                         ('gitleaks-default', 'Gitleaks', False, None))
        revision = db.session.query(ScanDefinitionRevision).filter_by(definition_id=row.id).one()
        self.assertEqual(revision.change_summary, 'opt-out of product template')
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertEqual(self.row_state(html, template), 'off')
        self.assertIn('data-template-turn-on', html)
        self.assertNotIn('data-template-turn-off', html)
        self.assertEqual(sds.resolve_by_name(db.session, self.project, 'gitleaks-default').id, row.id)

        response = self.client.post(f'{self.base}/{row.id}/turn-on', data={'expected_version': str(row.version)})
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        self.assertIsNotNone(row.deleted_at)
        self.assertEqual(sds.resolve_by_name(db.session, self.project, 'gitleaks-default').id, template.id)
        self.assertEqual(self.row_state(self.client.get(self.base).get_data(as_text=True), template), 'inherited')
        self.assertEqual([action for action, _ in self.audit()],
                         ['scan_definition_created', 'scan_definition_created', 'scan_definition_deleted'])

    def test_turn_on_again_only_deletes_a_turned_off_row_of_a_templates_name(self):
        template = self.template()
        plain = self.definition(name='plain-row', scanner='Gitleaks')
        disabled_plain = self.definition(name='disabled-plain', scanner='Gitleaks', enabled=False)
        override = self.definition(name='gitleaks-default', scanner='Gitleaks')
        self.login(self.maintainer.id)
        for row in (plain, disabled_plain, override):
            self.assertEqual(self.client.post(f'{self.base}/{row.id}/turn-on').status_code, 404, row.name)
        self.assertEqual(self.client.post(f'{self.base}/{template.id}/turn-on').status_code, 404)
        self.assertEqual(self.client.post(f'{self.base}/{plain.id}/turn-off').status_code, 404)
        db.session.expire_all()
        self.assertEqual(db.session.query(ScanDefinition).filter(ScanDefinition.deleted_at.is_(None)).count(), 4)

    def test_turn_on_again_never_deletes_a_turned_off_override_a_person_wrote_or_touched(self):
        written = self.template(name='written-off')
        bare = self.template(name='bare-off')
        edited = self.template(name='edited-off')
        toggled = self.template(name='toggled-off')
        mine = self.definition(name='written-off', scanner='Gitleaks', enabled=False,
                               options={'exclude_paths': ['mine']})
        # No content, but not written by "Turn off here": nothing marks it as an opt-out.
        unmarked = self.definition(name='bare-off', scanner='Gitleaks', enabled=False)
        # Opt-outs a person changed afterwards: a later revision (an option; turned on and off again).
        opt_edited = sds.opt_out_of_template(db.session, self.maintainer, self.project.id, edited.id)
        sds.update_definition(db.session, self.maintainer, opt_edited.id, options={'exclude_paths': ['x']})
        opt_toggled = sds.opt_out_of_template(db.session, self.maintainer, self.project.id, toggled.id)
        sds.update_definition(db.session, self.maintainer, opt_toggled.id, enabled=True)
        sds.update_definition(db.session, self.maintainer, opt_toggled.id, enabled=False)
        self.login(self.maintainer.id)
        html = self.client.get(self.base).get_data(as_text=True)
        for template in (written, bare, edited, toggled):
            self.assertEqual(self.row_state(html, template), 'overridden_off', template.name)
        self.assertNotIn('data-template-turn-on', html)
        self.assertEqual(html.count('data-template-enable-override'), 4)
        self.assertIn('Overridden here (turned off)', html)
        own = html[html.index('id="scanDefinitions"'):html.index('data-inherited-templates')]
        self.assertIn('data-definitions-total="4"', own, 'the turned-off overrides stay among the project\'s own')
        for row in (mine, unmarked, opt_edited, opt_toggled):
            self.assertEqual(self.client.post(f'{self.base}/{row.id}/turn-on').status_code, 404, row.name)
        db.session.expire_all()
        self.assertTrue(all(row.deleted_at is None for row in (mine, unmarked, opt_edited, opt_toggled)))
        # The normal Enable brings one back.
        self.client.post(f'{self.base}/{mine.id}/enable', data={'expected_version': str(mine.version)})
        db.session.expire_all()
        self.assertTrue(mine.enabled)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertEqual(self.row_state(html, written), 'overridden')

    def test_only_an_untouched_opt_out_is_one(self):
        template = self.template(name='opt-me')
        row = sds.opt_out_of_template(db.session, self.maintainer, self.project.id, template.id)
        self.assertEqual(sds.opt_out_row_ids(db.session, [row]), {row.id})
        self.assertEqual(sds.opt_out_row_ids(db.session, []), set())
        self.assertEqual(sds.opt_out_row_ids(db.session, [self.definition(name='plain', scanner='Gitleaks')]), set())

    def test_turning_off_twice_is_a_conflict_that_says_so(self):
        template = self.template()
        self.login(self.maintainer.id)
        self.client.post(f'{self.base}/{template.id}/turn-off')
        again = self.client.post(f'{self.base}/{template.id}/turn-off', follow_redirects=True)
        self.assertIn('already has a scan definition called', again.get_data(as_text=True))
        self.assertEqual(db.session.query(ScanDefinition).filter(ScanDefinition.project_id == self.project.id).count(),
                         1)

    def test_a_template_turned_off_in_the_product_says_so_offers_no_turn_off_and_is_not_picked(self):
        template = self.template()
        sds.update_definition(db.session, self.admin, template.id, enabled=False)
        self.login(self.admin.id)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertEqual(self.row_state(html, template), 'inherited')
        self.assertIn('data-template-product-off', html)
        self.assertNotIn('data-template-turn-off', html)
        picker = self.client.get('/scans/schedules', query_string={'project_id': self.project.id}).get_data(as_text=True)
        self.assertNotIn(f'<option value="{template.id}" data-scanner', picker)


class PickerTemplateTest(TemplateUiBase):

    def select(self, html):
        select = html[html.index('data-definition-select'):]
        return select[:select.index('</select>')]

    def run_form(self, **query):
        query.setdefault('environment_id', self.environment.id)
        query.setdefault('project_id', self.project.id)
        return self.client.get('/scans/run', query_string=query)

    def schedule(self, **data):
        base = {'project_id': str(self.project.id), 'cadence': 'daily', 'local_time': '02:00', 'enabled': 'on',
                'scanners': 'Trivy'}
        base.update(data)
        return self.client.post('/scans/schedules', data=base)

    def submit(self, **data):
        base = {'environment_id': str(self.environment.id), 'ref': 'main', 'scanner': 'Trivy', 'scope': 'ignored'}
        base.update(data)
        return self.client.post('/scans/run', data=base)

    def make(self):
        return SimpleNamespace(
            inherited=self.template(name='inherited-one', scanner='Trivy'),
            overridden=self.template(name='overridden-one', scanner='Trivy'),
            off=self.template(name='off-one', scanner='Trivy'),
            own=self.definition(name='own-one', scanner='Trivy'),
            override_row=self.definition(name='overridden-one', scanner='Trivy'),
            foreign=sds.create_definition(db.session, self.admin, product_type_id=self.other_product.id,
                                          name='foreign-tpl', scanner='Trivy'))

    def test_the_run_form_offers_inherited_templates_labelled_and_not_opt_outs_or_overridden_ones(self):
        made = self.make()
        sds.opt_out_of_template(db.session, self.maintainer, self.project.id, made.off.id)
        self.login(self.maintainer.id)
        select = self.select(self.run_form().get_data(as_text=True))
        self.assertIn(f'value="{made.inherited.id}"', select)
        self.assertIn('inherited-one (product template)', select)
        self.assertIn(f'value="{made.own.id}"', select)
        self.assertIn(f'value="{made.override_row.id}"', select)
        for hidden in (made.overridden.id, made.off.id, made.foreign.id):
            self.assertNotIn(f'value="{hidden}"', select, hidden)
        self.assertNotIn('own-one (product template)', select)

    def test_the_schedule_form_offers_them_too(self):
        made = self.make()
        self.login(self.maintainer.id)
        html = self.client.get('/scans/schedules', query_string={'project_id': self.project.id}).get_data(as_text=True)
        select = self.select(html)
        self.assertIn(f'value="{made.inherited.id}"', select)
        self.assertIn('inherited-one (product template)', select)
        self.assertNotIn(f'value="{made.foreign.id}"', select)

    def test_a_run_with_a_template_id_is_no_longer_a_404_and_passes_the_template(self):
        made = self.make()
        self.login(self.maintainer.id)
        job = SimpleNamespace(id=72, status='queued')
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=True), \
                patch('routes.manual_scans.scm.prepare_and_enqueue', return_value=job) as enqueue, \
                patch('routes.manual_scans.runner.dispatch_job', return_value={'dispatched': True}):
            response = self.submit(definition_id=str(made.inherited.id))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(enqueue.call_args.kwargs['definition'].id, made.inherited.id)

    def test_a_template_id_the_project_overrode_runs_the_projects_row(self):
        made = self.make()
        self.login(self.maintainer.id)
        job = SimpleNamespace(id=73, status='queued')
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=True), \
                patch('routes.manual_scans.scm.prepare_and_enqueue', return_value=job) as enqueue, \
                patch('routes.manual_scans.runner.dispatch_job', return_value={'dispatched': True}):
            self.submit(definition_id=str(made.overridden.id))
        self.assertEqual(enqueue.call_args.kwargs['definition'].id, made.override_row.id)

    def test_a_template_the_project_turned_off_is_refused_with_its_sentence_and_nothing_runs(self):
        made = self.make()
        sds.opt_out_of_template(db.session, self.maintainer, self.project.id, made.off.id)
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=True), \
                patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            response = self.submit(definition_id=str(made.off.id))
        self.assertEqual(response.status_code, 302)
        enqueue.assert_not_called()

    def test_a_template_of_another_product_is_a_404_on_the_run_and_the_schedule_forms(self):
        made = self.make()
        self.login(self.maintainer.id)
        with patch('routes.manual_scans._enqueue_takes_definition', return_value=True), \
                patch('routes.manual_scans.scm.prepare_and_enqueue') as enqueue:
            self.assertEqual(self.submit(definition_id=str(made.foreign.id)).status_code, 404)
        enqueue.assert_not_called()
        self.assertEqual(self.schedule(definition_id=str(made.foreign.id)).status_code, 404)
        self.assertEqual(db.session.query(ScanSchedule).count(), 0)

    def test_a_schedule_keeps_a_template_and_the_form_selects_it_again(self):
        made = self.make()
        self.login(self.maintainer.id)
        self.assertEqual(self.schedule(definition_id=str(made.inherited.id)).status_code, 302)
        saved = db.session.query(ScanSchedule).one()
        self.assertEqual((saved.definition_id, saved.scanners), (made.inherited.id, ['Trivy']))
        html = self.client.get('/scans/schedules', query_string={'project_id': self.project.id}).get_data(as_text=True)
        self.assertIn(f'value="{made.inherited.id}" data-scanner="Trivy"', html)
        option = html[html.index(f'<option value="{made.inherited.id}" data-scanner'):]
        self.assertIn('selected', option[:option.index('</option>')])
        self.assertIn('data-schedule-definition', html)

    def test_a_schedule_of_a_template_the_project_later_overrode_selects_the_override(self):
        made = self.make()
        self.login(self.maintainer.id)
        self.schedule(definition_id=str(made.overridden.id))
        html = self.client.get('/scans/schedules', query_string={'project_id': self.project.id}).get_data(as_text=True)
        option = html[html.index(f'<option value="{made.override_row.id}" data-scanner'):]
        self.assertIn('selected', option[:option.index('</option>')])
