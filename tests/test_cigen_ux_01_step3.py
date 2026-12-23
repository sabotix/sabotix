"""CIGEN-UX-01: step 3 of the CI integration wizard says "existing or new" while the person types, shows Product >
Project > Environment in one row, keeps "Advanced: name of the stream" closed and drops the API name from a label.

The live line is drawn by the script from the page's `integrationTree` JSON, so what these tests can pin is the page it
starts from (the row, the empty `role="status"` lines, the translated templates the script fills, the Advanced rule,
the labels), the script's source rules (no markup from a typed name, the Use it events, no self-opening Advanced) and
the premise the line stands on: how the v3 import resolves a Project and an Environment by name. The behaviour in a
browser was checked in WebKit (internal plan CIGEN-UX-01, İlerleme).

Run on the test VM: `~/projects/sand/ddvm/vm_pytest.sh --guard-lite <worktree> <label>
tests/test_cigen_ux_01_step3.py tests/test_cigen_03_wizard.py tests/test_onb_01_k11_platform_mode.py -q`.
"""
import re
import unittest
from pathlib import Path

from tests.test_cigen_03_service import Seeder
from tests.test_cigen_03_wizard import WizardCase

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')

# The marks that bound the step-3 blocks of initIntegrationWizard in secops.js.
STATE_START = 'CIGEN-UX-01: the live line under Project and Environment'
STATE_END = 'CIGEN-03-F3: the scan stream box'


def state_block():
    return SCRIPT[SCRIPT.index(STATE_START):SCRIPT.index(STATE_END)]


def stream_block():
    return SCRIPT[SCRIPT.index(STATE_END):SCRIPT.index('window.initIntegrationWizard')]


class StepThreePage(WizardCase):

    def step3(self, role='admin', **overrides):
        return self.page(role, **self.ready(step='3', go=None, **overrides))

    def platform3(self, **overrides):
        query = {'ci': 'gitlab', 'mode': 'platform', 'step': '3', 'product_id': str(self.contoso.id),
                 'project': 'contoso-anomaly-engine', 'environment': 'main'}
        query.update(overrides)
        return self.page('admin', **query)

    # -- 2. one row -------------------------------------------------------------------------------------------

    def test_the_three_fields_are_one_group_in_order_with_decorative_separators(self):
        page = self.step3()
        row = re.search(r'<div class="cig-chain" role="group"[^>]*>(.*?)\n  </div>\n</div>', page, re.S)
        self.assertIsNotNone(row, 'the Product > Project > Environment row is missing')
        body = row.group(1)
        order = [body.index(f'id="{field}"') for field in ('product', 'project', 'environment')]
        self.assertEqual(order, sorted(order))
        self.assertEqual(body.count('<span class="cig-chain-sep" aria-hidden="true">›</span>'), 2)
        self.assertEqual(page.count('class="cig-chain"'), 1)

    def test_the_row_is_not_a_fieldset_and_the_card_note_stands_once_at_the_top(self):
        page = self.step3()
        before = page[:page.index('id="project"')]
        self.assertLessEqual(before.count('<fieldset'), before.count('</fieldset>'))
        note = 'Findings are kept apart by Environment, not by branch. An upload never creates a Product.'
        self.assertEqual(page.count(note), 1)
        self.assertLess(page.index(note), page.index('class="cig-chain"'))
        self.assertLess(page.index('3. Where the findings go'), page.index(note))
        for old in ('Must already exist: an upload never creates a Product', 'Branches do not separate findings',
                    'it is created under the Product at the first upload.'):
            self.assertNotIn(old, page)

    def test_the_platform_mode_has_its_own_note_and_the_same_row(self):
        page = self.platform3()
        self.assertIn('This mode uploads nothing and scans only an existing Project and Environment.', page)
        self.assertNotIn('An upload never creates a Product', page)
        self.assertIn('class="cig-chain"', page)
        for field in ('product', 'project', 'environment'):
            self.assertIn(f'id="{field}"', page)
        self.assertIn('An existing Project of the Product.', page)
        self.assertIn('An existing Environment with a repository address.', page)

    # -- 1. the live line ---------------------------------------------------------------------------------------

    def test_each_name_has_an_empty_polite_status_line_the_script_fills(self):
        for page in (self.step3(), self.platform3()):
            for field in ('project', 'environment'):
                with self.subTest(field=field):
                    # Empty in the markup: without the script nothing is drawn, and `:empty` takes no room.
                    self.assertIn(f'<div class="cig-state" data-name-state="{field}" role="status" aria-live="polite"></div>', page)

    def test_the_translated_templates_the_script_fills_are_on_the_page_with_their_placeholders(self):
        page = self.step3()
        expected = {
            'data-t-project-existing-none': 'Existing project · no environments yet',
            'data-t-project-existing-one': 'Existing project · %(num)s environment"',
            'data-t-project-existing-many': 'Existing project · %(num)s environments"',
            'data-t-project-new': 'New project · created under %(product)s at the first upload',
            'data-t-project-near': 'New project. Did you mean %(name)s?',
            'data-t-project-elsewhere': 'This Project is in Product %(product)s.',
            'data-t-project-missing': 'The platform scans only an existing Project.',
            'data-t-project-missing-near': 'No Project with this name. Did you mean %(name)s?',
            'data-t-environment-existing': 'Existing environment',
            'data-t-environment-new': 'New environment · created at the first upload',
            'data-t-environment-near': 'New environment. Did you mean %(name)s?',
            'data-t-environment-missing': 'The platform scans only an existing Environment.',
            'data-t-environment-missing-near': 'No Environment with this name. Did you mean %(name)s?',
            'data-t-use': 'Use it',
        }
        for attribute, text in expected.items():
            with self.subTest(attribute=attribute):
                self.assertRegex(page, r'%s="[^"]*%s' % (re.escape(attribute), re.escape(text.replace('"', ''))))
                self.assertNotIn('%%(', page)           # a placeholder is handed through as written, never doubled

    def test_the_script_never_turns_a_typed_name_into_markup(self):
        block = state_block()
        self.assertNotIn('innerHTML', block)
        self.assertNotIn('insertAdjacentHTML', block)
        self.assertIn('.textContent', block)
        self.assertIn('document.createElement', block)

    def test_use_it_is_a_real_button_that_fires_the_events_a_typed_name_fires(self):
        block = state_block()
        self.assertIn("document.createElement('button')", block)
        self.assertIn("button.type = 'button'", block)
        self.assertIn("new Event('input', {bubbles: true})", block)
        self.assertIn("new Event('change', {bubbles: true})", block)

    def test_the_line_reads_the_page_tree_and_asks_for_nothing(self):
        block = state_block()
        self.assertNotIn('fetch(', block)
        self.assertNotIn('XMLHttpRequest', block)
        self.assertIn('tree.find', block)
        self.assertIn('data-platform-form', block)

    def test_the_line_matches_a_name_the_way_the_import_does(self):
        # Trimmed (the import trims), then equal as written (the import's lookup is `=`): no lower-casing of the
        # comparison itself. The folded form is only used to find a *near* name.
        block = state_block()
        self.assertIn('project.value.trim()', block)
        self.assertIn('environment.value.trim()', block)
        self.assertIn('p.name === projectName', block)
        self.assertIn('e.name === environmentName', block)

    def test_the_tree_the_script_reads_is_on_the_page_for_step_three_only(self):
        self.assertIn('id="integrationTree"', self.step3())
        self.assertNotIn('id="integrationTree"', self.page(ci='gitlab'))

    # -- the premise: what an upload does with the name --------------------------------------------------------

    def test_the_import_trims_a_name_and_then_matches_it_exactly(self):
        from services.import_v3_service import parse_request, resolve_target

        def resolve(project, environment):
            form = {'product_name': 'contoso', 'project_name': project, 'environment': environment,
                    'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': 'anomaly-engine',
                    'close_old_findings': 'false'}
            return resolve_target(self.db.session, parse_request(form, {}, require_file=False))

        exact = resolve('contoso-anomaly-engine', 'Tag Release')
        self.assertEqual((exact.project.name, exact.environment.name), ('contoso-anomaly-engine', 'Tag Release'))
        padded = resolve('  contoso-anomaly-engine  ', ' Tag Release ')
        self.assertEqual((padded.project.id, padded.environment.id), (exact.project.id, exact.environment.id))
        cased = resolve('Contoso-Anomaly-Engine', 'Tag Release')
        self.assertIsNone(cased.project)                       # another case is another (new) Project to the import
        self.assertEqual(cased.project_name, 'Contoso-Anomaly-Engine')
        environment = resolve('contoso-anomaly-engine', 'tag release')
        self.assertIsNotNone(environment.project)
        self.assertIsNone(environment.environment)             # and another case is a new Environment
        self.assertTrue(environment.warnings)                  # which the import itself calls similar to the existing one

    def test_the_tree_the_line_reads_has_the_names_as_stored(self):
        from services import integration_service as svc
        tree = svc.target_options(self.db.session, self.users['admin'])
        contoso = next(p for p in tree if p['name'] == 'contoso')
        engine = next(p for p in contoso['projects'] if p['name'] == 'contoso-anomaly-engine')
        self.assertIn('Tag Release', [e['name'] for e in engine['environments']])
        page = self.step3()
        self.assertRegex(page, r'<script type="application/json" id="integrationTree">.*"contoso-anomaly-engine".*</script>')

    # -- 3. Advanced closed -------------------------------------------------------------------------------------

    def test_advanced_is_closed_when_every_value_is_its_default(self):
        page = self.step3(environment='Brand New Environment')
        self.assertRegex(page, r'<details data-stream-advanced\s+>')
        self.assertNotRegex(page, r'<details data-stream-advanced[^>]*\bopen\b')

    def test_advanced_opens_for_a_value_that_differs_from_its_default(self):
        for query in ({'test_title': 'Own Scan'}, {'service': 'own-svc'}):
            with self.subTest(query=query):
                page = self.step3(environment='Brand New Environment', **query)
                self.assertRegex(page, r'<details data-stream-advanced\s+open>')

    def test_advanced_opens_for_a_field_with_an_error(self):
        response = self.get('admin', **self.ready(environment='Brand New Environment', test_title='x' * 300))
        page = response.get_data(as_text=True)
        self.assertIn('data-step="3"', page)
        self.assertRegex(page, r'<details data-stream-advanced\s+open>')
        self.assertIn('aria-invalid="true"', page)

    def test_the_script_does_not_open_advanced_on_its_own(self):
        block = stream_block()
        self.assertNotIn('advanced.open = true', block)
        self.assertNotRegex(block, r'advanced\.open\s*=(?!=)\s*true')
        self.assertNotIn('.setAttribute(\'open\'', block)

    def test_a_closed_advanced_has_one_line_under_it_naming_the_stream(self):
        page = self.step3(environment='Brand New Environment')
        line = re.search(r'<div class="cig-xs text-muted mt-2" data-stream-summary[^>]*>(.*?)</div>', page, re.S)
        self.assertIsNotNone(line)
        self.assertEqual(line.group(1), 'Stream: Trivy Scan · service anomaly-engine')
        self.assertNotRegex(line.group(0), r'\bhidden>')
        self.assertIn('data-t-none="Stream: %(name)s · no service"', page)
        self.assertIn('data-t-service="Stream: %(name)s · service %(service)s"', page)
        self.assertLess(page.index('</details>'), page.index('data-stream-summary'))

    def test_the_line_is_hidden_while_advanced_is_open_or_a_stream_is_continued(self):
        opened = self.step3(environment='Brand New Environment', service='own-svc')
        self.assertRegex(opened, r'data-stream-summary[^>]*\bhidden>')
        continued = self.page(**self.ready(environment='Stream Lab', step='3', go=None))
        self.assertRegex(continued, r'<details data-stream-advanced hidden')
        self.assertRegex(continued, r'data-stream-summary[^>]*\bhidden>')

    def test_the_script_keeps_the_line_in_step_with_the_fields_and_the_details(self):
        block = stream_block()
        self.assertIn("advanced.addEventListener('toggle', summarize)", block)
        self.assertIn("title.addEventListener('input', summarize)", block)
        self.assertIn("service.addEventListener('input', summarize)", block)
        self.assertIn('summary.textContent', block)

    # -- 4. no API name in a label -------------------------------------------------------------------------------

    def test_the_title_field_is_called_stream_name_and_names_the_api_field_in_its_hint(self):
        page = self.step3(environment='Brand New Environment')
        self.assertRegex(page, r'<label[^>]*for="test_title">Stream name</label>')
        self.assertNotIn('Scan title', page)
        self.assertNotRegex(page, r'<label[^>]*for="test_title">[^<]*\(test_title\)')
        self.assertIn('Sent as <span class="m">test_title</span>.', page)

    def test_service_says_what_an_empty_value_does(self):
        page = self.step3(environment='Brand New Environment')
        self.assertRegex(page, r"Left empty, it is the Project(&#39;|')s name without the Product prefix\.")

    def test_a_blank_service_is_sent_as_the_default_which_is_why_the_hint_says_so(self):
        # The wizard fills an empty service with the Project's name minus the Product prefix (`service or default_service`),
        # so "empty means one stream for the whole Environment" would be untrue of the code it generates.
        from services import integration_service as svc
        self.assertEqual(svc.default_service('contoso', 'contoso-anomaly-engine'), 'anomaly-engine')
        page = self.page(**self.ready(step=None, service=None))
        self.assertIn('anomaly-engine', code_text(page))

    # -- the combobox stays ---------------------------------------------------------------------------------------

    def test_no_box_names_a_datalist_without_the_combobox(self):
        for page in (self.step3(), self.platform3()):
            for tag in re.findall(r'<input\b[^>]*\blist="[^"]*"[^>]*>', page):
                self.assertIn('data-combobox', tag)
            for field, datalist in (('project', 'projectOptions'), ('environment', 'environmentOptions')):
                tag = re.search(r'<input\b[^>]*\bid="%s"[^>]*>' % field, page).group(0)
                self.assertIn('data-combobox', tag)
                self.assertIn(f'list="{datalist}"', tag)
                self.assertIn(f'<datalist id="{datalist}">', page)

    # -- Turkish ---------------------------------------------------------------------------------------------------

    def test_a_turkish_user_gets_the_turkish_templates_and_labels(self):
        from flask_babel import refresh
        refresh()                 # the class keeps one app context: drop the language an earlier request cached on `g`
        self.addCleanup(refresh)  # and do not leave Turkish cached for the English tests that follow
        page = self.page('tr', **self.ready(step='3', go=None, environment='Brand New Environment'))
        for text in ('Akış adı', 'Mevcut ortam', 'Yeni ortam · ilk yüklemede oluşturulur', 'Kullan',
                     'Mevcut proje · %(num)s ortam', 'Akış: %(name)s · servis yok',
                     'Yeni proje. %(name)s demek istediniz mi?', 'Ürün, Proje ve Ortam'):
            with self.subTest(text=text):
                self.assertIn(text, page)
        self.assertNotIn('Stream name', page)
        self.assertNotIn('Existing environment', page)


class StepThreeFormerNames(WizardCase):
    """A former (renamed) name reads as the renamed row, by the rule of the import: the tree carries `former_names`
    for the Projects and CI/CD Environments the person may see, and exactly the names the import resolves through
    the name-history tables."""

    @classmethod
    def seed_data(cls):
        from datetime import datetime
        from models.native import NativeEnvironmentNameHistory as EnvHistory
        from models.native import NativeProjectNameHistory as ProjectHistory
        super().seed_data()
        s = Seeder(cls.db)
        add = cls.db.session.add
        early, late = datetime(2026, 1, 5), datetime(2026, 2, 5)
        cls.taken = s.project('contoso-taken', cls.contoso)      # a current name that is also an old name of the engine
        cls.pentest = s.environment(cls.engine, 'Pentest 2026', type='pentest')
        for row in (
            ProjectHistory(product_id=cls.engine.id, old_name='contoso-engine-old', changed_at=early),
            ProjectHistory(product_id=cls.engine.id, old_name='contoso-eng-v0', changed_at=early),
            ProjectHistory(product_id=cls.engine.id, old_name='contoso-taken', changed_at=early),
            ProjectHistory(product_id=cls.engine.id, old_name='shared-old', changed_at=early),
            ProjectHistory(product_id=cls.web.id, old_name='shared-old', changed_at=late),
            ProjectHistory(product_id=cls.web.id, old_name='shop-web-old', changed_at=late),
            EnvHistory(environment_id=cls.tag.id, old_name='TagRel', changed_at=early),
            EnvHistory(environment_id=cls.tag.id, old_name='main', changed_at=early),       # `main` is a current name
            EnvHistory(environment_id=cls.lab.id, old_name='LabOld', changed_at=early),
            EnvHistory(environment_id=cls.lab.id, old_name='twice', changed_at=early),
            EnvHistory(environment_id=cls.lab.id, old_name='twice', changed_at=late),       # the later row wins
            EnvHistory(environment_id=cls.pentest.id, old_name='pt-old', changed_at=early),  # not a CI/CD Environment
            EnvHistory(environment_id=cls.web_prod.id, old_name='prod-old', changed_at=early),
        ):
            add(row)
        cls.db.session.commit()

    def step3(self, role='admin', **overrides):
        return self.page(role, **self.ready(step='3', go=None, **overrides))

    def platform3(self, **overrides):
        query = {'ci': 'gitlab', 'mode': 'platform', 'step': '3', 'product_id': str(self.contoso.id),
                 'project': 'contoso-anomaly-engine', 'environment': 'main'}
        query.update(overrides)
        return self.page('admin', **query)

    def tree_for(self, role):
        from services import integration_service as svc
        tree = svc.target_options(self.db.session, self.users[role])
        projects = {p['name']: p for product in tree for p in product['projects']}
        return tree, projects

    def test_the_tree_lists_the_former_names_of_each_project_and_environment(self):
        _tree, projects = self.tree_for('admin')
        self.assertEqual(projects['contoso-anomaly-engine']['former_names'], ['contoso-eng-v0', 'contoso-engine-old'])
        self.assertEqual(projects['shop-web']['former_names'], ['shared-old', 'shop-web-old'])
        self.assertEqual(projects['contoso-taken']['former_names'], [])
        engine = {e['name']: e for e in projects['contoso-anomaly-engine']['environments']}
        self.assertEqual(engine['Tag Release']['former_names'], ['TagRel'])
        self.assertEqual(engine['Stream Lab']['former_names'], ['LabOld', 'twice'])
        self.assertEqual(engine['main']['former_names'], [])
        self.assertEqual({e['name']: e['former_names'] for e in projects['shop-web']['environments']},
                         {'prod': ['prod-old']})

    def test_a_current_name_is_not_a_former_name_and_the_current_shape_is_kept(self):
        _tree, projects = self.tree_for('admin')
        engine = projects['contoso-anomaly-engine']
        self.assertNotIn('contoso-taken', engine['former_names'])           # the import takes the current Project
        self.assertNotIn('main', {n for e in engine['environments'] for n in e['former_names']})
        self.assertEqual(set(engine), {'id', 'name', 'former_names', 'environments'})
        self.assertEqual(set(engine['environments'][0]), {'id', 'name', 'status', 'former_names'})
        self.assertNotIn('Pentest 2026', [e['name'] for e in engine['environments']])
        self.assertNotIn('pt-old', {n for e in engine['environments'] for n in e['former_names']})

    def test_a_person_sees_the_former_names_of_the_projects_they_see_only(self):
        tree, projects = self.tree_for('dev')
        self.assertEqual(set(projects), {'contoso-anomaly-engine'})
        self.assertEqual([p['name'] for p in tree], ['contoso'])
        # `shared-old` was last the hidden Project's: it is not listed under the older, visible owner
        self.assertEqual(projects['contoso-anomaly-engine']['former_names'], ['contoso-eng-v0', 'contoso-engine-old'])
        page = self.page('dev', **self.ready(step='3', go=None))
        for name in ('shop-web-old', 'shared-old', 'prod-old'):
            self.assertNotIn(name, page)
        self.assertIn('contoso-engine-old', page)

    def resolve(self, project, environment='Tag Release', product='contoso'):
        from services.import_v3_service import parse_request, resolve_target
        form = {'product_name': product, 'project_name': project, 'environment': environment,
                'scan_type': 'Trivy Scan', 'test_title': 'Trivy Scan', 'service': 'anomaly-engine',
                'close_old_findings': 'false'}
        return resolve_target(self.db.session, parse_request(form, {}, require_file=False))

    def test_every_listed_name_is_one_the_import_reaches_and_a_current_name_wins(self):
        _tree, projects = self.tree_for('admin')
        engine = projects['contoso-anomaly-engine']
        for name in engine['former_names']:
            with self.subTest(project=name):
                self.assertEqual(self.resolve(name).project.id, engine['id'])
        # a current name wins: the import reaches the other Project, so the engine does not list it
        self.assertEqual(self.resolve('contoso-taken').project.id, self.taken.id)
        for environment in engine['environments']:
            for name in environment['former_names']:
                with self.subTest(environment=name):
                    self.assertEqual(self.resolve('contoso-anomaly-engine', name).environment.id, environment['id'])
        self.assertEqual(self.resolve('contoso-anomaly-engine', 'main').environment.name, 'main')

    def test_the_latest_owner_of_a_name_is_the_one_that_lists_it(self):
        _tree, projects = self.tree_for('admin')
        reached = self.resolve('shared-old', 'prod', product='shop').project
        self.assertEqual(reached.id, self.web.id)
        self.assertIn('shared-old', projects['shop-web']['former_names'])
        self.assertNotIn('shared-old', projects['contoso-anomaly-engine']['former_names'])

    def test_the_script_reads_former_names_and_says_which_name_it_reaches(self):
        block = state_block()
        self.assertIn('former_names', block)
        self.assertIn('texts.tFormer', block)
        self.assertIn('texts.tFormerPlatform', block)
        self.assertIn('{name: former.name}', block)
        self.assertIn('{name: reached.name}', block)
        # a current name is tried before a former one, as the import does
        self.assertLess(block.index('p.name === projectName'), block.index('formerOf(parent, projectName)'))
        self.assertLess(block.index('e.name === environmentName'), block.index('e.former_names'))

    def test_the_page_carries_both_texts_and_the_tree_carries_the_names(self):
        page = self.step3()
        self.assertIn('data-t-former="Former name of %(name)s · uploads go there"', page)
        self.assertIn('data-t-former-platform="Former name of %(name)s · the platform scans it"', page)
        self.assertRegex(page, r'id="integrationTree">.*"former_names":\s*\[[^\]]*"contoso-engine-old"')

    def test_a_turkish_user_gets_the_turkish_former_name_texts(self):
        from flask_babel import refresh
        refresh()                 # the class keeps one app context: drop the language an earlier request cached on `g`
        self.addCleanup(refresh)
        page = self.step3('tr')
        self.assertIn('data-t-former="%(name)s için eski ad · yüklemeler oraya gider"', page)
        self.assertIn('data-t-former-platform="%(name)s için eski ad · platform onu tarar"', page)

    def test_the_platform_mode_reaches_a_former_name_as_well(self):
        # The wizard's own server side resolves the typed names through the history (`_existing_project`,
        # `_existing_environment`), and the platform job it writes carries the Environment's id, not a name.
        gate = 'starts only the saved scan definitions of a Project that exists'
        self.assertNotIn(gate, self.platform3(project='contoso-engine-old', environment='TagRel'))
        self.assertIn(gate, self.platform3(project='contoso-no-such', environment='TagRel'))
        self.assertIn('That Environment is not one of the Project', self.platform3(environment='TagRel-nope'))
        self.assertNotIn('That Environment is not one of the Project', self.platform3(environment='TagRel'))

    def test_the_former_names_cost_one_statement_and_the_page_adds_one_select(self):
        from services import integration_service as svc
        from tests import sql_counter
        kinds = ('select', 'with')
        ids = [self.engine.id, self.web.id]
        with sql_counter.statements(self.db.engine) as issued:
            svc._former_names(self.db.session, ids)
        self.assertEqual(len(issued), 1, issued)
        self.step3()                                                       # warm: settings, locale, user row
        with sql_counter.statements(self.db.engine, kinds=kinds) as with_names:
            self.step3()
        real = svc._former_names
        try:
            svc._former_names = lambda session, project_ids: ({}, {})
            with sql_counter.statements(self.db.engine, kinds=kinds) as without_names:
                self.step3()
        finally:
            svc._former_names = real
        self.assertEqual(len(with_names) - len(without_names), 1, (len(with_names), len(without_names)))


def code_text(page):
    from tests.test_cigen_03_wizard import code_on
    return code_on(page) or ''


class StepThreeCatalogue(unittest.TestCase):
    """Every new string has its Turkish (the catalogue test covers the whole file; this names the ones of this change)."""

    STRINGS = (
        'Stream name', 'Existing environment', 'Use it', 'Product, Project and Environment',
        'Existing project · no environments yet', 'New project. Did you mean %(name)s?',
        'New environment · created at the first upload', 'Stream: %(name)s · no service',
        'Stream: %(name)s · service %(service)s', 'Only the Products you can see.',
        "Left empty, it is the Project's name without the Product prefix.",
        'Sent as <span class="m">test_title</span>.',
        'Former name of %(name)s · uploads go there', 'Former name of %(name)s · the platform scans it',
    )

    def test_each_string_is_translated(self):
        from babel.messages.pofile import read_po
        with open(ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po', 'rb') as handle:
            catalogue = read_po(handle, locale='tr')
        for text in self.STRINGS:
            with self.subTest(text=text):
                message = catalogue.get(text)
                self.assertIsNotNone(message, f'{text!r} is not in the catalogue')
                self.assertTrue(message.string, f'{text!r} has no Turkish')
                self.assertFalse(message.fuzzy)

    def test_the_plural_entry_is_translated(self):
        from babel.messages.pofile import read_po
        with open(ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po', 'rb') as handle:
            catalogue = read_po(handle, locale='tr')
        message = catalogue.get(('Existing project · %(num)s environment', 'Existing project · %(num)s environments'))
        self.assertIsNotNone(message)
        self.assertTrue(all(message.string))


class StepThreeUserGuide(unittest.TestCase):

    def test_both_guide_pages_describe_the_line_and_stay_under_the_word_limit(self):
        for lang, words in (('en', ('Existing project', 'Use it', 'Stream name')), ('tr', ('Mevcut proje', 'Kullan', 'Akış adı'))):
            page = (ROOT / 'userdocs' / 'content' / lang / 'scans' / 'getting-scans-in.md').read_text(encoding='utf-8')
            for word in words:
                with self.subTest(lang=lang, word=word):
                    self.assertIn(word, page)
            self.assertLess(len(page.split()), 2500, lang)


if __name__ == '__main__':
    unittest.main()
