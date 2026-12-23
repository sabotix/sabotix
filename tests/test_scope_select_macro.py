"""SELECTOR-STD-01 P1: the `ui.scope_select` macro (templates/partials/components.html).

The macro draws the ids of the `ScopeOptions` it is given and nothing else, in every mode; a filter has "All ..." first
and never requires, an action has a placeholder and is required; a set with nothing to pick is the empty state (action)
or "All" only (filter); without JavaScript every mode is a native select or a checkbox list that posts the fixed names;
above the embed limit a single-kind control embeds the limit and names the server search. The world is
`tests/scope_options_world.py`; the macro renders without a request context.
"""
import os
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

from flask import render_template_string

from tests import pg_support
from tests.scope_options_world import build

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent


class _Page(HTMLParser):
    """What a browser would post and show: select options (by select name and id), checkboxes by name, optgroup
    labels, required flags, the status bands, the data-* of the control wrapper and the visible option text."""

    def __init__(self):
        super().__init__()
        self.options = {}          # select name or id -> [value]
        self.texts = {}            # select name or id -> [option text]
        self.selects = []          # attrs of every select
        self.boxes = {}            # checkbox name -> [value]
        self.checked = {}          # checkbox name -> [value] ticked
        self.groups = []           # optgroup labels
        self.bands = []
        self.wrapper = {}
        self.option_attrs = []
        self._select = None
        self._option = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if 'data-scope-select' in attrs:
            self.wrapper = attrs
        if 'data-status-band' in attrs:
            self.bands.append(attrs['data-status-band'])
        if tag == 'select':
            self._select = attrs.get('name') or attrs.get('id')
            self.selects.append(attrs)
            self.options.setdefault(self._select, [])
            self.texts.setdefault(self._select, [])
        elif tag == 'optgroup':
            self.groups.append(attrs.get('label'))
        elif tag == 'option' and self._select is not None:
            self._option = attrs
            self.texts[self._select].append('')
            if attrs.get('value'):
                self.options[self._select].append(attrs['value'])
                self.option_attrs.append(attrs)
        elif tag == 'input' and attrs.get('type') == 'checkbox':
            self.boxes.setdefault(attrs.get('name'), []).append(attrs.get('value'))
            if 'checked' in attrs:
                self.checked.setdefault(attrs.get('name'), []).append(attrs.get('value'))

    def handle_data(self, data):
        if self._option is not None and self._select is not None:
            self.texts[self._select][-1] += data

    def handle_endtag(self, tag):
        if tag == 'option':
            self._option = None
        elif tag == 'select':
            self._select = None


def parse(html):
    page = _Page()
    page.feed(html)
    return page


class ScopeSelectMacroTests(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._close)
        from models import db
        self.db = db
        self.w = build(db)

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    def options(self, uid, action, **kwargs):
        from models import User
        from services.scope_options_service import options_for
        return options_for(self.db.session.get(User, uid), action, **kwargs)

    def render(self, options, **kwargs):
        args = ''.join(f', {key}={key}' for key in kwargs)
        template = "{% import 'partials/components.html' as ui %}{{ ui.scope_select(options" + args + ") }}"
        return render_template_string(template, options=options, **kwargs)

    def ids(self, values):
        return {int(value) for value in values}

    # -- every mode draws the ids it is given, and nothing else ---------------------------------------------------

    def test_product_mode_draws_the_offered_products_only(self):
        for uid in ('admin', 'po'):
            with self.subTest(uid=uid):
                options = self.options(uid, 'manage', kind='product')
                html = self.render(options, mode='product', kind='action')
                page = parse(html)
                self.assertEqual(self.ids(page.options['product_type_id']), set(options.ids('product')))
                self.assertEqual(len(page.options['product_type_id']), len(options.ids('product')))
                for row in self.w.products.values():
                    if row.id not in options.ids('product'):
                        self.assertNotIn(row.name, [t.strip() for t in page.texts['product_type_id']])

    def test_project_mode_draws_the_offered_projects_grouped_by_product(self):
        for uid, action in (('admin', 'view'), ('po', 'manage'), ('dev', 'scan')):
            with self.subTest(uid=uid):
                options = self.options(uid, action, kind='project')
                page = parse(self.render(options, mode='project', kind='action'))
                self.assertEqual(self.ids(page.options['product_id']), set(options.ids('project')))
                self.assertEqual(sorted(page.groups), sorted({row.product_name for row in options.projects}))
                # the Product control in front (when drawn) only narrows: its options carry no data-product
                project_options = [attrs for attrs in page.option_attrs if 'data-context' in attrs]
                self.assertEqual(len(project_options), len(options.ids('project')))
                for attrs in project_options:
                    owner = next(row for row in options.projects if str(row.id) == attrs['value'])
                    self.assertEqual(attrs['data-product'], str(owner.product_id))

    def test_a_project_the_person_may_not_use_is_not_in_the_markup(self):
        options = self.options('dev', 'manage', kind='project')       # developer only: maintainer level needed
        self.assertEqual(set(options.ids('project')), set())
        html = self.render(options, mode='project', kind='filter')
        for row in self.w.projects.values():
            self.assertNotIn(row.name, html)

    def test_environment_mode_draws_the_environments_of_one_project(self):
        options = self.options('admin', 'view', kind='environment', project_id=self.w.ids.projects['a1'])
        page = parse(self.render(options, mode='environment', kind='action'))
        self.assertEqual(self.ids(page.options['environment_id']), set(options.ids('environment')))
        other = self.w.ids.environments['eb1']
        self.assertNotIn(str(other), page.options['environment_id'])

    def test_target_mode_is_a_three_level_cascade_over_one_set(self):
        options = self.options('admin', 'scan', kind='environment')
        page = parse(self.render(options, mode='target', kind='action', id='run', product_name=None))
        self.assertEqual(self.ids(page.options['run-product']), {row.product_id for row in options.projects})
        self.assertEqual(self.ids(page.options['run-project']), set(options.ids('project')))
        self.assertEqual(self.ids(page.options['environment_id']), set(options.ids('environment')))
        # the Product and Project controls only narrow: they post nothing under a name
        named = [attrs.get('name') for attrs in page.selects]
        self.assertEqual(named, [None, None, 'environment_id'])
        self.assertEqual({attrs.get('data-project') for attrs in page.option_attrs if 'data-project' in attrs},
                         {str(row.project_id) for row in options.environments})
        # a person with one runnable Project sees no Product control
        single = self.options('maint', 'scan', kind='environment')
        page = parse(self.render(single, mode='target', kind='action', id='run'))
        self.assertNotIn('run-product', page.options)

    def test_scope_mode_posts_the_fixed_checkbox_names(self):
        options = self.options('admin', 'token', kind='project')
        html = self.render(options, mode='scope', kind='action',
                           selected_products=[self.w.ids.products['beta']],
                           selected_projects=[self.w.ids.projects['a1']])
        page = parse(html)
        self.assertEqual(self.ids(page.boxes['product_type_ids']), set(options.ids('product')))
        self.assertEqual(self.ids(page.boxes['project_ids']), set(options.ids('project')))
        self.assertEqual(self.ids(page.checked['product_type_ids']), {self.w.ids.products['beta']})
        self.assertEqual(self.ids(page.checked['project_ids']), {self.w.ids.projects['a1']})
        self.assertIn('role="group"', html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn('aria-labelledby="scope-scope-label"', html)

    def test_scope_mode_covered_via_has_a_slot_per_project_and_its_message(self):
        options = self.options('admin', 'token', kind='project')
        html = self.render(options, mode='scope', kind='action')
        self.assertEqual(html.count('data-scope-covered'), len(options.projects))
        self.assertIn('data-msg-covered="covered via {product}"', html)
        # hidden until a Product is ticked: no chip is visible in the server markup
        self.assertEqual(len(re.findall(r'data-scope-covered hidden', html)), len(options.projects))

    def test_scope_mode_a_product_the_person_cannot_take_whole_is_a_heading_only(self):
        # po holds a Project grant on alpha-api but no Product grant on alpha: alpha is offered only as a heading
        options = self.options('po', 'token', kind='project')
        alpha = self.w.ids.products['alpha']
        self.assertNotIn(alpha, options.ids('product'))
        html = self.render(options, mode='scope', kind='action')
        page = parse(html)
        self.assertNotIn(str(alpha), page.boxes.get('product_type_ids', []))
        self.assertEqual(self.ids(page.boxes['project_ids']), set(options.ids('project')))
        self.assertIn('You may act on only some of its projects.', html)
        # an offered Product the caller marks partial is a heading too
        beta = self.w.ids.products['beta']
        partial = parse(self.render(options, mode='scope', kind='action', partial_products=[beta]))
        self.assertNotIn(str(beta), partial.boxes.get('product_type_ids', []))
        # Projects only
        only = parse(self.render(options, mode='scope', kind='action', products_selectable=False))
        self.assertNotIn('product_type_ids', only.boxes)

    # -- filter and action -----------------------------------------------------------------------------------------

    def test_filter_has_all_first_and_never_requires(self):
        options = self.options('admin', 'view', kind='project')
        html = self.render(options, mode='project', kind='filter', name='project')
        page = parse(html)
        self.assertEqual(page.texts['project'][0].strip(), 'All Projects')
        self.assertFalse(any('required' in attrs for attrs in page.selects))
        self.assertEqual(page.wrapper['data-kind'], 'filter')

    def test_action_has_a_placeholder_and_requires(self):
        options = self.options('admin', 'view', kind='project')
        page = parse(self.render(options, mode='project', kind='action'))
        self.assertEqual(page.texts['product_id'][0].strip(), 'Choose a Project')
        self.assertTrue(any(attrs.get('name') == 'product_id' and 'required' in attrs for attrs in page.selects))
        self.assertEqual(page.wrapper['data-kind'], 'action')

    def test_each_control_has_a_label_that_points_at_it(self):
        options = self.options('admin', 'scan', kind='environment')
        html = self.render(options, mode='target', kind='action', id='run')
        for control in ('run-product', 'run-project', 'run'):
            self.assertIn(f'<label for="{control}"', html)
            self.assertIn(f'id="{control}"', html)

    def test_names_can_be_overridden_for_an_alias(self):
        options = self.options('admin', 'view', kind='project')
        page = parse(self.render(options, mode='project', kind='filter', name='project', product_name='type'))
        self.assertIn('project', page.options)
        self.assertIn('type', page.options)

    # -- the empty state -------------------------------------------------------------------------------------------

    def test_an_empty_action_set_is_the_empty_state_not_a_control(self):
        options = self.options('nobody', 'scan', kind='environment')
        self.assertTrue(options.empty)
        html = self.render(options, mode='target', kind='action', verb='scan')
        page = parse(html)
        self.assertEqual(page.bands, ['scope-select-empty'])
        self.assertNotIn('<select', html)
        self.assertIn('You have no Environment to scan here.', html)
        project = self.render(self.options('nobody', 'manage', kind='project'), mode='project', kind='action',
                              verb='manage')
        self.assertIn('You have no Project to manage here.', project)
        product = self.render(self.options('nobody', 'manage', kind='product'), mode='product', kind='action',
                              verb='grant')
        self.assertIn('You have no Product to grant here.', product)

    def test_the_empty_state_without_a_verb_and_with_a_caller_sentence(self):
        options = self.options('nobody', 'manage', kind='project')
        self.assertIn('No Project is available to you here.', self.render(options, mode='project', kind='action'))
        custom = self.render(options, mode='project', kind='action', empty_message='Ask an owner.')
        self.assertIn('Ask an owner.', custom)

    def test_an_empty_filter_still_draws_the_control_with_all_only(self):
        options = self.options('nobody', 'manage', kind='project')
        page = parse(self.render(options, mode='project', kind='filter', name='project'))
        self.assertEqual(page.bands, [])
        self.assertEqual(page.options['project'], [])
        self.assertEqual(page.texts['project'][0].strip(), 'All Projects')

    # -- value, escaping, no inline script -------------------------------------------------------------------------

    def test_the_chosen_value_is_selected(self):
        options = self.options('admin', 'view', kind='project')
        chosen = self.w.ids.projects['b1']
        html = self.render(options, mode='project', kind='action', value=str(chosen))
        selected = re.findall(r'<option value="(\d+)"[^>]*\sselected', html)
        self.assertEqual(selected, [str(chosen)])

    def test_a_name_is_escaped_and_the_markup_has_no_inline_script(self):
        from services.scope_options_service import ScopeOptions, ScopeProduct, ScopeProject
        hostile = '<script>alert(1)</script>'
        options = ScopeOptions(action='view', kind='project', products=(ScopeProduct(1, hostile),),
                               projects=(ScopeProject(7, hostile, 1, hostile),), total=1)
        for mode in ('project', 'scope'):
            html = self.render(options, mode=mode, kind='action')
            self.assertNotIn('<script', html)
            self.assertIn('&lt;script&gt;', html)
            self.assertNotRegex(html, r'\son[a-z]+=')

    # -- large lists -----------------------------------------------------------------------------------------------

    def _many(self, count):
        from services.scope_options_service import ScopeOptions, ScopeProduct, ScopeProject
        projects = tuple(ScopeProject(1000 + i, f'proj-{i:04d}', 1, 'big') for i in range(count))
        return ScopeOptions(action='view', kind='project', products=(ScopeProduct(1, 'big'),), projects=projects,
                            total=count)

    def test_at_the_limit_everything_is_embedded_and_nothing_searches(self):
        from services.scope_options_service import SCOPE_EMBED_LIMIT
        page = parse(self.render(self._many(SCOPE_EMBED_LIMIT), mode='project', kind='filter', name='project'))
        self.assertEqual(len(page.options['project']), SCOPE_EMBED_LIMIT)
        self.assertNotIn('data-search-url', page.wrapper)

    def test_above_the_limit_the_embed_is_capped_and_the_control_names_the_search(self):
        from services.scope_options_service import SCOPE_EMBED_LIMIT
        total = SCOPE_EMBED_LIMIT + 5
        html = self.render(self._many(total), mode='project', kind='filter', name='project', level='maintainer')
        page = parse(html)
        self.assertEqual(len(page.options['project']), SCOPE_EMBED_LIMIT)
        self.assertEqual(page.wrapper['data-search-url'], '/scope/options')
        self.assertEqual(page.wrapper['data-search-action'], 'view')
        self.assertEqual(page.wrapper['data-search-kind'], 'project')
        self.assertEqual(page.wrapper['data-search-level'], 'maintainer')
        self.assertIn(f'{SCOPE_EMBED_LIMIT} of {total}, type to narrow', html)
        self.assertIn('aria-live="polite"', html)

    def test_the_chosen_project_beyond_the_cap_stays_in_the_list(self):
        from services.scope_options_service import SCOPE_EMBED_LIMIT
        options = self._many(SCOPE_EMBED_LIMIT + 5)
        last = options.projects[-1].id
        page = parse(self.render(options, mode='project', kind='filter', name='project', value=last))
        self.assertEqual(len(page.options['project']), SCOPE_EMBED_LIMIT + 1)
        self.assertIn(str(last), page.options['project'])

    def test_the_search_address_is_the_route(self):
        with self.app.test_request_context():
            from flask import url_for
            self.assertEqual(url_for('scope.options'), '/scope/options')

    def test_the_combobox_starts_at_eight_options(self):
        html = self.render(self._many(3), mode='project', kind='filter', name='project')
        self.assertEqual(parse(html).wrapper['data-combobox-min'], '8')

    # -- the parameters later parts added: one assertion each ----------------------------------------------------------

    def test_placeholder_replaces_the_text_of_the_empty_first_option(self):
        options = self.options('admin', 'manage', kind='product')
        page = parse(self.render(options, mode='product', kind='action', placeholder='No Product'))
        self.assertEqual(page.texts['product_type_id'][0].strip(), 'No Product')

    def test_extra_options_are_drawn_after_the_products_and_first_when_asked(self):
        options = self.options('admin', 'manage', kind='product')
        extra = [('new', 'New Product')]
        last = parse(self.render(options, mode='product', kind='action', extra_options=extra))
        self.assertEqual(last.options['product_type_id'][-1], 'new')
        first = parse(self.render(options, mode='product', kind='action', extra_options=extra, extra_first=True))
        self.assertEqual(first.options['product_type_id'][0], 'new')
        self.assertEqual(len(first.options['product_type_id']), len(options.ids('product')) + 1)

    def test_attrs_land_on_the_own_select(self):
        options = self.options('admin', 'manage', kind='product')
        from markupsafe import Markup
        # trusted literal markup of the page (`|safe` in a template), as every caller passes it
        page = parse(self.render(options, mode='product', kind='action', attrs=Markup('data-page-hook="x"')))
        self.assertEqual([a.get('data-page-hook') for a in page.selects if a.get('name') == 'product_type_id'], ['x'])

    def test_required_false_is_not_required_and_carries_data_optional(self):
        options = self.options('admin', 'manage', kind='product')
        page = parse(self.render(options, mode='product', kind='action', required=False))
        self.assertNotIn('required', page.selects[0])
        self.assertEqual(page.wrapper.get('data-optional'), '1')

    def test_option_data_adds_data_attributes_to_an_environment_option(self):
        options = self.options('admin', 'view', kind='environment', project_id=self.w.ids.projects['a1'])
        env_id = sorted(options.ids('environment'))[0]
        html = self.render(options, mode='environment', kind='action', option_data={env_id: {'latest-ref': 'main'}})
        self.assertEqual([a.get('data-latest-ref') for a in parse(html).option_attrs if a['value'] == str(env_id)],
                         ['main'])

    def test_option_state_adds_a_suffix_and_draws_a_disabled_option_with_its_reason(self):
        # one Product, so no Product control in front: every option below is a Project
        options = self.options('admin', 'manage', kind='project', product_id=self.w.ids.products['beta'])
        first, second = sorted(options.ids('project'))[:2]
        state = {first: {'suffix': 'git.example/a · GitLab'},
                 second: {'suffix': 'git.example/b <x>', 'disabled': True, 'title': 'No connection for "git.example"'}}
        html = self.render(options, mode='project', kind='action', name='project_id', option_state=state)
        page = parse(html)
        texts = {a['value']: t for a, t in zip(page.option_attrs, page.texts['project_id'][1:])}
        attrs = {a['value']: a for a in page.option_attrs}
        self.assertTrue(texts[str(first)].endswith(' · git.example/a · GitLab'))
        self.assertNotIn('disabled', attrs[str(first)])
        self.assertNotIn('title', attrs[str(first)])
        self.assertIn('disabled', attrs[str(second)])
        self.assertEqual(attrs[str(second)]['title'], 'No connection for "git.example"')
        self.assertIn('git.example/b &lt;x&gt;', html)                     # escaped
        for other in set(options.ids('project')) - {first, second}:
            self.assertNotIn('disabled', attrs[str(other)])
            self.assertNotIn(' · ', texts[str(other)])

    def test_embed_all_embeds_past_the_limit_and_never_names_the_search(self):
        from services.scope_options_service import SCOPE_EMBED_LIMIT
        total = SCOPE_EMBED_LIMIT + 5
        page = parse(self.render(self._many(total), mode='project', kind='filter', name='project', embed_all=True))
        self.assertEqual(len(page.options['project']), total)
        self.assertNotIn('data-search-url', page.wrapper)

    def test_environment_name_draws_the_environments_and_selected_environments_ticks_one(self):
        options = self.options('admin', 'report', kind='project', with_environments=True)
        env_id = self.w.ids.environments['ea1']
        page = parse(self.render(options, mode='scope', kind='action', environment_name='environment_id',
                                 selected_environments=[env_id]))
        self.assertEqual(self.ids(page.boxes['environment_id']), set(options.ids('environment')))
        self.assertEqual(page.checked['environment_id'], [str(env_id)])

    # -- the script ------------------------------------------------------------------------------------------------

    def test_the_script_is_registered_without_inline_handlers(self):
        source = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        self.assertIn('function initScopeSelect(', source)
        self.assertIn('window.initScopeSelect = initScopeSelect;', source)
        self.assertIn("document.addEventListener('DOMContentLoaded', () => initScopeSelect());", source)
        start = source.index('function initScopeSelect(')
        block = source[start:]
        self.assertNotIn('innerHTML', block[:block.index('window.initScopeSelect')])


if __name__ == '__main__':
    unittest.main()
