import unittest
from flask import render_template_string
from app import create_app

class TestDesignSystemPartials(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def test_stat_card_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.stat_card('Active Findings', '1,240', 'bug', color='danger', subtitle='32 SLA breached', layout='row') }}
        {{ ui.stat_card('Projects', '48', 'folder-tree', color='primary', layout='col') }}
        """
        html = render_template_string(template)
        self.assertIn('Active Findings', html)
        self.assertIn('1,240', html)
        self.assertIn('lucide.svg?v', html)  # sprite referansı
        self.assertIn('#bug', html)
        self.assertIn('32 SLA breached', html)
        self.assertIn('Projects', html)
        self.assertIn('48', html)

    def test_sortable_th_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.sortable_th('Severity', field='severity', current_sort='severity', mode='server', base_url='/findings') }}
        {{ ui.sortable_th('Age', field='age', is_number=True, mode='client', column_idx=4) }}
        """
        html = render_template_string(template)
        self.assertIn('aria-sort="ascending"', html)
        self.assertIn('href="/findings?sort=-severity"', html)
        self.assertIn('data-column="4"', html)
        self.assertIn('data-number="true"', html)

    def test_empty_state_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.empty_state(icon='shield-check', title='All clear!', subtitle='No active findings in this project.') }}
        """
        html = render_template_string(template)
        self.assertIn('All clear!', html)
        self.assertIn('#shield-check', html)
        self.assertIn('No active findings in this project.', html)

    def test_pagination_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.pagination(2, 5, '/findings', {'q': 'test'}, total_count=230, start_index=51, end_index=100, item_label='findings') }}
        """
        html = render_template_string(template)
        self.assertIn('Showing <span class="fw-bold text-dark">51–100</span> of <span class="fw-bold text-dark">230</span> findings', html)
        self.assertIn('page=1', html)
        self.assertIn('page=3', html)
        self.assertIn('q=test', html)
        self.assertIn('page-link--word', html)

    def test_bulk_action_bar_and_modal_macros(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.bulk_action_bar() }}
        {{ ui.bulk_action_modal() }}
        """
        html = render_template_string(template)
        self.assertIn('id="bulkActionBar"', html)
        self.assertIn('id="selectedCount"', html)
        self.assertIn('id="bulkStatusModal"', html)

    def test_search_select_input_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.search_select_input('project', value='Project A', placeholder='Search...', options=['Project A', 'Project B'], label='Project', icon='folder-tree') }}
        """
        html = render_template_string(template)
        self.assertIn('search-select', html)
        self.assertIn('name="project"', html)
        self.assertIn('value="Project A"', html)
        self.assertIn('data-options=\'["Project A", "Project B"]\'', html)
        self.assertIn('#folder-tree', html)

    def test_confirm_modal_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.confirm_modal('deleteModal', title='Delete Item', message='Really delete this?', confirm_text='Delete', confirm_tone='danger') }}
        """
        html = render_template_string(template)
        self.assertIn('id="deleteModal"', html)
        self.assertIn('Delete Item', html)
        self.assertIn('Really delete this?', html)
        self.assertIn('btn-danger', html)

    def test_access_level_badge_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.access_level_badge('owner') }}
        {{ ui.access_level_badge('maintainer') }}
        {{ ui.access_level_badge('developer') }}
        {{ ui.access_level_badge('viewer') }}
        {{ ui.access_level_badge('developer', editable=True, change_url='/config/user', user_id='usr_123', csrf_token_value='dummy_csrf') }}
        """
        html = render_template_string(template)
        self.assertIn('bg-danger', html)
        self.assertIn('Owner', html)
        self.assertIn('bg-primary', html)
        self.assertIn('Maintainer', html)
        self.assertIn('bg-success', html)
        self.assertIn('Developer', html)
        self.assertIn('bg-secondary', html)
        self.assertIn('Viewer', html)
        self.assertIn('dropdown', html)
        self.assertIn('action="/config/user"', html)
        self.assertIn('value="usr_123"', html)
        self.assertIn('value="dummy_csrf"', html)

    def test_severity_chip_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.severity_chip('Critical') }}
        {{ ui.severity_chip('High') }}
        {{ ui.severity_chip('Medium') }}
        {{ ui.severity_chip('Low') }}
        """
        html = render_template_string(template)
        self.assertIn('severity-chip', html)
        self.assertIn('Critical', html)
        self.assertIn('High', html)
        self.assertIn('Medium', html)
        self.assertIn('Low', html)
        # Severity is carried by the dot, never by the label colour: painting
        # 10px mono type in --sev-medium put it at 2.17:1, under WCAG AA.
        for token in ('--sev-critical', '--sev-high', '--sev-medium', '--sev-low'):
            self.assertIn(f'background: var({token})', html)
            self.assertNotIn(f'color: var({token})', html)
        self.assertEqual(4, html.count('color: var(--ink);'))

    def test_risk_cell_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.risk_cell('urgent', 940) }}
        {{ ui.risk_cell('needs_action', 720) }}
        """
        html = render_template_string(template)
        self.assertIn('risk-cell', html)
        self.assertIn('Urgent', html)
        self.assertIn('940', html)
        self.assertIn('Needs Action', html)
        self.assertIn('720', html)
        # Level is carried by the accent bar, not by the label colour.
        self.assertIn('background: var(--sev-critical)', html)
        self.assertNotIn('color: var(--sev-critical)', html)

    def test_sla_cell_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.sla_cell('Overdue 56d', expires='26 Jun 25', breached=True) }}
        {{ ui.sla_cell('On Track', expires='15 Sep 25', breached=False) }}
        """
        html = render_template_string(template)
        self.assertIn('sla-cell', html)
        self.assertIn('Overdue 56d', html)
        self.assertIn('26 Jun 25', html)
        self.assertIn('On Track', html)
        self.assertIn('15 Sep 25', html)
        self.assertIn('var(--sev-critical)', html)
        self.assertIn('var(--ok)', html)

    def test_kpi_strip_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.kpi_strip([
            {'label': 'Active', 'value': '1,284', 'trend': '+38 vs last week', 'tone': 'neutral', 'delta_tone': 'critical'},
            {'label': 'Critical', 'value': '37', 'trend': '-6 vs last week', 'tone': 'critical', 'delta_tone': 'ok'},
            {'label': 'Mitigated 30d', 'value': '452', 'trend': '+52 vs last week', 'tone': 'ok', 'delta_tone': 'ok'}
        ]) }}
        """
        html = render_template_string(template)
        self.assertIn('kpi-strip', html)
        self.assertIn('Active', html)
        self.assertIn('1,284', html)
        self.assertIn('Critical', html)
        self.assertIn('37', html)
        self.assertIn('Mitigated 30d', html)
        self.assertIn('452', html)
        self.assertIn('+38 vs last week', html)
        self.assertIn('-6 vs last week', html)

    def test_severity_mix_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.severity_mix(crit=7, high=31, med=45, low=17) }}
        {{ ui.severity_mix(crit=0, high=0, med=0, low=0) }}
        """
        html = render_template_string(template)
        self.assertIn('severity-mix', html)
        self.assertEqual(8, html.count('severity-mix-slot'), 'four slots per call')

        # The counts are the content, not a tooltip. The old bar showed them
        # only in a title attribute, and pinned any small Critical share to a
        # 4px minimum segment, so 1 and 50 drew the same.
        for n in ('>7<', '>31<', '>45<', '>17<'):
            self.assertIn(n, html)
        self.assertIn('Critical 7 · High 31 · Medium 45 · Low 17', html)

        # Critical and High are the ones acted on: tinted when non-zero.
        self.assertIn('color-mix(in oklab, var(--sev-critical) 8%, var(--surface))', html)
        self.assertIn('color-mix(in oklab, var(--sev-high) 8%, var(--surface))', html)

        # An all-zero project draws four quiet zeroes and no tint.
        self.assertIn('var(--ink-4)', html)
        self.assertEqual(1, html.count('color-mix(in oklab, var(--sev-critical)'),
                         'only the non-zero call tints; the all-zero one must not')

    def test_grade_mark_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.grade_mark('A') }}
        {{ ui.grade_mark('B') }}
        {{ ui.grade_mark('C') }}
        {{ ui.grade_mark('D') }}
        {{ ui.grade_mark('F') }}
        """
        html = render_template_string(template)
        self.assertIn('grade-mark', html)
        self.assertIn('Grade A', html)
        self.assertIn('Grade B', html)
        self.assertIn('Grade C', html)
        self.assertIn('Grade D', html)
        self.assertIn('Grade F', html)
        self.assertIn('var(--ok)', html)
        self.assertIn('var(--sev-critical)', html)

    def test_page_head_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.page_head('Findings', meta='1,284 active across 34 projects', actions='<button class="btn btn-primary">Export</button>'|safe) }}
        """
        html = render_template_string(template)
        self.assertIn('page-head', html)
        self.assertIn('Findings', html)
        self.assertIn('1,284 active across 34 projects', html)
        self.assertIn('Export', html)

    def test_chip_and_segmented_macros(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.chip('Excludes false positives', tone='accent') }}
        {{ ui.chip('Trivy', tone='default') }}
        {{ ui.segmented([
            {'label': 'All findings', 'value': 'all', 'count': 1284, 'href': '/findings'},
            {'label': 'Triage queue', 'value': 'triage', 'count': 48, 'href': '/findings/triage'}
        ], active_val='all') }}
        """
        html = render_template_string(template)
        self.assertIn('chip', html)
        self.assertIn('chip-accent', html)
        self.assertIn('Excludes false positives', html)
        self.assertIn('Trivy', html)
        self.assertIn('segmented-control', html)
        self.assertIn('All findings', html)
        self.assertIn('1284', html)
        self.assertIn('Triage queue', html)
        self.assertIn('48', html)

    def test_sparkline_macro(self):
        template = """
        {% import 'partials/components.html' as ui %}
        {{ ui.sparkline([10, 15, 8, 22, 18, 25], w=60, h=15) }}
        {{ ui.sparkline([5], w=60, h=15) }}
        {{ ui.sparkline([], w=60, h=15) }}
        {{ ui.render_sparkline([1, 2, 3], width=80, height=20) }}
        """
        html = render_template_string(template)
        self.assertIn('sparkline', html)
        self.assertIn('polyline', html)
        self.assertIn('circle', html)
        self.assertIn('Collecting trend data...', html)


if __name__ == '__main__':
    unittest.main()


