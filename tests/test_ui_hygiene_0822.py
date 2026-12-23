"""UI hygiene batch (0.8.22): no CSS upper-casing over translated labels, a danger tone for `ui.status_band`, the project
page's header (breadcrumb width, a "More" menu) and the sidebar user card.

- `text-uppercase` over a translated label turns Turkish `i` into `I` (UX-4 fixed the settings page). The templates below
  and the macros of `partials/components.html` use the small-label style without the transform. Labels that are codes
  or acronyms may keep it; none of the listed files has one.
- `ui.status_band(tone='danger')` renders with the danger tokens and is announced as an alert; the repository review's
  error summary is that band and keeps `data-error-summary` and its `#discovery-row-N` anchors.
- The project header's secondary actions sit in a "More" dropdown with the conditions they had as buttons; the project
  name carries its full name in `title`.
- The sidebar user card puts the four icon buttons on their own row below the name and role.

The scan opens named files only (no tree walk), so it is not in tests/guard_set.txt.
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests import test_action_visibility_detail as visibility
from tests import test_ux_1_discovery as ux1

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: The templates whose labels lost `text-uppercase` in this batch.
TEMPLATES = (
    ('config', '_access_grant_user_form.html'),
    ('config', '_access_management.html'),
    ('config', '_access_tables.html'),
    ('config', '_access_team_form.html'),
    ('config', 'job_health.html'),
    ('config', 'no_fix_auto_ra_dashboard.html'),
    ('config', 'parser_form.html'),
    ('project.html',),
    ('partials', 'hint_card.html'),
    ('partials', 'components.html'),
    ('whats_new.html',),
    ('partials', 'whats_new_modal.html'),
    ('partials', 'whats_new_list.html'),
)


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as handle:
        return handle.read()


class TestNoUppercaseOverTranslatedLabels(unittest.TestCase):

    def test_none_of_the_listed_templates_uses_the_uppercase_transform(self):
        for parts in TEMPLATES:
            source = _read('templates', *parts)
            with self.subTest(template=parts[-1]):
                self.assertNotIn('text-uppercase', source)
                self.assertNotIn('text-transform', source)

    def test_the_two_headings_styles_lost_their_letter_spacing(self):
        css = _read('static', 'css', 'components.css')
        for selector in ('.whats-new-heading', '.hint-card-kind'):
            with self.subTest(selector=selector):
                rule = re.search(re.escape(selector) + r'\s*\{[^}]*\}', css)
                self.assertTrue(rule is None or 'letter-spacing' not in rule.group(0))

    def test_form_labels_keep_the_small_label_style(self):
        source = _read('templates', 'config', 'parser_form.html')
        self.assertIn('<label class="form-label fw-semibold small">{{ _(\'Parser Name\') }}</label>', source)


class _AppCase(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()


class TestStatusBandDangerTone(_AppCase):

    def render(self, source):
        from flask import render_template_string
        with self.app.test_request_context('/'):
            return render_template_string("{% import 'partials/components.html' as ui %}" + source)

    def test_danger_tone_renders_with_its_class_alert_role_and_hook(self):
        html = self.render("{{ ui.status_band('Broken <b>', tone='danger', kind='k', attrs='data-error-summary') }}")
        self.assertIn('status-band status-band-danger no-print', html)
        self.assertIn('role="alert"', html)
        self.assertIn('data-status-band="k" data-error-summary', html)
        self.assertIn('Broken &lt;b&gt;', html)

    def test_warning_and_info_are_unchanged(self):
        html = self.render("{{ ui.status_band('w') }}{{ ui.status_band('i', tone='info') }}{{ ui.status_band('x', tone='nope') }}")
        self.assertEqual(html.count('status-band-warning'), 2)       # an unknown tone is a warning, as before
        self.assertEqual(html.count('status-band-info'), 1)
        self.assertEqual(html.count('role="status"'), 3)
        self.assertNotIn('data-error-summary', html)

    def test_danger_css_uses_tokens_only(self):
        css = _read('static', 'css', 'components.css')
        rules = ''.join(re.findall(r'\.status-band-danger[^{]*\{[^}]*\}', css))
        self.assertIn('var(--danger)', rules)
        self.assertIsNone(re.search(r'#[0-9a-fA-F]{3,8}\b|rgba?\(', rules))


class TestDiscoveryReviewSummary(unittest.TestCase):
    setUp = ux1.Ux1DiscoveryTestCase.setUp
    tearDown = ux1.Ux1DiscoveryTestCase.tearDown
    gitlab = ux1.Ux1DiscoveryTestCase.gitlab
    form = ux1.Ux1DiscoveryTestCase.form

    def test_the_summary_is_a_danger_status_band_with_its_anchors(self):
        self.gitlab(ux1.detail(10, "devsecops/good"), ux1.detail(11, "devsecops/bad"))
        resp = self.client.post("/config/discover-projects", data=self.form([10, 11], **{"project_11": ""}))
        self.assertEqual(resp.status_code, 400)
        html = resp.data.decode()
        self.assertRegex(html, r'<div class="status-band status-band-danger no-print" role="alert" '
                               r'data-status-band="discovery-errors" data-error-summary>')
        self.assertIn("1 repository needs a change before the import can run:", html)
        self.assertIn('href="#discovery-row-2"', html)
        self.assertIn('data-error-link', html)
        self.assertIn('id="discovery-row-2"', html)
        self.assertNotIn('href="#discovery-row-1"', html)


class TestProjectHeader(unittest.TestCase):
    setUp = visibility.TestActionVisibilityDetail.setUp
    tearDown = visibility.TestActionVisibilityDetail.tearDown
    _login = visibility.TestActionVisibilityDetail._login

    def page(self, user, fortify=False):
        self._login(user)
        with mock.patch('routes.projects._show_fortify_filter', return_value=fortify):
            res = self.client.get(f"/project/{self.proj_standard.id}")
        self.assertEqual(res.status_code, 200)
        return res.data.decode('utf-8')

    @staticmethod
    def menu(html):
        marker = 'data-project-more-actions'
        assert marker in html
        return html.split(marker, 1)[1].split('</ul>', 1)[0]

    def test_the_more_menu_holds_the_secondary_actions(self):
        html = self.page(self.admin, fortify=True)
        menu = self.menu(html)
        for target in ('#projectDeveloperGuideModal', '#exportJsonModal', '#fortifyFilterModal'):
            self.assertIn(f'data-bs-target="{target}"', menu)
        self.assertIn('Suppressions XML', menu)
        self.assertIn('dropdown-toggle', html.split('data-project-more-actions', 1)[1][:600])
        self.assertIn('aria-haspopup="true"', html)

    def test_the_fortify_item_follows_its_condition(self):
        self.assertNotIn('data-bs-target="#fortifyFilterModal"', self.menu(self.page(self.admin, fortify=False)))
        self.assertIn('data-bs-target="#fortifyFilterModal"', self.menu(self.page(self.admin, fortify=True)))

    def test_primary_actions_stay_out_of_the_menu_and_follow_their_permissions(self):
        admin_html = self.page(self.admin)
        menu = self.menu(admin_html)
        for primary in ('projectAccessModal', 'productSettingsModal', 'Create Manual Finding'):
            self.assertNotIn(primary, menu)
            self.assertIn(primary, admin_html)
        viewer_html = self.page(self.viewer)
        for primary in ('data-bs-target="#projectAccessModal"', 'data-bs-target="#productSettingsModal"', 'New finding'):
            self.assertNotIn(primary, viewer_html)
        self.assertIn('data-bs-target="#exportJsonModal"', self.menu(viewer_html))

    def test_the_breadcrumb_takes_the_width_and_carries_the_full_name(self):
        html = self.page(self.admin)
        self.assertIn('class="project-head-crumb"', html)
        self.assertIn('title="core-banking" data-project-crumb>core-banking</li>', html)
        self.assertIn('class="project-head-actions"', html)
        css = _read('static', 'css', 'components.css')
        self.assertRegex(css, r'\.project-head-crumb\s*\{[^}]*min-width:\s*0')
        self.assertRegex(css, r'\.project-head-actions\s*\{[^}]*justify-content:\s*flex-end')


class TestSidebarUserCard(unittest.TestCase):
    setUp = visibility.TestActionVisibilityDetail.setUp
    tearDown = visibility.TestActionVisibilityDetail.tearDown
    _login = visibility.TestActionVisibilityDetail._login

    def test_the_icon_buttons_sit_on_their_own_row_under_the_name(self):
        self._login(self.admin)
        html = self.client.get(f"/project/{self.proj_standard.id}").data.decode('utf-8')
        card = html.split('data-sidebar-user', 1)[1].split('</aside>', 1)[0]
        identity, actions = card.split('data-sidebar-user-actions', 1)
        # the identity link: the name block can shrink, and the full name is in its title
        self.assertIn('class="sidebar-user-id text-decoration-none" title="Admin User"', identity)
        self.assertIn('class="sidebar-user-name"', identity)
        self.assertIn('Admin User', identity)
        for label in ('aria-label="Language"', 'aria-label="Profile"', 'href="/whats-new"', 'title="Logout"'):
            self.assertIn(label, actions)
            self.assertNotIn(label, identity)
        self.assertNotIn('dropdown-menu-end', actions)       # the globe is now the row's first button

    def test_the_card_css(self):
        css = _read('static', 'css', 'shell.css')
        self.assertRegex(css, r'\.sidebar-user-name\s*\{[^}]*min-width:\s*0')
        self.assertRegex(css, r'\.sidebar-user\s*\{[^}]*flex-direction:\s*column')


if __name__ == '__main__':
    unittest.main()
