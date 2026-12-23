"""UX-5 (audit 2026-10-22, D7 D8 M8 M9 A6 A7 A8): the remaining one-page findings.

The first class reads the templates and the stylesheet as text (no app, no database): no inline styles on the pages
this batch cleaned, one shared scanner Edit window, the shared modal on the Teams pages, every new class defined.
The second class renders the pages with an admin and checks what a person sees: the reason a legacy connection cannot
be converted, the switch link on the no-fix page, the legacy band on the mappings page, the scanner Edit button's
data attributes, the Teams list's "Add members", and the discovery review's status bands.
"""
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / 'templates'


def read(name):
    return (TEMPLATES / name).read_text(encoding='utf-8')


#: the pages whose inline styles this batch replaced by classes.
CLEANED = ('config/parsers.html', 'config.html', 'teams/list.html', 'teams/detail.html')


class Ux5SourceTest(unittest.TestCase):

    def test_the_cleaned_pages_have_no_inline_style(self):
        for name in CLEANED:
            with self.subTest(name):
                self.assertIsNone(re.search(r'\sstyle="', read(name)), 'an inline style is back')

    def test_the_parsers_page_has_one_edit_window_and_no_inline_script(self):
        src = read('config/parsers.html')
        self.assertEqual(src.count("ui.modal('scannerEditModal'"), 1)
        self.assertNotIn('scannerEditModal-', src, 'a per-scanner Edit window is back')
        self.assertNotIn('{% for entry in scanners %}\n  <div class="modal', src)
        self.assertNotIn('<script>', src)
        self.assertIn("asset_url('js/parsers_page.js')", src)
        js = (ROOT / 'static' / 'js' / 'parsers_page.js').read_text(encoding='utf-8')
        self.assertIn('addEventListener', js)
        self.assertIn("initEditModal('scannerEditModal'", js)

    def test_the_parsers_actions_and_their_permission_checks_are_still_there(self):
        src = read('config/parsers.html')
        for needle in ("url_for('config.create_scanner')", "url_for('config.update_scanner'",
                       "url_for('config.set_scanner_enabled'", "url_for('config.delete_parser'",
                       "url_for('config.parser_builder'", "url_for('config.parser_revisions'",
                       "url_for('config.edit_parser'", "url_for('config.test_parser'",
                       'can_edit_scanners', "current_user.role in ('admin', 'sec_admin')"):
            with self.subTest(needle):
                self.assertIn(needle, src)

    def test_the_teams_pages_use_the_shared_modal(self):
        for name, ids in (('teams/list.html', ('createTeamModal',)),
                          ('teams/detail.html', ('addMemberModal', 'addProductModal', 'addProductTypeModal'))):
            src = read(name)
            for modal_id in ids:
                with self.subTest(name=name, modal=modal_id):
                    self.assertIn("ui.modal('%s'" % modal_id, src)
            self.assertNotIn('<div class="modal fade"', src, 'a hand-built modal is back')

    def test_the_discovery_lines_are_status_bands_and_the_footer_is_plain_language(self):
        review = read('config/discover_projects_review.html')
        for attr in ('data-role-line', 'data-row-error', 'data-row-warning'):
            self.assertIn("attrs='%s'" % attr, review)
        self.assertNotIn('color: var(--warning)', review)
        self.assertNotIn('color: var(--sev-critical)', review)
        listing = read('config/discover_projects.html')
        self.assertNotIn('Listed with GET', listing)
        self.assertNotIn('following nextPageStart', listing)
        self.assertIn('title="GET /rest/api/latest/repos"', listing)

    def test_every_class_the_batch_introduced_is_defined(self):
        css = (ROOT / 'static' / 'css' / 'components.css').read_text(encoding='utf-8')
        used = set()
        for name in CLEANED:
            for value in re.findall(r'class="([^"]*)"', read(name)):
                used.update(value.split())
        introduced = {c for c in used if re.fullmatch(
            r'fs-\d+(-\d)?|border-line(-2)?|rounded-token-lg|min-h-44|min-w-60|w-80|w-35p|cursor-pointer|text-sev-high|'
            r'scroll-\d+|panel-title|btn-xs-\d+|btn-head-\d+|icon-tile|avatar-28', c)}
        self.assertGreater(len(introduced), 10)
        for cls in sorted(introduced):
            with self.subTest(cls):
                self.assertRegex(css, r'(?m)^\.%s\s*[{,]' % re.escape(cls))


class Ux5RenderTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.app.config['GITLAB_SERVICE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, User
        self.db = db
        self.admin = User(id='ux5-admin', name='Ux5 Admin', email='ux5-admin@test.com')
        self.admin.role, self.admin.locale = 'admin', 'en'
        db.session.add(self.admin)
        db.session.commit()
        self.sec = User(id='ux5-sec', name='Ux5 Sec', email='ux5-sec@test.com')
        self.sec.role, self.sec.locale = 'sec_admin', 'en'
        db.session.add(self.sec)
        db.session.commit()
        self.login(self.admin)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def page(self, url):
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200, url)
        return resp.get_data(as_text=True)

    # --- A7 ------------------------------------------------------------------------------------------------

    def test_a7_a_legacy_connection_that_cannot_be_converted_says_why_in_the_row(self):
        self.app.config['SETTINGS_SERVICE'].set('AZURE_DEVOPS_TOKEN', 'ado-UX5-token', is_secret=True)
        html = self.page('/config/integrations/')
        row = html.split('data-connection-row="legacy:azure_devops"', 1)[1].split('</tr>', 1)[0]
        self.assertIn('disabled aria-disabled="true"', row)
        reason = re.search(r'<div[^>]*data-convert-unavailable="no-organization"[^>]*>(.*?)</div>', row, re.S)
        self.assertIsNotNone(reason, row)
        self.assertIn('No organization is known', reason.group(1))
        self.assertIn('aria-describedby="convert-why-', row)
        self.assertNotIn('title="No organization is known', row, 'the reason is no longer only a tooltip')
        self.assertNotIn('ado-UX5-token', html)

    # --- A8 ------------------------------------------------------------------------------------------------

    def test_a8_with_the_switch_off_the_sweep_button_is_a_link_to_the_switch(self):
        self.app.config['SETTINGS_SERVICE'].set('NO_FIX_AUTO_RA_ENABLED', 'false')
        html = self.page('/config/no-fix-auto-ra')
        self.assertIn('data-sweep-unavailable', html)
        self.assertIn('data-status-band="no-fix-off"', html)
        self.assertIn('registry-threat-intel-no-fix', html)
        self.assertNotIn('/config/no-fix-auto-ra/trigger-sweep', html)
        self.assertNotRegex(html, r'<button[^>]*\bdisabled\b[^>]*>\s*(?:<[^>]+>\s*)*Run sweep now')

    def test_a8_with_the_switch_on_the_sweep_form_is_there_and_the_band_is_not(self):
        self.app.config['SETTINGS_SERVICE'].set('NO_FIX_AUTO_RA_ENABLED', 'true')
        html = self.page('/config/no-fix-auto-ra')
        self.assertIn('/config/no-fix-auto-ra/trigger-sweep', html)
        self.assertNotIn('data-sweep-unavailable', html)
        self.assertNotIn('data-status-band="no-fix-off"', html)

    def test_a8_the_header_actions_sit_in_the_shared_page_head_row_and_do_not_wrap_their_labels(self):
        for enabled in ('true', 'false'):
            with self.subTest(enabled=enabled):
                self.app.config['SETTINGS_SERVICE'].set('NO_FIX_AUTO_RA_ENABLED', enabled)
                html = self.page('/config/no-fix-auto-ra')
                self.assertEqual(html.count('class="page-head '), 1)
                head = html.split('class="page-head ', 1)[1].split('data-no-fix-feed-note', 1)[0]
                row = re.search(r'<div class="page-head-actions[^"]*flex-wrap[^"]*">(.*?)</div>', head, re.S)
                self.assertIsNotNone(row, 'the actions row is the page head macro\'s own, with flex-wrap')
                actions = row.group(1)
                # the buttons sit straight in the macro's row (no second flex row of our own), and the status badge
                # is on the description line, not among them
                self.assertTrue(actions.lstrip().startswith('<a '), actions[:80])
                self.assertNotIn('d-flex align-items-center gap-2', actions)
                self.assertNotIn('class="badge', actions)
                self.assertEqual(actions.count('class="btn '), 3)
                sub = head.split('data-no-fix-status', 1)[1].split('page-head-actions', 1)[0]
                self.assertIn('Feature enabled' if enabled == 'true' else 'Feature disabled', sub)
                self.assertIn('Dependency findings whose risk', sub)
                label = 'Run sweep now' if enabled == 'true' else 'Turn it on to run a sweep'
                control = re.search(r'<(?:button|a)[^>]*class="([^"]*)"[^>]*>\s*(?:<svg.*?</svg>\s*)?' + re.escape(label),
                                    head, re.S)
                self.assertIsNotNone(control, label)
                self.assertIn('text-nowrap', control.group(1))
                self.assertNotIn('Run Sweep Now', html)

    # --- M9 ------------------------------------------------------------------------------------------------

    def test_m9_the_mappings_page_says_it_is_superseded_and_gives_the_reason_as_text(self):
        from models.dashboard import ProjectMapping
        self.db.session.add(ProjectMapping(product_name='ux5-gone-project', gitlab_path='grp/gone'))
        self.db.session.commit()
        html = self.page('/config')
        band = re.search(r'<div class="status-band[^>]*data-status-band="intg05-mappings".*?</div>\s*</div>', html, re.S)
        self.assertIsNotNone(band)
        self.assertIn('superseded by issue tracker bindings', band.group(0))
        self.assertIn('/config/integrations', band.group(0))
        self.assertIn('data-mapping-convert="no_project"', html)
        self.assertRegex(html, r'<span class="small text-muted" id="convert-why-\d+" data-convert-reason>\s*No project has this name any more\.')
        self.assertIn('aria-describedby="convert-why-', html)

    # --- M8 ------------------------------------------------------------------------------------------------

    def test_m8_the_catalog_renders_one_edit_window_and_one_button_per_scanner(self):
        from models.native import NativeScanTool
        html = self.page('/config/parsers')
        self.assertEqual(html.count('id="scannerEditModal"'), 1)
        self.assertEqual(html.count('id="scannerNewModal"'), 1)
        self.assertNotIn('id="scannerEditModal-', html)
        buttons = re.findall(r'<button[^>]*data-bs-target="#scannerEditModal"[^>]*>', html)
        self.assertEqual(len(buttons), self.db.session.query(NativeScanTool).count())
        self.assertGreater(len(buttons), 20)
        trivy = [b for b in buttons if 'data-scanner-name="Trivy Scan"' in b]
        self.assertEqual(len(trivy), 1)
        self.assertIn('data-scanner-locked="1"', trivy[0])
        self.assertIn('data-scanner-parser="builtin:', trivy[0])
        self.assertRegex(trivy[0], r'data-scanner-url="/config/parsers/scanners/\d+"')
        # The shared form: no scanner's value is in it, the locked fallback is off until the script turns it on.
        form = re.search(r'<form id="scannerEditForm".*?</form>', html, re.S).group(0)
        self.assertIn('data-scanner-locked-parser', form)
        self.assertRegex(form, r'<input type="hidden" name="parser" value="" disabled data-scanner-locked-parser>')
        self.assertIn('data-scanner-locked-note', form)
        self.assertIn('data-title-template="Edit scanner: __NAME__"', form)
        self.assertIn('js/parsers_page.js', html)

    def test_m8_a_sec_admin_still_sees_the_edit_window_and_the_create_link(self):
        self.login(self.sec)
        html = self.page('/config/parsers')
        self.assertIn('id="scannerEditModal"', html)
        self.assertIn('Create Custom Parser', html)

    # --- A6 ------------------------------------------------------------------------------------------------

    def make_team(self, name, members=0):
        from models import NativeTeam
        from models.native import NativeTeamMember
        team = NativeTeam(name=name, created_by=self.admin.id)
        self.db.session.add(team)
        self.db.session.flush()
        if members:
            self.db.session.add(NativeTeamMember(team_id=team.id, user_id=self.admin.id, role='owner'))
        self.db.session.commit()
        return team

    def test_a6_the_team_list_points_an_empty_team_to_add_members(self):
        empty = self.make_team('ux5-empty')
        full = self.make_team('ux5-full', members=1)
        html = self.page('/teams')
        self.assertIn('id="createTeamModal"', html)
        self.assertIn('form="createTeamForm"', html)
        self.assertRegex(html, r"data-create-team-next>You add the members on the team(?:'|&#39;)s page once it exists\.")
        rows = {m.group(1): m.group(0) for m in re.finditer(
            r'<tr>\s*<td class="ps-3">.*?href="/teams/(\d+)".*?</tr>', html, re.S)}
        self.assertIn('Add members', rows[str(empty.id)])
        self.assertNotIn('Add members', rows[str(full.id)])
        self.assertIn('Manage', rows[str(full.id)])

    def test_a6_the_team_page_keeps_its_three_forms_and_the_picker_ids(self):
        team = self.make_team('ux5-team', members=1)
        # SELECTOR-STD-01 P6: with nothing to grant the modals show their empty state, not the picker; give it one of each.
        from models.native import NativeProduct, NativeProject
        product = NativeProduct(name='ux5-product')
        self.db.session.add(product)
        self.db.session.flush()
        self.db.session.add(NativeProject(name='ux5-project', prod_type_id=product.id))
        self.db.session.commit()
        html = self.page(f'/teams/{team.id}')
        for form_id in ('teamMemberForm',):
            self.assertIn('id="%s"' % form_id, html)
        self.assertIn('form="teamMemberForm"', html)
        for modal_id in ('addMemberModal', 'addProductModal', 'addProductTypeModal'):
            self.assertEqual(html.count('id="%s"' % modal_id), 1, modal_id)
        for picker_id in ('teamMemberFilterInput', 'selectedTeamMemberChips', 'selectedTeamMemberCount',
                          'teamMemberListGroup', 'teamMemberSelectError', 'productSelect', 'productTypeSelect'):
            self.assertIn('id="%s"' % picker_id, html, picker_id)

    # --- D7 ------------------------------------------------------------------------------------------------

    def test_d7_a_failing_discovery_row_is_a_danger_status_band(self):
        from tests.test_ux_1_discovery import FakeGitLab, detail
        self.app.config['GITLAB_SERVICE'] = FakeGitLab([detail(10, 'devsecops/good'), detail(11, 'devsecops/bad')])
        from services import scm_discovery_service as discovery
        data = {'step': 'import', 'project_ids': ['10', '11']}
        for row in discovery.plan_rows(self.db.session, [self.app.config['GITLAB_SERVICE'].projects[i] for i in (10, 11)]):
            gid = row.gitlab_id
            data.update({f'portfolio_{gid}': row.portfolio_choice, f'portfolio_name_{gid}': row.portfolio_name,
                         f'project_{gid}': row.project_name, f'environment_{gid}': row.environment_name,
                         f'update_scm_{gid}': '1'})
        self.db.session.rollback()
        data['project_11'] = ''
        with mock.patch('utils.auth.get_gitlab_token', return_value='glpat-test'):
            resp = self.client.post('/config/discover-projects', data=data)
        self.assertEqual(resp.status_code, 400)
        html = resp.get_data(as_text=True)
        line = re.search(r'<div class="status-band status-band-danger[^>]*data-status-band="row-error"[^>]*data-row-error[^>]*>', html)
        self.assertIsNotNone(line, 'the row error is not a status band')
        self.assertNotIn('style="color: var(--sev-critical)', html)


if __name__ == '__main__':
    unittest.main()
