"""CIGEN-03 part 3: the scanner and CI documentation pages, their directories, and the links from the wizard.

`services/ci_docs.py` (part 1, test_cigen_03_docs.py) builds the page data; this file tests what a reader gets: every
scanner and CI tool has a page, each example on a page is the generator's output byte for byte, the facts on a page
are the recipe's own, nobody's tenant data or token reaches a page every signed-in user may read, every link on the
pages resolves, the wizard links to the pages, and the Turkish text.
"""
import html
import os
import re
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from markupsafe import escape

from tests import pg_support  # noqa: F401

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import ci_docs, ci_generator as gen, ci_recipes, ci_targets, integration_service as svc
from tests.test_cigen_03_docs import direct
from tests.test_cigen_03_wizard import DASHBOARD, FULL_TOKEN, WizardCase

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_PRE = re.compile(r'<pre id="code-([a-z]+)-([a-z]+)" class="scan-terminal" lang="en" tabindex="0">(.*?)</pre>',
                         re.S)
BUILTIN = list(ci_recipes.RECIPES) + ['SARIF']


def slug(name):
    return ci_targets.slug(name)


def hrefs(page, prefix='/integration'):
    return sorted({html.unescape(h) for h in re.findall(r'href="([^"]+)"', page) if h.startswith(prefix)})


class DocCase(WizardCase):

    def doc(self, path, role='admin', status=200):
        response = self.client(role).get(path)
        self.assertEqual(response.status_code, status, path)
        return response.get_data(as_text=True)

    def examples_on(self, page):
        return {(target, mode): html.unescape(text) for target, mode, text in EXAMPLE_PRE.findall(page)}


class ScannerPagesTest(DocCase):

    def test_anonymous_is_sent_to_login_and_every_role_may_read_all_four_kinds_of_page(self):
        paths = ['/integration/scanners', '/integration/scanners/trivy-scan', '/integration/ci',
                 '/integration/ci/gitlab']
        for path in paths:
            response = self.client().get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertIn('login', response.headers['Location'])
            for role in self.users:
                with self.subTest(path=path, role=role):
                    self.assertEqual(self.client(role).get(path).status_code, 200)

    def test_every_recipe_and_sarif_has_a_page_whose_examples_are_the_generators_output_byte_for_byte(self):
        counted = 0
        for name in BUILTIN:
            recipe = ci_recipes.recipe_for(name)
            page = self.doc(f'/integration/scanners/{slug(name)}')
            found = self.examples_on(page)
            expected = {(t.key, m): direct(recipe, t, m, dashboard_url=DASHBOARD)
                        for t in ci_targets.REGISTRY for m in (ci_recipes.FULL, ci_recipes.UPLOAD)
                        if m in recipe.modes and m in t.modes}
            with self.subTest(scanner=name):
                self.assertEqual(sorted(found), sorted(expected))
                for key, want in expected.items():
                    self.assertEqual(found[key], want.text, key)
                    self.assertIn(html.escape(want.filename), page)
                self.assertIn('data-integration-doc="scanner"', page)
                self.assertIn(f'<h1 style="margin: 0; font-size: 24px; font-weight: 700; letter-spacing: -0.025em; '
                              f'color: var(--ink);">{escape(name)}</h1>', page)
            counted += len(expected)
        self.assertGreater(counted, 250)

    def test_the_page_is_found_by_name_slug_or_alias_and_an_unknown_one_is_404(self):
        self.assertIn('Trivy Scan', self.doc('/integration/scanners/Trivy%20Scan'))
        self.assertIn('Trivy Scan', self.doc('/integration/scanners/trivy-scan'))
        self.doc('/integration/scanners/no-such-scanner', status=404)
        self.doc('/integration/ci/circleci', status=404)
        self.doc('/integration/scanners/..%2Fci', status=404)

    def test_the_facts_on_the_trivy_page_are_the_recipes_own(self):
        recipe = ci_recipes.RECIPES['Trivy Scan']
        page = self.doc('/integration/scanners/trivy-scan')
        text = html.unescape(page)
        for fact in (recipe.image, recipe.command, recipe.report_file, recipe.report_format):
            self.assertIn(fact, text)
        for param in recipe.params:
            self.assertIn(param.variable, text)
            self.assertIn(param.default, text)
        for note in recipe.notes:
            self.assertIn(note, text)
        self.assertIn(str(ci_docs.SUMMARIES['Trivy Scan']), html.unescape(page))
        self.assertIn('Image pinned by digest', page)
        self.assertIn('Runs in CI', page)
        self.assertIn('Closes findings', page)
        self.assertIn('Any other code is a failure', page)
        self.assertIn('scan_scope', page)                                            # the scope sentence is Trivy's
        self.assertIn('An upload that closes without scan_scope is refused', page)
        self.assertIn(DASHBOARD, page)

    def test_what_it_closes_follows_the_catalogs_capability(self):
        closes = self.doc('/integration/scanners/semgrep')
        self.assertIn('A clean run is a valid report and closes everything in scope', closes)
        self.assertNotIn('scan_scope', closes)
        unless_empty = self.doc('/integration/scanners/gitleaks-scan')
        self.assertIn('an empty report closes nothing', unless_empty)
        never = self.doc('/integration/scanners/nuclei-scan')
        self.assertIn('never closes findings, whatever close_old_findings says', never)
        self.assertNotIn('preflight', never.split('id="what-it-closes"')[1].split('id="notes"')[0])
        sarif = self.doc('/integration/scanners/sarif')
        self.assertIn('cannot be preflighted', sarif)

    def test_an_upload_only_scanner_says_a_pipeline_does_not_run_it(self):
        page = self.doc('/integration/scanners/fortify-scan')
        self.assertIn('A pipeline does not run this scanner', page)
        self.assertIn('Upload only', page)
        self.assertNotIn('data-doc-command', page)
        self.assertNotIn('data-doc-image', page)
        self.assertEqual({mode for _target, mode in self.examples_on(page)}, {'upload'})

    def test_example_tabs_are_a_tablist_with_the_first_panel_open_and_only_that_one(self):
        page = self.doc('/integration/scanners/trivy-scan')
        self.assertIn('id="example-tabs" class="tab-bar" role="tablist"', page)
        keys = ['gitlab', 'github', 'azure', 'jenkins', 'bitbucket', 'shell', 'curl']
        for index, key in enumerate(keys):
            self.assertRegex(page, rf'id="tab-{key}"[^>]*aria-selected="{"true" if index == 0 else "false"}"'
                                   rf'[^>]*aria-controls="example-{key}"')
            self.assertRegex(page, rf'<div id="example-{key}" role="tabpanel" aria-labelledby="tab-{key}"'
                                   rf'[^>]*{"" if index == 0 else "hidden"}')
        self.assertNotRegex(page, r'<div id="example-gitlab"[^>]*hidden')
        for panel in re.findall(r'<div id="example-[a-z]+" role="tabpanel"[^>]*>', page):
            self.assertNotRegex(panel, r'class="[^"]*\bd-(flex|block|grid|inline)', panel)   # would beat `hidden`
        self.assertEqual(len(re.findall(r'role="tabpanel"[^>]*hidden', page)), 6)
        self.assertEqual(page.count('data-code-copy="code-'), len(self.examples_on(page)))
        self.assertNotIn('/integration/download', page)                               # examples are copied, not downloaded

    def test_no_token_and_no_tenant_data_on_any_documentation_page_even_for_an_admin(self):
        from services.api_token_service import generate_api_token
        generate_api_token(name='doc-token-contoso', scopes='import', created_by_email='x@example.com',
                           all_projects=False, project_ids=(), portfolio_ids=(self.contoso.id,))
        paths = ['/integration/scanners', '/integration/ci'] + [
            f'/integration/scanners/{slug(n)}' for n in ('Trivy Scan', 'ZAP Scan', 'SARIF')] + [
            f'/integration/ci/{k}' for k in ci_targets.keys()]
        for path in paths:
            body = self.doc(path)
            body = body[body.index('data-integration-doc'):body.index('</main>')]
            with self.subTest(path=path):
                self.assertNotRegex(body, FULL_TOKEN)
                self.assertNotIn('doc-token-contoso', body)
                for private in ('contoso', 'shop-web', 'anomaly-engine', 'engine-svc'):
                    self.assertNotIn(private, body)

    def test_the_page_reads_the_installation_only_where_it_says_so(self):
        page = self.doc('/integration/scanners/trivy-scan')
        self.assertIn(DASHBOARD, page)
        self.assertNotIn('data-dashboard-unset', page)
        self.app.config['DASHBOARD_URL'] = ''
        try:
            unset = self.doc('/integration/scanners/trivy-scan')
            self.app.config['DASHBOARD_URL'] = 'ftp://nope'
            unusable = self.doc('/integration/scanners/trivy-scan')
        finally:
            self.app.config['DASHBOARD_URL'] = DASHBOARD
        self.assertIn('data-dashboard-unset', unset)
        self.assertIn('http://localhost:5001', unset)
        self.assertIn('not usable', unusable)
        self.assertIn(ci_docs.PLACEHOLDER_URL, unusable)                              # examples stay writable

    def test_a_mirrored_image_reaches_the_page_and_its_examples_and_only_an_admin_gets_the_settings_link(self):
        mirror = {'Trivy Scan': 'mirror.example/aquasec/trivy:9.9.9', 'Upload (curl)': 'mirror.example/curl:1'}
        with mock.patch.object(ci_recipes, 'image_overrides', return_value=mirror):
            admin = self.doc('/integration/scanners/trivy-scan')
            po = self.doc('/integration/scanners/trivy-scan', 'po')
        self.assertIn('mirror.example/aquasec/trivy:9.9.9', admin)
        self.assertIn('mirror.example/curl:1', admin)
        self.assertNotIn('Image pinned by digest', admin)
        self.assertIn('data-doc-image', admin)
        self.assertIn('/config/settings/scans#section-CI-recipes', admin)
        self.assertNotIn('/config/settings/scans', po)
        self.assertIn('mirror.example/aquasec/trivy:9.9.9', self.examples_on(admin)[('gitlab', 'full')])

    def test_the_directory_lists_every_scanner_with_a_link_and_a_filter(self):
        page = self.doc('/integration/scanners')
        for name in BUILTIN:
            self.assertIn(f'href="/integration/scanners/{slug(name)}"', page)
        self.assertIn('id="scannerIndexFilter"', page)
        self.assertEqual(page.count('class="list-group-item scanner-index-row'), len(BUILTIN))
        self.assertIn('Dependencies and images', page)


class CiPagesTest(DocCase):

    def test_every_ci_tool_has_a_page_with_the_secret_the_variables_and_the_generators_example(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in ci_targets.REGISTRY:
            page = self.doc(f'/integration/ci/{target.key}')
            mode = ci_docs.example_modes(trivy, target)[0]
            want = direct(trivy, target, mode, dashboard_url=DASHBOARD)
            with self.subTest(target=target.key):
                self.assertEqual(self.examples_on(page), {(target.key, mode): want.text})
                self.assertIn(html.escape(want.filename), page)
                self.assertRegex(page, rf'data-doc-token-name>{re.escape(target.token_name)}</td>')
                text = html.unescape(page)
                self.assertIn(str(target.token_place), text)
                for secops, source in target.variables:
                    self.assertIn(source, text)
                for note in target.notes:
                    self.assertIn(str(note), text)
                self.assertIn(f'href="/integration?ci={target.key}"', page)
                for other in ci_targets.REGISTRY:
                    if other.key != target.key:
                        self.assertIn(f'href="/integration/ci/{other.key}"', page)
                for name in ('Trivy Scan', 'Semgrep', 'SARIF'):
                    self.assertIn(f'href="/integration/scanners/{slug(name)}"', page)

    def test_the_status_labels_and_the_branch_come_from_the_record(self):
        gitlab = self.doc('/integration/ci/gitlab')
        self.assertIn('Recommended', gitlab)
        self.assertIn('Both jobs run on your default branch only.', html.unescape(gitlab))
        self.assertIn('No Docker needed', gitlab)
        github = self.doc('/integration/ci/github')
        self.assertIn('Needs Docker on the runner', github)
        self.assertIn('It runs on pushes to main and on manual runs', html.unescape(github))
        self.assertIn('Not tried in a real CI yet', gitlab.split('Other CI tools')[1])
        curl = self.doc('/integration/ci/curl')
        self.assertIn('Upload only', curl)
        self.assertNotIn('default branch', html.unescape(curl).split('id="behaviour"')[1].split('id="example"')[0])

    def test_the_directory_has_a_card_per_ci_tool(self):
        page = self.doc('/integration/ci')
        for target in ci_targets.REGISTRY:
            self.assertIn(f'href="/integration/ci/{target.key}"', page)
        self.assertEqual(page.count('class="cig-choice h-100'), len(ci_targets.REGISTRY))


class MutatedCatalogTest(DocCase):
    """Pages for a scanner an admin added and a built-in an admin turned off. Own schema, restored after each test."""

    def test_an_admin_added_scanner_has_an_upload_only_page_and_is_listed(self):
        svc.catalog.create_entry(self.db.session, name='Acme Scanner', parser_key='Bandit Scan', category='sast')
        self.db.session.commit()
        page = self.doc('/integration/scanners/acme-scanner')
        self.assertIn('A scanner an administrator registered', page)
        self.assertEqual({m for _t, m in self.examples_on(page)}, {'upload'})
        self.assertIn('report.json', page)
        self.assertIn('href="/integration/scanners/acme-scanner"', self.doc('/integration/scanners'))
        self.assertIn('href="/integration/scanners/acme-scanner"', self.doc('/integration/scanners/trivy-scan'))

    def test_a_disabled_built_in_keeps_its_page_and_the_page_says_so(self):
        from models.native import NativeScanTool
        tool = self.db.session.query(NativeScanTool).filter_by(name='Trivy Scan').one()
        svc.catalog.set_enabled(self.db.session, tool, False)
        self.db.session.commit()
        self.addCleanup(lambda: (svc.catalog.set_enabled(self.db.session, self.db.session.get(NativeScanTool, tool.id),
                                                          True), self.db.session.commit()))
        page = self.doc('/integration/scanners/trivy-scan')
        self.assertIn('data-scanner-disabled', page)
        self.assertIn('Not accepted on this installation', page)
        self.assertGreater(len(self.examples_on(page)), 6)
        self.assertNotIn('data-scanner-disabled', self.doc('/integration/scanners/semgrep'))


class WizardLinksTest(DocCase):

    def test_the_wizard_links_to_the_pages_it_used_to_leave_out(self):
        step1 = self.page(ci='')
        for target in ci_targets.REGISTRY:
            self.assertIn(f'href="/integration/ci/{target.key}"', step1)
        self.assertIn('href="/integration/ci"', step1)
        step2 = self.page(ci='github')
        for name in BUILTIN:
            self.assertIn(f'href="/integration/scanners/{slug(name)}"', step2)
        self.assertIn('href="/integration/scanners"', step2)
        step2 = self.page(ci='github', scanner='Semgrep', step='2')
        self.assertIn('href="/integration/scanners/semgrep"', step2)
        step3 = self.page(ci='github', scanner='Semgrep')
        self.assertIn('href="/integration/scanners/semgrep"', step3)
        step4 = self.page(**self.ready(ci='azure'))
        self.assertIn('href="/integration/scanners/trivy-scan"', step4)
        self.assertIn('href="/integration/ci/azure"', step4)
        self.assertIn('href="/help/api/v3"', step4)

    def test_the_import_api_page_links_to_the_wizard(self):
        page = self.client('admin').get('/help/api/v3').get_data(as_text=True)
        self.assertIn('href="/integration"', page)

    def test_a_link_from_a_documentation_page_opens_the_wizard_at_the_right_step(self):
        scanner_first = self.page(scanner='Semgrep')
        self.assertIn('data-step="1"', scanner_first)
        self.assertIn('<input type="hidden" name="scanner" value="Semgrep">', scanner_first)   # carried through step 1
        step2 = self.page(ci='gitlab', scanner='Semgrep', step='2')
        self.assertRegex(step2, r'value="Semgrep"[^>]*checked')
        self.assertIn('data-step="2"', self.page(ci='jenkins'))
        scanner_page = self.doc('/integration/scanners/semgrep')
        self.assertIn('href="/integration?scanner=Semgrep"', scanner_page)
        self.assertIn('href="/integration?ci=github"', self.doc('/integration/ci/github'))

    def test_every_integration_link_on_these_pages_resolves(self):
        pages = ['/integration', '/integration?ci=gitlab', '/integration?ci=gitlab&scanner=Trivy%20Scan',
                 '/integration/scanners', '/integration/ci', '/integration/scanners/trivy-scan',
                 '/integration/scanners/sarif', '/integration/ci/gitlab', '/integration/ci/curl',
                 '/integration?' + '&'.join(f'{k}={v}' for k, v in self.ready().items())]
        links = set()
        for path in pages:
            links |= set(hrefs(self.doc(path)))
        links |= {'/help/api/v3'}
        self.assertGreater(len(links), 40)
        for link in sorted(links):
            parts = urlsplit(link)
            response = self.client('admin').get(parts.path + (f'?{parts.query}' if parts.query else ''))
            with self.subTest(link=link):
                self.assertEqual(response.status_code, 200)

    def test_the_documentation_templates_have_no_inline_script_and_every_icon_is_in_the_sprite(self):
        sprite = set(re.findall(r'<symbol id="([^"]+)"', (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()))
        used = set()
        for name in ('scanner.html', 'ci.html', 'scanner_index.html', 'ci_index.html'):
            path = ROOT / 'templates' / 'integration' / name
            text = path.read_text(encoding='utf-8')
            self.assertNotIn('<script', text, name)
            self.assertIsNone(re.search(r'\son[a-z]+\s*=', text), name)
            used |= set(re.findall(r"icon\('([a-z0-9-]+)'", text))
        self.assertEqual(sorted(used - sprite), [])
        for path in ('/integration/scanners/trivy-scan', '/integration/ci/gitlab', '/integration/scanners',
                     '/integration/ci'):
            body = self.doc(path)
            region = body[body.index('data-integration-doc'):body.index('</main>')]
            self.assertIsNone(re.search(r'\son[a-z]+\s*=\s*"', region), path)


class ClosingTextTest(unittest.TestCase):

    def choice(self, name):
        recipe = ci_recipes.recipe_for(name)
        return svc.ScannerChoice(recipe.scanner, slug(recipe.scanner), 'sca', recipe, True)

    def test_each_capability_has_its_paragraph_and_the_extras_follow_the_recipe(self):
        by_capability = {}
        for name in BUILTIN:
            scanner = self.choice(name)
            paragraphs = ci_docs.closing_text(scanner)
            by_capability.setdefault(scanner.closing, []).append(name)
            with self.subTest(name):
                self.assertTrue(all(str(p) for p in paragraphs))
                self.assertEqual(any('scan_scope' in str(p) for p in paragraphs),
                                 scanner.closing != 'never' and any(p.kind == 'scope' for p in scanner.recipe.params))
                self.assertEqual(len(paragraphs), 1 if scanner.closing == 'never' else
                                 1 + int(any(p.kind == 'scope' for p in scanner.recipe.params)) + 1)
        self.assertEqual(set(by_capability), {'closes', 'closes_unless_empty', 'never'})
        self.assertEqual(by_capability['closes_unless_empty'], ['Gitleaks Scan'])

    def test_no_paragraph_carries_a_value_or_markup(self):
        for name in BUILTIN:
            for paragraph in ci_docs.closing_text(self.choice(name)):
                self.assertNotIn('%(', str(paragraph))
                self.assertNotIn('<', str(paragraph))


class JsTest(unittest.TestCase):

    def test_the_tab_bar_script_is_shared_and_the_settings_page_uses_it(self):
        script = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        self.assertIn('function initTabBar(tablist, { onSelect } = {})', script)
        self.assertIn('window.initTabBar = initTabBar;', script)
        settings = script[script.index('function initSettingsTabs'):script.index('window.SecOps.initSettingsTabs')]
        self.assertIn('initTabBar(tablist, {', settings)
        self.assertNotIn("addEventListener('keydown'", settings.split('const bar = initTabBar')[1].split(
            'function refresh')[0].split("form.addEventListener('invalid'")[0])      # the keys are the bar's now
        self.assertIn("document.getElementById('example-tabs')", script)
        self.assertIn("initCardFilter({ input: 'scannerIndexFilter'", script)


class TurkishDocsTest(DocCase):

    def test_the_pages_speak_turkish_to_a_turkish_user_and_the_code_stays_english(self):
        from flask_babel import force_locale, gettext
        with force_locale('tr'):
            wanted = {key: str(gettext(key)) for key in (
                'Running it', 'What it closes', 'Examples', 'On this installation', 'Other scanners',
                'Get the pipeline for your project', 'Secrets and variables', 'How the code behaves',
                'Other CI tools', 'Scanners', 'CI tools', 'Image pinned by digest')}
        for key, text in wanted.items():
            self.assertNotEqual(key, text, key)
        page = self.doc('/integration/scanners/trivy-scan', 'tr')
        for key in ('Running it', 'What it closes', 'Examples', 'On this installation', 'Other scanners',
                    'Get the pipeline for your project', 'Image pinned by digest'):
            self.assertIn(wanted[key], page, key)
        self.assertNotIn('>What it closes<', page)
        with force_locale('tr'):
            self.assertIn(str(ci_docs.SUMMARIES['Trivy Scan']), html.unescape(page))        # the summary is translated
            self.assertIn(str(ci_docs.closing_text(svc.builtin_choice('Trivy Scan'))[0]), html.unescape(page))
        recipe = ci_recipes.RECIPES['Trivy Scan']
        want = direct(recipe, ci_targets.GITLAB, 'full', dashboard_url=DASHBOARD)
        self.assertEqual(self.examples_on(page)[('gitlab', 'full')], want.text)
        for note in recipe.notes:                                                           # recipe notes stay English
            self.assertIn(note, html.unescape(page))
        ci = self.doc('/integration/ci/github', 'tr')
        self.assertIn(wanted['Secrets and variables'], ci)
        self.assertIn(wanted['How the code behaves'], ci)
        self.assertIn(wanted['Other CI tools'], ci)
        self.assertEqual(self.examples_on(ci), {('github', 'full'): direct(
            ci_recipes.RECIPES['Trivy Scan'], ci_targets.GITHUB, 'full', dashboard_url=DASHBOARD).text})
        with force_locale('tr'):
            self.assertIn(str(ci_targets.GITHUB.notes[0]), html.unescape(ci))               # the CI behaviour is translated
        self.assertIn(wanted['Scanners'], self.doc('/integration/scanners', 'tr'))
        self.assertIn(wanted['CI tools'], self.doc('/integration/ci', 'tr'))

    def test_every_message_the_pages_added_to_the_catalogue_is_translated(self):
        from babel.messages.pofile import read_po
        with open(ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po', 'rb') as handle:
            catalog = read_po(handle, locale='tr')
        mine = ('templates/integration/scanner.html', 'templates/integration/ci.html',
                'templates/integration/scanner_index.html', 'templates/integration/ci_index.html',
                'templates/help/api_v3.html')
        found = 0
        for message in catalog:
            if not message.id:
                continue
            files = [loc for loc, _line in message.locations]
            if not any(f.startswith(mine) or (f == 'services/ci_docs.py' and 'closes' in str(message.id).lower())
                       for f in files):
                continue
            found += 1
            strings = message.string if isinstance(message.string, tuple) else (message.string,)
            with self.subTest(msgid=message.id):
                self.assertTrue(all(strings), 'no Turkish text')
                self.assertNotIn('fuzzy', message.flags)
        self.assertGreater(found, 40)


if __name__ == '__main__':
    unittest.main()
