"""CIGEN-03 part 1: the data behind the scanner and CI documentation pages.

The examples on a page are the generator's own output, made on every request, so the tests compare each one with a
direct call byte for byte; every recipe, SARIF, an admin-added scanner and every CI tool has a page; the installation's
facts are read once per page; nothing of the installation's own data (product names, tokens) reaches a page that every
signed-in user may read.
"""
import os
import unittest
from unittest import mock

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import ci_docs, ci_generator as gen, ci_recipes, ci_targets, integration_service as svc
from services.ci_generator import Identity

FACTS = {'dashboard_url': 'http://localhost:5001', 'site_name': 'Sabotix', 'overrides': {}}


def direct(recipe, target, mode, **facts):
    """What the generator writes for the documentation's identity and sample parameters."""
    facts = {**FACTS, **facts}
    return gen.generate(recipe, identity=Identity('my-product', 'my-product-api', 'main', recipe.scanner, 'api'),
                        target=target.key, mode=mode,
                        params={p.name: 'https://app.example.com' for p in recipe.params if p.default is None},
                        **facts)


class SummariesTest(unittest.TestCase):

    def test_there_is_one_summary_per_recipe_and_one_for_sarif(self):
        self.assertEqual(set(ci_docs.SUMMARIES), set(ci_recipes.RECIPES) | {'SARIF'})

    def test_a_summary_is_a_paragraph_that_cannot_carry_markup(self):
        for name, text in list(ci_docs.SUMMARIES.items()) + [('custom', ci_docs.CUSTOM_SUMMARY)]:
            with self.subTest(name):
                text = str(text)
                self.assertGreater(len(text), 60)
                self.assertTrue(text.endswith('.'))
                # A lazy string prints as markup: no `<`, `>` or `&` (docs/i18n.md, "Marking text in Python").
                self.assertFalse(set('<>&') & set(text), text)
                self.assertEqual(text, text.strip())

    def test_a_summary_does_not_promise_what_the_recipe_does_not_do(self):
        for name, recipe in ci_recipes.RECIPES.items():
            text = str(ci_docs.SUMMARIES[name])
            with self.subTest(name):
                if ci_recipes.FULL in recipe.modes:
                    self.assertRegex(text, r'The pipeline (runs|installs)')
                else:
                    self.assertRegex(text, r'only uploads|does not run|uploads the FPR')
                    self.assertNotRegex(text, r'The pipeline runs')
        self.assertRegex(str(ci_docs.SUMMARIES['SARIF']), 'only uploads')
        self.assertRegex(str(ci_docs.CUSTOM_SUMMARY), 'only uploads')

    def test_the_summary_of_a_scanner_choice_is_its_own_or_the_generic_one(self):
        builtin = svc.builtin_choice('Trivy Scan')
        self.assertIs(ci_docs.summary_for(builtin), ci_docs.SUMMARIES['Trivy Scan'])
        custom = svc.ScannerChoice('Acme', 'acme', 'other', ci_recipes.custom_recipe('Acme'), False)
        self.assertIs(ci_docs.summary_for(custom), ci_docs.CUSTOM_SUMMARY)
        # A built-in flag on a name with no summary falls back rather than failing.
        unknown = svc.ScannerChoice('Brand New', 'brand-new', 'other', ci_recipes.custom_recipe('Brand New'), True)
        self.assertIs(ci_docs.summary_for(unknown), ci_docs.CUSTOM_SUMMARY)


class DocsCase(unittest.TestCase):
    """A fresh schema and an app context per test."""

    def setUp(self):
        # The pages read the installation's own settings: keep the developer's shell out of the expected values.
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for key in ('CI_RECIPE_IMAGE_OVERRIDES', 'DASHBOARD_URL', 'SITE_NAME'):
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, DASHBOARD_URL=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        self.addCleanup(self._close)
        svc.catalog.ensure_defaults(db.session)
        db.session.commit()

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    def page(self, name):
        return ci_docs.scanner_page(name, self.db.session)

    def ci(self, key):
        return ci_docs.ci_page(key, self.db.session)


class ScannerPageTest(DocsCase):

    def test_every_recipe_and_sarif_has_a_page_with_an_example_for_each_target_and_mode(self):
        names = list(ci_recipes.RECIPES) + ['SARIF']
        for name in names:
            page = self.page(name)
            recipe = page.scanner.recipe
            with self.subTest(name):
                self.assertIsNotNone(page)
                self.assertTrue(page.enabled)
                self.assertEqual(page.scanner.name, name)
                expected = [(t.key, m) for t in ci_targets.REGISTRY for m in (ci_recipes.FULL, ci_recipes.UPLOAD)
                            if m in recipe.modes and m in t.modes]
                self.assertEqual([(e.target.key, e.mode) for e in page.examples], expected)
                self.assertGreaterEqual(len(expected), 6)
                self.assertIs(page.summary, ci_docs.SUMMARIES[name])

    def test_every_example_is_the_generators_output_byte_for_byte(self):
        count = 0
        for name in list(ci_recipes.RECIPES) + ['SARIF']:
            page = self.page(name)
            for example in page.examples:
                expected = direct(page.scanner.recipe, example.target, example.mode)
                with self.subTest(f'{name}/{example.target.key}/{example.mode}'):
                    self.assertEqual(example.text, expected.text)
                    self.assertEqual(example.filename, expected.filename)
                    self.assertEqual(example.filename, example.target.filename(page.scanner.recipe, example.mode))
                    self.assertEqual(example.warnings, tuple(expected.warnings))
                    self.assertEqual(example.lines, example.text.count('\n'))
                    self.assertTrue(example.text.endswith('\n'))
                count += 1
        self.assertGreater(count, 250)

    def test_an_upload_only_recipe_has_upload_examples_only_and_curl_always_does(self):
        upload_only = [n for n, r in ci_recipes.RECIPES.items() if ci_recipes.FULL not in r.modes]
        self.assertIn('Fortify Scan', upload_only)
        for name in upload_only + ['SARIF']:
            self.assertEqual({e.mode for e in self.page(name).examples}, {'upload'}, name)
        for name in ('Trivy Scan', 'Semgrep'):
            page = self.page(name)
            self.assertEqual({e.mode for e in page.examples if e.target.key == 'curl'}, {'upload'})
            self.assertEqual({e.mode for e in page.examples if e.target.key == 'gitlab'}, {'full', 'upload'})

    def test_a_scanner_that_needs_an_address_gets_a_neutral_one_in_its_examples(self):
        page = self.page('ZAP Scan')
        self.assertTrue(page.examples)
        for example in page.examples:
            # The curl command sends no scan target (the scan already ran); every other example names it.
            self.assertEqual('https://app.example.com' in example.text, example.target.key != 'curl',
                             f'{example.target.key}/{example.mode}')
        self.assertNotIn('app.example.com', self.page('Trivy Scan').examples[0].text)

    def test_the_examples_carry_the_neutral_names_and_nothing_of_the_installation(self):
        from models.native import NativeProduct, NativeProject
        product = NativeProduct(name='crown-jewels')
        self.db.session.add(product)
        self.db.session.flush()
        self.db.session.add(NativeProject(name='crown-jewels-vault', prod_type_id=product.id))
        self.db.session.commit()
        from services.api_token_service import generate_api_token
        _token, raw = generate_api_token('ci-vault', 'import', all_projects=True)
        for name in ('Trivy Scan', 'Gitleaks Scan', 'SARIF'):
            page = self.page(name)
            for example in page.examples:
                with self.subTest(f'{name}/{example.target.key}/{example.mode}'):
                    self.assertIn('my-product', example.text)
                    self.assertIn('my-product-api', example.text)
                    self.assertNotIn('crown-jewels', example.text)
                    self.assertNotIn('ci-vault', example.text)
                    self.assertNotIn(raw, example.text)
                    self.assertNotRegex(example.text, r'sec_live_[0-9a-f]')
                    self.assertNotIn('test-secret-token', example.text)

    def test_the_examples_are_made_on_every_request_and_follow_the_installation(self):
        def shown(url):
            with mock.patch('services.settings_service.get_dashboard_url', return_value=url):
                return self.page('Trivy Scan').examples[0].text
        first, second = shown('https://one.example.com'), shown('https://two.example.com')
        self.assertIn('https://one.example.com', first)
        self.assertIn('https://two.example.com', second)
        self.assertNotIn('one.example.com', second)

    def test_the_facts_of_the_installation_are_read_once_per_page(self):
        from services.branding_service import BrandingService
        with mock.patch.object(ci_recipes, 'image_overrides', wraps=ci_recipes.image_overrides) as overrides, \
                mock.patch.object(BrandingService, 'get_branding_context',
                                  wraps=BrandingService.get_branding_context) as branding, \
                mock.patch.object(svc, 'dashboard_status', wraps=svc.dashboard_status) as dashboard:
            page = self.page('Trivy Scan')
        self.assertGreater(len(page.examples), 6)
        self.assertEqual((overrides.call_count, branding.call_count, dashboard.call_count), (1, 1, 1))

    def test_the_site_name_and_the_mirrored_images_reach_the_examples(self):
        from services.branding_service import BrandingService
        mirror = {'Trivy Scan': 'mirror.example:5000/aquasec/trivy:0.74.0', 'Upload (curl)': 'mirror.example/curl:8'}
        with mock.patch.object(ci_recipes, 'image_overrides', return_value=mirror), \
                mock.patch.object(BrandingService, 'get_branding_context', return_value={'site_name': 'Acme SOC'}):
            page = self.page('Trivy Scan')
            other = self.page('Gitleaks Scan')
        trivy_mirror = 'mirror.example:5000/aquasec/trivy:0.74.0'
        self.assertEqual((page.image, page.ci_image, page.image_overridden), (trivy_mirror, trivy_mirror, True))
        self.assertEqual(page.facts.upload_image, 'mirror.example/curl:8')
        by_target = {(e.target.key, e.mode): e.text for e in page.examples}
        self.assertIn('mirror.example:5000/aquasec/trivy:0.74.0', by_target[('github', 'full')])
        self.assertIn('mirror.example/curl:8', by_target[('gitlab', 'full')])
        self.assertIn('Generated by the Acme SOC CI generator', by_target[('shell', 'full')])
        self.assertFalse(other.image_overridden)
        self.assertEqual(other.image, ci_recipes.RECIPES['Gitleaks Scan'].image)

    def test_the_pinned_image_and_the_grype_ci_image_are_what_the_recipe_says(self):
        trivy, grype = self.page('Trivy Scan'), self.page('Anchore Grype')
        self.assertEqual((trivy.image, trivy.ci_image, trivy.image_overridden),
                         (ci_recipes.RECIPES['Trivy Scan'].image,) * 2 + (False,))
        self.assertNotEqual(grype.image, grype.ci_image)
        self.assertEqual(grype.ci_image, ci_recipes.RECIPES['Anchore Grype'].ci_image)
        self.assertEqual((self.page('Fortify Scan').image, self.page('Fortify Scan').ci_image), ('', ''))

    def test_a_scanner_is_found_by_name_alias_or_slug_and_an_unknown_one_is_none(self):
        for value in ('Trivy Scan', 'trivy-scan', 'TRIVY SCAN'):
            self.assertEqual(self.page(value).scanner.name, 'Trivy Scan')
        self.assertEqual(self.page('Fortify').scanner.name, 'Fortify Scan')
        self.assertEqual(self.page('sarif').scanner.name, 'SARIF')
        for value in ('Nope', '', None, 'trivy-scan-2'):
            self.assertIsNone(self.page(value))

    def test_an_admin_added_scanner_has_an_upload_only_page_with_the_generic_summary(self):
        svc.catalog.create_entry(self.db.session, name='Acme Scanner', parser_key='Bandit Scan', category='sast')
        self.db.session.commit()
        page = self.page('acme-scanner')
        self.assertFalse(page.scanner.builtin)
        self.assertIs(page.summary, ci_docs.CUSTOM_SUMMARY)
        self.assertEqual({e.mode for e in page.examples}, {'upload'})
        self.assertEqual([e.target.key for e in page.examples], list(ci_targets.keys()))
        for example in page.examples:
            self.assertIn('report.json', example.text)
            self.assertIn('Acme Scanner', example.text)
        self.assertEqual(page.image, '')

    def test_a_disabled_built_in_keeps_its_page_and_says_it_is_disabled(self):
        svc.catalog.set_enabled(self.db.session, self._tool('Trivy Scan'), False)
        self.db.session.commit()
        page = self.page('Trivy Scan')
        self.assertFalse(page.enabled)
        self.assertEqual(page.scanner.name, 'Trivy Scan')
        self.assertGreater(len(page.examples), 6)
        self.assertTrue(self.page('Semgrep').enabled)

    def _tool(self, name):
        from models.native import NativeScanTool
        return self.db.session.query(NativeScanTool).filter_by(name=name).one()

    def test_the_page_lists_every_scanner_and_every_ci_tool_for_its_links(self):
        page = self.page('Trivy Scan')
        self.assertEqual({row.name for g in page.groups for row in g.rows}, set(ci_recipes.RECIPES) | {'SARIF'})
        self.assertIs(page.targets, ci_targets.REGISTRY)


class InstallationTest(DocsCase):

    def test_a_usable_configured_address_is_written(self):
        with mock.patch('services.settings_service.get_dashboard_url', return_value='https://secops.example.com'):
            facts = ci_docs.installation()
        self.assertEqual((facts.dashboard_url, facts.dashboard_configured, facts.dashboard_usable),
                         ('https://secops.example.com', True, True))
        self.assertEqual(facts.site_name, 'Sabotix')
        self.assertEqual(facts.overrides, {})
        self.assertEqual(facts.upload_image, ci_recipes.UPLOAD_IMAGE)

    def test_an_unset_address_is_the_localhost_fallback_and_says_so(self):
        def unset(settings=None, app=None, fallback='http://localhost:5001'):
            return fallback

        with mock.patch('services.settings_service.get_dashboard_url', side_effect=unset):
            facts = ci_docs.installation()
            page = self.page('Trivy Scan')
        self.assertEqual((facts.dashboard_url, facts.dashboard_configured, facts.dashboard_usable),
                         ('http://localhost:5001', False, True))
        self.assertIn('http://localhost:5001', page.examples[0].text)
        self.assertFalse(page.facts.dashboard_configured)

    def test_an_address_that_cannot_be_written_into_a_script_gives_placeholder_examples_and_a_flag(self):
        with mock.patch('services.settings_service.get_dashboard_url', return_value='https://x"; rm -rf /'):
            page = self.page('Trivy Scan')
            ci = self.ci('gitlab')
        for facts in (page.facts, ci.facts):
            self.assertEqual((facts.dashboard_url, facts.dashboard_configured, facts.dashboard_usable),
                             (ci_docs.PLACEHOLDER_URL, True, False))
        for example in page.examples + [ci.example]:
            self.assertIn(ci_docs.PLACEHOLDER_URL, example.text)
            self.assertNotIn('rm -rf', example.text)

    def test_example_identity_and_parameters(self):
        ident = ci_docs.example_identity('Semgrep')
        self.assertEqual(ident, Identity('my-product', 'my-product-api', 'main', 'Semgrep', 'api'))
        self.assertEqual(ci_docs.sample_params(ci_recipes.RECIPES['ZAP Scan']), {'url': 'https://app.example.com'})
        self.assertEqual(ci_docs.sample_params(ci_recipes.RECIPES['Trivy Scan']), {})
        self.assertEqual(ci_docs.sample_params(ci_recipes.RECIPES['Nuclei Scan']), {'url': 'https://app.example.com'})


class CiPageTest(DocsCase):

    def test_every_ci_tool_has_a_page_whose_example_is_the_generators_trivy_output(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in ci_targets.REGISTRY:
            page = self.ci(target.key)
            with self.subTest(target.key):
                self.assertIs(page.target, target)
                mode = 'upload' if target.key == 'curl' else 'full'
                self.assertEqual((page.example.target.key, page.example.mode), (target.key, mode))
                self.assertEqual(page.example.text, direct(trivy, target, mode).text)
                self.assertEqual(page.example.filename, target.filename(trivy, mode))
                self.assertEqual([t.key for t in page.others], [k for k in ci_targets.keys() if k != target.key])
                self.assertEqual({row.name for g in page.groups for row in g.rows},
                                 set(ci_recipes.RECIPES) | {'SARIF'})

    def test_a_ci_page_is_found_by_key_or_record_and_an_unknown_one_is_none(self):
        self.assertIs(self.ci(ci_targets.GITHUB).target, ci_targets.GITHUB)
        self.assertIs(self.ci('GitHub').target, ci_targets.GITHUB)
        for value in ('circleci', '', None):
            self.assertIsNone(self.ci(value))

    def test_the_facts_are_read_once_per_page(self):
        with mock.patch.object(ci_recipes, 'image_overrides', wraps=ci_recipes.image_overrides) as overrides:
            self.ci('azure')
        self.assertEqual(overrides.call_count, 1)

    def test_no_ci_page_example_carries_a_token(self):
        for target in ci_targets.REGISTRY:
            text = self.ci(target.key).example.text
            self.assertNotRegex(text, r'sec_live_[0-9a-f]')
            self.assertIn('SECOPS_API_TOKEN', text)


class ReferencesTest(unittest.TestCase):
    """The pages link scanners and CI tools by slug, and file names are built from the same slug."""

    def test_the_slugs_of_the_builtin_scanners_are_unique_and_url_safe(self):
        slugs = [ci_targets.slug(name) for name in list(ci_recipes.RECIPES) + ['SARIF']]
        self.assertEqual(len(slugs), len(set(slugs)))
        for slug in slugs:
            self.assertRegex(slug, r'^[a-z0-9]+(-[a-z0-9]+)*$')
        self.assertEqual(ci_targets.slug('NPM Audit v7+ Scan'), 'npm-audit-v7-scan')

    def test_no_documentation_text_names_a_version_two_api(self):
        """Board principle 7: v2 appears nowhere in the documentation."""
        texts = [str(t) for t in ci_docs.SUMMARIES.values()] + [str(ci_docs.CUSTOM_SUMMARY)]
        for target in ci_targets.REGISTRY:
            texts += [str(target.description), str(target.file_hint), str(target.token_place),
                      str(target.variable_place), *[str(n) for n in target.notes]]
        for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE]:
            for target in ci_targets.REGISTRY:
                for mode in recipe.modes:
                    if mode in target.modes:
                        texts.append(direct(recipe, target, mode).text)
        for text in texts:
            self.assertNotRegex(text, r'api/v2|API v2|/v2/')
