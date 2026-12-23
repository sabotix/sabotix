"""CIGEN-03 part 1: the CI target registry and the integration wizard's service layer.

What this file holds, and what each test is for:

* `CiTarget` records are bound to the generator: every fact they state about generated text (file name, variables,
  Docker, branch, job layout, modes) is compared with `ci_generator.generate()` for every recipe, so a generator change
  that makes one untrue fails here instead of leaving a page wrong (K6).
* `validate_selection()` accepts exactly what `generate()` accepts (K7: the second copy of the rules cannot drift).
* The service functions the pages will call: scanners, identity defaults, who sees which Products, streams, the tokens
  that cover a project, and making the pipeline's token (K1 b), and `build()`, the wizard's whole answer.

The registry and parity tests need no database; the rest run against the test PostgreSQL (tests/pg_support).
"""
import os
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from tests import pg_support
from tests import sql_counter

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import ci_generator as gen
from services import ci_github, ci_jenkins, ci_pipelines, ci_recipes, ci_targets, integration_service as svc
from services.ci_generator import GeneratorError, Identity

ROOT = Path(__file__).resolve().parent.parent
BASE = {'dashboard_url': 'https://secops.example.com', 'site_name': 'Example Site', 'overrides': {}}
GOOD = Identity(product_name='my-product', project_name='my-product-api', environment='main',
                test_title='Trivy Scan', service='api')
URL = 'https://app.example.com'


def every_recipe():
    return list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme Scanner')]


def params_for(recipe):
    return {p.name: URL for p in recipe.params if p.default is None}


def generate(recipe, target, mode, **kwargs):
    kwargs.setdefault('identity', Identity(GOOD.product_name, GOOD.project_name, GOOD.environment, recipe.scanner,
                                           GOOD.service))
    kwargs.setdefault('params', params_for(recipe))
    return gen.generate(recipe, target=target, mode=mode, **BASE, **kwargs)


def sprite_icons():
    return set(re.findall(r'<symbol id="([^"]+)"', (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()))


# ----------------------------------------------------------------------------------------------------------------
# The registry is bound to the generator

class CiTargetRegistryTest(unittest.TestCase):

    def test_one_record_per_generator_target_in_the_wizards_order(self):
        self.assertEqual(sorted(ci_targets.keys()), sorted(gen.TARGETS))
        self.assertEqual(len(set(ci_targets.keys())), len(ci_targets.REGISTRY))
        self.assertEqual(ci_targets.keys(), ('gitlab', 'github', 'azure', 'jenkins', 'bitbucket', 'shell', 'curl'))
        self.assertIs(ci_targets.get(' GitLab '), ci_targets.GITLAB)
        self.assertIsNone(ci_targets.get('circleci'))
        self.assertIsNone(ci_targets.get(None))

    def test_the_file_name_pattern_is_what_the_generator_suggests_for_every_recipe_and_mode(self):
        for target in ci_targets.REGISTRY:
            for recipe in every_recipe():
                for mode in recipe.modes:
                    if mode not in target.modes:
                        continue
                    with self.subTest(target=target.key, recipe=recipe.scanner, mode=mode):
                        self.assertEqual(generate(recipe, target.key, mode).filename, target.filename(recipe, mode))

    def test_modes_are_what_the_generator_accepts(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in ci_targets.REGISTRY:
            for mode in (ci_recipes.UPLOAD, ci_recipes.FULL):
                try:
                    generate(trivy, target.key, mode)
                    accepted = True
                except GeneratorError:
                    accepted = False
                with self.subTest(target=target.key, mode=mode):
                    self.assertEqual(mode in target.modes, accepted)

    def test_variables_are_the_modules_own_constants_where_a_module_has_one(self):
        self.assertIs(ci_targets.GITLAB.variables, ci_pipelines.GITLAB_VARIABLES)
        self.assertIs(ci_targets.GITHUB.variables, ci_github.GITHUB_VARIABLES)
        self.assertEqual(ci_targets.JENKINS.token_name, ci_jenkins.CREDENTIALS_ID)

    def test_each_variable_mapping_is_what_the_generated_text_writes(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in ci_targets.REGISTRY:
            text = generate(trivy, target.key, ci_recipes.UPLOAD).text
            with self.subTest(target=target.key):
                names = [secops for secops, _source in target.variables]
                # INTG-11 added SECOPS_REPOSITORY_URL to every CI target's mapping.
                self.assertEqual(names, [] if not target.variables else ['SECOPS_BUILD_ID', 'SECOPS_COMMIT',
                                                                         'SECOPS_BRANCH', 'SECOPS_REPOSITORY_URL'])
                for secops, source in target.variables:
                    self.assertIn(secops, text)
                    # GitHub names two variables for the one address (INTG-11): both are in the text.
                    for part in source.lstrip('$').split('/'):
                        self.assertIn(part, text)
                    if target.key == 'gitlab':
                        self.assertIn(f'{secops}: {source}', text)           # a job variable: name: $PREDEFINED
                    elif secops == 'SECOPS_REPOSITORY_URL':
                        # Composed or guarded: tests/test_intg_11_repository_url.py pins each line.
                        self.assertRegex(text, rf'\${{{secops}:=')
                    elif not (target.key in ('jenkins', 'bitbucket') and secops == 'SECOPS_BRANCH'):
                        self.assertRegex(text, rf'\${{{secops}:=\$\{{?{source}\b')   # ${NAME:=$SOURCE} on one line
                if not target.variables:
                    # shell and curl: nothing is mapped, the person sets the optional variables
                    self.assertIn('SECOPS_BUILD_ID', text)

    def test_docker_and_job_layout_match_the_full_mode_text(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in ci_targets.REGISTRY:
            if ci_recipes.FULL not in target.modes:
                continue
            text = generate(trivy, target.key, ci_recipes.FULL).text
            with self.subTest(target=target.key):
                self.assertEqual('docker run' in text, target.needs_docker)
                # A GitLab job is a top-level key; a Bitbucket step (INTG-11) is a named list entry.
                own = re.search(r'(?m)^[a-z0-9-]+-upload:', text) or re.search(r"(?m)^ +name: '.*: upload'$", text)
                self.assertEqual(bool(own), target.upload_in_own_job)

    def test_the_default_branch_is_what_the_generated_text_runs_on(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        expected = {'gitlab': lambda b: f'== {b}', 'github': lambda b: f'      - {b}\n',
                    'azure': lambda b: f'      - {b}\n', 'jenkins': lambda b: f"when {{ branch '{b}' }}",
                    'bitbucket': lambda b: f'    {b}:\n'}
        for target in ci_targets.REGISTRY:
            text = generate(trivy, target.key, ci_recipes.UPLOAD).text
            with self.subTest(target=target.key):
                if target.key in expected:
                    self.assertIn(expected[target.key](target.default_branch), text)
                else:
                    self.assertEqual(target.default_branch, '')
                    self.assertNotIn('DEFAULT_BRANCH', text)
                    self.assertNotIn("branch 'main'", text)

    def test_the_token_is_read_from_the_name_the_record_gives(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in ci_targets.REGISTRY:
            text = generate(trivy, target.key, ci_recipes.UPLOAD).text
            with self.subTest(target=target.key):
                if target.key == 'jenkins':
                    self.assertIn(f"credentialsId: '{target.token_name}'", text)
                    self.assertIn('SECOPS_API_TOKEN', text)        # bound to this variable for the upload stage
                else:
                    self.assertEqual(target.token_name, 'SECOPS_API_TOKEN')
                    self.assertIn(target.token_name, text)
                self.assertNotRegex(text, r'sec_live_[0-9a-f]')

    def test_records_are_well_formed_and_their_prose_cannot_carry_markup(self):
        icons = sprite_icons()
        for target in ci_targets.REGISTRY:
            with self.subTest(target=target.key):
                self.assertIn(target.icon, icons)
                self.assertIn(target.status, ('',) + ci_targets.STATUSES)
                self.assertEqual({target.status for target in ci_targets.REGISTRY if target.status == 'recommended'},
                                 {'recommended'})
                prose = [target.description, target.file_hint, target.token_place, target.variable_place,
                         str(target.label), *target.notes]
                for text in prose:
                    text = str(text)
                    self.assertTrue(text.strip())
                    # A lazy string prints as markup, so none may hold one (docs/i18n.md, "Marking text in Python").
                    self.assertFalse(set('<>&') & set(text), text)
                self.assertGreaterEqual(len(target.notes), 4)
                self.assertTrue(target.filename_pattern)
        self.assertEqual(sum(1 for t in ci_targets.REGISTRY if t.status == 'recommended'), 1)
        self.assertEqual({t.key for t in ci_targets.REGISTRY if t.status == 'untried'}, {'azure', 'jenkins', 'bitbucket'})

    def test_slug_is_the_generators(self):
        for recipe in every_recipe():
            self.assertEqual(ci_targets.slug(recipe.scanner), gen._slug(recipe.scanner))
            self.assertRegex(ci_targets.slug(recipe.scanner), r'^[a-z0-9]+(-[a-z0-9]+)*$')


# ----------------------------------------------------------------------------------------------------------------
# Identity defaults

class IdentityDefaultsTest(unittest.TestCase):

    def test_default_service_drops_the_product_prefix(self):
        table = [
            ('contoso', 'contoso-anomaly-engine', 'anomaly-engine'),
            ('contoso', 'CONTOSO-Engine', 'Engine'),           # the prefix ignores case, the rest keeps its own
            ('contoso', 'contoso', 'contoso'),                 # only the prefix: the name itself
            ('contoso', 'contoso-', 'contoso-'),
            ('contoso', 'contosox-api', 'contosox-api'),       # a longer word is not the prefix
            ('contoso', 'other-api', 'other-api'),
            ('shop', 'shop-web-ui', 'web-ui'),
            (' contoso ', ' contoso-api ', 'api'),
            ('', 'x-y', 'x-y'),
            (None, None, ''),
        ]
        for product, project, expected in table:
            with self.subTest(product=product, project=project):
                self.assertEqual(svc.default_service(product, project), expected)

    def test_identity_for_without_an_environment_uses_the_placeholder(self):
        project = SimpleNamespace(name='contoso-anomaly-engine', product=SimpleNamespace(name='contoso'))
        self.assertEqual(svc.identity_for(project), Identity('contoso', 'contoso-anomaly-engine', 'main', 'Trivy Scan',
                                                              'anomaly-engine'))
        self.assertEqual(svc.DEFAULT_ENVIRONMENT, 'main')
        self.assertEqual(svc.DEFAULT_SCANNER, 'Trivy Scan')

    def test_identity_for_with_an_environment_row_a_name_and_overrides(self):
        project = SimpleNamespace(name='contoso-anomaly-engine', product=SimpleNamespace(name='contoso'))
        row = SimpleNamespace(name='Tag Release')
        self.assertEqual(svc.identity_for(project, row).environment, 'Tag Release')
        self.assertEqual(svc.identity_for(project, ' staging ').environment, 'staging')
        self.assertEqual(svc.identity_for(project, '   ').environment, 'main')
        ident = svc.identity_for(project, row, 'semgrep', test_title='Nightly', service='core')
        self.assertEqual((ident.test_title, ident.service), ('Nightly', 'core'))
        # A scanner spelled any way the catalog accepts gets its catalog name as the test title.
        self.assertEqual(svc.identity_for(project, row, 'trivy scan').test_title, 'Trivy Scan')
        gitleaks = ci_recipes.RECIPES['Gitleaks Scan']
        self.assertEqual(svc.identity_for(project, row, gitleaks).test_title, 'Gitleaks Scan')
        self.assertEqual(svc.identity_for(project, row, 'sarif').test_title, 'SARIF')
        self.assertEqual(svc.identity_for(project, row, 'Acme Scanner').test_title, 'Acme Scanner')

    def test_a_project_without_a_product_has_an_empty_product_name(self):
        ident = svc.identity_for(SimpleNamespace(name='orphan', product=None))
        self.assertEqual((ident.product_name, ident.service), ('', 'orphan'))

    def test_the_identity_is_what_the_generator_takes(self):
        project = SimpleNamespace(name='contoso-anomaly-engine', product=SimpleNamespace(name='contoso'))
        ident = svc.identity_for(project)
        self.assertEqual(svc.validate_selection(ci_recipes.RECIPES['Trivy Scan'], target='gitlab', mode='full',
                                                identity=ident, dashboard_url=BASE['dashboard_url']), [])
        generate(ci_recipes.RECIPES['Trivy Scan'], 'gitlab', 'full', identity=ident)


class LabelKindsTest(unittest.TestCase):
    """The label kinds the wizard's pages read (`enum_label`) cover every value the code can hand them."""

    def test_the_kinds_name_exactly_the_values_the_code_uses(self):
        from services.locale_service import ENUM_LABELS
        self.assertEqual(set(ENUM_LABELS['scanner_category']), set(svc.catalog.CATEGORIES) | {svc.OTHER})
        self.assertEqual(set(svc.CATEGORY_ORDER), set(svc.catalog.CATEGORIES))
        self.assertEqual(set(ENUM_LABELS['scanner_closing']),
                         {svc.catalog.CLOSES, svc.catalog.CLOSES_UNLESS_EMPTY, svc.catalog.NEVER_CLOSES})
        self.assertEqual(set(ENUM_LABELS['ci_mode']), {ci_recipes.UPLOAD, ci_recipes.FULL})
        self.assertEqual(set(ENUM_LABELS['ci_status']), set(ci_targets.STATUSES))

    def test_every_label_is_text_that_cannot_carry_markup(self):
        from services.locale_service import ENUM_LABELS, enum_label
        for kind in ('scanner_category', 'scanner_closing', 'ci_mode', 'ci_status'):
            for key in ENUM_LABELS[kind]:
                text = enum_label(key, kind)
                self.assertTrue(text.strip())
                self.assertNotEqual(text, key)
                self.assertFalse(set('<>&') & set(text), text)

    def test_the_labels_read_as_the_mock_showed_them(self):
        from services.locale_service import enum_label
        self.assertEqual([enum_label(k, 'scanner_closing') for k in ('closes', 'closes_unless_empty', 'never')],
                         ['Closes findings', 'Closes only with findings', 'Never closes findings'])
        self.assertEqual([enum_label(k, 'ci_mode') for k in ('full', 'upload')], ['Runs the scanner', 'Upload only'])
        self.assertEqual(enum_label('recommended', 'ci_status'), 'Recommended')
        self.assertEqual(enum_label('untried', 'ci_status'), 'Not tried in a real CI yet')
        self.assertEqual(enum_label('sca', 'scanner_category'), 'Dependencies and images')


# ----------------------------------------------------------------------------------------------------------------
# The checks before the generator accept exactly what the generator accepts (K7)

NASTY = {
    'product_name': "it's \"quoted\" $(touch pwned-product) `touch pwned-tick` ${{ x }}",
    'project_name': '@/etc/passwd',
    'environment': '<file;type=text/html',
    'test_title': 'Güvenlik taraması; İşçi ğüşıöç  two  spaces',
    'service': "svc'; touch pwned-svc; echo '",
}


def parity_cases():
    """(label, keyword arguments for both sides). Every recipe x target x mode once, then the value rules on
    representative recipes: one per parameter kind, SARIF and an admin scanner."""
    for recipe in every_recipe():
        for target in gen.TARGETS:
            for mode in (ci_recipes.UPLOAD, ci_recipes.FULL, 'sideways'):
                yield (f'{recipe.scanner}/{target}/{mode}',
                       dict(recipe=recipe, target=target, mode=mode, identity=GOOD, params=params_for(recipe)))
    sample = [ci_recipes.RECIPES[n] for n in ('Trivy Scan', 'ZAP Scan', 'Semgrep', 'pip-audit Scan', 'Gosec Scanner')]
    sample += [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme Scanner')]
    bad_text = ['', '   ', None, 'line\nbreak', 'carriage\rreturn', 'nul\x00', 'tab\there', '\x7f', 'x' * 255,
                'x' * 256, ' padded ', *NASTY.values()]
    for recipe in sample:
        ok = params_for(recipe)
        for field_name in gen.IDENTITY_FIELDS:
            for bad in bad_text:
                ident = Identity(**{**GOOD.__dict__, field_name: bad})
                yield (f'{recipe.scanner}/{field_name}={bad!r}',
                       dict(recipe=recipe, target='shell', mode='upload', identity=ident, params=ok))
        for param in recipe.params:
            values = ['', '   ', None, 'x' * 1024, 'x' * 1025, 'a\nb', 'plain', '-rf', '--config=/etc/x', 'http://a.b',
                      'https://a.b/c?d=e', 'javascript:alert(1)', 'https://a b', 'https://a.b\nx', 'vuln',
                      'vuln,secret', 'vuln, secret license', 'vuln,rce', ' , ', ',', 'VULN',
                      # PARSE-12: `rbac` is a `trivy k8s` scanner; the recipes run `trivy fs`, so both refuse it.
                      'vuln,rbac']
            for value in values:
                yield (f'{recipe.scanner}/{param.name}={value!r}',
                       dict(recipe=recipe, target='shell', mode='upload', identity=GOOD,
                            params={**ok, param.name: value}))
        for value in (None, '', '  ', 'a.json', 'dir/a.json', '-rf', 'a b', 'a;b', 'a$b', 'a,b', '.hidden',
                      '/abs/x.json', 'x' * 1024, 'x' * 1025, 'a\nb'):
            yield (f'{recipe.scanner}/report={value!r}',
                   dict(recipe=recipe, target='gitlab', mode='upload', identity=GOOD, params=ok, report=value))
        for value in (None, '', '  ', 'low', 'LOW', ' High ', 'Critical', 'info', 'severe', 'Mediumish'):
            yield (f'{recipe.scanner}/severity={value!r}',
                   dict(recipe=recipe, target='shell', mode='upload', identity=GOOD, params=ok,
                        minimum_severity=value))
        for value in (None, '', '  ', 'docker', 'docker, linux', 'a,a', 'gpu/arm64:v2', 'a b', 'a;b', '$VAR', '-x',
                      'x' * 63, 'x' * 64, ','.join(f't{i}' for i in range(10)), ','.join(f't{i}' for i in range(11)),
                      'a\nb', ',', 'a,,b', 'a"b', "a'b", 'a\u202eb', 'ghp_' + 'a' * 36, 'x' * 1025):
            yield (f'{recipe.scanner}/runner_tags={value!r}',
                   dict(recipe=recipe, target='gitlab', mode='upload', identity=GOOD, params=ok, runner_tags=value))
        for value in ('https://secops.example.com', 'https://secops.example.com/', 'http://localhost:5001',
                      'https://a.b/c/d', 'https://host:8443', 'ftp://x.y', 'https://x"; rm -rf /', 'https://[::1]',
                      'https://user:pw@host', 'https://a b', '', '  ', 'secops.example.com', 'https://a.b?x=1'):
            yield (f'{recipe.scanner}/dashboard={value!r}',
                   dict(recipe=recipe, target='shell', mode='upload', identity=GOOD, params=ok, dashboard_url=value))


class RecipeSecretsTest(unittest.TestCase):
    """ONB-01 part 5: the CI/CD variables a scanner reads, as names for the "What this scanner needs" card."""

    def test_every_secret_a_recipe_names_is_a_variable_name_with_a_purpose_and_the_notes_say_it_too(self):
        named = 0
        for recipe in every_recipe():
            for name in recipe.secrets:
                named += 1
                with self.subTest(recipe=recipe.scanner, name=name):
                    self.assertRegex(name, r'^[A-Z][A-Z0-9_]*$', 'a name, never a value')
                    self.assertIn(name, svc.SECRET_PURPOSES)
                    self.assertTrue(str(svc.SECRET_PURPOSES[name]).strip())
                    self.assertIn(name, ' '.join(recipe.notes), 'the generated file says it in its notes')
            self.assertEqual([n for n, _purpose in svc.secrets_for(recipe)], list(recipe.secrets))
        self.assertEqual({r.scanner for r in every_recipe() if r.secrets},
                         {'Dependency Check Scan', 'Snyk Scan', 'Snyk Code Scan'})
        self.assertGreaterEqual(named, 5)
        self.assertEqual(ci_recipes.RECIPES['Dependency Check Scan'].secrets,
                         ('NVD_API_KEY', 'OSS_INDEX_USERNAME', 'OSS_INDEX_TOKEN'))

    def test_no_purpose_text_is_without_a_recipe(self):
        used = {name for recipe in every_recipe() for name in recipe.secrets}
        self.assertEqual(set(svc.SECRET_PURPOSES), used)


class ValidationParityTest(unittest.TestCase):

    def test_the_selection_checks_accept_exactly_what_the_generator_accepts(self):
        seen = {'accepted': 0, 'refused': 0}
        for label, case in parity_cases():
            case = dict(case)
            recipe = case.pop('recipe')
            case.setdefault('report', None)
            case.setdefault('minimum_severity', None)
            case.setdefault('dashboard_url', BASE['dashboard_url'])
            try:
                gen.generate(recipe, site_name=BASE['site_name'], overrides={}, **case)
                accepted = True
            except GeneratorError:
                accepted = False
            errors = svc.validate_selection(recipe, **case)
            with self.subTest(label):
                self.assertEqual(not errors, accepted, [e.message for e in errors])
                for error in errors:
                    self.assertTrue(error.message.strip())
                    self.assertTrue(error.field)
                    self.assertIn(error.kind, ('missing', 'invalid'))
            seen['accepted' if accepted else 'refused'] += 1
        # The table is not one-sided.
        self.assertGreater(seen['accepted'], 100)
        self.assertGreater(seen['refused'], 100)

    def test_a_value_that_looks_like_code_is_accepted_and_reaches_the_generator_quoted(self):
        ident = Identity(**NASTY)
        for target in gen.TARGETS:
            with self.subTest(target=target):
                self.assertEqual(svc.validate_selection(ci_recipes.RECIPES['Trivy Scan'], target=target,
                                                        mode='upload', identity=ident,
                                                        dashboard_url=BASE['dashboard_url']), [])

    def test_each_problem_is_reported_for_the_field_it_belongs_to(self):
        trivy, zap = ci_recipes.RECIPES['Trivy Scan'], ci_recipes.RECIPES['ZAP Scan']

        def fields(recipe, **kw):
            kw.setdefault('target', 'shell')
            kw.setdefault('mode', 'upload')
            kw.setdefault('identity', GOOD)
            kw.setdefault('dashboard_url', BASE['dashboard_url'])
            return {e.field: e for e in svc.validate_selection(recipe, **kw)}

        self.assertEqual(set(fields(trivy, identity=Identity('', '', '', '', ''))),
                         {'product_id', 'project', 'environment', 'test_title', 'service'})
        self.assertEqual(fields(trivy, identity=Identity('', 'p', 'e', 't', 's'))['product_id'].kind, 'missing')
        self.assertEqual(fields(trivy, identity=Identity('a\nb', 'p', 'e', 't', 's'))['product_id'].kind, 'invalid')
        self.assertIn('scope', fields(trivy, params={'scope': 'vuln,rce'}))
        self.assertIn('scope', fields(trivy, params={'scope': ' , '}))
        self.assertIn('target', fields(trivy, params={'target': '-rf'}))
        self.assertEqual(fields(zap, params={})['url'].kind, 'missing')
        self.assertIn('url', fields(zap, params={'url': 'javascript:alert(1)'}))
        self.assertIn('report', fields(trivy, report='a b'))
        self.assertIn('severity', fields(trivy, minimum_severity='severe'))
        self.assertIn('mode', fields(ci_recipes.RECIPES['Fortify Scan'], mode='full'))
        self.assertIn('mode', fields(trivy, target='curl', mode='full'))
        self.assertIn('mode', fields(trivy, mode='sideways'))
        self.assertIn('ci', fields(trivy, target='circleci'))
        self.assertIn('dashboard_url', fields(trivy, dashboard_url='ftp://x'))
        self.assertEqual(fields(trivy), {})

    def test_the_messages_name_the_field_in_words_not_in_code(self):
        errors = svc.validate_selection(ci_recipes.RECIPES['ZAP Scan'], target='shell', mode='upload',
                                        identity=Identity('', 'p', 'e', 'x' * 256, 's'), params={},
                                        dashboard_url=BASE['dashboard_url'])
        by_field = {e.field: e.message for e in errors}
        self.assertEqual(by_field['product_id'], 'Product is required.')
        self.assertEqual(by_field['test_title'], 'Stream name is longer than 255 characters.')
        self.assertEqual(by_field['url'], 'Target URL is required for this scanner.')

    def test_every_recipe_parameter_has_a_translatable_label_and_no_query_key_clash(self):
        labels = {p.label for recipe in every_recipe() for p in recipe.params}
        self.assertEqual(labels - set(svc.PARAM_LABELS), set(), 'a recipe parameter without a label entry')
        for recipe in every_recipe():
            for p in recipe.params:
                self.assertEqual(svc.param_label(p), p.label)        # the English view is the recipe's own words
                self.assertNotIn(p.name, svc.QUERY_KEYS)
        self.assertEqual(svc.param_label(SimpleNamespace(label='Something new')), 'Something new')

    def test_only_the_service_column_is_tighter_than_the_generators_limit(self):
        from models.native import NativeEnvironment, NativeProject, NativeTest
        for column in (NativeTest.__table__.c.title, NativeEnvironment.__table__.c.name,
                       NativeProject.__table__.c.name):
            self.assertGreaterEqual(column.type.length, 255, column)
        self.assertEqual(svc._SERVICE_MAX, 200)
        self.assertLess(svc._SERVICE_MAX, 255)


# ----------------------------------------------------------------------------------------------------------------
# Database-backed cases

class Seeder:
    """Rows the cases need, written through one session."""

    def __init__(self, db):
        self.db = db

    def product(self, name):
        from models.native import NativeProduct
        row = NativeProduct(name=name)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def project(self, name, product):
        from models.native import NativeProject
        row = NativeProject(name=name, prod_type_id=product.id)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def environment(self, project, name, **kwargs):
        from models.native import NativeEnvironment
        row = NativeEnvironment(name=name, product_id=project.id, **kwargs)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def user(self, user_id, role='user'):
        from models import User
        row = User(id=user_id, name=user_id, email=f'{user_id}@example.com')
        row.role = role
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def defaults(self):
        """The built-in scanners, written and committed as the first real use would."""
        svc.catalog.ensure_defaults(self.db.session)
        self.db.session.commit()

    def tool(self, name):
        from models.native import NativeScanTool
        return self.db.session.query(NativeScanTool).filter_by(name=name).one()

    def upload(self, env, tool, *, title, service, branch='main', when=None, build_id=None):
        """One upload of a stream: a NativeTest row."""
        from datetime import datetime
        from models.native import NativeTest
        when = when or datetime(2026, 9, 20, 12, 0, 0)
        row = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=title, service=service,
                         branch_tag=branch, build_id=build_id, created=when, scan_date=when.date())
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def finding(self, test, **flags):
        from datetime import date
        from models.native import NativeFinding
        row = NativeFinding(test_id=test.id, title='CVE-x', severity='High', date=date(2026, 9, 1),
                            active=flags.pop('active', True), **flags)
        self.db.session.add(row)
        self.db.session.flush()
        return row


def new_app():
    pg_support.reset_schema()
    from app import create_app
    app = create_app()
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    return app


class DbCase(unittest.TestCase):
    """A fresh schema and an app context per test."""

    def setUp(self):
        self.app = new_app()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        self.seed = Seeder(db)
        self.addCleanup(self._close)

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    # Seeds, under short names.
    def product(self, name):
        return self.seed.product(name)

    def project(self, name, product):
        return self.seed.project(name, product)

    def environment(self, project, name, **kwargs):
        return self.seed.environment(project, name, **kwargs)

    def user(self, user_id, role='user'):
        return self.seed.user(user_id, role)

    def defaults(self):
        self.seed.defaults()

    def tool(self, name):
        return self.seed.tool(name)


class ScannerListTest(DbCase):

    def setUp(self):
        super().setUp()
        self.groups = svc.scanners(self.db.session)
        self.db.session.commit()            # the first call wrote the defaults, as the parsers page keeps them

    def names(self, groups=None):
        return [row.name for g in (groups or self.groups) for row in g.rows]

    def test_every_recipe_and_sarif_is_offered_once(self):
        names = self.names()
        self.assertEqual(sorted(names), sorted(set(ci_recipes.RECIPES) | {'SARIF'}))
        self.assertEqual(len(names), len(set(names)))

    def test_groups_follow_the_categories_in_the_wizards_order_and_other_comes_last(self):
        self.assertEqual([g.key for g in self.groups], ['sca', 'sast', 'dast', 'secret', 'iac', 'other'])
        by_group = {g.key: [r.name for r in g.rows] for g in self.groups}
        for name, _parser, category, _aliases, _drivers in svc.catalog.DEFAULT_SCANNERS:
            self.assertIn(name, by_group[category])
        self.assertEqual(by_group['other'], ['SARIF'])
        # Inside a group the catalog's own order is kept: Trivy first in its group, as production uses it most.
        self.assertEqual(by_group['sca'][0], 'Trivy Scan')
        self.assertEqual([g.label for g in self.groups],
                         ['Dependencies and images', 'Code', 'Running applications', 'Secrets',
                          'Infrastructure as code', 'Other'])

    def test_rows_carry_the_recipe_its_modes_and_what_it_closes(self):
        rows = {row.name: row for g in self.groups for row in g.rows}
        for name, recipe in ci_recipes.RECIPES.items():
            row = rows[name]
            self.assertIs(row.recipe, recipe)
            self.assertTrue(row.builtin)
            self.assertEqual(row.modes, recipe.modes)
            self.assertEqual(row.runs_in_ci, ci_recipes.FULL in recipe.modes)
            self.assertEqual(row.closing, ci_recipes.closes(recipe))
        self.assertIs(rows['SARIF'].recipe, ci_recipes.SARIF_RECIPE)
        self.assertEqual(rows['SARIF'].modes, ('upload',))
        self.assertEqual(rows['Fortify Scan'].aliases, ('Fortify', 'Fortify (FPR)'))

    def test_slugs_are_route_safe_and_unique(self):
        slugs = [row.slug for g in self.groups for row in g.rows]
        self.assertEqual(len(slugs), len(set(slugs)))
        for slug in slugs:
            self.assertRegex(slug, r'^[a-z0-9]+(-[a-z0-9]+)*$')

    def test_an_admin_added_scanner_is_upload_only_under_other(self):
        tool, errors = svc.catalog.create_entry(self.db.session, name='Acme Scanner', parser_key='Bandit Scan',
                                                category='sast', aliases=['acme'])
        self.assertEqual(errors, [])
        self.db.session.commit()
        groups = svc.scanners(self.db.session)
        other = next(g for g in groups if g.key == 'other')
        self.assertEqual([r.name for r in other.rows], ['SARIF', 'Acme Scanner'])
        acme = other.rows[1]
        self.assertFalse(acme.builtin)
        self.assertEqual(acme.modes, ('upload',))
        self.assertEqual((acme.recipe.report, acme.closing), ('report.json', 'never'))
        self.assertEqual(acme.aliases, ('acme',))
        self.assertNotIn('Acme Scanner', [r.name for g in groups if g.key == 'sast' for r in g.rows])

    def test_an_admin_scanner_whose_custom_parser_was_switched_off_is_not_offered(self):
        from models.native import NativeParserDefinition
        definition = NativeParserDefinition(name='Acme JSON', file_format='json', findings_path='$.items',
                                            field_mappings={'title': 'name'}, is_active=True)
        self.db.session.add(definition)
        self.db.session.flush()
        _tool, errors = svc.catalog.create_entry(self.db.session, name='Acme', parser_definition_id=definition.id,
                                                 category='sast')
        self.assertEqual(errors, [])
        self.db.session.commit()
        self.assertIn('Acme', self.names(svc.scanners(self.db.session)))
        definition.is_active = False
        self.db.session.commit()
        groups = svc.scanners(self.db.session)
        self.assertNotIn('Acme', self.names(groups))
        self.assertIsNone(svc.find_scanner(self.db.session, 'Acme', groups=groups))
        with self.assertRaises(svc.catalog.ScannerUnavailable):
            svc.catalog.resolve_scanner(self.db.session, 'Acme')       # the upload itself is refused

    def test_a_disabled_built_in_is_not_offered_but_still_known(self):
        svc.catalog.set_enabled(self.db.session, self.tool('Trivy Scan'), False)
        self.db.session.commit()
        self.assertNotIn('Trivy Scan', self.names(svc.scanners(self.db.session)))
        choice = svc.builtin_choice('trivy-scan')
        self.assertEqual((choice.name, choice.category, choice.builtin), ('Trivy Scan', 'sca', True))
        self.assertIsNone(svc.find_scanner(self.db.session, 'Trivy Scan'))

    def test_find_scanner_reads_a_name_an_alias_or_a_slug(self):
        for value in ('Trivy Scan', 'trivy scan', 'trivy-scan', 'TRIVYSCAN', 'trivy_scan', ' Trivy Scan '):
            self.assertEqual(svc.find_scanner(self.db.session, value, groups=self.groups).name, 'Trivy Scan', value)
        for value in ('Fortify', 'Fortify (FPR)', 'fortify-scan'):
            self.assertEqual(svc.find_scanner(self.db.session, value).name, 'Fortify Scan', value)
        self.assertEqual(svc.find_scanner(self.db.session, 'sarif').name, 'SARIF')
        self.assertEqual(svc.find_scanner(self.db.session, 'OSV-Scanner').name, 'OSV Scan')
        self.assertIsNone(svc.find_scanner(self.db.session, 'Nope'))
        self.assertIsNone(svc.find_scanner(self.db.session, ''))
        self.assertIsNone(svc.find_scanner(self.db.session, None))

    def test_builtin_choice_covers_every_recipe_and_sarif(self):
        for name in list(ci_recipes.RECIPES) + ['SARIF']:
            self.assertEqual(svc.builtin_choice(name).name, name)
            self.assertEqual(svc.builtin_choice(ci_targets.slug(name)).name, name)
        self.assertIsNone(svc.builtin_choice('Acme Scanner'))
        self.assertIsNone(svc.builtin_choice(''))

    def test_targets_are_the_registry(self):
        self.assertIs(svc.targets(), ci_targets.REGISTRY)


class VisibilityTest(DbCase):
    """K2: every role opens the wizard; the Products and projects it offers are the user's own."""

    def setUp(self):
        super().setUp()
        from models.native import (NativeProductMember, NativeProductTeam, NativeProjectMember, NativeProjectTeam,
                                   NativeTeam, NativeTeamMember)
        self.contoso, self.shop, self.empty = self.product('contoso'), self.product('shop'), self.product('empty')
        self.engine = self.project('contoso-engine', self.contoso)
        self.gateway = self.project('contoso-gateway', self.contoso)
        self.web = self.project('shop-web', self.shop)
        self.environment(self.engine, 'Tag Release')
        self.environment(self.engine, 'main')
        self.environment(self.engine, 'Pentest 2026', type='pentest')
        self.environment(self.gateway, 'staging', status='archived')
        self.environment(self.web, 'prod')
        self.admin, self.sec = self.user('admin-1', 'admin'), self.user('sec-1', 'sec_admin')
        self.dev, self.po, self.nobody = self.user('dev-1'), self.user('po-1', 'po'), self.user('nobody-1')
        self.team_user, self.portfolio_user = self.user('team-1'), self.user('portfolio-1')
        add = self.db.session.add
        add(NativeProjectMember(product_id=self.engine.id, user_id=self.dev.id, access_level='developer'))
        add(NativeProjectMember(product_id=self.engine.id, user_id=self.po.id, access_level='owner'))
        add(NativeProductMember(product_type_id=self.contoso.id, user_id=self.portfolio_user.id,
                                access_level='viewer'))
        team = NativeTeam(name='shop-team')
        add(team)
        self.db.session.flush()
        add(NativeTeamMember(team_id=team.id, user_id=self.team_user.id))
        add(NativeProjectTeam(product_id=self.web.id, team_id=team.id, access_level='maintainer'))
        add(NativeProductTeam(product_type_id=self.empty.id, team_id=team.id, access_level='viewer'))
        self.db.session.commit()

    def tree(self, user):
        return {p['name']: {pr['name']: [e['name'] for e in pr['environments']] for pr in p['projects']}
                for p in svc.target_options(self.db.session, user)}

    def test_admin_and_security_admin_see_everything_including_a_product_with_no_project(self):
        for user in (self.admin, self.sec):
            tree = self.tree(user)
            self.assertEqual(set(tree), {'contoso', 'shop', 'empty'})
            self.assertEqual(tree['empty'], {})
            self.assertEqual(set(tree['contoso']), {'contoso-engine', 'contoso-gateway'})
            self.assertIsNone(svc.visible_project_ids(user))

    def test_a_user_sees_the_projects_they_have_a_grant_on_and_their_products(self):
        self.assertEqual(self.tree(self.dev), {'contoso': {'contoso-engine': ['main', 'Tag Release']}})
        self.assertEqual(self.tree(self.po), {'contoso': {'contoso-engine': ['main', 'Tag Release']}})
        self.assertEqual(svc.visible_project_ids(self.dev), {self.engine.id})

    def test_a_product_grant_reaches_every_project_in_it_and_a_team_grant_counts(self):
        self.assertEqual(set(self.tree(self.portfolio_user)['contoso']), {'contoso-engine', 'contoso-gateway'})
        self.assertEqual(self.tree(self.team_user), {'shop': {'shop-web': ['prod']}})

    def test_a_user_with_no_grant_sees_nothing_and_that_is_not_no_restriction(self):
        self.assertEqual(svc.target_options(self.db.session, self.nobody), [])
        self.assertEqual(svc.products_for(self.db.session, self.nobody), [])
        ids = svc.visible_project_ids(self.nobody)
        self.assertEqual(ids, set())
        self.assertIsNotNone(ids)
        self.assertIsNone(svc.visible_project_ids(self.admin))
        # The baseline viewer every signed-in user has is not a grant.
        from services.access_service import get_all_project_access_levels
        self.assertTrue(get_all_project_access_levels(self.nobody))
        self.assertEqual(svc.products_for(self.db.session, None), [])

    def test_only_ci_environments_are_listed_and_archived_ones_say_so(self):
        options = svc.target_options(self.db.session, self.admin)
        gateway = next(pr for p in options for pr in p['projects'] if pr['name'] == 'contoso-gateway')
        self.assertEqual([(e['name'], e['status']) for e in gateway['environments']], [('staging', 'archived')])
        engine = next(pr for p in options for pr in p['projects'] if pr['name'] == 'contoso-engine')
        self.assertNotIn('Pentest 2026', [e['name'] for e in engine['environments']])

    def test_products_for_is_the_products_of_the_tree_sorted(self):
        self.assertEqual([p['name'] for p in svc.products_for(self.db.session, self.admin)],
                         ['contoso', 'empty', 'shop'])
        self.assertEqual(svc.products_for(self.db.session, self.dev),
                         [{'id': self.contoso.id, 'name': 'contoso'}])

    def test_the_same_number_of_queries_for_any_size_of_tree(self):
        counts = []
        for extra in (0, 5):
            for n in range(extra):
                project = self.project(f'contoso-extra-{n}', self.contoso)
                self.environment(project, 'main')
            self.db.session.commit()
            with sql_counter.statements(self.db.engine) as issued:
                svc.target_options(self.db.session, self.admin)
            counts.append(len(issued))
        self.assertEqual(counts[0], counts[1])
        self.assertLessEqual(counts[0], 5)       # projects, environments, former names, products and the user row

    def test_a_hidden_product_is_the_same_answer_as_a_missing_one(self):
        self.assertIsNotNone(svc._visible_product(self.db.session, self.admin, self.shop.id))
        self.assertIsNone(svc._visible_product(self.db.session, self.dev, self.shop.id))
        self.assertIsNone(svc._visible_product(self.db.session, self.dev, 999999))
        self.assertIsNone(svc._visible_product(self.db.session, self.dev, None))
        self.assertIsNone(svc._visible_product(self.db.session, self.nobody, self.contoso.id))
        self.assertEqual(svc._visible_product(self.db.session, self.dev, self.contoso.id).name, 'contoso')


class StreamsTest(DbCase):

    def setUp(self):
        super().setUp()
        from datetime import datetime
        self.now = datetime(2026, 9, 20, 12, 0, 0)
        self.defaults()
        self.contoso = self.product('contoso')
        self.engine = self.project('contoso-engine', self.contoso)
        self.env = self.environment(self.engine, 'Tag Release')
        self.other_env = self.environment(self.engine, 'staging')
        self.trivy = self.tool('Trivy Scan')
        self.admin = self.user('s-admin', 'admin')
        self.dev = self.user('s-dev')
        self.elsewhere = self.user('s-elsewhere')
        from models.native import NativeProjectMember
        other = self.project('contoso-other', self.contoso)
        self.db.session.add(NativeProjectMember(product_id=self.engine.id, user_id=self.dev.id,
                                                access_level='developer'))
        self.db.session.add(NativeProjectMember(product_id=other.id, user_id=self.elsewhere.id,
                                                access_level='viewer'))

    def upload(self, *, title, service, branch='main', days=0, env=None, tool=None, build_id=None):
        from datetime import timedelta
        return self.seed.upload(env or self.env, tool or self.trivy, title=title, service=service, branch=branch,
                                when=self.now - timedelta(days=days), build_id=build_id)

    def finding(self, test, **flags):
        return self.seed.finding(test, **flags)

    def test_branches_are_one_stream_with_the_newest_upload_and_the_open_count(self):
        from datetime import datetime
        older = self.upload(title='Trivy Container Scan', service='engine', branch='dev', days=5)
        newer = self.upload(title='Trivy Container Scan', service='engine', branch='main', days=1)
        self.finding(older)
        self.finding(newer)
        self.finding(newer, false_p=True)
        self.finding(newer, risk_accepted=True)
        self.finding(newer, duplicate=True)
        self.finding(newer, out_of_scope=True)
        self.finding(newer, mitigated=datetime(2026, 9, 19))
        self.finding(newer, active=False)
        self.db.session.commit()
        (stream,) = svc.streams_for(self.db.session, self.env.id, 'Trivy Scan')
        self.assertEqual((stream.test_title, stream.service, stream.imports), ('Trivy Container Scan', 'engine', 2))
        self.assertEqual(stream.last_seen, newer.created)
        self.assertEqual(stream.open_findings, 2, 'counted with the robust active filter, as the project page does')

    def test_streams_come_newest_first_and_are_limited_to_the_environment_and_scanner(self):
        self.upload(title='Old title', service='engine', days=30)
        self.upload(title='New title', service='engine', days=1)
        self.upload(title='Other service', service='gateway', days=10)
        self.upload(title='Elsewhere', service='engine', days=0, env=self.other_env)
        self.upload(title='Other scanner', service='engine', days=0, tool=self.tool('Gitleaks Scan'))
        self.db.session.commit()
        streams = svc.streams_for(self.db.session, self.env.id, 'Trivy Scan')
        self.assertEqual([s.test_title for s in streams], ['New title', 'Other service', 'Old title'])
        self.assertEqual([s.test_title for s in svc.streams_for(self.db.session, self.other_env.id, 'Trivy Scan')],
                         ['Elsewhere'])
        self.assertEqual([s.test_title for s in svc.streams_for(self.db.session, self.env.id,
                                                                ci_recipes.RECIPES['Gitleaks Scan'])],
                         ['Other scanner'])
        self.assertEqual([s.open_findings for s in streams], [0, 0, 0])

    def test_no_stream_for_sarif_an_unknown_scanner_or_no_environment(self):
        self.upload(title='T', service='s')
        self.db.session.commit()
        self.assertEqual(svc.streams_for(self.db.session, self.env.id, 'SARIF'), [])
        self.assertEqual(svc.streams_for(self.db.session, self.env.id, 'sarif'), [])
        self.assertEqual(svc.streams_for(self.db.session, self.env.id, 'Acme Scanner'), [])
        self.assertEqual(svc.streams_for(self.db.session, None, 'Trivy Scan'), [])
        self.assertEqual(svc.streams_for(self.db.session, 999999, 'Trivy Scan'), [])
        self.assertEqual(len(svc.streams_for(self.db.session, self.env.id, 'trivy scan')), 1)

    def test_landing_finds_what_exists_and_the_last_build(self):
        self.upload(title='Trivy Container Scan', service='engine', days=3, build_id='4100')
        self.upload(title='Trivy Container Scan', service='engine', days=1, build_id='4127')
        self.upload(title='Trivy Container Scan', service='engine', days=2, build_id='4110')
        self.db.session.commit()
        ident = Identity('contoso', 'contoso-engine', 'Tag Release', 'Trivy Container Scan', 'engine')
        landing = svc.landing_for(self.db.session, self.admin, ident, 'Trivy Scan')
        self.assertEqual((landing.project_id, landing.environment_id), (self.engine.id, self.env.id))
        self.assertEqual((landing.stream.imports, landing.last_build_id), (3, '4127'))
        fresh = svc.landing_for(self.db.session, self.admin,
                                Identity('contoso', 'contoso-engine', 'Tag Release', 'Other', 'engine'), 'Trivy Scan')
        self.assertEqual((fresh.environment_id, fresh.stream, fresh.last_build_id), (self.env.id, None, None))
        new_env = svc.landing_for(self.db.session, self.admin,
                                  Identity('contoso', 'contoso-engine', 'nightly', 'T', 's'), 'Trivy Scan')
        self.assertEqual((new_env.project_id, new_env.environment_id), (self.engine.id, None))
        new_project = svc.landing_for(self.db.session, self.admin, Identity('contoso', 'contoso-new', 'main', 'T', 's'),
                                      'Trivy Scan')
        self.assertEqual((new_project.project_id, new_project.environment_id, new_project.stream),
                         (None, None, None))

    def test_landing_shows_a_project_only_to_someone_who_may_see_it(self):
        self.upload(title='Trivy Container Scan', service='engine', days=1, build_id='4127')
        self.db.session.commit()
        ident = Identity('contoso', 'contoso-engine', 'Tag Release', 'Trivy Container Scan', 'engine')
        seen = svc.landing_for(self.db.session, self.dev, ident, 'Trivy Scan')
        self.assertEqual((seen.project_id, seen.environment_id, seen.last_build_id), (self.engine.id, self.env.id,
                                                                                      '4127'))
        for user in (self.elsewhere, None):
            hidden = svc.landing_for(self.db.session, user, ident, 'Trivy Scan')
            self.assertEqual((hidden.project_id, hidden.environment_id, hidden.stream, hidden.last_build_id),
                             (None, None, None, None))

    def test_landing_ignores_a_project_that_sits_in_another_product(self):
        shop = self.product('shop')
        self.db.session.commit()
        wrong = Identity(shop.name, 'contoso-engine', 'Tag Release', 'T', 's')
        landing = svc.landing_for(self.db.session, self.admin, wrong, 'Trivy Scan')
        self.assertEqual((landing.project_id, landing.environment_id), (None, None))

    def test_a_renamed_project_and_environment_still_resolve(self):
        from models.native import NativeEnvironmentNameHistory, NativeProjectNameHistory
        self.db.session.add(NativeProjectNameHistory(product_id=self.engine.id, old_name='contoso-old'))
        self.db.session.add(NativeEnvironmentNameHistory(environment_id=self.env.id, old_name='Release'))
        self.db.session.commit()
        landing = svc.landing_for(self.db.session, self.admin, Identity('contoso', 'contoso-old', 'Release', 'T', 's'),
                                  'Trivy Scan')
        self.assertEqual((landing.project_id, landing.environment_id), (self.engine.id, self.env.id))


class TokensTest(DbCase):
    """K1 (b): the tokens that cover a project, and the token the wizard makes for a pipeline."""

    def setUp(self):
        super().setUp()
        from services.api_token_service import generate_api_token, revoke_api_token
        self.contoso, self.shop = self.product('contoso'), self.product('shop')
        self.engine = self.project('contoso-engine', self.contoso)
        self.project('contoso-gateway', self.contoso)
        self.web = self.project('shop-web', self.shop)
        self.admin, self.sec = self.user('t-admin', 'admin'), self.user('t-sec', 'sec_admin')
        self.po, self.dev = self.user('t-po', 'po'), self.user('t-dev')
        self.db.session.commit()
        self.make = generate_api_token
        self.tokens = {
            'project': generate_api_token('ci-engine', 'read,import', project_ids=[self.engine.id])[0],
            'portfolio': generate_api_token('ci-contoso', 'import', portfolio_ids=[self.contoso.id])[0],
            'all': generate_api_token('ci-everything', 'import', all_projects=True)[0],
            'other': generate_api_token('ci-web', 'import', project_ids=[self.web.id])[0],
            'reader': generate_api_token('reader', 'read', all_projects=True)[0],
            'old': generate_api_token('old', 'import', all_projects=True)[0],
            'scanner': generate_api_token('scanner', 'scan', portfolio_ids=[self.contoso.id])[0],
        }
        revoke_api_token(self.tokens['old'].id)

    def names(self, product, project, user=None):
        coverage = svc.tokens_covering(self.db.session, user or self.admin, product, project)
        return [t.name for t in coverage.tokens]

    # -- tokens_covering --------------------------------------------------------------------------------------

    def test_a_project_row_a_product_row_and_all_projects_cover_an_existing_project(self):
        self.assertEqual(sorted(self.names('contoso', 'contoso-engine')), ['ci-contoso', 'ci-engine', 'ci-everything'])
        self.assertEqual(sorted(self.names('contoso', 'contoso-gateway')), ['ci-contoso', 'ci-everything'])
        self.assertEqual(sorted(self.names('shop', 'shop-web')), ['ci-everything', 'ci-web'])

    def test_a_token_without_the_import_scope_or_not_active_never_covers(self):
        for product, project in (('contoso', 'contoso-engine'), ('shop', 'shop-web'), ('contoso', 'brand-new')):
            names = self.names(product, project)
            self.assertNotIn('reader', names)
            self.assertNotIn('old', names)
            self.assertNotIn('scanner', names)

    def test_a_project_that_does_not_exist_yet_is_covered_the_way_the_import_will_treat_it(self):
        # A row for the Product covers a project opened in it later; a project row never does.
        self.assertEqual(sorted(self.names('contoso', 'contoso-new')), ['ci-contoso', 'ci-everything'])
        self.assertEqual(sorted(self.names('shop', 'shop-new')), ['ci-everything'])
        self.assertEqual(sorted(self.names('no-such-product', 'x')), ['ci-everything'])
        self.assertEqual(self.names('', ''), ['ci-everything'])

    def test_each_row_carries_what_the_token_page_already_shows_and_nothing_secret(self):
        from datetime import datetime
        self.tokens['portfolio'].last_used_at = datetime(2026, 9, 29, 8, 0)
        self.db.session.commit()
        coverage = svc.tokens_covering(self.db.session, self.admin, 'contoso', 'contoso-engine')
        first = coverage.tokens[0]
        self.assertEqual(first.name, 'ci-contoso', 'the most recently used first')
        self.assertEqual((first.prefix, first.scopes, first.last_used_at), (self.tokens['portfolio'].token_prefix,
                                                                            ('import',), datetime(2026, 9, 29, 8, 0)))
        self.assertEqual(first.scope, {'all_projects': False, 'projects': [], 'portfolios': ['contoso'],
                                       'scanning_without_projects': False})
        self.assertTrue(first.prefix.startswith('sec_live_'))
        self.assertEqual(len(first.prefix), 12)
        for row in coverage.tokens:
            self.assertFalse(hasattr(row, 'token_hash'))
            self.assertNotIn(self.tokens['portfolio'].token_hash, repr(row))
        by_name = {t.name: t for t in coverage.tokens}
        self.assertEqual(by_name['ci-engine'].scopes, ('read', 'import'))
        self.assertEqual(by_name['ci-engine'].scope['projects'], ['contoso-engine'])
        self.assertTrue(by_name['ci-everything'].scope['all_projects'])

    def test_the_shared_key_is_reported_not_listed(self):
        coverage = svc.tokens_covering(self.db.session, self.admin, 'contoso', 'contoso-engine')
        self.assertTrue(coverage.shared_key, 'the suite sets API_KEY')
        self.assertNotIn('legacy', [t.prefix for t in coverage.tokens])
        with mock.patch('services.settings_service.SettingsService.get', return_value=None):
            self.assertFalse(svc.tokens_covering(self.db.session, self.admin, 'contoso', 'x').shared_key)

    def test_only_admin_and_security_admin_get_the_list(self):
        for user in (self.admin, self.sec):
            self.assertIsNotNone(svc.tokens_covering(self.db.session, user, 'contoso', 'contoso-engine'))
            self.assertTrue(svc.can_manage_tokens(user))
        for user in (self.po, self.dev, None):
            self.assertIsNone(svc.tokens_covering(self.db.session, user, 'contoso', 'contoso-engine'))
            self.assertFalse(svc.can_manage_tokens(user))

    # -- naming -----------------------------------------------------------------------------------------------

    def test_the_suggested_name_is_the_ci_tool_and_the_project_and_is_never_taken(self):
        self.assertEqual(svc.suggest_token_name(self.db.session, 'gitlab', 'contoso-engine'), 'gitlab-contoso-engine')
        self.make('gitlab-contoso-engine', 'import', all_projects=True)
        self.assertEqual(svc.suggest_token_name(self.db.session, 'gitlab', 'contoso-engine'),
                         'gitlab-contoso-engine-2')
        self.make('gitlab-contoso-engine-2', 'import', all_projects=True)
        self.assertEqual(svc.suggest_token_name(self.db.session, 'gitlab', 'contoso-engine'),
                         'gitlab-contoso-engine-3')
        self.assertEqual(svc.suggest_token_name(self.db.session, 'curl', ''), 'curl-pipeline')

    def test_a_long_project_name_is_cut_to_the_column_and_stays_unique(self):
        first = svc.suggest_token_name(self.db.session, 'gitlab', 'p' * 300)
        self.assertEqual(len(first), 100)
        self.make(first, 'import', all_projects=True)
        second = svc.suggest_token_name(self.db.session, 'gitlab', 'p' * 300)
        self.assertEqual((len(second), second.endswith('-2')), (100, True))
        self.assertNotEqual(first, second)

    def test_a_percent_or_underscore_in_a_project_name_does_not_widen_the_match(self):
        self.make('gitlab-a_b', 'import', all_projects=True)
        self.assertEqual(svc.suggest_token_name(self.db.session, 'gitlab', 'a%b'), 'gitlab-a%b')
        self.assertEqual(svc.suggest_token_name(self.db.session, 'gitlab', 'axb'), 'gitlab-axb')

    # -- create_pipeline_token --------------------------------------------------------------------------------

    def create(self, user=None, name='gitlab-contoso-engine', product=None):
        return svc.create_pipeline_token(self.db.session, user or self.admin, name=name,
                                         product_id=(product or self.contoso).id)

    def audit_rows(self):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='create_api_token').order_by(AuditLog.id).all()

    def test_the_token_has_the_import_scope_and_one_row_for_the_chosen_product(self):
        from models import ApiToken, ApiTokenScope
        from services.api_token_service import hash_token
        issued = self.create()
        self.assertRegex(issued.raw, r'^sec_live_[0-9a-f]{40}$')
        row = self.db.session.query(ApiToken).filter_by(name='gitlab-contoso-engine').one()
        self.assertEqual((row.scopes, row.all_projects, row.is_active, row.created_by_email),
                         ('import', False, True, 't-admin@example.com'))
        self.assertEqual(row.token_hash, hash_token(issued.raw))
        self.assertEqual(row.token_prefix, issued.raw[:12])
        scope_rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=row.id).all()
        self.assertEqual([(r.project_id, r.portfolio_id) for r in scope_rows], [(None, self.contoso.id)])
        self.assertEqual(issued.name, 'gitlab-contoso-engine')

    def test_it_can_import_into_the_product_and_nothing_else(self):
        from services.api_token_service import token_allows_import, token_has_scope
        issued = self.create()
        token = issued.token
        self.assertTrue(token_has_scope(token, 'import'))
        self.assertFalse(token_has_scope(token, 'read'))
        self.assertFalse(token_has_scope(token, 'scan'))
        for project in ('contoso-engine', 'contoso-gateway', 'contoso-brand-new'):
            self.assertTrue(token_allows_import(self.db.session, token, project, 'contoso'), project)
        self.assertFalse(token_allows_import(self.db.session, token, 'shop-web', 'shop'))
        self.assertIn('gitlab-contoso-engine', self.names('contoso', 'contoso-brand-new'))
        self.assertNotIn('gitlab-contoso-engine', self.names('shop', 'shop-web'))

    def test_the_raw_value_is_returned_once_and_written_nowhere(self):
        import logging
        from models import ApiToken, AuditLog
        from services.api_token_service import hash_token
        records = []
        handler = logging.Handler(level=logging.DEBUG)
        handler.emit = records.append
        root = logging.getLogger()
        level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(handler)
        try:
            issued = self.create()
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        for record in records:
            for text in (record.getMessage(), str(record.args), str(record.exc_info)):
                self.assertNotIn(issued.raw, text)
                self.assertNotIn(hash_token(issued.raw), text)
        self.assertNotIn(issued.raw, repr(issued))
        self.assertNotIn(issued.raw, str(issued))
        self.assertNotIn(hash_token(issued.raw), repr(issued))
        self.db.session.expire_all()
        for log in self.db.session.query(AuditLog).all():
            for value in (log.detail, log.action, log.target_id, log.user_name, log.user_email):
                self.assertNotIn(issued.raw, value or '')
                self.assertNotIn(hash_token(issued.raw), value or '')
        for token in self.db.session.query(ApiToken).all():
            self.assertNotEqual(token.token_hash, issued.raw)
            self.assertNotIn(issued.raw, ' '.join(str(v) for v in (token.name, token.token_prefix, token.scopes)))

    def test_the_audit_row_is_the_one_the_api_tokens_page_writes(self):
        issued = self.create(self.sec)
        (row,) = self.audit_rows()
        self.assertEqual((row.target_type, row.target_id), ('api_token', str(issued.token.id)))
        self.assertEqual((row.actor_type, row.user_id, row.user_role), ('human', 't-sec', 'sec_admin'))
        self.assertEqual(row.detail, (f"Created API token 'gitlab-contoso-engine' with scopes 'import'; "
                                      f"all_projects=False, project_ids=[], portfolio_ids=[{self.contoso.id}]"))

    def test_the_detail_has_the_shape_the_route_gives_for_the_same_token(self):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = 't-admin'
            session['_fresh'] = True
        from flask import g
        client.post('/config/api-tokens/create', follow_redirects=True,
                    data={'name': 'by-route', 'scopes': ['import'], 'portfolio_ids': [str(self.contoso.id)]})
        self.create(name='by-wizard')
        by_route, by_wizard = self.audit_rows()
        self.assertEqual(by_route.detail.replace('by-route', 'NAME'), by_wizard.detail.replace('by-wizard', 'NAME'))
        for field_name in ('action', 'target_type', 'actor_type', 'user_id', 'user_role', 'user_email'):
            self.assertEqual(getattr(by_route, field_name), getattr(by_wizard, field_name), field_name)

    def test_only_admin_and_security_admin_may_make_one(self):
        from models import ApiToken
        before = self.db.session.query(ApiToken).count()
        for user in (self.po, self.dev, None):
            with self.assertRaises(svc.TokenNotAllowed):
                svc.create_pipeline_token(self.db.session, user, name='nope', product_id=self.contoso.id)
        self.assertEqual(self.db.session.query(ApiToken).count(), before)
        self.assertEqual(self.audit_rows(), [])
        self.create(self.sec, name='by-sec')
        self.assertEqual(self.db.session.query(ApiToken).count(), before + 1)

    def test_a_name_or_product_that_cannot_work_is_refused_with_a_message_and_no_token(self):
        from models import ApiToken
        from utils.errors import AdminInputError
        before = self.db.session.query(ApiToken).count()
        cases = [
            (dict(name=''), 'Token name is required.'),
            (dict(name='   '), 'Token name is required.'),
            (dict(name='x' * 101), 'A token name may have at most 100 characters.'),
            (dict(name='ci-engine'), 'A token named ci-engine already exists. Choose another name.'),
        ]
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(AdminInputError) as raised:
                svc.create_pipeline_token(self.db.session, self.admin, product_id=self.contoso.id, **kwargs)
            self.assertEqual(str(raised.exception), message)
            self.assertEqual(raised.exception.user_message(), message)
        gone = 'A selected project or product no longer exists; choose again.'
        for product_id in (None, '', 'abc', 999999, '999999', 0):
            with self.subTest(product_id=product_id), self.assertRaises(AdminInputError) as raised:
                svc.create_pipeline_token(self.db.session, self.admin, name='fine', product_id=product_id)
            self.assertEqual(str(raised.exception), gone)
        self.assertEqual(self.db.session.query(ApiToken).count(), before)
        self.assertEqual(self.audit_rows(), [])

    def test_a_product_id_sent_as_text_is_accepted(self):
        issued = svc.create_pipeline_token(self.db.session, self.admin, name='as-text', product_id=str(self.contoso.id))
        self.assertEqual(issued.name, 'as-text')

    def test_a_name_taken_between_the_check_and_the_insert_gets_the_same_answer(self):
        from models import ApiToken
        from utils.errors import AdminInputError
        with mock.patch.object(svc, '_name_taken', return_value=False):
            with self.assertRaises(AdminInputError) as raised:
                self.create(name='ci-engine')          # the database's own unique constraint answers
        self.assertEqual(str(raised.exception), 'A token named ci-engine already exists. Choose another name.')
        self.assertEqual(self.db.session.query(ApiToken).filter_by(name='ci-engine').count(), 1)
        self.assertEqual(self.audit_rows(), [])
        self.create(name='still-works')                # the session was rolled back and is usable

    def test_another_database_error_is_not_taken_for_a_lost_race(self):
        from sqlalchemy.exc import IntegrityError
        failure = IntegrityError('insert', {}, SimpleNamespace(pgcode='23503'))
        with mock.patch('services.api_token_service.generate_api_token', side_effect=failure):
            with self.assertRaises(IntegrityError):
                self.create(name='fk-problem')
        self.assertEqual(self.audit_rows(), [])


class ClassDbCase(unittest.TestCase):
    """One schema for every test of the class, for cases that only read. A test leaves nothing behind: its session is
    rolled back."""

    @classmethod
    def setUpClass(cls):
        cls.app = new_app()
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        cls.db = db
        cls.seed = Seeder(db)
        try:
            cls.seed_data()
        except BaseException:
            db.session.remove()
            cls.ctx.pop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    @classmethod
    def seed_data(cls):
        raise NotImplementedError

    def tearDown(self):
        self.db.session.rollback()


class BuildTest(ClassDbCase):
    """`build()`: the query in, the next step or the generated code out."""

    @classmethod
    def seed_data(cls):
        from datetime import datetime, timedelta
        from models.native import NativeProjectMember
        s = cls.seed
        s.defaults()
        cls.contoso, cls.shop = s.product('contoso'), s.product('shop')
        cls.engine = s.project('contoso-anomaly-engine', cls.contoso)
        cls.gateway = s.project('contoso-gateway', cls.contoso)
        cls.web = s.project('shop-web', cls.shop)
        cls.tag = s.environment(cls.engine, 'Tag Release')
        cls.main = s.environment(cls.engine, 'main')
        cls.gateway_main = s.environment(cls.gateway, 'main')
        s.environment(cls.web, 'prod')
        cls.admin, cls.dev, cls.nobody = s.user('b-admin', 'admin'), s.user('b-dev'), s.user('b-nobody')
        cls.db.session.add(NativeProjectMember(product_id=cls.engine.id, user_id=cls.dev.id,
                                               access_level='developer'))
        now = datetime(2026, 9, 20, 12, 0, 0)
        trivy = s.tool('Trivy Scan')
        s.upload(cls.tag, trivy, title='Trivy Container Scan', service='engine-svc', when=now - timedelta(days=1),
                 build_id='4127')
        s.upload(cls.tag, trivy, title='Trivy Scan', service='anomaly-engine', when=now - timedelta(days=10))
        s.upload(cls.gateway_main, trivy, title='Gateway Internal Scan', service='gw-internal', when=now)
        cls.db.session.commit()

    # -- helpers ----------------------------------------------------------------------------------------------

    def query(self, **overrides):
        base = {'ci': 'gitlab', 'scanner': 'Trivy Scan', 'product_id': str(self.contoso.id),
                'project': 'contoso-anomaly-engine', 'environment': 'Tag Release'}
        base.update(overrides)
        return {k: v for k, v in base.items() if v is not None}

    def build(self, user=None, **overrides):
        return svc.build(self.db.session, user or self.admin, self.query(**overrides))

    def fields(self, result):
        return {e.field: e for e in result.errors}

    def direct(self, scanner, target, mode, identity, **kwargs):
        recipe = ci_recipes.recipe_for(scanner)
        return gen.generate(recipe, identity=identity, target=target, mode=mode, **kwargs)

    # -- the steps --------------------------------------------------------------------------------------------

    def test_step_one_until_a_ci_tool_is_chosen(self):
        result = svc.build(self.db.session, self.admin, {})
        self.assertEqual((result.step, result.target, result.scanner), (1, None, None))
        self.assertEqual([(e.field, e.kind) for e in result.errors], [('ci', 'missing')])
        result = svc.build(self.db.session, self.admin, {'ci': 'circleci'})
        self.assertEqual((result.step, [(e.field, e.kind) for e in result.errors]), (1, [('ci', 'invalid')]))
        self.assertEqual(svc.build(self.db.session, self.admin, None).step, 1)

    def test_step_two_until_a_scanner_the_installation_accepts_is_chosen(self):
        result = svc.build(self.db.session, self.admin, {'ci': 'gitlab'})
        self.assertEqual((result.step, result.target.key, result.scanner), (2, 'gitlab', None))
        self.assertEqual([(e.field, e.kind) for e in result.errors], [('scanner', 'missing')])
        result = svc.build(self.db.session, self.admin, {'ci': 'GitLab', 'scanner': 'Nope Scan'})
        self.assertEqual((result.step, [(e.field, e.kind) for e in result.errors]), (2, [('scanner', 'invalid')]))

    def test_a_scanner_may_be_named_by_its_slug_or_an_alias(self):
        for value in ('trivy-scan', 'TRIVY SCAN', 'Trivy Scan'):
            self.assertEqual(self.build(scanner=value).scanner.name, 'Trivy Scan')
        self.assertEqual(self.build(scanner='Fortify').scanner.name, 'Fortify Scan')

    def test_step_three_until_the_names_are_complete_and_a_link_does_not_scold(self):
        result = svc.build(self.db.session, self.admin, {'ci': 'gitlab', 'scanner': 'Trivy Scan'})
        self.assertEqual(result.step, 3)
        self.assertEqual(self.fields(result)['product_id'].kind, 'missing')
        self.assertEqual({'product_id', 'project', 'environment'}, set(self.fields(result)))
        self.assertEqual(result.visible_errors, [], 'nothing is wrong yet: the reader has not seen the fields')
        submitted = svc.build(self.db.session, self.admin, {'ci': 'gitlab', 'scanner': 'Trivy Scan', 'go': '1'})
        self.assertTrue(submitted.submitted)
        self.assertEqual({e.field for e in submitted.visible_errors}, {'product_id', 'project', 'environment'})
        wrong = self.build(environment='a\nb', go=None)
        self.assertEqual([e.field for e in wrong.visible_errors], ['environment'], 'a wrong value is always shown')

    def test_step_four_holds_exactly_what_the_generator_writes(self):
        result = self.build(scope=['vuln', 'secret'], go='1')
        self.assertEqual((result.step, result.ok, result.errors), (4, True, []))
        identity = Identity('contoso', 'contoso-anomaly-engine', 'Tag Release', 'Trivy Container Scan', 'engine-svc')
        direct = self.direct('Trivy Scan', 'gitlab', 'full', identity, params={'scope': 'vuln,secret'},
                             allow_failure=True)       # K7: the wizard never blocks the pipeline unless told not to
        self.assertTrue(result.allow_failure)
        self.assertEqual(result.generated.text, direct.text)
        off = self.build(scope=['vuln', 'secret'], go='1', noblock='0')
        self.assertFalse(off.allow_failure)
        self.assertEqual(off.generated.text,
                         self.direct('Trivy Scan', 'gitlab', 'full', identity, params={'scope': 'vuln,secret'}).text)
        self.assertEqual(result.generated.filename, direct.filename)
        self.assertEqual(result.generated.warnings, direct.warnings)
        self.assertEqual(result.identity, identity)
        self.assertEqual((result.mode, result.project_exists, result.environment_exists), ('full', True, True))
        self.assertNotRegex(result.generated.text, r'sec_live_[0-9a-f]')

    def test_a_multi_dict_query_is_read_like_a_dict(self):
        from werkzeug.datastructures import MultiDict
        pairs = [('ci', 'github'), ('scanner', 'Trivy Scan'), ('product_id', str(self.contoso.id)),
                 ('project', 'contoso-anomaly-engine'), ('environment', 'Tag Release'), ('mode', 'upload'),
                 ('scope', 'vuln'), ('scope', 'license')]
        result = svc.build(self.db.session, self.admin, MultiDict(pairs))
        self.assertEqual(result.params['scope'], 'vuln,license')
        as_dict = svc.build(self.db.session, self.admin, dict(pairs[:6], scope=['vuln', 'license']))
        self.assertEqual(result.generated.text, as_dict.generated.text)
        self.assertIn("SCAN_SCOPE='vuln,license'", result.generated.text)

    # -- the names --------------------------------------------------------------------------------------------

    def test_a_stream_that_exists_is_continued_unless_a_name_is_given(self):
        self.assertEqual((self.build().identity.test_title, self.build().identity.service),
                         ('Trivy Container Scan', 'engine-svc'))
        both = self.build(test_title='Mine', service='svc')
        self.assertEqual((both.identity.test_title, both.identity.service), ('Mine', 'svc'))
        # One given name does not borrow the other from the stream: the defaults fill the rest.
        title_only = self.build(test_title='Mine')
        self.assertEqual((title_only.identity.test_title, title_only.identity.service), ('Mine', 'anomaly-engine'))
        service_only = self.build(service='svc')
        self.assertEqual((service_only.identity.test_title, service_only.identity.service), ('Trivy Scan', 'svc'))

    def test_the_environments_streams_are_listed_and_the_one_continued_is_marked(self):
        result = self.build()
        self.assertEqual((result.project_id, result.environment_id), (self.engine.id, self.tag.id))
        self.assertEqual([(s.test_title, s.service) for s in result.streams],
                         [('Trivy Container Scan', 'engine-svc'), ('Trivy Scan', 'anomaly-engine')])
        self.assertIs(result.continuing, result.streams[0])
        older = self.build(test_title='Trivy Scan', service='anomaly-engine')
        self.assertIs(older.continuing, older.streams[1])
        fresh = self.build(test_title='Something new', service='engine-svc')
        self.assertEqual(len(fresh.streams), 2)
        self.assertIsNone(fresh.continuing, 'new names start a new stream')
        # A stream is the scanner's: another scanner has none in this environment.
        other = self.build(scanner='Gitleaks Scan')
        self.assertEqual((other.streams, other.continuing), ([], None))

    def test_the_listing_marks_the_stream_build_marks_for_the_same_query(self):
        # F-07: the script's endpoint and the page read "which stream do these names continue" with one function.
        cases = ({}, {'test_title': 'Trivy Scan', 'service': 'anomaly-engine'},
                 {'test_title': 'Something new', 'service': 'engine-svc'}, {'test_title': 'Trivy Scan'},
                 {'service': 'engine-svc'}, {'test_title': 'Trivy Container Scan', 'service': 'engine-svc'})
        for typed in cases:
            with self.subTest(typed=typed):
                query = self.query(**typed)
                built = svc.build(self.db.session, self.admin, query)
                listing = svc.stream_listing(self.db.session, self.admin, query)
                self.assertEqual([(s.test_title, s.service) for s in listing.streams],
                                 [(s.test_title, s.service) for s in built.streams])
                self.assertEqual(None if listing.continuing is None else (listing.continuing.test_title,
                                                                           listing.continuing.service),
                                 None if built.continuing is None else (built.continuing.test_title,
                                                                         built.continuing.service))
        newest = svc.stream_listing(self.db.session, self.admin, self.query())
        self.assertIs(newest.continuing, newest.streams[0])
        older = svc.stream_listing(self.db.session, self.admin, self.query(test_title='Trivy Scan',
                                                                          service='anomaly-engine'))
        self.assertIs(older.continuing, older.streams[1])
        fresh = svc.stream_listing(self.db.session, self.admin, self.query(test_title='Mine', service='mine'))
        self.assertEqual(len(fresh.streams), 2)
        self.assertIsNone(fresh.continuing)

    def test_a_new_environment_or_project_has_no_ids_and_no_streams(self):
        new_env = self.build(environment='nightly')
        self.assertEqual((new_env.project_id, new_env.environment_id, new_env.streams, new_env.continuing),
                         (self.engine.id, None, [], None))
        new_project = self.build(project='contoso-brand-new')
        self.assertEqual((new_project.project_id, new_project.environment_id, new_project.streams), (None, None, []))
        wrong_product = self.build(product_id=str(self.shop.id))
        self.assertEqual((wrong_product.project_exists, wrong_product.project_id, wrong_product.environment_id,
                          wrong_product.environment_exists, wrong_product.streams), (True, None, None, None, []))
        self.assertIn('project', self.fields(wrong_product))

    def test_a_typed_name_shows_nothing_of_a_project_the_user_may_not_see(self):
        typed = dict(project='contoso-gateway', environment='main')
        admin = self.build(**typed)
        self.assertEqual((admin.project_id, admin.environment_id), (self.gateway.id, self.gateway_main.id))
        self.assertEqual([(s.test_title, s.service) for s in admin.streams], [('Gateway Internal Scan', 'gw-internal')])
        self.assertEqual((admin.identity.test_title, admin.identity.service), ('Gateway Internal Scan', 'gw-internal'))
        # `dev` has a grant on the engine only: the gateway is a sibling in the same Product.
        dev = self.build(self.dev, **typed)
        self.assertTrue(dev.ok, 'they may still generate the code: the token decides what it can do')
        self.assertEqual((dev.project_exists, dev.project_id, dev.environment_exists, dev.environment_id),
                         (True, None, None, None))
        self.assertEqual((dev.streams, dev.continuing), ([], None))
        self.assertEqual((dev.identity.test_title, dev.identity.service), ('Trivy Scan', 'gateway'))
        self.assertNotIn('Gateway Internal Scan', dev.generated.text)
        self.assertNotIn('gw-internal', dev.generated.text)
        # Not even a near-miss of an environment name: that is the project's data too.
        # (ONB-01 part 5: it reads like a free Project name, so there is the one note about the Project and none about
        # the environment.)
        (dev_note,) = self.build(self.dev, project='contoso-gateway', environment='Main').notes
        self.assertIn('not a Project of contoso yet', dev_note)
        self.assertNotIn('nvironment', dev_note)
        self.assertEqual(len(self.build(self.admin, project='contoso-gateway', environment='Main').notes), 1)
        self.assertNotIn('Gateway Internal Scan', repr(dev))

    def test_without_a_stream_the_names_default_from_the_scanner_and_the_project(self):
        result = self.build(environment='main')
        self.assertEqual((result.identity.test_title, result.identity.service), ('Trivy Scan', 'anomaly-engine'))
        self.assertEqual((result.project_exists, result.environment_exists), (True, True))
        other = self.build(scanner='Gitleaks Scan', environment='Tag Release')
        self.assertEqual((other.identity.test_title, other.identity.service), ('Gitleaks Scan', 'anomaly-engine'))

    def test_a_new_project_and_a_new_environment_are_allowed_and_reported_as_new(self):
        result = self.build(project='contoso-brand-new', environment='nightly')
        self.assertTrue(result.ok)
        self.assertEqual((result.project_exists, result.environment_exists), (False, False))
        self.assertEqual((result.identity.test_title, result.identity.service), ('Trivy Scan', 'brand-new'))
        self.assertEqual(len(result.notes), 1, 'ONB-01 part 5: a new Project is said to be new; the Environment is not')
        self.assertIn('contoso-brand-new is a new Project in contoso', result.notes[0])

    def test_an_environment_that_looks_like_a_typo_is_noted_but_not_refused(self):
        result = self.build(environment='tag-release')
        self.assertTrue(result.ok)
        self.assertFalse(result.environment_exists)
        self.assertEqual(len(result.notes), 1)
        self.assertIn('Tag Release', result.notes[0])
        self.assertIn('contoso-anomaly-engine', result.notes[0])
        self.assertEqual(self.build(environment='staging').notes, [])

    def test_a_new_project_name_is_noted_with_the_products_visible_projects_that_look_like_it(self):
        typo = self.build(project='contoso-anomaly-engin')
        self.assertTrue(typo.ok)
        self.assertEqual(len(typo.notes), 1)
        self.assertIn('contoso-anomaly-engin is a new Project in contoso', typo.notes[0])
        self.assertIn('Projects with a similar name already exist: contoso-anomaly-engine.', typo.notes[0])
        self.assertIn('creates a second Project', typo.notes[0])
        cased = self.build(project='Contoso_Gateway')
        self.assertIn('similar name already exist: contoso-gateway.', cased.notes[0])
        plain = self.build(project='zz-unrelated')
        self.assertEqual(len(plain.notes), 1)
        self.assertIn('zz-unrelated is not a Project of contoso yet: the first upload creates it', plain.notes[0])
        self.assertNotIn('similar', plain.notes[0])
        self.assertEqual(self.build().notes, [], 'an existing Project is no news')

    def test_the_new_project_note_never_names_a_project_the_user_may_not_see(self):
        # dev has a grant on the anomaly engine only: the gateway is the admins' data.
        seen = self.build(self.dev, project='contoso-gatewa')
        self.assertEqual(len(seen.notes), 1)
        self.assertNotIn('contoso-gateway', seen.notes[0])
        self.assertIn('not a Project of contoso yet', seen.notes[0])
        admin = self.build(self.admin, project='contoso-gatewa')
        self.assertIn('similar name already exist: contoso-gateway.', admin.notes[0])
        # The gateway itself reads like a free name to dev, whose request then does not say it exists.
        own = self.build(self.dev, project='contoso-gateway')
        self.assertEqual(len(own.notes), 1)
        self.assertNotIn('similar', own.notes[0])
        self.assertIn('not a Project of contoso yet', own.notes[0])

    def test_a_project_of_another_product_gets_its_error_and_no_new_project_note(self):
        result = self.build(project='shop-web')
        self.assertEqual({e.field for e in result.errors}, {'project'})
        self.assertEqual(result.notes, [])

    def _definition(self, **kwargs):
        from models.manual_scan import ScanDefinition
        values = dict(name='trivy-default', scanner='Trivy', options={}, extra_args=[], scope_paths=[], enabled=True,
                      project_id=self.engine.id)
        values.update(kwargs)
        row = ScanDefinition(**values)
        self.db.session.add(row)
        self.db.session.flush()
        return row

    def test_the_wizard_counts_the_turned_on_scan_definitions_of_an_existing_project(self):
        from datetime import datetime
        self.assertEqual(self.build().definitions, 0)
        own = self._definition()
        self.assertEqual(self.build().definitions, 1)
        self._definition(name='gitleaks-default', scanner='Gitleaks')
        self.assertEqual(self.build().definitions, 1, 'ONB-01-F1: only the chosen scanner (Trivy) counts')
        self._definition(name='trivy-second')
        self.assertEqual(self.build().definitions, 2)
        self._definition(name='off', enabled=False)
        self.assertEqual(self.build().definitions, 2, 'a turned-off definition is not one a run can use')
        own.deleted_at = datetime(2026, 10, 1)
        self.db.session.flush()
        self.assertEqual(self.build().definitions, 1, 'a deleted one is gone')
        self.assertEqual(self.build(project='contoso-gateway').definitions, 0, 'definitions are per Project')
        self.assertEqual(self.build(project='contoso-brand-new').definitions, 0, 'a new Project has none')

    def test_a_products_template_counts_for_each_of_its_projects(self):
        self._definition(project_id=None, product_type_id=self.contoso.id, name='product-wide')
        self.assertEqual(self.build().definitions, 1)
        self.assertEqual(self.build(project='contoso-gateway').definitions, 1)
        self.assertEqual(self.build(product_id=str(self.shop.id), project='shop-web').definitions, 0)

    def test_the_definition_count_does_not_reach_a_user_who_cannot_see_the_project(self):
        self._definition(project_id=self.gateway.id)
        self.assertEqual(self.build(self.admin, project='contoso-gateway').definitions, 1)
        self.assertEqual(self.build(self.dev, project='contoso-gateway').definitions, 0)

    def test_runner_tags_are_read_for_gitlab_only_and_checked(self):
        result = self.build(runner_tags='docker, linux')
        self.assertTrue(result.ok)
        self.assertEqual(result.runner_tags, 'docker, linux')
        self.assertEqual(result.generated.text.count("  tags:\n    - 'docker'\n    - 'linux'\n"), 2)
        self.assertEqual(self.build().runner_tags, '')
        self.assertNotIn('tags:', self.build().generated.text)
        github = self.build(ci='github', runner_tags='docker')
        self.assertEqual(github.runner_tags, '', 'only GitLab has them')
        self.assertEqual(github.generated.text, self.build(ci='github').generated.text)
        for bad, needle in (('a b', 'Each runner tag'), (','.join(f't{i}' for i in range(11)), 'at most 10 tags'),
                            ('a\nb', 'control character')):
            with self.subTest(bad):
                result = self.build(runner_tags=bad)
                self.assertEqual((result.step, result.generated), (3, None))
                (error,) = result.errors
                self.assertEqual(error.field, 'runner_tags')
                self.assertIn(needle, error.message)

    def test_the_regenerate_address_of_the_agent_file_carries_the_runner_tags(self):
        from services import agent_instructions
        result = self.build(runner_tags='docker,linux')
        self.assertIn('runner_tags=docker%2Clinux', agent_instructions._regenerate_url(result, 'https://x.example'))
        self.assertNotIn('runner_tags', agent_instructions._regenerate_url(self.build(), 'https://x.example'))

    def test_a_renamed_project_and_environment_still_resolve_by_their_old_names(self):
        from models.native import NativeEnvironmentNameHistory, NativeProjectNameHistory
        self.db.session.add(NativeProjectNameHistory(product_id=self.engine.id, old_name='contoso-old-engine'))
        self.db.session.add(NativeEnvironmentNameHistory(environment_id=self.tag.id, old_name='Old Release'))
        self.db.session.flush()
        result = self.build(project='contoso-old-engine', environment='Old Release')
        self.assertEqual((result.project_exists, result.environment_exists), (True, True))
        self.assertEqual(result.identity.test_title, 'Trivy Container Scan')
        self.assertEqual(result.notes, [])

    def test_a_project_that_belongs_to_another_product_is_refused(self):
        result = self.build(product_id=str(self.shop.id))
        self.assertEqual(self.fields(result)['project'].kind, 'invalid')
        self.assertEqual((result.step, result.generated), (3, None))
        self.assertIn('another Product', self.fields(result)['project'].message)

    def test_the_deep_link_fills_what_the_names_leave_out(self):
        link = {'ci': 'gitlab', 'scanner': 'Trivy Scan', 'project_id': str(self.engine.id), 'mode': 'upload'}
        result = svc.build(self.db.session, self.admin, link)
        self.assertEqual(result.step, 3)
        self.assertEqual((result.product, result.identity.project_name), ({'id': self.contoso.id, 'name': 'contoso'},
                                                                          'contoso-anomaly-engine'))
        self.assertEqual(set(self.fields(result)), {'environment'})
        self.assertEqual(result.mode, 'upload')
        done = svc.build(self.db.session, self.admin, dict(link, environment_id=str(self.tag.id)))
        self.assertTrue(done.ok)
        self.assertEqual(done.identity.environment, 'Tag Release')
        # Given names win over the ids.
        named = svc.build(self.db.session, self.admin, dict(link, project='contoso-gateway', environment='main'))
        self.assertEqual(named.identity.project_name, 'contoso-gateway')

    def test_an_environment_id_alone_names_its_project_too(self):
        result = svc.build(self.db.session, self.admin, {'ci': 'gitlab', 'scanner': 'Trivy Scan',
                                                          'environment_id': str(self.tag.id)})
        self.assertEqual((result.identity.project_name, result.identity.environment, result.product['name']),
                         ('contoso-anomaly-engine', 'Tag Release', 'contoso'))

    def test_an_environment_of_another_project_is_not_used(self):
        result = svc.build(self.db.session, self.admin, {'ci': 'gitlab', 'scanner': 'Trivy Scan',
                                                          'project_id': str(self.web.id),
                                                          'environment_id': str(self.tag.id)})
        self.assertEqual(result.identity.environment, '')
        self.assertIn('environment', self.fields(result))

    # -- who may use which Product ----------------------------------------------------------------------------

    def test_a_user_may_name_a_product_they_have_a_grant_in_and_no_other(self):
        self.assertTrue(self.build(self.dev).ok)
        other = self.build(self.dev, product_id=str(self.shop.id), project='shop-web', environment='prod')
        self.assertEqual(self.fields(other)['product_id'].kind, 'invalid')
        self.assertIsNone(other.product)
        self.assertIsNone(other.generated)
        self.assertEqual(self.fields(self.build(self.nobody))['product_id'].kind, 'invalid')
        for bad in ('abc', '0', '-3', '999999'):
            self.assertIn('product_id', self.fields(self.build(product_id=bad)), bad)

    def test_a_missing_product_and_a_hidden_one_read_the_same(self):
        hidden = self.fields(self.build(self.dev, product_id=str(self.shop.id), project='shop-web'))['product_id']
        missing = self.fields(self.build(self.dev, product_id='999999', project='shop-web'))['product_id']
        self.assertEqual(hidden.message, missing.message)

    def test_the_deep_link_ignores_a_project_the_user_cannot_see(self):
        link = {'ci': 'gitlab', 'scanner': 'Trivy Scan', 'project_id': str(self.web.id)}
        result = svc.build(self.db.session, self.dev, link)
        self.assertIsNone(result.product)
        self.assertEqual(result.identity.project_name, '')
        self.assertIn('product_id', self.fields(result))
        self.assertEqual(svc.build(self.db.session, self.admin, link).identity.project_name, 'shop-web')

    # -- mode and options -------------------------------------------------------------------------------------

    def test_the_mode_defaults_to_running_the_scanner_where_it_can_and_a_link_that_asks_for_more_is_answered(self):
        self.assertEqual(self.build().mode, 'full')
        self.assertEqual(self.build(mode='upload').mode, 'upload')
        self.assertEqual(self.build(mode='sideways').mode, 'full')
        upload_only = self.build(scanner='Fortify Scan')
        self.assertEqual((upload_only.mode, upload_only.notes), ('upload', []))
        asked = self.build(scanner='Fortify Scan', mode='full')
        self.assertEqual(asked.mode, 'upload')
        self.assertEqual(len(asked.notes), 1)
        self.assertIn('Fortify Scan', asked.notes[0])
        self.assertTrue(asked.ok)

    def test_curl_only_uploads_whatever_the_link_asks(self):
        result = self.build(ci='curl', mode='full')
        self.assertEqual(result.mode, 'upload')
        self.assertEqual(len(result.notes), 1)
        self.assertIn('curl', result.notes[0])
        self.assertTrue(result.generated.filename.endswith('-upload.txt'))
        plain = self.build(ci='curl')
        self.assertEqual((plain.mode, plain.notes), ('upload', []))

    def test_a_scanner_that_never_closes_keeps_the_generators_own_warning(self):
        result = self.build(scanner='Trufflehog Scan', close='1')
        self.assertTrue(result.ok)
        self.assertFalse(result.generated.close_old_findings)
        self.assertTrue(any('never closes findings' in w for w in result.generated.warnings))
        for value, expected in (('1', True), ('true', True), ('0', False), ('off', False)):
            self.assertIs(self.build(close=value).close, expected)
        self.assertIsNone(self.build().close)
        self.assertIsNone(self.build(close='maybe').close)

    def test_the_options_reach_the_generator(self):
        result = self.build(severity='high', noreact='1', report='out/trivy.json', mode='upload')
        text = result.generated.text
        self.assertIn("minimum_severity=High", text)
        self.assertIn('do_not_reactivate=true', text)
        self.assertIn("REPORT='out/trivy.json'", text)
        self.assertEqual((result.severity, result.do_not_reactivate, result.report), ('high', True, 'out/trivy.json'))

    def test_a_scanner_list_left_empty_is_refused_but_an_absent_one_takes_the_default(self):
        absent = self.build()
        self.assertEqual(absent.params['scope'], None)
        self.assertIn("SCAN_SCOPE='vuln,secret'", absent.generated.text)
        for empty in ('', ['']):
            result = self.build(scope=empty)
            self.assertEqual(self.fields(result)['scope'].kind, 'missing', empty)
            self.assertIsNone(result.generated)
            self.assertEqual(result.step, 3)
        self.assertIn('scope', self.fields(self.build(scope='vuln,rce')))
        self.assertTrue(self.build(scope=['', 'secret']).ok)

    def test_a_scanner_that_needs_an_address_asks_for_it(self):
        result = self.build(scanner='ZAP Scan')
        self.assertEqual(self.fields(result)['url'].kind, 'missing')
        self.assertTrue(self.build(scanner='ZAP Scan', url='https://app.example.com').ok)
        self.assertIn('url', self.fields(self.build(scanner='ZAP Scan', url='javascript:alert(1)')))

    def test_every_rule_of_the_generator_stops_the_build_with_a_message_for_its_field(self):
        cases = {
            'environment': dict(environment='a\nb'),
            'project': dict(project=''),
            'service': dict(service='x' * 201),
            'test_title': dict(test_title='x' * 256),
            'target': dict(target='-rf'),
            'severity': dict(severity='severe'),
            'report': dict(report='a b'),
        }
        for field_name, overrides in cases.items():
            with self.subTest(field=field_name):
                result = self.build(**overrides)
                self.assertIn(field_name, self.fields(result))
                self.assertIsNone(result.generated)
                self.assertEqual(result.step, 3)
                self.assertTrue(self.fields(result)[field_name].message)

    def test_a_service_the_database_would_refuse_is_caught_here_and_a_longer_title_is_not(self):
        at_limit = self.build(service='s' * 200)
        self.assertTrue(at_limit.ok)
        over = self.build(service='s' * 201)
        self.assertEqual(self.fields(over)['service'].message, 'Service is longer than 200 characters.')
        # The generator alone would have accepted it: the rule is the wizard's own.
        self.assertEqual(svc.validate_selection(ci_recipes.RECIPES['Trivy Scan'], target='gitlab', mode='full',
                                                identity=over.identity, dashboard_url='https://x.example'), [])

    def test_names_that_look_like_code_are_generated_exactly_as_the_generator_writes_them(self):
        typed = {'project': '@/etc/passwd', 'environment': '<file;type=text/html',
                 'test_title': 'Güvenlik taraması; İşçi ğüşıöç  two  spaces', 'service': "svc'; touch pwned-svc; echo '"}
        for ci in gen.TARGETS:
            with self.subTest(ci=ci):
                result = self.build(ci=ci, mode='upload', **typed)
                self.assertTrue(result.ok, [e.message for e in result.errors])
                identity = Identity('contoso', typed['project'], typed['environment'], typed['test_title'],
                                    typed['service'])
                # The wizard builds with never-block on (ONB-01 part 4, K7), so the reference call says so too.
                self.assertEqual(result.generated.text,
                                 self.direct('Trivy Scan', ci, 'upload', identity, allow_failure=True).text)
                self.assertFalse(result.project_exists)        # no such project: the upload would create it

    # -- the installation -------------------------------------------------------------------------------------

    def test_an_address_the_generator_cannot_write_leaves_nothing_to_correct_in_the_form(self):
        bad = svc.DashboardStatus('ftp://intranet', True, False)
        with mock.patch.object(svc, 'dashboard_status', return_value=bad):
            result = self.build()
        self.assertEqual(set(self.fields(result)), {'dashboard_url'})
        self.assertEqual((result.step, result.generated, result.ok), (4, None, False))
        self.assertIn('Dashboard URL', result.errors[0].message)
        self.assertEqual(result.visible_errors, result.errors)

    def test_an_unset_address_is_written_as_the_localhost_fallback_and_says_so(self):
        def unset(settings=None, app=None, fallback='http://localhost:5001'):
            return fallback

        with mock.patch('services.settings_service.get_dashboard_url', side_effect=unset):
            status = svc.dashboard_status()
            result = self.build()
        self.assertEqual(status, svc.DashboardStatus('http://localhost:5001', False, True))
        self.assertFalse(result.dashboard.configured)
        self.assertIn('http://localhost:5001', result.generated.text)

    def test_a_configured_address_is_the_one_written(self):
        with mock.patch('services.settings_service.get_dashboard_url', return_value='https://secops.example.com/'):
            result = self.build()
        self.assertEqual(result.dashboard, svc.DashboardStatus('https://secops.example.com', True, True))
        self.assertIn('https://secops.example.com', result.generated.text)
        self.assertNotIn('//api/v3', result.generated.text)

    def test_a_generator_error_that_gets_through_is_a_reference_and_never_its_text(self):
        with mock.patch.object(gen, 'generate', side_effect=GeneratorError('secret detail of the rule')):
            with self.assertLogs('utils.errors', level='ERROR') as logged:
                result = self.build()
        self.assertEqual((result.step, result.generated), (3, None))
        (error,) = result.errors
        self.assertEqual(error.field, '')
        self.assertRegex(error.message, r'^The pipeline could not be generated \(reference [0-9a-f]{12}\)\.$')
        self.assertNotIn('secret detail', error.message)
        self.assertIn('secret detail of the rule', '\n'.join(logged.output))
        self.assertIn(error.message.split('reference ')[1][:12], '\n'.join(logged.output))

    def test_building_writes_nothing(self):
        from models import ApiToken, AuditLog
        def counts():
            return self.db.session.query(AuditLog).count(), self.db.session.query(ApiToken).count()

        before = counts()
        for overrides in ({}, {'ci': 'curl'}, {'environment': 'nightly'}, {'scope': 'nope'}):
            self.build(**overrides)
        self.assertEqual(counts(), before)
        self.assertFalse(self.db.session.new)
        self.assertFalse(self.db.session.dirty)

    def test_the_query_keys_of_a_recipe_parameter_never_clash_with_the_wizards_own(self):
        self.assertEqual(set(svc.QUERY_KEYS) & {p.name for r in every_recipe() for p in r.params}, set())
        self.assertEqual(len(set(svc.QUERY_KEYS)), len(svc.QUERY_KEYS))

    def test_no_build_carries_a_token(self):
        for scanner in ('Trivy Scan', 'Fortify Scan', 'SARIF'):
            for ci in gen.TARGETS:
                result = self.build(ci=ci, scanner=scanner)
                self.assertTrue(result.ok, [e.message for e in result.errors])
                self.assertNotRegex(result.generated.text, r'sec_live_[0-9a-f]')
                self.assertNotIn('test-secret-token', result.generated.text)


class TurkishMessagesTest(DbCase):
    """The messages of the checks are translated in a Turkish request and formatted with their values."""

    def test_a_turkish_request_gets_turkish_messages_with_the_values_filled_in(self):
        from flask_babel import force_locale
        with self.app.test_request_context(), force_locale('tr'):
            errors = svc.validate_selection(
                ci_recipes.RECIPES['ZAP Scan'], target='shell', mode='upload',
                identity=Identity('', 'p', 'e\nx', 'x' * 256, 's'), params={'url': 'javascript:alert(1)'},
                minimum_severity='severe', report='a b', dashboard_url='ftp://x')
            messages = {e.field: e.message for e in errors}
        self.assertEqual(set(messages), {'product_id', 'environment', 'test_title', 'url', 'severity', 'report',
                                         'dashboard_url'})
        for field_name, message in messages.items():
            with self.subTest(field=field_name):
                self.assertNotIn('%(', message)
                self.assertNotRegex(message, r'\b(is required|may not|must be|is longer than)\b')
        self.assertEqual(messages['product_id'], 'Ürün zorunludur.')
        self.assertEqual(messages['test_title'], 'Akış adı 255 karakterden uzun.')
        self.assertIn('http:// veya https://', messages['url'])
        self.assertIn('Critical', messages['severity'])

    def test_labels_registry_and_summaries_have_their_turkish(self):
        from flask_babel import force_locale
        from services import ci_docs
        from services.locale_service import enum_label
        with self.app.test_request_context(), force_locale('tr'):
            self.assertEqual([enum_label(k, 'ci_mode') for k in ('full', 'upload')],
                             ['Tarayıcıyı çalıştırır', 'Yalnız yükleme'])
            self.assertEqual(enum_label('untried', 'ci_status'), 'Henüz gerçek bir CI\'da denenmedi')
            self.assertEqual(enum_label('sca', 'scanner_category'), 'Bağımlılıklar ve imajlar')
            self.assertEqual(enum_label('secret', 'scanner_category'), 'Gizli bilgiler')
            self.assertEqual(enum_label('never', 'scanner_closing'), 'Bulguları hiçbir zaman kapatmaz')
            self.assertEqual(str(ci_targets.SHELL.label), 'Kabuk betiği')
            self.assertEqual(ci_targets.CURL.label, 'curl')
            turkish = [str(text) for target in ci_targets.REGISTRY
                       for text in (target.description, target.file_hint, target.token_place, target.variable_place,
                                    *target.notes)]
            turkish += [str(text) for text in ci_docs.SUMMARIES.values()]
        with self.app.test_request_context(), force_locale('en'):
            english = [str(text) for target in ci_targets.REGISTRY
                       for text in (target.description, target.file_hint, target.token_place, target.variable_place,
                                    *target.notes)]
            english += [str(text) for text in ci_docs.SUMMARIES.values()]
        self.assertEqual(len(turkish), len(english))
        untranslated = [en for en, tr in zip(english, turkish) if en == tr]
        self.assertEqual(untranslated, [])
        with self.app.test_request_context(), force_locale('tr'):
            self.assertTrue(str(ci_targets.GITLAB.description).startswith('.gitlab-ci.yml dosyanız için iki job'))
            self.assertIn('Pipeline', str(ci_docs.SUMMARIES['Trivy Scan']))
            self.assertNotIn('The pipeline', str(ci_docs.SUMMARIES['Trivy Scan']))
            self.assertEqual(svc.param_label(ci_recipes.RECIPES['Trivy Scan'].params[1]), 'Taranacak dizin')
