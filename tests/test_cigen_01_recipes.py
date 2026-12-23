"""CIGEN-01: the recipe registry and its image setting.

Coverage ties the recipes to the scanner catalog both ways; the image setting (`CI_RECIPE_IMAGE_OVERRIDES`, SET-02
registry, admin only) accepts a JSON object whose keys are recipe names and whose values are image references.
"""
import json
import os
import re
import string
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_recipes
from services import scanner_catalog_service as catalog
from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse

KEY = ci_recipes.IMAGE_OVERRIDES_KEY
_PINNED = re.compile(r'[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}')


class RecipeCoverageTest(unittest.TestCase):

    def test_every_catalog_scanner_has_a_recipe_and_every_recipe_a_catalog_row(self):
        self.assertEqual(set(ci_recipes.RECIPES), {name for name, *_ in catalog.DEFAULT_SCANNERS})

    def test_run_recipes_have_a_pinned_image_and_upload_recipes_say_where_the_report_comes_from(self):
        for name, recipe in ci_recipes.RECIPES.items():
            with self.subTest(name):
                if ci_recipes.FULL in recipe.modes:
                    self.assertRegex(recipe.image, _PINNED)
                    self.assertTrue(registry._IMAGE_REF.fullmatch(recipe.image))
                    self.assertFalse(recipe.source)
                else:
                    self.assertEqual((recipe.image, recipe.command), ('', ''))
                    self.assertTrue(recipe.source)
                self.assertNotIn(0, recipe.findings_exit_codes, '0 is always a clean run')

    def test_command_placeholders_are_the_recipe_params(self):
        for name, recipe in ci_recipes.RECIPES.items():
            if not recipe.command:
                continue
            with self.subTest(name):
                used = {field for _text, field, _spec, _conv in string.Formatter().parse(recipe.command) if field}
                self.assertEqual(used - {'report', 'report_name'}, {p.name for p in recipe.params})
                # The command writes where the script uploads from: {report}/{report_name}, or (KICS) a fixed name.
                stem = recipe.report_file.rsplit('.', 1)[0]
                self.assertTrue(used & {'report', 'report_name'} or f'--output-name {stem} ' in recipe.command)

    def test_the_scanners_that_never_close(self):
        never = {name for name, recipe in ci_recipes.RECIPES.items()
                 if ci_recipes.closes(recipe) == catalog.NEVER_CLOSES}
        self.assertEqual(never, {'Trufflehog Scan', 'Nuclei Scan', 'Burp Scan'})
        self.assertEqual(ci_recipes.closes(ci_recipes.RECIPES['Gitleaks Scan']), catalog.CLOSES_UNLESS_EMPTY)
        self.assertEqual(ci_recipes.closes(ci_recipes.custom_recipe('Acme')), catalog.NEVER_CLOSES)

    def test_the_secret_scanner_redacts_values_and_the_history_scanners_are_the_planned_ones(self):
        """ONB-01 part 4: no secret value in the report artifact or the upload; a full clone for history scanners."""
        command = ci_recipes.RECIPES['Gitleaks Scan'].command
        self.assertIn(' --redact ', command)
        self.assertIn(' --no-banner ', command)
        self.assertEqual({name for name, recipe in ci_recipes.RECIPES.items() if recipe.full_history},
                         {'Gitleaks Scan', 'Trufflehog Scan'})
        self.assertFalse(ci_recipes.SARIF_RECIPE.full_history)
        self.assertFalse(ci_recipes.custom_recipe('Acme').full_history)

    def test_recipe_for_reads_names_like_the_catalog(self):
        self.assertIs(ci_recipes.recipe_for('trivy-scan'), ci_recipes.RECIPES['Trivy Scan'])
        self.assertIs(ci_recipes.recipe_for('sarif'), ci_recipes.SARIF_RECIPE)
        self.assertIsNone(ci_recipes.recipe_for('Acme Scanner'))

    def test_only_gosec_rewrites_paths(self):
        self.assertEqual([n for n, r in ci_recipes.RECIPES.items() if r.writes_absolute_paths], ['Gosec Scanner'])

    def test_the_gosec_command_reports_what_gosec_suppressed(self):
        """PARSE-08-F2: without `-track-suppressions` gosec leaves a `#nosec` issue out of the JSON report, so the
        parser's suppression reading has nothing to read in a generated pipeline. Gosec documents the flag for the JSON
        and SARIF formats (README, "Tracking suppressions"; `cmd/gosec/main.go` at v2.24.6 defines it), so it goes
        with `-fmt=json`."""
        recipe = ci_recipes.RECIPES['Gosec Scanner']
        self.assertEqual(recipe.command, 'gosec -track-suppressions -fmt=json -out={report} -no-fail {target}')
        flags = recipe.command.split()
        self.assertIn('-track-suppressions', flags)
        self.assertIn('-fmt=json', flags)
        self.assertIn('-no-fail', flags, 'findings must not fail the scan job')
        self.assertIn('securego/gosec:2.24.6@', recipe.image, 'the flag is read from the tag the recipe pins')

    def test_no_other_recipe_command_mentions_gosec_flags(self):
        others = [r.command for n, r in ci_recipes.RECIPES.items() if n != 'Gosec Scanner' and r.command]
        self.assertFalse([c for c in others if 'track-suppressions' in c])


class ImageOverrideSettingTest(unittest.TestCase):

    def setUp(self):
        self.spec = registry.spec_for(KEY)

    def test_registered_admin_only_and_not_on_the_old_settings_page(self):
        from routes.config import SETTINGS_KEY_CATEGORY, SETTINGS_META
        self.assertEqual((self.spec.type, self.spec.edit_role, self.spec.group),
                         ('image_map', registry.ADMIN, registry.CI_RECIPES_PAGE))
        self.assertNotIn(KEY, SETTINGS_KEY_CATEGORY)
        self.assertNotIn(KEY, [row[0] for row in SETTINGS_META])
        self.assertFalse(registry.may_edit(self.spec, 'sec_admin'))

    def test_accepts_a_map_of_recipe_names_to_images(self):
        self.assertEqual(parse(self.spec, ''), {})
        self.assertEqual(parse(self.spec, '{}'), {})
        value = {'Trivy Scan': 'mirror.example:5000/aquasec/trivy:0.74.0',
                 'Semgrep': 'mirror.example/semgrep@sha256:' + 'a' * 64}
        self.assertEqual(parse(self.spec, json.dumps(value)), value)
        self.assertEqual(parse(self.spec, registry.stored(self.spec, value)), value)

    def test_refuses_what_is_not_a_recipe_image(self):
        for raw in ('not json', '[]', '"x"', '{"Nope": "a/b:1"}', '{"Fortify Scan": "a/b:1"}',
                    '{"Trivy Scan": "a b"}', '{"Trivy Scan": "$(id)"}', '{"Trivy Scan": 5}',
                    '{"Trivy Scan": "a/b@sha256:short"}', json.dumps({'Trivy Scan': 'a' * 256})):
            with self.subTest(raw):
                with self.assertRaises(SettingValueError):
                    parse(self.spec, raw)

    def test_image_for_prefers_the_override(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        self.assertEqual(ci_recipes.image_for(trivy, {}), trivy.image)
        self.assertEqual(ci_recipes.image_for(trivy, {'Trivy Scan': 'm/t:1'}), 'm/t:1')

    def test_an_unreadable_stored_value_is_ignored(self):
        with patch.object(registry, 'current', return_value=('{"Nope": "x"}', registry.SOURCE_DATABASE)):
            self.assertEqual(ci_recipes.image_overrides(), {})
        with patch.object(registry, 'current', return_value=('{"Trivy Scan": "m/t:1"}', registry.SOURCE_ENV)):
            self.assertEqual(ci_recipes.image_overrides(), {'Trivy Scan': 'm/t:1'})


class ImageOverridePageTest(unittest.TestCase):
    """The Scans settings tab shows the section, and an admin's save goes through the registry."""

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        os.environ.pop(KEY, None)
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        from models import db
        from models.dashboard import User
        with self.app.app_context():
            for uid, role in (('cg-admin', 'admin'), ('cg-sec', 'sec_admin')):
                user = User(id=uid, name=uid, email=f'{uid}@example.com')
                user.role = role
                db.session.add(user)
            db.session.commit()
            db.session.remove()

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def _stored(self):
        from models import SystemSetting, db
        with self.app.app_context():
            row = db.session.get(SystemSetting, KEY)
            value = row.value if row else None
            db.session.remove()
            return value

    def test_admin_sees_a_textarea_and_saves_a_map(self):
        self._login('cg-admin')
        page = self.client.get('/config/settings/scans')
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn('id="registry-scans-ci-recipes"', html)
        self.assertIn(f'<textarea id="reg-{KEY}" name="{KEY}"', html)
        value = '{"Trivy Scan": "mirror.example/trivy:0.74.0"}'
        resp = self.client.post('/config/settings/registry/save', data={
            'group': 'scans|CI recipes', KEY: value, f'original__{KEY}': '{}'})
        self.assertIn(resp.status_code, (302, 303))
        self.assertEqual(json.loads(self._stored()), {'Trivy Scan': 'mirror.example/trivy:0.74.0'})

    def test_an_invalid_map_is_not_saved(self):
        self._login('cg-admin')
        self.client.post('/config/settings/registry/save', data={
            'group': 'scans|CI recipes', KEY: '{"Nope": "x/y:1"}', f'original__{KEY}': '{}'})
        self.assertIsNone(self._stored())

    def test_sec_admin_cannot_change_it(self):
        self._login('cg-sec')
        self.client.post('/config/settings/registry/save', data={
            'group': 'scans|CI recipes', KEY: '{"Trivy Scan": "m/t:1"}', f'original__{KEY}': '{}'})
        self.assertIsNone(self._stored())


if __name__ == '__main__':
    unittest.main()
