"""CIGEN-02 D8: the recipes' CI images, as measured.

tests/fixtures/cigen/image-probe.json is written by the CIGEN-02 image probe script, which runs each
image with Docker. These tests compare the recipes with that measurement, so a recipe that names a scanner its image
cannot run, or an image a CI job cannot start a shell in, fails here; they never run Docker. After an image change,
re-run the probe (the file then changes too) and review both.

`LiveImageProbeTest` measures again with Docker; it runs only with CIGEN_DOCKER=1 on a machine with Docker (the test
VM has none).
"""
import json
import os
import posixpath
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_recipes

ROOT = Path(__file__).resolve().parent.parent
PROBE = json.loads((ROOT / 'tests' / 'fixtures' / 'cigen' / 'image-probe.json').read_text())['recipes']
FULL = {name: r for name, r in ci_recipes.RECIPES.items() if ci_recipes.FULL in r.modes}

#: Images whose default user is not root: a `docker run` target (GitHub, Azure, Jenkins) must pass
#: `--user "$(id -u):$(id -g)"` and writable directories for them (CIGEN-02 D3).
NON_ROOT = {'Dependency Check Scan': '1000', 'ZAP Scan': 'zap', 'Anchore Grype': '65532'}


class ImageProbeTest(unittest.TestCase):

    def test_every_full_recipe_was_measured_with_its_current_image(self):
        self.assertEqual(set(PROBE) - {ci_recipes.UPLOAD_IMAGE_KEY}, set(FULL))
        for name, recipe in FULL.items():
            with self.subTest(name):
                self.assertEqual(PROBE[name]['image'], ci_recipes.ci_image_for(recipe, {}),
                                 'the image changed: re-run the CIGEN-02 image probe')

    def test_a_ci_job_can_start_a_shell_and_call_the_scanner(self):
        for name, recipe in FULL.items():
            with self.subTest(name):
                entry = PROBE[name]
                self.assertIsNotNone(entry['shell'], 'no shell: give the recipe a ci_image that has one')
                self.assertEqual(entry['scanner']['call'], recipe.binary or recipe.command.split()[0])
                self.assertTrue(entry['scanner']['resolves'],
                                'the scanner is not on PATH there: give the recipe its binary path')

    def test_the_report_directory_exists_or_the_job_creates_it(self):
        """A recipe that writes outside the checkout needs that directory. ZAP's image has no /zap/wrk, and
        zap-baseline.py exits 3 on a report option without it: the script had to create it (found 2026-09-30)."""
        for name, recipe in FULL.items():
            if not recipe.report_path:
                continue
            with self.subTest(name):
                entry = PROBE[name].get('report_dir')
                self.assertIsNotNone(entry, 're-run the CIGEN-02 image probe: it records this')
                self.assertEqual(entry['path'], posixpath.dirname(recipe.report_path))
                if not entry['exists']:
                    self.assertTrue(entry['creatable'], 'the image\'s user cannot create the report directory')
                    self.assertIn('mkdir -p "$(dirname "$REPORT")"', recipe.setup,
                                  'the image lacks the report directory: the job must create it')

    def test_the_upload_image_has_what_the_upload_core_needs(self):
        entry = PROBE[ci_recipes.UPLOAD_IMAGE_KEY]
        self.assertEqual(entry['image'], ci_recipes.UPLOAD_IMAGE)
        self.assertIsNotNone(entry['shell'])
        self.assertTrue(all(entry['tools'][tool] for tool in ('curl', 'sed', 'tr')))
        # The reason the core is POSIX and jq-free (D1): the upload image has neither bash nor jq.
        self.assertFalse(entry['tools']['bash'] or entry['tools']['jq'])

    def test_the_non_root_images_are_known(self):
        users = {name: PROBE[name]['user'] for name in FULL if PROBE[name]['user'] not in ('root', '0')}
        self.assertEqual(users, NON_ROOT)


if __name__ == '__main__':
    unittest.main()
