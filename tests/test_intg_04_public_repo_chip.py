"""INTG-04: the "Public repository" chip on the Project page (the GitHub note that was on the SCM Integration settings
tab left with the tab, INTG-SCM-TAB-RETIRE-01 part D).

- The Environments table shows the chip only for `n_environment.scm_repository_private` False (a public repository);
  True (private or internal) and NULL (unknown) show nothing. The chip is the discovery review's chip, one macro.
- Rendering reads the column: no SCM request is made.
- The chip carries no raw colour.
- The i18n lint is clean on every touched template.
"""
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg05_support import BindingCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CHIP_TEXT = 'Public · issues are not opened here'
CHIP_TITLE = 'Issues are never opened in a public repository; scanning works as usual.'
TOUCHED = ('templates/project.html', 'templates/settings.html', 'templates/partials/components.html',
           'templates/config/_discovery.html')


class ChipTest(BindingCase):

    def project_page(self, private, *, who='admin'):
        from models.native import NativeEnvironment
        env = self.db.session.get(NativeEnvironment, self.environment_id)
        env.scm_repository_private = private
        self.db.session.commit()
        response = self.client_for(self.people[who]).get(f'/project/{self.project_id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_chip_shows_for_a_public_repository_only(self):
        for private, shown in ((False, 1), (True, 0), (None, 0)):
            with self.subTest(scm_repository_private=private):
                page = self.project_page(private)
                self.assertEqual(page.count('data-visibility-public'), shown)
                self.assertEqual(page.count(CHIP_TEXT), shown)
                self.assertEqual(page.count(CHIP_TITLE), shown)

    def test_the_chip_sits_in_the_environment_row_in_the_warning_tone(self):
        page = self.project_page(False)
        row = page[page.index('data-visibility-public'):]
        chip = row[:row.index('</div>')]
        self.assertIn('var(--sev-medium)', chip)
        self.assertNotRegex(chip, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('--sev-critical', chip)
        self.assertNotIn('text-danger', chip)
        # In the environment's own row, under its name.
        table = page[page.index('<th class="ps-3 py-2">Environment Name</th>'):]
        row = table[re.search(r'>\s*env\s*</a>', table).start():]
        self.assertLess(row.index('data-visibility-public'), row.index('</tr>'))

    def test_the_same_chip_for_everyone_who_sees_the_page(self):
        for who in ('sec_admin', 'owner', 'maintainer', 'developer'):
            with self.subTest(who=who):
                self.assertEqual(self.project_page(False, who=who).count('data-visibility-public'), 1)

    def test_rendering_asks_no_scm(self):
        self.project_page(False)
        self.assertEqual(self.rec.calls, [])

    def test_the_discovery_review_uses_the_same_macro(self):
        from flask import render_template_string
        with self.app.test_request_context('/'):
            discovery = render_template_string(
                "{% import 'config/_discovery.html' as disc %}{{ disc.visibility_chips(repo) }}",
                repo={'visibility': 'public'})
            macro = render_template_string(
                "{% import 'partials/components.html' as ui %}{{ ui.public_repository_chip() }}")
        self.assertEqual(' '.join(discovery.split()), ' '.join(macro.split()))
        self.assertIn(CHIP_TEXT, macro)


class TemplateRulesTest(unittest.TestCase):

    def test_no_raw_colour_and_no_inline_script_in_the_new_markup(self):
        components = (ROOT / 'templates/partials/components.html').read_text(encoding='utf-8')
        macro = components[components.index('{% macro public_repository_chip'):]
        macro = macro[:macro.index('{% endmacro %}')]
        self.assertNotRegex(macro, r'#[0-9a-fA-F]{3,6}\b')
        self.assertNotIn('<script', macro)
        discovery = (ROOT / 'templates/config/_discovery.html').read_text(encoding='utf-8')
        self.assertNotRegex(discovery, r'#[0-9a-fA-F]{3,6}\b')

    def test_the_i18n_lint_is_clean(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import i18n_lint
        self.assertEqual(i18n_lint.lint_files([ROOT / name for name in TOUCHED]), [])


if __name__ == '__main__':
    unittest.main()
