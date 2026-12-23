"""UI-390: phone-width layout of the dashboard, the project page and the login page.

The layout itself is checked in WebKit with scripts/ui_layout_check.py (390 and 1440px, tr and en; the before and
after runs are in the plan's evidence). These tests only keep the structure that fixes it in place: the KPI strips
sit in the existing `.kpi-strip-responsive` wrapper, the segmented control scrolls inside itself on a phone, and the
login card stacks below 768px. They read the sources; no markup is matched exactly.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(path):
    with open(os.path.join(ROOT, path), encoding='utf-8') as fh:
        return fh.read()


def _media_block(css, query):
    """The body of the first `@media (query) { … }` block, braces balanced."""
    start = css.index('@media (' + query + ')')
    depth, i = 0, css.index('{', start)
    for j in range(i, len(css)):
        depth += {'{': 1, '}': -1}.get(css[j], 0)
        if depth == 0:
            return css[i + 1:j]
    raise AssertionError('unbalanced @media block')


class KpiStripsWrapOnPhones(unittest.TestCase):
    """F2 (dashboard) and F8 (project page): six and seven cells in one row did not fit at 390px."""

    def test_dashboard_and_project_kpi_strips_opt_into_the_responsive_wrapper(self):
        for template in ('templates/index.html', 'templates/project.html'):
            with self.subTest(template=template):
                source = _read(template)
                wrapper = re.search(r'<div class="([^"]*)">\s*\{\{ ui\.kpi_strip\(', source)
                self.assertIsNotNone(wrapper, 'the kpi_strip call is no longer wrapped in a div')
                self.assertIn('kpi-strip-responsive', wrapper.group(1).split())

    def test_the_wrapper_rule_still_exists(self):
        block = _media_block(_read('static/css/components.css'), 'max-width: 575.98px')
        self.assertIn('.kpi-strip-responsive .kpi-strip', _read('static/css/components.css'))
        self.assertTrue(block)


class SegmentedControlScrollsOnPhones(unittest.TestCase):
    """F3: the dashboard's filter tabs pushed the page sideways (45px in tr, 90px in en)."""

    def test_the_segmented_control_scrolls_inside_itself_below_576px(self):
        css = _read('static/css/components.css')
        blocks = [m.start() for m in re.finditer(r'@media \(max-width: 575\.98px\)', css)]
        rules = ''.join(_media_block(css[b:], 'max-width: 575.98px') for b in blocks)
        rule = re.search(r'\.segmented-control\s*\{([^}]*)\}', rules)
        self.assertIsNotNone(rule, 'no phone-width rule for .segmented-control')
        self.assertIn('overflow-x: auto', rule.group(1))
        self.assertIn('max-width: 100%', rule.group(1))

    def test_the_macro_still_emits_the_class_the_rule_targets(self):
        macro = _read('templates/partials/components.html')
        body = macro[macro.index('{% macro segmented('):]
        self.assertIn('segmented-control', body[:body.index('{% endmacro %}')])


class LoginStacksOnPhones(unittest.TestCase):
    """F9: the two halves stayed side by side at 50% each; words wrapped one per line. LOGIN-02 replaced the two
    halves with one centred card, so the page is one column at every width by construction."""

    def test_the_login_page_is_one_card_with_no_second_column(self):
        template = _read('templates/login.html')
        self.assertIn('class="login-card"', template)
        for gone in ('split-card', 'brand-section'):
            self.assertNotIn(gone, template)
        css = _read('static/css/login.css')
        card = re.search(r'\.login-card\s*\{([^}]*)\}', css)
        self.assertIsNotNone(card)
        self.assertIn('width: 100%', card.group(1))
        self.assertIn('max-width: 420px', card.group(1))
        phone = _media_block(css, 'max-width: 480px')
        self.assertIn('.login-shell', phone)


if __name__ == '__main__':
    unittest.main()
