"""
app.py's 'severity_class' Jinja filter -- consolidates the Critical/High/
Medium/else -> Bootstrap color if/elif chain that templates/findings.html,
templates/project.html, templates/my_queue.html, and templates/
product_detail.html (twice) each hand-copied independently, with findings.html/
project.html and my_queue.html disagreeing on whether Medium got text-dark.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class SeverityClassFilterTestCase(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.filter = self.app.jinja_env.filters['severity_class']

    def test_critical_is_danger(self):
        self.assertEqual(self.filter('Critical'), 'bg-danger')

    def test_high_is_warning_with_dark_text(self):
        self.assertEqual(self.filter('High'), 'bg-warning text-dark')

    def test_medium_is_info_with_dark_text(self):
        self.assertEqual(self.filter('Medium'), 'bg-info text-dark')

    def test_unknown_severity_falls_back_to_secondary(self):
        self.assertEqual(self.filter('Low'), 'bg-secondary')
        self.assertEqual(self.filter(None), 'bg-secondary')

    def test_text_prefix_has_no_dark_text_suffix(self):
        self.assertEqual(self.filter('Critical', 'text'), 'text-danger')
        self.assertEqual(self.filter('High', 'text'), 'text-warning')
        self.assertEqual(self.filter('Medium', 'text'), 'text-info')


if __name__ == '__main__':
    unittest.main()
