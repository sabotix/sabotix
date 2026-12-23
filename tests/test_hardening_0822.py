"""Hardening 0822: Markdown links open safely, and an unsaved tracker connection has its own key.

1. The `markdown` Jinja filter and `utils.sanitizer.sanitize_html` allow a link's `target`; without `rel` the opened page
   reaches `window.opener` (reverse tabnabbing). Every link with a `target` now carries `rel="noopener noreferrer"`
   (a `rel` the text brought is overwritten), and the `markdown` filter gives every external link the same `rel`.
   The allowed tags and attributes are unchanged.
2. A tracker adapter's `connection_key` gives an add form's unsaved test (`unsaved_key`, no id) that key, as the model's
   `key` does, instead of the legacy `<tracker type>` key. A saved or legacy connection keeps its key.

Written to run on the test VM only.
"""
import importlib
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402

REL = 'rel="noopener noreferrer"'


class MarkdownLinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.render = staticmethod(cls.app.jinja_env.filters['markdown'])

    def test_markdown_link_gets_rel(self):
        out = str(self.render('[x](https://example.com/a)'))
        self.assertIn('href="https://example.com/a"', out)
        self.assertIn(REL, out)

    def test_target_blank_link_gets_rel(self):
        out = str(self.render('<a href="https://example.com" target="_blank">x</a>'))
        self.assertIn('target="_blank"', out)
        self.assertIn(REL, out)

    def test_target_blank_on_a_relative_link_gets_rel(self):
        out = str(self.render('<a href="/cve/CVE-2024-1" target="_blank">x</a>'))
        self.assertIn(REL, out)

    def test_rel_from_the_text_is_overwritten(self):
        out = str(self.render('<a href="https://example.com" target="_blank" rel="opener">x</a>'))
        self.assertIn(REL, out)
        self.assertNotIn('rel="opener"', out)

    def test_protocol_relative_link_gets_rel(self):
        self.assertIn(REL, str(self.render('[x](//example.com/a)')))

    def test_internal_link_without_target_not_changed(self):
        out = str(self.render('[x](/cve/CVE-2024-1)'))
        self.assertEqual(out, '<p><a href="/cve/CVE-2024-1">x</a></p>')

    def test_script_tag_is_still_escaped(self):
        out = str(self.render('hello <script>alert(1)</script> [x](https://example.com)'))
        self.assertNotIn('<script', out)
        self.assertIn('&lt;script&gt;', out)

    def test_javascript_href_is_still_dropped(self):
        out = str(self.render('[x](javascript:alert(1)) <a href="javascript:alert(2)" target="_blank">y</a>'))
        self.assertNotIn('javascript:', out)

    def test_disallowed_attributes_are_still_dropped(self):
        out = str(self.render('<a href="https://example.com" onclick="evil()" style="color:red">x</a>'))
        self.assertNotIn('onclick', out)
        self.assertNotIn('style', out)

    def test_other_tags_still_dropped_allowed_kept(self):
        out = str(self.render('<img src=x onerror=alert(1)> <iframe src="https://e.com"></iframe> **b**'))
        self.assertNotIn('<img', out)
        self.assertNotIn('<iframe', out)
        self.assertIn('<strong>b</strong>', out)

    def test_empty_text(self):
        self.assertEqual(self.render(''), '')


class SanitizeHtmlLinkTests(unittest.TestCase):
    def test_target_link_gets_rel(self):
        from utils.sanitizer import sanitize_html
        out = sanitize_html('<a href="https://example.com" target="_blank">x</a>')
        self.assertIn(REL, out)

    def test_link_without_target_unchanged(self):
        from utils.sanitizer import sanitize_html
        self.assertEqual(sanitize_html('<a href="https://example.com">x</a>'), '<a href="https://example.com">x</a>')

    def test_script_and_javascript_still_removed(self):
        from utils.sanitizer import sanitize_html
        out = sanitize_html('<script>alert(1)</script><a href="javascript:alert(1)" target="_blank">x</a>')
        self.assertNotIn('<script', out)
        self.assertNotIn('javascript:', out)


def _conn(**kw):
    values = dict(id=None, legacy=False, unsaved_key=None)
    values.update(kw)
    return SimpleNamespace(**values)


def _adapter(module, class_name, **attrs):
    cls = getattr(importlib.import_module(f'services.issue_tracker.{module}'), class_name)
    adapter = object.__new__(cls)
    for name, value in attrs.items():
        setattr(adapter, name, value)
    return adapter


BUILDERS = {
    'jira': lambda c: _adapter('jira', 'JiraTrackerService', _connection=c),
    'github': lambda c: _adapter('github', 'GitHubTrackerService', _connection=c),
    'gitlab': lambda c: _adapter('gitlab', 'GitLabTrackerService', _gl=SimpleNamespace(connection=lambda: c)),
    'azure_devops': lambda c: _adapter(
        'azure_devops', 'AzureDevOpsTrackerService', _connection=c,
        _legacy_mode=c is None or bool(getattr(c, 'legacy', False))),
}


class TrackerConnectionKeyTests(unittest.TestCase):
    def test_unsaved_connection_gets_its_own_key(self):
        for tracker_type, build in BUILDERS.items():
            with self.subTest(tracker=tracker_type):
                key = build(_conn(unsaved_key=f'unsaved:{tracker_type}:abc')).connection_key
                self.assertEqual(key, f'unsaved:{tracker_type}:abc')
                self.assertNotEqual(key, tracker_type)

    def test_two_unsaved_tests_do_not_share_a_key(self):
        for tracker_type, build in BUILDERS.items():
            with self.subTest(tracker=tracker_type):
                first = build(_conn(unsaved_key='unsaved:x:1')).connection_key
                second = build(_conn(unsaved_key='unsaved:x:2')).connection_key
                self.assertNotEqual(first, second)

    def test_saved_connection_is_unchanged(self):
        for tracker_type, build in BUILDERS.items():
            with self.subTest(tracker=tracker_type):
                # A saved row never carries an unsaved key, but even one that did keeps `<type>#<id>`.
                self.assertEqual(build(_conn(id=7)).connection_key, f'{tracker_type}#7')
                self.assertEqual(build(_conn(id=7, unsaved_key='unsaved:x:1')).connection_key,
                                 f'{tracker_type}#7')

    def test_legacy_and_missing_connection_keep_the_type_key(self):
        for tracker_type, build in BUILDERS.items():
            with self.subTest(tracker=tracker_type):
                self.assertEqual(build(_conn(legacy=True, unsaved_key='unsaved:x:1')).connection_key, tracker_type)
                self.assertEqual(build(None).connection_key, tracker_type)
                self.assertEqual(build(_conn()).connection_key, tracker_type)


if __name__ == '__main__':
    unittest.main()
