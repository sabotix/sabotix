"""I18N-02: scripts/i18n_lint.py finds unmarked template text and passes marked text."""
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

import i18n_lint as lint  # noqa: E402

ALLOW = {'CVE', 'KEV'}


def texts(source, skip_macros=()):
    return [t for _line, t in lint.lint_source(source, ALLOW, skip_macros)]


class TestFindsUnmarkedText(unittest.TestCase):

    def test_text_node(self):
        self.assertEqual(texts('<p>Save changes</p>'), ['Save changes'])

    def test_readable_attributes(self):
        src = ('<a title="Open it" aria-label="Open the thing" data-confirm-message="Sure?">'
               '<img alt="Logo"><input placeholder="Search here"></a>')
        self.assertEqual(sorted(texts(src)),
                         ['Logo', 'Open it', 'Open the thing', 'Search here', 'Sure?'])

    def test_submit_value(self):
        self.assertEqual(texts('<input type="submit" value="Send">'), ['Send'])
        self.assertEqual(texts('<input type="hidden" name="x" value="raw">'), [])

    def test_text_around_an_expression(self):
        self.assertEqual(texts('<p>Showing {{ n }} rows</p>'), ['Showing rows'])

    def test_reports_the_line_the_text_is_on(self):
        src = '<a href="/x"\n   class="y">\n    Projects\n</a>'
        self.assertEqual(lint.lint_source(src, ALLOW), [(3, 'Projects')])

    def test_attribute_line_in_a_multiline_tag(self):
        src = '<input type="text"\n       placeholder="Search"\n       id="q">'
        self.assertEqual(lint.lint_source(src, ALLOW), [(2, 'Search')])

    def test_translated_form_value_is_reported(self):
        found = texts('<option value="{{ _(\'Critical\') }}">{{ _(\'Critical\') }}</option>')
        self.assertEqual(len(found), 1)
        self.assertIn('translates a form value', found[0])
        # A submit button's value is its visible label, so translating it is right.
        self.assertEqual(texts('<input type="submit" value="{{ _(\'Save\') }}">'), [])

    def test_shadowing_gettext_is_reported(self):
        found = texts('{% set _ = d.update({}) %}')
        self.assertEqual(len(found), 1)
        self.assertIn('shadows the gettext function', found[0])


class TestPassesMarkedOrExemptText(unittest.TestCase):

    def test_marked_forms(self):
        src = """
        <p>{{ _('Save') }}</p>
        <a title="{{ _('Open') }}">{% trans n=3 %}Showing <b>{{ n }}</b> rows{% endtrans %}</a>
        {# A comment with words #}
        <!-- an html comment -->
        <script>alert('Not checked here')</script>
        <style>.x { content: 'nope'; }</style>
        """
        self.assertEqual(texts(src), [])

    def test_text_inside_pre_is_code(self):
        src = '''<pre class="x"><code>curl --header "Authorization: Token ${T}" \\
  --data '{"ref": "main"}'</code></pre>'''
        self.assertEqual(texts(src), [])

    def test_attributes_inside_pre_are_still_checked(self):
        src = '''<pre title="Metin" aria-label="Runner terminal output"><span title="Copied">x</span></pre>
<p>After the block</p>'''
        self.assertEqual(texts(src), ['Metin', 'Runner terminal output', 'Copied', 'After the block'])

    def test_allowed_terms_and_symbols(self):
        self.assertEqual(texts('<span>KEV</span><span>CVE · 42 · &rarr;</span>'), [])

    def test_identifiers_and_urls_are_example_values(self):
        src = ('<input placeholder="org.apache.thrift:libfb303"><input placeholder="https://">'
               '<input placeholder="name@example.com"><input placeholder="Search..."><p>Open the docs.</p>')
        self.assertEqual(sorted(texts(src)), ['Open the docs.', 'Search...'])

    def test_mixed_allowed_and_plain_words_is_reported(self):
        self.assertEqual(texts('<span>KEV listed</span>'), ['KEV listed'])

    def test_expression_tag_name_stays_a_tag(self):
        self.assertEqual(texts('<{{ tag }} class="chip"><span>{{ text }}</span></{{ tag }}>'), [])


class TestDeferredMacros(unittest.TestCase):

    SRC = ("{% macro later() %}<p>Not yet</p>{% endmacro %}\n"
           "{% macro now() %}<p>Checked</p>{% endmacro %}")

    def test_listed_macro_is_skipped_and_others_are_checked(self):
        self.assertEqual(texts(self.SRC, skip_macros={'later'}), ['Checked'])

    def test_listed_name_that_no_longer_exists_is_an_error(self):
        found = texts(self.SRC, skip_macros={'gone'})
        self.assertTrue(any("deferred macro 'gone'" in t for t in found), found)

    def test_every_deferred_entry_exists(self):
        """The committed list must not name a macro that is gone."""
        deferred = lint.load_deferred()
        for rel, names in deferred.items():
            source = (ROOT / rel).read_text(encoding='utf-8')
            _src, missing = lint.strip_macros(source, names)
            self.assertEqual(missing, [], f'{rel}: {missing}')


class TestPilotSurfaceIsClean(unittest.TestCase):
    """I18N-02's pilot templates stay fully marked."""

    PILOT = ['templates/base.html', 'templates/login.html', 'templates/errors/_card.html',
             'templates/errors/404.html', 'templates/errors/403.html', 'templates/errors/500.html',
             'templates/partials/components.html', 'templates/partials/workbench.html',
             'templates/partials/icons.html']

    def test_pilot_templates_have_no_unmarked_text(self):
        results = lint.lint_files([ROOT / p for p in self.PILOT])
        self.assertEqual(results, [], '\n'.join(f'{p}:{l}: {t}' for p, l, t in results))


if __name__ == '__main__':
    unittest.main()
