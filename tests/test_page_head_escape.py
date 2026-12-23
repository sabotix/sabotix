"""`ui.page_head` prints every argument under the template's autoescape (no `|safe`).

A plain string passed as `subtitle`, `meta`, `actions`, `badge` or `title` is escaped, so user data (a project name, a
description) cannot reach the page as markup; a Markup value (a `{% set %}` block, `|e`, a template `_()` text, or a
`markupsafe.Markup` a view built from trusted text) prints as it is.
"""
import unittest

from flask import render_template_string
from markupsafe import Markup

from app import create_app

_PAYLOAD = '<script>alert(1)</script>'
_ESCAPED = '&lt;script&gt;alert(1)&lt;/script&gt;'

_TEMPLATE = """{% import 'partials/components.html' as ui %}
{{ ui.page_head('Title', subtitle=subtitle, meta=meta, actions=actions, badge=badge) }}"""


class TestPageHeadEscape(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.ctx.pop()

    def _render(self, template=_TEMPLATE, **kwargs):
        values = {'subtitle': None, 'meta': None, 'actions': None, 'badge': None}
        values.update(kwargs)
        with self.app.test_request_context('/'):
            return render_template_string(template, **values)

    def test_a_plain_subtitle_is_escaped(self):
        html = self._render(subtitle='Owner ' + _PAYLOAD)
        self.assertNotIn(_PAYLOAD, html)
        self.assertIn('Owner ' + _ESCAPED, html)

    def test_a_plain_meta_is_escaped(self):
        html = self._render(meta='Owner ' + _PAYLOAD)
        self.assertNotIn(_PAYLOAD, html)
        self.assertIn('Owner ' + _ESCAPED, html)

    def test_plain_actions_badge_and_title_are_escaped(self):
        html = self._render(actions=_PAYLOAD, badge=_PAYLOAD)
        self.assertNotIn(_PAYLOAD, html)
        self.assertEqual(html.count(_ESCAPED), 2)
        titled = self._render("{% import 'partials/components.html' as ui %}{{ ui.page_head(t) }}", t=_PAYLOAD)
        self.assertNotIn(_PAYLOAD, titled)
        self.assertIn(_ESCAPED, titled)

    def test_a_markup_subtitle_keeps_its_markup(self):
        html = self._render(subtitle=Markup('Owner <b class="who">%s</b>') % 'a<b')
        self.assertIn('<b class="who">a&lt;b</b>', html)

    def test_a_markup_meta_and_actions_keep_their_markup(self):
        html = self._render(meta=Markup('<span class="m">3</span> scans'),
                            actions=Markup('<a class="btn" href="/x">Go</a>'))
        self.assertIn('<span class="m">3</span> scans', html)
        self.assertIn('<a class="btn" href="/x">Go</a>', html)

    def test_an_escaped_value_is_not_escaped_twice(self):
        html = self._render(subtitle=Markup.escape(_PAYLOAD))
        self.assertIn(_ESCAPED, html)
        self.assertNotIn('&amp;lt;', html)

    def test_a_set_block_subtitle_keeps_its_markup_and_escapes_its_data(self):
        template = """{% import 'partials/components.html' as ui %}
{% set sub %}<em>n</em> {{ who }}{% endset %}
{{ ui.page_head('T', subtitle=sub) }}"""
        html = self._render(template, who=_PAYLOAD)
        self.assertIn('<em>n</em> ' + _ESCAPED, html)
        self.assertNotIn(_PAYLOAD, html)


if __name__ == '__main__':
    unittest.main()
