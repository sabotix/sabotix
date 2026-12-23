"""DOCS-INFRA-03: the Help button and the "read more" links go to pages the guide really has.

Pinned here:
- `userdocs/routes.yml` is valid; every endpoint in it exists in `app.url_map`; every page it names (and every `by_arg`
  page) exists as source in both languages (`userdocs/content/en/<path>.md` and `tr/<path>.md`);
- `doc_url()` gives the mapped page, the `by_arg` page, or the guide's start page for an endpoint the map does not
  name, in the reader's language (`/tr/` for a Turkish user); an anchor is kept only when it has the shape of a heading id;
- the map is read once into `app.config['USERDOCS_ROUTES']`, and a broken file leaves it empty instead of stopping the boot;
- the top bar's Help link is `doc_url()`; a What's new entry or highlight and a hint with a `doc` get their link, one
  without gets none; every `doc` in the application's lists names a page that exists in both languages.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
CONTENT = ROOT / "userdocs" / "content"

MAP = {
    "dashboard.index": {"target": ("index", None), "by_arg": {}},
    "dashboard.triage_queue": {"target": ("findings/triage", "queue"), "by_arg": {}},
    "config.settings": {
        "target": ("administration/settings", None),
        "by_arg": {"category": {"mail": ("administration/mail", "scan-reports")}},
    },
}


class LinkFunctionsTestCase(unittest.TestCase):
    """The pure part (services/userdocs_links.py): no application, no database."""

    def test_the_committed_map_is_valid(self):
        from services.userdocs_links import load_routes
        routes = load_routes()
        self.assertIn("dashboard.index", routes)
        self.assertEqual(routes["dashboard.index"]["target"], ("start/home-pages", "projects-overview"))

    def test_targets_and_anchors(self):
        from services.userdocs_links import endpoint_href
        self.assertEqual(endpoint_href(MAP, "dashboard.index", "en"), "/docs/en/index.html")
        self.assertEqual(endpoint_href(MAP, "dashboard.triage_queue", "tr"), "/docs/tr/findings/triage.html#queue")
        # A caller's anchor wins over the map's, but only in the shape of a heading id.
        self.assertEqual(endpoint_href(MAP, "dashboard.triage_queue", "en", anchor="other"),
                         "/docs/en/findings/triage.html#other")
        for bad in ('x"><script>', "a b", "1x", "", None, 5):
            with self.subTest(anchor=bad):
                self.assertEqual(endpoint_href(MAP, "dashboard.triage_queue", "en", anchor=bad),
                                 "/docs/en/findings/triage.html#queue")
                self.assertEqual(endpoint_href(MAP, "dashboard.index", "en", anchor=bad), "/docs/en/index.html")

    def test_by_arg(self):
        from services.userdocs_links import endpoint_href
        self.assertEqual(endpoint_href(MAP, "config.settings", "en", view_args={"category": "mail"}),
                         "/docs/en/administration/mail.html#scan-reports")
        # No value, or a value the map does not list: the endpoint's own page.
        for args in (None, {}, {"category": "branding"}, {"other": "mail"}, {"category": None}):
            with self.subTest(args=args):
                self.assertEqual(endpoint_href(MAP, "config.settings", "tr", view_args=args),
                                 "/docs/tr/administration/settings.html")

    def test_an_endpoint_the_map_does_not_name_opens_the_start_page(self):
        from services.userdocs_links import endpoint_href
        for endpoint in ("projects.finding_details", "", None):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(endpoint_href(MAP, endpoint, "en"), "/docs/en/")
        self.assertEqual(endpoint_href({}, "dashboard.index", "tr"), "/docs/tr/")
        # A language the guide does not have is English.
        self.assertEqual(endpoint_href(MAP, "dashboard.index", "de"), "/docs/en/index.html")

    def test_page_href_for_a_doc_field(self):
        from services.userdocs_links import page_href
        self.assertEqual(page_href("en", "findings/finding-page"), "/docs/en/findings/finding-page.html")
        self.assertEqual(page_href("tr", "findings/finding-page#status"), "/docs/tr/findings/finding-page.html#status")
        for bad in ("../x", "/etc/passwd", "a/../b", "A/b", "a.html", "a#", "a#1", "https://example.com", "", None, 3):
            with self.subTest(path=bad):
                self.assertIsNone(page_href("en", bad))

    def test_a_malformed_map_is_refused_with_every_problem(self):
        from services.userdocs_links import RoutesError, parse_routes
        for data in (["dashboard.index"], {"dashboard.index": 3}, {"index": "index"}, {"a.b": "../x"},
                     {"a.b": {"by_arg": {"c": {"d": "x"}}}}, {"a.b": {"path": "x", "by_arg": {"c": {}}}},
                     {"a.b": {"path": "x", "extra": 1}}, {"a.b": "x#9"}):
            with self.subTest(data=data):
                with self.assertRaises(RoutesError):
                    parse_routes(data)
        with self.assertRaises(RoutesError) as caught:
            parse_routes({"a.b": "../x", "c.d": "Y"})
        self.assertIn("a.b", str(caught.exception))
        self.assertIn("c.d", str(caught.exception))
        self.assertEqual(parse_routes(None), {})

    def test_yaml_forms(self):
        import tempfile
        from services.userdocs_links import load_routes, route_targets
        text = ("a.b: x/y#z\nc.d:\n  path: p\n  by_arg:\n    category:\n      mail: m/n#o\n      1: q\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routes.yml"
            path.write_text(text, encoding="utf-8")
            routes = load_routes(path)
            self.assertEqual(routes["a.b"]["target"], ("x/y", "z"))
            self.assertEqual(routes["c.d"]["by_arg"]["category"], {"mail": ("m/n", "o"), "1": ("q", None)})
            self.assertEqual(route_targets(routes), [("m/n", "o"), ("p", None), ("q", None), ("x/y", "z")])
            self.assertEqual(load_routes(Path(tmp) / "missing.yml"), {})


class RoutesMapSourcesTestCase(unittest.TestCase):
    """The map and the `doc` fields against the application and the page sources."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.app.config["CACHE"] = None
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db, User
        cls.db = db
        db.create_all()
        for uid, locale in (("rm-en", "en"), ("rm-tr", "tr")):
            user = User(id=uid, name=uid, email=f"{uid}@example.com")
            user.role, user.locale = "user", locale
            db.session.add(user)
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.rollback()
        self.app.config["USERDOCS_ROUTES"] = self._loaded

    @property
    def _loaded(self):
        from services.userdocs_links import load_routes
        return load_routes()

    def _login(self, uid):
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _page(self, path="/"):
        from flask_babel import refresh
        refresh()
        return self.client.get(path).get_data(as_text=True)

    def _assert_page_exists(self, path, who):
        for lang in ("en", "tr"):
            with self.subTest(page=path, lang=lang, who=who):
                self.assertTrue((CONTENT / lang / f"{path}.md").is_file(),
                                f"{who} names {path}, but userdocs/content/{lang}/{path}.md does not exist")

    # -- the map against the application and the sources -----------------------------------------------------

    def test_every_endpoint_of_the_map_exists_and_every_page_exists_in_both_languages(self):
        from services.userdocs_links import route_targets
        routes = self.app.config["USERDOCS_ROUTES"]
        self.assertTrue(routes, "userdocs/routes.yml was not loaded at start-up")
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        for endpoint in routes:
            with self.subTest(endpoint=endpoint):
                self.assertIn(endpoint, endpoints)
        for path, _anchor in route_targets(routes):
            self._assert_page_exists(path, "routes.yml")

    def test_by_arg_names_a_real_argument_of_its_route(self):
        routes = self.app.config["USERDOCS_ROUTES"]
        for endpoint, entry in routes.items():
            for arg in entry["by_arg"]:
                with self.subTest(endpoint=endpoint, arg=arg):
                    arguments = set().union(*(rule.arguments for rule in self.app.url_map.iter_rules(endpoint)))
                    self.assertIn(arg, arguments)

    def test_every_doc_field_names_a_page_of_both_languages(self):
        from services.hints import HINTS
        from services.userdocs_links import split_target
        from services.whats_new import ENTRIES, HIGHLIGHTS
        for item in (*ENTRIES, *HIGHLIGHTS, *HINTS):
            if item.doc is None:
                continue
            who = getattr(item, "key", None) or f"What's new {item.version}"
            with self.subTest(item=who):
                path, _ = split_target(item.doc)
                self._assert_page_exists(path, who)

    def test_the_map_is_read_once_and_a_broken_file_does_not_stop_the_boot(self):
        self.assertIs(self.app.config["USERDOCS_ROUTES"], self.app.config["USERDOCS_ROUTES"])
        with mock.patch("services.userdocs_links.load_routes", side_effect=ValueError("broken")):
            from app import create_app
            app = create_app()
            self.assertEqual(app.config["USERDOCS_ROUTES"], {})
        self.app.config["USERDOCS_ROUTES"] = self._loaded
        with mock.patch("services.userdocs_links.load_routes") as load:
            with self.app.test_request_context("/"):
                from flask import render_template_string
                render_template_string("{{ doc_url() }}{{ doc_url() }}")
            load.assert_not_called()

    # -- doc_url() in a request -------------------------------------------------------------------------------

    def _doc_url(self, path, locale="en", template="{{ doc_url() }}"):
        from flask import render_template_string
        from flask_babel import force_locale
        self.app.config["USERDOCS_ROUTES"] = MAP
        with self.app.test_request_context(path), force_locale(locale):
            return render_template_string(template)

    def test_doc_url_of_the_current_page_and_of_the_current_view_argument(self):
        self.assertEqual(self._doc_url("/"), "/docs/en/index.html")
        self.assertEqual(self._doc_url("/", "tr"), "/docs/tr/index.html")
        # The route's own argument (config.settings has /config/settings/<category>).
        self.assertEqual(self._doc_url("/config/settings/mail"), "/docs/en/administration/mail.html#scan-reports")
        self.assertEqual(self._doc_url("/config/settings/application", "tr"),
                         "/docs/tr/administration/settings.html")

    def test_doc_url_with_an_endpoint_an_anchor_and_arguments(self):
        template = "{{ doc_url('config.settings', category='mail') }}|{{ doc_url('dashboard.index', anchor='top') }}"
        self.assertEqual(self._doc_url("/", template=template),
                         "/docs/en/administration/mail.html#scan-reports|/docs/en/index.html#top")

    def test_a_page_without_a_mapping_opens_the_start_page(self):
        self.assertEqual(self._doc_url("/docs/"), "/docs/en/")
        self.assertEqual(self._doc_url("/docs/", "tr"), "/docs/tr/")
        self.assertEqual(self._doc_url("/does-not-exist"), "/docs/en/")

    # -- what a reader sees ---------------------------------------------------------------------------------

    def test_the_top_bar_help_link_follows_the_page_and_the_language(self):
        self.app.config["USERDOCS_ROUTES"] = MAP
        self._login("rm-en")
        html = self._page("/")
        self.assertIn('href="/docs/en/index.html" title="Help for this page" aria-label="Help for this page"', html)
        self._login("rm-tr")
        html = self._page("/")
        self.assertIn('href="/docs/tr/index.html" title="Bu sayfanın yardımı" aria-label="Bu sayfanın yardımı"', html)

    def test_a_whats_new_entry_and_a_highlight_with_a_doc_get_a_link_and_one_without_gets_none(self):
        from flask import render_template_string
        from flask_babel import force_locale
        from services.whats_new import Entry, Highlight
        with_doc = Entry("0.8.8", "With", "b", icon="sparkles", doc="findings/finding-page#status")
        without = Entry("0.8.8", "Without", "b", icon="sparkles")
        broken = Entry("0.8.8", "Broken", "b", icon="sparkles", doc="../secret")
        highlight = Highlight("k", "H", "b", icon="bot", doc="findings/finding-page")
        template = ("{% from 'partials/whats_new_list.html' import release_list, highlight_item with context %}"
                    "{{ release_list(releases) }}{{ highlight_item(h) }}")
        for locale, lang, text in (("en", "en", "Read more in the guide"), ("tr", "tr", "Rehberde okuyun")):
            with self.subTest(locale=locale), self.app.test_request_context("/"), force_locale(locale):
                html = render_template_string(
                    template, releases=[("0.8.8", [with_doc, without, broken])], h=highlight)
                self.assertIn(f'href="/docs/{lang}/findings/finding-page.html#status"', html)
                self.assertIn(f'href="/docs/{lang}/findings/finding-page.html"', html)
                self.assertEqual(html.count(text), 2)  # the entry and the highlight; not "Without", not "Broken"
                self.assertNotIn("secret", html)

    def test_a_hint_with_a_doc_gets_learn_more(self):
        from flask import render_template
        from flask_babel import force_locale
        from services.hints import Hint
        hint = Hint("k", "dashboard.all_findings", "use_case", "T", "B", icon="funnel",
                    doc="findings/workbench#presets")
        plain = Hint("p", "dashboard.all_findings", "use_case", "T", "B", icon="funnel")
        for locale, lang, text in (("en", "en", "Learn more"), ("tr", "tr", "Daha fazla bilgi")):
            with self.subTest(locale=locale), self.app.test_request_context("/"), force_locale(locale):
                html = render_template("partials/hint_card.html", hint=hint, kind_label="Use case")
                self.assertIn(f'href="/docs/{lang}/findings/workbench.html#presets"', html)
                self.assertIn(text, html)
                html = render_template("partials/hint_card.html", hint=plain, kind_label="Use case")
                self.assertNotIn("/docs/", html)
                self.assertNotIn(text, html)


if __name__ == "__main__":
    unittest.main()
