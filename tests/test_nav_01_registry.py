"""NAV-01: the sidebar is built from one registry (services/navigation.py) and draws the structure of the plan.

Part 1 proved the registry drew the old hand-written menu anchor for anchor (the baseline it compared against is in
git history, tests/fixtures/nav_01/sidebar_before.html at 016d3398). Part 2 changed the menu on purpose, so the
contract here is the new one:

- tests/fixtures/nav_01/sidebar_hrefs.json: the ordered hrefs per role of internal plan NAV-01
  §3-§5 (reviewed against the plan's mapping); the menu must give that list.
- On every page a menu entry can mark as current, every role gets the same links, and at most one of them is current;
  on an entry's own page that entry is current and its group, if any, is open.

Also: every registry endpoint is a route, every registry icon is in the sprite, and the template draws and does not
decide. tests/test_nav_01_sections.py opens every link as every role.
"""
import json
import os
import re
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / 'tests' / 'fixtures' / 'nav_01'
SIDEBAR = "{% include 'partials/sidebar.html' %}"
ROLES = ('admin', 'sec_admin', 'manager', 'po', 'user')
ACCENT = 'color: var(--accent); font-weight: 600;'

# Blueprints whose every GET page is a probe; in these two only the endpoints a menu entry matches by name.
_WHOLE_BLUEPRINTS_EXCEPT = {'projects', 'dashboard'}
_NAME_TOKENS = ('risk_acceptance', 'false_positive', 'metrics', 'developer', 'standards', 'teams', 'config')


class _Anchors(HTMLParser):
    """The menu as a list: every anchor (with its icons and text), collapsible block and section title, in order."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self._a = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'a':
            self._a = {'href': a.get('href'), 'class': sorted((a.get('class') or '').split()),
                       'title': a.get('title'), 'aria-current': a.get('aria-current'),
                       'aria-expanded': a.get('aria-expanded'), 'aria-controls': a.get('aria-controls'),
                       'role': a.get('role'), 'toggle': a.get('data-bs-toggle'),
                       'style': (a.get('style') or '').strip(), 'icons': [], 'text': ''}
            self.out.append(self._a)
        elif tag == 'svg' and self._a is not None:
            self._a['icons'].append((a.get('class'), a.get('width')))
        elif tag == 'use' and self._a is not None:
            self._a['icons'].append(a.get('href'))
        elif tag in ('div', 'span', 'nav'):
            self.out.append({tag: sorted((a.get('class') or '').split()), 'id': a.get('id')})

    def handle_endtag(self, tag):
        if tag == 'a' and self._a is not None:
            self._a['text'] = ' '.join(self._a['text'].split())
            self._a = None

    def handle_data(self, data):
        if self._a is not None:
            self._a['text'] += data
        elif data.strip():
            self.out.append({'text': data.strip()})


def parse(html):
    parser = _Anchors()
    parser.feed(html)
    return parser.out


def hrefs(html):
    return re.findall(r'<a href="([^"]+)"', html)


def links(html):
    """The menu's page links (not the group toggles), as parsed anchors."""
    return [e for e in parse(html) if e.get('href') and not e['href'].startswith('#')]


def is_current(anchor):
    return 'active' in anchor['class'] or anchor['aria-current'] == 'page' or anchor['style'] == ACCENT


#: A collapsible group's block: its id and its children (the block holds anchors only, so the first </div> ends it).
GROUP_BLOCK = re.compile(r'<div id="([A-Za-z]+Submenu)" class="collapse[^"]*">(.*?)</div>', re.S)


def open_groups(html):
    return re.findall(r'<div id="([A-Za-z]+Submenu)" class="collapse show">', html)


class RegistryStaticTestCase(unittest.TestCase):
    """No app: the registry's own shape."""

    def test_every_registry_icon_is_in_the_sprite(self):
        from services.navigation import iter_items
        sprite = set(re.findall(r'<symbol id="([^"]+)"', (ROOT / 'static' / 'icons' / 'lucide.svg').read_text()))
        icons = {item.icon for item in iter_items() if item.icon}
        self.assertTrue(icons)
        self.assertEqual(sorted(icons - sprite), [])

    def test_a_group_has_an_id_and_children_and_no_endpoint_and_children_go_one_level_deep(self):
        from services.navigation import SIDEBAR
        for section in SIDEBAR:
            for item in section.items:
                with self.subTest(item=str(item.label)):
                    self.assertEqual(bool(item.children), bool(item.group_id))
                    if item.children:
                        self.assertIsNone(item.endpoint)
                    for child in item.children:
                        self.assertEqual(child.children, ())
                        self.assertIsNotNone(child.endpoint)

    def test_a_flat_item_has_an_icon(self):
        """The template draws a flat item's icon unconditionally."""
        from services.navigation import SIDEBAR
        for section in SIDEBAR:
            for item in section.items:
                with self.subTest(item=str(item.label)):
                    self.assertTrue(item.icon)

    def test_the_footer_holds_data_sources_and_the_menu_does_not(self):
        """K4: Data sources moved from Governance to the sidebar footer; the footer is part of the registry."""
        from services.navigation import FOOTER, SIDEBAR, iter_items
        self.assertEqual([item.endpoint for item in FOOTER], ['data_sources.index'])
        self.assertNotIn('data_sources.index', [i.endpoint for s in SIDEBAR for it in s.items
                                                for i in (it, *it.children)])
        self.assertIn('data_sources.index', [item.endpoint for item in iter_items()])

    def test_a_reader_page_is_marked_read_only_and_a_staff_page_is_not_offered_to_the_manager(self):
        """K6: an item the manager sees (no role test, inside a section that lets the readers in) carries the chip;
        every other item in those sections names the roles that may open it."""
        from services.navigation import SIDEBAR
        for section in SIDEBAR:
            if section.when is None:
                continue
            for group in section.items:
                for child in group.children:
                    with self.subTest(item=str(child.label)):
                        if child.roles is None:
                            self.assertTrue(child.read_only_mark)
                        else:
                            self.assertFalse(child.read_only_mark)

    def test_the_template_draws_and_does_not_decide(self):
        source = (ROOT / 'templates' / 'partials' / 'sidebar.html').read_text(encoding='utf-8')
        self.assertNotIn('current_user', source)
        self.assertNotIn('request.', source)
        self.assertIsNone(re.search(r'\son[a-z]+=', source))
        self.assertNotIn('<script', source)
        base = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
        self.assertIn("{% include 'partials/sidebar.html' %}", base)
        self.assertNotIn('Submenu', base)


class SidebarContractTestCase(unittest.TestCase):
    """The registry's menu against the plan's, in the running app."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        run_migrations(cls.app)
        # NAV-DEPUPD-01: the menu lists Dependency updates while its switch is on; this contract is the full menu.
        from services.settings_service import SettingsService
        SettingsService().set('RENOVATE_REFRESH_ENABLED', 'true')
        from models import NativeAppUser, User, db
        cls.db = db
        for role in ROLES:
            u = User(id=f"nav01-{role}", name=f"{role} person", email=f"nav01-{role}@example.com")
            u.role = role
            db.session.add(u)
            db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
        db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def render(self, role, path, **context):
        """The menu markup for `role` on `path`."""
        from flask import render_template_string
        from flask_login import login_user
        from models import User
        with self.app.test_request_context(path):
            login_user(self.db.session.get(User, f"nav01-{role}"))
            return render_template_string(SIDEBAR, **context)

    def expected(self, role):
        """The fixture's hrefs for `role`, built in the current request context."""
        from flask import url_for
        saved = json.loads((FIXTURES / 'sidebar_hrefs.json').read_text(encoding='utf-8'))['roles']
        out = []
        for entry in saved[role]:
            if entry.startswith('#'):
                out.append(entry)
                continue
            endpoint, _, query = entry.partition('?')
            values = dict(pair.split('=', 1) for pair in query.split('&') if pair)
            out.append(url_for(endpoint, **values))
        return out

    def _path(self, rule):
        from werkzeug.routing import IntegerConverter
        values = dict(rule.defaults or {})
        for arg in rule.arguments:
            if arg not in values:
                values[arg] = 1 if isinstance(rule._converters.get(arg), IntegerConverter) else "x"
        try:
            built = rule.build(values, append_unknown=False)
        except Exception:       # a converter that takes no 'x' (a page no menu entry is about)
            return None
        return None if built is None else built[1]

    def _probe_paths(self):
        """Every page a menu entry may mark as current or a group may open on: the registry's own hrefs, each
        settings category, and the GET pages of the blueprints the menu links to."""
        from flask import url_for
        from services.navigation import iter_items
        items = [item for item in iter_items() if item.endpoint]
        blueprints = {item.endpoint.split('.')[0] for item in items}
        paths = []
        with self.app.test_request_context():
            paths += [url_for(item.endpoint, **dict(item.values)) for item in items]
            paths += [url_for('config.settings', category=c) for c in (
                'authentication', 'mail', 'application', 'scans', 'ai-review', 'siem', 'branding',
                'advisory')]
            paths += [url_for('whats_new.page'), url_for('dashboard.metrics_posture', product_id=1, severity='High'),
                      url_for('dashboard.all_findings', month='2026-09')]
        adapter = self.app.url_map.bind("localhost")
        for rule in self.app.url_map.iter_rules():
            if 'GET' not in (rule.methods or ()) or rule.endpoint == 'static':
                continue
            blueprint = rule.endpoint.split('.')[0]
            if blueprint not in blueprints:
                continue
            if blueprint in _WHOLE_BLUEPRINTS_EXCEPT and not any(t in rule.endpoint for t in _NAME_TOKENS):
                continue
            path = self._path(rule)
            try:
                matched = path and adapter.match(path, method='GET')[0]
            except Exception:
                matched = None
            if matched:
                paths.append(path)
        return list(dict.fromkeys(paths))

    def test_the_hrefs_per_role_are_the_plans_in_the_same_order(self):
        from flask import url_for
        with self.app.test_request_context():
            path = url_for('whats_new.page')
        for role in ROLES:
            with self.subTest(role=role):
                with self.app.test_request_context(path):
                    expected = self.expected(role)
                self.assertTrue(expected)
                self.assertEqual(hrefs(self.render(role, path)), expected)

    def test_every_role_gets_the_same_links_on_every_page_and_at_most_one_is_current(self):
        paths = self._probe_paths()
        self.assertGreater(len(paths), 60)
        for role in ROLES:
            with self.app.test_request_context('/'):
                expected = [h for h in self.expected(role) if not h.startswith('#')]
            for path in paths:
                with self.subTest(role=role, path=path):
                    menu = self.render(role, path)
                    anchors = links(menu)
                    # `nav_url` and `metrics_url` carry the page's filters; the link itself is the same.
                    self.assertEqual([a['href'].split('?')[0] for a in anchors], expected)
                    self.assertLessEqual(len([a for a in anchors if is_current(a)]), 1)

    def test_on_its_own_page_an_entry_is_current_and_its_group_open(self):
        for role in ROLES:
            with self.app.test_request_context('/'):
                expected = [h for h in self.expected(role) if not h.startswith('#')]
            for path in expected:
                with self.subTest(role=role, path=path):
                    menu = self.render(role, path)
                    current = [a['href'] for a in links(menu) if is_current(a)]
                    self.assertEqual(current, [path])
                    group = [gid for gid, inner in GROUP_BLOCK.findall(menu) if f'href="{path}"' in inner]
                    self.assertEqual(open_groups(menu), group)

    def test_the_queue_badge_draws_only_a_count(self):
        from flask import url_for
        with self.app.test_request_context():
            path = url_for('dashboard.my_queue')
        for count in (0, 7):
            with self.subTest(count=count):
                menu = self.render('user', path, my_queue_count=count)
                self.assertEqual('rounded-pill' in menu, count > 0)
                if count:
                    self.assertRegex(menu, r'rounded-pill m" style="font-size: 10px;">7</span>')

    def test_the_read_only_chip_is_drawn_for_the_manager_on_each_reader_page_only(self):
        from flask import url_for
        with self.app.test_request_context():
            path = url_for('whats_new.page')
        counts = {role: self.render(role, path).count('nav-item-chip') for role in ROLES}
        self.assertEqual(counts, {'admin': 0, 'sec_admin': 0, 'manager': 8, 'po': 0, 'user': 0})

    def test_every_registry_endpoint_is_a_route(self):
        from services.navigation import iter_items
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        missing = sorted({item.endpoint for item in iter_items() if item.endpoint} - endpoints)
        self.assertEqual(missing, [])


if __name__ == '__main__':
    unittest.main()
