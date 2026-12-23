"""NAV-01 parts 2 and 3: the sidebar's sections, for every role, in the running app (internal plan NAV-01
§3-§5; K1-K8).

- Every role gets at most nine sections, in the plan's order, and no section holds more than nine items.
- A menu goes one level deep: only Settings, Integrations and Administration are collapsible (K2), and no group holds
  another. The manager has no group of its own (K6): it reads the settings pages in those three.
- Every link in a role's menu answers 200 for that role: the menu never offers a page its route refuses.
- K6: a manager's settings links carry a "Read only" chip, every one of them opens for it, and the pages it would
  get a 403 on (Parsers, Vuln intelligence, Connections, Issue rules, Package registries, API tokens, Users, Teams,
  Instance branding, Licence, Audit log) are not in its menu.
- K4: Data sources is the footer's link, for every role, and no longer a Governance item.
- K5: Licence is in Administration for admin and sec_admin only, and (OSS-01) only while a licence is in force; the
  installation of this class has none, so it is not listed.
- The four links a po could not open (Project mappings (legacy), Universal parsers, SLA overrides, Prioritization) are
  gone from po's menu, and their routes still refuse po. Priority findings and Project mappings leave every menu; the
  pages stay reachable.
- The new labels are in Turkish ("Çalışma", "Ayrıştırıcılar", "Bağlantılar", "Operasyon metrikleri").

tests/test_nav_01_registry.py holds the exact href lists per role (tests/fixtures/nav_01/sidebar_hrefs.json).
"""
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402

ROLES = ('admin', 'sec_admin', 'manager', 'po', 'user')
STAFF_SECTIONS = ['Work', 'Inventory', 'Scans', 'Operations', 'Analytics', 'Governance', 'Settings', 'Integrations',
                  'Administration']
SECTIONS = {
    'admin': STAFF_SECTIONS,
    'sec_admin': STAFF_SECTIONS,
    'manager': STAFF_SECTIONS,
    'po': STAFF_SECTIONS[:6],
    'user': STAFF_SECTIONS[:6],
}
GROUPS = {
    'admin': ['settingsSubmenu', 'integrationsSubmenu', 'adminSubmenu'],
    'sec_admin': ['settingsSubmenu', 'integrationsSubmenu', 'adminSubmenu'],
    'manager': ['settingsSubmenu', 'integrationsSubmenu', 'adminSubmenu'],
    'po': [],
    'user': [],
}
ITEM_LIMIT = 9
#: The settings pages a manager opens (settings_reader_required), as (section, label); each carries the chip.
MANAGER_SETTINGS = [('Settings', 'Application'), ('Settings', 'Scans'), ('Settings', 'Advisory'),
                    ('Settings', 'AI review'), ('Integrations', 'Mail'), ('Integrations', 'SIEM'),
                    ('Integrations', 'Connected features'),
                    ('Administration', 'Authentication')]
#: Menu labels a manager must not get: its role is refused by the page behind each.
MANAGER_NEVER = ['Parsers', 'Vuln intelligence', 'Connections', 'Issue rules', 'Package registries', 'API tokens',
                 'User management', 'Team management', 'Instance branding', 'Licence', 'Audit log']

NAV = re.compile(r'<nav class="nav-menu">(.*?)</nav>', re.S)
SECTION_TITLE = re.compile(r'<span class="nav-section-title">([^<]*)</span>')
HREF = re.compile(r'<a href="([^"]+)"')
TOGGLE = re.compile(r'<a href="#([A-Za-z]+)"[^>]*data-bs-toggle="collapse"')
GROUP_BLOCK = re.compile(r'<div id="([A-Za-z]+Submenu)" class="collapse[^"]*">(.*?)</div>', re.S)


def sections(menu):
    """[(title, [hrefs])] in drawing order; a group's toggle is not a link."""
    out = []
    for chunk in re.split(r'(?=<span class="nav-section-title">)', menu):
        title = SECTION_TITLE.search(chunk)
        if title:
            out.append((title.group(1), [h for h in HREF.findall(chunk) if not h.startswith('#')]))
    return out


class SidebarSectionsTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        run_migrations(cls.app)
        from models import NativeAppUser, User, db
        cls.db = db
        for uid, role in [(r, r) for r in ROLES] + [('admin-tr', 'admin')]:
            u = User(id=f"nav01s-{uid}", name=f"{uid} person", email=f"nav01s-{uid}@example.com")
            u.role = role
            if uid.endswith('-tr'):
                u.locale = 'tr'
            db.session.add(u)
            db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
        # A project owner owns a project: Project management opens for a non-staff role only with a maintainer or
        # owner grant (routes/config.py config_products answers 403 without one; the menu decides by role).
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        portfolio = NativeProduct(name='nav01s portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='nav01s-project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        db.session.add(NativeProjectMember(product_id=project.id, user_id='nav01s-po', access_level='owner'))
        db.session.commit()
        with cls.app.test_request_context():
            from flask import url_for
            cls.neutral = url_for('whats_new.page')
        cls._menus = {}

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def get(self, uid, path):
        from flask_babel import refresh
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = f"nav01s-{uid}"
            sess['_fresh'] = True
        return client.get(path)

    def menu(self, uid):
        if uid not in self._menus:
            response = self.get(uid, self.neutral)
            self.assertEqual(response.status_code, 200)
            self._menus[uid] = NAV.search(response.get_data(as_text=True)).group(1)
        return self._menus[uid]

    def test_every_role_gets_at_most_nine_sections_in_the_plans_order(self):
        for role in ROLES:
            with self.subTest(role=role):
                titles = [title for title, _links in sections(self.menu(role))]
                self.assertEqual(titles, SECTIONS[role])
                self.assertLessEqual(len(titles), 9)

    def test_no_section_holds_more_than_nine_items(self):
        for role in ROLES:
            for title, links in sections(self.menu(role)):
                with self.subTest(role=role, section=title):
                    self.assertTrue(links)
                    self.assertLessEqual(len(links), ITEM_LIMIT)

    def test_the_menu_goes_one_level_deep_and_only_the_three_settings_groups_collapse(self):
        for role in ROLES:
            with self.subTest(role=role):
                menu = self.menu(role)
                self.assertEqual(TOGGLE.findall(menu), GROUPS[role])
                self.assertEqual([gid for gid, _inner in GROUP_BLOCK.findall(menu)], GROUPS[role])
                for gid, inner in GROUP_BLOCK.findall(menu):
                    self.assertNotIn('data-bs-toggle', inner, gid)
                    self.assertNotIn('<div', inner, gid)

    def test_every_link_in_a_roles_menu_answers_200_for_that_role(self):
        for role in ROLES:
            links = [h for _title, hrefs in sections(self.menu(role)) for h in hrefs]
            self.assertGreater(len(links), 20)
            self.assertEqual(len(links), len(set(links)), 'a link twice in one menu')
            for href in links:
                with self.subTest(role=role, href=href):
                    self.assertEqual(self.get(role, href).status_code, 200)

    def test_po_no_longer_sees_the_four_pages_its_role_cannot_open(self):
        from flask import url_for
        with self.app.test_request_context():
            gone = [url_for(e) for e in ('config.index', 'config.list_parsers', 'config.sla_index',
                                         'config.prioritization_engines')]
        menu = self.menu('po')
        for path in gone:
            with self.subTest(path=path):
                self.assertNotIn(f'href="{path}"', menu)
                self.assertNotEqual(self.get('po', path).status_code, 200)
        # Project management and Auto risk rules stay: the routes let a po in and scope the page.
        with self.app.test_request_context():
            kept = [url_for('config.config_products'), url_for('config.config_rules')]
        for path in kept:
            with self.subTest(path=path):
                self.assertIn(f'href="{path}"', menu)

    def test_priority_findings_and_project_mappings_leave_the_menu_and_stay_reachable(self):
        from flask import url_for
        with self.app.test_request_context():
            priority = url_for('dashboard.all_findings', sort='priority')
            mappings = url_for('config.index')
        for role in ROLES:
            with self.subTest(role=role):
                menu = self.menu(role)
                self.assertNotIn('sort=priority', menu)
                self.assertNotIn(f'href="{mappings}"', menu)
        self.assertEqual(self.get('admin', priority).status_code, 200)
        self.assertEqual(self.get('admin', mappings).status_code, 200)

    def test_the_renamed_entries(self):
        """K8: "Universal parsers" is "Parsers" (menu and page head); the admin's connections are "Connections"."""
        from flask import url_for
        with self.app.test_request_context():
            parsers = url_for('config.list_parsers')
            connections = url_for('integration_connections.list_connections')
        menu = self.menu('admin')
        self.assertNotIn('Universal parsers', menu)
        self.assertRegex(menu, r'<a href="%s" class="nav-item ps-4"[^>]*>\s*<svg[^>]*>.*?</svg>\s*Parsers\s*</a>'
                         % re.escape(parsers))
        self.assertRegex(menu, r'<a href="%s" class="nav-item ps-4"[^>]*>\s*<svg[^>]*>.*?</svg>\s*Connections\s*</a>'
                         % re.escape(connections))
        page = self.get('admin', parsers).get_data(as_text=True)
        self.assertIn('<title>Parsers |', page)
        self.assertNotIn('Universal parsers', page.split('</aside>')[-1])
        self.assertNotIn(f'href="{connections}"', self.menu('sec_admin'))

    def anchors(self, role):
        """[(section, label, href, has the Read only chip)] of a role's menu."""
        out = []
        for chunk in re.split(r'(?=<span class="nav-section-title">)', self.menu(role)):
            title = SECTION_TITLE.search(chunk)
            if not title:
                continue
            for href, body in re.findall(r'<a href="([^"#][^"]*)"[^>]*>(.*?)</a>', chunk, re.S):
                text = re.sub(r'<span class="chip.*?</span>', '', body, flags=re.S)
                label = ' '.join(re.sub(r'<[^>]+>', ' ', text).split())
                out.append((title.group(1), label, href, 'nav-item-chip' in body))
        return out

    def test_a_manager_reads_the_settings_pages_in_the_three_groups_with_a_read_only_chip(self):
        found = self.anchors('manager')
        chipped = [(section, label) for section, label, _href, chip in found if chip]
        self.assertEqual(chipped, MANAGER_SETTINGS)
        for gid, inner in GROUP_BLOCK.findall(self.menu('manager')):
            self.assertIn('Read only', inner, gid)
        self.assertNotIn('Settings (read only)', self.menu('manager'))
        self.assertNotIn('readonlySettingsSubmenu', self.menu('manager'))

    def test_the_read_only_chip_is_for_the_manager_alone(self):
        for role in ('admin', 'sec_admin', 'po', 'user'):
            with self.subTest(role=role):
                self.assertNotIn('Read only', self.menu(role))
                self.assertNotIn('nav-item-chip', self.menu(role))

    def test_a_manager_is_not_offered_a_page_its_route_refuses(self):
        labels = {label for _section, label, _href, _chip in self.anchors('manager')}
        for label in MANAGER_NEVER:
            with self.subTest(label=label):
                self.assertNotIn(label, labels)
        # the routes behind them do refuse a manager (a redirect or a 403; never the page)
        from flask import url_for
        with self.app.test_request_context():
            paths = [url_for('config.list_parsers'), url_for('config.config_vuln_intel'),
                     url_for('integration_connections.list_connections'), url_for('issue_rules.list_rules'),
                     url_for('config.package_registries'), url_for('config.api_tokens'), url_for('config.users'),
                     url_for('teams.list_teams'), url_for('config.settings', category='branding'),
                     url_for('config.audit_log')]
        for path in paths:
            with self.subTest(path=path):
                self.assertNotEqual(self.get('manager', path).status_code, 200)

    def test_the_manager_keeps_exactly_the_settings_pages_it_had(self):
        """The pages of the old "Settings (read only)" group, now spread over the three groups (eight since the SCM
        Integration tab left, INTG-SCM-TAB-RETIRE-01 part D)."""
        from flask import url_for
        with self.app.test_request_context():
            old = {url_for('config.settings', category=c) for c in (
                'authentication', 'mail', 'application', 'scans', 'ai-review', 'advisory', 'siem')}
            old.add(url_for('config.connected_features'))
        hrefs = {href for _s, _l, href, chip in self.anchors('manager') if chip}
        self.assertEqual(hrefs, old)

    def test_licence_is_not_in_the_menu_while_no_licence_is_in_force_and_the_page_stays_reachable(self):
        """OSS-01 (P2): this class's installation has no licence installed and no SECOPS_LICENCE_REQUIRED, so nobody's
        menu lists Licence; admin and sec_admin still open the page by its address. The listed side (a licence
        installed, or required: Administration, admin and sec_admin only) is in tests/test_oss_01_open_edition_ui.py."""
        from flask import url_for
        with self.app.test_request_context():
            licence = url_for('licence.page')
        for role in ROLES:
            with self.subTest(role=role):
                self.assertEqual([s for s, _label, href, _c in self.anchors(role) if href == licence], [])
                if role in ('admin', 'sec_admin'):
                    self.assertEqual(self.get(role, licence).status_code, 200)

    def footer(self, uid, path=None):
        html = self.get(uid, path or self.neutral).get_data(as_text=True)
        return html.split('class="sidebar-footer"')[1].split('</aside>')[0]

    def test_data_sources_is_the_footers_link_for_every_role_and_not_a_menu_item(self):
        from flask import url_for
        with self.app.test_request_context():
            path = url_for('data_sources.index')
        for role in ROLES:
            with self.subTest(role=role):
                self.assertNotIn(f'href="{path}"', self.menu(role))
                self.assertRegex(self.footer(role), r'<a href="%s"[^>]*title="Data sources"[^>]*aria-label="Data sources"'
                                 % re.escape(path))
                self.assertEqual(self.get(role, path).status_code, 200)
        self.assertNotIn(path, dict(sections(self.menu('admin')))['Governance'])

    def test_the_footer_link_is_current_on_its_own_page(self):
        from flask import url_for
        with self.app.test_request_context():
            path = url_for('data_sources.index')
        self.assertRegex(self.footer('user', path), r'<a href="%s"[^>]*aria-current="page"' % re.escape(path))

    def test_the_footer_label_is_in_turkish(self):
        self.assertIn('title="Veri kaynakları"', self.footer('admin-tr'))

    def test_the_new_labels_are_in_turkish(self):
        from flask import url_for
        with self.app.test_request_context():
            metrics = url_for('dashboard.metrics_operations')
        # OSS-01 part 6d: the Licence item is listed only while a licence is in force; this installation has none, so
        # the labels are read with one in force (the open edition's own case is pinned in test_oss_01_open_edition_ui).
        with mock.patch('services.licence_service.in_force', return_value=True):
            response = self.get('admin-tr', self.neutral)       # not `self.menu`: its pages are cached per class
        self.assertEqual(response.status_code, 200)
        menu = NAV.search(response.get_data(as_text=True)).group(1)
        self.assertEqual([title for title, _links in sections(menu)],
                         ['Çalışma', 'Envanter', 'Taramalar', 'Operasyon', 'Analitik', 'Yönetişim', 'Ayarlar',
                          'Entegrasyonlar', 'Sistem yönetimi'])
        for label in ('Ayrıştırıcılar', 'Bağlantılar', 'Lisans'):
            with self.subTest(label=label):
                self.assertRegex(menu, r'</svg>\s*%s\s*</a>' % label)
        self.assertRegex(menu, r'<a href="%s[^"]*"[^>]*>\s*<svg[^>]*>.*?</svg>\s*Operasyon metrikleri\s*</a>'
                         % re.escape(metrics))


if __name__ == '__main__':
    unittest.main()
