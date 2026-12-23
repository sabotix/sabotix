"""I18N-02: the shell, login and shared macros render in Turkish for a Turkish user.

The catalog is the committed translations/tr/LC_MESSAGES/messages.mo; these tests
read translated text, so they also catch a stale .mo for the pilot strings.
"""
import os
import re
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class PilotTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from models import db
        from models.dashboard import User
        from services.branding_service import BrandingService
        self.db = db
        self.admin_tr = User(id="admin_tr", name="İlkay Admin", email="tr@test.com")
        self.admin_tr.role = "admin"
        self.admin_tr.locale = "tr"
        self.admin_en = User(id="admin_en", name="Ada Admin", email="en@test.com")
        self.admin_en.role = "admin"
        self.admin_en.locale = "en"
        db.session.add_all([self.admin_tr, self.admin_en])
        db.session.commit()
        BrandingService.invalidate_cache()

    def tearDown(self):
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def _page(self, user, path="/config/settings/application"):
        # setUp keeps an app context open, so the test client's requests share
        # its `g`, where Flask-Babel caches the locale. Production requests each
        # get a fresh app context; here the cache has to be cleared by hand
        # between two users' requests.
        from flask_babel import refresh
        refresh()
        self._login_as(user)
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def _render(self, locale, source, **ctx):
        from flask import render_template_string
        from flask_babel import force_locale
        with self.app.test_request_context("/"):
            with force_locale(locale):
                return render_template_string(source, **ctx)


class TestShell(PilotTestCase):

    def test_turkish_user_sees_a_turkish_sidebar(self):
        html = self._page(self.admin_tr)
        self.assertIn('<html lang="tr">', html)
        self.assertIn('<span class="nav-section-title">Envanter</span>', html)
        self.assertIn('Yönetişim', html)
        self.assertIn('Denetim kaydı', html)
        self.assertNotIn('<span class="nav-section-title">Inventory</span>', html)

    def test_english_user_sees_the_original_sidebar(self):
        html = self._page(self.admin_en)
        self.assertIn('<html lang="en">', html)
        self.assertIn('<span class="nav-section-title">Inventory</span>', html)
        self.assertIn('Audit log', html)

    def test_role_badge_uses_turkish_upper_case(self):
        self.assertIn('YÖNETİCİ', self._page(self.admin_tr))
        self.assertIn('>ADMIN<', self._page(self.admin_en))

    def test_initials_use_turkish_upper_case(self):
        # "İlkay"[:2] -> "İl" -> "İL"; plain .upper() would also give "İL",
        # so use a lower-case dotted i to see the difference.
        self.admin_tr.name = "ilkay"
        self.db.session.commit()
        self.assertIn('İL', self._page(self.admin_tr))

    def test_month_selector_names_months_in_turkish(self):
        """The topbar month list (app.py context processor) is built in the active locale."""
        src = "{{ available_months[0].label }}|{{ available_months[3].label }}"
        tr = self._render("tr", src)
        en = self._render("en", src)
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        tr_months = ['Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz',
                     'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık']
        self.assertTrue(tr.startswith(f'{tr_months[now.month - 1]} {now.year}|'), tr)
        self.assertTrue(en.startswith(f'{now.strftime("%B")} {now.year}|'), en)

    def test_language_menu_names_the_default_in_turkish(self):
        self.assertIn('Varsayılan (English)', self._page(self.admin_tr))
        self.assertIn('Default (English)', self._page(self.admin_en))


class TestLoginAnd404(PilotTestCase):

    def test_login_page_turkish(self):
        html = self._render("tr", "{% include 'login.html' %}")
        # LOGIN-02: the application's own sign-in page.
        self.assertIn('Giriş yap', html)
        self.assertIn('Devam et', html)
        self.assertIn('<html lang="tr">', html)

    def test_login_page_follows_the_default_for_anonymous_visitors(self):
        from services.branding_service import BrandingService
        from services.locale_service import select_locale
        self.app.config["SETTINGS_SERVICE"].set("DEFAULT_LOCALE", "tr")
        BrandingService.invalidate_cache()
        with self.app.test_request_context("/auth/login"):
            self.assertEqual(select_locale(), "tr")

    def test_404_turkish(self):
        html = self._render("tr", "{% include 'errors/404.html' %}")
        self.assertIn('Genel bakışa dön', html)


class TestMacrosAndLabels(PilotTestCase):

    def test_enum_label(self):
        from flask_babel import force_locale
        from services.locale_service import enum_label
        with self.app.test_request_context("/"):
            with force_locale("tr"):
                self.assertEqual(enum_label('Critical', 'severity'), 'Kritik')
                self.assertEqual(enum_label('critical', 'severity'), 'Kritik')
                self.assertEqual(enum_label('needs_action', 'risk_level'), 'Aksiyon gerekli')
                self.assertEqual(enum_label('sec_admin', 'role'), 'Güvenlik yöneticisi')
                self.assertEqual(enum_label('Weird', 'severity'), 'Weird')
                self.assertEqual(enum_label('x_y', 'risk_level', 'X Y'), 'X Y')
            with force_locale("en"):
                self.assertEqual(enum_label('Critical', 'severity'), 'Critical')

    def test_pagination_reads_as_a_turkish_sentence(self):
        src = ("{% import 'partials/components.html' as ui %}"
               "{{ ui.pagination(3, 5, '/findings', total_count=230, start_index=101, end_index=150) }}")
        tr = self._render("tr", src)
        self.assertIn('<span class="fw-bold text-dark">230</span> bulgu içinden '
                      '<span class="fw-bold text-dark">101–150</span> gösteriliyor', tr)
        en = self._render("en", src)
        self.assertIn('Showing <span class="fw-bold text-dark">101–150</span> of '
                      '<span class="fw-bold text-dark">230</span> findings', en)

    def test_severity_and_risk_cells(self):
        src = ("{% import 'partials/components.html' as ui %}"
               "{{ ui.severity_chip('High') }}{{ ui.risk_cell('needs_action', 700) }}")
        tr = self._render("tr", src)
        self.assertIn('>Yüksek<', tr)
        self.assertIn('>Aksiyon gerekli<', tr)
        en = self._render("en", src)
        self.assertIn('>High<', en)
        self.assertIn('>Needs Action<', en)

    def test_workbench_filters_translate_labels_but_keep_raw_values(self):
        src = ("{% import 'partials/workbench.html' as wb %}"
               "{{ wb.filters('dashboard.all_findings', None, [], '', 'Critical', '', None, '', '', None, None, '', 'priority') }}")
        tr = self._render("tr", src)
        self.assertIn('<option value="Critical" selected>Kritik</option>', tr)
        self.assertIn('>Önem derecesi<', tr)
        self.assertIn('>Uygula<', tr)


class TestIdentifiersKeepEnglishCase(PilotTestCase):
    """H2: an identifier in an upper-cased element must not become Turkish upper case."""

    # Classes styled text-transform: uppercase (components.css .u, shell.css
    # .nav-section-title, Bootstrap .text-uppercase).
    UPPERCASE = re.compile(r'<(\w+)([^>]*\bclass="(?:[^"]*\s)?(?:u|text-uppercase|nav-section-title)(?:\s[^"]*)?"[^>]*)>([^<]*)<')

    def test_kev_badge_is_marked_english(self):
        src = ("{% import 'partials/components.html' as ui %}"
               "{{ ui.intel_badges(kev_listed=True, epss_score=0.5) }}"
               "{{ ui.intel_badges(kev_listed=True, compact=True) }}")
        html = self._render("tr", src)
        kev = [m for m in self.UPPERCASE.finditer(html) if m.group(3).strip() == 'KEV']
        self.assertEqual(len(kev), 2, html)
        for m in kev:
            self.assertIn('lang="en"', m.group(2))

    def test_upper_cased_text_in_the_turkish_shell_is_translated_or_marked_english(self):
        """Every upper-cased text node in the Turkish shell is either Turkish or lang="en".

        English words left in an upper-cased element are the ones that turn into
        "ANALYTİCS" on a Turkish page.
        """
        html = self._page(self.admin_tr)
        offenders = []
        for m in self.UPPERCASE.finditer(html):
            text = m.group(3).strip()
            if not text or 'lang="en"' in m.group(2):
                continue
            # The shell's upper-cased English msgids that contain an i.
            if text in {'Inventory', 'Analytics', 'Administration', 'Findings', 'Scans',
                        'Governance', 'Management', 'ADMIN', 'Critical', 'Info'}:
                offenders.append(text)
        self.assertEqual(offenders, [])
        self.assertTrue(any(m.group(3).strip() == 'Envanter' for m in self.UPPERCASE.finditer(html)),
                        'the pattern must see the Turkish section titles')


if __name__ == "__main__":
    unittest.main()
