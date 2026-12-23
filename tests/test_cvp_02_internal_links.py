"""
CVP-02: the app's own CVE links go to the in-app CVE page, not NVD.

Pins the Evidence row's href, the `cve_link` macro (CVE ids link inward,
anything else stays code), `intel_row` opening only external links in a new
tab, the identity block's CVE chip, and the global search putting the CVE page
first for a CVE id in any case. The FDI-09 page test pins the rendered KEV
finding (`test_the_cve_evidence_row_opens_the_in_app_cve_page`).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _macros():
    from jinja2 import Environment, FileSystemLoader
    # The app's environment has Flask-Babel's i18n extension: the macros use
    # `{% trans %}` and `_()` (I18N-02). English null translations here.
    env = Environment(loader=FileSystemLoader(os.path.join(ROOT, "templates")), autoescape=True,
                      extensions=["jinja2.ext.i18n"])
    env.install_null_translations(newstyle=True)
    from services.locale_service import enum_label, format_ldate, sla_label, upper_locale, verification_label
    from services.advisory_ecosystems import osv_ecosystem_name
    from utils.display_paths import ci_path
    env.filters.update(ci_path=ci_path, enum_label=enum_label, ldate=format_ldate, upper_locale=upper_locale,
                       sla_label=sla_label, verification_label=verification_label,
                       ecosystem_name=osv_ecosystem_name)          # registered by app.py
    env.globals["sprite_url"] = lambda: "/static/icons/lucide.svg"
    from services.cve_page_service import normalize_cve_id
    env.globals["cve_page_id"] = normalize_cve_id      # registered by app.py
    return env.get_template("partials/components.html").module


class EvidenceAndMacroTest(unittest.TestCase):

    def test_the_evidence_row_links_to_the_cve_page(self):
        from services.threat_assessment_service import _vuln_evidence
        rows = _vuln_evidence({'cve': 'CVE-2021-44228'}, None, None, None)
        row = next(r for r in rows if r.label == 'CVE')
        self.assertEqual(row.href, '/cve/CVE-2021-44228')

    def test_a_non_cve_id_gets_no_link(self):
        from services.threat_assessment_service import _vuln_evidence
        rows = _vuln_evidence({'cve': 'GHSA-7488-6r32-c95q'}, None, None, None)
        row = next(r for r in rows if r.label == 'CVE')
        self.assertEqual(row.href, '')

    def test_only_a_valid_id_gets_a_link_and_the_href_is_normalized(self):
        """G1: n_finding.cve is free text on a manual finding; the link surface stays /cve/<valid id>."""
        from services.threat_assessment_service import _vuln_evidence
        ui = _macros()

        def evidence_href(value):
            return next(r for r in _vuln_evidence({'cve': value}, None, None, None) if r.label == 'CVE').href

        for bad in ("CVE-../../x", "CVE-2021-44228/../../logout", "CVE-2021-44228?x=1", "GHSA-7488-6r32-c95q"):
            with self.subTest(value=bad):
                html = str(ui.cve_link(bad))
                self.assertNotIn("href", html)
                self.assertIn("<code>", html)
                self.assertEqual(evidence_href(bad), '')
        html = str(ui.cve_link("cve-2021-44228"))
        self.assertIn('href="/cve/CVE-2021-44228"', html)
        self.assertIn('>cve-2021-44228</a>', html)      # the stored text is shown as stored
        self.assertEqual(evidence_href("cve-2021-44228"), '/cve/CVE-2021-44228')

    def test_the_app_registers_the_cve_page_id_global(self):
        from app import create_app
        app = create_app()
        self.assertEqual(app.jinja_env.globals["cve_page_id"]("cve-2021-44228"), "CVE-2021-44228")
        self.assertIsNone(app.jinja_env.globals["cve_page_id"]("CVE-../../x"))

    def test_cve_link_links_cve_ids_and_leaves_others_as_code(self):
        ui = _macros()
        self.assertIn('<a href="/cve/CVE-2026-59822"', str(ui.cve_link('CVE-2026-59822')))
        other = str(ui.cve_link('GHSA-7488-6r32-c95q'))
        self.assertIn('<code>GHSA-7488-6r32-c95q</code>', other)
        self.assertNotIn('href', other)
        self.assertEqual(str(ui.cve_link(None)).strip(), '')

    def test_intel_row_opens_only_external_links_in_a_new_tab(self):
        from services.threat_assessment_service import EvidenceRow
        ui = _macros()
        internal = str(ui.intel_row(EvidenceRow('CVE', 'CVE-1', href='/cve/CVE-2026-59822')))
        external = str(ui.intel_row(EvidenceRow('CWE', 'CWE-79', href='https://cwe.mitre.org/data/definitions/79.html')))
        anchor = str(ui.intel_row(EvidenceRow('OWASP', 'A03', href='#owasp-standards')))
        self.assertNotIn('target="_blank"', internal)
        self.assertIn('target="_blank"', external)
        self.assertNotIn('target="_blank"', anchor)

    def test_no_nvd_link_is_generated_by_the_app(self):
        """Parser-written refs are data and keep their NVD URLs; the app's own markup and services do not."""
        for path in ("templates/partials/components.html", "templates/finding.html",
                     "services/threat_assessment_service.py"):
            with open(os.path.join(ROOT, path)) as fh:
                self.assertNotIn("nvd.nist.gov", fh.read(), path)


class SearchTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            user = User(id="dev_cvp02", name="Dev CVP02", email="dev_cvp02@test.com")
            user.role = "user"
            db.session.add(user)
            db.session.commit()
            cls.user_id = user.id
            db.session.remove()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.app.config['CACHE'].clear()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.user_id
            sess["_fresh"] = True

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def test_a_lowercase_cve_id_puts_the_cve_page_first(self):
        items = self.client.get('/api/search?q=cve-2026-59822').get_json()
        self.assertEqual(items[0], {'type': 'cve', 'id': 'CVE-2026-59822', 'name': 'CVE-2026-59822'})

    def test_other_queries_get_no_cve_result(self):
        for q in ('CVE-2026', 'log4j', '12345'):
            with self.subTest(q=q):
                items = self.client.get(f'/api/search?q={q}').get_json()
                self.assertNotIn('cve', [i['type'] for i in items])


if __name__ == "__main__":
    unittest.main()
